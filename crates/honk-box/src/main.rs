//! Unified `honk-box` cross-platform CLI entrypoint:
//! - On Unix with `--features core`: runs the full `honk-core` eBPF/DNS/API gateway.
//! - Otherwise (Windows client-only or Linux standalone userspace server): runs the
//!   lightweight standalone client/server/endpoint/Wintun runner.

mod cli;
#[cfg(all(unix, feature = "core"))]
mod core_entry;

/// musl's stock malloc is slow under contention, and QUIC servers allocate per
/// packet; route Rust allocations through jemalloc when enabled on Unix.
#[cfg(all(unix, feature = "jemalloc"))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Windows UCRT HeapAlloc adds per-allocation overhead on high-rate QUIC `Bytes`
/// slices and small proxy buffers; mimalloc eliminates CRT heap lock/LFH cost.
#[cfg(windows)]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(all(unix, feature = "core"))]
fn main() -> anyhow::Result<()> {
    match cli::dispatch_from_env() {
        cli::Dispatch::Handled(res) => res,
        cli::Dispatch::Run(args) => core_entry::run_with_args(args),
    }
}

#[cfg(not(all(unix, feature = "core")))]
mod standalone {
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;

    use anyhow::Context as _;
    use async_trait::async_trait;
    use clap::Parser;
    use honk_box::{
        FlowMeta, RouteDecision, StandaloneRuleEngine, WintunBridge, WintunConfig,
        collect_bypass_server_ips, lookup_process_name,
    };
    use honk_config::Config;
    use honk_config::types::NodeProtocol;
    use honk_endpoint::EndpointServer;
    use honk_inbound::{InboundMeta, InboundRouter, InboundServer, TargetAddr};
    use honk_outbound::proxy::{
        AsyncReadWrite, PacketTransport, ProxyRegistry, UdpSocketTransport,
    };
    use honk_outbound::runtime::OutboundRuntimeRegistry;
    use tokio::net::{TcpStream, UdpSocket};
    use tracing::info;

    #[derive(Parser)]
    #[command(
        name = "honk-box",
        version,
        about = "honk-box unified client / server / endpoint / Windows Wintun runner"
    )]
    struct Cli {
        /// Path to JSON configuration file (`config.json`).
        #[arg(short, long)]
        config: PathBuf,
        /// Override default fallback outbound node name (or `direct`).
        #[arg(long)]
        outbound: Option<String>,
        /// Enable Windows Wintun L3 TUN adapter (requires Administrator privileges on Windows).
        #[arg(long)]
        tun: bool,
        /// Wintun adapter name.
        #[arg(long, default_value = "honk")]
        tun_name: String,
        /// Wintun adapter IPv4 address.
        #[arg(long, default_value = "198.18.0.1")]
        tun_ip: Ipv4Addr,
        /// DNS server IPv4 address assigned to the Wintun adapter.
        #[arg(long, default_value = "1.1.1.1")]
        tun_dns: Ipv4Addr,
        /// Install default routes (0.0.0.0/1 and 128.0.0.0/1) onto the Wintun adapter.
        #[arg(long)]
        auto_route: bool,
    }

    struct StandaloneRouter {
        registry: Arc<ProxyRegistry>,
        runtimes: Arc<OutboundRuntimeRegistry>,
        rules: StandaloneRuleEngine,
        connect_timeout: Duration,
    }

    impl StandaloneRouter {
        fn from_config(cfg: &Config, outbound_override: Option<&str>) -> anyhow::Result<Self> {
            let registry = Arc::new(ProxyRegistry::default_resolver()?);
            let runtimes = Arc::new(OutboundRuntimeRegistry::build(&cfg.nodes)?);
            let rules = StandaloneRuleEngine::from_config(cfg, outbound_override);
            Ok(Self {
                registry,
                runtimes,
                rules,
                connect_timeout: Duration::from_millis(cfg.global.connect_timeout_ms.max(1000)),
            })
        }
    }

    #[async_trait]
    impl InboundRouter for StandaloneRouter {
        async fn open_tcp(
            &self,
            meta: &InboundMeta,
            target: &TargetAddr,
        ) -> io::Result<Box<dyn AsyncReadWrite>> {
            let pname = if self.rules.needs_process_lookup() {
                lookup_process_name(meta.src_addr, false)
            } else {
                None
            };
            let (domain, dst_ip) = match target {
                TargetAddr::Domain(d, _) => (Some(d.as_str()), None),
                TargetAddr::Ip(sock) => (None, Some(sock.ip())),
            };
            let decision = self.rules.decide(&FlowMeta {
                domain,
                dst_ip,
                dst_port: target.port(),
                src_addr: meta.src_addr,
                protocol: "tcp",
                process_name: pname.as_deref(),
            });
            let node = match decision {
                RouteDecision::Direct => {
                    let stream = match target {
                        TargetAddr::Ip(addr) => TcpStream::connect(*addr).await?,
                        TargetAddr::Domain(host, port) => {
                            TcpStream::connect((host.as_str(), *port)).await?
                        }
                    };
                    let _ = stream.set_nodelay(true);
                    return Ok(Box::new(stream));
                }
                RouteDecision::Block => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "blocked by routing rule",
                    ));
                }
                RouteDecision::Node(node) => node,
            };
            if node.protocol() == NodeProtocol::Block {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "blocked by outbound policy",
                ));
            }
            let entry = self.registry.find(node.protocol()).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("unsupported outbound protocol {:?}", node.protocol()),
                )
            })?;
            let (addr, domain) = match target {
                TargetAddr::Ip(sock) => (*sock, None),
                TargetAddr::Domain(host, port) => (
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), *port),
                    Some(host.as_str()),
                ),
            };
            let proxy_stream = if let Some(runtime) = self.runtimes.get(&node.id) {
                entry
                    .tcp
                    .dial_runtime(runtime, addr, domain, self.connect_timeout)
                    .await
                    .map_err(io::Error::other)?
            } else {
                entry
                    .tcp
                    .dial(&node, addr, domain, self.connect_timeout)
                    .await
                    .map_err(io::Error::other)?
            };
            Ok(proxy_stream.stream)
        }

        async fn open_udp(
            &self,
            meta: &InboundMeta,
            target: &TargetAddr,
        ) -> io::Result<Arc<dyn PacketTransport>> {
            let resolved = match target {
                TargetAddr::Ip(addr) => *addr,
                TargetAddr::Domain(host, port) => tokio::net::lookup_host((host.as_str(), *port))
                    .await?
                    .next()
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::AddrNotAvailable, "UDP DNS lookup empty")
                    })?,
            };
            let pname = if self.rules.needs_process_lookup() {
                lookup_process_name(meta.src_addr, true)
            } else {
                None
            };
            let domain_opt = match target {
                TargetAddr::Domain(host, _) => Some(host.as_str()),
                TargetAddr::Ip(_) => None,
            };
            let decision = self.rules.decide(&FlowMeta {
                domain: domain_opt,
                dst_ip: Some(resolved.ip()),
                dst_port: resolved.port(),
                src_addr: meta.src_addr,
                protocol: "udp",
                process_name: pname.as_deref(),
            });
            let node = match decision {
                RouteDecision::Direct => {
                    let bind_addr = match resolved.ip() {
                        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
                    };
                    let sock = Arc::new(UdpSocket::bind(bind_addr).await?);
                    return Ok(Arc::new(UdpSocketTransport::new(sock, resolved)));
                }
                RouteDecision::Block => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "blocked by routing rule",
                    ));
                }
                RouteDecision::Node(node) => node,
            };
            if node.protocol() == NodeProtocol::Block {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "blocked by outbound policy",
                ));
            }
            let entry = self.registry.find(node.protocol()).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("unsupported outbound protocol {:?}", node.protocol()),
                )
            })?;
            let packet = entry.packet.as_ref().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("outbound {:?} does not support UDP", node.protocol()),
                )
            })?;
            if let Some(runtime) = self.runtimes.get(&node.id) {
                packet
                    .dial_udp_transport_runtime(runtime, resolved, domain_opt, self.connect_timeout)
                    .await
                    .map_err(io::Error::other)
            } else {
                packet
                    .dial_udp_transport(&node, resolved, domain_opt, self.connect_timeout)
                    .await
                    .map_err(io::Error::other)
            }
        }
    }

    /// Parse optional `TOKIO_WORKER_THREADS` override (`None` / invalid / `0` uses
    /// Tokio's default multi-thread worker pool across available CPUs).
    fn parse_worker_threads(raw: Option<&str>) -> Option<usize> {
        raw.and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&n| n > 0)
    }

    fn build_tokio_runtime() -> io::Result<tokio::runtime::Runtime> {
        let env_val = std::env::var("TOKIO_WORKER_THREADS").ok();
        match parse_worker_threads(env_val.as_deref()) {
            Some(1) => tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build(),
            Some(n) => tokio::runtime::Builder::new_multi_thread()
                .worker_threads(n)
                .enable_all()
                .build(),
            None => tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build(),
        }
    }

    pub(super) fn run_with_args(args: Vec<String>) -> anyhow::Result<()> {
        honk_platform::configure_process_environment();
        let _timer_resolution = honk_platform::enable_high_resolution_timer();
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
            )
            .init();

        let runtime = build_tokio_runtime()?;
        runtime.block_on(async_main(args))
    }

    async fn async_main(args: Vec<String>) -> anyhow::Result<()> {
        let cli = Cli::parse_from(args);
        let mut cfg = honk_config::Config::from_file(cli.config.to_str().unwrap())
            .with_context(|| format!("failed to parse config '{}'", cli.config.display()))?;
        honk_core::rule_set_remote::prepare_remote_rule_sets(&mut cfg)
            .await
            .context("failed to prepare remote rule_sets")?;

        let router: Arc<dyn InboundRouter> = Arc::new(StandaloneRouter::from_config(
            &cfg,
            cli.outbound.as_deref(),
        )?);

        let inbound_server = if cfg.inbounds.is_empty() {
            None
        } else {
            Some(InboundServer::start(&cfg.inbounds, Arc::clone(&router)).await?)
        };

        let endpoint_server = if cfg.endpoints.is_empty() {
            None
        } else {
            Some(EndpointServer::start(&cfg.endpoints, Arc::clone(&router)).await?)
        };

        let wintun_bridge = if cli.tun {
            let bypass_ips = if cli.auto_route {
                collect_bypass_server_ips(&cfg).await
            } else {
                Vec::new()
            };
            let tun_cfg = WintunConfig {
                adapter_name: cli.tun_name,
                ipv4_addr: cli.tun_ip,
                dns_server: Some(cli.tun_dns),
                auto_route: cli.auto_route,
                bypass_ips,
                ..Default::default()
            };
            Some(WintunBridge::start(tun_cfg, Arc::clone(&router)).await?)
        } else {
            None
        };

        info!(
            inbounds = cfg.inbounds.len(),
            endpoints = cfg.endpoints.len(),
            tun = cli.tun,
            "honk standalone runner started; press Ctrl-C to stop"
        );
        tokio::signal::ctrl_c().await?;
        info!("Shutting down honk...");

        if let Some(tun) = wintun_bridge {
            tun.shutdown().await;
        }
        if let Some(ep) = endpoint_server {
            ep.shutdown();
        }
        if let Some(inb) = inbound_server {
            inb.shutdown();
        }
        Ok(())
    }

    #[cfg(test)]
    mod runtime_tests {
        use super::parse_worker_threads;

        #[test]
        fn worker_threads_respects_override_and_platform_default() {
            assert_eq!(parse_worker_threads(Some("4")), Some(4));
            assert_eq!(parse_worker_threads(Some("1")), Some(1));
            assert_eq!(parse_worker_threads(None), None);
            assert_eq!(parse_worker_threads(Some("0")), None);
            assert_eq!(parse_worker_threads(Some("bad")), None);
        }
    }
}

#[cfg(not(all(unix, feature = "core")))]
fn main() -> anyhow::Result<()> {
    match cli::dispatch_from_env() {
        cli::Dispatch::Handled(res) => res,
        cli::Dispatch::Run(args) => standalone::run_with_args(args),
    }
}
