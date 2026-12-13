//! Standalone cross-platform `honk` runner (Windows single-binary `honk.exe`
//! with embedded Wintun TUN + all `honk-inbound` servers + `honk-outbound` protocols).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use async_trait::async_trait;
use clap::Parser;
use honk_config::Config;
use honk_config::node::Node;
use honk_config::types::NodeProtocol;
use honk_inbound::{EndpointServer, InboundMeta, InboundRouter, InboundServer, TargetAddr};
use honk_outbound::proxy::{AsyncReadWrite, PacketTransport, ProxyRegistry, UdpSocketTransport};
use honk_wintun::{WintunBridge, WintunConfig};
use tokio::net::{TcpStream, UdpSocket};
use tracing::info;

#[derive(Parser)]
#[command(
    name = "honk",
    version,
    about = "honk unified client / server / endpoint / Windows Wintun runner"
)]
struct Cli {
    /// Path to dae-syntax configuration file (`config.dae`).
    #[arg(short, long)]
    config: PathBuf,
    /// Default outbound node name (or `direct`) when routing fallback is not a specific node.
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
    /// Install default routes (0.0.0.0/1 and 128.0.0.0/1) onto the Wintun adapter.
    #[arg(long)]
    auto_route: bool,
}

struct StandaloneRouter {
    registry: Arc<ProxyRegistry>,
    default_node: Option<Node>,
    connect_timeout: Duration,
}

impl StandaloneRouter {
    fn from_config(cfg: &Config, outbound_override: Option<&str>) -> anyhow::Result<Self> {
        let registry = Arc::new(ProxyRegistry::default_resolver()?);
        let fallback_name = outbound_override
            .map(str::to_owned)
            .unwrap_or_else(|| cfg.routing.default_outbound.clone());
        let default_node = if fallback_name.is_empty() || fallback_name == "direct" {
            None
        } else {
            cfg.nodes
                .iter()
                .find(|n| n.name == fallback_name)
                .cloned()
                .or_else(|| cfg.nodes.first().cloned())
        };
        Ok(Self {
            registry,
            default_node,
            connect_timeout: Duration::from_millis(cfg.global.connect_timeout_ms.max(1000)),
        })
    }
}

#[async_trait]
impl InboundRouter for StandaloneRouter {
    async fn open_tcp(
        &self,
        _meta: &InboundMeta,
        target: &TargetAddr,
    ) -> io::Result<Box<dyn AsyncReadWrite>> {
        let Some(node) = &self.default_node else {
            let stream = match target {
                TargetAddr::Ip(addr) => TcpStream::connect(*addr).await?,
                TargetAddr::Domain(host, port) => {
                    TcpStream::connect((host.as_str(), *port)).await?
                }
            };
            let _ = stream.set_nodelay(true);
            return Ok(Box::new(stream));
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
        let proxy_stream = entry
            .tcp
            .dial(node, addr, domain, self.connect_timeout)
            .await
            .map_err(io::Error::other)?;
        Ok(proxy_stream.stream)
    }

    async fn open_udp(
        &self,
        _meta: &InboundMeta,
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
        let Some(node) = &self.default_node else {
            let bind_addr = match resolved.ip() {
                IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            };
            let sock = Arc::new(UdpSocket::bind(bind_addr).await?);
            return Ok(Arc::new(UdpSocketTransport::new(sock, resolved)));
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
        let domain = match target {
            TargetAddr::Domain(host, _) => Some(host.as_str()),
            TargetAddr::Ip(_) => None,
        };
        packet
            .dial_udp_transport(node, resolved, domain, self.connect_timeout)
            .await
            .map_err(io::Error::other)
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let cfg = honk_config::parser::parse_dae_config_file(&cli.config)
        .with_context(|| format!("failed to parse config '{}'", cli.config.display()))?;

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
        let tun_cfg = WintunConfig {
            adapter_name: cli.tun_name,
            ipv4_addr: cli.tun_ip,
            auto_route: cli.auto_route,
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
