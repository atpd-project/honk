#![recursion_limit = "256"]

//! Unified `honk-box` cross-platform CLI entrypoint:
//! - On Unix with `--features core`: runs the full `honk-core` eBPF/DNS/API gateway.
//! - Otherwise (Windows client-only or Linux userspace server): runs the
//!   unified `honk-core::userspace::UserspaceRouter` + `BoxRuntime` (inbounds / endpoints / `honk-tun`).

mod cli;
#[cfg(all(unix, feature = "core"))]
mod core_entry;
#[cfg(all(not(all(unix, feature = "core")), any(windows, test)))]
mod dll;
#[cfg(not(all(unix, feature = "core")))]
mod process;
#[cfg(not(all(unix, feature = "core")))]
mod route;
#[cfg(not(all(unix, feature = "core")))]
mod tun;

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
mod userspace_entry {
    use std::io;
    use std::net::Ipv4Addr;
    use std::path::PathBuf;
    use std::sync::Arc;

    use crate::process::lookup_process_name;
    use crate::route::collect_bypass_server_ips;
    use crate::tun::{WindowsTunComponent, WindowsTunConfig};
    use anyhow::Context as _;
    use clap::Parser;
    use honk_core::box_runtime::{
        BoxRuntime, EndpointComponent, HealthCheckComponent, InboundComponent,
    };
    use honk_core::userspace::UserspaceRouter;
    use honk_inbound::InboundRouter;
    use tracing::info;

    #[derive(Parser)]
    #[command(
        name = "honk-box",
        version,
        about = "honk-box unified client / server / endpoint / TUN runner"
    )]
    struct Cli {
        /// Path to JSON configuration file (`config.json`).
        #[arg(short, long)]
        config: PathBuf,
        /// Override default fallback outbound node name (or `direct`).
        #[arg(long)]
        outbound: Option<String>,
        /// Enable Windows TUN (`honk-tun`) L3 adapter (requires Administrator privileges on Windows).
        #[arg(long)]
        tun: bool,
        /// TUN adapter name.
        #[arg(long, default_value = "honk")]
        tun_name: String,
        /// TUN adapter IPv4 address.
        #[arg(long, default_value = "198.18.0.1")]
        tun_ip: Ipv4Addr,
        /// DNS server IPv4 address assigned to the TUN adapter.
        #[arg(long, default_value = "1.1.1.1")]
        tun_dns: Ipv4Addr,
        /// Install default routes (0.0.0.0/1 and 128.0.0.0/1) onto the TUN adapter.
        #[arg(long)]
        auto_route: bool,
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
        honk_provider::rule_set_remote::prepare_remote_rule_sets(&mut cfg)
            .await
            .context("failed to prepare remote rule_sets")?;

        let has_tun = cli.tun
            || cfg
                .inbounds
                .iter()
                .any(|i| i.kind() == honk_config::inbound::InboundType::Tun);
        let _iface_watch_task = if has_tun {
            let mut excluded_ifaces = Vec::new();
            if cli.tun {
                excluded_ifaces.push(cli.tun_name.clone());
            }
            for ib in &cfg.inbounds {
                if let Some(name) = ib.as_tun().and_then(|t| t.interface_name.as_deref())
                    && !name.is_empty()
                {
                    excluded_ifaces.push(name.to_owned());
                }
            }
            let iface_monitor = honk_platform::DefaultInterfaceMonitor::start(
                excluded_ifaces,
                std::time::Duration::from_secs(2),
            );
            if let Some(iface) = iface_monitor.current() {
                honk_core::userspace::set_wan_device(Some(&iface.name));
            }
            let mut iface_rx = iface_monitor.subscribe();
            Some(tokio::spawn(async move {
                while iface_rx.changed().await.is_ok() {
                    let name = iface_rx.borrow().as_ref().map(|i| i.name.clone());
                    honk_core::userspace::set_wan_device(name.as_deref());
                }
            }))
        } else {
            None
        };

        let userspace = Arc::new(UserspaceRouter::from_config(
            &cfg,
            cli.outbound.as_deref(),
            Some(Arc::new(lookup_process_name)),
        )?);
        let router: Arc<dyn InboundRouter> = Arc::clone(&userspace) as _;

        let mut box_rt = BoxRuntime::from_config(&cfg)?;
        let userspace_inbounds: Vec<_> = cfg
            .inbounds
            .iter()
            .filter(|i| i.kind() != honk_config::inbound::InboundType::Ebpf)
            .cloned()
            .collect();
        if !userspace_inbounds.is_empty() {
            box_rt.register_component(Arc::new(InboundComponent::new(
                userspace_inbounds,
                Arc::clone(&router),
            )));
        }
        if !userspace.endpoints().is_empty() {
            box_rt.register_component(Arc::new(EndpointComponent::new(
                Arc::clone(userspace.endpoints()),
                Arc::clone(&router),
            )));
        }
        #[cfg(feature = "tailscale")]
        if cfg.has_tailscales() {
            box_rt.register_component(Arc::new(honk_core::box_runtime::TailscaleComponent::new(
                cfg.clone(),
                userspace.state_db(),
            )));
        }
        if cfg.nodes().next().is_some() {
            let (check_interval, check_timeout) = userspace.check_schedule();
            box_rt.register_component(Arc::new(HealthCheckComponent::new(
                Arc::clone(userspace.alive_set()),
                check_interval,
                check_timeout,
            )));
        }
        if !cfg.subscriptions.is_empty() {
            box_rt.register_component(Arc::new(
                honk_core::box_runtime::SubscriptionRefreshComponent::new(
                    cfg.clone(),
                    Arc::clone(&userspace),
                ),
            ));
        }
        #[cfg(feature = "clash-api")]
        if let Some(clash_api) =
            honk_clash_api::UserspaceClashApiComponent::from_config(&cfg, Arc::clone(&userspace))
        {
            box_rt.register_component(Arc::new(clash_api));
        }
        #[cfg(not(feature = "clash-api"))]
        anyhow::ensure!(
            cfg.experimental
                .clash_api
                .external_controller
                .trim()
                .is_empty(),
            "experimental.clash_api.external_controller is configured, but this build was compiled without the clash-api feature"
        );
        #[cfg(feature = "native-api")]
        if let Some(native_api) =
            honk_native_api::UserspaceNativeApiComponent::from_config(&cfg, Arc::clone(&userspace))
        {
            box_rt.register_component(Arc::new(native_api));
        }
        #[cfg(not(feature = "native-api"))]
        anyhow::ensure!(
            !cfg.experimental.native_api.enabled,
            "experimental.native_api.enabled is true, but this build was compiled without the native-api feature"
        );
        if cli.tun {
            let bypass_ips = if cli.auto_route {
                collect_bypass_server_ips(&cfg).await
            } else {
                Vec::new()
            };
            let tun_cfg = WindowsTunConfig {
                adapter_name: cli.tun_name,
                ipv4_addr: cli.tun_ip,
                dns_server: Some(cli.tun_dns),
                auto_route: cli.auto_route,
                bypass_ips,
                ..Default::default()
            };
            box_rt.register_component(Arc::new(WindowsTunComponent::new(
                tun_cfg,
                Arc::clone(&router),
            )));
        }
        box_rt.start().await?;

        info!(
            inbounds = cfg.inbounds.len(),
            endpoints = cfg.endpoints.len(),
            tun = cli.tun,
            "honk-box unified BoxRuntime started; press Ctrl-C to stop"
        );
        #[cfg(unix)]
        {
            let mut sighup =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
            loop {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => break,
                    _ = sighup.recv() => {
                        match honk_config::Config::from_file(cli.config.to_str().unwrap()) {
                            Ok(mut new_cfg) => {
                                if let Err(err) = honk_provider::rule_set_remote::prepare_remote_rule_sets(&mut new_cfg).await {
                                    tracing::warn!(error = %err, "SIGHUP reload: failed to prepare remote rule_sets");
                                    continue;
                                }
                                match userspace.reload(&new_cfg) {
                                    Ok(()) => info!(config = %cli.config.display(), "SIGHUP configuration reloaded"),
                                    Err(err) => tracing::warn!(error = %err, "SIGHUP reload rejected; keeping active config"),
                                }
                            }
                            Err(err) => tracing::warn!(error = %err, "SIGHUP reload: failed to parse config"),
                        }
                    }
                }
            }
        }
        #[cfg(not(unix))]
        tokio::signal::ctrl_c().await?;
        info!("Shutting down honk-box...");

        let _ = box_rt.close().await;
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
        cli::Dispatch::Run(args) => userspace_entry::run_with_args(args),
    }
}
