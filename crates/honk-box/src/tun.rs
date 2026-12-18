//! Windows TUN L3 adapter powered by `honk-tun` + `honk-netstack`.

use std::net::Ipv4Addr;
use std::sync::Arc;

use honk_adapter::{Lifecycle, StartStage};
use honk_inbound::InboundRouter;
use honk_tun::TunRunner;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

#[cfg(windows)]
use crate::dll::resolve_wintun_dll_path;

/// Configuration for the Windows TUN virtual adapter (`honk-tun`).
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct WindowsTunConfig {
    pub adapter_name: String,
    pub ipv4_addr: Ipv4Addr,
    pub ipv4_prefix: u8,
    pub dns_server: Option<Ipv4Addr>,
    pub mtu: u16,
    pub auto_route: bool,
    pub bypass_ips: Vec<Ipv4Addr>,
}

impl Default for WindowsTunConfig {
    fn default() -> Self {
        Self {
            adapter_name: "honk".to_owned(),
            ipv4_addr: Ipv4Addr::new(198, 18, 0, 1),
            ipv4_prefix: 24,
            dns_server: Some(Ipv4Addr::new(1, 1, 1, 1)),
            // Match sing-tun / concord-tun's 9000-byte jumbo MTU on Windows TUN:
            // traffic terminates at the local userspace netstack before dialing real
            // upstream sockets, cutting per-MB TUN packets & checksums ~6x.
            mtu: 9000,
            auto_route: false,
            bypass_ips: Vec::new(),
        }
    }
}

pub struct WindowsTunBridge {
    runner: TunRunner,
    stop: CancellationToken,
    _tracker: TaskTracker,
}

impl WindowsTunBridge {
    pub async fn start(
        cfg: WindowsTunConfig,
        router: Arc<dyn InboundRouter>,
    ) -> anyhow::Result<Self> {
        #[cfg(not(windows))]
        {
            let _ = (cfg, router);
            anyhow::bail!("Windows TUN adapter is only available on Windows targets")
        }

        #[cfg(windows)]
        {
            use std::net::IpAddr;
            use std::time::Duration;

            use honk_inbound::tun::RouterFlowSink;
            use honk_tun::compat::Tasks;
            use honk_tun::{Congestion, DeviceSource, Prefix, TunDeps, TunOptions};
            use tracing::info;

            let dll_path = resolve_wintun_dll_path()?;
            let addr_prefix =
                Prefix::new(IpAddr::V4(cfg.ipv4_addr), cfg.ipv4_prefix).ok_or_else(|| {
                    anyhow::anyhow!("invalid Windows TUN IPv4 prefix /{}", cfg.ipv4_prefix)
                })?;
            let route_exclude_address = cfg
                .bypass_ips
                .iter()
                .map(|ip| Prefix::host(IpAddr::V4(*ip)))
                .collect();

            let opts = TunOptions {
                device: Some(cfg.adapter_name.clone()),
                mtu: u32::from(cfg.mtu),
                inet4_address: vec![addr_prefix],
                auto_route: cfg.auto_route,
                strict_route: cfg.auto_route,
                route_exclude_address,
                inbound_name: cfg.adapter_name.clone(),
                wintun_path: Some(dll_path.clone()),
                ..TunOptions::default()
            };

            let tracker = TaskTracker::new();
            let stop = CancellationToken::new();
            let tasks = Tasks::current(tracker.clone(), stop.clone());
            let sink = Arc::new(RouterFlowSink::new(
                cfg.adapter_name.clone(),
                router,
                Duration::from_secs(300),
            ));
            let deps = TunDeps {
                sink,
                dns: None,
                congestion: Congestion::Bbr,
                exclusion: None,
                tasks,
            };

            let runner = TunRunner::start(&opts, DeviceSource::Create, deps)
                .wait()
                .await?;
            info!(
                dll = %dll_path.display(),
                device = %runner.device_name(),
                mtu = opts.mtu,
                auto_route = opts.auto_route,
                "Windows TUN bridge started via honk-tun"
            );

            Ok(Self {
                runner,
                stop,
                _tracker: tracker,
            })
        }
    }

    pub async fn shutdown(self) {
        self.runner.stop().await;
        self.stop.cancel();
    }
}

/// [`Lifecycle`] adapter registering the CLI `--tun` bridge into `BoxRuntime`.
pub struct WindowsTunComponent {
    cfg: WindowsTunConfig,
    router: Arc<dyn InboundRouter>,
    bridge: tokio::sync::Mutex<Option<WindowsTunBridge>>,
}

impl WindowsTunComponent {
    pub fn new(cfg: WindowsTunConfig, router: Arc<dyn InboundRouter>) -> Self {
        Self {
            cfg,
            router,
            bridge: tokio::sync::Mutex::new(None),
        }
    }
}

#[async_trait::async_trait]
impl Lifecycle for WindowsTunComponent {
    fn name(&self) -> &str {
        "windows-tun"
    }

    async fn start(&self, stage: StartStage) -> anyhow::Result<()> {
        if stage == StartStage::Start {
            let bridge =
                WindowsTunBridge::start(self.cfg.clone(), Arc::clone(&self.router)).await?;
            *self.bridge.lock().await = Some(bridge);
        }
        Ok(())
    }

    async fn close(&self) -> anyhow::Result<()> {
        let bridge = self.bridge.lock().await.take();
        if let Some(bridge) = bridge {
            bridge.shutdown().await;
        }
        Ok(())
    }
}
