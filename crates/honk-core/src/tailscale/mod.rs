//! Process-scoped Tailscale/Headscale supervisor for `honk-core`.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use honk_config::Config;
use honk_config::tailscale::TailscaleConfig;
use honk_tailscale::control::ControlConfig;
use honk_tailscale::engine::{TailscaleEngine, TailscaleHandle};
use honk_tailscale::keys::NodeIdentity;
use honk_tailscale::transport::{AsyncReadWrite, TailscaleTransport};
use parking_lot::Mutex;
use tokio::task::JoinHandle;
use tracing::{info, warn};

use crate::proxy::ProxyRegistry;
use crate::state::{StateDb, load_tailscale_identity, save_tailscale_identity};

#[cfg(test)]
mod tests;

/// `honk-core` transport for TS2021, DERP, STUN, and WireGuard sockets applying `bypass_mark()`.
#[derive(Debug, Clone)]
pub struct CoreTailscaleTransport {
    detour: Option<String>,
}

impl CoreTailscaleTransport {
    /// Create a transport wired to `honk_outbound::util` bypass marking.
    pub fn new(detour: Option<String>) -> Self {
        Self { detour }
    }

    /// Configured optional detour target reserved for future `dial_over` chaining.
    pub fn detour(&self) -> Option<&str> {
        self.detour.as_deref()
    }
}

#[async_trait::async_trait]
impl TailscaleTransport for CoreTailscaleTransport {
    async fn connect_tcp(
        &self,
        addr: SocketAddr,
        timeout: Duration,
    ) -> io::Result<Box<dyn AsyncReadWrite>> {
        let mark = honk_outbound::util::bypass_mark();
        let stream = honk_outbound::util::connect_marked_addr(addr, Some(mark), timeout).await?;
        let _ = stream.set_nodelay(true);
        Ok(Box::new(stream))
    }

    async fn bind_udp(&self, ipv6: bool) -> io::Result<Arc<tokio::net::UdpSocket>> {
        let bind_addr = if ipv6 {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        Ok(Arc::new(
            honk_outbound::util::udp_marked_bind(bind_addr).await?,
        ))
    }
}

struct InstanceEntry {
    engine: Mutex<Option<TailscaleEngine>>,
    handle: TailscaleHandle,
    #[cfg(test)]
    identity: NodeIdentity,
}

/// Callback invoked whenever a Tailscale instance changes readiness state.
pub type LivenessCallback = Arc<dyn Fn(&str) + Send + Sync>;

/// Factory building a [`TailscaleTransport`] for each configured instance.
pub type TransportFactory =
    Arc<dyn Fn(&TailscaleConfig) -> Arc<dyn TailscaleTransport> + Send + Sync>;

/// Process-owned supervisor managing every configured `tailscale { ... }` instance.
pub struct TailscaleManager {
    instances: HashMap<String, InstanceEntry>,
    watchers: Mutex<Vec<JoinHandle<()>>>,
}

impl TailscaleManager {
    /// Start all configured Tailscale instances asynchronously (non-blocking) with `honk.db` keys.
    pub async fn start_all(
        config: &Config,
        state: Option<&StateDb>,
        notify_liveness: LivenessCallback,
    ) -> anyhow::Result<Arc<Self>> {
        Self::start_all_with_transport(
            config,
            state,
            notify_liveness,
            Arc::new(|ts| Arc::new(CoreTailscaleTransport::new(ts.detour.clone()))),
        )
        .await
    }

    /// Start all instances with an explicit transport factory (used by unit/loopback tests).
    pub(crate) async fn start_all_with_transport(
        config: &Config,
        state: Option<&StateDb>,
        notify_liveness: LivenessCallback,
        transport_factory: TransportFactory,
    ) -> anyhow::Result<Arc<Self>> {
        let mut instances = HashMap::with_capacity(config.tailscales.len());
        let mut watchers = Vec::with_capacity(config.tailscales.len());

        for ts in &config.tailscales {
            let identity = load_or_create_identity(ts, state)?;
            let hostname = ts
                .hostname
                .clone()
                .unwrap_or_else(|| default_hostname(&ts.name));
            let ctrl_cfg = ControlConfig {
                control_url: ts.effective_control_url().to_owned(),
                auth_key: ts.auth_key.clone(),
                hostname,
                ephemeral: ts.ephemeral,
            };
            let transport = transport_factory(ts);
            let (engine, handle) = TailscaleEngine::start(ctrl_cfg, identity.clone(), transport);

            let watch_name = ts.name.clone();
            let watch_handle = handle.clone();
            let watch_notify = Arc::clone(&notify_liveness);
            watchers.push(tokio::spawn(async move {
                watch_instance(watch_name, watch_handle, watch_notify).await;
            }));

            info!(tailscale = %ts.name, control_url = %ts.effective_control_url(), "Started Tailscale instance");
            instances.insert(
                ts.name.clone(),
                InstanceEntry {
                    engine: Mutex::new(Some(engine)),
                    handle,
                    #[cfg(test)]
                    identity,
                },
            );
        }

        Ok(Arc::new(Self {
            instances,
            watchers: Mutex::new(watchers),
        }))
    }

    /// Register all active Tailscale handles into [`ProxyRegistry`] for outbound dialing.
    pub fn register_outbounds(&self, registry: &ProxyRegistry) {
        for (name, entry) in &self.instances {
            registry.register_tailscale_backend(name.clone(), Arc::new(entry.handle.clone()));
        }
    }

    /// Retrieve a clonable handle for a named instance.
    pub fn get(&self, name: &str) -> Option<TailscaleHandle> {
        self.instances.get(name).map(|entry| entry.handle.clone())
    }

    /// Snapshot the loaded/generated [`NodeIdentity`] for `name`.
    #[cfg(test)]
    pub(crate) fn identity(&self, name: &str) -> Option<&NodeIdentity> {
        self.instances.get(name).map(|entry| &entry.identity)
    }

    /// Stop background watchers and cleanly shut down all running Tailscale engines.
    pub async fn shutdown(&self) {
        let handles: Vec<JoinHandle<()>> = {
            let mut guard = self.watchers.lock();
            std::mem::take(&mut *guard)
        };
        for handle in handles {
            handle.abort();
            let _ = handle.await;
        }
        let engines: Vec<TailscaleEngine> = self
            .instances
            .values()
            .filter_map(|entry| entry.engine.lock().take())
            .collect();
        for engine in engines {
            engine.shutdown().await;
        }
    }
}

fn default_hostname(instance_name: &str) -> String {
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        // SAFETY: POSIX `gethostname` writes a NUL-terminated string within `buf.len()`.
        let rc = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
        if rc == 0 {
            let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            if let Ok(s) = std::str::from_utf8(&buf[..end]) {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    return format!("{trimmed}-{instance_name}");
                }
            }
        }
    }
    format!("honk-{instance_name}")
}

fn load_or_create_identity(
    ts: &TailscaleConfig,
    state: Option<&StateDb>,
) -> anyhow::Result<NodeIdentity> {
    if ts.ephemeral || state.is_none() {
        return Ok(NodeIdentity::generate());
    }
    let db = state.expect("checked Some above");
    if let Some(raw) = load_tailscale_identity(db, &ts.name)? {
        return NodeIdentity::from_json_bytes(&raw).map_err(|err| {
            anyhow::anyhow!(
                "corrupt persisted Tailscale identity for '{}': {err}",
                ts.name
            )
        });
    }
    let identity = NodeIdentity::generate();
    let encoded = identity.to_json_bytes()?;
    save_tailscale_identity(db, &ts.name, &encoded)?;
    Ok(identity)
}

async fn watch_instance(name: String, handle: TailscaleHandle, notify_liveness: LivenessCallback) {
    let mut ready_rx = handle.readiness_watcher();
    let mut last_logged_url: Option<String> = None;
    let mut auth_poll = tokio::time::interval(Duration::from_millis(250));
    auth_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        if let Some(url) = handle.auth_url()
            && last_logged_url.as_deref() != Some(url.as_str())
        {
            warn!(
                tailscale = %name,
                auth_url = %url,
                "Tailscale authentication required: open AuthURL to authorize node"
            );
            last_logged_url = Some(url);
        }

        tokio::select! {
            changed = ready_rx.changed() => {
                if changed.is_err() {
                    return;
                }
                let ready = *ready_rx.borrow();
                info!(tailscale = %name, ready, "Tailscale readiness changed");
                notify_liveness(&name);
            }
            _ = auth_poll.tick() => {}
        }
    }
}
