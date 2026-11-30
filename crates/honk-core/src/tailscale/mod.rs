//! Process-scoped Tailscale/Headscale supervisor for `honk-core`.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use honk_config::Config;
use honk_config::tailscale::TailscaleConfig;
use honk_tailscale::control::ControlConfig;
use honk_tailscale::disco::PeerRoute;
use honk_tailscale::engine::{TailscaleEngine, TailscaleHandle, TailscaleInboundHandler};
use honk_tailscale::keys::NodeIdentity;
use honk_tailscale::netstack::{NetstackTcpStream, ShardedNetstack};
use honk_tailscale::transport::{AsyncReadWrite, TailscaleTransport};
use ipnet::IpNet;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, copy_bidirectional};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::download_route::{Route, SharedOutbounds};
use crate::proxy::ProxyRegistry;
use crate::state::{StateDb, load_tailscale_identity, save_tailscale_identity};

#[cfg(test)]
mod tests;

struct DetourStream {
    inner: Mutex<Box<dyn honk_outbound::proxy::AsyncReadWrite>>,
    _guard: Option<honk_outbound::runtime::EphemeralRuntimeGuard>,
}

impl AsyncRead for DetourStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut **self.get_mut().inner.get_mut()).poll_read(cx, buf)
    }
}

impl AsyncWrite for DetourStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut **self.get_mut().inner.get_mut()).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut **self.get_mut().inner.get_mut()).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut **self.get_mut().inner.get_mut()).poll_shutdown(cx)
    }
}

/// `honk-core` transport for TS2021, DERP, STUN, and WireGuard sockets applying `bypass_mark()`
/// or chaining TCP control/DERP dials through a configured `detour`.
#[derive(Clone)]
pub struct CoreTailscaleTransport {
    detour: Option<String>,
    outbounds: Option<SharedOutbounds>,
}

impl std::fmt::Debug for CoreTailscaleTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoreTailscaleTransport")
            .field("detour", &self.detour)
            .field("has_outbounds", &self.outbounds.is_some())
            .finish()
    }
}

impl CoreTailscaleTransport {
    /// Create a direct transport wired to `honk_outbound::util` bypass marking.
    pub fn new(detour: Option<String>) -> Self {
        Self {
            detour,
            outbounds: None,
        }
    }

    /// Create a transport capable of dialing control/DERP TCP connections over `detour`.
    pub(crate) fn with_outbounds(detour: Option<String>, outbounds: SharedOutbounds) -> Self {
        Self {
            detour,
            outbounds: Some(outbounds),
        }
    }

    /// Configured optional detour target.
    pub fn detour(&self) -> Option<&str> {
        self.detour.as_deref()
    }

    fn active_detour(&self) -> Option<&str> {
        self.detour
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != Config::BUILTIN_DIRECT_NODE)
    }
}

#[async_trait::async_trait]
impl TailscaleTransport for CoreTailscaleTransport {
    async fn connect_tcp(
        &self,
        addr: SocketAddr,
        timeout: Duration,
    ) -> io::Result<Box<dyn AsyncReadWrite>> {
        if let Some(detour) = self.active_detour() {
            let outbounds = self.outbounds.as_ref().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotConnected,
                    format!("tailscale detour '{detour}' configured without outbound registry"),
                )
            })?;
            let host = addr.ip().to_string();
            let port = addr.port();
            let decision = outbounds
                .outbounds()
                .decide(
                    Some(detour),
                    "tailscale.detour",
                    "tailscale transport",
                    (&host, port),
                    None,
                    None,
                )
                .await
                .map_err(|err| io::Error::other(err.to_string()))?;
            return match decision.route {
                Route::Direct { .. } => {
                    let mark = honk_outbound::util::bypass_mark();
                    let stream =
                        honk_outbound::util::connect_marked_addr(addr, Some(mark), timeout).await?;
                    let _ = stream.set_nodelay(true);
                    Ok(Box::new(stream))
                }
                Route::Block => Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("tailscale detour '{detour}' resolved to block"),
                )),
                Route::Proxy { proxy, .. } => {
                    let tunnel = proxy
                        .tunnel(&outbounds.proxy_registry, (&host, port))
                        .map_err(|err| io::Error::other(err.to_string()))?;
                    let (stream, guard) = tokio::time::timeout(timeout, tunnel.dial_with_guard())
                        .await
                        .map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::TimedOut,
                                "tailscale detour dial timed out",
                            )
                        })?
                        .map_err(|err| io::Error::other(err.to_string()))?;
                    Ok(Box::new(DetourStream {
                        inner: Mutex::new(stream),
                        _guard: guard,
                    }))
                }
            };
        }

        let mark = honk_outbound::util::bypass_mark();
        let stream = honk_outbound::util::connect_marked_addr(addr, Some(mark), timeout).await?;
        let _ = stream.set_nodelay(true);
        Ok(Box::new(stream))
    }

    async fn bind_udp(&self, ipv6: bool) -> io::Result<Arc<tokio::net::UdpSocket>> {
        if let Some(detour) = self.active_detour() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("direct UDP disabled while tailscale detour '{detour}' is configured"),
            ));
        }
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

const MAX_INBOUND_UDP_NAT: usize = 512;
const INBOUND_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

struct CoreInboundForwarder {
    instance: String,
    advertise_exit_node: bool,
    advertise_routes: Vec<IpNet>,
    udp_nat: Arc<Mutex<HashMap<(SocketAddr, SocketAddr), Arc<tokio::net::UdpSocket>>>>,
}

impl CoreInboundForwarder {
    fn new(instance: String, advertise_exit_node: bool, advertise_routes: Vec<IpNet>) -> Self {
        Self {
            instance,
            advertise_exit_node,
            advertise_routes,
            udp_nat: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn is_permitted(&self, dst_ip: IpAddr) -> bool {
        self.advertise_exit_node
            || self
                .advertise_routes
                .iter()
                .any(|net| net.contains(&dst_ip))
    }
}

#[async_trait::async_trait]
impl TailscaleInboundHandler for CoreInboundForwarder {
    async fn handle_tcp(&self, src: SocketAddr, dst: SocketAddr, mut stream: NetstackTcpStream) {
        if !self.is_permitted(dst.ip()) {
            debug!(tailscale = %self.instance, %src, %dst, "rejected unauthorized inbound Tailscale TCP target");
            return;
        }
        let mark = honk_outbound::util::bypass_mark();
        let Ok(mut upstream) =
            honk_outbound::util::connect_marked_addr(dst, Some(mark), Duration::from_secs(10))
                .await
        else {
            return;
        };
        let _ = upstream.set_nodelay(true);
        let _ = copy_bidirectional(&mut stream, &mut upstream).await;
    }

    async fn handle_udp(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
        payload: Bytes,
        netstack: Arc<ShardedNetstack>,
    ) {
        if !self.is_permitted(dst.ip()) {
            debug!(tailscale = %self.instance, %src, %dst, "rejected unauthorized inbound Tailscale UDP target");
            return;
        }
        let key = (src, dst);
        let existing = self.udp_nat.lock().get(&key).cloned();
        let sock = if let Some(sock) = existing {
            sock
        } else {
            let bind_addr = if dst.is_ipv6() {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            };
            let Ok(bound) = honk_outbound::util::udp_marked_bind(bind_addr).await else {
                return;
            };
            let sock = Arc::new(bound);
            let mut guard = self.udp_nat.lock();
            if let Some(prev) = guard.get(&key) {
                prev.clone()
            } else {
                if guard.len() >= MAX_INBOUND_UDP_NAT
                    && let Some(evict_key) = guard.keys().next().copied()
                {
                    guard.remove(&evict_key);
                }
                guard.insert(key, sock.clone());
                let nat_map = Arc::clone(&self.udp_nat);
                let reader_sock = Arc::clone(&sock);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    loop {
                        match tokio::time::timeout(
                            INBOUND_UDP_IDLE_TIMEOUT,
                            reader_sock.recv(&mut buf),
                        )
                        .await
                        {
                            Ok(Ok(n)) => {
                                if netstack.send_udp_packet(dst, src, &buf[..n]).is_err() {
                                    break;
                                }
                            }
                            _ => break,
                        }
                    }
                    nat_map.lock().remove(&key);
                });
                sock
            }
        };
        let _ = sock.send_to(&payload, dst).await;
    }
}

/// Snapshot of a single tailnet peer exposed via the native API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailscalePeerStatus {
    pub id: u64,
    pub name: String,
    pub online: bool,
    pub addresses: Vec<String>,
    pub allowed_ips: Vec<String>,
    pub route: Option<String>,
    pub direct_rtt_ms: Option<u64>,
}

/// Runtime status snapshot of one `tailscale { ... }` instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailscaleStatusSnapshot {
    pub name: String,
    pub control_url: String,
    pub ephemeral: bool,
    pub accept_routes: bool,
    pub detour: Option<String>,
    pub exit_node: Option<String>,
    pub exit_node_active: bool,
    pub advertise_exit_node: bool,
    pub advertise_routes: Vec<String>,
    pub ready: bool,
    pub auth_url: Option<String>,
    pub self_ips: Vec<IpAddr>,
    pub observed_endpoints: Vec<SocketAddr>,
    pub peers: Vec<TailscalePeerStatus>,
}

struct InstanceEntry {
    control_url: String,
    ephemeral: bool,
    accept_routes: bool,
    detour: Option<String>,
    exit_node: Option<String>,
    advertise_exit_node: bool,
    advertise_routes: Vec<String>,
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
        Self::start_all_with_outbounds(config, state, None, notify_liveness).await
    }

    /// Start all configured Tailscale instances with optional [`SharedOutbounds`] for `detour` dialing.
    pub(crate) async fn start_all_with_outbounds(
        config: &Config,
        state: Option<&StateDb>,
        outbounds: Option<SharedOutbounds>,
        notify_liveness: LivenessCallback,
    ) -> anyhow::Result<Arc<Self>> {
        Self::start_all_with_transport(
            config,
            state,
            notify_liveness,
            Arc::new(move |ts| match &outbounds {
                Some(shared) => Arc::new(CoreTailscaleTransport::with_outbounds(
                    ts.detour.clone(),
                    shared.clone(),
                )),
                None => Arc::new(CoreTailscaleTransport::new(ts.detour.clone())),
            }),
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
            let control_url = ts.effective_control_url().to_owned();
            let ctrl_cfg = ControlConfig {
                control_url: control_url.clone(),
                auth_key: ts.auth_key.clone(),
                hostname,
                ephemeral: ts.ephemeral,
                accept_routes: ts.accept_routes,
                exit_node: ts.exit_node.clone(),
                advertise_exit_node: ts.advertise_exit_node,
                advertise_routes: ts.advertise_routes.clone(),
            };
            let transport = transport_factory(ts);
            let inbound_handler: Option<Arc<dyn TailscaleInboundHandler>> =
                (ts.advertise_exit_node || !ts.advertise_routes.is_empty()).then(|| {
                    Arc::new(CoreInboundForwarder::new(
                        ts.name.clone(),
                        ts.advertise_exit_node,
                        ts.advertise_routes.clone(),
                    )) as Arc<dyn TailscaleInboundHandler>
                });
            let (engine, handle) = TailscaleEngine::start_with_inbound(
                ctrl_cfg,
                identity.clone(),
                transport,
                inbound_handler,
            );

            let watch_name = ts.name.clone();
            let watch_handle = handle.clone();
            let watch_notify = Arc::clone(&notify_liveness);
            watchers.push(tokio::spawn(async move {
                watch_instance(watch_name, watch_handle, watch_notify).await;
            }));

            info!(tailscale = %ts.name, control_url = %control_url, "Started Tailscale instance");
            instances.insert(
                ts.name.clone(),
                InstanceEntry {
                    control_url,
                    ephemeral: ts.ephemeral,
                    accept_routes: ts.accept_routes,
                    detour: ts.detour.clone(),
                    exit_node: ts.exit_node.clone(),
                    advertise_exit_node: ts.advertise_exit_node,
                    advertise_routes: ts
                        .advertise_routes
                        .iter()
                        .map(ToString::to_string)
                        .collect(),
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

    /// Snapshot live status, readiness, and pending `AuthURL` for every running instance.
    pub fn snapshots(&self) -> Vec<TailscaleStatusSnapshot> {
        let mut names: Vec<&String> = self.instances.keys().collect();
        names.sort();
        names
            .into_iter()
            .filter_map(|name| {
                let entry = self.instances.get(name)?;
                let peers = entry
                    .handle
                    .peer_summaries()
                    .into_iter()
                    .map(|p| TailscalePeerStatus {
                        id: p.id,
                        name: p.name,
                        online: p.online,
                        addresses: p.addresses.into_iter().map(|n| n.to_string()).collect(),
                        allowed_ips: p.allowed_ips.into_iter().map(|n| n.to_string()).collect(),
                        route: p.route.map(|r| match r {
                            PeerRoute::Direct(addr) => format!("direct:{addr}"),
                            PeerRoute::Derp(region) => format!("derp:{region}"),
                        }),
                        direct_rtt_ms: p.direct_rtt.map(|d| d.as_millis() as u64),
                    })
                    .collect();
                Some(TailscaleStatusSnapshot {
                    name: name.clone(),
                    control_url: entry.control_url.clone(),
                    ephemeral: entry.ephemeral,
                    accept_routes: entry.accept_routes,
                    detour: entry.detour.clone(),
                    exit_node: entry.exit_node.clone(),
                    exit_node_active: entry.handle.exit_node_active(),
                    advertise_exit_node: entry.advertise_exit_node,
                    advertise_routes: entry.advertise_routes.clone(),
                    ready: entry.handle.is_ready(),
                    auth_url: entry.handle.auth_url(),
                    self_ips: entry.handle.self_ips(),
                    observed_endpoints: entry.handle.observed_endpoints(),
                    peers,
                })
            })
            .collect()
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
