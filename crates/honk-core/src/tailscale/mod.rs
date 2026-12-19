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
use honk_group::group::ScoreOutcome;
use honk_tailscale::control::ControlConfig;
use honk_tailscale::disco::PeerRoute;
use honk_tailscale::engine::{
    ExitNodeUpdateError, IdentityRotationCallback, TailscaleEngine, TailscaleHandle,
    TailscaleInboundHandler,
};
use honk_tailscale::keys::NodeIdentity;
use honk_tailscale::netstack::{NetstackTcpStream, ShardedNetstack};
use honk_tailscale::transport::{AsyncReadWrite, TailscaleTransport};
use ipnet::IpNet;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use honk_outbound::proxy::ProxyRegistry;
use honk_provider::download_route::{Route, SharedOutbounds};
use honk_provider::state::{StateDb, load_tailscale_identity, save_tailscale_identity};

#[cfg(all(unix, test))]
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
    /// Create a direct transport wired to `honk_transport::util` bypass marking.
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
            return dial_routed(
                outbounds,
                Some(detour),
                &|_| true,
                "tailscale.detour",
                "tailscale transport",
                addr,
                timeout,
            )
            .await;
        }

        let mark = honk_transport::util::bypass_mark();
        let stream = honk_transport::util::connect_marked_addr(addr, Some(mark), timeout).await?;
        let _ = stream.set_nodelay(true);
        Ok(Box::new(stream))
    }

    async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        let ips = honk_transport::bootstrap::resolve(host).await?;
        Ok(ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect())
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
            honk_transport::util::udp_marked_bind(bind_addr).await?,
        ))
    }
}

/// Dial `addr` through `detour`, or through the routing rules when `detour` is `None`.
/// `refuse_tailscale` names Tailscale nodes this dial must not ride: a control/DERP detour cannot
/// depend on any tailnet, and inbound forwarding must not loop back into its own instance.
async fn dial_routed(
    outbounds: &SharedOutbounds,
    detour: Option<&str>,
    refuse_tailscale: &(dyn Fn(&str) -> bool + Sync),
    setting: &str,
    purpose: &str,
    addr: SocketAddr,
    timeout: Duration,
) -> io::Result<Box<dyn AsyncReadWrite>> {
    let host = addr.ip().to_string();
    let port = addr.port();
    let decision = outbounds
        .outbounds()
        .decide(detour, setting, purpose, (&host, port), None, None)
        .await
        .map_err(|err| io::Error::other(err.to_string()))?;
    let (proxy, feedback) = match decision.route {
        Route::Block => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{purpose} to {addr} resolved to block"),
            ));
        }
        Route::Direct { feedback } => (None, feedback),
        Route::Proxy { proxy, feedback } => (Some(proxy), feedback),
    };
    if let Some(node) = proxy.as_ref().map(|proxy| &proxy.target.node)
        && matches!(node.protocol(), honk_config::types::NodeProtocol::Tailscale)
        && refuse_tailscale(&node.name)
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{purpose} to {addr} would loop through tailscale '{}'",
                node.name
            ),
        ));
    }
    let business = honk_provider::download_route::admit(
        feedback.as_ref(),
        &mut None,
        decision.group.as_deref(),
        purpose,
    )
    .map_err(|failed| match failed {
        honk_provider::download_route::Failed::Route(err) => io::Error::other(format!("{err:#}")),
        honk_provider::download_route::Failed::Stage(stage, _) => io::Error::other(stage),
    })?;
    let Some(proxy) = proxy else {
        let mark = honk_transport::util::bypass_mark();
        let stream = honk_transport::util::connect_marked_addr(addr, Some(mark), timeout).await;
        if let Some(business) = business {
            business.finish(match &stream {
                Ok(_) => ScoreOutcome::Success,
                Err(err) if err.kind() == io::ErrorKind::TimedOut => ScoreOutcome::Timeout,
                Err(_) => ScoreOutcome::Other,
            });
        }
        let stream = stream?;
        let _ = stream.set_nodelay(true);
        return Ok(Box::new(stream));
    };
    let tunnel = proxy
        .tunnel(&outbounds.proxy_registry, (&host, port))
        .map_err(|err| io::Error::other(err.to_string()));
    let tunnel = match tunnel {
        Ok(tunnel) => tunnel,
        Err(err) => {
            if let Some(business) = business {
                business.finish(ScoreOutcome::Other);
            }
            return Err(err);
        }
    };
    let stamp = proxy.admit_route_health();
    let dialed = match tokio::time::timeout(timeout, tunnel.dial_with_guard()).await {
        Err(_) => Err(None),
        Ok(result) => result.map_err(Some),
    };
    let report: Result<(), &(dyn std::error::Error + 'static)> = match &dialed {
        Ok(_) => Ok(()),
        Err(Some(err)) => Err(err.as_ref()),
        Err(None) => Err(&DialTimedOut),
    };
    if let Some(business) = business {
        let outcome = match &dialed {
            Ok(_) => ScoreOutcome::Success,
            Err(None) => ScoreOutcome::Timeout,
            Err(Some(err)) => ScoreOutcome::from_error(err),
        };
        business.finish(match report {
            Err(_) if stamp.is_none() && proxy.target.uses_route_evidence() => {
                ScoreOutcome::Rejected
            }
            Err(cause) if proxy.target.uses_route_evidence() => {
                proxy.target.score_failure(outcome, cause)
            }
            _ => outcome,
        });
    }
    proxy.report_route_outcome(stamp, report);
    match dialed {
        Ok((stream, guard)) => Ok(Box::new(DetourStream {
            inner: Mutex::new(stream),
            _guard: guard,
        })),
        Err(None) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("{purpose} dial timed out"),
        )),
        Err(Some(err)) => Err(io::Error::other(err.to_string())),
    }
}

#[derive(Debug, thiserror::Error)]
#[error("dial timed out")]
struct DialTimedOut;

const MAX_INBOUND_UDP_NAT: usize = 512;
const INBOUND_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const INBOUND_TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

type NatKey = (SocketAddr, SocketAddr);

struct NatEntry {
    sock: Arc<tokio::net::UdpSocket>,
    generation: u64,
    last_active: Arc<Mutex<tokio::time::Instant>>,
    reader: tokio::task::AbortHandle,
}

/// Forwards peers' subnet-router / exit-node flows like sing-box's Tailscale endpoint: through
/// honk's routing rules rather than straight out with the bypass mark.
struct CoreInboundForwarder {
    instance: String,
    advertise_exit_node: bool,
    advertise_routes: Vec<IpNet>,
    native_api_forward: Option<SocketAddr>,
    outbounds: Option<SharedOutbounds>,
    udp_nat: Arc<Mutex<HashMap<NatKey, NatEntry>>>,
    next_generation: std::sync::atomic::AtomicU64,
}

/// Destinations a peer must never reach through this node, whatever it advertises: the
/// host's loopback, honk's internal link and addresses that are not unicast destinations.
fn is_forbidden_forward_target(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
                || v6.to_ipv4_mapped().is_some()
                || HONK_INTERNAL_V6.contains(&v6)
        }
    }
}

const HONK_INTERNAL_V6: ipnet::Ipv6Net =
    match ipnet::Ipv6Net::new(Ipv6Addr::new(0xfd00, 0x686f, 0x6e6b, 0, 0, 0, 0, 0), 64) {
        Ok(net) => net,
        Err(_) => panic!("valid prefix"),
    };

impl CoreInboundForwarder {
    fn new(
        instance: String,
        advertise_exit_node: bool,
        advertise_routes: Vec<IpNet>,
        outbounds: Option<SharedOutbounds>,
    ) -> Self {
        Self {
            instance,
            advertise_exit_node,
            advertise_routes,
            native_api_forward: None,
            outbounds,
            udp_nat: Arc::new(Mutex::new(HashMap::new())),
            next_generation: std::sync::atomic::AtomicU64::new(0),
        }
    }

    fn with_native_api_forward(mut self, target: Option<SocketAddr>) -> Self {
        self.native_api_forward = target;
        self
    }

    fn is_permitted(&self, dst_ip: IpAddr) -> bool {
        !is_forbidden_forward_target(dst_ip)
            && (self.advertise_exit_node
                || self
                    .advertise_routes
                    .iter()
                    .any(|net| net.contains(&dst_ip)))
    }

    /// UDP follows the routing rules too; only a `direct` decision is forwarded because this
    /// path has no proxied-UDP relay.
    async fn udp_route_is_direct(&self, src: SocketAddr, dst: SocketAddr) -> bool {
        let Some(outbounds) = &self.outbounds else {
            return false;
        };
        let info = honk_router::ConnectionInfo {
            domain: None,
            dst_ip: dst.ip(),
            dst_port: dst.port(),
            src_ip: src.ip(),
            src_port: src.port(),
            protocol: "udp",
            process_name: None,
            mac: None,
            dscp: None,
            clash_mode: crate::mode::published_mode_id(),
            inbound: None,
            inbound_type: None,
            auth_user: None,
            ..Default::default()
        };
        let router = outbounds.router.read().await;
        let (action, _) = router.route_action(&info);
        action.outbound == Config::BUILTIN_DIRECT_NODE
    }
}

#[async_trait::async_trait]
impl TailscaleInboundHandler for CoreInboundForwarder {
    async fn handle_tcp(&self, src: SocketAddr, dst: SocketAddr, stream: NetstackTcpStream) {
        if let Some(target) = self.native_api_forward
            && dst.port() == target.port()
            && honk_config::experimental::is_tailscale_ip(dst.ip())
        {
            match tokio::time::timeout(
                INBOUND_TCP_CONNECT_TIMEOUT,
                tokio::net::TcpStream::connect(target),
            )
            .await
            {
                Ok(Ok(upstream)) => {
                    if let Err(err) = crate::relay::relay_tcp(stream, upstream, src, dst).await {
                        debug!(
                            tailscale = %self.instance,
                            %src,
                            %dst,
                            error = %err,
                            "inbound Tailscale native API TCP relay ended"
                        );
                    }
                }
                Ok(Err(err)) => {
                    debug!(
                        tailscale = %self.instance,
                        %src,
                        %dst,
                        %target,
                        error = %err,
                        "inbound Tailscale native API connect failed"
                    );
                }
                Err(_) => {
                    debug!(
                        tailscale = %self.instance,
                        %src,
                        %dst,
                        %target,
                        "inbound Tailscale native API connect timed out"
                    );
                }
            }
            return;
        }
        if !self.is_permitted(dst.ip()) {
            debug!(tailscale = %self.instance, %src, %dst, "rejected unauthorized inbound Tailscale TCP target");
            return;
        }
        let Some(outbounds) = &self.outbounds else {
            debug!(tailscale = %self.instance, %src, %dst, "inbound Tailscale TCP dropped: routing unavailable");
            return;
        };
        let upstream = match dial_routed(
            outbounds,
            None,
            &|name| name == self.instance.as_str(),
            "tailscale.inbound",
            "tailscale inbound",
            dst,
            INBOUND_TCP_CONNECT_TIMEOUT,
        )
        .await
        {
            Ok(upstream) => upstream,
            Err(err) => {
                debug!(tailscale = %self.instance, %src, %dst, error = %err, "inbound Tailscale TCP dial failed");
                return;
            }
        };
        if let Err(err) = crate::relay::relay_tcp(stream, upstream, src, dst).await {
            debug!(tailscale = %self.instance, %src, %dst, error = %err, "inbound Tailscale TCP relay ended");
        }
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
        let existing = self.udp_nat.lock().get(&key).map(|e| {
            *e.last_active.lock() = tokio::time::Instant::now();
            e.sock.clone()
        });
        let sock = match existing {
            Some(sock) => sock,
            None => {
                if !self.udp_route_is_direct(src, dst).await {
                    debug!(tailscale = %self.instance, %src, %dst, "inbound Tailscale UDP dropped: route is not direct");
                    return;
                }
                let bind_addr = if dst.is_ipv6() {
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
                } else {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
                };
                let Ok(bound) = honk_transport::util::udp_marked_bind(bind_addr).await else {
                    return;
                };
                self.insert_nat(key, Arc::new(bound), netstack)
            }
        };
        let _ = sock.send_to(&payload, dst).await;
    }

    fn shutdown(&self) {
        for (_, entry) in self.udp_nat.lock().drain() {
            entry.reader.abort();
        }
    }
}

impl CoreInboundForwarder {
    fn insert_nat(
        &self,
        key: NatKey,
        sock: Arc<tokio::net::UdpSocket>,
        netstack: Arc<ShardedNetstack>,
    ) -> Arc<tokio::net::UdpSocket> {
        let (src, dst) = key;
        let mut guard = self.udp_nat.lock();
        if let Some(prev) = guard.get(&key) {
            return prev.sock.clone();
        }
        if guard.len() >= MAX_INBOUND_UDP_NAT
            && let Some(oldest) = guard
                .iter()
                .min_by_key(|(_, e)| *e.last_active.lock())
                .map(|(k, _)| *k)
            && let Some(evicted) = guard.remove(&oldest)
        {
            evicted.reader.abort();
        }
        let generation = self
            .next_generation
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let last_active = Arc::new(Mutex::new(tokio::time::Instant::now()));
        let nat_map = Arc::clone(&self.udp_nat);
        let reader_sock = Arc::clone(&sock);
        let reader_active = Arc::clone(&last_active);
        let reader = tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            loop {
                let deadline = *reader_active.lock() + INBOUND_UDP_IDLE_TIMEOUT;
                match tokio::time::timeout_at(deadline, reader_sock.recv_from(&mut buf)).await {
                    Ok(Ok((n, from))) => {
                        // A marked unconnected socket also hears other senders; only the target replies.
                        if from != dst {
                            continue;
                        }
                        *reader_active.lock() = tokio::time::Instant::now();
                        if netstack.send_udp_packet(dst, src, &buf[..n]).is_err() {
                            break;
                        }
                    }
                    Ok(Err(_)) => break,
                    Err(_)
                        if *reader_active.lock() + INBOUND_UDP_IDLE_TIMEOUT
                            > tokio::time::Instant::now() => {}
                    Err(_) => break,
                }
            }
            let mut map = nat_map.lock();
            if map.get(&key).is_some_and(|e| e.generation == generation) {
                map.remove(&key);
            }
        })
        .abort_handle();
        guard.insert(
            key,
            NatEntry {
                sock: sock.clone(),
                generation,
                last_active,
                reader,
            },
        );
        sock
    }
}

/// Runtime peer summary included in [`TailscaleStatusSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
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
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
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
    pub advertise_tags: Vec<String>,
    pub ready: bool,
    pub auth_url: Option<String>,
    pub self_ips: Vec<IpAddr>,
    pub observed_endpoints: Vec<SocketAddr>,
    pub peers: Vec<TailscalePeerStatus>,
}

/// Typed runtime mutation error returned by [`TailscaleManager`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TailscaleControlError {
    NotFound(String),
    InvalidInput(String),
    Conflict(String),
    Unavailable(String),
}

impl std::fmt::Display for TailscaleControlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(msg)
            | Self::InvalidInput(msg)
            | Self::Conflict(msg)
            | Self::Unavailable(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for TailscaleControlError {}

struct InstanceEntry {
    control_url: String,
    ephemeral: bool,
    accept_routes: bool,
    detour: Option<String>,
    advertise_exit_node: bool,
    advertise_routes: Vec<String>,
    advertise_tags: Vec<String>,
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
        state: Option<Arc<StateDb>>,
        notify_liveness: LivenessCallback,
    ) -> anyhow::Result<Arc<Self>> {
        Self::start_all_with_outbounds(config, state, None, notify_liveness).await
    }

    /// Start all configured Tailscale instances with optional [`SharedOutbounds`] for `detour` dialing.
    pub(crate) async fn start_all_with_outbounds(
        config: &Config,
        state: Option<Arc<StateDb>>,
        outbounds: Option<SharedOutbounds>,
        notify_liveness: LivenessCallback,
    ) -> anyhow::Result<Arc<Self>> {
        let factory_outbounds = outbounds.clone();
        Self::start_all_with_transport(
            config,
            state,
            outbounds,
            notify_liveness,
            Arc::new(move |ts| match &factory_outbounds {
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
    pub async fn start_all_with_transport(
        config: &Config,
        state: Option<Arc<StateDb>>,
        outbounds: Option<SharedOutbounds>,
        notify_liveness: LivenessCallback,
        transport_factory: TransportFactory,
    ) -> anyhow::Result<Arc<Self>> {
        let tailscales: Vec<_> = config.tailscales().collect();
        let mut instances = HashMap::with_capacity(tailscales.len());
        let mut watchers = Vec::with_capacity(tailscales.len());

        // Load every identity before starting any engine, so a failure leaves none running.
        let identities = tailscales
            .iter()
            .map(|ts| load_or_create_identity(ts, state.as_deref()))
            .collect::<anyhow::Result<Vec<_>>>()?;
        for (ts, identity) in tailscales.into_iter().zip(identities) {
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
                advertise_tags: ts.advertise_tags.clone(),
                client_version: Some(env!("HONK_VERSION").to_owned()),
            };
            let transport = transport_factory(ts);
            let native_api_forward = (config.experimental.native_api.enabled
                && config.experimental.native_api.allow_tailscale)
                .then(|| {
                    config
                        .experimental
                        .native_api
                        .listen
                        .parse::<SocketAddr>()
                        .ok()
                        .filter(|addr| addr.port() != 0)
                        .map(|addr| {
                            let ip = if addr.ip().is_unspecified() {
                                if addr.is_ipv6() {
                                    IpAddr::V6(Ipv6Addr::LOCALHOST)
                                } else {
                                    IpAddr::V4(Ipv4Addr::LOCALHOST)
                                }
                            } else {
                                addr.ip()
                            };
                            SocketAddr::new(ip, addr.port())
                        })
                })
                .flatten();
            let inbound_handler: Option<Arc<dyn TailscaleInboundHandler>> = (ts
                .advertise_exit_node
                || !ts.advertise_routes.is_empty()
                || native_api_forward.is_some())
            .then(|| {
                Arc::new(
                    CoreInboundForwarder::new(
                        ts.name.clone(),
                        ts.advertise_exit_node,
                        ts.advertise_routes.clone(),
                        outbounds.clone(),
                    )
                    .with_native_api_forward(native_api_forward),
                ) as Arc<dyn TailscaleInboundHandler>
            });
            let identity_cb: Option<IdentityRotationCallback> = (!ts.ephemeral)
                .then(|| {
                    state.as_ref().map(|db| {
                        let db = Arc::clone(db);
                        let instance_name = ts.name.clone();
                        Arc::new(move |next: &NodeIdentity| match next.to_json_bytes() {
                            Ok(encoded) => {
                                if let Err(err) =
                                    save_tailscale_identity(&db, &instance_name, &encoded)
                                {
                                    warn!(
                                        tailscale = %instance_name,
                                        error = %err,
                                        "Failed to persist rotated Tailscale NodeIdentity"
                                    );
                                }
                            }
                            Err(err) => {
                                warn!(
                                    tailscale = %instance_name,
                                    error = %err,
                                    "Failed to serialize rotated Tailscale NodeIdentity"
                                );
                            }
                        }) as IdentityRotationCallback
                    })
                })
                .flatten();
            let engine_opts = honk_tailscale::engine::EngineOptions {
                accept_routes: ctrl_cfg.accept_routes,
                exit_node: ctrl_cfg.exit_node.clone(),
                advertise_exit_node: ctrl_cfg.advertise_exit_node,
                advertise_routes: ctrl_cfg.advertise_routes.clone(),
                inbound_handler,
                relay_server_port: ts.relay_server_port,
                taildrop_dir: ts.taildrop_dir.as_ref().map(std::path::PathBuf::from),
                ssh: ts.ssh,
                system_interface: ts.system_interface,
                system_interface_name: ts.system_interface_name.clone(),
            };
            let (engine, handle) = TailscaleEngine::start_with_options(
                ctrl_cfg,
                identity.clone(),
                transport,
                engine_opts,
                identity_cb,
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
                    advertise_exit_node: ts.advertise_exit_node,
                    advertise_routes: ts
                        .advertise_routes
                        .iter()
                        .map(ToString::to_string)
                        .collect(),
                    advertise_tags: ts.advertise_tags.clone(),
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

    /// Snapshot live status for one named instance.
    pub fn snapshot(&self, name: &str) -> Option<TailscaleStatusSnapshot> {
        self.instances
            .get(name)
            .map(|entry| snapshot_entry(name, entry))
    }

    /// Update an instance's active `exit_node` selector at runtime and return the updated snapshot.
    pub fn set_exit_node(
        &self,
        name: &str,
        exit_node: Option<String>,
    ) -> Result<TailscaleStatusSnapshot, TailscaleControlError> {
        let entry = self.instances.get(name).ok_or_else(|| {
            TailscaleControlError::NotFound(format!("unknown tailscale instance '{name}'"))
        })?;
        entry
            .handle
            .set_exit_node(exit_node)
            .map_err(|err| match err {
                ExitNodeUpdateError::InvalidSelector(msg) => {
                    TailscaleControlError::InvalidInput(msg)
                }
                ExitNodeUpdateError::PeerNotAvailable(sel) => TailscaleControlError::InvalidInput(
                    format!("exit_node '{sel}' matches no unique peer advertising a default route"),
                ),
                ExitNodeUpdateError::Conflict(msg) => {
                    TailscaleControlError::Conflict(msg.to_owned())
                }
            })?;
        Ok(snapshot_entry(name, entry))
    }

    /// Request immediate NodeKey rotation and control-plane re-registration on one instance.
    pub async fn trigger_reauth(&self, name: &str) -> Result<(), TailscaleControlError> {
        let handle = self.get(name).ok_or_else(|| {
            TailscaleControlError::NotFound(format!("unknown tailscale instance '{name}'"))
        })?;
        handle
            .trigger_reauth()
            .await
            .map_err(|err| TailscaleControlError::Unavailable(err.to_string()))
    }

    /// Snapshot live status, readiness, and pending `AuthURL` for every running instance.
    pub fn snapshots(&self) -> Vec<TailscaleStatusSnapshot> {
        let mut names: Vec<&String> = self.instances.keys().collect();
        names.sort();
        names
            .into_iter()
            .filter_map(|name| self.snapshot(name))
            .collect()
    }

    /// Snapshot the loaded/generated [`NodeIdentity`] for `name`.
    #[cfg(test)]
    pub fn identity(&self, name: &str) -> Option<&NodeIdentity> {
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

fn snapshot_entry(name: &str, entry: &InstanceEntry) -> TailscaleStatusSnapshot {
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
    TailscaleStatusSnapshot {
        name: name.to_owned(),
        control_url: entry.control_url.clone(),
        ephemeral: entry.ephemeral,
        accept_routes: entry.accept_routes,
        detour: entry.detour.clone(),
        exit_node: entry.handle.exit_node(),
        exit_node_active: entry.handle.exit_node_active(),
        advertise_exit_node: entry.advertise_exit_node,
        advertise_routes: entry.advertise_routes.clone(),
        advertise_tags: entry.advertise_tags.clone(),
        ready: entry.handle.is_ready(),
        auth_url: entry.handle.auth_url(),
        self_ips: entry.handle.self_ips(),
        observed_endpoints: entry.handle.observed_endpoints(),
        peers,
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
