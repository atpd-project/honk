//! Tailscale runtime engine orchestrating TS2021 control, DERP, Disco, `gotatun`, and `ShardedNetstack`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::anyhow;
use bytes::Bytes;
use ipnet::IpNet;
use parking_lot::{Mutex, RwLock};
use ring::rand::{SecureRandom as _, SystemRandom};
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinHandle;

use crate::control::{
    AuthEvent, ControlCommand, ControlConfig, ControlEvent, ControlSession, DnsMapConfig,
    MapSnapshot, PeerInfo,
};
use crate::derp::DerpPool;
use crate::disco::{
    DiscoMessage, PathSelector, PeerRoute, UdpProbeSockets, disco_sender, is_disco_packet,
    open_disco_message, seal_disco_message, stun,
};
use crate::filter::{PROTO_TCP, PROTO_UDP, PacketFilter};
use crate::keys::NodeIdentity;
use crate::netstack::wire::{DecodedPacket, TCP_ACK, TCP_SYN, parse_ip_packet};
use crate::netstack::{
    InboundUdpPacket, L3PacketSink, NetstackError, NetstackTcpStream, NetstackUdpSocket,
    ShardedNetstack,
};
use crate::transport::{AsyncReadWrite, TailscaleTransport};
use crate::wg::{UdpAdmission, WgInboundAction, WgRouter, extract_l3_src_dst, is_handshake_retry};

#[cfg(test)]
#[path = "engine_tests.rs"]
mod engine_tests;

pub const TAILSCALE_MTU: u16 = 1280;
const DISCO_PROBE_INTERVAL: Duration = Duration::from_secs(10);
const PROBE_EXPIRY: Duration = Duration::from_secs(10);
/// A mapping not re-confirmed by several STUN rounds (NAT rebinding, network change) is stale.
const OBSERVED_ENDPOINT_TTL: Duration = Duration::from_secs(60);
const MAX_OBSERVED_ENDPOINTS: usize = 16;

/// Runtime path status summary for a single tailnet peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerPathSummary {
    pub id: u64,
    pub name: String,
    pub online: bool,
    pub addresses: Vec<IpNet>,
    pub allowed_ips: Vec<IpNet>,
    pub route: Option<PeerRoute>,
    pub direct_rtt: Option<Duration>,
}

/// Callback invoked for accepted inbound tailnet TCP streams and UDP datagrams
/// when `advertise_exit_node` or `advertise_routes` is configured.
#[async_trait::async_trait]
pub trait TailscaleInboundHandler: Send + Sync + 'static {
    async fn handle_tcp(&self, src: SocketAddr, dst: SocketAddr, stream: NetstackTcpStream);
    async fn handle_udp(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
        payload: Bytes,
        netstack: Arc<ShardedNetstack>,
    );
    /// Release forwarding state that outlives single calls (e.g. UDP NAT readers).
    fn shutdown(&self) {}
}

/// Optional callback invoked when the control plane rotates this node's NodeKey.
pub type IdentityRotationCallback = Arc<dyn Fn(&NodeIdentity) + Send + Sync>;

/// Error returned when mutating [`TailscaleHandle::set_exit_node`] at runtime fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExitNodeUpdateError {
    /// Selector is empty or longer than 255 bytes.
    InvalidSelector(String),
    /// Conflicting node configuration (for example `advertise_exit_node` is active).
    Conflict(&'static str),
    /// Selector matched no peer advertising a default route or matched several peers.
    PeerNotAvailable(String),
}

impl std::fmt::Display for ExitNodeUpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidSelector(msg) => f.write_str(msg),
            Self::Conflict(msg) => f.write_str(msg),
            Self::PeerNotAvailable(sel) => write!(
                f,
                "exit_node '{sel}' matches no unique peer advertising a default route"
            ),
        }
    }
}

impl std::error::Error for ExitNodeUpdateError {}

/// Optional engine tuning / routing flags passed to [`TailscaleEngine`].
#[derive(Clone, Default)]
pub struct EngineOptions {
    pub accept_routes: bool,
    pub exit_node: Option<String>,
    pub advertise_exit_node: bool,
    pub advertise_routes: Vec<IpNet>,
    pub inbound_handler: Option<Arc<dyn TailscaleInboundHandler>>,
    pub relay_server_port: Option<u16>,
    pub taildrop_dir: Option<PathBuf>,
    pub ssh: bool,
    pub system_interface: bool,
    pub system_interface_name: Option<String>,
}

/// DNS answer materialized from the control-plane MagicDNS table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MagicDnsAnswer {
    Records {
        ips: Vec<IpAddr>,
        ptr_names: Vec<String>,
    },
    NxDomain,
    NoData,
    Unready,
}

const MAX_INBOUND_TCP_CONNS: usize = 1024;

#[derive(Default)]
struct RuntimeView {
    ready: bool,
    exit_node_active: bool,
    auth_url: Option<String>,
    self_addresses: Vec<IpNet>,
    dns: Option<DnsMapConfig>,
    peers: Vec<PeerInfo>,
    peers_by_ip: Vec<(IpAddr, String)>,
    packet_filter: PacketFilter,
}

#[derive(Clone, Copy)]
struct PeerDiscoEntry {
    disco_key: [u8; 32],
    home_derp: Option<u16>,
}

#[derive(Clone, Copy)]
struct PendingPing {
    peer_key: [u8; 32],
    probe_addr: SocketAddr,
    sent_at: Instant,
}

struct EngineInner {
    identity: RwLock<NodeIdentity>,
    accept_routes: bool,
    exit_node: RwLock<Option<String>>,
    advertise_exit_node: bool,
    advertise_routes: Vec<IpNet>,
    inbound_handler: Option<Arc<dyn TailscaleInboundHandler>>,
    taildrop_dir: Option<PathBuf>,
    ssh: bool,
    system_interface: bool,
    system_interface_name: Option<String>,
    wg: Arc<WgRouter>,
    netstack: Arc<ShardedNetstack>,
    derp: Arc<DerpPool>,
    paths: Mutex<PathSelector>,
    peer_disco: RwLock<HashMap<[u8; 32], PeerDiscoEntry>>,
    disco_to_node: RwLock<HashMap<[u8; 32], [u8; 32]>>,
    pending_pings: Mutex<HashMap<[u8; 12], PendingPing>>,
    pending_stuns: Mutex<HashMap<[u8; 12], Instant>>,
    local_udp_addrs: RwLock<Vec<SocketAddr>>,
    /// STUN-mapped endpoints with the time they were last confirmed.
    observed_endpoints: RwLock<Vec<(SocketAddr, Instant)>>,
    endpoints_tx: watch::Sender<Vec<SocketAddr>>,
    endpoints_rx: watch::Receiver<Vec<SocketAddr>>,
    probe_notify: Notify,
    view: RwLock<RuntimeView>,
    last_raw_snapshot: RwLock<Option<MapSnapshot>>,
    ctrl_cmd_tx: Option<mpsc::Sender<ControlCommand>>,
    on_identity_rotated: Option<IdentityRotationCallback>,
    ready_tx: watch::Sender<bool>,
    shutdown_tx: watch::Sender<bool>,
}

struct WgPacketSink {
    wg: Arc<WgRouter>,
    out_tx: mpsc::UnboundedSender<([u8; 32], Bytes)>,
}

impl L3PacketSink for WgPacketSink {
    fn send_packets(&self, pkts: &[Bytes]) -> Result<(), NetstackError> {
        for item in self.wg.encapsulate_batch(pkts) {
            let _ = self.out_tx.send(item);
        }
        Ok(())
    }
}

/// Clonable handle exposing readiness, MagicDNS, and fail-closed TCP/UDP dialers.
#[derive(Clone)]
pub struct TailscaleHandle {
    inner: Arc<EngineInner>,
    ready_rx: watch::Receiver<bool>,
}

impl TailscaleHandle {
    /// True once `SelfNode` and `MapSnapshot` have installed self IPs and peer state.
    pub fn is_ready(&self) -> bool {
        self.inner.view.read().ready
    }

    /// Pending interactive authentication URL, if control requires browser login.
    pub fn auth_url(&self) -> Option<String> {
        self.inner.view.read().auth_url.clone()
    }

    /// Tailnet IPv4/IPv6 addresses assigned to this node.
    pub fn self_ips(&self) -> Vec<IpAddr> {
        self.inner
            .view
            .read()
            .self_addresses
            .iter()
            .map(IpNet::addr)
            .collect()
    }

    /// Resolve a DNS query (`qtype` 1=A, 28=AAAA, 12=PTR) via MagicDNS without host network I/O.
    pub fn resolve_magic_dns(&self, qname: &str, qtype: u16) -> Option<MagicDnsAnswer> {
        let view = self.inner.view.read();
        if !view.ready {
            return Some(MagicDnsAnswer::Unready);
        }
        let norm = qname.trim_end_matches('.').to_ascii_lowercase();
        if qtype == 12 {
            if let Some(ip) = parse_ptr_name(&norm)
                && let Some((_, fqdn)) = view.peers_by_ip.iter().find(|(p_ip, _)| *p_ip == ip)
            {
                return Some(MagicDnsAnswer::Records {
                    ips: Vec::new(),
                    ptr_names: vec![fqdn.clone()],
                });
            }
            return None;
        }

        let dns = view.dns.as_ref()?;
        let mut matched_ips = dns.hosts.get(&norm).cloned();
        if matched_ips.is_none() && !norm.contains('.') {
            if let Some(suffix) = &dns.magic_dns_suffix {
                let candidate = format!(
                    "{norm}.{}",
                    suffix.trim_end_matches('.').to_ascii_lowercase()
                );
                matched_ips = dns.hosts.get(&candidate).cloned();
            }
            if matched_ips.is_none() {
                for domain in &dns.domains {
                    let candidate = format!(
                        "{norm}.{}",
                        domain.trim_end_matches('.').to_ascii_lowercase()
                    );
                    if let Some(found) = dns.hosts.get(&candidate) {
                        matched_ips = Some(found.clone());
                        break;
                    }
                }
            }
        }

        if let Some(ips) = matched_ips {
            let filtered: Vec<IpAddr> = ips
                .into_iter()
                .filter(|ip| match qtype {
                    1 => ip.is_ipv4(),
                    28 => ip.is_ipv6(),
                    _ => false,
                })
                .collect();
            if filtered.is_empty() {
                Some(MagicDnsAnswer::NoData)
            } else {
                Some(MagicDnsAnswer::Records {
                    ips: filtered,
                    ptr_names: Vec::new(),
                })
            }
        } else if is_tailnet_name(&norm, dns) {
            Some(MagicDnsAnswer::NxDomain)
        } else {
            None
        }
    }

    /// Dial a TCP endpoint over the tailnet, failing closed unless `is_ready()` and a peer route matches.
    pub async fn dial_tcp(
        &self,
        target: SocketAddr,
        timeout: Duration,
    ) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
        let src_ip = self.pick_src_ip_for_target(target)?;
        let stream = self
            .inner
            .netstack
            .dial_tcp(src_ip, target, timeout)
            .await?;
        Ok(Box::new(stream))
    }

    /// Open a direct-framed tailnet UDP socket, failing closed unless `is_ready()` and a peer route matches.
    pub async fn open_udp(&self, target: SocketAddr) -> anyhow::Result<NetstackUdpSocket> {
        let src_ip = self.pick_src_ip_for_target(target)?;
        Ok(self.inner.netstack.open_udp(src_ip, target)?)
    }

    /// Watch channel notified whenever readiness flips.
    pub fn readiness_watcher(&self) -> watch::Receiver<bool> {
        self.ready_rx.clone()
    }

    /// Direct access to the underlying `WgRouter` for inspection/testing.
    pub fn wg_router(&self) -> &Arc<WgRouter> {
        &self.inner.wg
    }

    /// Return STUN-observed public endpoints discovered by this instance.
    pub fn observed_endpoints(&self) -> Vec<SocketAddr> {
        self.inner
            .observed_endpoints
            .read()
            .iter()
            .map(|(addr, _)| *addr)
            .collect()
    }

    /// Configured Exit Node selector, if any.
    pub fn exit_node(&self) -> Option<String> {
        self.inner.exit_node.read().clone()
    }

    /// True if no Exit Node is configured, or if the selected Exit Node is online with a default route.
    pub fn exit_node_active(&self) -> bool {
        self.inner.view.read().exit_node_active
    }

    /// Update the active Exit Node selector at runtime and re-apply peer allowed IPs atomically.
    pub fn set_exit_node(&self, selector: Option<String>) -> Result<(), ExitNodeUpdateError> {
        let normalized = match selector {
            None => None,
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() || trimmed.len() > 255 {
                    return Err(ExitNodeUpdateError::InvalidSelector(
                        "exit_node selector must be non-empty and at most 255 bytes".into(),
                    ));
                }
                if trimmed.contains('\n') || trimmed.contains('\r') {
                    return Err(ExitNodeUpdateError::InvalidSelector(
                        "exit_node selector contains invalid characters".into(),
                    ));
                }
                Some(trimmed.to_owned())
            }
        };
        if normalized.is_some() && self.inner.advertise_exit_node {
            return Err(ExitNodeUpdateError::Conflict(
                "cannot select an exit_node while advertise_exit_node is enabled",
            ));
        }

        let raw_snap = self.inner.last_raw_snapshot.read().clone();
        if let (Some(sel), Some(snap)) = (normalized.as_deref(), raw_snap.as_ref())
            && resolve_exit_peer(&snap.peers, sel).is_none()
        {
            return Err(ExitNodeUpdateError::PeerNotAvailable(sel.to_owned()));
        }

        *self.inner.exit_node.write() = normalized;
        if let Some(snap) = raw_snap {
            reapply_raw_snapshot(&self.inner, snap);
        }
        Ok(())
    }

    /// Trigger immediate NodeKey rotation and control-plane re-registration on live engines.
    pub async fn trigger_reauth(&self) -> anyhow::Result<()> {
        let Some(tx) = &self.inner.ctrl_cmd_tx else {
            anyhow::bail!("live control session is unavailable for this engine");
        };
        tx.send(ControlCommand::Reauth)
            .await
            .map_err(|_| anyhow!("control session stopped"))
    }

    /// Return a point-in-time summary of peers and their active DERP/direct paths.
    pub fn peer_summaries(&self) -> Vec<PeerPathSummary> {
        let peers = self.inner.view.read().peers.clone();
        let now = Instant::now();
        let paths = self.inner.paths.lock();
        peers
            .into_iter()
            .map(|peer| {
                let route = paths.select_route(&peer.node_key, now);
                let direct_rtt = paths.direct_rtt(&peer.node_key);
                PeerPathSummary {
                    id: peer.id,
                    name: peer.name,
                    online: peer.online,
                    addresses: peer.addresses,
                    allowed_ips: peer.allowed_ips,
                    route,
                    direct_rtt,
                }
            })
            .collect()
    }

    /// Whether `system_interface` (OS TUN) mode is enabled for this instance.
    pub fn is_system_interface_enabled(&self) -> bool {
        self.inner.system_interface
    }

    /// Configured OS TUN interface name when `system_interface` is enabled (defaults to `"tailscale0"`).
    pub fn system_interface_name(&self) -> Option<&str> {
        if !self.inner.system_interface {
            return None;
        }
        Some(
            self.inner
                .system_interface_name
                .as_deref()
                .unwrap_or("tailscale0"),
        )
    }

    /// Signal background workers to stop and close the netstack + DERP pool.
    pub async fn shutdown(&self) {
        let _ = self.inner.shutdown_tx.send(true);
        {
            let mut view = self.inner.view.write();
            view.ready = false;
        }
        let _ = self.inner.ready_tx.send(false);
        if let Some(handler) = &self.inner.inbound_handler {
            handler.shutdown();
        }
        self.inner.derp.shutdown().await;
        self.inner.netstack.shutdown().await;
    }

    fn pick_src_ip_for_target(&self, target: SocketAddr) -> anyhow::Result<IpAddr> {
        let ipv6 = target.is_ipv6();
        let src_ip = {
            let view = self.inner.view.read();
            if !view.ready {
                return Err(anyhow!(
                    "tailscale outbound not ready (awaiting control auth/map)"
                ));
            }
            let via_default_route = self
                .inner
                .wg
                .route_for_dst(target.ip())
                .is_none_or(|(_, prefix)| prefix == 0);
            let exit_sel = self.inner.exit_node.read().clone();
            if let Some(sel) = exit_sel
                && !view.exit_node_active
                && via_default_route
            {
                return Err(anyhow!(
                    "configured exit_node '{}' is offline or does not advertise a default route",
                    sel
                ));
            }
            view.self_addresses
                .iter()
                .map(IpNet::addr)
                .find(|ip| ip.is_ipv6() == ipv6)
                .ok_or_else(|| {
                    anyhow!(
                        "tailscale node has no local {} address",
                        if ipv6 { "IPv6" } else { "IPv4" }
                    )
                })?
        };
        if self.inner.wg.peer_for_dst(target.ip()).is_none() {
            return Err(anyhow!(
                "no tailscale peer or active exit_node covers destination {target}"
            ));
        }
        Ok(src_ip)
    }
}

/// Top-level tailnet engine spawning control, DERP, UDP/Disco, WireGuard, and netstack workers.
pub struct TailscaleEngine {
    inner: Arc<EngineInner>,
    ready_rx: watch::Receiver<bool>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl TailscaleEngine {
    /// Start a live `ControlSession`-driven Tailscale engine over `transport`.
    pub fn start(
        config: ControlConfig,
        identity: NodeIdentity,
        transport: Arc<dyn TailscaleTransport>,
    ) -> (Self, TailscaleHandle) {
        Self::start_with_inbound(config, identity, transport, None)
    }

    /// Start a live engine with an optional inbound handler for Exit Node / Subnet Router traffic.
    pub fn start_with_inbound(
        config: ControlConfig,
        identity: NodeIdentity,
        transport: Arc<dyn TailscaleTransport>,
        inbound_handler: Option<Arc<dyn TailscaleInboundHandler>>,
    ) -> (Self, TailscaleHandle) {
        Self::start_with_inbound_and_identity_cb(config, identity, transport, inbound_handler, None)
    }

    /// Start a live engine with an inbound handler and callback invoked upon NodeKey rotation.
    pub fn start_with_inbound_and_identity_cb(
        config: ControlConfig,
        identity: NodeIdentity,
        transport: Arc<dyn TailscaleTransport>,
        inbound_handler: Option<Arc<dyn TailscaleInboundHandler>>,
        on_identity_rotated: Option<IdentityRotationCallback>,
    ) -> (Self, TailscaleHandle) {
        let options = EngineOptions {
            accept_routes: config.accept_routes,
            exit_node: config.exit_node.clone(),
            advertise_exit_node: config.advertise_exit_node,
            advertise_routes: config.advertise_routes.clone(),
            inbound_handler,
            ..Default::default()
        };
        Self::start_with_options(config, identity, transport, options, on_identity_rotated)
    }

    /// Start a live engine with full [`EngineOptions`] (Peer Relay, Taildrop, TailSSH, system_interface).
    pub fn start_with_options(
        config: ControlConfig,
        identity: NodeIdentity,
        transport: Arc<dyn TailscaleTransport>,
        options: EngineOptions,
        on_identity_rotated: Option<IdentityRotationCallback>,
    ) -> (Self, TailscaleHandle) {
        let (event_tx, event_rx) = mpsc::channel(64);
        let (cmd_tx, cmd_rx) = mpsc::channel(16);
        let (engine, handle) = Self::spawn_with_events(
            identity.clone(),
            options,
            transport.clone(),
            event_rx,
            Some(cmd_tx),
            on_identity_rotated,
        );
        let endpoints_rx = engine.inner.endpoints_rx.clone();
        let mut session = ControlSession::new(config, identity, transport)
            .with_endpoints_watcher(endpoints_rx)
            .with_command_rx(cmd_rx);
        let mut shutdown_rx = engine.inner.shutdown_tx.subscribe();
        let ctrl_task = tokio::spawn(async move {
            tokio::select! {
                _ = session.run(event_tx) => {}
                _ = shutdown_rx.changed() => {}
            }
        });
        engine.tasks.lock().push(ctrl_task);
        (engine, handle)
    }

    /// Construct an engine driven by an externally supplied `ControlEvent` channel (for tests).
    pub fn from_manual_snapshot_for_tests(
        identity: NodeIdentity,
        transport: Arc<dyn TailscaleTransport>,
        initial: Option<MapSnapshot>,
    ) -> (Self, TailscaleHandle, mpsc::Sender<ControlEvent>) {
        Self::from_manual_snapshot_for_tests_with_options(
            identity,
            EngineOptions::default(),
            transport,
            initial,
        )
    }

    /// Construct a manual-snapshot engine with explicit `accept_routes` control (for tests).
    pub fn from_manual_snapshot_for_tests_with_accept_routes(
        identity: NodeIdentity,
        accept_routes: bool,
        transport: Arc<dyn TailscaleTransport>,
        initial: Option<MapSnapshot>,
    ) -> (Self, TailscaleHandle, mpsc::Sender<ControlEvent>) {
        Self::from_manual_snapshot_for_tests_with_options(
            identity,
            EngineOptions {
                accept_routes,
                ..Default::default()
            },
            transport,
            initial,
        )
    }

    /// Construct a manual-snapshot engine with full [`EngineOptions`] (for tests).
    pub fn from_manual_snapshot_for_tests_with_options(
        identity: NodeIdentity,
        options: EngineOptions,
        transport: Arc<dyn TailscaleTransport>,
        initial: Option<MapSnapshot>,
    ) -> (Self, TailscaleHandle, mpsc::Sender<ControlEvent>) {
        let (event_tx, event_rx) = mpsc::channel(64);
        let (engine, handle) =
            Self::spawn_with_events(identity, options, transport, event_rx, None, None);
        if let Some(snap) = initial {
            apply_map_snapshot(&engine.inner, snap);
        }
        (engine, handle, event_tx)
    }

    fn spawn_with_events(
        identity: NodeIdentity,
        options: EngineOptions,
        transport: Arc<dyn TailscaleTransport>,
        mut event_rx: mpsc::Receiver<ControlEvent>,
        ctrl_cmd_tx: Option<mpsc::Sender<ControlCommand>>,
        on_identity_rotated: Option<IdentityRotationCallback>,
    ) -> (Self, TailscaleHandle) {
        let wg = Arc::new(WgRouter::new(identity.node.private, TAILSCALE_MTU));
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<([u8; 32], Bytes)>();
        let sink = Arc::new(WgPacketSink {
            wg: wg.clone(),
            out_tx: out_tx.clone(),
        });
        let need_inbound =
            options.inbound_handler.is_some() || options.taildrop_dir.is_some() || options.ssh;
        let (inbound_tcp_tx, mut inbound_tcp_rx, inbound_udp_tx, mut inbound_udp_rx, netstack) =
            if need_inbound {
                let (tcp_tx, tcp_rx) = mpsc::channel(256);
                let (udp_tx, udp_rx) = mpsc::channel(512);
                let ns = ShardedNetstack::new_with_inbound(
                    TAILSCALE_MTU,
                    4,
                    sink,
                    tcp_tx.clone(),
                    udp_tx.clone(),
                );
                (Some(tcp_tx), Some(tcp_rx), Some(udp_tx), Some(udp_rx), ns)
            } else {
                (
                    None,
                    None,
                    None,
                    None,
                    ShardedNetstack::new(TAILSCALE_MTU, 4, sink),
                )
            };
        drop((inbound_tcp_tx, inbound_udp_tx));
        let derp = Arc::new(DerpPool::new(identity.clone(), transport.clone()));
        let (ready_tx, ready_rx) = watch::channel(false);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let (endpoints_tx, endpoints_rx) = watch::channel(Vec::new());

        let relay_port = options.relay_server_port;
        let inner = Arc::new(EngineInner {
            identity: RwLock::new(identity),
            accept_routes: options.accept_routes,
            exit_node: RwLock::new(options.exit_node),
            advertise_exit_node: options.advertise_exit_node,
            advertise_routes: options.advertise_routes,
            inbound_handler: options.inbound_handler,
            taildrop_dir: options.taildrop_dir,
            ssh: options.ssh,
            system_interface: options.system_interface,
            system_interface_name: options.system_interface_name,
            wg,
            netstack,
            derp,
            paths: Mutex::new(PathSelector::new(Duration::from_secs(20))),
            peer_disco: RwLock::new(HashMap::new()),
            disco_to_node: RwLock::new(HashMap::new()),
            pending_pings: Mutex::new(HashMap::new()),
            pending_stuns: Mutex::new(HashMap::new()),
            local_udp_addrs: RwLock::new(Vec::new()),
            observed_endpoints: RwLock::new(Vec::new()),
            endpoints_tx,
            endpoints_rx,
            probe_notify: Notify::new(),
            view: RwLock::new(RuntimeView::default()),
            last_raw_snapshot: RwLock::new(None),
            ctrl_cmd_tx,
            on_identity_rotated,
            ready_tx,
            shutdown_tx,
        });

        let mut tasks = Vec::new();

        if let Some(port) = relay_port {
            let mut relay_shutdown = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                let bind_addr = SocketAddr::from(([0, 0, 0, 0], port));
                match crate::relay::PeerRelayServer::bind(bind_addr).await {
                    Ok(server) => {
                        let _ = relay_shutdown.changed().await;
                        server.shutdown();
                    }
                    Err(err) => {
                        tracing::warn!(%bind_addr, error = %err, "failed to bind Tailscale Peer Relay UDP port");
                    }
                }
            }));
        }

        if let Some(mut tcp_rx) = inbound_tcp_rx.take() {
            let tcp_handler = inner.inbound_handler.clone();
            let taildrop_dir = inner.taildrop_dir.clone();
            let ssh_enabled = inner.ssh;
            let mut tcp_shutdown = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                // Owning the connection tasks here aborts them when the engine stops.
                let mut conns = tokio::task::JoinSet::new();
                loop {
                    tokio::select! {
                        _ = tcp_shutdown.changed() => return,
                        Some(_) = conns.join_next(), if !conns.is_empty() => {}
                        conn = tcp_rx.recv() => match conn {
                            Some(conn) if conns.len() < MAX_INBOUND_TCP_CONNS => {
                                if ssh_enabled && conn.dst.port() == 22 {
                                    conns.spawn(async move {
                                        let local_ssh: SocketAddr = crate::ssh::DEFAULT_LOCAL_SSH_ADDR
                                            .parse()
                                            .expect("static loopback ssh addr");
                                        let _ = crate::ssh::handle_tailssh_stream(
                                            conn.src,
                                            conn.stream,
                                            local_ssh,
                                        )
                                        .await;
                                    });
                                } else if conn.dst.port() == 5252
                                    && let Some(dir) = taildrop_dir.clone()
                                {
                                    conns.spawn(async move {
                                        let _ = crate::taildrop::handle_peerapi_http(
                                            conn.stream,
                                            &dir,
                                        )
                                        .await;
                                    });
                                } else if let Some(h) = tcp_handler.clone() {
                                    conns.spawn(async move {
                                        h.handle_tcp(conn.src, conn.dst, conn.stream).await;
                                    });
                                }
                            }
                            Some(_) => {}
                            None => return,
                        }
                    }
                }
            }));
        }

        if let Some(handler) = inner.inbound_handler.clone()
            && let Some(mut udp_rx) = inbound_udp_rx.take()
        {
            let udp_handler = handler;
            let ns = inner.netstack.clone();
            let mut udp_shutdown = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = udp_shutdown.changed() => return,
                        pkt = udp_rx.recv() => match pkt {
                            // Handled in order: a task per datagram would reorder a flow.
                            Some(InboundUdpPacket { src, dst, payload }) => {
                                udp_handler.handle_udp(src, dst, payload, ns.clone()).await;
                            }
                            None => return,
                        }
                    }
                }
            }));
        }

        // Coordinator task handling ControlEvent updates
        let coord_inner = inner.clone();
        let mut coord_shutdown = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    ev = event_rx.recv() => {
                        match ev {
                            Some(ControlEvent::Auth(AuthEvent::NeedsInteractiveAuth { url })) => {
                                let mut view = coord_inner.view.write();
                                view.auth_url = Some(url);
                                view.ready = false;
                                let _ = coord_inner.ready_tx.send(false);
                            }
                            Some(ControlEvent::Auth(AuthEvent::Authenticated)) => {
                                coord_inner.view.write().auth_url = None;
                            }
                            // Peer sessions outlive the control connection, as in tailscaled.
                            Some(ControlEvent::Auth(AuthEvent::Disconnected(_))) => {}
                            Some(ControlEvent::Auth(AuthEvent::Rejected(_))) => {
                                let mut view = coord_inner.view.write();
                                view.ready = false;
                                let _ = coord_inner.ready_tx.send(false);
                            }
                            Some(ControlEvent::Map(snap)) => {
                                apply_map_snapshot(&coord_inner, snap.clone());
                                coord_inner.derp.update_map(&snap.derp_map).await;
                                coord_inner.probe_notify.notify_one();
                            }
                            Some(ControlEvent::IdentityRotated(next)) => {
                                *coord_inner.identity.write() = next.clone();
                                coord_inner.wg.set_local_key(next.node.private);
                                coord_inner.derp.set_identity(next.clone()).await;
                                if let Some(cb) = &coord_inner.on_identity_rotated {
                                    cb(&next);
                                }
                            }
                            None => return,
                        }
                    }
                    _ = coord_shutdown.changed() => return,
                }
            }
        }));

        // Outbound/inbound DERP, STUN, Disco & IPv4/IPv6 UDP packet pump
        let pump_inner = inner.clone();
        tasks.push(tokio::spawn(async move {
            let udp = UdpProbeSockets::bind(transport.as_ref()).await.ok();
            let v4_sock = udp.as_ref().map(|u| u.v4.clone());
            let v6_sock = udp.and_then(|u| u.v6);
            {
                let mut locals = Vec::new();
                for sock in [v4_sock.as_deref(), v6_sock.as_deref()]
                    .into_iter()
                    .flatten()
                {
                    if let Ok(addr) = sock.local_addr()
                        && !addr.ip().is_unspecified()
                    {
                        locals.push(addr);
                    }
                }
                *pump_inner.local_udp_addrs.write() = locals;
                publish_merged_endpoints(&pump_inner);
            }
            let mut v4_buf = vec![0u8; 4096];
            let mut v6_buf = vec![0u8; 4096];
            let mut timer_interval = tokio::time::interval(Duration::from_millis(250));
            let mut last_probe_at: Option<Instant> = None;
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => return,
                    Some((peer_key, pkt)) = out_rx.recv() => {
                        dispatch_to_peer(
                            &pump_inner,
                            v4_sock.as_deref(),
                            v6_sock.as_deref(),
                            peer_key,
                            &pkt,
                        )
                        .await;
                    }
                    Some((region, src_key, pkt)) = pump_inner.derp.recv_packet() => {
                        if is_disco_packet(&pkt) {
                            handle_disco_inbound(
                                &pump_inner,
                                &pkt,
                                None,
                                Some(region),
                                v4_sock.as_deref(),
                                v6_sock.as_deref(),
                            )
                            .await;
                        } else {
                            process_wg_inbound(&pump_inner, Some(src_key), &pkt, &out_tx);
                        }
                    }
                    Ok((len, src_addr)) = async {
                        match &v4_sock {
                            Some(sock) => sock.recv_from(&mut v4_buf).await,
                            None => std::future::pending().await,
                        }
                    } => {
                        handle_udp_inbound(
                            &pump_inner,
                            &v4_buf[..len],
                            src_addr,
                            v4_sock.as_deref(),
                            v6_sock.as_deref(),
                            &out_tx,
                        )
                        .await;
                    }
                    Ok((len, src_addr)) = async {
                        match &v6_sock {
                            Some(sock) => sock.recv_from(&mut v6_buf).await,
                            None => std::future::pending().await,
                        }
                    } => {
                        handle_udp_inbound(
                            &pump_inner,
                            &v6_buf[..len],
                            src_addr,
                            v4_sock.as_deref(),
                            v6_sock.as_deref(),
                            &out_tx,
                        )
                        .await;
                    }
                    _ = pump_inner.probe_notify.notified() => {
                        last_probe_at = Some(Instant::now());
                        send_periodic_probes(
                            &pump_inner,
                            v4_sock.as_deref(),
                            v6_sock.as_deref(),
                        )
                        .await;
                    }
                    _ = timer_interval.tick() => {
                        let now = Instant::now();
                        pump_inner.paths.lock().sweep_expired(now);
                        sweep_pending_probes(&pump_inner, now);
                        for item in pump_inner.wg.update_timers() {
                            let _ = out_tx.send(item);
                        }
                        if last_probe_at.is_none_or(|prev| now.duration_since(prev) >= DISCO_PROBE_INTERVAL) {
                            last_probe_at = Some(now);
                            send_periodic_probes(
                                &pump_inner,
                                v4_sock.as_deref(),
                                v6_sock.as_deref(),
                            )
                            .await;
                        }
                    }
                }
            }
        }));

        let handle = TailscaleHandle {
            inner: inner.clone(),
            ready_rx: ready_rx.clone(),
        };
        let engine = Self {
            inner,
            ready_rx,
            tasks: Mutex::new(tasks),
        };
        (engine, handle)
    }

    /// Return a clonable [`TailscaleHandle`].
    pub fn handle(&self) -> TailscaleHandle {
        TailscaleHandle {
            inner: self.inner.clone(),
            ready_rx: self.ready_rx.clone(),
        }
    }

    /// Gracefully shut down the engine and await task cleanup.
    pub async fn shutdown(&self) {
        self.handle().shutdown().await;
        let handles: Vec<JoinHandle<()>> = self.tasks.lock().drain(..).collect();
        for h in handles {
            h.abort();
        }
    }
}

async fn dispatch_to_peer(
    inner: &EngineInner,
    v4_sock: Option<&tokio::net::UdpSocket>,
    v6_sock: Option<&tokio::net::UdpSocket>,
    peer_key: [u8; 32],
    pkt: &[u8],
) {
    let (route, home_derp) = {
        let paths = inner.paths.lock();
        (
            paths.select_route(&peer_key, Instant::now()),
            paths.home_derp(&peer_key),
        )
    };
    match route {
        Some(PeerRoute::Direct(addr)) => {
            send_udp_packet(v4_sock, v6_sock, pkt, addr).await;
            // Mirror retried hybrid PQ handshakes over DERP (matching tailscale/wgengine/magicsock)
            // so small-PMTU UDP paths cannot stall 1348B/1196B ML-KEM-768 handshake frames.
            if is_handshake_retry(pkt)
                && let Some(region) = home_derp
            {
                let _ = inner.derp.send_packet(region, peer_key, pkt).await;
            }
        }
        Some(PeerRoute::Derp(region)) => {
            let _ = inner.derp.send_packet(region, peer_key, pkt).await;
        }
        None => {}
    }
}

async fn send_udp_packet(
    v4_sock: Option<&tokio::net::UdpSocket>,
    v6_sock: Option<&tokio::net::UdpSocket>,
    pkt: &[u8],
    dst: SocketAddr,
) {
    let sock = if dst.is_ipv6() { v6_sock } else { v4_sock };
    if let Some(sock) = sock {
        let _ = sock.send_to(pkt, dst).await;
    }
}

async fn handle_udp_inbound(
    inner: &EngineInner,
    pkt: &[u8],
    src_addr: SocketAddr,
    v4_sock: Option<&tokio::net::UdpSocket>,
    v6_sock: Option<&tokio::net::UdpSocket>,
    out_tx: &mpsc::UnboundedSender<([u8; 32], Bytes)>,
) {
    if pkt.len() >= 20
        && pkt[0] == 0x01
        && pkt[1] == 0x01
        && let Ok(tx_id) = <[u8; 12]>::try_from(&pkt[8..20])
        && inner.pending_stuns.lock().remove(&tx_id).is_some()
    {
        if let Some(mapped) = stun::decode_binding_response(pkt, &tx_id) {
            let added = record_observed_endpoint(
                &mut inner.observed_endpoints.write(),
                mapped,
                Instant::now(),
            );
            if added && publish_merged_endpoints(inner) {
                send_call_me_maybe(inner).await;
            }
        }
        return;
    }

    if is_disco_packet(pkt) {
        handle_disco_inbound(inner, pkt, Some(src_addr), None, v4_sock, v6_sock).await;
        return;
    }

    match inner.wg.admit_udp(src_addr, pkt) {
        UdpAdmission::Accept => process_wg_inbound(inner, None, pkt, out_tx),
        UdpAdmission::Reply(cookie) => {
            send_udp_packet(v4_sock, v6_sock, &cookie, src_addr).await;
        }
        UdpAdmission::Drop => {}
    }
}

async fn handle_disco_inbound(
    inner: &EngineInner,
    pkt: &[u8],
    src_addr: Option<SocketAddr>,
    derp_region: Option<u16>,
    v4_sock: Option<&tokio::net::UdpSocket>,
    v6_sock: Option<&tokio::net::UdpSocket>,
) {
    // Unknown senders are dropped before the DH, and never get a Pong to a spoofable source.
    let Some(peer_key) =
        disco_sender(pkt).and_then(|sender| inner.disco_to_node.read().get(&sender).copied())
    else {
        return;
    };
    let (disco_priv, disco_pub) = {
        let id = inner.identity.read();
        (id.disco.private, id.disco.public)
    };
    let Some((sender_disco_pub, msg)) = open_disco_message(&disco_priv, pkt) else {
        return;
    };

    match msg {
        DiscoMessage::Ping { tx_id, .. } => {
            let src =
                src_addr.unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
            let pong = DiscoMessage::Pong { tx_id, src };
            if let Some(sealed) =
                seal_disco_message(&disco_priv, &disco_pub, &sender_disco_pub, &pong)
            {
                if let Some(addr) = src_addr {
                    send_udp_packet(v4_sock, v6_sock, &sealed, addr).await;
                } else {
                    let target_key = peer_key;
                    let region = derp_region.or_else(|| {
                        inner
                            .peer_disco
                            .read()
                            .get(&target_key)
                            .and_then(|entry| entry.home_derp)
                    });
                    if let Some(region) = region {
                        let _ = inner.derp.send_packet(region, target_key, &sealed).await;
                    }
                }
            }
        }
        DiscoMessage::Pong { tx_id, .. } => {
            let pending = inner.pending_pings.lock().remove(&tx_id);
            if let Some(ping) = pending
                && ping.peer_key == peer_key
                && src_addr.is_none_or(|from| from == ping.probe_addr)
            {
                let now = Instant::now();
                let rtt = now.saturating_duration_since(ping.sent_at);
                inner
                    .paths
                    .lock()
                    .on_pong(&peer_key, ping.probe_addr, rtt, now);
            }
        }
        DiscoMessage::CallMeMaybe { my_endpoints } => {
            let disco_pub = sender_disco_pub;
            let targets: Vec<SocketAddr> = {
                let mut paths = inner.paths.lock();
                let current_home = inner
                    .peer_disco
                    .read()
                    .get(&peer_key)
                    .and_then(|entry| entry.home_derp);
                paths.upsert_peer(peer_key, current_home, my_endpoints.clone());
                my_endpoints
            };
            for addr in targets {
                send_disco_ping(inner, v4_sock, v6_sock, peer_key, disco_pub, addr).await;
            }
        }
    }
}

async fn send_disco_ping(
    inner: &EngineInner,
    v4_sock: Option<&tokio::net::UdpSocket>,
    v6_sock: Option<&tokio::net::UdpSocket>,
    peer_node_key: [u8; 32],
    peer_disco_pub: [u8; 32],
    dst: SocketAddr,
) {
    if (dst.is_ipv6() && v6_sock.is_none()) || (dst.is_ipv4() && v4_sock.is_none()) {
        return;
    }
    let mut tx_id = [0u8; 12];
    if SystemRandom::new().fill(&mut tx_id).is_err() {
        return;
    }
    let (node_key, disco_priv, disco_pub) = {
        let id = inner.identity.read();
        (id.node.public, id.disco.private, id.disco.public)
    };
    let msg = DiscoMessage::Ping { tx_id, node_key };
    let Some(sealed) = seal_disco_message(&disco_priv, &disco_pub, &peer_disco_pub, &msg) else {
        return;
    };
    inner.pending_pings.lock().insert(
        tx_id,
        PendingPing {
            peer_key: peer_node_key,
            probe_addr: dst,
            sent_at: Instant::now(),
        },
    );
    send_udp_packet(v4_sock, v6_sock, &sealed, dst).await;
}

async fn send_periodic_probes(
    inner: &EngineInner,
    v4_sock: Option<&tokio::net::UdpSocket>,
    v6_sock: Option<&tokio::net::UdpSocket>,
) {
    if v4_sock.is_none() && v6_sock.is_none() {
        return;
    }

    let peer_targets: Vec<([u8; 32], [u8; 32], Vec<SocketAddr>)> = {
        let disco = inner.peer_disco.read();
        let paths = inner.paths.lock();
        disco
            .iter()
            .filter_map(|(&node_key, entry)| {
                let candidates = paths.candidates(&node_key);
                (!candidates.is_empty()).then(|| (node_key, entry.disco_key, candidates.to_vec()))
            })
            .collect()
    };

    for (node_key, disco_pub, endpoints) in peer_targets {
        for addr in endpoints {
            send_disco_ping(inner, v4_sock, v6_sock, node_key, disco_pub, addr).await;
        }
    }

    let stun_targets = inner.derp.stun_targets();
    for stun_addr in stun_targets {
        if (stun_addr.is_ipv6() && v6_sock.is_none()) || (stun_addr.is_ipv4() && v4_sock.is_none())
        {
            continue;
        }
        let mut tx_id = [0u8; 12];
        if SystemRandom::new().fill(&mut tx_id).is_err() {
            continue;
        }
        inner.pending_stuns.lock().insert(tx_id, Instant::now());
        let req = stun::encode_binding_request(tx_id);
        send_udp_packet(v4_sock, v6_sock, &req, stun_addr).await;
    }
}

/// Refresh or insert `mapped`, replacing the stalest entry when full; returns whether the set changed.
fn record_observed_endpoint(
    observed: &mut Vec<(SocketAddr, Instant)>,
    mapped: SocketAddr,
    now: Instant,
) -> bool {
    if let Some(entry) = observed.iter_mut().find(|(addr, _)| *addr == mapped) {
        entry.1 = now;
        return false;
    }
    if observed.len() >= MAX_OBSERVED_ENDPOINTS
        && let Some(oldest) = observed
            .iter()
            .enumerate()
            .min_by_key(|(_, (_, seen))| *seen)
            .map(|(i, _)| i)
    {
        observed.swap_remove(oldest);
    }
    observed.push((mapped, now));
    true
}

fn sweep_pending_probes(inner: &EngineInner, now: Instant) {
    let before = inner.observed_endpoints.read().len();
    inner
        .observed_endpoints
        .write()
        .retain(|(_, seen)| now.duration_since(*seen) < OBSERVED_ENDPOINT_TTL);
    if inner.observed_endpoints.read().len() != before {
        publish_merged_endpoints(inner);
    }
    inner
        .pending_pings
        .lock()
        .retain(|_, ping| now.duration_since(ping.sent_at) < PROBE_EXPIRY);
    inner
        .pending_stuns
        .lock()
        .retain(|_, sent_at| now.duration_since(*sent_at) < PROBE_EXPIRY);
}

fn publish_merged_endpoints(inner: &EngineInner) -> bool {
    let mut merged: Vec<SocketAddr> = inner
        .observed_endpoints
        .read()
        .iter()
        .map(|(addr, _)| *addr)
        .collect();
    for addr in inner.local_udp_addrs.read().iter().copied() {
        if !merged.contains(&addr) && merged.len() < MAX_OBSERVED_ENDPOINTS {
            merged.push(addr);
        }
    }
    let mut changed = false;
    inner.endpoints_tx.send_if_modified(|cur| {
        if *cur != merged {
            *cur = merged;
            changed = true;
            true
        } else {
            false
        }
    });
    changed
}

async fn send_call_me_maybe(inner: &EngineInner) {
    let my_endpoints = inner.endpoints_rx.borrow().clone();
    if my_endpoints.is_empty() {
        return;
    }
    let now = Instant::now();
    let targets: Vec<([u8; 32], [u8; 32], u16)> = {
        let disco = inner.peer_disco.read();
        let paths = inner.paths.lock();
        disco
            .iter()
            .filter_map(|(&node_key, entry)| {
                let home = entry.home_derp?;
                let has_direct = matches!(
                    paths.select_route(&node_key, now),
                    Some(PeerRoute::Direct(_))
                );
                (!has_direct).then_some((node_key, entry.disco_key, home))
            })
            .collect()
    };
    if targets.is_empty() {
        return;
    }
    let (disco_priv, disco_pub) = {
        let id = inner.identity.read();
        (id.disco.private, id.disco.public)
    };
    let msg = DiscoMessage::CallMeMaybe { my_endpoints };
    for (node_key, disco_pub_peer, region) in targets {
        if let Some(sealed) = seal_disco_message(&disco_priv, &disco_pub, &disco_pub_peer, &msg) {
            let _ = inner.derp.send_packet(region, node_key, &sealed).await;
        }
    }
}

fn inbound_dst_permitted(inner: &EngineInner, dst_ip: IpAddr) -> bool {
    if inner
        .view
        .read()
        .self_addresses
        .iter()
        .any(|net| net.addr() == dst_ip)
    {
        return true;
    }
    if inner.inbound_handler.is_none() {
        return false;
    }
    inner.advertise_exit_node
        || inner
            .advertise_routes
            .iter()
            .any(|net| net.contains(&dst_ip))
}

/// Tailnet ACL gate: new inbound flows must match the control packet filter; segments of
/// established TCP connections and replies to this node's own UDP sockets pass through.
fn inbound_flow_permitted(inner: &EngineInner, pkt: &[u8]) -> bool {
    match parse_ip_packet(pkt) {
        Some(DecodedPacket::Tcp { src, dst, tcp }) => {
            let opening = (tcp.flags & (TCP_SYN | TCP_ACK)) == TCP_SYN;
            !opening
                || inner
                    .view
                    .read()
                    .packet_filter
                    .allows(src, dst, PROTO_TCP, tcp.dst_port)
        }
        Some(DecodedPacket::Udp { src, dst, udp }) => {
            inner.netstack.owns_udp_flow(
                SocketAddr::new(dst, udp.dst_port),
                SocketAddr::new(src, udp.src_port),
            ) || inner
                .view
                .read()
                .packet_filter
                .allows(src, dst, PROTO_UDP, udp.dst_port)
        }
        None => false,
    }
}

fn process_wg_inbound(
    inner: &EngineInner,
    hint_peer: Option<[u8; 32]>,
    pkt: &[u8],
    out_tx: &mpsc::UnboundedSender<([u8; 32], Bytes)>,
) {
    for action in inner.wg.decapsulate_incoming(hint_peer, pkt) {
        match action {
            WgInboundAction::ReplyToPeer { peer_key, packet } => {
                let _ = out_tx.send((peer_key, packet));
            }
            WgInboundAction::DeliverToNetstack(plain) => {
                if let Some((_, dst_ip)) = extract_l3_src_dst(&plain)
                    && inbound_dst_permitted(inner, dst_ip)
                    && inbound_flow_permitted(inner, &plain)
                {
                    inner.netstack.deliver_inbound(&plain);
                }
            }
        }
    }
}

fn peer_matches_exit_node(peer: &PeerInfo, selector: &str) -> bool {
    let norm = selector.trim().trim_end_matches('.').to_ascii_lowercase();
    if norm.is_empty() {
        return false;
    }
    if let Ok(ip) = norm.parse::<IpAddr>() {
        return peer.addresses.iter().any(|net| net.addr() == ip);
    }
    let fqdn = peer.name.trim_end_matches('.').to_ascii_lowercase();
    if fqdn == norm {
        return true;
    }
    !norm.contains('.') && fqdn.split('.').next() == Some(norm.as_str())
}

/// The single peer `selector` names that advertises a default route; an ambiguous selector
/// picks none, so no peer can claim the default route by sharing a short name.
fn resolve_exit_peer(peers: &[PeerInfo], selector: &str) -> Option<[u8; 32]> {
    let mut matches = peers.iter().filter(|peer| {
        peer_matches_exit_node(peer, selector)
            && peer.allowed_ips.iter().any(|net| net.prefix_len() == 0)
    });
    let first = matches.next()?;
    if matches.next().is_some() {
        tracing::debug!(exit_node = %selector, "exit_node matches several peers; use its full MagicDNS name or IP");
        return None;
    }
    Some(first.node_key)
}

fn filter_peer_allowed_ips(
    peer: &PeerInfo,
    accept_routes: bool,
    allow_default: bool,
) -> Vec<IpNet> {
    let mut merged: Vec<IpNet> = if accept_routes {
        peer.allowed_ips
            .iter()
            .copied()
            .filter(|net| net.prefix_len() > 0 || allow_default)
            .collect()
    } else {
        peer.allowed_ips
            .iter()
            .copied()
            .filter(|net| {
                if net.prefix_len() == 0 {
                    return allow_default;
                }
                let is_host = (net.addr().is_ipv4() && net.prefix_len() == 32)
                    || (net.addr().is_ipv6() && net.prefix_len() == 128);
                is_host && peer.addresses.iter().any(|addr| addr.addr() == net.addr())
            })
            .collect()
    };
    for addr in &peer.addresses {
        let host = match addr.addr() {
            IpAddr::V4(v4) => IpNet::from(IpAddr::V4(v4)),
            IpAddr::V6(v6) => IpNet::from(IpAddr::V6(v6)),
        };
        if !merged.contains(&host) {
            merged.push(host);
        }
    }
    merged
}

fn apply_map_snapshot(inner: &EngineInner, snap: MapSnapshot) {
    *inner.last_raw_snapshot.write() = Some(snap.clone());
    reapply_raw_snapshot(inner, snap);
}

fn reapply_raw_snapshot(inner: &EngineInner, mut snap: MapSnapshot) {
    let exit_sel = inner.exit_node.read().clone();
    let exit_peer = exit_sel
        .as_deref()
        .and_then(|sel| resolve_exit_peer(&snap.peers, sel));
    for peer in &mut snap.peers {
        let is_exit = exit_peer == Some(peer.node_key);
        peer.allowed_ips = filter_peer_allowed_ips(peer, inner.accept_routes, is_exit);
    }
    let exit_node_active = exit_sel.is_none()
        || snap
            .peers
            .iter()
            .any(|peer| peer.online && exit_peer == Some(peer.node_key));
    inner.wg.sync_peers(&snap.peers);
    {
        let mut paths = inner.paths.lock();
        let mut peer_disco = inner.peer_disco.write();
        let mut disco_to_node = inner.disco_to_node.write();
        peer_disco.clear();
        disco_to_node.clear();
        for peer in &snap.peers {
            paths.upsert_peer(peer.node_key, peer.home_derp, peer.endpoints.clone());
            if let Some(disco_key) = peer.disco_key {
                peer_disco.insert(
                    peer.node_key,
                    PeerDiscoEntry {
                        disco_key,
                        home_derp: peer.home_derp,
                    },
                );
                disco_to_node.insert(disco_key, peer.node_key);
            }
        }
    }
    let mut peers_by_ip = Vec::new();
    for peer in &snap.peers {
        let fqdn = peer.name.trim_end_matches('.').to_ascii_lowercase();
        if !fqdn.is_empty() {
            for net in &peer.addresses {
                peers_by_ip.push((net.addr(), fqdn.clone()));
            }
        }
    }
    let ready = !snap.self_addresses.is_empty();
    {
        let mut view = inner.view.write();
        view.self_addresses = snap.self_addresses;
        view.dns = snap.dns_config;
        view.peers = snap.peers;
        view.peers_by_ip = peers_by_ip;
        view.packet_filter = snap.packet_filter;
        view.ready = ready;
        view.exit_node_active = exit_node_active;
        if ready {
            view.auth_url = None;
        }
    }
    let _ = inner.ready_tx.send(ready);
}

// Other `*.ts.net` names belong to other tailnets or public Funnel hosts.
fn is_tailnet_name(norm: &str, dns: &DnsMapConfig) -> bool {
    if let Some(suffix) = &dns.magic_dns_suffix {
        let s = suffix.trim_end_matches('.').to_ascii_lowercase();
        if norm == s || norm.ends_with(&format!(".{s}")) {
            return true;
        }
    }
    false
}

fn parse_ptr_name(norm: &str) -> Option<IpAddr> {
    if let Some(rest) = norm.strip_suffix(".in-addr.arpa") {
        let parts: Vec<&str> = rest.split('.').collect();
        if parts.len() == 4 {
            let d = parts[0].parse::<u8>().ok()?;
            let c = parts[1].parse::<u8>().ok()?;
            let b = parts[2].parse::<u8>().ok()?;
            let a = parts[3].parse::<u8>().ok()?;
            return Some(IpAddr::V4(Ipv4Addr::new(a, b, c, d)));
        }
    }
    if let Some(rest) = norm.strip_suffix(".ip6.arpa") {
        let nibbles: Vec<&str> = rest.split('.').collect();
        if nibbles.len() == 32 {
            let mut octets = [0u8; 16];
            for (i, byte) in octets.iter_mut().enumerate() {
                let hi = u8::from_str_radix(nibbles[31 - i * 2], 16).ok()?;
                let lo = u8::from_str_radix(nibbles[30 - i * 2], 16).ok()?;
                *byte = (hi << 4) | lo;
            }
            return Some(IpAddr::V6(Ipv6Addr::from(octets)));
        }
    }
    None
}
