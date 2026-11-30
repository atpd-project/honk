//! Tailscale runtime engine orchestrating TS2021 control, DERP, Disco, `gotatun`, and `ShardedNetstack`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::anyhow;
use bytes::Bytes;
use ipnet::IpNet;
use parking_lot::{Mutex, RwLock};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use crate::control::{
    AuthEvent, ControlConfig, ControlEvent, ControlSession, DnsMapConfig, MapSnapshot,
};
use crate::derp::DerpPool;
use crate::disco::{PathSelector, PeerRoute, UdpProbeSockets, is_disco_packet};
use crate::keys::NodeIdentity;
use crate::netstack::{L3PacketSink, NetstackError, NetstackUdpSocket, ShardedNetstack};
use crate::transport::{AsyncReadWrite, TailscaleTransport};
use crate::wg::{WgInboundAction, WgRouter};

#[cfg(test)]
#[path = "engine_tests.rs"]
mod engine_tests;

pub const TAILSCALE_MTU: u16 = 1280;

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

#[derive(Default)]
struct RuntimeView {
    ready: bool,
    auth_url: Option<String>,
    self_addresses: Vec<IpNet>,
    dns: Option<DnsMapConfig>,
    peers_by_ip: Vec<(IpAddr, String)>,
}

struct EngineInner {
    _identity: NodeIdentity,
    wg: Arc<WgRouter>,
    netstack: Arc<ShardedNetstack>,
    derp: Arc<DerpPool>,
    paths: Mutex<PathSelector>,
    view: RwLock<RuntimeView>,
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

    /// Dial a TCP endpoint over the tailnet, failing closed unless `is_ready()`.
    pub async fn dial_tcp(
        &self,
        target: SocketAddr,
        timeout: Duration,
    ) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
        let src_ip = self.pick_src_ip(target.is_ipv6())?;
        let stream = self
            .inner
            .netstack
            .dial_tcp(src_ip, target, timeout)
            .await?;
        Ok(Box::new(stream))
    }

    /// Open a direct-framed tailnet UDP socket, failing closed unless `is_ready()`.
    pub async fn open_udp(&self, target: SocketAddr) -> anyhow::Result<NetstackUdpSocket> {
        let src_ip = self.pick_src_ip(target.is_ipv6())?;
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

    /// Signal background workers to stop and close the netstack + DERP pool.
    pub async fn shutdown(&self) {
        let _ = self.inner.shutdown_tx.send(true);
        {
            let mut view = self.inner.view.write();
            view.ready = false;
        }
        let _ = self.inner.ready_tx.send(false);
        self.inner.derp.shutdown().await;
        self.inner.netstack.shutdown().await;
    }

    fn pick_src_ip(&self, ipv6: bool) -> anyhow::Result<IpAddr> {
        let view = self.inner.view.read();
        if !view.ready {
            return Err(anyhow!(
                "tailscale outbound not ready (awaiting control auth/map)"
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
            })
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
        let (event_tx, event_rx) = mpsc::channel(64);
        let (engine, handle) =
            Self::spawn_with_events(identity.clone(), transport.clone(), event_rx);
        let mut session = ControlSession::new(config, identity, transport);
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
        let (event_tx, event_rx) = mpsc::channel(64);
        let (engine, handle) = Self::spawn_with_events(identity, transport, event_rx);
        if let Some(snap) = initial {
            apply_map_snapshot(&engine.inner, snap);
        }
        (engine, handle, event_tx)
    }

    fn spawn_with_events(
        identity: NodeIdentity,
        transport: Arc<dyn TailscaleTransport>,
        mut event_rx: mpsc::Receiver<ControlEvent>,
    ) -> (Self, TailscaleHandle) {
        let wg = Arc::new(WgRouter::new(identity.node.private, TAILSCALE_MTU));
        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<([u8; 32], Bytes)>();
        let sink = Arc::new(WgPacketSink {
            wg: wg.clone(),
            out_tx: out_tx.clone(),
        });
        let netstack = ShardedNetstack::new(TAILSCALE_MTU, 4, sink);
        let derp = Arc::new(DerpPool::new(identity.clone(), transport.clone()));
        let (ready_tx, ready_rx) = watch::channel(false);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let inner = Arc::new(EngineInner {
            _identity: identity,
            wg,
            netstack,
            derp,
            paths: Mutex::new(PathSelector::new(Duration::from_secs(20))),
            view: RwLock::new(RuntimeView::default()),
            ready_tx,
            shutdown_tx,
        });

        let mut tasks = Vec::new();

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
                            Some(ControlEvent::Auth(AuthEvent::Disconnected(_))) => {
                                let mut view = coord_inner.view.write();
                                view.ready = false;
                                let _ = coord_inner.ready_tx.send(false);
                            }
                            Some(ControlEvent::Map(snap)) => {
                                apply_map_snapshot(&coord_inner, snap.clone());
                                coord_inner.derp.update_map(&snap.derp_map).await;
                            }
                            None => return,
                        }
                    }
                    _ = coord_shutdown.changed() => return,
                }
            }
        }));

        // Outbound/inbound DERP & UDP packet pump
        let pump_inner = inner.clone();
        tasks.push(tokio::spawn(async move {
            let udp = UdpProbeSockets::bind(transport.as_ref()).await.ok();
            let v4_sock = udp.as_ref().map(|u| u.v4.clone());
            let mut v4_buf = vec![0u8; 4096];
            let mut timer_interval = tokio::time::interval(Duration::from_millis(250));
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => return,
                    Some((peer_key, pkt)) = out_rx.recv() => {
                        dispatch_to_peer(&pump_inner, v4_sock.as_deref(), peer_key, &pkt).await;
                    }
                    Some((_region, src_key, pkt)) = pump_inner.derp.recv_packet() => {
                        if !is_disco_packet(&pkt) {
                            process_wg_inbound(&pump_inner, Some(src_key), &pkt, &out_tx);
                        }
                    }
                    Ok((len, src_addr)) = async {
                        match &v4_sock {
                            Some(sock) => sock.recv_from(&mut v4_buf).await,
                            None => std::future::pending().await,
                        }
                    } => {
                        let pkt = &v4_buf[..len];
                        if !is_disco_packet(pkt) {
                            let _ = src_addr;
                            process_wg_inbound(&pump_inner, None, pkt, &out_tx);
                        }
                    }
                    _ = timer_interval.tick() => {
                        pump_inner.paths.lock().sweep_expired(Instant::now());
                        for item in pump_inner.wg.update_timers() {
                            let _ = out_tx.send(item);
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
    udp_sock: Option<&tokio::net::UdpSocket>,
    peer_key: [u8; 32],
    pkt: &[u8],
) {
    let route = inner.paths.lock().select_route(&peer_key, Instant::now());
    match route {
        Some(PeerRoute::Direct(addr)) => {
            if let Some(sock) = udp_sock {
                let _ = sock.send_to(pkt, addr).await;
            }
        }
        Some(PeerRoute::Derp(region)) => {
            let _ = inner.derp.send_packet(region, peer_key, pkt).await;
        }
        None => {}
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
                inner.netstack.deliver_inbound(&plain);
            }
        }
    }
}

fn apply_map_snapshot(inner: &EngineInner, snap: MapSnapshot) {
    inner.wg.sync_peers(&snap.peers);
    {
        let mut paths = inner.paths.lock();
        for peer in &snap.peers {
            paths.upsert_peer(peer.node_key, peer.home_derp, peer.endpoints.clone());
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
        view.peers_by_ip = peers_by_ip;
        view.ready = ready;
        if ready {
            view.auth_url = None;
        }
    }
    let _ = inner.ready_tx.send(ready);
}

fn is_tailnet_name(norm: &str, dns: &DnsMapConfig) -> bool {
    if norm.ends_with(".ts.net") {
        return true;
    }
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
