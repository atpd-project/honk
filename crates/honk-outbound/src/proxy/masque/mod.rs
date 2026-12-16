//! RFC 9484 CONNECT-IP (MASQUE) outbound handler backed by `ShardedNetstack`
//! and HTTP/3 -> HTTP/2 -> HTTP/1.1 transport fallback.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use honk_config::node::Node;

use super::{
    PacketOutbound, PacketTransport, ProbeableOutbound, ProxyStream, TcpOutbound, WarmRequirement,
    WarmableOutbound,
};

#[cfg(all(test, feature = "tailscale"))]
mod tests;
#[cfg(feature = "tailscale")]
mod transport;
#[cfg(feature = "tailscale")]
mod warp_tls;
#[cfg(any(feature = "tailscale", test))]
mod wire;

/// MASQUE (`CONNECT-IP`, RFC 9484) outbound handler supporting TCP and UDP.
#[derive(Default)]
pub struct MasqueHandler;

impl MasqueHandler {
    pub fn new() -> Self {
        Self
    }
}

/// Generation-owned MASQUE tunnel runtime.
#[derive(Debug)]
pub struct MasqueRuntime {
    #[cfg(feature = "tailscale")]
    state: Arc<live::MasqueRuntimeState>,
}

impl MasqueRuntime {
    pub fn from_node(node: &Node) -> Self {
        #[cfg(not(feature = "tailscale"))]
        let _ = node;
        Self {
            #[cfg(feature = "tailscale")]
            state: Arc::new(live::MasqueRuntimeState::new(node.clone())),
        }
    }

    pub fn retire(&self) {
        #[cfg(feature = "tailscale")]
        self.state.retire_now();
    }

    pub fn shutdown(&self) {
        self.retire();
    }

    pub async fn close(&self) {
        #[cfg(feature = "tailscale")]
        self.state.close().await;
    }

    pub fn live_session_count(&self) -> usize {
        #[cfg(feature = "tailscale")]
        {
            usize::from(self.state.is_ready())
        }
        #[cfg(not(feature = "tailscale"))]
        {
            0
        }
    }

    pub fn is_ready(&self) -> bool {
        #[cfg(feature = "tailscale")]
        {
            self.state.is_ready()
        }
        #[cfg(not(feature = "tailscale"))]
        {
            false
        }
    }
}

#[cfg(feature = "tailscale")]
mod live {
    use std::io;
    use std::net::{IpAddr, SocketAddr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use bytes::Bytes;
    use honk_config::node::{Node, parse_wireguard_local_ip};
    use honk_tailscale::netstack::{
        L3PacketSink, NetstackError, NetstackTcpStream, ShardedNetstack,
    };
    use parking_lot::{Mutex, RwLock};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio::sync::{Notify, mpsc};
    use tracing::debug;

    use super::MasqueRuntime;
    use super::transport::{MasqueTransport, SessionEvent, connect_masque};
    use super::wire::{AddressRange, inspect_ip_packet, routes_contain};
    use crate::proxy::http::AbortOnDrop;
    use crate::proxy::tailscale::TailscalePacketTransport;
    use crate::proxy::{PacketTransport, ProxyStream};

    const MASQUE_NETSTACK_SHARDS: usize = 4;
    const MASQUE_TX_QUEUE: usize = 1024;
    const ADDRESS_ASSIGN_GRACE: Duration = Duration::from_millis(400);

    #[derive(Debug)]
    pub(super) struct MasqueRuntimeState {
        node: Node,
        init_lock: tokio::sync::Mutex<()>,
        tunnel: Mutex<Option<Arc<LiveMasqueTunnel>>>,
        closed: AtomicBool,
    }

    impl MasqueRuntimeState {
        pub(super) fn new(node: Node) -> Self {
            Self {
                node,
                init_lock: tokio::sync::Mutex::new(()),
                tunnel: Mutex::new(None),
                closed: AtomicBool::new(false),
            }
        }

        pub(super) fn is_ready(&self) -> bool {
            !self.closed.load(Ordering::Acquire)
                && self
                    .tunnel
                    .lock()
                    .as_ref()
                    .is_some_and(|tunnel| !tunnel.is_closed())
        }

        pub(super) fn retire_now(&self) {
            self.closed.store(true, Ordering::Release);
            if let Some(tunnel) = self.tunnel.lock().as_ref() {
                tunnel.close_now();
            }
        }

        pub(super) async fn close(&self) {
            self.closed.store(true, Ordering::Release);
            let tunnel = self.tunnel.lock().take();
            if let Some(tunnel) = tunnel {
                tunnel.shutdown().await;
            }
        }

        async fn get_or_connect(
            &self,
            connect_timeout: Duration,
        ) -> anyhow::Result<Arc<LiveMasqueTunnel>> {
            if self.closed.load(Ordering::Acquire) {
                anyhow::bail!("MASQUE runtime is closed");
            }
            if let Some(existing) = self
                .tunnel
                .lock()
                .as_ref()
                .filter(|tunnel| !tunnel.is_closed())
                .cloned()
            {
                return Ok(existing);
            }
            let _guard = self.init_lock.lock().await;
            if self.closed.load(Ordering::Acquire) {
                anyhow::bail!("MASQUE runtime is closed");
            }
            if let Some(existing) = self
                .tunnel
                .lock()
                .as_ref()
                .filter(|tunnel| !tunnel.is_closed())
                .cloned()
            {
                return Ok(existing);
            }
            let tunnel = Arc::new(LiveMasqueTunnel::connect(&self.node, connect_timeout).await?);
            *self.tunnel.lock() = Some(Arc::clone(&tunnel));
            Ok(tunnel)
        }
    }

    struct NetstackMasqueSink {
        tx: mpsc::Sender<Vec<u8>>,
        routes: Arc<RwLock<Vec<AddressRange>>>,
        closed: Arc<AtomicBool>,
    }

    impl L3PacketSink for NetstackMasqueSink {
        fn send_packets(&self, pkts: &[Bytes]) -> Result<(), NetstackError> {
            if self.closed.load(Ordering::Acquire) {
                return Ok(());
            }
            let routes = self.routes.read();
            for pkt in pkts {
                if let Some(info) = inspect_ip_packet(pkt)
                    && routes_contain(&routes, info.dst, info.l4_proto)
                {
                    let _ = self.tx.try_send(pkt.to_vec());
                }
            }
            Ok(())
        }
    }

    struct LiveMasqueTunnel {
        netstack: Arc<ShardedNetstack>,
        local_ips: Arc<RwLock<Vec<IpAddr>>>,
        closed: Arc<AtomicBool>,
        shutdown_notify: Arc<Notify>,
        _driver: AbortOnDrop,
    }

    impl std::fmt::Debug for LiveMasqueTunnel {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("LiveMasqueTunnel")
                .field("local_ips", &*self.local_ips.read())
                .field("closed", &self.closed.load(Ordering::Acquire))
                .finish_non_exhaustive()
        }
    }

    impl LiveMasqueTunnel {
        async fn connect(node: &Node, connect_timeout: Duration) -> anyhow::Result<Self> {
            let cfg = node
                .masque()
                .ok_or_else(|| anyhow::anyhow!("node '{}' is not a MASQUE node", node.name))?;
            let configured_ips: Vec<IpAddr> = cfg
                .local_address
                .iter()
                .filter_map(|raw| parse_wireguard_local_ip(raw))
                .collect();
            let mtu = cfg.effective_mtu();

            let mut transport = connect_masque(node, cfg, connect_timeout).await?;
            debug!(
                node = %node.name,
                version = ?transport.negotiated_version,
                "MASQUE CONNECT-IP session established"
            );

            // Wait briefly for initial `ADDRESS_ASSIGN` / `ROUTE_ADVERTISEMENT`
            // capsules so our netstack source IP reflects server DHCP right away.
            // In WARP static-address mode (`masque_warp: true` with `masque_local_address`),
            // Cloudflare uses the registered static IPs directly without waiting for DHCP.
            let mut assigned_ips: Vec<IpAddr> = Vec::new();
            let mut initial_routes: Vec<AddressRange> = Vec::new();
            let mut prebuffered_packets: Vec<Vec<u8>> = Vec::new();

            let static_mode =
                !configured_ips.is_empty() && cfg.address_mode.as_deref() == Some("static");
            let skip_wait = (cfg.warp || static_mode) && !configured_ips.is_empty();
            let ignore_assigned = (cfg.warp || static_mode) && !configured_ips.is_empty();
            let deadline = if skip_wait {
                tokio::time::Instant::now()
            } else if configured_ips.is_empty() {
                tokio::time::Instant::now() + connect_timeout
            } else {
                tokio::time::Instant::now() + connect_timeout.min(ADDRESS_ASSIGN_GRACE)
            };
            while tokio::time::Instant::now() < deadline {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                match tokio::time::timeout(remaining, transport.inbound_rx.recv()).await {
                    Ok(Some(SessionEvent::AssignedAddresses(addrs))) => {
                        for addr in addrs {
                            if !addr.ip.is_unspecified() && !assigned_ips.contains(&addr.ip) {
                                assigned_ips.push(addr.ip);
                            }
                        }
                        if !assigned_ips.is_empty() {
                            break;
                        }
                    }
                    Ok(Some(SessionEvent::Routes(routes))) => {
                        initial_routes = routes;
                    }
                    Ok(Some(SessionEvent::Packet(pkt))) => prebuffered_packets.push(pkt),
                    Ok(None) => anyhow::bail!("MASQUE session closed before ADDRESS_ASSIGN"),
                    Err(_) => break,
                }
            }
            if assigned_ips.is_empty() {
                assigned_ips = configured_ips;
            }
            anyhow::ensure!(
                !assigned_ips.is_empty(),
                "MASQUE peer for '{}' did not assign an IP address and no masque_local_address was configured",
                node.name
            );

            let local_ips = Arc::new(RwLock::new(assigned_ips));
            let routes = Arc::new(RwLock::new(initial_routes));
            let (sink_tx, mut sink_rx) = mpsc::channel::<Vec<u8>>(MASQUE_TX_QUEUE);
            let closed = Arc::new(AtomicBool::new(false));
            let shutdown_notify = Arc::new(Notify::new());

            let sink = Arc::new(NetstackMasqueSink {
                tx: sink_tx,
                routes: Arc::clone(&routes),
                closed: Arc::clone(&closed),
            });
            let netstack = ShardedNetstack::new(mtu, MASQUE_NETSTACK_SHARDS, sink);
            for pkt in prebuffered_packets {
                netstack.deliver_inbound(&pkt);
            }

            let driver_ns = Arc::clone(&netstack);
            let driver_ips = Arc::clone(&local_ips);
            let driver_routes = Arc::clone(&routes);
            let driver_closed = Arc::clone(&closed);
            let driver_notify = Arc::clone(&shutdown_notify);

            let assignable_local_ips = (!ignore_assigned).then(|| Arc::clone(&driver_ips));
            let driver_handle = crate::runtime::spawn_owned(async move {
                Self::run_loop(
                    transport,
                    &mut sink_rx,
                    driver_ns,
                    assignable_local_ips,
                    driver_routes,
                    driver_closed,
                    driver_notify,
                )
                .await;
            });

            Ok(Self {
                netstack,
                local_ips,
                closed,
                shutdown_notify,
                _driver: AbortOnDrop(driver_handle),
            })
        }

        async fn run_loop(
            mut transport: MasqueTransport,
            sink_rx: &mut mpsc::Receiver<Vec<u8>>,
            netstack: Arc<ShardedNetstack>,
            assignable_local_ips: Option<Arc<RwLock<Vec<IpAddr>>>>,
            routes: Arc<RwLock<Vec<AddressRange>>>,
            closed: Arc<AtomicBool>,
            shutdown_notify: Arc<Notify>,
        ) {
            loop {
                tokio::select! {
                    _ = shutdown_notify.notified() => break,
                    maybe_out = sink_rx.recv() => {
                        let Some(pkt) = maybe_out else { break };
                        if transport.outbound_tx.send(pkt).await.is_err() {
                            break;
                        }
                    }
                    maybe_in = transport.inbound_rx.recv() => {
                        let Some(ev) = maybe_in else { break };
                        match ev {
                            SessionEvent::Packet(pkt) => {
                                if let Some(info) = inspect_ip_packet(&pkt)
                                    && info.hop_limit > 0
                                {
                                    netstack.deliver_inbound(&pkt);
                                }
                            }
                            SessionEvent::AssignedAddresses(addrs) => {
                                if let Some(local_ips) = assignable_local_ips.as_ref() {
                                    let updated: Vec<IpAddr> = addrs
                                        .into_iter()
                                        .filter(|a| !a.ip.is_unspecified())
                                        .map(|a| a.ip)
                                        .collect();
                                    if !updated.is_empty() {
                                        *local_ips.write() = updated;
                                    }
                                }
                            }
                            SessionEvent::Routes(new_routes) => {
                                *routes.write() = new_routes;
                            }
                        }
                    }
                }
            }
            closed.store(true, Ordering::Release);
            transport.close_now();
        }

        fn local_ip_for(&self, remote: IpAddr) -> Option<IpAddr> {
            let ips = self.local_ips.read();
            let want_v4 = remote.is_ipv4();
            ips.iter().copied().find(|ip| ip.is_ipv4() == want_v4)
        }

        async fn resolve_target(
            &self,
            target: SocketAddr,
            target_domain: Option<&str>,
        ) -> anyhow::Result<(IpAddr, SocketAddr)> {
            if let Some(src) = (!target.ip().is_unspecified())
                .then(|| self.local_ip_for(target.ip()))
                .flatten()
            {
                return Ok((src, target));
            }
            let Some(domain) = target_domain.filter(|d| !d.is_empty()) else {
                let want_v4 = target.is_ipv4();
                anyhow::bail!(
                    "MASQUE tunnel has no local IPv{} address for {}",
                    if want_v4 { 4 } else { 6 },
                    target
                );
            };
            let ips = crate::bootstrap::resolve(domain).await?;
            for ip in ips {
                if let Some(src) = self.local_ip_for(ip) {
                    return Ok((src, SocketAddr::new(ip, target.port())));
                }
            }
            anyhow::bail!(
                "no resolved IP for '{domain}' matches MASQUE tunnel local address family"
            )
        }

        fn is_closed(&self) -> bool {
            self.closed.load(Ordering::Acquire)
        }

        fn close_now(&self) {
            self.closed.store(true, Ordering::Release);
            self.shutdown_notify.notify_waiters();
        }

        async fn shutdown(&self) {
            self.close_now();
            self.netstack.shutdown().await;
        }
    }

    struct EphemeralMasqueStream {
        stream: NetstackTcpStream,
        _tunnel: Arc<LiveMasqueTunnel>,
    }

    impl std::fmt::Debug for EphemeralMasqueStream {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("EphemeralMasqueStream")
                .field("local_port", &self.stream.local_port())
                .field("peer", &self.stream.peer_addr())
                .finish()
        }
    }

    impl AsyncRead for EphemeralMasqueStream {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.stream).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for EphemeralMasqueStream {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            std::pin::Pin::new(&mut self.stream).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.stream).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.stream).poll_shutdown(cx)
        }
    }

    struct EphemeralMasquePacketTransport {
        inner: TailscalePacketTransport,
        _tunnel: Arc<LiveMasqueTunnel>,
    }

    impl std::fmt::Debug for EphemeralMasquePacketTransport {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            self.inner.fmt(f)
        }
    }

    #[async_trait::async_trait]
    impl PacketTransport for EphemeralMasquePacketTransport {
        fn relay_addr(&self) -> SocketAddr {
            self.inner.relay_addr()
        }

        async fn send_packet(&self, data: &[u8]) -> io::Result<()> {
            self.inner.send_packet(data).await
        }

        async fn recv_packet(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            self.inner.recv_packet(buf).await
        }
    }

    async fn dial_with_tunnel(
        tunnel: Arc<LiveMasqueTunnel>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
        keep_tunnel_ref: bool,
    ) -> anyhow::Result<ProxyStream> {
        let (src_ip, resolved_target) = tunnel.resolve_target(target, target_domain).await?;
        let stream = tunnel
            .netstack
            .dial_tcp(src_ip, resolved_target, connect_timeout)
            .await?;
        Ok(ProxyStream {
            stream: if keep_tunnel_ref {
                Box::new(EphemeralMasqueStream {
                    stream,
                    _tunnel: tunnel,
                })
            } else {
                Box::new(stream)
            },
            target_addr: resolved_target,
            target_domain: target_domain.map(str::to_owned),
        })
    }

    async fn dial_udp_with_tunnel(
        tunnel: Arc<LiveMasqueTunnel>,
        target: SocketAddr,
        target_domain: Option<&str>,
        keep_tunnel_ref: bool,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        let (src_ip, resolved_target) = tunnel.resolve_target(target, target_domain).await?;
        let sock = tunnel
            .netstack
            .open_udp(src_ip, resolved_target)
            .map_err(|e| anyhow::anyhow!("MASQUE open_udp failed: {e}"))?;
        let inner = TailscalePacketTransport(sock);
        Ok(if keep_tunnel_ref {
            Arc::new(EphemeralMasquePacketTransport {
                inner,
                _tunnel: tunnel,
            })
        } else {
            Arc::new(inner)
        })
    }

    pub(super) async fn dial(
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        let tunnel = Arc::new(LiveMasqueTunnel::connect(node, connect_timeout).await?);
        dial_with_tunnel(tunnel, target, target_domain, connect_timeout, true).await
    }

    pub(super) async fn dial_runtime(
        runtime: &MasqueRuntime,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        let tunnel = runtime.state.get_or_connect(connect_timeout).await?;
        dial_with_tunnel(tunnel, target, target_domain, connect_timeout, false).await
    }

    pub(super) async fn dial_udp(
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        let tunnel = Arc::new(LiveMasqueTunnel::connect(node, connect_timeout).await?);
        dial_udp_with_tunnel(tunnel, target, target_domain, true).await
    }

    pub(super) async fn dial_udp_runtime(
        runtime: &MasqueRuntime,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        let tunnel = runtime.state.get_or_connect(connect_timeout).await?;
        dial_udp_with_tunnel(tunnel, target, target_domain, false).await
    }

    pub(super) async fn warm_runtime(
        runtime: &MasqueRuntime,
        connect_timeout: Duration,
    ) -> anyhow::Result<()> {
        let _ = runtime.state.get_or_connect(connect_timeout).await?;
        Ok(())
    }

    pub(super) async fn test_connectivity(node: &Node) -> bool {
        match LiveMasqueTunnel::connect(node, Duration::from_secs(5)).await {
            Ok(tunnel) => {
                tunnel.shutdown().await;
                true
            }
            Err(err) => {
                debug!("MASQUE connectivity test failed for {}: {}", node.name, err);
                false
            }
        }
    }
}

#[async_trait]
impl TcpOutbound for MasqueHandler {
    async fn dial(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        #[cfg(feature = "tailscale")]
        {
            live::dial(node, target, target_domain, connect_timeout).await
        }
        #[cfg(not(feature = "tailscale"))]
        {
            let _ = (node, target, target_domain, connect_timeout);
            anyhow::bail!("MASQUE outbound requires the 'tailscale' feature")
        }
    }

    async fn dial_runtime(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        #[cfg(feature = "tailscale")]
        {
            if let crate::runtime::ProtocolRuntime::Masque(masque_rt) = &runtime.runtime {
                return live::dial_runtime(masque_rt, target, target_domain, connect_timeout).await;
            }
        }
        self.dial(
            runtime.node.as_ref(),
            target,
            target_domain,
            connect_timeout,
        )
        .await
    }
}

#[async_trait]
impl PacketOutbound for MasqueHandler {
    async fn dial_udp_transport(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        #[cfg(feature = "tailscale")]
        {
            live::dial_udp(node, target, target_domain, connect_timeout).await
        }
        #[cfg(not(feature = "tailscale"))]
        {
            let _ = (node, target, target_domain, connect_timeout);
            anyhow::bail!("MASQUE outbound requires the 'tailscale' feature")
        }
    }

    async fn dial_udp_transport_runtime(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        #[cfg(feature = "tailscale")]
        {
            if let crate::runtime::ProtocolRuntime::Masque(masque_rt) = &runtime.runtime {
                return live::dial_udp_runtime(masque_rt, target, target_domain, connect_timeout)
                    .await;
            }
        }
        self.dial_udp_transport(
            runtime.node.as_ref(),
            target,
            target_domain,
            connect_timeout,
        )
        .await
    }
}

#[async_trait]
impl WarmableOutbound for MasqueHandler {
    async fn warm(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        connect_timeout: Duration,
        _requirement: WarmRequirement,
    ) -> anyhow::Result<()> {
        #[cfg(feature = "tailscale")]
        {
            if let crate::runtime::ProtocolRuntime::Masque(masque_rt) = &runtime.runtime {
                return live::warm_runtime(masque_rt, connect_timeout).await;
            }
            let _ = connect_timeout;
            Ok(())
        }
        #[cfg(not(feature = "tailscale"))]
        {
            let _ = (runtime, connect_timeout);
            anyhow::bail!("MASQUE outbound requires the 'tailscale' feature")
        }
    }
}

#[async_trait]
impl ProbeableOutbound for MasqueHandler {
    async fn test_connectivity(&self, node: &Node) -> bool {
        #[cfg(feature = "tailscale")]
        {
            live::test_connectivity(node).await
        }
        #[cfg(not(feature = "tailscale"))]
        {
            let _ = node;
            false
        }
    }
}

#[cfg(test)]
mod wire_tests {
    use super::wire::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn capsule_roundtrip_address_assign_route_and_datagram() {
        let req = encode_address_request(&[AssignedAddress {
            request_id: 1,
            ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            prefix_len: 32,
        }]);
        let mut dec = CapsuleDecoder::new();
        dec.feed(&req[..3]).unwrap();
        assert!(dec.next_capsule().unwrap().is_none());
        dec.feed(&req[3..]).unwrap();
        assert_eq!(
            dec.next_capsule().unwrap(),
            Some(Capsule::AddressRequest(vec![AssignedAddress {
                request_id: 1,
                ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                prefix_len: 32,
            }]))
        );

        let dgram_cap = encode_datagram_capsule(b"\x45\x00\x00\x14hello");
        dec.feed(&dgram_cap).unwrap();
        assert_eq!(
            dec.next_capsule().unwrap(),
            Some(Capsule::Datagram(b"\x45\x00\x00\x14hello".to_vec()))
        );

        let h3_dg = encode_h3_datagram(7, b"packet");
        assert_eq!(
            decode_h3_datagram(&h3_dg),
            Some((7, 0, b"packet".as_slice()))
        );

        let routes = vec![
            AddressRange {
                start: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
                end: IpAddr::V4(Ipv4Addr::new(10, 255, 255, 255)),
                ip_protocol: 0,
            },
            AddressRange {
                start: IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0)),
                end: IpAddr::V6(Ipv6Addr::new(
                    0xfd00, 0, 0, 0, 0xffff, 0xffff, 0xffff, 0xffff,
                )),
                ip_protocol: 17,
            },
        ];
        assert!(routes_contain(
            &routes,
            IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
            6
        ));
        assert!(!routes_contain(
            &routes,
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            6
        ));
        assert!(routes_contain(
            &routes,
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 5)),
            17
        ));
        assert!(!routes_contain(
            &routes,
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 5)),
            6
        ));
    }

    #[test]
    fn candidate_sequence_respects_version_fallback_tls_and_alpn() {
        let mut cfg = honk_config::node::MasqueConfig {
            tls: honk_config::node::TlsOptions {
                enabled: true,
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(
            MasqueVersion::candidate_sequence(&cfg),
            vec![MasqueVersion::H3, MasqueVersion::H2, MasqueVersion::H1]
        );
        cfg.disable_version_fallback = true;
        assert_eq!(
            MasqueVersion::candidate_sequence(&cfg),
            vec![MasqueVersion::H3]
        );

        cfg.disable_version_fallback = false;
        cfg.version = Some(2);
        assert_eq!(
            MasqueVersion::candidate_sequence(&cfg),
            vec![MasqueVersion::H2, MasqueVersion::H1]
        );

        cfg.version = Some(3);
        cfg.tls.alpn = vec!["h3".into(), "http/1.1".into()];
        assert_eq!(
            MasqueVersion::candidate_sequence(&cfg),
            vec![MasqueVersion::H3, MasqueVersion::H1]
        );

        cfg.tls.enabled = false;
        cfg.version = Some(2);
        assert_eq!(
            MasqueVersion::candidate_sequence(&cfg),
            vec![MasqueVersion::H2, MasqueVersion::H1]
        );
    }
}
