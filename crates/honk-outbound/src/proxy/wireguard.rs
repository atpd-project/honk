//! Standalone WireGuard outbound handler backed by the pure-Rust `honk-tailscale`
//! WireGuard Noise state machine and userspace `ShardedNetstack`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use honk_config::node::Node;

use super::{
    PacketOutbound, PacketTransport, ProbeableOutbound, ProxyStream, TcpOutbound, WarmRequirement,
    WarmableOutbound,
};

/// WireGuard outbound handler supporting TCP and UDP tunneling over a single UDP peer.
#[derive(Default)]
pub struct WireGuardHandler;

impl WireGuardHandler {
    pub fn new() -> Self {
        Self
    }
}

/// Generation-owned WireGuard tunnel runtime.
#[derive(Debug)]
pub struct WireGuardRuntime {
    #[cfg(feature = "tailscale")]
    state: Arc<live::WireGuardRuntimeState>,
}

impl WireGuardRuntime {
    pub fn from_node(node: &Node) -> Self {
        #[cfg(not(feature = "tailscale"))]
        let _ = node;
        Self {
            #[cfg(feature = "tailscale")]
            state: Arc::new(live::WireGuardRuntimeState::new(node.clone())),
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
    use honk_config::node::{Node, decode_wireguard_key, parse_wireguard_local_ip};
    use honk_tailscale::netstack::{
        L3PacketSink, NetstackError, NetstackTcpStream, ShardedNetstack,
    };
    use honk_tailscale::wg::timers::{TunnResult, WgPeerTunn};
    use parking_lot::Mutex;
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio::sync::{Notify, mpsc, watch};
    use tracing::debug;

    use super::{WireGuardHandler, WireGuardRuntime};
    use crate::proxy::http::AbortOnDrop;
    use crate::proxy::tailscale::TailscalePacketTransport;
    use crate::proxy::{PacketTransport, ProxyStream};

    const WG_TIMER_TICK: Duration = Duration::from_millis(250);
    const WG_RECV_BUF: usize = 65_535;
    const WG_TX_QUEUE: usize = 1024;
    const WG_NETSTACK_SHARDS: usize = 4;

    #[derive(Debug)]
    pub(super) struct WireGuardRuntimeState {
        node: Node,
        init_lock: tokio::sync::Mutex<()>,
        tunnel: Mutex<Option<Arc<LiveWgTunnel>>>,
        closed: AtomicBool,
    }

    impl WireGuardRuntimeState {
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
        ) -> anyhow::Result<Arc<LiveWgTunnel>> {
            if self.closed.load(Ordering::Acquire) {
                anyhow::bail!("WireGuard runtime is closed");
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
                anyhow::bail!("WireGuard runtime is closed");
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

            let tunnel = LiveWgTunnel::connect(&self.node, connect_timeout).await?;
            if self.closed.load(Ordering::Acquire) {
                tunnel.shutdown().await;
                anyhow::bail!("WireGuard runtime is closed");
            }
            *self.tunnel.lock() = Some(Arc::clone(&tunnel));
            Ok(tunnel)
        }
    }

    struct WgTunnelSink {
        tunn: Mutex<WgPeerTunn>,
        udp: Arc<tokio::net::UdpSocket>,
        tx: mpsc::Sender<Bytes>,
        reserved: Option<[u8; 3]>,
    }

    impl L3PacketSink for WgTunnelSink {
        fn send_packets(&self, pkts: &[Bytes]) -> Result<(), NetstackError> {
            let mut tunn = self.tunn.lock();
            for pkt in pkts {
                if let Some(wire) = tunn.handle_outgoing_packet(pkt.clone()) {
                    let wire = stamp_reserved(wire, self.reserved);
                    if self.udp.try_send(&wire).is_err() {
                        let _ = self.tx.try_send(wire);
                    }
                }
            }
            Ok(())
        }
    }

    pub(super) struct LiveWgTunnel {
        netstack: Arc<ShardedNetstack>,
        local_v4: Option<IpAddr>,
        local_v6: Option<IpAddr>,
        closed: Arc<AtomicBool>,
        shutdown_notify: Arc<Notify>,
        _driver: AbortOnDrop,
    }

    impl std::fmt::Debug for LiveWgTunnel {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("LiveWgTunnel")
                .field("local_v4", &self.local_v4)
                .field("local_v6", &self.local_v6)
                .field("closed", &self.closed.load(Ordering::Acquire))
                .finish_non_exhaustive()
        }
    }

    impl LiveWgTunnel {
        async fn connect(node: &Node, connect_timeout: Duration) -> anyhow::Result<Arc<Self>> {
            tokio::time::timeout(connect_timeout, Self::connect_inner(node, connect_timeout))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "WireGuard connect timed out")
                })?
        }

        async fn connect_inner(
            node: &Node,
            connect_timeout: Duration,
        ) -> anyhow::Result<Arc<Self>> {
            node.validate_protocol()?;
            let cfg = node
                .wireguard()
                .ok_or_else(|| anyhow::anyhow!("expected WireGuard outbound config"))?;
            let local_priv = cfg
                .private_key
                .as_deref()
                .and_then(decode_wireguard_key)
                .ok_or_else(|| anyhow::anyhow!("WireGuard invalid private_key"))?;
            let peer_pub = cfg
                .public_key
                .as_deref()
                .and_then(decode_wireguard_key)
                .ok_or_else(|| anyhow::anyhow!("WireGuard invalid public_key"))?;
            let psk = cfg.preshared_key.as_deref().and_then(decode_wireguard_key);
            let mut local_v4 = None;
            let mut local_v6 = None;
            for raw in &cfg.local_address {
                if let Some(ip) = parse_wireguard_local_ip(raw) {
                    match ip {
                        IpAddr::V4(_) if local_v4.is_none() => local_v4 = Some(ip),
                        IpAddr::V6(_) if local_v6.is_none() => local_v6 = Some(ip),
                        _ => {}
                    }
                }
            }
            anyhow::ensure!(
                local_v4.is_some() || local_v6.is_some(),
                "WireGuard requires at least one valid local_address"
            );

            let mtu = cfg.mtu.unwrap_or(1420).max(576);
            let resolution = crate::bootstrap::resolve(node.host());
            let (peer_ips, selection) =
                crate::runtime::flow_observation::observe_resolution(resolution).await;
            let peer_ip = peer_ips?
                .into_iter()
                .next()
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no WireGuard peer IP"))?;
            if let Some(selection) = selection {
                selection.selected_ip(peer_ip);
            }
            let peer_addr = SocketAddr::new(peer_ip, node.port);

            use crate::dialer::Dialer as _;
            let dialer = crate::dialer::OutboundDialer::from_node(node, Duration::from_secs(5));
            let std_sock = dialer.bind_udp_std(peer_addr.is_ipv6())?;
            let udp = Arc::new(tokio::net::UdpSocket::from_std(std_sock)?);
            udp.connect(peer_addr).await?;

            let tunn = WgPeerTunn::from_raw_keys(
                local_priv,
                peer_pub,
                psk,
                cfg.persistent_keepalive,
                false,
            );
            let (tx, mut rx) = mpsc::channel::<Bytes>(WG_TX_QUEUE);
            let sink = Arc::new(WgTunnelSink {
                tunn: Mutex::new(tunn),
                udp: Arc::clone(&udp),
                tx,
                reserved: cfg.reserved,
            });
            let netstack = ShardedNetstack::new(mtu, WG_NETSTACK_SHARDS, sink.clone());
            let shutdown_notify = Arc::new(Notify::new());
            let (ready_tx, mut ready_rx) = watch::channel(false);

            // Send the opening Noise initiation packet immediately.
            let initial = sink.tunn.lock().format_handshake_initiation(false);
            if let Some(pkt) = initial {
                let pkt = stamp_reserved(pkt, cfg.reserved);
                udp.send(&pkt).await?;
            }

            let driver_sink = Arc::clone(&sink);
            let driver_udp = Arc::clone(&udp);
            let driver_netstack = Arc::clone(&netstack);
            let closed = Arc::new(AtomicBool::new(false));
            let driver_closed = Arc::clone(&closed);
            let driver_shutdown = Arc::clone(&shutdown_notify);
            let reserved = cfg.reserved;

            let driver_task = async move {
                let mut recv_buf = vec![0u8; WG_RECV_BUF];
                let mut ticker = tokio::time::interval(WG_TIMER_TICK);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

                loop {
                    tokio::select! {
                        biased;
                        _ = driver_shutdown.notified() => break,
                        res = driver_udp.recv(&mut recv_buf) => {
                            let Ok(n) = res else {
                                break;
                            };
                            if n == 0 {
                                continue;
                            }
                            let msg_type = recv_buf[0];
                            if reserved.is_some() && n >= 4 && (1..=4).contains(&msg_type) {
                                recv_buf[1..4].fill(0);
                            }
                            let (outcome, queued) = {
                                let mut tunn = driver_sink.tunn.lock();
                                let outcome = tunn.handle_incoming_packet(&recv_buf[..n]);
                                let queued = if matches!(outcome, TunnResult::WriteToNetwork(_))
                                    && msg_type == 2
                                {
                                    tunn.drain_queued_packets()
                                } else {
                                    Vec::new()
                                };
                                (outcome, queued)
                            };
                            match outcome {
                                TunnResult::Done => {}
                                TunnResult::Err(err) => {
                                    debug!("WireGuard incoming packet error: {}", err);
                                }
                                TunnResult::WriteToNetwork(wire) => {
                                    let wire = stamp_reserved(wire, reserved);
                                    if driver_udp.send(&wire).await.is_err() {
                                        break;
                                    }
                                    if msg_type == 2 {
                                        let _ = ready_tx.send(true);
                                    }
                                    for pkt in queued {
                                        let pkt = stamp_reserved(pkt, reserved);
                                        if driver_udp.send(&pkt).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                                TunnResult::WriteToTunnel(plain) => {
                                    let _ = ready_tx.send(true);
                                    if !plain.is_empty() {
                                        driver_netstack.deliver_inbound(&plain);
                                    }
                                }
                            }
                        }
                        maybe_pkt = rx.recv() => {
                            let Some(pkt) = maybe_pkt else {
                                break;
                            };
                            if driver_udp.send(&pkt).await.is_err() {
                                break;
                            }
                        }
                        _ = ticker.tick() => {
                            let timer_pkt = {
                                let mut tunn = driver_sink.tunn.lock();
                                tunn.update_timers()
                            };
                            match timer_pkt {
                                Ok(Some(pkt)) => {
                                    let pkt = stamp_reserved(pkt, reserved);
                                    if driver_udp.send(&pkt).await.is_err() {
                                        break;
                                    }
                                }
                                Ok(None) => {}
                                Err(err) => {
                                    debug!("WireGuard timer expired session: {}", err);
                                    break;
                                }
                            }
                        }
                    }
                }
                driver_closed.store(true, Ordering::Release);
                driver_netstack.shutdown().await;
            };

            let abort = crate::runtime::spawn_owned(driver_task);
            if abort.is_none() {
                closed.store(true, Ordering::Release);
                netstack.shutdown().await;
                anyhow::bail!("WireGuard driver task owner is closed");
            }
            let tunnel = Arc::new(Self {
                netstack,
                local_v4,
                local_v6,
                closed,
                shutdown_notify,
                _driver: AbortOnDrop(abort),
            });

            if tokio::time::timeout(connect_timeout, async {
                while !*ready_rx.borrow() {
                    if ready_rx.changed().await.is_err() {
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionReset,
                            "WireGuard handshake driver stopped",
                        ));
                    }
                }
                Ok(())
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "WireGuard handshake timed out"))?
            .is_err()
            {
                tunnel.shutdown().await;
                anyhow::bail!("WireGuard handshake failed");
            }

            Ok(tunnel)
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

        fn local_ip_for(&self, dst: IpAddr) -> Option<IpAddr> {
            match dst {
                IpAddr::V4(_) => self.local_v4,
                IpAddr::V6(_) => self.local_v6,
            }
        }

        async fn resolve_target(
            &self,
            target: SocketAddr,
            target_domain: Option<&str>,
        ) -> anyhow::Result<(IpAddr, SocketAddr)> {
            if !target.ip().is_unspecified() {
                let src = self.local_ip_for(target.ip()).ok_or_else(|| {
                    anyhow::anyhow!(
                        "WireGuard tunnel lacks a local address matching target family {}",
                        target.ip()
                    )
                })?;
                return Ok((src, target));
            }
            let domain = target_domain.ok_or_else(|| {
                anyhow::anyhow!("WireGuard unspecified target IP requires target domain")
            })?;
            let ips = crate::bootstrap::resolve(domain).await?;
            for ip in ips {
                if let Some(src) = self.local_ip_for(ip) {
                    return Ok((src, SocketAddr::new(ip, target.port())));
                }
            }
            anyhow::bail!(
                "no resolved IP for '{}' matches WireGuard local address family",
                domain
            )
        }
    }

    fn stamp_reserved(pkt: Bytes, reserved: Option<[u8; 3]>) -> Bytes {
        let Some([r0, r1, r2]) = reserved else {
            return pkt;
        };
        if pkt.len() < 4 {
            return pkt;
        }
        let mut out = pkt.to_vec();
        out[1] = r0;
        out[2] = r1;
        out[3] = r2;
        Bytes::from(out)
    }

    struct EphemeralWgStream {
        stream: NetstackTcpStream,
        _tunnel: Arc<LiveWgTunnel>,
    }

    impl std::fmt::Debug for EphemeralWgStream {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("EphemeralWgStream")
                .field("local_port", &self.stream.local_port())
                .field("peer", &self.stream.peer_addr())
                .finish()
        }
    }

    impl AsyncRead for EphemeralWgStream {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.stream).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for EphemeralWgStream {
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

    struct EphemeralWgPacketTransport {
        inner: TailscalePacketTransport,
        _tunnel: Arc<LiveWgTunnel>,
    }

    impl std::fmt::Debug for EphemeralWgPacketTransport {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            self.inner.fmt(f)
        }
    }

    #[async_trait::async_trait]
    impl PacketTransport for EphemeralWgPacketTransport {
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

    pub(super) async fn dial_with_tunnel(
        tunnel: Arc<LiveWgTunnel>,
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
                Box::new(EphemeralWgStream {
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

    pub(super) async fn dial_udp_with_tunnel(
        tunnel: Arc<LiveWgTunnel>,
        target: SocketAddr,
        target_domain: Option<&str>,
        keep_tunnel_ref: bool,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        let (src_ip, resolved_target) = tunnel.resolve_target(target, target_domain).await?;
        let sock = tunnel
            .netstack
            .open_udp(src_ip, resolved_target)
            .map_err(|e| anyhow::anyhow!("WireGuard open_udp failed: {e}"))?;
        let inner = TailscalePacketTransport(sock);
        Ok(if keep_tunnel_ref {
            Arc::new(EphemeralWgPacketTransport {
                inner,
                _tunnel: tunnel,
            })
        } else {
            Arc::new(inner)
        })
    }

    pub(super) async fn dial(
        _handler: &WireGuardHandler,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        let tunnel = LiveWgTunnel::connect(node, connect_timeout).await?;
        dial_with_tunnel(tunnel, target, target_domain, connect_timeout, true).await
    }

    pub(super) async fn dial_runtime(
        _handler: &WireGuardHandler,
        runtime: &WireGuardRuntime,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        let tunnel = runtime.state.get_or_connect(connect_timeout).await?;
        dial_with_tunnel(tunnel, target, target_domain, connect_timeout, false).await
    }

    pub(super) async fn dial_udp(
        _handler: &WireGuardHandler,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        let tunnel = LiveWgTunnel::connect(node, connect_timeout).await?;
        dial_udp_with_tunnel(tunnel, target, target_domain, true).await
    }

    pub(super) async fn dial_udp_runtime(
        _handler: &WireGuardHandler,
        runtime: &WireGuardRuntime,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        let tunnel = runtime.state.get_or_connect(connect_timeout).await?;
        dial_udp_with_tunnel(tunnel, target, target_domain, false).await
    }

    pub(super) async fn warm(
        runtime: &WireGuardRuntime,
        connect_timeout: Duration,
    ) -> anyhow::Result<()> {
        let _ = runtime.state.get_or_connect(connect_timeout).await?;
        Ok(())
    }

    pub(super) async fn test_connectivity(node: &Node) -> bool {
        match LiveWgTunnel::connect(node, Duration::from_secs(5)).await {
            Ok(tunnel) => {
                tunnel.shutdown().await;
                true
            }
            Err(err) => {
                debug!(
                    "WireGuard connectivity test failed for {}: {}",
                    node.name, err
                );
                false
            }
        }
    }
}

#[async_trait]
impl TcpOutbound for WireGuardHandler {
    async fn dial(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        #[cfg(feature = "tailscale")]
        {
            live::dial(self, node, target, target_domain, connect_timeout).await
        }
        #[cfg(not(feature = "tailscale"))]
        {
            let _ = (node, target, target_domain, connect_timeout);
            anyhow::bail!("WireGuard outbound requires the 'tailscale' feature")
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
            if let crate::runtime::ProtocolRuntime::WireGuard(wg_rt) = &runtime.runtime {
                return live::dial_runtime(self, wg_rt, target, target_domain, connect_timeout)
                    .await;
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
impl PacketOutbound for WireGuardHandler {
    async fn dial_udp_transport(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        #[cfg(feature = "tailscale")]
        {
            live::dial_udp(self, node, target, target_domain, connect_timeout).await
        }
        #[cfg(not(feature = "tailscale"))]
        {
            let _ = (node, target, target_domain, connect_timeout);
            anyhow::bail!("WireGuard outbound requires the 'tailscale' feature")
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
            if let crate::runtime::ProtocolRuntime::WireGuard(wg_rt) = &runtime.runtime {
                return live::dial_udp_runtime(self, wg_rt, target, target_domain, connect_timeout)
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
impl WarmableOutbound for WireGuardHandler {
    async fn warm(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        connect_timeout: Duration,
        _requirement: WarmRequirement,
    ) -> anyhow::Result<()> {
        #[cfg(feature = "tailscale")]
        {
            if let crate::runtime::ProtocolRuntime::WireGuard(wg_rt) = &runtime.runtime {
                return live::warm(wg_rt, connect_timeout).await;
            }
            let _ = connect_timeout;
            Ok(())
        }
        #[cfg(not(feature = "tailscale"))]
        {
            let _ = (runtime, connect_timeout);
            anyhow::bail!("WireGuard outbound requires the 'tailscale' feature")
        }
    }
}

#[async_trait]
impl ProbeableOutbound for WireGuardHandler {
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
mod tests {
    use super::*;

    #[cfg(not(feature = "tailscale"))]
    #[tokio::test]
    async fn wireguard_without_tailscale_feature_returns_clear_error() {
        let handler = WireGuardHandler::new();
        let err = handler
            .dial(
                &Node::default(),
                "127.0.0.1:80".parse().unwrap(),
                None,
                Duration::from_secs(1),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("tailscale"));
    }

    #[cfg(feature = "tailscale")]
    #[tokio::test]
    async fn wireguard_loopback_handshake_tcp_and_udp_roundtrip() {
        use std::sync::Arc;

        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD as BASE64;
        use bytes::Bytes;
        use honk_config::node::{OutboundConfig, WireGuardConfig};
        use honk_tailscale::netstack::{L3PacketSink, NetstackError, ShardedNetstack};
        use honk_tailscale::wg::timers::{TunnResult, WgPeerTunn};
        use parking_lot::Mutex;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::sync::mpsc;

        fn gen_x25519() -> ([u8; 32], [u8; 32]) {
            let key = boring::pkey::PKey::generate(boring::pkey::Id::X25519).unwrap();
            let mut priv_k = [0u8; 32];
            let mut pub_k = [0u8; 32];
            key.raw_private_key(&mut priv_k).unwrap();
            key.raw_public_key(&mut pub_k).unwrap();
            (priv_k, pub_k)
        }

        let (client_priv, client_pub) = gen_x25519();
        let (server_priv, server_pub) = gen_x25519();
        let psk = [7u8; 32];
        let reserved = Some([0x11, 0x22, 0x33]);

        let server_udp = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let server_addr = server_udp.local_addr().unwrap();

        struct ServerSink {
            tunn: Mutex<WgPeerTunn>,
            peer: Mutex<Option<SocketAddr>>,
            tx: mpsc::UnboundedSender<(SocketAddr, Bytes)>,
        }

        impl L3PacketSink for ServerSink {
            fn send_packets(&self, pkts: &[Bytes]) -> Result<(), NetstackError> {
                let Some(peer) = *self.peer.lock() else {
                    return Ok(());
                };
                let mut tunn = self.tunn.lock();
                for pkt in pkts {
                    if let Some(wire) = tunn.handle_outgoing_packet(pkt.clone()) {
                        let _ = self.tx.send((peer, wire));
                    }
                }
                Ok(())
            }
        }

        let (tx, mut rx) = mpsc::unbounded_channel::<(SocketAddr, Bytes)>();
        let server_sink = Arc::new(ServerSink {
            tunn: Mutex::new(WgPeerTunn::from_raw_keys(
                server_priv,
                client_pub,
                Some(psk),
                None,
                false,
            )),
            peer: Mutex::new(None),
            tx,
        });
        let (tcp_tx, mut tcp_rx) = mpsc::channel(16);
        let (udp_tx, mut udp_rx) = mpsc::channel(16);
        let server_ns = ShardedNetstack::new_with_inbound(
            1420,
            2,
            Arc::clone(&server_sink) as Arc<dyn L3PacketSink>,
            tcp_tx,
            udp_tx,
        );

        let srv_sink_loop = Arc::clone(&server_sink);
        let srv_udp_loop = Arc::clone(&server_udp);
        let srv_ns_loop = Arc::clone(&server_ns);
        let srv_driver = tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            loop {
                tokio::select! {
                    res = srv_udp_loop.recv_from(&mut buf) => {
                        let Ok((n, src)) = res else { break };
                        if n < 4 { continue; }
                        assert_eq!(&buf[1..4], &[0x11, 0x22, 0x33]);
                        buf[1..4].fill(0);
                        *srv_sink_loop.peer.lock() = Some(src);
                        let outcome = srv_sink_loop.tunn.lock().handle_incoming_packet(&buf[..n]);
                        match outcome {
                            TunnResult::WriteToNetwork(wire) => {
                                let _ = srv_udp_loop.send_to(&wire, src).await;
                            }
                            TunnResult::WriteToTunnel(plain) if !plain.is_empty() => {
                                srv_ns_loop.deliver_inbound(&plain);
                            }
                            _ => {}
                        }
                    }
                    Some((dst, wire)) = rx.recv() => {
                        let _ = srv_udp_loop.send_to(&wire, dst).await;
                    }
                }
            }
        });

        let tcp_srv = tokio::spawn(async move {
            let mut conn = tcp_rx.recv().await.unwrap();
            let mut msg = [0u8; 7];
            conn.stream.read_exact(&mut msg).await.unwrap();
            assert_eq!(&msg, b"wg-ping");
            conn.stream.write_all(b"wg-pong").await.unwrap();
            conn.stream.shutdown().await.unwrap();
        });

        let mut node = Node {
            name: "wg-test".into(),
            address: server_addr.to_string(),
            host: server_addr.ip().to_string(),
            port: server_addr.port(),
            outbound: OutboundConfig::WireGuard(WireGuardConfig {
                private_key: Some(BASE64.encode(client_priv)),
                public_key: Some(BASE64.encode(server_pub)),
                preshared_key: Some(BASE64.encode(psk)),
                local_address: vec!["10.66.66.2/32".into()],
                mtu: Some(1420),
                reserved,
                persistent_keepalive: None,
                network: None,
            }),
            ..Default::default()
        };
        node.id = node.derive_id();

        let owner = crate::runtime::NodeRuntime::try_ephemeral_guarded(&node).unwrap();
        let runtime = owner.runtime();
        let handler = WireGuardHandler::new();
        handler
            .warm(
                Arc::clone(&runtime),
                Duration::from_secs(3),
                WarmRequirement::Session,
            )
            .await
            .unwrap();

        let exit_dst: SocketAddr = "93.184.216.34:8080".parse().unwrap();
        let mut proxied = handler
            .dial_runtime(Arc::clone(&runtime), exit_dst, None, Duration::from_secs(3))
            .await
            .unwrap();
        proxied.stream.write_all(b"wg-ping").await.unwrap();
        let mut reply = [0u8; 7];
        proxied.stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"wg-pong");
        tcp_srv.await.unwrap();

        let udp_sock = handler
            .dial_udp_transport_runtime(
                Arc::clone(&runtime),
                exit_dst,
                None,
                Duration::from_secs(3),
            )
            .await
            .unwrap();
        udp_sock.send_packet(b"udp-hi").await.unwrap();
        let pkt = udp_rx.recv().await.unwrap();
        assert_eq!(&pkt.payload[..], b"udp-hi");
        server_ns
            .send_udp_packet(pkt.dst, pkt.src, b"udp-ok")
            .unwrap();
        let mut udp_reply = [0u8; 64];
        let (n, from) = udp_sock.recv_packet(&mut udp_reply).await.unwrap();
        assert_eq!(from, exit_dst);
        assert_eq!(&udp_reply[..n], b"udp-ok");

        if let crate::runtime::ProtocolRuntime::WireGuard(wg_rt) = &runtime.runtime {
            wg_rt.close().await;
        }
        drop(runtime);
        drop(owner);
        server_ns.shutdown().await;
        srv_driver.abort();
    }
}
