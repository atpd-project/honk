//! TUIC v5 proxy handler (QUIC)

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Context as _, anyhow};
use async_trait::async_trait;
use honk_config::node::Node;
use tokio::sync::mpsc;
use tracing::debug;

use crate::quic::defrag::Defragmenter;

#[cfg(windows)]
#[derive(Debug)]
struct TuicTcpStream {
    inner: crate::quic::QuicBiStream,
    read_defer: crate::proxy::hysteria2::ReadDefer,
}

#[cfg(windows)]
pub(crate) fn is_tcp_stream(stream: &dyn crate::proxy::AsyncReadWrite) -> bool {
    stream.as_any().is::<TuicTcpStream>()
}

#[cfg(windows)]
impl tokio::io::AsyncRead for TuicTcpStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        output: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if self.read_defer.should_defer() {
            let mut yield_now = std::pin::pin!(tokio::task::yield_now());
            let _ = std::future::Future::poll(yield_now.as_mut(), cx);
            return std::task::Poll::Pending;
        }
        let before = output.filled().len();
        let res = tokio::io::AsyncRead::poll_read(std::pin::Pin::new(&mut self.inner), cx, output);
        if res.is_ready() {
            self.read_defer.record(output.filled().len() - before);
        }
        res
    }
}

#[cfg(windows)]
impl tokio::io::AsyncWrite for TuicTcpStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        tokio::io::AsyncWrite::poll_write(std::pin::Pin::new(&mut self.inner), cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        tokio::io::AsyncWrite::poll_flush(std::pin::Pin::new(&mut self.inner), cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        tokio::io::AsyncWrite::poll_shutdown(std::pin::Pin::new(&mut self.inner), cx)
    }
}
use crate::quic::{QuicClient, QuicConnState, now_secs, recv_read_exact as read_exact};
use honk_transport::transport_quality::TransportQuality;

use crate::proxy::addr::SocksAddr;
use crate::proxy::{
    PacketOutbound, PacketTransport, ProbeableOutbound, ProxyStream, QuicSendToken, TcpOutbound,
    WarmableOutbound,
};
#[cfg(test)]
use honk_proto_tuic::CMD_CONNECT;
use honk_proto_tuic::{
    AUTH_GRACE, CMD_HEARTBEAT, CMD_PACKET, CONN_IDLE_TIMEOUT, HEARTBEAT_DATAGRAM,
    HEARTBEAT_INTERVAL, TUIC_VERSION, TuicAddr, UDP_SESSION_QUEUE_CAP, UdpInbound,
    decode_udp_message, encode_connect_header, encode_dissociate_header, encode_udp_packet,
    fragment_udp_packets, read_udp_message_stream,
};

type SessionMap = Arc<parking_lot::Mutex<HashMap<u16, mpsc::Sender<UdpInbound>>>>;

/// Per-QUIC-connection protocol state (demux maps, counters, task set).
struct TuicConnState {
    conn: quinn::Connection,
    /// UDP-over-stream fallback: the peer did not negotiate QUIC datagrams.
    udp_over_stream: bool,
    sessions: SessionMap,
    next_session: AtomicU32,
    /// Number of open TCP streams + UDP bridges on this connection.
    open: Arc<AtomicUsize>,
    /// Last activity (unix seconds) for the idle-connection reaper.
    last_activity: Arc<AtomicU64>,
    path_health: Arc<crate::quic::QuicPathHealth>,
    task_scope: crate::runtime::TaskScope,
}

impl QuicConnState for TuicConnState {
    fn touch(&self) {
        self.last_activity.store(now_secs(), Ordering::Relaxed);
    }

    fn open_counter(&self) -> &Arc<AtomicUsize> {
        &self.open
    }
    fn enable_telemetry(&self) {
        self.path_health.enable_telemetry();
    }
}

impl TuicConnState {
    fn new(
        conn: quinn::Connection,
        udp_relay_mode: Option<&str>,
        heartbeat_interval: Duration,
    ) -> Self {
        let sessions: SessionMap = Arc::new(parking_lot::Mutex::new(HashMap::new()));
        let path_health = crate::quic::QuicPathHealth::new(&conn);
        let state = Self {
            udp_over_stream: udp_relay_mode == Some("quic") || conn.max_datagram_size().is_none(),
            conn: conn.clone(),
            sessions: Arc::clone(&sessions),
            next_session: AtomicU32::new(0),
            open: Arc::new(AtomicUsize::new(0)),
            last_activity: Arc::new(AtomicU64::new(now_secs())),
            path_health: Arc::clone(&path_health),
            task_scope: crate::runtime::TaskScope::capture(),
        };
        let _ = crate::runtime::spawn_owned(Self::datagram_loop(
            conn.clone(),
            Arc::clone(&sessions),
            Arc::clone(&path_health),
        ));
        let _ = crate::runtime::spawn_owned(Self::uni_stream_loop(
            conn.clone(),
            Arc::clone(&sessions),
            Arc::clone(&path_health),
        ));
        crate::quic::spawn_quic_path_watchdog(conn.clone(), Arc::clone(&path_health));
        let open = Arc::downgrade(&state.open);
        let last_activity = Arc::downgrade(&state.last_activity);
        crate::quic::spawn_conn_reaper(
            conn,
            open,
            last_activity,
            heartbeat_interval,
            CONN_IDLE_TIMEOUT,
            if state.udp_over_stream {
                None
            } else {
                Some(Box::new(|conn: &quinn::Connection| {
                    !matches!(
                        conn.send_datagram(bytes::Bytes::from_static(HEARTBEAT_DATAGRAM)),
                        Err(quinn::SendDatagramError::ConnectionLost(_))
                    )
                }))
            },
        );
        state
    }

    fn alloc_session(&self) -> Option<u16> {
        self.next_session
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
                (next <= u16::MAX as u32).then_some(next + 1)
            })
            .ok()
            .map(|session| session as u16)
    }

    /// Inbound QUIC datagrams: PACKET frames are demultiplexed by session id
    /// (sing `loopMessages`, `client_packet.go:12-50`).
    async fn datagram_loop(
        conn: quinn::Connection,
        sessions: SessionMap,
        path_health: Arc<crate::quic::QuicPathHealth>,
    ) {
        loop {
            let data = match conn.read_datagram().await {
                Ok(data) => data,
                Err(_) => break,
            };
            if data.len() < 2 || data[0] != TUIC_VERSION {
                continue;
            }
            match data[1] {
                CMD_PACKET => {
                    if let Ok(msg) = decode_udp_message(&data[2..]) {
                        let tx = sessions.lock().get(&msg.session_id).cloned();
                        if let Some(tx) = tx
                            && let Err(tokio::sync::mpsc::error::TrySendError::Full(_)) =
                                tx.try_send(msg)
                        {
                            path_health.record_session_rx_drop();
                        }
                    }
                }
                CMD_HEARTBEAT => {}
                other => debug!("TUIC: ignoring unknown datagram command {other:#x}"),
            }
        }
        // Connection died: drop all session senders so bridges terminate.
        sessions.lock().clear();
    }

    /// Inbound uni streams carry one PACKET frame each in UDP-over-stream
    /// mode (sing `loopUniStreams`, `client_packet.go:52-93`).
    async fn uni_stream_loop(
        conn: quinn::Connection,
        sessions: SessionMap,
        path_health: Arc<crate::quic::QuicPathHealth>,
    ) {
        loop {
            let mut recv = match conn.accept_uni().await {
                Ok(recv) => recv,
                Err(_) => break,
            };
            let sessions = Arc::clone(&sessions);
            let path_health = Arc::clone(&path_health);
            let _ = crate::runtime::spawn_owned(async move {
                let mut head = [0u8; 2];
                if read_exact(&mut recv, &mut head).await.is_err() {
                    return;
                }
                if head[0] != TUIC_VERSION || head[1] != CMD_PACKET {
                    return;
                }
                if let Ok(msg) = read_udp_message_stream(&mut recv).await {
                    let tx = sessions.lock().get(&msg.session_id).cloned();
                    if let Some(tx) = tx
                        && let Err(tokio::sync::mpsc::error::TrySendError::Full(_)) =
                            tx.try_send(msg)
                    {
                        path_health.record_session_rx_drop();
                    }
                }
            });
        }
    }
}

struct TuicClient {
    quic: QuicClient<TuicConnState>,
    uuid: [u8; 16],
    password: String,
    udp_relay_mode: Option<String>,
    sing_udp_over_stream: bool,
    heartbeat_interval: Duration,
}

#[async_trait]
impl crate::runtime::QuicRuntimeClient for TuicClient {
    fn into_erased(self: Arc<Self>) -> Arc<dyn std::any::Any + Send + Sync> {
        self
    }

    async fn enable_metrics(&self, quality: Arc<TransportQuality>) {
        self.quic.enable_metrics(quality).await;
    }

    async fn force_close(&self) {
        self.quic.force_close().await;
    }

    async fn release_warm(&self) {
        self.quic.release_cached().await;
    }
}

impl TuicClient {
    async fn connection(
        &self,
        connect_timeout: Duration,
    ) -> anyhow::Result<(quinn::Connection, Arc<TuicConnState>)> {
        let uuid = self.uuid;
        let password = self.password.clone();
        let udp_relay_mode = self.udp_relay_mode.clone();
        let heartbeat_interval = self.heartbeat_interval;
        self.quic
            .connection_with_metrics_0rtt(connect_timeout, move |conn, zero_rtt| async move {
                if let Some(zero_rtt) = zero_rtt {
                    let auth_conn = conn.clone();
                    let _ = crate::runtime::spawn_owned(async move {
                        let _ = tokio::time::timeout(connect_timeout, zero_rtt).await;
                        if auth_conn.close_reason().is_none()
                            && crate::quic::exporter_auth(
                                &auth_conn,
                                &uuid,
                                &password,
                                TUIC_VERSION,
                                true,
                                Duration::ZERO,
                            )
                            .await
                            .is_err()
                        {
                            auth_conn.close(quinn::VarInt::from_u32(0), b"tuic auth failed");
                        }
                    });
                } else {
                    crate::quic::exporter_auth(
                        &conn,
                        &uuid,
                        &password,
                        TUIC_VERSION,
                        true,
                        AUTH_GRACE,
                    )
                    .await?;
                }
                Ok(TuicConnState::new(
                    conn,
                    udp_relay_mode.as_deref(),
                    heartbeat_interval,
                ))
            })
            .await
    }
}

/// TUIC proxy handler. Stateless: the per-server client (and its shared
/// QUIC connection) lives in the node's generation runtime.
#[derive(Debug, Default, Clone)]
pub struct TuicHandler;

impl TuicHandler {
    pub fn new() -> Self {
        Self
    }

    async fn build_client(
        &self,
        node: &Node,
        profiles: Option<Arc<crate::quic::AdaptiveFlowProfiles>>,
    ) -> anyhow::Result<Arc<TuicClient>> {
        let tuic = node.tuic().unwrap();
        let uuid_str = tuic
            .uuid
            .as_deref()
            .ok_or_else(|| anyhow!("TUIC node '{}': missing tuic_uuid", node.name))?;
        let uuid = uuid::Uuid::parse_str(uuid_str)
            .with_context(|| format!("TUIC node '{}': invalid uuid", node.name))?;
        let password = tuic.password.as_deref().unwrap_or("").to_string();
        let server_name = tuic
            .quic
            .tls
            .sni
            .clone()
            .unwrap_or_else(|| node.host().to_string());
        // ALPN override from the share link (`alpn=h3`, comma-separated);
        // servers configured without `tuic` in their ALPN list reject the
        // handshake at the TLS layer otherwise.
        let mut alpn: Vec<&[u8]> = tuic
            .alpn
            .as_deref()
            .into_iter()
            .flat_map(|value| value.split(','))
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::as_bytes)
            .collect();
        if alpn.is_empty() {
            alpn.push(b"tuic");
        }
        let heartbeat_interval = Duration::from_secs(
            tuic.heartbeat_interval
                .unwrap_or(HEARTBEAT_INTERVAL.as_secs())
                .max(1),
        );
        let options = crate::quic::QuicClientOptions {
            congestion: Some(crate::quic::congestion_factory_with_initial_window(
                tuic.congestion.as_deref(),
                Some(256 * 1024),
            )),
            // Keep both protocol and QUIC PING liveness in fallback mode.
            keep_alive: Some(heartbeat_interval),
            initial_rtt: Some(Duration::from_millis(20)),
            stream_receive_window: Some(tuic.init_stream_recv_window.unwrap_or(8 << 20)),
            conn_receive_window: Some(tuic.init_conn_recv_window.unwrap_or(20 << 20)),
            disable_mtu_discovery: tuic.quic.disable_mtu_discovery,
            max_udp_payload_size: tuic.quic.mtu,
            ..Default::default()
        };
        let config = crate::quic::client_config(node, &alpn, options).await?;
        let mtu = tuic.quic.mtu.unwrap_or(1452);
        let dialer =
            honk_transport::dialer::OutboundDialer::from_node(node, Duration::from_secs(5));
        let quic = QuicClient::new(node.host().to_string(), node.port, server_name, config)
            .with_flow_control_profiles(profiles)
            .with_max_udp_payload_size(mtu)
            .with_zero_rtt(tuic.zero_rtt);
        let quic = if dialer.has_custom_socket_options() {
            quic.with_endpoint_factory(move |ipv6| dialer.quic_endpoint(ipv6, mtu))
        } else {
            #[cfg(windows)]
            {
                quic.with_endpoint_factory(move |ipv6| {
                    crate::quic::on_quic_thread(|runtime| {
                        crate::quic::client_endpoint_with_runtime(ipv6, mtu, runtime)
                    })
                })
            }
            #[cfg(not(windows))]
            {
                quic
            }
        };
        Ok(Arc::new(TuicClient {
            quic,
            uuid: *uuid.as_bytes(),
            password,
            udp_relay_mode: tuic.udp_relay_mode.clone(),
            sing_udp_over_stream: tuic.udp_over_stream,
            heartbeat_interval,
        }))
    }

    async fn client_for_runtime(
        &self,
        runtime: &crate::runtime::NodeRuntime,
    ) -> anyhow::Result<Arc<TuicClient>> {
        let profiles = runtime.quic_flow_control_profiles()?;
        runtime
            .quic_client(|| self.build_client(runtime.node.as_ref(), Some(profiles)))
            .await
    }

    async fn dial_via_client(
        &self,
        client: Arc<TuicClient>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        let addr = TuicAddr::new(target, target_domain)?;
        let stream = crate::quic::dial_quic_stream(
            &client.quic,
            |timeout| {
                let client = Arc::clone(&client);
                async move { client.connection(timeout).await }
            },
            connect_timeout,
            move |conn| {
                let addr = addr.clone();
                async move {
                    let (mut send, recv) = conn.open_bi().await.context("TUIC: open stream")?;
                    let header = encode_connect_header(&addr);
                    send.write_all(&header)
                        .await
                        .context("TUIC: send CONNECT")?;
                    if let Some(observer) = crate::runtime::flow_observation::current() {
                        observer.milestone_once(
                            crate::runtime::flow_observation::Milestone::TargetRequestSent,
                        );
                    }
                    Ok((send, recv))
                }
            },
            |_| true,
            "TUIC",
        )
        .await?;
        #[cfg(windows)]
        let stream: Box<dyn crate::proxy::AsyncReadWrite> = Box::new(TuicTcpStream {
            inner: stream,
            read_defer: crate::proxy::hysteria2::ReadDefer::default(),
        });
        #[cfg(not(windows))]
        let stream: Box<dyn crate::proxy::AsyncReadWrite> = Box::new(stream);
        Ok(ProxyStream {
            stream,
            target_addr: target,
            target_domain: target_domain.map(str::to_string),
        })
    }

    async fn dial_udp_over_stream_via_client(
        &self,
        client: Arc<TuicClient>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        let request = crate::proxy::uot::request(false, target, target_domain)?;
        let stream = self
            .dial_via_client(
                client,
                SocketAddr::from(([0; 4], 0)),
                Some(crate::proxy::uot::MAGIC_ADDRESS),
                connect_timeout,
            )
            .await?;
        Ok(Arc::new(crate::proxy::uot::StreamUotTransport::new(
            stream.stream,
            target,
            target_domain.map(Box::from),
            request,
            None,
            None,
        )))
    }

    async fn dial_udp_transport_for_client(
        &self,
        client: Arc<TuicClient>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        if client.sing_udp_over_stream {
            return self
                .dial_udp_over_stream_via_client(client, target, target_domain, connect_timeout)
                .await;
        }
        Ok(self
            .udp_transport_via_client(client, target, target_domain, connect_timeout)
            .await?)
    }

    async fn udp_transport_via_client(
        &self,
        client: Arc<TuicClient>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Arc<TuicUdpTransport>> {
        let target_addr = TuicAddr::new(target, target_domain)?;
        loop {
            let (conn, state) = client.connection(connect_timeout).await?;
            let observation = honk_transport::session::ObservedSessionOpen::start();
            let Some(session_id) = state.alloc_session() else {
                observation.finish(crate::runtime::flow_observation::SessionEvent::OpenCapacity);
                client.quic.invalidate(&conn).await;
                continue;
            };
            state.touch();
            let (tx, rx) = mpsc::channel::<UdpInbound>(UDP_SESSION_QUEUE_CAP);
            state.sessions.lock().insert(session_id, tx);
            state.open.fetch_add(1, Ordering::Relaxed);
            observation.finish(crate::runtime::flow_observation::SessionEvent::OpenSucceeded);
            return Ok(Arc::new(TuicUdpTransport {
                state,
                session_id,
                packet_id: AtomicU16::new(0),
                rx: tokio::sync::Mutex::new(rx),
                defrag: tokio::sync::Mutex::new(Defragmenter::new(u16::MAX as usize)),
                target_addr,
                target,
                request_observer: parking_lot::Mutex::new(
                    crate::runtime::flow_observation::current(),
                ),
            }));
        }
    }

    pub async fn prepare_udp_source(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
        speculative: bool,
    ) -> anyhow::Result<crate::proxy::PreparedUdpTransport<TuicUdpTransport>> {
        if !speculative {
            let client = self.client_for_runtime(&runtime).await?;
            let transport = self
                .udp_transport_via_client(client, target, target_domain, connect_timeout)
                .await?;
            *transport.request_observer.lock() = None;
            return Ok(crate::proxy::PreparedUdpTransport::ready(transport));
        }
        let profiles = runtime.quic_flow_control_profiles()?;
        let client = self
            .build_client(runtime.node.as_ref(), Some(profiles))
            .await?;
        crate::proxy::prepare_detached_quic_transport(runtime, client, |client| async move {
            let transport = self
                .udp_transport_via_client(client, target, target_domain, connect_timeout)
                .await?;
            *transport.request_observer.lock() = None;
            Ok(transport)
        })
        .await
    }

    async fn send_udp(
        state: &TuicConnState,
        session_id: u16,
        packet_id: u16,
        addr: &TuicAddr,
        data: &[u8],
        admitted: Option<&AtomicBool>,
    ) -> anyhow::Result<()> {
        state.touch();
        if state.udp_over_stream {
            // One uni stream per packet (sing `writePacket` udpStream branch).
            let pkt = encode_udp_packet(session_id, packet_id, 1, 0, addr, data);
            let mut stream = state.conn.open_uni().await?;
            let mut remaining = pkt.as_slice();
            while !remaining.is_empty() {
                let written = stream.write(remaining).await?;
                if written == 0 {
                    return Err(io::Error::from(io::ErrorKind::WriteZero).into());
                }
                if let Some(admitted) = admitted {
                    admitted.store(true, Ordering::Release);
                }
                remaining = &remaining[written..];
            }
            stream.finish()?;
            return Ok(());
        }
        let max_datagram = state.conn.max_datagram_size().unwrap_or(1200);
        for pkt in fragment_udp_packets(session_id, packet_id, addr, data, max_datagram)? {
            state
                .conn
                .send_datagram_wait(bytes::Bytes::from(pkt))
                .await
                .map_err(io::Error::other)?;
            if let Some(admitted) = admitted {
                admitted.store(true, Ordering::Release);
            }
        }
        Ok(())
    }

    async fn send_dissociate(conn: &quinn::Connection, session_id: u16) {
        if let Ok(mut stream) = conn.open_uni().await {
            let buf = encode_dissociate_header(session_id);
            let _ = stream.write_all(&buf).await;
            let _ = stream.finish();
        }
    }
}

#[async_trait]
impl WarmableOutbound for TuicHandler {
    async fn warm(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        connect_timeout: Duration,
        _requirement: crate::proxy::WarmRequirement,
    ) -> anyhow::Result<()> {
        let warm = async {
            let client = self.client_for_runtime(&runtime).await?;
            client.connection(connect_timeout).await?;
            Ok(())
        };
        let warm = crate::runtime::flow_observation::without(warm);
        warm.await
    }
}

#[async_trait]
impl TcpOutbound for TuicHandler {
    async fn dial(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        let client = self.build_client(node, None).await?;
        self.dial_via_client(client, target, target_domain, connect_timeout)
            .await
    }

    async fn dial_runtime(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        let client = self.client_for_runtime(&runtime).await?;
        self.dial_via_client(client, target, target_domain, connect_timeout)
            .await
    }

    async fn dial_with_tcp(
        &self,
        _node: &Node,
        _target: SocketAddr,
        _target_domain: Option<&str>,
        _tcp: tokio::net::TcpStream,
        _connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        anyhow::bail!("TUIC runs over QUIC; a bare TCP connection cannot be reused")
    }
}

#[async_trait]
impl PacketOutbound for TuicHandler {
    async fn dial_udp_transport(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        let client = self.build_client(node, None).await?;
        self.dial_udp_transport_for_client(client, target, target_domain, connect_timeout)
            .await
    }

    async fn dial_udp_transport_runtime(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        let client = self.client_for_runtime(&runtime).await?;
        self.dial_udp_transport_for_client(client, target, target_domain, connect_timeout)
            .await
    }

    async fn dial_udp_transport_speculative_runtime(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<crate::proxy::PreparedUdpTransport> {
        let profiles = runtime.quic_flow_control_profiles()?;
        let client = self
            .build_client(runtime.node.as_ref(), Some(profiles))
            .await?;
        crate::proxy::prepare_detached_quic_transport(runtime, client, |client| async move {
            self.dial_udp_transport_for_client(client, target, target_domain, connect_timeout)
                .await
        })
        .await
    }
}

#[async_trait]
impl ProbeableOutbound for TuicHandler {
    async fn test_connectivity(&self, node: &Node) -> bool {
        match self.build_client(node, None).await {
            Ok(client) => match client.connection(Duration::from_secs(5)).await {
                Ok((conn, _)) => crate::quic::survives_auth_close_window(&conn).await,
                Err(_) => false,
            },
            Err(e) => {
                debug!("TUIC connectivity test failed for {}: {}", node.name, e);
                false
            }
        }
    }
}

/// Framed UDP transport over a TUIC session: PACKET frames go straight onto
/// the shared QUIC connection (datagrams, or uni streams when datagrams were
/// not negotiated) and inbound frames arrive through the connection's
/// session demux queue.
pub struct TuicUdpTransport {
    state: Arc<TuicConnState>,
    session_id: u16,
    packet_id: AtomicU16,
    rx: tokio::sync::Mutex<mpsc::Receiver<UdpInbound>>,
    defrag: tokio::sync::Mutex<Defragmenter>,
    target_addr: TuicAddr,
    target: SocketAddr,
    request_observer: parking_lot::Mutex<Option<crate::runtime::flow_observation::FlowObserver>>,
}

impl std::fmt::Debug for TuicUdpTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TuicUdpTransport")
            .field("session_id", &self.session_id)
            .field("target", &self.target)
            .finish()
    }
}

impl Drop for TuicUdpTransport {
    fn drop(&mut self) {
        self.state.sessions.lock().remove(&self.session_id);
        self.state.open.fetch_sub(1, Ordering::Relaxed);
        let conn = self.state.conn.clone();
        let session_id = self.session_id;
        let _ = self.state.task_scope.spawn(async move {
            TuicHandler::send_dissociate(&conn, session_id).await;
        });
    }
}

#[async_trait]
impl PacketTransport for TuicUdpTransport {
    fn relay_addr(&self) -> SocketAddr {
        self.target
    }
    fn allows_full_cone_replies(&self) -> bool {
        true
    }
    fn send_timeout(&self) -> Duration {
        self.state.path_health.send_timeout()
    }
    fn record_quic_send_started(&self) -> QuicSendToken {
        self.state.path_health.record_send_started(&self.state.conn)
    }
    fn record_quic_send_success(&self, token: QuicSendToken) {
        self.state
            .path_health
            .record_send_success(token, &self.state.conn);
    }
    fn record_quic_send_timeout(&self, token: QuicSendToken) {
        if self
            .state
            .path_health
            .record_send_timeout(token, &self.state.conn)
        {
            crate::quic::record_quic_send_timeout();
        }
    }
    fn record_quic_send_failure(&self, token: QuicSendToken) {
        self.state.path_health.record_send_failure(token);
    }

    fn quic_path_stalled(&self) -> bool {
        self.state.path_health.is_stalled()
    }
    fn send_timeout_is_congestion(&self) -> bool {
        !self.state.udp_over_stream
    }

    async fn send_packet(&self, data: &[u8]) -> io::Result<()> {
        self.send_to(self.target, self.target_domain(), data, None)
            .await
    }

    async fn recv_packet(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        loop {
            let msg = self.rx.lock().await.recv().await.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    crate::proxy::NodeFailure(
                        self.state
                            .conn
                            .close_reason()
                            .map(anyhow::Error::new)
                            .unwrap_or_else(|| anyhow::anyhow!("TUIC connection closed")),
                    ),
                )
            })?;
            let peer = match &msg.addr {
                TuicAddr::Addr(SocksAddr::V4(peer)) => Some((*peer).into()),
                TuicAddr::Addr(SocksAddr::V6(peer)) => Some((*peer).into()),
                TuicAddr::Addr(SocksAddr::Domain(domain, port)) => {
                    let Some(peer) = crate::proxy::addr::dialed_domain_peer(
                        self.target_domain(),
                        self.target,
                        domain,
                        *port,
                    ) else {
                        continue;
                    };
                    Some(peer)
                }
                TuicAddr::None if msg.frag_id != 0 => None,
                _ => continue,
            };
            let complete = self.defrag.lock().await.feed(
                msg.packet_id,
                msg.frag_id,
                msg.frag_total,
                peer,
                msg.data,
            );
            if let Some((data, peer)) = complete {
                let len = data.copy_to(buf).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "TUIC packet exceeds buffer")
                })?;
                return Ok((len, peer));
            }
        }
    }
}

impl TuicUdpTransport {
    pub fn server_addr(&self) -> SocketAddr {
        self.state.conn.remote_address()
    }

    fn target_domain(&self) -> Option<&str> {
        match &self.target_addr {
            TuicAddr::Addr(SocksAddr::Domain(domain, _)) => Some(domain),
            _ => None,
        }
    }

    pub async fn send_to(
        &self,
        target: SocketAddr,
        target_domain: Option<&str>,
        data: &[u8],
        admitted: Option<&AtomicBool>,
    ) -> io::Result<()> {
        if data.len() > u16::MAX as usize {
            return Err(crate::proxy::PacketRejection::InvalidSize.into());
        }
        let stored_domain = self.target_domain();
        let address;
        let addr = if target == self.target && target_domain == stored_domain {
            &self.target_addr
        } else {
            address = TuicAddr::new(target, target_domain)?;
            &address
        };
        let packet_id = self
            .packet_id
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        TuicHandler::send_udp(
            &self.state,
            self.session_id,
            packet_id,
            addr,
            data,
            admitted,
        )
        .await
        .map_err(|error| io::Error::other(crate::SharedError::new(error)))
        .map_err(crate::proxy::quic_carrier_io_error)?;
        let captured = self.request_observer.lock().take();
        if let Some(observer) = crate::runtime::flow_observation::current().or(captured) {
            observer.milestone_once(crate::runtime::flow_observation::Milestone::TargetRequestSent);
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
