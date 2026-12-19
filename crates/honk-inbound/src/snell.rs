//! Snell v4, v5 & v6 TCP + QUIC-proxy UDP server inbound.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use honk_adapter::PacketTransport;
use honk_config::inbound::{InboundUser, SnellInboundConfig};
use honk_outbound::proxy::snell::protocol::{
    COMMAND_CONNECT, COMMAND_CONNECT_V2, COMMAND_UDP, COMMAND_UDP_FORWARD, HEADER_VERSION,
    RESPONSE_ERROR, RESPONSE_PONG, RESPONSE_TUNNEL, is_zero_chunk,
};
use honk_outbound::proxy::snell::quic_proxy::{decode_quic_proxy_init, is_quic_looking};
use honk_outbound::proxy::snell::v4::{MAX_PAYLOAD_LENGTH as V4_MAX_PAYLOAD, V4Conn};
use honk_outbound::proxy::snell::v6::{
    MAX_RECORD_PAYLOAD as V6_MAX_PAYLOAD, SnellV6Mode, V6Codec, V6Conn,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, Semaphore, mpsc};
use tokio::task::JoinHandle;
use tracing::debug;

use crate::{InboundMeta, InboundRouter, TargetAddr, relay_bidirectional};

const COMMAND_PING: u8 = 0;
const MAX_UDP_SESSIONS: usize = 2048;
const MAX_CONN_UDP_SESSIONS: usize = 256;
const UDP_SESSION_IDLE_TTL: Duration = Duration::from_secs(60);
const QUIC_INIT_REPLAY_TTL: Duration = Duration::from_secs(90);
const QUIC_INIT_REPLAY_MAX_ENTRIES: usize = 16_384;
const QUIC_INIT_RATE_REFILL_PER_SEC: f64 = 10.0;
const QUIC_INIT_RATE_BURST: f64 = 20.0;
const QUIC_INIT_RATE_MAX_IPS: usize = 4_096;
const QUIC_INIT_RATE_STALE_TTL: Duration = Duration::from_secs(60);
const QUIC_INIT_KDF_MAX_CONCURRENT: usize = 4;

enum ServerSnellStream<S> {
    V4(V4Conn<S>),
    V6(V6Conn<S>),
}

impl<S> ServerSnellStream<S> {
    fn max_packet_frame_len(&self) -> usize {
        match self {
            Self::V4(_) => V4_MAX_PAYLOAD,
            Self::V6(_) => V6_MAX_PAYLOAD,
        }
    }

    fn set_coalesce_reads(&mut self, enabled: bool) {
        if let Self::V6(c) = self {
            c.set_coalesce_reads(enabled);
        }
    }

    fn stage_packet_frame(&mut self, buf: &[u8]) -> io::Result<()> {
        match self {
            Self::V4(c) => c.stage_packet_frame(buf),
            Self::V6(c) => c.stage_packet_frame(buf),
        }
    }

    async fn write_packet_frame(&mut self, buf: &[u8]) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.stage_packet_frame(buf)?;
        self.flush().await
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for ServerSnellStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::V4(c) => Pin::new(c).poll_read(cx, buf),
            Self::V6(c) => Pin::new(c).poll_read(cx, buf),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for ServerSnellStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::V4(c) => Pin::new(c).poll_write(cx, buf),
            Self::V6(c) => Pin::new(c).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::V4(c) => Pin::new(c).poll_flush(cx),
            Self::V6(c) => Pin::new(c).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::V4(c) => Pin::new(c).poll_shutdown(cx),
            Self::V6(c) => Pin::new(c).poll_shutdown(cx),
        }
    }
}

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub async fn spawn(
    cfg: SnellInboundConfig,
    listen: SocketAddr,
    router: Arc<dyn InboundRouter>,
) -> anyhow::Result<JoinHandle<()>> {
    let psk: Arc<[u8]> = Arc::from(
        cfg.password
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("snell inbound requires password (psk)"))?
            .as_bytes(),
    );
    let version = cfg.version.unwrap_or(4);
    let v6_mode = SnellV6Mode::parse(cfg.snell_mode.as_deref().unwrap_or("")).ok_or_else(|| {
        anyhow::anyhow!("invalid snell_mode (expected default, unshaped, or unsafe-raw)")
    })?;
    let users: Arc<Vec<InboundUser>> = Arc::new(cfg.users.clone());
    let listener = crate::bind_tcp_listener(listen).await?;
    let udp_sock = if cfg.udp && cfg.quic_proxy && version >= 5 {
        Some(Arc::new(UdpSocket::bind(listen).await?))
    } else {
        None
    };
    let name = cfg.tag.clone();

    Ok(tokio::spawn(async move {
        let _udp_guard = udp_sock.map(|sock| {
            let psk = Arc::clone(&psk);
            let users = Arc::clone(&users);
            let router = Arc::clone(&router);
            let name = name.clone();
            AbortOnDrop(tokio::spawn(async move {
                run_quic_proxy_udp(sock, psk, users, name, router).await;
            }))
        });

        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(pair) => pair,
                Err(err) => {
                    debug!(inbound = %name, error = %err, "snell accept error");
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            let psk = Arc::clone(&psk);
            let users = Arc::clone(&users);
            let router = Arc::clone(&router);
            let name = name.clone();
            tokio::spawn(async move {
                let conn = if version == 6 {
                    let codec = V6Codec::new(v6_mode, &psk);
                    ServerSnellStream::V6(V6Conn::new_stream(stream, psk, codec))
                } else {
                    ServerSnellStream::V4(V4Conn::new(stream, psk))
                };
                if let Err(err) = handle_snell_stream(conn, peer, &name, &users, router).await {
                    debug!(inbound = %name, %peer, error = %err, "snell client ended");
                }
            });
        }
    }))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn resolve_snell_user(users: &[InboundUser], presented: &[u8]) -> io::Result<Option<String>> {
    let text = std::str::from_utf8(presented)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid snell client_id UTF-8"))?;
    if users.is_empty() {
        return Ok(None);
    }
    users
        .iter()
        .find(|u| constant_time_eq(u.credential.as_bytes(), text.as_bytes()))
        .map(|u| Some(u.name.clone()))
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "unknown snell userkey"))
}

async fn handle_snell_stream<S>(
    mut conn: ServerSnellStream<S>,
    peer: SocketAddr,
    inbound_name: &str,
    users: &[InboundUser],
    router: Arc<dyn InboundRouter>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut hdr = [0u8; 3];
    conn.read_exact(&mut hdr).await?;
    if hdr[0] != HEADER_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported snell version",
        ));
    }
    let cmd = hdr[1];
    let client_id_len = hdr[2] as usize;
    let mut client_id = Vec::new();
    if client_id_len > 0 {
        client_id.resize(client_id_len, 0);
        conn.read_exact(&mut client_id).await?;
    }
    let auth_user = resolve_snell_user(users, &client_id)?;

    match cmd {
        COMMAND_PING => {
            conn.write_all(&[RESPONSE_PONG]).await?;
            conn.flush().await?;
            Ok(())
        }
        COMMAND_CONNECT | COMMAND_CONNECT_V2 => {
            let mut host_len = [0u8; 1];
            conn.read_exact(&mut host_len).await?;
            let mut host_bytes = vec![0u8; host_len[0] as usize];
            conn.read_exact(&mut host_bytes).await?;
            let mut port_bytes = [0u8; 2];
            conn.read_exact(&mut port_bytes).await?;

            let host = String::from_utf8(host_bytes)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid snell host"))?;
            let port = u16::from_be_bytes(port_bytes);
            let target = match host.parse::<IpAddr>() {
                Ok(ip) => TargetAddr::Ip(SocketAddr::new(ip, port)),
                Err(_) => TargetAddr::Domain(host, port),
            };

            let meta = InboundMeta {
                inbound_name: inbound_name.to_owned(),
                inbound_type: "snell",
                protocol: "snell",
                auth_user,
                src_addr: peer,
            };

            match router.open_tcp(&meta, &target).await {
                Ok(upstream) => {
                    conn.write_all(&[RESPONSE_TUNNEL]).await?;
                    conn.flush().await?;
                    relay_bidirectional(ZeroChunkEof::new(conn), upstream, inbound_name).await;
                    Ok(())
                }
                Err(err) => send_snell_error(&mut conn, err).await,
            }
        }
        COMMAND_UDP => {
            conn.set_coalesce_reads(false);
            conn.write_all(&[RESPONSE_TUNNEL]).await?;
            conn.flush().await?;
            let max_frame = conn.max_packet_frame_len();
            handle_snell_udp_loop(conn, max_frame, peer, inbound_name, auth_user, router).await
        }
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported snell command",
        )),
    }
}

async fn send_snell_error<S>(conn: &mut ServerSnellStream<S>, err: io::Error) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let msg = err.to_string();
    let msg_bytes = &msg.as_bytes()[..msg.len().min(255)];
    let mut resp = Vec::with_capacity(3 + msg_bytes.len());
    resp.push(RESPONSE_ERROR);
    resp.push(1);
    resp.push(msg_bytes.len() as u8);
    resp.extend_from_slice(msg_bytes);
    let _ = conn.write_all(&resp).await;
    let _ = conn.flush().await;
    Err(err)
}

async fn handle_snell_udp_loop<S>(
    mut conn: ServerSnellStream<S>,
    max_frame: usize,
    peer: SocketAddr,
    inbound_name: &str,
    auth_user: Option<String>,
    router: Arc<dyn InboundRouter>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    struct SnellUdpSession {
        transport: Arc<dyn PacketTransport>,
        last_active: Arc<parking_lot::Mutex<Instant>>,
        reply_task: JoinHandle<()>,
    }

    let (reply_tx, mut reply_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(256);
    let mut sessions: HashMap<TargetAddr, SnellUdpSession> = HashMap::new();
    let mut frame_buf = vec![0u8; max_frame];
    let meta = InboundMeta {
        inbound_name: inbound_name.to_owned(),
        inbound_type: "snell",
        protocol: "snell",
        auth_user,
        src_addr: peer,
    };

    loop {
        tokio::select! {
            read_res = conn.read(&mut frame_buf) => {
                let n = match read_res {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) if is_zero_chunk(&e) => break,
                    Err(e) => {
                        for (_, s) in sessions.drain() {
                            s.reply_task.abort();
                        }
                        return Err(e);
                    }
                };
                let Some((target, payload)) = parse_udp_request_frame(&frame_buf[..n]) else {
                    continue;
                };
                let transport = if let Some(s) = sessions.get(&target) {
                    *s.last_active.lock() = Instant::now();
                    Arc::clone(&s.transport)
                } else {
                    let Ok(t) = router.open_udp(&meta, &target).await else {
                        continue;
                    };
                    let last_active = Arc::new(parking_lot::Mutex::new(Instant::now()));
                    let t_recv = Arc::clone(&t);
                    let tx = reply_tx.clone();
                    let reply_active = Arc::clone(&last_active);
                    let reply_task = tokio::spawn(async move {
                        let mut rbuf = vec![0u8; 65535];
                        while let Ok((rn, src)) = t_recv.recv_packet(&mut rbuf).await {
                            *reply_active.lock() = Instant::now();
                            if tx.send((src, rbuf[..rn].to_vec())).await.is_err() {
                                break;
                            }
                        }
                    });
                    let now = Instant::now();
                    sessions.retain(|_, s| {
                        let alive =
                            now.saturating_duration_since(*s.last_active.lock()) < UDP_SESSION_IDLE_TTL;
                        if !alive {
                            s.reply_task.abort();
                        }
                        alive
                    });
                    while sessions.len() >= MAX_CONN_UDP_SESSIONS {
                        if let Some(oldest) = sessions
                            .iter()
                            .min_by_key(|(_, s)| *s.last_active.lock())
                            .map(|(k, _)| k.clone())
                            && let Some(evicted) = sessions.remove(&oldest)
                        {
                            evicted.reply_task.abort();
                        } else {
                            break;
                        }
                    }
                    if let Some(prev) = sessions.insert(
                        target,
                        SnellUdpSession {
                            transport: Arc::clone(&t),
                            last_active,
                            reply_task,
                        },
                    ) {
                        prev.reply_task.abort();
                    }
                    t
                };
                let _ = transport.send_packet(payload).await;
            }
            Some((src, payload)) = reply_rx.recv() => {
                let encoded = encode_udp_response_frame(src, &payload);
                if encoded.len() <= max_frame && conn.write_packet_frame(&encoded).await.is_err() {
                    break;
                }
            }
        }
    }

    for (_, s) in sessions.drain() {
        s.reply_task.abort();
    }
    Ok(())
}

fn parse_udp_request_frame(frame: &[u8]) -> Option<(TargetAddr, &[u8])> {
    if frame.len() < 5 || frame[0] != COMMAND_UDP_FORWARD {
        return None;
    }
    let host_len = frame[1] as usize;
    if host_len > 0 {
        let port_start = 2 + host_len;
        if frame.len() < port_start + 2 {
            return None;
        }
        let host = std::str::from_utf8(&frame[2..port_start]).ok()?;
        let port = u16::from_be_bytes([frame[port_start], frame[port_start + 1]]);
        let target = match host.parse::<IpAddr>() {
            Ok(ip) => TargetAddr::Ip(SocketAddr::new(ip, port)),
            Err(_) => TargetAddr::Domain(host.to_owned(), port),
        };
        return Some((target, &frame[port_start + 2..]));
    }
    match frame[2] {
        0x04 => {
            if frame.len() < 9 {
                return None;
            }
            let ip = Ipv4Addr::new(frame[3], frame[4], frame[5], frame[6]);
            let port = u16::from_be_bytes([frame[7], frame[8]]);
            Some((
                TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port)),
                &frame[9..],
            ))
        }
        0x06 => {
            if frame.len() < 21 {
                return None;
            }
            let mut raw = [0u8; 16];
            raw.copy_from_slice(&frame[3..19]);
            let ip = Ipv6Addr::from(raw);
            let port = u16::from_be_bytes([frame[19], frame[20]]);
            Some((
                TargetAddr::Ip(SocketAddr::new(IpAddr::V6(ip), port)),
                &frame[21..],
            ))
        }
        _ => None,
    }
}

fn encode_udp_response_frame(src: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 16 + 2 + payload.len());
    match src.ip() {
        IpAddr::V4(v4) => {
            out.push(0x04);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(0x06);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&src.port().to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Bounded TTL replay filter for Snell QUIC-proxy init packets (keyed by BLAKE3 digest).
struct QuicInitReplayFilter {
    ttl: Duration,
    max_entries: usize,
    entries: HashMap<[u8; 32], Instant>,
    order: VecDeque<([u8; 32], Instant)>,
}

impl QuicInitReplayFilter {
    fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            ttl,
            max_entries: max_entries.max(1),
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn check_and_insert(&mut self, pkt: &[u8], now: Instant) -> bool {
        let key: [u8; 32] = blake3::hash(pkt).into();

        while let Some(&(_, inserted_at)) = self.order.front() {
            if now.saturating_duration_since(inserted_at) >= self.ttl {
                if let Some((old_key, old_ts)) = self.order.pop_front()
                    && self.entries.get(&old_key) == Some(&old_ts)
                {
                    self.entries.remove(&old_key);
                }
            } else {
                break;
            }
        }

        if let Some(&inserted_at) = self.entries.get(&key)
            && now.saturating_duration_since(inserted_at) < self.ttl
        {
            return false;
        }

        while self.entries.len() >= self.max_entries {
            let Some((old_key, old_ts)) = self.order.pop_front() else {
                self.entries.clear();
                break;
            };
            if self.entries.get(&old_key) == Some(&old_ts) {
                self.entries.remove(&old_key);
            }
        }

        self.entries.insert(key, now);
        self.order.push_back((key, now));
        true
    }
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

struct IpTokenBucket {
    tokens: f64,
    last_refill: Instant,
}

/// Per-source-IP token bucket rate limiter for Snell QUIC-proxy init packets.
struct QuicInitRateLimiter {
    buckets: HashMap<IpAddr, IpTokenBucket>,
    refill_per_sec: f64,
    burst: f64,
    max_ips: usize,
    stale_ttl: Duration,
}

impl QuicInitRateLimiter {
    fn new(refill_per_sec: f64, burst: f64, max_ips: usize, stale_ttl: Duration) -> Self {
        Self {
            buckets: HashMap::new(),
            refill_per_sec,
            burst: burst.max(1.0),
            max_ips: max_ips.max(1),
            stale_ttl,
        }
    }

    fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        let ip = normalize_ip(ip);
        if !self.buckets.contains_key(&ip) && self.buckets.len() >= self.max_ips {
            let stale_ttl = self.stale_ttl;
            self.buckets
                .retain(|_, b| now.saturating_duration_since(b.last_refill) < stale_ttl);
            if self.buckets.len() >= self.max_ips {
                return false;
            }
        }

        let bucket = self.buckets.entry(ip).or_insert(IpTokenBucket {
            tokens: self.burst,
            last_refill: now,
        });
        let elapsed = now
            .saturating_duration_since(bucket.last_refill)
            .as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.refill_per_sec).min(self.burst);
        bucket.last_refill = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

struct QuicSession {
    target: TargetAddr,
    transport: Arc<dyn PacketTransport>,
    reply_task: JoinHandle<()>,
    last_used: Instant,
}

fn evict_quic_sessions(guard: &mut HashMap<SocketAddr, QuicSession>, now: Instant) {
    guard.retain(|_, s| {
        let alive = now.saturating_duration_since(s.last_used) < UDP_SESSION_IDLE_TTL;
        if !alive {
            s.reply_task.abort();
        }
        alive
    });
    while guard.len() >= MAX_UDP_SESSIONS {
        if let Some(oldest) = guard
            .iter()
            .min_by_key(|(_, s)| s.last_used)
            .map(|(&k, _)| k)
            && let Some(evicted) = guard.remove(&oldest)
        {
            evicted.reply_task.abort();
        } else {
            break;
        }
    }
}

async fn run_quic_proxy_udp(
    sock: Arc<UdpSocket>,
    psk: Arc<[u8]>,
    users: Arc<Vec<InboundUser>>,
    inbound_name: String,
    router: Arc<dyn InboundRouter>,
) {
    let sessions: Arc<Mutex<HashMap<SocketAddr, QuicSession>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut replay_filter =
        QuicInitReplayFilter::new(QUIC_INIT_REPLAY_TTL, QUIC_INIT_REPLAY_MAX_ENTRIES);
    let mut rate_limiter = QuicInitRateLimiter::new(
        QUIC_INIT_RATE_REFILL_PER_SEC,
        QUIC_INIT_RATE_BURST,
        QUIC_INIT_RATE_MAX_IPS,
        QUIC_INIT_RATE_STALE_TTL,
    );
    let kdf_sem = Arc::new(Semaphore::new(QUIC_INIT_KDF_MAX_CONCURRENT));
    let mut buf = vec![0u8; 65535];

    while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
        let pkt = &buf[..n];
        if n == 0 {
            continue;
        }
        let now = Instant::now();
        if is_quic_looking(pkt[0]) {
            let transport = {
                let mut guard = sessions.lock().await;
                guard.get_mut(&peer).map(|s| {
                    s.last_used = now;
                    Arc::clone(&s.transport)
                })
            };
            if let Some(t) = transport {
                let _ = t.send_packet(pkt).await;
            }
            continue;
        }

        if !rate_limiter.allow(peer.ip(), now) {
            continue;
        }
        if !replay_filter.check_and_insert(pkt, now) {
            continue;
        }
        let Ok(permit) = Arc::clone(&kdf_sem).try_acquire_owned() else {
            continue;
        };

        let pkt_owned = pkt.to_vec();
        let psk = Arc::clone(&psk);
        let users = Arc::clone(&users);
        let inbound_name = inbound_name.clone();
        let router = Arc::clone(&router);
        let sock = Arc::clone(&sock);
        let sessions = Arc::clone(&sessions);

        tokio::spawn(async move {
            let decoded =
                tokio::task::spawn_blocking(move || decode_quic_proxy_init(&psk, &pkt_owned)).await;
            drop(permit);
            let Ok(Ok((host, port, user_key, quic_payload))) = decoded else {
                return;
            };
            let Ok(auth_user) = resolve_snell_user(&users, &user_key) else {
                return;
            };
            let target = match host.parse::<IpAddr>() {
                Ok(ip) => TargetAddr::Ip(SocketAddr::new(ip, port)),
                Err(_) => TargetAddr::Domain(host, port),
            };

            let existing = {
                let mut guard = sessions.lock().await;
                if let Some(s) = guard.get_mut(&peer)
                    && s.target == target
                {
                    s.last_used = now;
                    Some(Arc::clone(&s.transport))
                } else {
                    None
                }
            };

            let transport = if let Some(t) = existing {
                t
            } else {
                let meta = InboundMeta {
                    inbound_name,
                    inbound_type: "snell",
                    protocol: "snell",
                    auth_user,
                    src_addr: peer,
                };
                let Ok(t) = router.open_udp(&meta, &target).await else {
                    return;
                };
                let t_recv = Arc::clone(&t);
                let sock_reply = Arc::clone(&sock);
                let reply_task = tokio::spawn(async move {
                    let mut rbuf = vec![0u8; 65535];
                    while let Ok((rn, _)) = t_recv.recv_packet(&mut rbuf).await {
                        if sock_reply.send_to(&rbuf[..rn], peer).await.is_err() {
                            break;
                        }
                    }
                });
                let mut guard = sessions.lock().await;
                evict_quic_sessions(&mut guard, now);
                if let Some(replaced) = guard.insert(
                    peer,
                    QuicSession {
                        target,
                        transport: Arc::clone(&t),
                        reply_task,
                        last_used: now,
                    },
                ) {
                    replaced.reply_task.abort();
                }
                t
            };

            let _ = transport.send_packet(&quic_payload).await;
        });
    }

    for (_, s) in sessions.lock().await.drain() {
        s.reply_task.abort();
    }
}

/// Surfaces the client's zero-chunk half-close as EOF, so the relay forwards
/// the shutdown upstream and keeps the download direction open.
struct ZeroChunkEof<S> {
    inner: S,
    eof: bool,
}

impl<S> ZeroChunkEof<S> {
    fn new(inner: S) -> Self {
        Self { inner, eof: false }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ZeroChunkEof<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.eof {
            return Poll::Ready(Ok(()));
        }
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Err(e)) if is_zero_chunk(&e) => {
                self.eof = true;
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ZeroChunkEof<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use honk_adapter::AsyncReadWrite;
    use honk_outbound::proxy::snell::protocol::{Snell, write_udp_header_with_user};
    use honk_outbound::proxy::snell::quic_proxy::encode_quic_proxy_init;
    use std::sync::Mutex as StdMutex;

    #[derive(Debug)]
    struct EchoUdpTransport(Arc<UdpSocket>, SocketAddr);

    #[async_trait]
    impl PacketTransport for EchoUdpTransport {
        fn relay_addr(&self) -> SocketAddr {
            self.1
        }
        async fn send_packet(&self, data: &[u8]) -> io::Result<()> {
            self.0.send_to(data, self.1).await.map(|_| ())
        }
        async fn recv_packet(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            self.0.recv_from(buf).await
        }
    }

    struct SnellTestRouter {
        echo_addr: SocketAddr,
        last_user: StdMutex<Option<String>>,
    }

    #[async_trait]
    impl InboundRouter for SnellTestRouter {
        async fn open_tcp(
            &self,
            _meta: &InboundMeta,
            _target: &TargetAddr,
        ) -> io::Result<Box<dyn AsyncReadWrite>> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "tcp unused"))
        }

        async fn open_udp(
            &self,
            meta: &InboundMeta,
            _target: &TargetAddr,
        ) -> io::Result<Arc<dyn PacketTransport>> {
            *self.last_user.lock().unwrap() = meta.auth_user.clone();
            let sock = UdpSocket::bind("127.0.0.1:0").await?;
            Ok(Arc::new(EchoUdpTransport(Arc::new(sock), self.echo_addr)))
        }
    }

    #[tokio::test]
    async fn zero_chunk_half_close_reads_as_eof_and_keeps_writes_open() {
        let (a, b) = tokio::io::duplex(8192);
        let psk: Arc<[u8]> = Arc::from(b"k".as_slice());
        let mut client = V4Conn::new(a, Arc::clone(&psk));
        let mut server = ZeroChunkEof::new(V4Conn::new(b, psk));

        client.write_all(b"abc").await.unwrap();
        std::future::poll_fn(|cx| Pin::new(&mut client).poll_write(cx, &[]))
            .await
            .unwrap();
        client.flush().await.unwrap();

        let mut got = Vec::new();
        server.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"abc");
        assert_eq!(server.read(&mut [0u8; 1]).await.unwrap(), 0);

        server.write_all(b"reply").await.unwrap();
        server.flush().await.unwrap();
        let mut reply = [0u8; 5];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"reply");
    }

    #[tokio::test]
    async fn snell_v5_command_udp_and_quic_proxy_roundtrip() {
        let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = udp_echo.local_addr().unwrap();
        let echo_handle = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
                let _ = udp_echo.send_to(&buf[..n], peer).await;
            }
        });

        let router = Arc::new(SnellTestRouter {
            echo_addr,
            last_user: StdMutex::new(None),
        });
        let psk: Arc<[u8]> = Arc::from(b"snell-test-psk".as_slice());
        let users = Arc::new(vec![InboundUser {
            name: "alice".into(),
            credential: "alice-key".into(),
            flow: None,
        }]);

        // 1. Test COMMAND_UDP over encrypted V4/V5 stream.
        let (c_io, s_io) = tokio::io::duplex(16 * 1024);
        let srv_users = Arc::clone(&users);
        let srv_router = Arc::clone(&router) as Arc<dyn InboundRouter>;
        let srv_psk = Arc::clone(&psk);
        let srv_task = tokio::spawn(async move {
            let conn = ServerSnellStream::V4(V4Conn::new(s_io, srv_psk));
            let _ = handle_snell_stream(
                conn,
                "127.0.0.1:1000".parse().unwrap(),
                "snell-in",
                &srv_users,
                srv_router,
            )
            .await;
        });

        let mut client = Snell::new(c_io, Arc::clone(&psk));
        write_udp_header_with_user(&mut client, Some("alice-key"))
            .await
            .unwrap();
        client.read_reply().await.unwrap();
        let mut uot = Vec::new();
        uot.push(COMMAND_UDP_FORWARD);
        uot.push(0);
        uot.push(0x04);
        uot.extend_from_slice(&match echo_addr.ip() {
            IpAddr::V4(v4) => v4.octets(),
            _ => unreachable!(),
        });
        uot.extend_from_slice(&echo_addr.port().to_be_bytes());
        uot.extend_from_slice(b"snell-uot-ping");
        client.write_packet_frame(&uot).await.unwrap();

        let mut rbuf = [0u8; 256];
        let n = tokio::time::timeout(Duration::from_secs(5), client.read(&mut rbuf))
            .await
            .expect("snell uot reply timeout")
            .unwrap();
        assert_eq!(&rbuf[7..n], b"snell-uot-ping");
        assert_eq!(router.last_user.lock().unwrap().as_deref(), Some("alice"));
        drop(client);
        let _ = srv_task.await;

        // 2. Test v5/v6 quic_proxy Init + short-header packet relay.
        let qp_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let qp_addr = qp_sock.local_addr().unwrap();
        let qp_task = tokio::spawn(run_quic_proxy_udp(
            qp_sock,
            Arc::clone(&psk),
            users,
            "snell-qp".into(),
            router,
        ));
        let cli_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cli_udp.connect(qp_addr).await.unwrap();

        let init_payload = [0xc3u8, 0x00, 0x00, 0x00, 0x01, 0xAA, 0xBB];
        let init = encode_quic_proxy_init(
            &psk,
            b"alice-key",
            &echo_addr.ip().to_string(),
            echo_addr.port(),
            &init_payload,
        )
        .unwrap();
        cli_udp.send(&init).await.unwrap();
        let mut got = [0u8; 64];
        let gn = tokio::time::timeout(Duration::from_secs(5), cli_udp.recv(&mut got))
            .await
            .expect("snell quic_proxy init reply timeout")
            .unwrap();
        assert_eq!(&got[..gn], &init_payload);

        let short_pkt = [0x41u8, 0x11, 0x22, 0x33];
        cli_udp.send(&short_pkt).await.unwrap();
        let sn = tokio::time::timeout(Duration::from_secs(5), cli_udp.recv(&mut got))
            .await
            .expect("snell quic_proxy short reply timeout")
            .unwrap();
        assert_eq!(&got[..sn], &short_pkt);

        qp_task.abort();
        echo_handle.abort();
    }

    #[test]
    fn resolve_snell_user_matches_credential_only_and_rejects_unauthenticated_identity() {
        let users = vec![InboundUser {
            name: "alice".into(),
            credential: "secret-alice-key".into(),
            flow: None,
        }];

        assert_eq!(
            resolve_snell_user(&users, b"secret-alice-key").unwrap(),
            Some("alice".to_owned())
        );

        let err = resolve_snell_user(&users, b"alice").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        assert_eq!(resolve_snell_user(&[], b"").unwrap(), None);
        assert_eq!(resolve_snell_user(&[], b"spoofed-user").unwrap(), None);
    }

    #[derive(Debug)]
    struct DummyUdpTransport;

    #[async_trait]
    impl PacketTransport for DummyUdpTransport {
        fn relay_addr(&self) -> SocketAddr {
            "127.0.0.1:0".parse().unwrap()
        }
        async fn send_packet(&self, _data: &[u8]) -> io::Result<()> {
            Ok(())
        }
        async fn recv_packet(&self, _buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            std::future::pending().await
        }
    }

    #[tokio::test]
    async fn snell_quic_session_eviction_aborts_expired_and_lru_reply_tasks() {
        let mut guard: HashMap<SocketAddr, QuicSession> = HashMap::new();
        let transport: Arc<dyn PacketTransport> = Arc::new(DummyUdpTransport);
        let now = Instant::now();

        // 1. Expired session removed by retain() must abort its reply_task (B-M8).
        let expired_peer = SocketAddr::from(([127, 0, 0, 1], 9000));
        let expired_task = tokio::spawn(std::future::pending::<()>());
        let expired_probe = expired_task.abort_handle();
        guard.insert(
            expired_peer,
            QuicSession {
                target: TargetAddr::Ip("1.1.1.1:443".parse().unwrap()),
                transport: Arc::clone(&transport),
                reply_task: expired_task,
                last_used: now - UDP_SESSION_IDLE_TTL - Duration::from_secs(1),
            },
        );

        evict_quic_sessions(&mut guard, now);
        tokio::task::yield_now().await;
        assert!(guard.is_empty());
        assert!(
            expired_probe.is_finished(),
            "retain eviction must abort expired reply_task"
        );

        // 2. Hard cap MAX_UDP_SESSIONS evicts oldest active session and aborts its reply_task.
        let mut oldest_probe = None;
        for i in 0..MAX_UDP_SESSIONS {
            let peer = SocketAddr::from(([127, 0, 0, 1], 10000 + i as u16));
            let reply_task = tokio::spawn(std::future::pending::<()>());
            if i == 0 {
                oldest_probe = Some(reply_task.abort_handle());
            }
            guard.insert(
                peer,
                QuicSession {
                    target: TargetAddr::Ip("1.1.1.1:443".parse().unwrap()),
                    transport: Arc::clone(&transport),
                    reply_task,
                    last_used: now - Duration::from_millis((MAX_UDP_SESSIONS - i) as u64),
                },
            );
        }

        evict_quic_sessions(&mut guard, now);
        tokio::task::yield_now().await;
        assert_eq!(guard.len(), MAX_UDP_SESSIONS - 1);
        assert!(!guard.contains_key(&SocketAddr::from(([127, 0, 0, 1], 10000))));
        assert!(
            oldest_probe.unwrap().is_finished(),
            "LRU eviction must abort oldest reply_task"
        );

        for (_, s) in guard.drain() {
            s.reply_task.abort();
        }
    }

    #[test]
    fn quic_init_replay_filter_rejects_duplicates_and_evicts_expired() {
        let mut filter = QuicInitReplayFilter::new(Duration::from_secs(90), 2);
        let t0 = Instant::now();
        let pkt_a = b"init-packet-a";
        let pkt_b = b"init-packet-b";
        let pkt_c = b"init-packet-c";

        assert!(filter.check_and_insert(pkt_a, t0));
        assert!(!filter.check_and_insert(pkt_a, t0 + Duration::from_secs(10)));
        assert!(filter.check_and_insert(pkt_b, t0 + Duration::from_secs(20)));
        assert!(!filter.check_and_insert(pkt_b, t0 + Duration::from_secs(30)));

        // Capacity bound (2) evicts oldest entry (pkt_a).
        assert!(filter.check_and_insert(pkt_c, t0 + Duration::from_secs(40)));
        assert!(!filter.check_and_insert(pkt_b, t0 + Duration::from_secs(41)));
        assert!(!filter.check_and_insert(pkt_c, t0 + Duration::from_secs(41)));

        // After TTL expires, previously seen entries are evicted and accepted again.
        let after_ttl = t0 + Duration::from_secs(140);
        assert!(filter.check_and_insert(pkt_b, after_ttl));
        assert!(filter.check_and_insert(pkt_c, after_ttl));
    }

    #[test]
    fn quic_init_rate_limiter_enforces_burst_refill_and_ipv4_mapped_normalization() {
        let mut limiter = QuicInitRateLimiter::new(10.0, 3.0, 2, Duration::from_secs(60));
        let t0 = Instant::now();
        let ip1: IpAddr = "198.51.100.1".parse().unwrap();
        let ip1_mapped: IpAddr = "::ffff:198.51.100.1".parse().unwrap();
        let ip2: IpAddr = "198.51.100.2".parse().unwrap();
        let ip3: IpAddr = "198.51.100.3".parse().unwrap();

        // Exhaust burst (3) across IPv4 and IPv4-mapped IPv6 forms of the same host.
        assert!(limiter.allow(ip1, t0));
        assert!(limiter.allow(ip1_mapped, t0));
        assert!(limiter.allow(ip1, t0));
        assert!(!limiter.allow(ip1, t0));

        // Refill 1 token after 100ms at 10/s.
        let t1 = t0 + Duration::from_millis(100);
        assert!(limiter.allow(ip1, t1));
        assert!(!limiter.allow(ip1, t1));

        // Bound max_ips (2): reject new active IP while existing buckets are fresh.
        assert!(limiter.allow(ip2, t1));
        assert!(!limiter.allow(ip3, t1));

        // Once existing entries become stale, prune allows new IP in.
        let t_stale = t1 + Duration::from_secs(61);
        assert!(limiter.allow(ip3, t_stale));
    }
}
