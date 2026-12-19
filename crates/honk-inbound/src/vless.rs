use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use honk_adapter::PacketTransport;
use honk_config::inbound::VlessInboundConfig;
use rand::RngExt as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tracing::debug;

use crate::tls::{AcceptedTlsStream, ServerTlsAcceptor};
use crate::{InboundMeta, InboundRouter, TargetAddr, relay_bidirectional};

const VLESS_VERSION: u8 = 0;
const CMD_TCP: u8 = 1;
const CMD_UDP: u8 = 2;
const CMD_MUX: u8 = 3;

const XUDP_STATUS_NEW: u8 = 0x01;
const XUDP_STATUS_KEEP: u8 = 0x02;
const XUDP_STATUS_END: u8 = 0x03;
const XUDP_STATUS_KEEPALIVE: u8 = 0x04;
const XUDP_OPTION_DATA: u8 = 0x01;
const XUDP_NETWORK_UDP: u8 = 0x02;

const ATYP_IPV4: u8 = 1;
const ATYP_DOMAIN: u8 = 2;
const ATYP_IPV6: u8 = 3;

const VISION_FLOW: &str = "xtls-rprx-vision";
const VISION_CMD_CONTINUE: u8 = 0x00;
const VISION_CMD_END: u8 = 0x01;
const VISION_CMD_DIRECT: u8 = 0x02;

const MAX_UDP_SESSIONS: usize = 256;
const UDP_SESSION_IDLE_TTL: Duration = Duration::from_secs(60);

struct UdpSession {
    transport: Arc<dyn PacketTransport>,
    last_active: Arc<parking_lot::Mutex<Instant>>,
    reply_task: JoinHandle<()>,
}

fn evict_udp_sessions<K: Eq + std::hash::Hash + Clone>(
    sessions: &mut HashMap<K, UdpSession>,
    now: Instant,
) {
    sessions.retain(|_, s| {
        let alive = now.saturating_duration_since(*s.last_active.lock()) < UDP_SESSION_IDLE_TTL;
        if !alive {
            s.reply_task.abort();
        }
        alive
    });
    while sessions.len() >= MAX_UDP_SESSIONS {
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
}

struct VlessUser {
    name: String,
    uuid: [u8; 16],
    vision: bool,
}

pub async fn spawn(
    cfg: VlessInboundConfig,
    listen: SocketAddr,
    router: Arc<dyn InboundRouter>,
) -> anyhow::Result<JoinHandle<()>> {
    let default_vision = cfg.flow.as_deref() == Some(VISION_FLOW);
    let mut parsed_users = Vec::new();
    for u in cfg.effective_users() {
        let uuid = parse_uuid(&u.credential)
            .ok_or_else(|| anyhow::anyhow!("invalid VLESS uuid for user '{}'", u.name))?;
        let vision = default_vision || u.flow.as_deref() == Some(VISION_FLOW);
        parsed_users.push(VlessUser {
            name: u.name,
            uuid,
            vision,
        });
    }
    if parsed_users.is_empty() {
        anyhow::bail!("vless inbound requires at least one uuid/user");
    }
    let users = Arc::new(parsed_users);

    let tls_acceptor = ServerTlsAcceptor::from_tls_config(cfg.tls.as_ref(), "vless")?;
    let server_transport = crate::transport::ServerTransport::from_config(cfg.transport.as_ref())?;
    let mux_enabled = cfg.multiplex.as_ref().is_some_and(|m| m.enabled);

    let listener = crate::bind_tcp_listener(listen).await?;
    let name = cfg.tag.clone();
    Ok(tokio::spawn(async move {
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(pair) => pair,
                Err(err) => {
                    debug!(inbound = %name, error = %err, "vless accept error");
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            let router = Arc::clone(&router);
            let name = name.clone();
            let tls_acceptor = tls_acceptor.clone();
            let server_transport = server_transport.clone();
            let users = Arc::clone(&users);
            tokio::spawn(async move {
                if matches!(server_transport, crate::transport::ServerTransport::Raw) {
                    let res = match tls_acceptor {
                        Some(acceptor) => match acceptor.accept(stream).await {
                            Ok(Some(AcceptedTlsStream::Standard(tls_stream))) => {
                                handle_client(tls_stream, peer, &users, &name, mux_enabled, router)
                                    .await
                            }
                            Ok(Some(AcceptedTlsStream::Reality(tls_stream))) => {
                                handle_client(tls_stream, peer, &users, &name, mux_enabled, router)
                                    .await
                            }
                            Ok(None) => Ok(()),
                            Err(err) => {
                                debug!(inbound = %name, %peer, error = %err, "vless TLS accept failed");
                                return;
                            }
                        },
                        None => {
                            handle_client(stream, peer, &users, &name, mux_enabled, router).await
                        }
                    };
                    if let Err(err) = res {
                        debug!(inbound = %name, %peer, error = %err, "vless client ended");
                    }
                    return;
                }

                let carrier: Box<dyn honk_adapter::AsyncReadWrite> = match tls_acceptor {
                    Some(acceptor) => match acceptor.accept(stream).await {
                        Ok(Some(AcceptedTlsStream::Standard(s))) => Box::new(s),
                        Ok(Some(AcceptedTlsStream::Reality(s))) => Box::new(s),
                        Ok(None) => return,
                        Err(err) => {
                            debug!(inbound = %name, %peer, error = %err, "vless TLS accept failed");
                            return;
                        }
                    },
                    None => Box::new(stream),
                };
                let handler_name = name.clone();
                let handler: crate::transport::StreamHandler = Arc::new(move |logical| {
                    let users = Arc::clone(&users);
                    let router = Arc::clone(&router);
                    let name = handler_name.clone();
                    Box::pin(async move {
                        if let Err(err) =
                            handle_client(logical, peer, &users, &name, mux_enabled, router).await
                        {
                            debug!(inbound = %name, %peer, error = %err, "vless client ended");
                        }
                    })
                });
                if let Err(err) = server_transport.serve_connection(carrier, handler).await {
                    debug!(inbound = %name, %peer, error = %err, "vless transport ended");
                }
            });
        }
    }))
}

async fn handle_client<S>(
    stream: S,
    peer: SocketAddr,
    users: &[VlessUser],
    inbound_name: &str,
    mux_enabled: bool,
    router: Arc<dyn InboundRouter>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut stream = stream;
    if users.iter().any(|u| u.vision)
        && let Some(tls) = as_fast_tls_mut(&mut stream)
    {
        tls.set_one_record_per_read(true);
    }
    let mut reader = crate::HeadBuf::new(stream);
    let mut header = [0u8; 18];
    reader.read_exact(&mut header).await?;
    if header[0] != VLESS_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported VLESS version",
        ));
    }
    let matched_user = users
        .iter()
        .find(|u| constant_time_eq(&header[1..17], &u.uuid))
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "VLESS UUID mismatch"))?;
    debug!(inbound = inbound_name, user = %matched_user.name, %peer, "VLESS user authenticated");
    let expected_uuid = matched_user.uuid;
    let vision_enabled = matched_user.vision;
    let addons_len = header[17] as usize;
    let mut client_flow = None;
    if addons_len > 0 {
        let mut addons = vec![0u8; addons_len];
        reader.read_exact(&mut addons).await?;
        client_flow = parse_addons_flow(&addons);
    }

    let cmd = reader.read_u8().await?;
    let meta = InboundMeta {
        inbound_name: inbound_name.to_string(),
        inbound_type: "vless",
        protocol: "vless",
        auth_user: Some(matched_user.name.clone()),
        src_addr: peer,
    };

    if cmd == CMD_MUX {
        if let Some(tls) = as_fast_tls_mut(reader.get_mut()) {
            tls.set_one_record_per_read(false);
        }
        reader.finish_head();
        return handle_xudp(reader, meta, router).await;
    }

    let port = reader.read_u16().await?;
    let target = read_vless_addr(&mut reader, port).await?;

    if client_flow.as_deref() == Some(VISION_FLOW) && !vision_enabled {
        debug!(
            inbound = inbound_name,
            user = %matched_user.name,
            %peer,
            "VLESS client requested vision flow for user without vision enabled"
        );
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "vless vision flow is not enabled for this user",
        ));
    }
    let use_vision = vision_enabled;

    match cmd {
        CMD_TCP if mux_enabled && crate::mux::is_mux_target(&target) => {
            if let Some(tls) = as_fast_tls_mut(reader.get_mut()) {
                tls.set_one_record_per_read(false);
            }
            let (mut stream, head_buf, pos, len) = reader.into_parts();
            let leftover = head_buf[pos..len].to_vec();
            stream.write_all(&[VLESS_VERSION, 0x00]).await?;
            stream.flush().await?;
            crate::mux::serve_mux_session(
                crate::reality::PrependStream::new(stream, leftover),
                meta,
                router,
            )
            .await
        }
        CMD_TCP => {
            let mut upstream = router.open_tcp(&meta, &target).await?;
            let (mut stream, head_buf, pos, len) = reader.into_parts();
            let leftover = &head_buf[pos..len];
            if use_vision {
                relay_vision(stream, leftover, upstream, expected_uuid, inbound_name).await
            } else {
                if let Some(tls) = as_fast_tls_mut(&mut stream) {
                    tls.set_one_record_per_read(false);
                }
                if !leftover.is_empty() {
                    upstream.write_all(leftover).await?;
                    crate::relay_bidirectional_with_reply_prefix(
                        stream,
                        upstream,
                        &[VLESS_VERSION, 0x00],
                        inbound_name,
                    )
                    .await;
                } else {
                    stream.write_all(&[VLESS_VERSION, 0x00]).await?;
                    stream.flush().await?;
                    relay_bidirectional(stream, upstream, inbound_name).await;
                }
                Ok(())
            }
        }
        CMD_UDP => {
            if let Some(tls) = as_fast_tls_mut(reader.get_mut()) {
                tls.set_one_record_per_read(false);
            }
            if matches!(
                &target,
                TargetAddr::Domain(host, 0) if host.eq_ignore_ascii_case("sp.packet-addr.v2fly.arpa")
            ) {
                return handle_packetaddr_udp(reader, &meta, router).await;
            }
            reader.finish_head();
            let udp = router.open_udp(&meta, &target).await?;
            reader.write_all(&[VLESS_VERSION, 0x00]).await?;
            reader.flush().await?;
            let (mut reader, mut writer) = tokio::io::split(reader);
            let udp_recv = Arc::clone(&udp);
            let recv_task = tokio::spawn(async move {
                let mut buf = vec![0u8; 65535];
                loop {
                    let Ok((n, _src)) = udp_recv.recv_packet(&mut buf).await else {
                        break;
                    };
                    let Ok(len) = u16::try_from(n) else {
                        continue;
                    };
                    if writer.write_all(&len.to_be_bytes()).await.is_err() {
                        break;
                    }
                    if writer.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    if writer.flush().await.is_err() {
                        break;
                    }
                }
            });
            let mut len_buf = [0u8; 2];
            let mut pkt_buf = Vec::new();
            while reader.read_exact(&mut len_buf).await.is_ok() {
                let pkt_len = u16::from_be_bytes(len_buf) as usize;
                pkt_buf.resize(pkt_len, 0);
                if reader.read_exact(&mut pkt_buf).await.is_err() {
                    break;
                }
                if udp.send_packet(&pkt_buf).await.is_err() {
                    break;
                }
            }
            recv_task.abort();
            Ok(())
        }
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported VLESS command",
        )),
    }
}

async fn handle_packetaddr_udp<R>(
    mut stream: R,
    meta: &InboundMeta,
    router: Arc<dyn InboundRouter>,
) -> io::Result<()>
where
    R: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    stream.write_all(&[VLESS_VERSION, 0x00]).await?;
    stream.flush().await?;
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel::<(SocketAddr, Vec<u8>)>(256);
    let writer_task = tokio::spawn(async move {
        let mut frame = Vec::with_capacity(2048);
        while let Some((src, data)) = reply_rx.recv().await {
            let hdr_len = match src.ip() {
                IpAddr::V4(_) => 1 + 4 + 2,
                IpAddr::V6(_) => 1 + 16 + 2,
            };
            let Ok(total_len) = u16::try_from(hdr_len + data.len()) else {
                continue;
            };
            frame.clear();
            frame.extend_from_slice(&total_len.to_be_bytes());
            match src.ip() {
                IpAddr::V4(v4) => {
                    frame.push(0x01);
                    frame.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    frame.push(0x02);
                    frame.extend_from_slice(&v6.octets());
                }
            }
            frame.extend_from_slice(&src.port().to_be_bytes());
            frame.extend_from_slice(&data);
            if wr.write_all(&frame).await.is_err() || wr.flush().await.is_err() {
                break;
            }
        }
    });
    let mut sessions: HashMap<TargetAddr, UdpSession> = HashMap::new();
    let mut len_buf = [0u8; 2];
    let mut pkt_buf = Vec::new();
    while rd.read_exact(&mut len_buf).await.is_ok() {
        let pkt_len = u16::from_be_bytes(len_buf) as usize;
        pkt_buf.resize(pkt_len, 0);
        if rd.read_exact(&mut pkt_buf).await.is_err() {
            break;
        }
        let Some((&atyp, rest)) = pkt_buf.split_first() else {
            break;
        };
        let (ip, after_ip) = match atyp {
            0x01 if rest.len() >= 6 => {
                let octets: [u8; 4] = rest[..4].try_into().expect("4 bytes");
                (IpAddr::V4(Ipv4Addr::from(octets)), &rest[4..])
            }
            0x02 if rest.len() >= 18 => {
                let octets: [u8; 16] = rest[..16].try_into().expect("16 bytes");
                (IpAddr::V6(Ipv6Addr::from(octets)), &rest[16..])
            }
            _ => break,
        };
        let port = u16::from_be_bytes([after_ip[0], after_ip[1]]);
        let dst = TargetAddr::Ip(SocketAddr::new(ip, port));
        let payload = &after_ip[2..];
        let transport = if let Some(s) = sessions.get(&dst) {
            *s.last_active.lock() = Instant::now();
            Arc::clone(&s.transport)
        } else {
            let Ok(t) = router.open_udp(meta, &dst).await else {
                continue;
            };
            let last_active = Arc::new(parking_lot::Mutex::new(Instant::now()));
            let t_recv = Arc::clone(&t);
            let tx = reply_tx.clone();
            let reply_active = Arc::clone(&last_active);
            let reply_task = tokio::spawn(async move {
                let mut buf = vec![0u8; 65535];
                while let Ok((n, src)) = t_recv.recv_packet(&mut buf).await {
                    *reply_active.lock() = Instant::now();
                    if tx.send((src, buf[..n].to_vec())).await.is_err() {
                        break;
                    }
                }
            });
            evict_udp_sessions(&mut sessions, Instant::now());
            if let Some(prev) = sessions.insert(
                dst,
                UdpSession {
                    transport: Arc::clone(&t),
                    last_active,
                    reply_task,
                },
            ) {
                prev.reply_task.abort();
            }
            t
        };
        if transport.send_packet(payload).await.is_err() {
            break;
        }
    }
    writer_task.abort();
    for (_, s) in sessions.drain() {
        s.reply_task.abort();
    }
    Ok(())
}

async fn read_vless_addr<R: AsyncRead + Unpin>(
    reader: &mut R,
    port: u16,
) -> io::Result<TargetAddr> {
    let mut atyp = [0u8; 1];
    reader.read_exact(&mut atyp).await?;
    match atyp[0] {
        ATYP_IPV4 => {
            let mut ip = [0u8; 4];
            reader.read_exact(&mut ip).await?;
            Ok(TargetAddr::Ip(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(ip)),
                port,
            )))
        }
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            reader.read_exact(&mut len).await?;
            let mut host = vec![0u8; len[0] as usize];
            reader.read_exact(&mut host).await?;
            let host = String::from_utf8(host)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid domain UTF-8"))?;
            Ok(TargetAddr::Domain(host, port))
        }
        ATYP_IPV6 => {
            let mut ip = [0u8; 16];
            reader.read_exact(&mut ip).await?;
            Ok(TargetAddr::Ip(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(ip)),
                port,
            )))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid VLESS address type",
        )),
    }
}

fn parse_uuid(raw: &str) -> Option<[u8; 16]> {
    let hex: String = raw.chars().filter(|&c| c != '-').collect();
    if hex.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, chunk) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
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

/// Extract `flow` (protobuf field 1, length-delimited string) from VLESS addons.
fn parse_addons_flow(addons: &[u8]) -> Option<String> {
    if addons.len() < 2 || addons[0] != 0x0a {
        return None;
    }
    let len = addons[1] as usize;
    if 2 + len > addons.len() {
        return None;
    }
    std::str::from_utf8(&addons[2..2 + len])
        .ok()
        .map(ToOwned::to_owned)
}

fn as_fast_tls_mut<S: 'static>(
    stream: &mut S,
) -> Option<&mut honk_transport::tls::FastTlsStream<tokio::net::TcpStream>> {
    (stream as &mut dyn std::any::Any).downcast_mut()
}

mod vision_tls {
    use super::{VISION_CMD_CONTINUE, VISION_CMD_DIRECT, VISION_CMD_END};

    const INSPECT_LIMIT: usize = 64 * 1024;
    const MAX_FRAME_CONTENT: usize = 8170;
    const MAX_SERVER_HELLO: usize = 4096;
    const RECORD_CHANGE_CIPHER_SPEC: u8 = 20;
    const RECORD_HANDSHAKE: u8 = 22;
    const RECORD_APPLICATION_DATA: u8 = 23;
    const HANDSHAKE_SERVER_HELLO: u8 = 2;
    const EXTENSION_SUPPORTED_VERSIONS: u16 = 0x002b;
    const HELLO_RETRY_RANDOM: [u8; 32] = [
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8,
        0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8,
        0x33, 0x9c,
    ];

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    enum Verdict {
        #[default]
        Pending,
        Xtls,
        Ineligible,
    }

    #[derive(Default)]
    struct Records {
        header: [u8; 5],
        filled: usize,
        remaining: usize,
    }

    enum Step {
        Header { ended: Option<u8> },
        Content { record_type: u8, last: bool },
        Invalid,
    }

    impl Records {
        fn next(&mut self, data: &[u8]) -> (usize, Step) {
            if self.filled < self.header.len() {
                let used = (self.header.len() - self.filled).min(data.len());
                self.header[self.filled..self.filled + used].copy_from_slice(&data[..used]);
                self.filled += used;
                if self.filled < self.header.len() {
                    return (used, Step::Header { ended: None });
                }
                if !(20..=23).contains(&self.header[0]) || self.header[1] != 3 {
                    return (used, Step::Invalid);
                }
                self.remaining = u16::from_be_bytes([self.header[3], self.header[4]]) as usize;
                let ended = (self.remaining == 0).then_some(self.header[0]);
                if ended.is_some() {
                    self.filled = 0;
                }
                return (used, Step::Header { ended });
            }
            let record_type = self.header[0];
            let used = self.remaining.min(data.len());
            self.remaining -= used;
            let last = self.remaining == 0;
            if last {
                self.filled = 0;
            }
            (used, Step::Content { record_type, last })
        }
    }

    fn parse_server_hello(body: &[u8]) -> Option<Option<(bool, u16)>> {
        let random: [u8; 32] = body.get(2..34)?.try_into().ok()?;
        let session_len = *body.get(34)? as usize;
        let mut offset = 35 + session_len;
        let cipher = u16::from_be_bytes(body.get(offset..offset + 2)?.try_into().ok()?);
        offset += 3;
        if random == HELLO_RETRY_RANDOM {
            return Some(None);
        }
        let mut tls13 = false;
        if let Some(length) = body.get(offset..offset + 2) {
            let end = offset + 2 + u16::from_be_bytes([length[0], length[1]]) as usize;
            let mut extensions = body.get(offset + 2..end)?;
            while !extensions.is_empty() {
                let kind = u16::from_be_bytes(extensions.get(..2)?.try_into().ok()?);
                let size = u16::from_be_bytes(extensions.get(2..4)?.try_into().ok()?) as usize;
                let value = extensions.get(4..4 + size)?;
                tls13 |= kind == EXTENSION_SUPPORTED_VERSIONS && value == [3, 4];
                extensions = &extensions[4 + size..];
            }
        }
        Some(Some((tls13, cipher)))
    }

    #[derive(Default)]
    pub(super) struct VisionServerObserver {
        records: Records,
        message: Vec<u8>,
        verdict: Verdict,
        inspected: usize,
        done: bool,
    }

    pub(super) struct FramePlan {
        pub(super) take: usize,
        pub(super) cmd: u8,
    }

    impl VisionServerObserver {
        fn observe_handshake(&mut self, record_type: u8, bytes: &[u8]) {
            if self.verdict != Verdict::Pending {
                return;
            }
            match record_type {
                RECORD_HANDSHAKE => {
                    let room = (4 + MAX_SERVER_HELLO).saturating_sub(self.message.len());
                    self.message
                        .extend_from_slice(&bytes[..bytes.len().min(room)]);
                    while self.verdict == Verdict::Pending && self.message.len() >= 4 {
                        let len = u32::from_be_bytes([
                            0,
                            self.message[1],
                            self.message[2],
                            self.message[3],
                        ]) as usize;
                        if self.message[0] != HANDSHAKE_SERVER_HELLO || len > MAX_SERVER_HELLO {
                            self.verdict = Verdict::Ineligible;
                            self.message.clear();
                            return;
                        }
                        if self.message.len() < 4 + len {
                            return;
                        }
                        match parse_server_hello(&self.message[4..4 + len]) {
                            Some(None) => {
                                self.message.drain(..4 + len);
                            }
                            Some(Some((tls13, cipher))) => {
                                self.verdict = if tls13 && (0x1301..=0x1304).contains(&cipher) {
                                    Verdict::Xtls
                                } else {
                                    Verdict::Ineligible
                                };
                                self.message.clear();
                            }
                            None => {
                                self.verdict = Verdict::Ineligible;
                                self.message.clear();
                            }
                        }
                    }
                }
                RECORD_CHANGE_CIPHER_SPEC => {}
                _ => {
                    self.verdict = Verdict::Ineligible;
                    self.message.clear();
                }
            }
        }

        pub(super) fn plan(&mut self, data: &[u8], direct_capable: bool) -> FramePlan {
            let data = &data[..data.len().min(MAX_FRAME_CONTENT)];
            if self.done || self.verdict == Verdict::Ineligible {
                self.done = true;
                return FramePlan {
                    take: data.len(),
                    cmd: VISION_CMD_END,
                };
            }
            let mut offset = 0;
            while offset < data.len() {
                let (used, step) = self.records.next(&data[offset..]);
                let slice = &data[offset..offset + used];
                offset += used;
                let ended = match step {
                    Step::Invalid => {
                        self.verdict = Verdict::Ineligible;
                        self.message.clear();
                        self.done = true;
                        return FramePlan {
                            take: data.len(),
                            cmd: VISION_CMD_END,
                        };
                    }
                    Step::Header { ended } => ended,
                    Step::Content { record_type, last } => {
                        self.observe_handshake(record_type, slice);
                        if self.verdict == Verdict::Ineligible {
                            self.done = true;
                            return FramePlan {
                                take: data.len(),
                                cmd: VISION_CMD_END,
                            };
                        }
                        last.then_some(record_type)
                    }
                };
                if ended == Some(RECORD_APPLICATION_DATA) && self.verdict == Verdict::Xtls {
                    self.done = true;
                    return FramePlan {
                        take: offset,
                        cmd: if direct_capable {
                            VISION_CMD_DIRECT
                        } else {
                            VISION_CMD_END
                        },
                    };
                }
            }
            self.inspected += data.len();
            if self.inspected >= INSPECT_LIMIT {
                self.done = true;
                return FramePlan {
                    take: data.len(),
                    cmd: VISION_CMD_END,
                };
            }
            FramePlan {
                take: data.len(),
                cmd: VISION_CMD_CONTINUE,
            }
        }
    }
}

/// XTLS Vision server-side framing:
/// - Client -> Upstream: strips leading 16-byte UUID and Vision padding headers
///   (`command`, `content_len`, `padding_len`) until `END` (1) or `DIRECT` (2),
///   switching the client read half to raw TCP on `DIRECT`.
/// - Upstream -> Client: sends VLESS response `[0, 0]` + 16-byte UUID + Vision
///   frames; when outer TLS 1.3 supports raw offload and inner traffic negotiates
///   TLS 1.3 (`ServerHello` + `ApplicationData`), switches `u2c` via `DIRECT` (2)
///   so a bidirectional `DIRECT` connection hands off to `splice(2)` on Linux.
async fn relay_vision<S, U>(
    mut client: S,
    leftover: &[u8],
    mut upstream: U,
    uuid: [u8; 16],
    #[cfg_attr(not(target_os = "linux"), allow(unused_variables))] inbound_name: &str,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + 'static,
    U: AsyncRead + AsyncWrite + Unpin + 'static,
{
    const RAW_BUF_SIZE: usize = 256 * 1024;

    enum C2uState {
        NeedUuid {
            buf: [u8; 16],
            filled: usize,
        },
        NeedHdr {
            buf: [u8; 5],
            filled: usize,
        },
        ForwardContent {
            buf: Vec<u8>,
            filled: usize,
            total: usize,
            written: usize,
            cmd: u8,
            pad_len: usize,
        },
        SkipPad {
            rem: usize,
            cmd: u8,
        },
        ForwardRawPrefix {
            buf: [u8; 16],
            pos: usize,
        },
        FlushLeftover,
        Raw {
            buf: Vec<u8>,
            pos: usize,
            cap: usize,
            need_flush: bool,
        },
        Shutdown,
        Done,
    }

    enum U2cState {
        ReadFrame {
            sent_header: bool,
        },
        WriteFrame {
            frame: Vec<u8>,
            pos: usize,
            eof_after: bool,
            cmd: u8,
        },
        FlushFrame {
            eof_after: bool,
            cmd: u8,
        },
        Raw {
            buf: Vec<u8>,
            pos: usize,
            cap: usize,
            need_flush: bool,
        },
        ShutdownClient,
        Done,
    }

    enum VisionHandoff {
        Bidi,
        U2cOnly,
        C2uOnly,
        Done,
    }

    fn poll_read_c2u<S: AsyncRead + Unpin>(
        leftover: &[u8],
        leftover_off: &mut usize,
        client: &mut S,
        cx: &mut Context<'_>,
        dst: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if *leftover_off < leftover.len() {
            let n = (leftover.len() - *leftover_off).min(dst.len());
            dst[..n].copy_from_slice(&leftover[*leftover_off..*leftover_off + n]);
            *leftover_off += n;
            return Poll::Ready(Ok(n));
        }
        let mut rb = ReadBuf::new(dst);
        ready!(Pin::new(client).poll_read(cx, &mut rb))?;
        Poll::Ready(Ok(rb.filled().len()))
    }

    let mut leftover_off = 0usize;
    let mut c2u_direct = false;
    let mut u2c_direct = false;
    let mut u2c_observer = vision_tls::VisionServerObserver::default();
    let mut u2c_tail = Vec::new();
    let mut u2c_tail_off = 0usize;
    let mut c2u = C2uState::NeedUuid {
        buf: [0u8; 16],
        filled: 0,
    };
    let mut u2c = U2cState::ReadFrame { sent_header: false };
    let mut first_buf = [0u8; 8192];
    let mut pad_scratch = [0u8; 4096];
    let mut c2u_content_buf = Vec::new();
    let mut c2u_raw_buf = Vec::new();
    let mut u2c_raw_buf = Vec::new();

    fn finish_c2u_cmd<S: 'static>(
        cmd: u8,
        client: &mut S,
        c2u_direct: &mut bool,
    ) -> io::Result<C2uState> {
        match cmd {
            VISION_CMD_CONTINUE => Ok(C2uState::NeedHdr {
                buf: [0u8; 5],
                filled: 0,
            }),
            VISION_CMD_END => {
                if let Some(tls) = as_fast_tls_mut(client) {
                    tls.set_one_record_per_read(false);
                }
                Ok(C2uState::FlushLeftover)
            }
            VISION_CMD_DIRECT => {
                if let Some(tls) = as_fast_tls_mut(client) {
                    if !tls.can_direct_tcp() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "VISION_CMD_DIRECT on non-TLS1.3 fast stream",
                        ));
                    }
                    tls.enable_direct_rx();
                    *c2u_direct = true;
                }
                Ok(C2uState::FlushLeftover)
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown VLESS Vision padding command {cmd}"),
            )),
        }
    }

    fn build_u2c_frame(sent_header: bool, uuid: &[u8; 16], cmd: u8, payload: &[u8]) -> Vec<u8> {
        let pad_len: usize = if payload.len() < 900 {
            rand::rng().random_range(16..=64)
        } else {
            0
        };
        let mut frame = Vec::with_capacity(
            (if sent_header { 0 } else { 2 + 16 }) + 5 + payload.len() + pad_len,
        );
        if !sent_header {
            frame.extend_from_slice(&[VLESS_VERSION, 0x00]);
            frame.extend_from_slice(uuid);
        }
        frame.push(cmd);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(&(pad_len as u16).to_be_bytes());
        frame.extend_from_slice(payload);
        if pad_len > 0 {
            let start = frame.len();
            frame.resize(start + pad_len, 0);
            rand::rng().fill(&mut frame[start..]);
        }
        frame
    }

    let handoff = tokio::task::coop::unconstrained(std::future::poll_fn(|cx| {
        loop {
            if matches!(c2u, C2uState::Raw { pos, cap, .. } if pos == cap)
                && matches!(u2c, U2cState::Raw { pos, cap, .. } if pos == cap)
            {
                if let C2uState::Raw { need_flush, .. } = &mut c2u
                    && *need_flush
                {
                    ready!(Pin::new(&mut upstream).poll_flush(cx))?;
                    *need_flush = false;
                }
                if let U2cState::Raw { need_flush, .. } = &mut u2c
                    && *need_flush
                {
                    ready!(Pin::new(&mut client).poll_flush(cx))?;
                    *need_flush = false;
                }
                return Poll::Ready(Ok::<VisionHandoff, io::Error>(VisionHandoff::Bidi));
            }
            if matches!(c2u, C2uState::Done)
                && matches!(u2c, U2cState::Raw { pos, cap, .. } if pos == cap)
            {
                if let U2cState::Raw { need_flush, .. } = &mut u2c
                    && *need_flush
                {
                    ready!(Pin::new(&mut client).poll_flush(cx))?;
                    *need_flush = false;
                }
                return Poll::Ready(Ok(VisionHandoff::U2cOnly));
            }
            if matches!(u2c, U2cState::Done)
                && matches!(c2u, C2uState::Raw { pos, cap, .. } if pos == cap)
            {
                if let C2uState::Raw { need_flush, .. } = &mut c2u
                    && *need_flush
                {
                    ready!(Pin::new(&mut upstream).poll_flush(cx))?;
                    *need_flush = false;
                }
                return Poll::Ready(Ok(VisionHandoff::C2uOnly));
            }
            if matches!(c2u, C2uState::Done) && matches!(u2c, U2cState::Done) {
                return Poll::Ready(Ok(VisionHandoff::Done));
            }

            // Step u2c until it waits on I/O or reaches handoff/Done.
            let mut u2c_pending = false;
            loop {
                match &mut u2c {
                    U2cState::ReadFrame { sent_header } => {
                        let sent_header = *sent_header;
                        let direct_capable =
                            as_fast_tls_mut(&mut client).is_some_and(|tls| tls.can_direct_tcp());
                        if u2c_tail_off < u2c_tail.len() {
                            let plan = u2c_observer.plan(&u2c_tail[u2c_tail_off..], direct_capable);
                            let frame = build_u2c_frame(
                                sent_header,
                                &uuid,
                                plan.cmd,
                                &u2c_tail[u2c_tail_off..u2c_tail_off + plan.take],
                            );
                            u2c_tail_off += plan.take;
                            if u2c_tail_off == u2c_tail.len() {
                                u2c_tail.clear();
                                u2c_tail_off = 0;
                            }
                            u2c = U2cState::WriteFrame {
                                frame,
                                pos: 0,
                                eof_after: false,
                                cmd: plan.cmd,
                            };
                        } else {
                            let mut rb = ReadBuf::new(&mut first_buf);
                            match Pin::new(&mut upstream).poll_read(cx, &mut rb) {
                                Poll::Pending => {
                                    u2c_pending = true;
                                    break;
                                }
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Ready(Ok(())) => {
                                    let n = rb.filled().len();
                                    if n == 0 {
                                        let frame = build_u2c_frame(
                                            sent_header,
                                            &uuid,
                                            VISION_CMD_END,
                                            &[],
                                        );
                                        u2c = U2cState::WriteFrame {
                                            frame,
                                            pos: 0,
                                            eof_after: true,
                                            cmd: VISION_CMD_END,
                                        };
                                    } else {
                                        let plan =
                                            u2c_observer.plan(&first_buf[..n], direct_capable);
                                        let frame = build_u2c_frame(
                                            sent_header,
                                            &uuid,
                                            plan.cmd,
                                            &first_buf[..plan.take],
                                        );
                                        if plan.take < n {
                                            u2c_tail.extend_from_slice(&first_buf[plan.take..n]);
                                            u2c_tail_off = 0;
                                        }
                                        u2c = U2cState::WriteFrame {
                                            frame,
                                            pos: 0,
                                            eof_after: false,
                                            cmd: plan.cmd,
                                        };
                                    }
                                }
                            }
                        }
                    }
                    U2cState::WriteFrame {
                        frame,
                        pos,
                        eof_after,
                        cmd,
                    } => {
                        while *pos < frame.len() {
                            match Pin::new(&mut client).poll_write(cx, &frame[*pos..]) {
                                Poll::Pending => {
                                    u2c_pending = true;
                                    break;
                                }
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Ready(Ok(0)) => {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::WriteZero,
                                        "vision first response write returned 0",
                                    )));
                                }
                                Poll::Ready(Ok(w)) => *pos += w,
                            }
                        }
                        if u2c_pending {
                            break;
                        }
                        u2c = U2cState::FlushFrame {
                            eof_after: *eof_after,
                            cmd: *cmd,
                        };
                    }
                    U2cState::FlushFrame { eof_after, cmd } => {
                        match Pin::new(&mut client).poll_flush(cx) {
                            Poll::Pending => {
                                u2c_pending = true;
                                break;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let eof_after = *eof_after;
                                let cmd = *cmd;
                                if cmd == VISION_CMD_DIRECT {
                                    let ok = as_fast_tls_mut(&mut client)
                                        .is_some_and(|tls| tls.enable_direct_tx());
                                    if !ok {
                                        return Poll::Ready(Err(io::Error::other(
                                            "vision u2c failed to switch outer TLS write to direct",
                                        )));
                                    }
                                    u2c_direct = true;
                                }
                                if eof_after {
                                    u2c = U2cState::ShutdownClient;
                                } else if cmd == VISION_CMD_CONTINUE {
                                    u2c = U2cState::ReadFrame { sent_header: true };
                                } else if u2c_tail_off < u2c_tail.len() {
                                    let rem = u2c_tail.len() - u2c_tail_off;
                                    let mut buf = std::mem::take(&mut u2c_tail);
                                    buf.copy_within(u2c_tail_off.., 0);
                                    buf.truncate(rem);
                                    u2c_tail_off = 0;
                                    u2c = U2cState::Raw {
                                        buf,
                                        pos: 0,
                                        cap: rem,
                                        need_flush: false,
                                    };
                                } else {
                                    let mut buf = std::mem::take(&mut u2c_raw_buf);
                                    let can_handoff = matches!(
                                        c2u,
                                        C2uState::Raw { pos, cap, .. } if pos == cap
                                    ) || matches!(c2u, C2uState::Done);
                                    if !can_handoff && buf.len() < RAW_BUF_SIZE {
                                        buf.resize(RAW_BUF_SIZE, 0);
                                    }
                                    u2c = U2cState::Raw {
                                        buf,
                                        pos: 0,
                                        cap: 0,
                                        need_flush: false,
                                    };
                                    if can_handoff {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    U2cState::Raw {
                        buf,
                        pos,
                        cap,
                        need_flush,
                    } => {
                        while *pos < *cap {
                            match Pin::new(&mut client).poll_write(cx, &buf[*pos..*cap]) {
                                Poll::Pending => {
                                    u2c_pending = true;
                                    break;
                                }
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Ready(Ok(0)) => {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::WriteZero,
                                        "vision raw client write returned 0",
                                    )));
                                }
                                Poll::Ready(Ok(w)) => {
                                    *pos += w;
                                    *need_flush = true;
                                }
                            }
                        }
                        if u2c_pending {
                            break;
                        }
                        if matches!(c2u, C2uState::Raw { pos: cp, cap: cc, .. } if cp == cc)
                            || matches!(c2u, C2uState::Done)
                        {
                            if *need_flush {
                                match Pin::new(&mut client).poll_flush(cx) {
                                    Poll::Pending => {
                                        u2c_pending = true;
                                        break;
                                    }
                                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                    Poll::Ready(Ok(())) => *need_flush = false,
                                }
                            }
                            u2c_raw_buf = std::mem::take(buf);
                            break;
                        }
                        if buf.len() < RAW_BUF_SIZE {
                            buf.resize(RAW_BUF_SIZE, 0);
                        }
                        let mut rb = ReadBuf::new(buf);
                        match Pin::new(&mut upstream).poll_read(cx, &mut rb) {
                            Poll::Pending => {
                                if *need_flush && Pin::new(&mut client).poll_flush(cx)?.is_ready() {
                                    *need_flush = false;
                                }
                                u2c_pending = true;
                                break;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    u2c_raw_buf = std::mem::take(buf);
                                    u2c = U2cState::ShutdownClient;
                                } else {
                                    *pos = 0;
                                    *cap = n;
                                }
                            }
                        }
                    }
                    U2cState::ShutdownClient => match Pin::new(&mut client).poll_shutdown(cx) {
                        Poll::Pending => {
                            u2c_pending = true;
                            break;
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            u2c = U2cState::Done;
                            break;
                        }
                    },
                    U2cState::Done => break,
                }
            }

            // Re-check handoff immediately if u2c just reached Raw/Done.
            if matches!(c2u, C2uState::Raw { pos, cap, .. } if pos == cap)
                && matches!(u2c, U2cState::Raw { pos, cap, .. } if pos == cap)
            {
                continue;
            }
            if matches!(c2u, C2uState::Done)
                && (matches!(u2c, U2cState::Raw { pos, cap, .. } if pos == cap)
                    || matches!(u2c, U2cState::Done))
            {
                continue;
            }

            // Step c2u until it waits on I/O or triggers handoff.
            let mut c2u_pending = false;
            loop {
                match &mut c2u {
                    C2uState::NeedUuid { buf, filled } => {
                        let mut eof = false;
                        while *filled < 16 {
                            match poll_read_c2u(
                                leftover,
                                &mut leftover_off,
                                &mut client,
                                cx,
                                &mut buf[*filled..],
                            ) {
                                Poll::Pending => {
                                    c2u_pending = true;
                                    break;
                                }
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Ready(Ok(0)) => {
                                    eof = true;
                                    break;
                                }
                                Poll::Ready(Ok(n)) => *filled += n,
                            }
                        }
                        if c2u_pending {
                            break;
                        }
                        if eof {
                            c2u = C2uState::Done;
                            break;
                        }
                        if constant_time_eq(buf, &uuid) {
                            c2u = C2uState::NeedHdr {
                                buf: [0u8; 5],
                                filled: 0,
                            };
                        } else {
                            c2u = C2uState::ForwardRawPrefix { buf: *buf, pos: 0 };
                        }
                    }
                    C2uState::ForwardRawPrefix { buf, pos } => {
                        while *pos < buf.len() {
                            match Pin::new(&mut upstream).poll_write(cx, &buf[*pos..]) {
                                Poll::Pending => {
                                    c2u_pending = true;
                                    break;
                                }
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Ready(Ok(0)) => {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::WriteZero,
                                        "vision fallback write returned 0",
                                    )));
                                }
                                Poll::Ready(Ok(w)) => *pos += w,
                            }
                        }
                        if c2u_pending {
                            break;
                        }
                        c2u = C2uState::FlushLeftover;
                    }
                    C2uState::NeedHdr { buf, filled } => {
                        let mut eof = false;
                        while *filled < 5 {
                            match poll_read_c2u(
                                leftover,
                                &mut leftover_off,
                                &mut client,
                                cx,
                                &mut buf[*filled..],
                            ) {
                                Poll::Pending => {
                                    c2u_pending = true;
                                    break;
                                }
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Ready(Ok(0)) => {
                                    eof = true;
                                    break;
                                }
                                Poll::Ready(Ok(n)) => *filled += n,
                            }
                        }
                        if c2u_pending {
                            break;
                        }
                        if eof {
                            c2u = C2uState::Done;
                            break;
                        }
                        let cmd = buf[0];
                        let content_len = u16::from_be_bytes([buf[1], buf[2]]) as usize;
                        let pad_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
                        if content_len > 0 {
                            let mut content = std::mem::take(&mut c2u_content_buf);
                            content.resize(content_len, 0);
                            c2u = C2uState::ForwardContent {
                                buf: content,
                                filled: 0,
                                total: content_len,
                                written: 0,
                                cmd,
                                pad_len,
                            };
                        } else if pad_len > 0 {
                            c2u = C2uState::SkipPad { rem: pad_len, cmd };
                        } else {
                            c2u = finish_c2u_cmd(cmd, &mut client, &mut c2u_direct)?;
                        }
                    }
                    C2uState::ForwardContent {
                        buf,
                        filled,
                        total,
                        written,
                        cmd,
                        pad_len,
                    } => {
                        while *filled < *total {
                            match poll_read_c2u(
                                leftover,
                                &mut leftover_off,
                                &mut client,
                                cx,
                                &mut buf[*filled..*total],
                            ) {
                                Poll::Pending => {
                                    c2u_pending = true;
                                    break;
                                }
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Ready(Ok(0)) => {
                                    return Poll::Ready(Err(io::Error::from(
                                        io::ErrorKind::UnexpectedEof,
                                    )));
                                }
                                Poll::Ready(Ok(n)) => *filled += n,
                            }
                        }
                        if c2u_pending {
                            break;
                        }
                        while *written < *total {
                            match Pin::new(&mut upstream).poll_write(cx, &buf[*written..*total]) {
                                Poll::Pending => {
                                    c2u_pending = true;
                                    break;
                                }
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Ready(Ok(0)) => {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::WriteZero,
                                        "vision content write returned 0",
                                    )));
                                }
                                Poll::Ready(Ok(w)) => *written += w,
                            }
                        }
                        if c2u_pending {
                            break;
                        }
                        let cmd = *cmd;
                        let pad_len = *pad_len;
                        c2u_content_buf = std::mem::take(buf);
                        if pad_len > 0 {
                            c2u = C2uState::SkipPad { rem: pad_len, cmd };
                        } else {
                            c2u = finish_c2u_cmd(cmd, &mut client, &mut c2u_direct)?;
                        }
                    }
                    C2uState::SkipPad { rem, cmd } => {
                        while *rem > 0 {
                            let take = (*rem).min(pad_scratch.len());
                            match poll_read_c2u(
                                leftover,
                                &mut leftover_off,
                                &mut client,
                                cx,
                                &mut pad_scratch[..take],
                            ) {
                                Poll::Pending => {
                                    c2u_pending = true;
                                    break;
                                }
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Ready(Ok(0)) => {
                                    return Poll::Ready(Err(io::Error::from(
                                        io::ErrorKind::UnexpectedEof,
                                    )));
                                }
                                Poll::Ready(Ok(n)) => *rem -= n,
                            }
                        }
                        if c2u_pending {
                            break;
                        }
                        c2u = finish_c2u_cmd(*cmd, &mut client, &mut c2u_direct)?;
                    }
                    C2uState::FlushLeftover => {
                        let mut need_flush = false;
                        while leftover_off < leftover.len() {
                            match Pin::new(&mut upstream).poll_write(cx, &leftover[leftover_off..])
                            {
                                Poll::Pending => {
                                    c2u_pending = true;
                                    break;
                                }
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Ready(Ok(0)) => {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::WriteZero,
                                        "vision leftover write returned 0",
                                    )));
                                }
                                Poll::Ready(Ok(w)) => {
                                    leftover_off += w;
                                    need_flush = true;
                                }
                            }
                        }
                        if c2u_pending {
                            break;
                        }
                        let mut buf = std::mem::take(&mut c2u_raw_buf);
                        let can_handoff = matches!(
                            u2c,
                            U2cState::Raw { pos, cap, .. } if pos == cap
                        ) || matches!(u2c, U2cState::Done);
                        if !can_handoff && buf.len() < RAW_BUF_SIZE {
                            buf.resize(RAW_BUF_SIZE, 0);
                        }
                        c2u = C2uState::Raw {
                            buf,
                            pos: 0,
                            cap: 0,
                            need_flush,
                        };
                        if can_handoff {
                            break;
                        }
                    }
                    C2uState::Raw {
                        buf,
                        pos,
                        cap,
                        need_flush,
                    } => {
                        while *pos < *cap {
                            match Pin::new(&mut upstream).poll_write(cx, &buf[*pos..*cap]) {
                                Poll::Pending => {
                                    c2u_pending = true;
                                    break;
                                }
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Ready(Ok(0)) => {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::WriteZero,
                                        "vision raw write returned 0",
                                    )));
                                }
                                Poll::Ready(Ok(w)) => {
                                    *pos += w;
                                    *need_flush = true;
                                }
                            }
                        }
                        if c2u_pending {
                            break;
                        }
                        if matches!(u2c, U2cState::Raw { pos: up, cap: uc, .. } if up == uc)
                            || matches!(u2c, U2cState::Done)
                        {
                            c2u_raw_buf = std::mem::take(buf);
                            break;
                        }
                        if buf.len() < RAW_BUF_SIZE {
                            buf.resize(RAW_BUF_SIZE, 0);
                        }
                        let mut rb = ReadBuf::new(buf);
                        match Pin::new(&mut client).poll_read(cx, &mut rb) {
                            Poll::Pending => {
                                if *need_flush && Pin::new(&mut upstream).poll_flush(cx)?.is_ready()
                                {
                                    *need_flush = false;
                                }
                                c2u_pending = true;
                                break;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    c2u_raw_buf = std::mem::take(buf);
                                    c2u = C2uState::Shutdown;
                                } else {
                                    *pos = 0;
                                    *cap = n;
                                }
                            }
                        }
                    }
                    C2uState::Shutdown => match Pin::new(&mut upstream).poll_shutdown(cx) {
                        Poll::Pending => {
                            c2u_pending = true;
                            break;
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            c2u = C2uState::Done;
                            break;
                        }
                    },
                    C2uState::Done => break,
                }
            }

            let ready_for_handoff = (matches!(c2u, C2uState::Raw { pos, cap, .. } if pos == cap)
                && (matches!(u2c, U2cState::Raw { pos, cap, .. } if pos == cap)
                    || matches!(u2c, U2cState::Done)))
                || (matches!(c2u, C2uState::Done)
                    && (matches!(u2c, U2cState::Raw { pos, cap, .. } if pos == cap)
                        || matches!(u2c, U2cState::Done)));
            if ready_for_handoff {
                continue;
            }
            let u2c_stalled = u2c_pending || matches!(u2c, U2cState::Done);
            let c2u_stalled = c2u_pending || matches!(c2u, C2uState::Done);
            if u2c_stalled && c2u_stalled {
                return Poll::Pending;
            }
        }
    }))
    .await;
    // The handoff copies allocate their own buffers; free the Vision ones for the connection's remaining life.
    drop((
        c2u,
        u2c,
        c2u_content_buf,
        c2u_raw_buf,
        u2c_raw_buf,
        u2c_tail,
    ));

    match handoff {
        Ok(VisionHandoff::Bidi) => {
            use honk_adapter::AsyncReadWrite;
            use std::any::{Any, TypeId};

            let is_fast_tls = as_fast_tls_mut(&mut client).is_some_and(|tls| tls.can_direct_tcp());
            let upstream_is_tcp = TypeId::of::<U>() == TypeId::of::<tokio::net::TcpStream>();
            let upstream_is_boxed = TypeId::of::<U>() == TypeId::of::<Box<dyn AsyncReadWrite>>();
            if c2u_direct && u2c_direct && is_fast_tls && (upstream_is_tcp || upstream_is_boxed) {
                let unwrapped_upstream: Result<
                    (tokio::net::TcpStream, Option<Box<dyn Any + Send>>),
                    U,
                > = if upstream_is_tcp {
                    Ok((
                        *(Box::new(upstream) as Box<dyn Any>)
                            .downcast::<tokio::net::TcpStream>()
                            .expect("checked TcpStream"),
                        None,
                    ))
                } else {
                    let boxed = *(Box::new(upstream) as Box<dyn Any>)
                        .downcast::<Box<dyn AsyncReadWrite>>()
                        .expect("checked Box<dyn AsyncReadWrite>");
                    match honk_outbound::proxy::try_unwrap_plain_tcp(boxed) {
                        Ok((tcp, guard)) => Ok((tcp, guard)),
                        Err(boxed) => Err(*(Box::new(boxed) as Box<dyn Any>)
                            .downcast::<U>()
                            .expect("original U")),
                    }
                };
                match unwrapped_upstream {
                    Ok((mut upstream_tcp, _upstream_guard)) => {
                        let fast_tls = *(Box::new(client) as Box<dyn Any>)
                            .downcast::<honk_transport::tls::FastTlsStream<tokio::net::TcpStream>>()
                            .expect("checked FastTlsStream<TcpStream>");
                        match fast_tls.try_into_direct_tcp() {
                            Ok((client_tcp, prefix)) => {
                                #[cfg(not(target_os = "linux"))]
                                let mut client_tcp = client_tcp;
                                let prefix_res = if prefix.is_empty() {
                                    Ok(())
                                } else {
                                    async {
                                        upstream_tcp.write_all(&prefix).await?;
                                        upstream_tcp.flush().await
                                    }
                                    .await
                                };
                                if let Err(err) = prefix_res {
                                    Err(err)
                                } else {
                                    #[cfg(target_os = "linux")]
                                    {
                                        crate::splice::relay_tcp_splice(
                                            client_tcp,
                                            upstream_tcp,
                                            inbound_name,
                                        )
                                        .await;
                                        Ok(())
                                    }
                                    #[cfg(not(target_os = "linux"))]
                                    {
                                        tokio::task::coop::unconstrained(
                                            tokio::io::copy_bidirectional_with_sizes(
                                                &mut client_tcp,
                                                &mut upstream_tcp,
                                                RAW_BUF_SIZE,
                                                RAW_BUF_SIZE,
                                            ),
                                        )
                                        .await
                                        .map(|_| ())
                                    }
                                }
                            }
                            Err(mut restored_tls) => tokio::task::coop::unconstrained(
                                tokio::io::copy_bidirectional_with_sizes(
                                    &mut restored_tls,
                                    &mut upstream_tcp,
                                    RAW_BUF_SIZE,
                                    RAW_BUF_SIZE,
                                ),
                            )
                            .await
                            .map(|_| ()),
                        }
                    }
                    Err(mut restored_upstream) => {
                        tokio::task::coop::unconstrained(tokio::io::copy_bidirectional_with_sizes(
                            &mut client,
                            &mut restored_upstream,
                            RAW_BUF_SIZE,
                            RAW_BUF_SIZE,
                        ))
                        .await
                        .map(|_| ())
                    }
                }
            } else {
                tokio::task::coop::unconstrained(tokio::io::copy_bidirectional_with_sizes(
                    &mut client,
                    &mut upstream,
                    RAW_BUF_SIZE,
                    RAW_BUF_SIZE,
                ))
                .await
                .map(|_| ())
            }
        }
        Ok(VisionHandoff::U2cOnly) => copy_one_way(&mut upstream, &mut client).await,
        Ok(VisionHandoff::C2uOnly) => copy_one_way(&mut client, &mut upstream).await,
        Ok(VisionHandoff::Done) => Ok(()),
        Err(e) => Err(e),
    }
}

/// One-way adaptive copy (`4 KiB` inline stack buffer promoting to `256 KiB`
/// on full reads), shutting `writer` down at EOF.
async fn copy_one_way<R, W>(reader: &mut R, writer: &mut W) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    crate::copy_one_way_adaptive(reader, writer).await
}

/// XUDP (`CMD_MUX = 0x03`) server-side framing (xray-core / sing-box / honk-outbound).
async fn handle_xudp<S>(
    mut stream: S,
    meta: InboundMeta,
    router: Arc<dyn InboundRouter>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    stream.write_all(&[VLESS_VERSION, 0x00]).await?;
    stream.flush().await?;
    let (mut reader, writer) = tokio::io::split(stream);
    let writer = Arc::new(Mutex::new(writer));
    let mut sessions: HashMap<u16, UdpSession> = HashMap::new();
    let mut meta_buf = Vec::new();
    let mut payload_buf = Vec::new();

    loop {
        let meta_len = match reader.read_u16().await {
            Ok(n) => n as usize,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => {
                for (_, s) in sessions.drain() {
                    s.reply_task.abort();
                }
                return Err(e);
            }
        };
        if !(4..=512).contains(&meta_len) {
            break;
        }
        meta_buf.resize(meta_len, 0);
        if reader.read_exact(&mut meta_buf).await.is_err() {
            break;
        }
        let id = u16::from_be_bytes([meta_buf[0], meta_buf[1]]);
        let status = meta_buf[2];
        let options = meta_buf[3];
        let has_data = (options & XUDP_OPTION_DATA) != 0;
        if has_data {
            let Ok(data_len) = reader.read_u16().await else {
                break;
            };
            payload_buf.resize(data_len as usize, 0);
            if reader.read_exact(&mut payload_buf).await.is_err() {
                break;
            }
        }

        match status {
            XUDP_STATUS_NEW | XUDP_STATUS_KEEP => {
                if !sessions.contains_key(&id)
                    && let Some(target) = parse_xudp_target(&meta_buf[4..])
                    && let Ok(udp) = router.open_udp(&meta, &target).await
                {
                    let last_active = Arc::new(parking_lot::Mutex::new(Instant::now()));
                    let reply_udp = Arc::clone(&udp);
                    let reply_writer = Arc::clone(&writer);
                    let reply_active = Arc::clone(&last_active);
                    let reply_task = tokio::spawn(async move {
                        let mut rbuf = vec![0u8; 65535];
                        let mut frame = Vec::with_capacity(2048);
                        while let Ok((n, remote_src)) = reply_udp.recv_packet(&mut rbuf).await {
                            *reply_active.lock() = Instant::now();
                            let Ok(data_len) = u16::try_from(n) else {
                                continue;
                            };
                            frame.clear();
                            let mlen: u16 = match remote_src {
                                SocketAddr::V4(_) => 12,
                                SocketAddr::V6(_) => 24,
                            };
                            frame.extend_from_slice(&mlen.to_be_bytes());
                            frame.extend_from_slice(&id.to_be_bytes());
                            frame.push(XUDP_STATUS_KEEP);
                            frame.push(XUDP_OPTION_DATA);
                            frame.push(XUDP_NETWORK_UDP);
                            frame.extend_from_slice(&remote_src.port().to_be_bytes());
                            match remote_src.ip() {
                                IpAddr::V4(ip) => {
                                    frame.push(ATYP_IPV4);
                                    frame.extend_from_slice(&ip.octets());
                                }
                                IpAddr::V6(ip) => {
                                    frame.push(ATYP_IPV6);
                                    frame.extend_from_slice(&ip.octets());
                                }
                            }
                            frame.extend_from_slice(&data_len.to_be_bytes());
                            frame.extend_from_slice(&rbuf[..n]);
                            let mut w = reply_writer.lock().await;
                            if w.write_all(&frame).await.is_err() {
                                break;
                            }
                            if w.flush().await.is_err() {
                                break;
                            }
                        }
                    });
                    evict_udp_sessions(&mut sessions, Instant::now());
                    if let Some(prev) = sessions.insert(
                        id,
                        UdpSession {
                            transport: udp,
                            last_active,
                            reply_task,
                        },
                    ) {
                        prev.reply_task.abort();
                    }
                }
                if let Some(s) = sessions.get(&id) {
                    *s.last_active.lock() = Instant::now();
                    if has_data {
                        let _ = s.transport.send_packet(&payload_buf).await;
                    }
                }
            }
            XUDP_STATUS_END => {
                if let Some(s) = sessions.remove(&id) {
                    s.reply_task.abort();
                }
            }
            XUDP_STATUS_KEEPALIVE => {}
            _ => break,
        }
    }

    for (_, s) in sessions.drain() {
        s.reply_task.abort();
    }
    Ok(())
}

fn parse_xudp_target(rest: &[u8]) -> Option<TargetAddr> {
    if rest.len() < 4 || rest[0] != XUDP_NETWORK_UDP {
        return None;
    }
    let port = u16::from_be_bytes([rest[1], rest[2]]);
    match rest[3] {
        ATYP_IPV4 if rest.len() >= 8 => Some(TargetAddr::Ip(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(rest[4], rest[5], rest[6], rest[7])),
            port,
        ))),
        ATYP_IPV6 if rest.len() >= 20 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&rest[4..20]);
            Some(TargetAddr::Ip(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(octets)),
                port,
            )))
        }
        ATYP_DOMAIN if rest.len() >= 5 => {
            let len = rest[4] as usize;
            if len == 0 || rest.len() < 5 + len {
                return None;
            }
            let host = std::str::from_utf8(&rest[5..5 + len]).ok()?.to_owned();
            Some(TargetAddr::Domain(host, port))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn copy_one_way_moves_every_byte_across_partial_writes_then_shuts_down() {
        let (mut client, mut relay_in) = tokio::io::duplex(1024);
        let (mut relay_out, mut target) = tokio::io::duplex(1024);
        let data: Vec<u8> = (0..300_000u32).map(|i| i as u8).collect();

        let send = data.clone();
        let writer = tokio::spawn(async move {
            client.write_all(&send).await.unwrap();
            client.shutdown().await.unwrap();
            client
        });
        let relay = tokio::spawn(async move { copy_one_way(&mut relay_in, &mut relay_out).await });

        let mut got = Vec::new();
        target.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, data);
        relay.await.unwrap().unwrap();
        drop(writer.await.unwrap());
    }

    async fn upload_before_server_reply(pipe: usize) {
        let (client, server_client) = tokio::io::duplex(pipe);
        let (server_upstream, mut upstream) = tokio::io::duplex(pipe);
        let uuid = [0x11u8; 16];

        let relay = tokio::spawn(async move {
            relay_vision(server_client, &[], server_upstream, uuid, "test")
                .await
                .unwrap();
        });

        let payload: Vec<u8> = (0..120_000u32).map(|i| (i % 251) as u8).collect();
        let mut frame = Vec::new();
        frame.extend_from_slice(&uuid);
        frame.push(VISION_CMD_END);
        frame.extend_from_slice(&4u16.to_be_bytes());
        frame.extend_from_slice(&3u16.to_be_bytes());
        frame.extend_from_slice(&payload[..4]);
        frame.extend_from_slice(&[0xaa; 3]);
        frame.extend_from_slice(&payload[4..]);
        let (mut client_r, mut client_w) = tokio::io::split(client);
        let upload = tokio::spawn(async move {
            client_w.write_all(&frame).await.unwrap();
            client_w.flush().await.unwrap();
            client_w
        });

        let mut uploaded = vec![0u8; payload.len()];
        upstream.read_exact(&mut uploaded).await.unwrap();
        assert_eq!(uploaded, payload);

        let reply = b"vision-response-bytes";
        upstream.write_all(reply).await.unwrap();
        upstream.shutdown().await.unwrap();
        upload.await.unwrap().shutdown().await.unwrap();

        let mut resp_hdr = [0u8; 2 + 16 + 5];
        client_r.read_exact(&mut resp_hdr).await.unwrap();
        assert_eq!(&resp_hdr[..2], &[VLESS_VERSION, 0x00]);
        assert_eq!(&resp_hdr[2..18], &uuid);
        assert_eq!(resp_hdr[18], VISION_CMD_END);
        let content_len = u16::from_be_bytes([resp_hdr[19], resp_hdr[20]]) as usize;
        let pad_len = u16::from_be_bytes([resp_hdr[21], resp_hdr[22]]) as usize;
        assert_eq!(content_len, reply.len());
        let mut got_reply = vec![0u8; content_len + pad_len];
        client_r.read_exact(&mut got_reply).await.unwrap();
        assert_eq!(&got_reply[..content_len], reply);

        relay.await.unwrap();
    }

    #[tokio::test]
    async fn vision_relay_handles_streaming_upload_before_server_reply() {
        upload_before_server_reply(256 * 1024).await;
    }

    #[tokio::test]
    async fn vision_relay_handles_streaming_upload_through_small_pipes() {
        upload_before_server_reply(1024).await;
    }

    async fn download_while_client_stays_in_continue(pipe: usize) {
        let (mut client, server_client) = tokio::io::duplex(pipe);
        let (server_upstream, mut upstream) = tokio::io::duplex(pipe);
        let uuid = [0x22u8; 16];

        let relay = tokio::spawn(async move {
            relay_vision(server_client, &[], server_upstream, uuid, "test")
                .await
                .unwrap();
        });

        let req = b"GET /blob HTTP/1.1\r\n\r\n";
        let mut frame = Vec::new();
        frame.extend_from_slice(&uuid);
        frame.push(VISION_CMD_CONTINUE);
        frame.extend_from_slice(&(req.len() as u16).to_be_bytes());
        frame.extend_from_slice(&4u16.to_be_bytes());
        frame.extend_from_slice(req);
        frame.extend_from_slice(&[0xbb; 4]);
        client.write_all(&frame).await.unwrap();
        client.flush().await.unwrap();

        let mut got_req = vec![0u8; req.len()];
        upstream.read_exact(&mut got_req).await.unwrap();
        assert_eq!(&got_req, req);

        // Client keeps waiting in VISION_CMD_CONTINUE without closing or sending END
        // while upstream streams a large download and closes.
        let download: Vec<u8> = (0..120_000u32).map(|i| (i % 251) as u8).collect();
        let writer = tokio::spawn({
            let download = download.clone();
            async move {
                upstream.write_all(&download).await.unwrap();
                upstream.shutdown().await.unwrap();
            }
        });

        let mut resp_hdr = [0u8; 2 + 16 + 5];
        client.read_exact(&mut resp_hdr).await.unwrap();
        assert_eq!(&resp_hdr[..2], &[VLESS_VERSION, 0x00]);
        assert_eq!(&resp_hdr[2..18], &uuid);
        assert_eq!(resp_hdr[18], VISION_CMD_END);
        let first_len = u16::from_be_bytes([resp_hdr[19], resp_hdr[20]]) as usize;
        let pad_len = u16::from_be_bytes([resp_hdr[21], resp_hdr[22]]) as usize;

        let mut first_body = vec![0u8; first_len + pad_len];
        client.read_exact(&mut first_body).await.unwrap();
        let mut got = first_body[..first_len].to_vec();
        client.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, download);

        writer.await.unwrap();
        client.shutdown().await.unwrap();
        relay.await.unwrap();
    }

    #[tokio::test]
    async fn vision_relay_streams_download_while_client_stays_in_continue() {
        download_while_client_stays_in_continue(256 * 1024).await;
    }

    #[tokio::test]
    async fn vision_relay_streams_download_through_small_pipes() {
        download_while_client_stays_in_continue(1024).await;
    }

    fn test_tls_pair(
        max_version: boring::ssl::SslVersion,
    ) -> (boring::ssl::SslAcceptor, boring::ssl::SslConnector) {
        use boring::asn1::Asn1Time;
        use boring::ec::{EcGroup, EcKey};
        use boring::hash::MessageDigest;
        use boring::nid::Nid;
        use boring::pkey::PKey;
        use boring::ssl::{SslAcceptor, SslConnector, SslMethod, SslVerifyMode};
        use boring::x509::{X509Builder, X509NameBuilder};

        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec = EcKey::generate(&group).unwrap();
        let pkey = PKey::from_ec_key(ec).unwrap();

        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "localhost").unwrap();
        let name = name.build();

        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&pkey).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        builder.sign(&pkey, MessageDigest::sha256()).unwrap();
        let cert = builder.build();

        let mut acc = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acc.set_certificate(&cert).unwrap();
        acc.set_private_key(&pkey).unwrap();
        acc.set_max_proto_version(Some(max_version)).unwrap();
        acc.set_keylog_callback(honk_transport::tls::capture_tls13_keylog);

        let mut conn = SslConnector::builder(SslMethod::tls()).unwrap();
        conn.set_verify(SslVerifyMode::NONE);
        (acc.build(), conn.build())
    }

    fn tls13_client_hello_record() -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x11; 32]);
        body.push(0); // session id len
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.extend_from_slice(&[0x01, 0x00]); // null compression
        body.extend_from_slice(&[0x00, 0x07, 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
        let hs_len = (body.len() as u32).to_be_bytes();
        let mut hs = vec![0x01, hs_len[1], hs_len[2], hs_len[3]];
        hs.extend_from_slice(&body);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    fn tls13_server_flight() -> Vec<u8> {
        // Minimal ServerHello with cipher 0x1301 + supported_versions=0x0304,
        // followed by a CCS record and an ApplicationData record.
        let mut sh_body = vec![0x03, 0x03];
        sh_body.extend_from_slice(&[0x22; 32]);
        sh_body.push(0); // session id len
        sh_body.extend_from_slice(&[0x13, 0x01, 0x00]); // cipher + compression
        sh_body.extend_from_slice(&[0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        let sh_len = (sh_body.len() as u32).to_be_bytes();
        let mut sh = vec![0x02, sh_len[1], sh_len[2], sh_len[3]];
        sh.extend_from_slice(&sh_body);
        let mut out = vec![0x16, 0x03, 0x03];
        out.extend_from_slice(&(sh.len() as u16).to_be_bytes());
        out.extend_from_slice(&sh);
        out.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        let app = b"server-finished-record";
        out.extend_from_slice(&[0x17, 0x03, 0x03]);
        out.extend_from_slice(&(app.len() as u16).to_be_bytes());
        out.extend_from_slice(app);
        out
    }

    #[tokio::test]
    async fn vision_direct_splice_and_pipelined_raw_bytes_over_fast_tls() {
        let (acceptor, connector) = test_tls_pair(boring::ssl::SslVersion::TLS1_3);
        let client_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = client_listener.local_addr().unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let uuid = [0x33u8; 16];

        let server_task = tokio::spawn(async move {
            let (tcp, _) = client_listener.accept().await.unwrap();
            let mut fast = honk_transport::tls::accept_fast_tcp(&acceptor, tcp)
                .await
                .unwrap();
            assert!(fast.is_record13());
            fast.set_one_record_per_read(true);
            let upstream = tokio::net::TcpStream::connect(upstream_addr).await.unwrap();
            relay_vision(fast, &[], upstream, uuid, "test-vision-direct")
                .await
                .unwrap();
        });

        let raw_up: Vec<u8> = (0..(128 * 1024)).map(|i| (i % 251) as u8).collect();
        let raw_down: Vec<u8> = (0..(128 * 1024)).map(|i| ((i * 7) % 253) as u8).collect();
        let expected_hello = tls13_client_hello_record();
        let expected_app_up = b"inner-client-finished";
        let server_flight = tls13_server_flight();
        let expected_hello_up = expected_hello.clone();
        let server_flight_up = server_flight.clone();
        let expected_up_bulk = raw_up.clone();
        let send_down_bulk = raw_down.clone();

        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream_listener.accept().await.unwrap();
            let mut got_hello = vec![0u8; expected_hello_up.len()];
            sock.read_exact(&mut got_hello).await.unwrap();
            assert_eq!(got_hello, expected_hello_up);

            sock.write_all(&server_flight_up).await.unwrap();
            sock.flush().await.unwrap();

            let mut got_app = vec![0u8; expected_app_up.len()];
            sock.read_exact(&mut got_app).await.unwrap();
            assert_eq!(&got_app, expected_app_up);

            let mut got_bulk = vec![0u8; expected_up_bulk.len()];
            sock.read_exact(&mut got_bulk).await.unwrap();
            assert_eq!(got_bulk, expected_up_bulk);

            sock.write_all(&send_down_bulk).await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let client_tcp = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        let cfg = connector.configure().unwrap();
        let mut tls_client = tokio_boring::connect(cfg, "localhost", client_tcp)
            .await
            .unwrap();

        let mut f1 = Vec::new();
        f1.extend_from_slice(&uuid);
        f1.push(VISION_CMD_CONTINUE);
        f1.extend_from_slice(&(expected_hello.len() as u16).to_be_bytes());
        f1.extend_from_slice(&2u16.to_be_bytes());
        f1.extend_from_slice(&expected_hello);
        f1.extend_from_slice(&[0xaa; 2]);
        tls_client.write_all(&f1).await.unwrap();
        tls_client.flush().await.unwrap();

        let mut resp_hdr = [0u8; 2 + 16 + 5];
        tls_client.read_exact(&mut resp_hdr).await.unwrap();
        assert_eq!(&resp_hdr[..2], &[VLESS_VERSION, 0x00]);
        assert_eq!(&resp_hdr[2..18], &uuid);
        assert_eq!(resp_hdr[18], VISION_CMD_DIRECT);
        let content_len = u16::from_be_bytes([resp_hdr[19], resp_hdr[20]]) as usize;
        let pad_len = u16::from_be_bytes([resp_hdr[21], resp_hdr[22]]) as usize;
        let mut first_body = vec![0u8; content_len + pad_len];
        tls_client.read_exact(&mut first_body).await.unwrap();
        assert_eq!(&first_body[..content_len], &server_flight);

        // Client now sends VISION_CMD_DIRECT + pipelines raw bulk bytes behind the TLS record.
        let mut f2 = Vec::new();
        f2.push(VISION_CMD_DIRECT);
        f2.extend_from_slice(&(expected_app_up.len() as u16).to_be_bytes());
        f2.extend_from_slice(&3u16.to_be_bytes());
        f2.extend_from_slice(expected_app_up);
        f2.extend_from_slice(&[0xbb; 3]);
        tls_client.write_all(&f2).await.unwrap();
        tls_client.flush().await.unwrap();

        tls_client.get_mut().write_all(&raw_up).await.unwrap();
        tls_client.get_mut().flush().await.unwrap();

        let mut got_down = Vec::new();
        tls_client
            .get_mut()
            .read_to_end(&mut got_down)
            .await
            .unwrap();
        assert_eq!(got_down, raw_down);

        tls_client.get_mut().shutdown().await.unwrap();
        upstream_task.await.unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn vision_non_tls_uses_end_and_rejects_unexpected_direct_on_tls12_fallback() {
        // 1) Non-TLS upstream stays on VISION_CMD_END + outer TLS 1.3.
        let (acceptor, connector) = test_tls_pair(boring::ssl::SslVersion::TLS1_3);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let uuid = [0x44u8; 16];

        let (server_upstream, mut upstream) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut fast = honk_transport::tls::accept_fast_tcp(&acceptor, tcp)
                .await
                .unwrap();
            fast.set_one_record_per_read(true);
            relay_vision(fast, &[], server_upstream, uuid, "test-end")
                .await
                .unwrap();
        });

        let client_tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut tls_client =
            tokio_boring::connect(connector.configure().unwrap(), "localhost", client_tcp)
                .await
                .unwrap();
        let mut req_frame = Vec::new();
        req_frame.extend_from_slice(&uuid);
        req_frame.push(VISION_CMD_END);
        req_frame.extend_from_slice(&14u16.to_be_bytes());
        req_frame.extend_from_slice(&0u16.to_be_bytes());
        req_frame.extend_from_slice(b"GET / HTTP/1.1");
        tls_client.write_all(&req_frame).await.unwrap();
        tls_client.flush().await.unwrap();

        let mut got_req = [0u8; 14];
        upstream.read_exact(&mut got_req).await.unwrap();
        assert_eq!(&got_req, b"GET / HTTP/1.1");

        upstream
            .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
            .await
            .unwrap();
        upstream.shutdown().await.unwrap();

        let mut resp_hdr = [0u8; 2 + 16 + 5];
        tls_client.read_exact(&mut resp_hdr).await.unwrap();
        assert_eq!(resp_hdr[18], VISION_CMD_END);
        let len = u16::from_be_bytes([resp_hdr[19], resp_hdr[20]]) as usize;
        let pad = u16::from_be_bytes([resp_hdr[21], resp_hdr[22]]) as usize;
        let mut body = vec![0u8; len + pad];
        tls_client.read_exact(&mut body).await.unwrap();
        assert_eq!(&body[..len], b"HTTP/1.1 200 OK\r\n\r\n");

        tls_client.shutdown().await.unwrap();
        server_task.await.unwrap();

        // 2) Unexpected VISION_CMD_DIRECT on TLS 1.2 fallback must fail closed.
        let (acc12, conn12) = test_tls_pair(boring::ssl::SslVersion::TLS1_2);
        let l12 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a12 = l12.local_addr().unwrap();
        let (srv_u12, _u12) = tokio::io::duplex(4096);
        let srv12 = tokio::spawn(async move {
            let (tcp, _) = l12.accept().await.unwrap();
            let fast = honk_transport::tls::accept_fast_tcp(&acc12, tcp)
                .await
                .unwrap();
            assert!(!fast.is_record13());
            relay_vision(fast, &[], srv_u12, uuid, "test-tls12").await
        });

        let c12 = tokio::net::TcpStream::connect(a12).await.unwrap();
        let mut tc12 = tokio_boring::connect(conn12.configure().unwrap(), "localhost", c12)
            .await
            .unwrap();
        let mut bad = Vec::new();
        bad.extend_from_slice(&uuid);
        bad.push(VISION_CMD_DIRECT);
        bad.extend_from_slice(&0u16.to_be_bytes());
        bad.extend_from_slice(&0u16.to_be_bytes());
        tc12.write_all(&bad).await.unwrap();
        tc12.flush().await.unwrap();

        let err = srv12.await.unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    struct RejectingRouter;

    #[async_trait::async_trait]
    impl InboundRouter for RejectingRouter {
        async fn open_tcp(
            &self,
            _meta: &InboundMeta,
            _target: &TargetAddr,
        ) -> io::Result<Box<dyn honk_adapter::AsyncReadWrite>> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "unused"))
        }

        async fn open_udp(
            &self,
            _meta: &InboundMeta,
            _target: &TargetAddr,
        ) -> io::Result<Arc<dyn honk_adapter::PacketTransport>> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "unused"))
        }
    }

    #[tokio::test]
    async fn client_vision_flow_rejected_when_user_vision_disabled() {
        let (mut client, server) = tokio::io::duplex(1024);
        let uuid = [0x55u8; 16];
        let users = vec![VlessUser {
            name: "no-vision".to_string(),
            uuid,
            vision: false,
        }];
        let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();

        let mut req = Vec::new();
        req.push(VLESS_VERSION);
        req.extend_from_slice(&uuid);
        let addons_len = 2 + VISION_FLOW.len();
        req.push(addons_len as u8);
        req.push(0x0a);
        req.push(VISION_FLOW.len() as u8);
        req.extend_from_slice(VISION_FLOW.as_bytes());
        req.push(CMD_TCP);
        req.extend_from_slice(&80u16.to_be_bytes());
        req.push(ATYP_IPV4);
        req.extend_from_slice(&[127, 0, 0, 1]);

        let client_task = tokio::spawn(async move {
            client.write_all(&req).await.unwrap();
            client.flush().await.unwrap();
        });

        let err = handle_client(
            server,
            peer,
            &users,
            "test-vless",
            false,
            Arc::new(RejectingRouter),
        )
        .await
        .unwrap_err();
        client_task.await.unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(
            err.to_string()
                .contains("vless vision flow is not enabled for this user"),
            "unexpected error: {err}"
        );
    }
}
