//! TUIC v5 QUIC TCP/UDP server inbound (BoringSSL 5.2 + quinn 0.11).

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use honk_adapter::PacketTransport;
use honk_config::inbound::TuicInboundConfig;
use quinn::{Endpoint, EndpointConfig, ServerConfig, TransportConfig};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex, Notify, RwLock};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::{InboundMeta, InboundRouter, TargetAddr};

const TUIC_VERSION: u8 = 0x05;
const CMD_AUTHENTICATE: u8 = 0x00;
const CMD_CONNECT: u8 = 0x01;
const CMD_PACKET: u8 = 0x02;
const CMD_DISSOCIATE: u8 = 0x03;
const CMD_HEARTBEAT: u8 = 0x04;

const ATYP_DOMAIN: u8 = 0x00;
const ATYP_IPV4: u8 = 0x01;
const ATYP_IPV6: u8 = 0x02;
const ATYP_NONE: u8 = 0xff;

const AUTH_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_UDP_SESSIONS: usize = 256;
const UDP_SESSION_IDLE_TTL: Duration = Duration::from_secs(60);

#[derive(Clone)]
struct TuicCredential {
    name: String,
    uuid: [u8; 16],
    password: String,
}

fn parse_uuid_bytes(raw: &str) -> anyhow::Result<[u8; 16]> {
    let hex: String = raw.trim().chars().filter(|&c| c != '-').collect();
    if hex.len() != 32 {
        anyhow::bail!("invalid TUIC UUID '{raw}'");
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| anyhow::anyhow!("invalid TUIC UUID '{raw}'"))?;
    }
    Ok(out)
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

fn decode_tuic_addr_slice(cursor: &mut &[u8]) -> io::Result<Option<TargetAddr>> {
    if cursor.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated TUIC address",
        ));
    }
    let atyp = cursor[0];
    *cursor = &cursor[1..];
    match atyp {
        ATYP_NONE => Ok(None),
        ATYP_DOMAIN => {
            if cursor.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated TUIC domain len",
                ));
            }
            let len = cursor[0] as usize;
            *cursor = &cursor[1..];
            if cursor.len() < len + 2 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated TUIC domain",
                ));
            }
            let domain = std::str::from_utf8(&cursor[..len])
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 domain"))?
                .to_owned();
            let port = u16::from_be_bytes([cursor[len], cursor[len + 1]]);
            *cursor = &cursor[len + 2..];
            Ok(Some(TargetAddr::Domain(domain, port)))
        }
        ATYP_IPV4 => {
            if cursor.len() < 6 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated TUIC IPv4",
                ));
            }
            let ip = Ipv4Addr::new(cursor[0], cursor[1], cursor[2], cursor[3]);
            let port = u16::from_be_bytes([cursor[4], cursor[5]]);
            *cursor = &cursor[6..];
            Ok(Some(TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port))))
        }
        ATYP_IPV6 => {
            if cursor.len() < 18 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated TUIC IPv6",
                ));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&cursor[..16]);
            let port = u16::from_be_bytes([cursor[16], cursor[17]]);
            *cursor = &cursor[18..];
            Ok(Some(TargetAddr::Ip(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(octets)),
                port,
            ))))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported TUIC ATYP {other:#x}"),
        )),
    }
}

async fn read_tuic_addr_async<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Option<TargetAddr>> {
    let atyp = r.read_u8().await?;
    match atyp {
        ATYP_NONE => Ok(None),
        ATYP_DOMAIN => {
            let len = r.read_u8().await? as usize;
            let mut buf = vec![0u8; len];
            r.read_exact(&mut buf).await?;
            let domain = String::from_utf8(buf)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 domain"))?;
            let port = r.read_u16().await?;
            Ok(Some(TargetAddr::Domain(domain, port)))
        }
        ATYP_IPV4 => {
            let mut buf = [0u8; 4];
            r.read_exact(&mut buf).await?;
            let port = r.read_u16().await?;
            Ok(Some(TargetAddr::Ip(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(buf)),
                port,
            ))))
        }
        ATYP_IPV6 => {
            let mut buf = [0u8; 16];
            r.read_exact(&mut buf).await?;
            let port = r.read_u16().await?;
            Ok(Some(TargetAddr::Ip(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(buf)),
                port,
            ))))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported TUIC ATYP {other:#x}"),
        )),
    }
}

fn encode_tuic_addr(target: &TargetAddr, out: &mut Vec<u8>) {
    match target {
        TargetAddr::Domain(host, port) => {
            let bytes = host.as_bytes();
            let len = bytes.len().min(255);
            out.push(ATYP_DOMAIN);
            out.push(len as u8);
            out.extend_from_slice(&bytes[..len]);
            out.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::Ip(SocketAddr::V4(v4)) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        TargetAddr::Ip(SocketAddr::V6(v6)) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
}

fn encode_tuic_packet(assoc_id: u16, pkt_id: u16, target: &TargetAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + payload.len());
    out.push(TUIC_VERSION);
    out.push(CMD_PACKET);
    out.extend_from_slice(&assoc_id.to_be_bytes());
    out.extend_from_slice(&pkt_id.to_be_bytes());
    out.push(1); // frag_total
    out.push(0); // frag_id
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    encode_tuic_addr(target, &mut out);
    out.extend_from_slice(payload);
    out
}

pub async fn spawn(
    cfg: TuicInboundConfig,
    listen: SocketAddr,
    router: Arc<dyn InboundRouter>,
) -> anyhow::Result<JoinHandle<()>> {
    let mut creds = Vec::new();
    for u in &cfg.users {
        creds.push(TuicCredential {
            name: if u.name.is_empty() {
                u.uuid.clone()
            } else {
                u.name.clone()
            },
            uuid: parse_uuid_bytes(&u.uuid)?,
            password: u.password.clone(),
        });
    }
    if creds.is_empty()
        && let Some(raw_uuid) = cfg.uuid.as_deref()
        && !raw_uuid.trim().is_empty()
    {
        creds.push(TuicCredential {
            name: "default".to_owned(),
            uuid: parse_uuid_bytes(raw_uuid)?,
            password: cfg.password.clone().unwrap_or_default(),
        });
    }
    if creds.is_empty() {
        anyhow::bail!("tuic inbound requires at least one uuid/user");
    }
    let creds = Arc::new(creds);

    let crypto = crate::tls::build_quic_server_config(cfg.tls.as_ref(), "tuic", &[b"h3", b"tuic"])?;
    let mut transport = TransportConfig::default();
    transport.max_idle_timeout(Some(Duration::from_secs(120).try_into()?));
    transport.initial_rtt(Duration::from_millis(20));
    transport.initial_mtu(1252);
    let mut mtud = quinn::MtuDiscoveryConfig::default();
    mtud.upper_bound(1452);
    transport.mtu_discovery_config(Some(mtud));
    transport.stream_receive_window((6 * 1024 * 1024u32).into());
    transport.receive_window((12 * 1024 * 1024u32).into());
    transport.send_window(12 * 1024 * 1024);
    transport.max_concurrent_bidi_streams(256u32.into());
    transport.max_concurrent_uni_streams(256u32.into());
    transport.datagram_receive_buffer_size(Some(1024 * 1024));
    transport.datagram_send_buffer_size(1024 * 1024);
    transport.congestion_controller_factory(honk_transport::quic::congestion_factory(
        cfg.congestion_control.as_deref(),
    ));

    let mut server_cfg = ServerConfig::with_crypto(Arc::new(crypto));
    server_cfg.transport_config(Arc::new(transport));

    let domain = if listen.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if listen.is_ipv6() {
        let _ = sock.set_only_v6(false);
    }
    let _ = sock.set_recv_buffer_size(4 * 1024 * 1024);
    let _ = sock.set_send_buffer_size(4 * 1024 * 1024);
    sock.set_nonblocking(true)?;
    sock.bind(&listen.into())?;
    let std_udp: std::net::UdpSocket = sock.into();
    let endpoint = Endpoint::new(
        EndpointConfig::default(),
        Some(server_cfg),
        std_udp,
        Arc::new(quinn::TokioRuntime),
    )?;

    let name = cfg.tag.clone();
    Ok(tokio::spawn(async move {
        debug!(inbound = %name, %listen, "tuic QUIC endpoint listening");
        while let Some(incoming) = endpoint.accept().await {
            debug!(inbound = %name, remote = %incoming.remote_address(), "tuic QUIC incoming");
            let router = Arc::clone(&router);
            let creds = Arc::clone(&creds);
            let name = name.clone();
            tokio::spawn(async move {
                let conn = match incoming.await {
                    Ok(c) => c,
                    Err(err) => {
                        warn!(inbound = %name, error = %err, "tuic QUIC accept failed");
                        return;
                    }
                };
                serve_connection(conn, creds, name, router).await;
            });
        }
    }))
}

struct UdpSessionEntry {
    transport: Arc<dyn PacketTransport>,
    last_active: Arc<parking_lot::Mutex<Instant>>,
    recv_task: JoinHandle<()>,
}

async fn wait_authenticated(
    auth_user: &Arc<RwLock<Option<String>>>,
    auth_notify: &Arc<Notify>,
) -> Option<String> {
    let notified = auth_notify.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    if let Some(u) = auth_user.read().await.clone() {
        return Some(u);
    }
    let _ = tokio::time::timeout(AUTH_TIMEOUT, notified).await;
    auth_user.read().await.clone()
}

async fn serve_connection(
    conn: quinn::Connection,
    creds: Arc<Vec<TuicCredential>>,
    inbound_name: String,
    router: Arc<dyn InboundRouter>,
) {
    let peer = conn.remote_address();
    let auth_user: Arc<RwLock<Option<String>>> = Arc::new(RwLock::new(None));
    let auth_notify = Arc::new(Notify::new());
    let udp_sessions: Arc<Mutex<HashMap<u16, UdpSessionEntry>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let auth_watchdog = {
        let conn = conn.clone();
        let auth_user = Arc::clone(&auth_user);
        let auth_notify = Arc::clone(&auth_notify);
        let name = inbound_name.clone();
        tokio::spawn(async move {
            if wait_authenticated(&auth_user, &auth_notify).await.is_none() {
                debug!(inbound = %name, %peer, "tuic auth deadline exceeded");
                conn.close(quinn::VarInt::from_u32(1), b"auth timeout");
            }
        })
    };

    // 1. Unidirectional streams: CMD_AUTHENTICATE, CMD_PACKET (quic mode), CMD_DISSOCIATE
    let uni_conn = conn.clone();
    let uni_auth = Arc::clone(&auth_user);
    let uni_notify = Arc::clone(&auth_notify);
    let uni_creds = Arc::clone(&creds);
    let uni_sessions = Arc::clone(&udp_sessions);
    let uni_router = Arc::clone(&router);
    let uni_name = inbound_name.clone();
    let uni_task = tokio::spawn(async move {
        while let Ok(mut recv) = uni_conn.accept_uni().await {
            let conn = uni_conn.clone();
            let auth_user = Arc::clone(&uni_auth);
            let auth_notify = Arc::clone(&uni_notify);
            let creds = Arc::clone(&uni_creds);
            let sessions = Arc::clone(&uni_sessions);
            let router = Arc::clone(&uni_router);
            let name = uni_name.clone();
            tokio::spawn(async move {
                let mut head = [0u8; 2];
                if recv.read_exact(&mut head).await.is_err() || head[0] != TUIC_VERSION {
                    return;
                }
                match head[1] {
                    CMD_AUTHENTICATE => {
                        let mut body = [0u8; 48];
                        if recv.read_exact(&mut body).await.is_err() {
                            conn.close(quinn::VarInt::from_u32(1), b"short auth");
                            return;
                        }
                        let uuid = &body[..16];
                        let token = &body[16..48];
                        let matched = creds.iter().find(|c| {
                            if !constant_time_eq(&c.uuid, uuid) {
                                return false;
                            }
                            let mut expected = [0u8; 32];
                            conn.export_keying_material(
                                &mut expected,
                                &c.uuid,
                                c.password.as_bytes(),
                            )
                            .is_ok()
                                && constant_time_eq(&expected, token)
                        });
                        match matched {
                            Some(cred) => {
                                *auth_user.write().await = Some(cred.name.clone());
                                auth_notify.notify_waiters();
                                debug!(inbound = %name, user = %cred.name, %peer, "tuic authenticated");
                            }
                            None => {
                                warn!(inbound = %name, %peer, "tuic authentication failed");
                                conn.close(quinn::VarInt::from_u32(1), b"auth failed");
                            }
                        }
                    }
                    CMD_DISSOCIATE => {
                        if auth_user.read().await.is_none() {
                            return;
                        }
                        let mut id_buf = [0u8; 2];
                        if recv.read_exact(&mut id_buf).await.is_ok() {
                            let assoc_id = u16::from_be_bytes(id_buf);
                            if let Some(entry) = sessions.lock().await.remove(&assoc_id) {
                                entry.recv_task.abort();
                            }
                        }
                    }
                    CMD_PACKET => {
                        let Some(user) = wait_authenticated(&auth_user, &auth_notify).await else {
                            return;
                        };
                        let mut fixed = [0u8; 8];
                        if recv.read_exact(&mut fixed).await.is_err() {
                            return;
                        }
                        let assoc_id = u16::from_be_bytes([fixed[0], fixed[1]]);
                        let size = u16::from_be_bytes([fixed[6], fixed[7]]) as usize;
                        let Ok(Some(target)) = read_tuic_addr_async(&mut recv).await else {
                            return;
                        };
                        let mut payload = vec![0u8; size];
                        if recv.read_exact(&mut payload).await.is_err() {
                            return;
                        }
                        forward_udp_packet(
                            &conn, &sessions, assoc_id, target, &payload, true, peer, &name, &user,
                            &router,
                        )
                        .await;
                    }
                    _ => {}
                }
            });
        }
    });

    // 2. Datagrams: CMD_HEARTBEAT, CMD_PACKET (native datagram mode)
    let dg_conn = conn.clone();
    let dg_auth = Arc::clone(&auth_user);
    let dg_notify = Arc::clone(&auth_notify);
    let dg_sessions = Arc::clone(&udp_sessions);
    let dg_router = Arc::clone(&router);
    let dg_name = inbound_name.clone();
    let dg_task = tokio::spawn(async move {
        while let Ok(dg) = dg_conn.read_datagram().await {
            if dg.len() < 2 || dg[0] != TUIC_VERSION {
                continue;
            }
            match dg[1] {
                CMD_HEARTBEAT => {
                    if dg_auth.read().await.is_none() {
                        continue;
                    }
                    let _ =
                        dg_conn.send_datagram(Bytes::from_static(&[TUIC_VERSION, CMD_HEARTBEAT]));
                }
                CMD_PACKET => {
                    let Some(user) = wait_authenticated(&dg_auth, &dg_notify).await else {
                        continue;
                    };
                    if dg.len() < 10 {
                        continue;
                    }
                    let assoc_id = u16::from_be_bytes([dg[2], dg[3]]);
                    let size = u16::from_be_bytes([dg[8], dg[9]]) as usize;
                    let mut cursor = &dg[10..];
                    let Ok(Some(target)) = decode_tuic_addr_slice(&mut cursor) else {
                        continue;
                    };
                    if cursor.len() != size {
                        continue;
                    }
                    forward_udp_packet(
                        &dg_conn,
                        &dg_sessions,
                        assoc_id,
                        target,
                        cursor,
                        false,
                        peer,
                        &dg_name,
                        &user,
                        &dg_router,
                    )
                    .await;
                }
                _ => {}
            }
        }
    });

    // 3. Bidirectional streams: CMD_CONNECT (TCP)
    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
        let auth_user = Arc::clone(&auth_user);
        let auth_notify = Arc::clone(&auth_notify);
        let router = Arc::clone(&router);
        let name = inbound_name.clone();
        tokio::spawn(async move {
            let Some(user) = wait_authenticated(&auth_user, &auth_notify).await else {
                let _ = send.finish();
                return;
            };
            let mut head = [0u8; 2];
            if recv.read_exact(&mut head).await.is_err()
                || head[0] != TUIC_VERSION
                || head[1] != CMD_CONNECT
            {
                let _ = send.finish();
                return;
            }
            let Ok(Some(target)) = read_tuic_addr_async(&mut recv).await else {
                let _ = send.finish();
                return;
            };
            let meta = InboundMeta {
                inbound_name: name,
                inbound_type: "tuic",
                protocol: "tuic",
                auth_user: Some(user),
                src_addr: peer,
            };
            let Ok(outbound) = router.open_tcp(&meta, &target).await else {
                let _ = send.finish();
                return;
            };
            let (mut out_r, mut out_w) = tokio::io::split(outbound);
            let up = async {
                let _ = tokio::io::copy(&mut recv, &mut out_w).await;
                let _ = out_w.shutdown().await;
            };
            let down = async {
                let _ = tokio::io::copy(&mut out_r, &mut send).await;
                let _ = send.finish();
            };
            tokio::join!(up, down);
        });
    }

    auth_watchdog.abort();
    uni_task.abort();
    dg_task.abort();
    let mut sessions = udp_sessions.lock().await;
    for (_, entry) in sessions.drain() {
        entry.recv_task.abort();
    }
}

#[allow(clippy::too_many_arguments)]
async fn forward_udp_packet(
    conn: &quinn::Connection,
    sessions: &Arc<Mutex<HashMap<u16, UdpSessionEntry>>>,
    assoc_id: u16,
    target: TargetAddr,
    payload: &[u8],
    over_stream: bool,
    peer: SocketAddr,
    inbound_name: &str,
    user: &str,
    router: &Arc<dyn InboundRouter>,
) {
    let existing = sessions.lock().await.get(&assoc_id).map(|e| {
        *e.last_active.lock() = Instant::now();
        Arc::clone(&e.transport)
    });
    let transport = match existing {
        Some(t) => t,
        None => {
            let meta = InboundMeta {
                inbound_name: inbound_name.to_owned(),
                inbound_type: "tuic",
                protocol: "tuic",
                auth_user: Some(user.to_owned()),
                src_addr: peer,
            };
            let Ok(t) = router.open_udp(&meta, &target).await else {
                return;
            };
            let last_active = Arc::new(parking_lot::Mutex::new(Instant::now()));
            let t_rx = Arc::clone(&t);
            let conn_rx = conn.clone();
            let reply_target = target.clone();
            let reply_active = Arc::clone(&last_active);
            let recv_task = tokio::spawn(async move {
                let mut buf = vec![0u8; 65535];
                let mut pkt_id = 0u16;
                while let Ok((n, _from)) = t_rx.recv_packet(&mut buf).await {
                    *reply_active.lock() = Instant::now();
                    pkt_id = pkt_id.wrapping_add(1);
                    let frame = encode_tuic_packet(assoc_id, pkt_id, &reply_target, &buf[..n]);
                    if over_stream {
                        if let Ok(mut uni) = conn_rx.open_uni().await {
                            let _ = uni.write_all(&frame).await;
                            let _ = uni.finish();
                        }
                    } else if conn_rx.send_datagram(Bytes::from(frame)).is_err() {
                        break;
                    }
                }
            });
            let mut guard = sessions.lock().await;
            let now = Instant::now();
            guard.retain(|_, e| {
                let alive =
                    now.saturating_duration_since(*e.last_active.lock()) < UDP_SESSION_IDLE_TTL;
                if !alive {
                    e.recv_task.abort();
                }
                alive
            });
            while guard.len() >= MAX_UDP_SESSIONS {
                if let Some(oldest) = guard
                    .iter()
                    .min_by_key(|(_, e)| *e.last_active.lock())
                    .map(|(&k, _)| k)
                    && let Some(evicted) = guard.remove(&oldest)
                {
                    evicted.recv_task.abort();
                } else {
                    break;
                }
            }
            if let Some(prev) = guard.insert(
                assoc_id,
                UdpSessionEntry {
                    transport: Arc::clone(&t),
                    last_active,
                    recv_task,
                },
            ) {
                prev.recv_task.abort();
            }
            t
        }
    };
    let _ = transport.send_packet(payload).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tuic_addr_and_packet_roundtrip() {
        let targets = [
            TargetAddr::Domain("example.com".to_owned(), 443),
            TargetAddr::Ip("1.1.1.1:53".parse().unwrap()),
            TargetAddr::Ip("[2606:4700:4700::1111]:443".parse().unwrap()),
        ];
        for target in &targets {
            let frame = encode_tuic_packet(7, 42, target, b"tuic-payload");
            assert_eq!(frame[0], TUIC_VERSION);
            assert_eq!(frame[1], CMD_PACKET);
            assert_eq!(u16::from_be_bytes([frame[2], frame[3]]), 7);
            assert_eq!(u16::from_be_bytes([frame[4], frame[5]]), 42);
            let size = u16::from_be_bytes([frame[8], frame[9]]) as usize;
            let mut cursor = &frame[10..];
            let decoded = decode_tuic_addr_slice(&mut cursor).unwrap().unwrap();
            assert_eq!(&decoded, target);
            assert_eq!(cursor.len(), size);
            assert_eq!(cursor, b"tuic-payload");
        }
    }

    #[test]
    fn tuic_uuid_parser_accepts_hyphenated_and_compact() {
        let a = parse_uuid_bytes("550e8400-e29b-41d4-a716-446655440000").unwrap();
        let b = parse_uuid_bytes("550e8400e29b41d4a716446655440000").unwrap();
        assert_eq!(a, b);
        assert!(parse_uuid_bytes("not-a-uuid").is_err());
    }

    struct EchoRouter;

    #[async_trait::async_trait]
    impl InboundRouter for EchoRouter {
        async fn open_tcp(
            &self,
            _meta: &InboundMeta,
            _target: &TargetAddr,
        ) -> io::Result<Box<dyn honk_adapter::AsyncReadWrite>> {
            let (client, mut server) = tokio::io::duplex(8192);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = server.read(&mut buf).await {
                    if n == 0 || server.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
            Ok(Box::new(client))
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
    async fn tuic_spawn_and_outbound_client_echo_roundtrip() {
        use boring::asn1::Asn1Time;
        use boring::ec::{EcGroup, EcKey};
        use boring::hash::MessageDigest;
        use boring::nid::Nid;
        use boring::pkey::PKey;
        use boring::x509::{X509Builder, X509NameBuilder};
        use honk_outbound::proxy::TcpOutbound as _;

        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec = EcKey::generate(&group).unwrap();
        let pkey = PKey::from_ec_key(ec).unwrap();
        let mut name_b = X509NameBuilder::new().unwrap();
        name_b.append_entry_by_text("CN", "localhost").unwrap();
        let name = name_b.build();
        let mut cert_b = X509Builder::new().unwrap();
        cert_b.set_version(2).unwrap();
        cert_b.set_subject_name(&name).unwrap();
        cert_b.set_issuer_name(&name).unwrap();
        cert_b.set_pubkey(&pkey).unwrap();
        let nb = Asn1Time::days_from_now(0).unwrap();
        let na = Asn1Time::days_from_now(30).unwrap();
        cert_b.set_not_before(&nb).unwrap();
        cert_b.set_not_after(&na).unwrap();
        cert_b.sign(&pkey, MessageDigest::sha256()).unwrap();
        let cert_pem = String::from_utf8(cert_b.build().to_pem().unwrap()).unwrap();
        let key_pem = String::from_utf8(pkey.private_key_to_pem_pkcs8().unwrap()).unwrap();

        let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let listen = probe.local_addr().unwrap();
        drop(probe);

        let uuid_str = "550e8400-e29b-41d4-a716-446655440000";
        let cfg = TuicInboundConfig {
            tag: "tuic-test".into(),
            listen: Some(listen.to_string()),
            uuid: Some(uuid_str.into()),
            password: Some("secret-pw".into()),
            congestion_control: Some("bbr".into()),
            tls: Some(honk_config::inbound::InboundTlsConfig {
                enabled: Some(true),
                certificate: vec![cert_pem],
                key: vec![key_pem],
                ..Default::default()
            }),
            ..Default::default()
        };

        let task = spawn(cfg, listen, Arc::new(EchoRouter))
            .await
            .expect("spawn tuic");

        let mut node = honk_config::node::Node {
            name: "tuic-cli".into(),
            address: listen.to_string(),
            host: "127.0.0.1".into(),
            port: listen.port(),
            outbound: honk_config::node::OutboundConfig::Tuic(honk_config::node::TuicConfig {
                uuid: Some(uuid_str.into()),
                password: Some("secret-pw".into()),
                congestion: Some("bbr".into()),
                alpn: Some("h3".into()),
                quic: honk_config::node::QuicOptions {
                    tls: honk_config::node::TlsOptions {
                        enabled: true,
                        sni: Some("localhost".into()),
                        skip_cert_verify: true,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                ..Default::default()
            }),
            ..Default::default()
        };
        node.id = node.derive_id();

        let handler = honk_outbound::proxy::tuic::TuicHandler::new();
        let mut ps = handler
            .dial(
                &node,
                "127.0.0.1:8080".parse().unwrap(),
                None,
                Duration::from_secs(5),
            )
            .await
            .expect("tuic dial");
        ps.stream.write_all(b"hello-tuic").await.unwrap();
        ps.stream.flush().await.unwrap();
        let mut buf = [0u8; 10];
        ps.stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello-tuic");
        drop(ps);
        task.abort();
    }

    #[tokio::test]
    async fn tuic_rejects_pre_auth_heartbeat_and_dissociate() {
        use boring::asn1::Asn1Time;
        use boring::ec::{EcGroup, EcKey};
        use boring::hash::MessageDigest;
        use boring::nid::Nid;
        use boring::pkey::PKey;
        use boring::x509::{X509Builder, X509NameBuilder};
        use honk_transport::quic::boring::{BoringQuicClientConfig, BoringQuicOptions};

        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec = EcKey::generate(&group).unwrap();
        let pkey = PKey::from_ec_key(ec).unwrap();
        let mut name_b = X509NameBuilder::new().unwrap();
        name_b.append_entry_by_text("CN", "localhost").unwrap();
        let name = name_b.build();
        let mut cert_b = X509Builder::new().unwrap();
        cert_b.set_version(2).unwrap();
        cert_b.set_subject_name(&name).unwrap();
        cert_b.set_issuer_name(&name).unwrap();
        cert_b.set_pubkey(&pkey).unwrap();
        let nb = Asn1Time::days_from_now(0).unwrap();
        let na = Asn1Time::days_from_now(30).unwrap();
        cert_b.set_not_before(&nb).unwrap();
        cert_b.set_not_after(&na).unwrap();
        cert_b.sign(&pkey, MessageDigest::sha256()).unwrap();
        let cert_pem = String::from_utf8(cert_b.build().to_pem().unwrap()).unwrap();
        let key_pem = String::from_utf8(pkey.private_key_to_pem_pkcs8().unwrap()).unwrap();

        let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let listen = probe.local_addr().unwrap();
        drop(probe);

        let cfg = TuicInboundConfig {
            tag: "tuic-preauth-test".into(),
            listen: Some(listen.to_string()),
            uuid: Some("550e8400-e29b-41d4-a716-446655440000".into()),
            password: Some("secret-pw".into()),
            tls: Some(honk_config::inbound::InboundTlsConfig {
                enabled: Some(true),
                certificate: vec![cert_pem],
                key: vec![key_pem],
                ..Default::default()
            }),
            ..Default::default()
        };

        let task = spawn(cfg, listen, Arc::new(EchoRouter))
            .await
            .expect("spawn tuic");

        let crypto = BoringQuicClientConfig::new(BoringQuicOptions {
            alpn_wire: b"\x02h3".to_vec(),
            skip_cert_verify: true,
            ..Default::default()
        })
        .expect("boring quic client config");
        let client_cfg = quinn::ClientConfig::new(Arc::new(crypto));
        let mut endpoint =
            Endpoint::client("127.0.0.1:0".parse().unwrap()).expect("client endpoint");
        endpoint.set_default_client_config(client_cfg);

        let conn = endpoint
            .connect(listen, "localhost")
            .expect("connect")
            .await
            .expect("handshake");

        // Unauthenticated peer sends CMD_HEARTBEAT datagram: must be ignored.
        conn.send_datagram(Bytes::from_static(&[TUIC_VERSION, CMD_HEARTBEAT]))
            .expect("send heartbeat");
        assert!(
            tokio::time::timeout(Duration::from_millis(250), conn.read_datagram())
                .await
                .is_err(),
            "unauthenticated peer must not receive heartbeat reply"
        );

        // Unauthenticated peer sends CMD_DISSOCIATE uni stream: must be ignored without reply.
        let mut uni = conn.open_uni().await.expect("open uni");
        uni.write_all(&[TUIC_VERSION, CMD_DISSOCIATE, 0x00, 0x01])
            .await
            .expect("write dissociate");
        let _ = uni.finish();
        assert!(
            tokio::time::timeout(Duration::from_millis(200), conn.read_datagram())
                .await
                .is_err(),
            "unauthenticated dissociate must not trigger datagram response"
        );

        conn.close(quinn::VarInt::from_u32(0), b"done");
        task.abort();
    }
}
