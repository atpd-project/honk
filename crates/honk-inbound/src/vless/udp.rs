use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use honk_adapter::PacketTransport;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use crate::{InboundMeta, InboundRouter, TargetAddr};

use super::{ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6, VLESS_VERSION};

const XUDP_STATUS_NEW: u8 = 0x01;
const XUDP_STATUS_KEEP: u8 = 0x02;
const XUDP_STATUS_END: u8 = 0x03;
const XUDP_STATUS_KEEPALIVE: u8 = 0x04;
const XUDP_OPTION_DATA: u8 = 0x01;
const XUDP_NETWORK_UDP: u8 = 0x02;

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

pub(super) async fn handle_packetaddr_udp<R>(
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

/// XUDP (`CMD_MUX = 0x03`) server-side framing (xray-core / sing-box / honk-outbound).
pub(super) async fn handle_xudp<S>(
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
