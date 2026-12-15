use std::collections::HashMap;
use std::io::IoSlice;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use honk_config::inbound::InboundConfig;
use honk_outbound::proxy::PacketTransport;
use honk_outbound::proxy::hysteria2::codec::{
    encode_udp_message, h3_headers_frame, qpack_decode_field_section, qpack_encode_response_fields,
    random_padding, read_varint_stream, skip_bytes, write_varint,
};
use honk_outbound::quic::boring::BoringQuicServerConfig;
use quinn::{Endpoint, EndpointConfig, ServerConfig, TransportConfig};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::{InboundMeta, InboundRouter, TargetAddr};

const H3_FRAME_HEADERS: u64 = 0x01;
const FRAME_TYPE_TCP_REQUEST: u64 = 0x401;
const MAX_FIELD_SECTION: u64 = 64 * 1024;
const MAX_ADDRESS_LENGTH: u64 = 2048;
const MAX_PADDING_LENGTH: u64 = 4096;

pub async fn spawn(
    cfg: InboundConfig,
    listen: SocketAddr,
    router: Arc<dyn InboundRouter>,
) -> anyhow::Result<JoinHandle<()>> {
    let cert_path = cfg
        .tls_cert
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("hysteria2 inbound requires tls_cert"))?;
    let key_path = cfg
        .tls_key
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("hysteria2 inbound requires tls_key"))?;
    let passwords: Arc<Vec<(String, String)>> = Arc::new(
        cfg.effective_users()
            .into_iter()
            .map(|u| (u.name, u.credential))
            .collect(),
    );
    if passwords.is_empty() {
        anyhow::bail!("hysteria2 inbound requires at least one password/user");
    }

    let crypto = BoringQuicServerConfig::from_pem_files(cert_path, key_path, &[b"h3"])?;
    let mut transport = TransportConfig::default();
    transport.max_idle_timeout(Some(Duration::from_secs(120).try_into()?));
    transport.keep_alive_interval(Some(Duration::from_secs(10)));
    transport.initial_rtt(Duration::from_millis(20));
    transport.initial_mtu(1252);
    let mut mtud = quinn::MtuDiscoveryConfig::default();
    mtud.upper_bound(1452);
    transport.mtu_discovery_config(Some(mtud));
    transport.stream_receive_window((6 * 1024 * 1024u32).into());
    transport.receive_window((12 * 1024 * 1024u32).into());
    transport.send_window(12 * 1024 * 1024);
    transport.max_concurrent_bidi_streams(256u32.into());
    transport.datagram_receive_buffer_size(Some(1024 * 1024));
    transport.datagram_send_buffer_size(1024 * 1024);
    let mut cubic = quinn::congestion::CubicConfig::default();
    cubic.initial_window(256 * 1024);
    transport.congestion_controller_factory(Arc::new(cubic));

    let mut server_cfg = ServerConfig::with_crypto(Arc::new(crypto));
    server_cfg.transport_config(Arc::new(transport));

    let domain = if listen.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    let _ = sock.set_recv_buffer_size(4 * 1024 * 1024);
    let _ = sock.set_send_buffer_size(8 * 1024 * 1024);
    sock.set_nonblocking(true)?;
    sock.bind(&listen.into())?;
    let std_udp: std::net::UdpSocket = sock.into();
    let endpoint = Endpoint::new(
        EndpointConfig::default(),
        Some(server_cfg),
        std_udp,
        Arc::new(quinn::TokioRuntime),
    )?;
    let name = cfg.name.clone();
    Ok(tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let router = Arc::clone(&router);
            let passwords = Arc::clone(&passwords);
            let name = name.clone();
            tokio::spawn(async move {
                match incoming.await {
                    Ok(conn) => {
                        handle_connection(conn, passwords, name, router).await;
                    }
                    Err(err) => {
                        debug!(inbound = %name, error = %err, "hysteria2 QUIC handshake failed");
                    }
                }
            });
        }
    }))
}

async fn handle_connection(
    conn: quinn::Connection,
    passwords: Arc<Vec<(String, String)>>,
    inbound_name: String,
    router: Arc<dyn InboundRouter>,
) {
    let peer = conn.remote_address();

    // Send HTTP/3 server control stream preface (control stream 0x00 + empty SETTINGS frame 0x04)
    // and keep the SendStream alive for the duration of the connection.
    let _control_stream = match conn.open_uni().await {
        Ok(mut send) => {
            if send.write_all(&[0x00, 0x04, 0x00]).await.is_ok() {
                Some(send)
            } else {
                None
            }
        }
        Err(_) => None,
    };

    // Drain client unidirectional H3 control / QPACK streams.
    let uni_conn = conn.clone();
    let uni_task = tokio::spawn(async move {
        while let Ok(mut recv) = uni_conn.accept_uni().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while matches!(recv.read(&mut buf).await, Ok(Some(_))) {}
            });
        }
    });

    let authed_user: Arc<OnceLock<String>> = Arc::new(OnceLock::new());

    // Bidirectional streams: H3 auth and TCP 0x401 requests.
    let bi_conn = conn.clone();
    let bi_auth = Arc::clone(&authed_user);
    let bi_router = Arc::clone(&router);
    let bi_name = inbound_name.clone();
    let bi_task = tokio::spawn(async move {
        while let Ok((send, recv)) = bi_conn.accept_bi().await {
            let auth = Arc::clone(&bi_auth);
            let passwords = Arc::clone(&passwords);
            let router = Arc::clone(&bi_router);
            let name = bi_name.clone();
            tokio::spawn(async move {
                handle_bi_stream(send, recv, peer, auth, &passwords, &name, router).await;
            });
        }
    });

    // QUIC datagrams: Hysteria2 UDP sessions.
    struct UdpSession {
        transport: Arc<dyn PacketTransport>,
        reply_task: JoinHandle<()>,
    }
    let sessions: Arc<Mutex<HashMap<u32, UdpSession>>> = Arc::new(Mutex::new(HashMap::new()));
    let next_pkt_id = Arc::new(AtomicU16::new(1));

    while let Ok(datagram) = conn.read_datagram().await {
        let Some(auth_user) = authed_user.get() else {
            continue;
        };
        let Some((session_id, target, payload)) = decode_single_udp_datagram(&datagram) else {
            continue;
        };

        let transport = {
            let mut guard = sessions.lock().await;
            if let Some(existing) = guard.get(&session_id) {
                Arc::clone(&existing.transport)
            } else {
                let meta = InboundMeta {
                    inbound_name: inbound_name.clone(),
                    inbound_type: "hysteria2",
                    protocol: "hysteria2",
                    auth_user: (!auth_user.is_empty()).then(|| auth_user.clone()),
                    src_addr: peer,
                };
                match router.open_udp(&meta, &target).await {
                    Ok(t) => {
                        let t_recv = Arc::clone(&t);
                        let conn_reply = conn.clone();
                        let pkt_counter = Arc::clone(&next_pkt_id);
                        let reply_task = tokio::spawn(async move {
                            let mut buf = vec![0u8; 4096];
                            loop {
                                let Ok((n, src)) = t_recv.recv_packet(&mut buf).await else {
                                    break;
                                };
                                let addr_str = src.to_string();
                                let pkt_id = pkt_counter.fetch_add(1, Ordering::Relaxed);
                                let frame = encode_udp_message(
                                    session_id,
                                    pkt_id,
                                    0,
                                    1,
                                    &addr_str,
                                    &buf[..n],
                                );
                                if conn_reply.send_datagram(Bytes::from(frame)).is_err() {
                                    break;
                                }
                            }
                        });
                        guard.insert(
                            session_id,
                            UdpSession {
                                transport: Arc::clone(&t),
                                reply_task,
                            },
                        );
                        t
                    }
                    Err(err) => {
                        debug!(inbound = %inbound_name, %peer, error = %err, "hysteria2 open_udp failed");
                        continue;
                    }
                }
            }
        };

        if let Err(err) = transport.send_packet(payload).await {
            debug!(inbound = %inbound_name, %peer, error = %err, "hysteria2 UDP send_packet failed");
        }
    }

    uni_task.abort();
    bi_task.abort();
    for (_, sess) in sessions.lock().await.drain() {
        sess.reply_task.abort();
    }
}

async fn handle_bi_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    peer: SocketAddr,
    authed_user: Arc<OnceLock<String>>,
    passwords: &[(String, String)],
    inbound_name: &str,
    router: Arc<dyn InboundRouter>,
) {
    let Ok(frame_type) = read_varint_stream(&mut recv).await else {
        return;
    };
    match frame_type {
        H3_FRAME_HEADERS => {
            handle_auth_request(&mut send, &mut recv, authed_user, passwords).await;
        }
        FRAME_TYPE_TCP_REQUEST => {
            if let Some(auth_user) = authed_user.get() {
                handle_tcp_request(send, recv, peer, inbound_name, auth_user, router).await;
            }
        }
        _ => {}
    }
}

async fn handle_auth_request(
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
    authed_user_slot: Arc<OnceLock<String>>,
    passwords: &[(String, String)],
) {
    let Ok(len) = read_varint_stream(recv).await else {
        return;
    };
    if len > MAX_FIELD_SECTION {
        return;
    }
    let mut payload = vec![0u8; len as usize];
    if recv.read_exact(&mut payload).await.is_err() {
        return;
    }
    let Ok(fields) = qpack_decode_field_section(&payload) else {
        return;
    };
    let get = |name: &str| {
        fields
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    };
    let authed_user = if get(":method") == Some("POST") && get(":path") == Some("/auth") {
        get("hysteria-auth").and_then(|presented| {
            passwords
                .iter()
                .find(|(_, expected)| expected == presented)
                .map(|(name, _)| name.as_str())
        })
    } else {
        None
    };
    let authed = authed_user.is_some();
    if let Some(user_name) = authed_user {
        debug!(user = user_name, "hysteria2 user authenticated");
        let _ = authed_user_slot.set(user_name.to_owned());
    }
    let status = if authed { "233" } else { "404" };
    let udp = if authed { "true" } else { "false" };
    let padding = random_padding(64, 512);
    let section = qpack_encode_response_fields(&[
        (":status", status),
        ("hysteria-udp", udp),
        ("hysteria-cc-rx", "0"),
        ("hysteria-padding", &padding),
        ("content-length", "0"),
    ]);
    let _ = send.write_all(&h3_headers_frame(&section)).await;
    let _ = send.finish();
}

async fn handle_tcp_request(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    peer: SocketAddr,
    inbound_name: &str,
    auth_user: &str,
    router: Arc<dyn InboundRouter>,
) {
    let Ok(addr_len) = read_varint_stream(&mut recv).await else {
        return;
    };
    if addr_len == 0 || addr_len > MAX_ADDRESS_LENGTH {
        return;
    }
    let mut addr_bytes = vec![0u8; addr_len as usize];
    if recv.read_exact(&mut addr_bytes).await.is_err() {
        return;
    }
    let Ok(padding_len) = read_varint_stream(&mut recv).await else {
        return;
    };
    if padding_len > MAX_PADDING_LENGTH || skip_bytes(&mut recv, padding_len).await.is_err() {
        return;
    }
    let Ok(addr_str) = std::str::from_utf8(&addr_bytes) else {
        return;
    };
    let Some(target) = parse_host_port(addr_str) else {
        return;
    };

    let meta = InboundMeta {
        inbound_name: inbound_name.to_string(),
        inbound_type: "hysteria2",
        protocol: "hysteria2",
        auth_user: (!auth_user.is_empty()).then(|| auth_user.to_owned()),
        src_addr: peer,
    };

    match router.open_tcp(&meta, &target).await {
        Ok(upstream) => {
            let pad = random_padding(64, 256);
            let mut resp = vec![0x00u8, 0x00u8]; // status = 0 (OK), msg len = 0
            write_varint(&mut resp, pad.len() as u64);
            resp.extend_from_slice(pad.as_bytes());
            if send.write_all(&resp).await.is_err() {
                return;
            }
            if (*upstream).as_any().is::<tokio::net::TcpStream>() {
                let tcp = *upstream
                    .into_any()
                    .downcast::<tokio::net::TcpStream>()
                    .expect("checked TcpStream");
                let (u_read, u_write) = tcp.into_split();
                relay_quic_stream(send, recv, u_read, u_write).await;
            } else {
                let (u_read, u_write) = tokio::io::split(upstream);
                relay_quic_stream(send, recv, u_read, u_write).await;
            }
        }
        Err(err) => {
            let msg = err.to_string();
            let mut resp = vec![0x01u8];
            write_varint(&mut resp, msg.len() as u64);
            resp.extend_from_slice(msg.as_bytes());
            resp.push(0x00); // padding len = 0
            let _ = send.write_all(&resp).await;
            let _ = send.finish();
            warn!(inbound = %inbound_name, %peer, error = %err, "hysteria2 open_tcp failed");
        }
    }
}

async fn write_all_chunks<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    chunks: &[Bytes],
) -> std::io::Result<()> {
    let mut idx = 0;
    let mut off = 0;
    while idx < chunks.len() {
        while idx < chunks.len() && off == chunks[idx].len() {
            idx += 1;
            off = 0;
        }
        if idx >= chunks.len() {
            break;
        }
        if writer.is_write_vectored() {
            let mut slices = std::array::from_fn::<_, 32, _>(|_| IoSlice::new(&[]));
            let mut count = 0;
            slices[count] = IoSlice::new(&chunks[idx][off..]);
            count += 1;
            for chunk in &chunks[idx + 1..] {
                if count == slices.len() {
                    break;
                }
                if !chunk.is_empty() {
                    slices[count] = IoSlice::new(chunk);
                    count += 1;
                }
            }
            let n = writer.write_vectored(&slices[..count]).await?;
            if n == 0 {
                return Err(std::io::ErrorKind::WriteZero.into());
            }
            let mut rem = n;
            while rem > 0 && idx < chunks.len() {
                let avail = chunks[idx].len() - off;
                if rem >= avail {
                    rem -= avail;
                    idx += 1;
                    off = 0;
                } else {
                    off += rem;
                    rem = 0;
                }
            }
        } else {
            writer.write_all(&chunks[idx][off..]).await?;
            idx += 1;
            off = 0;
        }
    }
    Ok(())
}

async fn relay_quic_stream<R, W>(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    mut u_read: R,
    mut u_write: W,
) where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    const MIN_U2C_BUF: usize = 32 * 1024;
    const MAX_U2C_BUF: usize = 256 * 1024;
    const SLAB_U2C_BUF: usize = 512 * 1024;
    let c2u = async move {
        let mut chunks = [const { Bytes::new() }; 32];
        loop {
            match recv.read_chunks(&mut chunks).await {
                Ok(Some(count)) => write_all_chunks(&mut u_write, &chunks[..count]).await?,
                Ok(None) => break,
                Err(e) => return Err(std::io::Error::other(e)),
            }
        }
        let _ = u_write.shutdown().await;
        Ok::<(), std::io::Error>(())
    };
    let u2c = async move {
        let mut cap = MIN_U2C_BUF;
        let mut buf = BytesMut::new();
        loop {
            if buf.capacity() < cap {
                let alloc_cap = if cap == MAX_U2C_BUF {
                    SLAB_U2C_BUF
                } else {
                    cap
                };
                buf = BytesMut::with_capacity(alloc_cap);
            }
            let read_cap = buf.capacity();
            let n = u_read.read_buf(&mut buf).await?;
            if n == 0 {
                break;
            }
            if n == read_cap && cap < MAX_U2C_BUF {
                cap = (cap * 2).min(MAX_U2C_BUF);
            }
            let chunk = buf.split().freeze();
            send.write_chunk(chunk)
                .await
                .map_err(std::io::Error::other)?;
        }
        let _ = send.finish();
        Ok::<(), std::io::Error>(())
    };
    let _ = tokio::try_join!(c2u, u2c);
}

fn parse_host_port(addr: &str) -> Option<TargetAddr> {
    if let Ok(sock) = addr.parse::<SocketAddr>() {
        return Some(TargetAddr::Ip(sock));
    }
    let (host, port) = addr.rsplit_once(':')?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let port: u16 = port.parse().ok()?;
    if host.is_empty() {
        return None;
    }
    Some(TargetAddr::Domain(host.to_string(), port))
}

fn decode_single_udp_datagram(data: &[u8]) -> Option<(u32, TargetAddr, &[u8])> {
    if data.len() < 9 {
        return None;
    }
    let session_id = u32::from_be_bytes(data[0..4].try_into().ok()?);
    let _packet_id = u16::from_be_bytes(data[4..6].try_into().ok()?);
    let frag_id = data[6];
    let frag_total = data[7];
    if frag_total != 1 || frag_id != 0 {
        return None;
    }
    let first = data[8];
    let len_len = 1usize << (first >> 6);
    if data.len() < 8 + len_len {
        return None;
    }
    let mut addr_len = (first & 0x3f) as u64;
    for &b in &data[9..8 + len_len] {
        addr_len = (addr_len << 8) | b as u64;
    }
    if addr_len == 0 || addr_len > MAX_ADDRESS_LENGTH {
        return None;
    }
    let start = 8 + len_len;
    let end = start.checked_add(usize::try_from(addr_len).ok()?)?;
    if data.len() <= end {
        return None;
    }
    let addr_str = std::str::from_utf8(&data[start..end]).ok()?;
    let target = parse_host_port(addr_str)?;
    Some((session_id, target, &data[end..]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    struct PartialVectoredWriter {
        out: Vec<u8>,
        max_per_call: usize,
    }

    impl tokio::io::AsyncWrite for PartialVectoredWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let n = buf.len().min(self.max_per_call);
            self.out.extend_from_slice(&buf[..n]);
            Poll::Ready(Ok(n))
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> Poll<std::io::Result<usize>> {
            let mut rem = self.max_per_call;
            let mut written = 0;
            for slice in bufs {
                assert!(!slice.is_empty());
                if rem == 0 {
                    break;
                }
                let take = slice.len().min(rem);
                self.out.extend_from_slice(&slice[..take]);
                written += take;
                rem -= take;
            }
            Poll::Ready(Ok(written))
        }

        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn write_all_chunks_handles_partial_vectored_and_empty_chunks() {
        let mut writer = PartialVectoredWriter {
            out: Vec::new(),
            max_per_call: 5,
        };
        let chunks = vec![
            Bytes::new(),
            Bytes::from_static(b"hello "),
            Bytes::new(),
            Bytes::from_static(b"world!"),
            Bytes::new(),
        ];
        write_all_chunks(&mut writer, &chunks).await.unwrap();
        assert_eq!(&writer.out, b"hello world!");
    }
}
