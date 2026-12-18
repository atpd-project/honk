use std::collections::HashMap;
use std::io::IoSlice;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use boring::ssl::{SslConnector, SslMethod};
use bytes::{Bytes, BytesMut};
use honk_adapter::PacketTransport;
use honk_config::inbound::{Hysteria2InboundConfig, Hysteria2MasqueradeConfig};
use honk_outbound::proxy::hysteria2::codec::{
    BrutalConfig, Defragmenter, Hy2UdpSocket, MAX_UDP_SIZE, RawUdpDatagram, h3_headers_frame,
    plan_udp_message, qpack_decode_field_section, qpack_encode_response_fields, random_padding,
    read_varint_stream, skip_bytes, write_varint,
};
use quinn::{Endpoint, EndpointConfig, ServerConfig, TransportConfig};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::{InboundMeta, InboundRouter, TargetAddr};

const H3_FRAME_DATA: u64 = 0x00;
const H3_FRAME_HEADERS: u64 = 0x01;
const FRAME_TYPE_TCP_REQUEST: u64 = 0x401;
const MAX_FIELD_SECTION: u64 = 64 * 1024;
const MAX_ADDRESS_LENGTH: u64 = 2048;
const MAX_PADDING_LENGTH: u64 = 4096;
const MAX_MASQUERADE_BODY: usize = 2 * 1024 * 1024;
const AUTH_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_UDP_SESSIONS: usize = 256;
const UDP_SESSION_IDLE_TTL: Duration = Duration::from_secs(60);

#[derive(Clone)]
struct Hy2ServerPolicy {
    passwords: Arc<Vec<(String, String)>>,
    cc_rx_header: Arc<str>,
    masquerade: Option<Arc<Hysteria2MasqueradeConfig>>,
}

pub async fn spawn(
    cfg: Hysteria2InboundConfig,
    listen: SocketAddr,
    router: Arc<dyn InboundRouter>,
) -> anyhow::Result<JoinHandle<()>> {
    let passwords: Arc<Vec<(String, String)>> = Arc::new(
        cfg.effective_users()
            .into_iter()
            .map(|u| (u.name, u.credential))
            .collect(),
    );
    if passwords.is_empty() {
        anyhow::bail!("hysteria2 inbound requires at least one password/user");
    }

    let cc_rx_header: Arc<str> =
        if cfg.ignore_client_bandwidth && cfg.up_mbps.is_none() && cfg.down_mbps.is_none() {
            Arc::from("auto")
        } else if let Some(mbps) = cfg.up_mbps.filter(|&v| v > 0) {
            Arc::from((u64::from(mbps) * 1_000_000 / 8).to_string())
        } else {
            Arc::from("0")
        };
    let policy = Hy2ServerPolicy {
        passwords,
        cc_rx_header,
        masquerade: cfg.masquerade.clone().map(Arc::new),
    };
    let obfs_mode = cfg.obfs.as_ref().and_then(|o| {
        let pw = o.password.as_deref()?.as_bytes();
        if o.kind.eq_ignore_ascii_case("gecko") {
            let (min_packet_size, max_packet_size) = o.gecko_bounds();
            Some(honk_outbound::proxy::hysteria2::codec::Hy2ObfsMode::Gecko {
                password: pw,
                min_packet_size,
                max_packet_size,
            })
        } else if o.kind.eq_ignore_ascii_case("salamander") {
            Some(honk_outbound::proxy::hysteria2::codec::Hy2ObfsMode::Salamander(pw))
        } else {
            None
        }
    });

    let crypto = crate::tls::build_quic_server_config(cfg.tls.as_ref(), "hysteria2", &[b"h3"])?;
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
    if let Some(down) = cfg.down_mbps.filter(|&v| v > 0) {
        transport.congestion_controller_factory(Arc::new(BrutalConfig::from_bps(
            u64::from(down) * 1_000_000,
        )));
    } else {
        let mut cubic = quinn::congestion::CubicConfig::default();
        cubic.initial_window(256 * 1024);
        transport.congestion_controller_factory(Arc::new(cubic));
    }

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
    let endpoint = if let Some(mode) = obfs_mode {
        let tokio_udp = tokio::net::UdpSocket::from_std(std_udp)?;
        let wrapped = Hy2UdpSocket::wrap_bound_with_obfs(tokio_udp, Some(mode), 1452)?;
        Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(server_cfg),
            wrapped,
            Arc::new(quinn::TokioRuntime),
        )?
    } else {
        Endpoint::new(
            EndpointConfig::default(),
            Some(server_cfg),
            std_udp,
            Arc::new(quinn::TokioRuntime),
        )?
    };
    let name = cfg.tag.clone();
    Ok(tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let router = Arc::clone(&router);
            let policy = policy.clone();
            let name = name.clone();
            tokio::spawn(async move {
                match incoming.await {
                    Ok(conn) => {
                        handle_connection(conn, policy, name, router).await;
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
    policy: Hy2ServerPolicy,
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
    let (auth_tx, mut auth_rx) = watch::channel(false);

    let auth_watchdog = {
        let conn = conn.clone();
        let authed = Arc::clone(&authed_user);
        let name = inbound_name.clone();
        tokio::spawn(async move {
            if tokio::time::timeout(AUTH_TIMEOUT, auth_rx.wait_for(|&ok| ok))
                .await
                .is_err()
                && authed.get().is_none()
            {
                debug!(inbound = %name, %peer, "hysteria2 auth deadline exceeded");
                conn.close(quinn::VarInt::from_u32(0), b"auth timeout");
            }
        })
    };

    // Bidirectional streams: H3 auth / masquerade and TCP 0x401 requests.
    let bi_conn = conn.clone();
    let bi_auth = Arc::clone(&authed_user);
    let bi_auth_tx = auth_tx.clone();
    let bi_router = Arc::clone(&router);
    let bi_name = inbound_name.clone();
    let bi_policy = policy.clone();
    let bi_task = tokio::spawn(async move {
        while let Ok((send, recv)) = bi_conn.accept_bi().await {
            let auth = Arc::clone(&bi_auth);
            let auth_tx = bi_auth_tx.clone();
            let policy = bi_policy.clone();
            let router = Arc::clone(&bi_router);
            let name = bi_name.clone();
            tokio::spawn(async move {
                handle_bi_stream(send, recv, peer, auth, auth_tx, &policy, &name, router).await;
            });
        }
    });

    // QUIC datagrams: Hysteria2 UDP sessions with multi-fragment reassembly.
    struct UdpSession {
        transport: Arc<dyn PacketTransport>,
        last_active: Arc<parking_lot::Mutex<Instant>>,
        reply_task: JoinHandle<()>,
    }
    let sessions: Arc<Mutex<HashMap<u32, UdpSession>>> = Arc::new(Mutex::new(HashMap::new()));
    let mut defrags: HashMap<u32, Defragmenter> = HashMap::new();
    let next_pkt_id = Arc::new(AtomicU16::new(1));
    let defrag_sentinel_peer = SocketAddr::from(([0, 0, 0, 0], 0));

    while let Ok(datagram) = conn.read_datagram().await {
        let Some(auth_user) = authed_user.get() else {
            continue;
        };
        let Some(raw) = RawUdpDatagram::decode(datagram) else {
            continue;
        };
        let Some(target) = parse_host_port(raw.addr_str()) else {
            continue;
        };
        let session_id = raw.session_id;
        let payload = if raw.frag_total == 1 && raw.frag_id == 0 {
            raw.into_payload().to_vec()
        } else {
            if defrags.len() >= 512 && !defrags.contains_key(&session_id) {
                defrags.clear();
            }
            let defrag = defrags
                .entry(session_id)
                .or_insert_with(|| Defragmenter::new(MAX_UDP_SIZE));
            let Some((assembled, _)) = defrag.feed(
                raw.packet_id,
                raw.frag_id,
                raw.frag_total,
                Some(defrag_sentinel_peer),
                raw.into_payload(),
            ) else {
                continue;
            };
            assembled.into_vec()
        };

        let existing = {
            let guard = sessions.lock().await;
            guard.get(&session_id).map(|existing| {
                *existing.last_active.lock() = Instant::now();
                Arc::clone(&existing.transport)
            })
        };
        let transport = match existing {
            Some(t) => t,
            None => {
                let meta = InboundMeta {
                    inbound_name: inbound_name.clone(),
                    inbound_type: "hysteria2",
                    protocol: "hysteria2",
                    auth_user: (!auth_user.is_empty()).then(|| auth_user.clone()),
                    src_addr: peer,
                };
                match router.open_udp(&meta, &target).await {
                    Ok(t) => {
                        let last_active = Arc::new(parking_lot::Mutex::new(Instant::now()));
                        let t_recv = Arc::clone(&t);
                        let conn_reply = conn.clone();
                        let pkt_counter = Arc::clone(&next_pkt_id);
                        let reply_active = Arc::clone(&last_active);
                        let reply_task = tokio::spawn(async move {
                            let mut buf = vec![0u8; MAX_UDP_SIZE];
                            loop {
                                let Ok((n, src)) = t_recv.recv_packet(&mut buf).await else {
                                    break;
                                };
                                *reply_active.lock() = Instant::now();
                                let addr_str = src.to_string();
                                let pkt_id = pkt_counter.fetch_add(1, Ordering::Relaxed);
                                let max_dg = conn_reply.max_datagram_size().unwrap_or(1200);
                                let Ok(frags) = plan_udp_message(
                                    session_id,
                                    pkt_id,
                                    &addr_str,
                                    &buf[..n],
                                    max_dg,
                                ) else {
                                    continue;
                                };
                                for frame in frags {
                                    if conn_reply.send_datagram(Bytes::from(frame)).is_err() {
                                        return;
                                    }
                                }
                            }
                        });
                        let mut guard = sessions.lock().await;
                        let now = Instant::now();
                        guard.retain(|id, s| {
                            let alive = now.saturating_duration_since(*s.last_active.lock())
                                < UDP_SESSION_IDLE_TTL;
                            if !alive {
                                s.reply_task.abort();
                                defrags.remove(id);
                            }
                            alive
                        });
                        while guard.len() >= MAX_UDP_SESSIONS {
                            if let Some(oldest) = guard
                                .iter()
                                .min_by_key(|(_, s)| *s.last_active.lock())
                                .map(|(&k, _)| k)
                                && let Some(evicted) = guard.remove(&oldest)
                            {
                                evicted.reply_task.abort();
                                defrags.remove(&oldest);
                            } else {
                                break;
                            }
                        }
                        if let Some(prev) = guard.insert(
                            session_id,
                            UdpSession {
                                transport: Arc::clone(&t),
                                last_active,
                                reply_task,
                            },
                        ) {
                            prev.reply_task.abort();
                        }
                        t
                    }
                    Err(err) => {
                        debug!(inbound = %inbound_name, %peer, error = %err, "hysteria2 open_udp failed");
                        continue;
                    }
                }
            }
        };

        if let Err(err) = transport.send_packet(&payload).await {
            debug!(inbound = %inbound_name, %peer, error = %err, "hysteria2 UDP send_packet failed");
        }
    }

    auth_watchdog.abort();
    uni_task.abort();
    bi_task.abort();
    for (_, sess) in sessions.lock().await.drain() {
        sess.reply_task.abort();
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_bi_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    peer: SocketAddr,
    authed_user: Arc<OnceLock<String>>,
    auth_tx: watch::Sender<bool>,
    policy: &Hy2ServerPolicy,
    inbound_name: &str,
    router: Arc<dyn InboundRouter>,
) {
    let Ok(frame_type) = read_varint_stream(&mut recv).await else {
        return;
    };
    match frame_type {
        H3_FRAME_HEADERS => {
            handle_http3_request(&mut send, &mut recv, authed_user, auth_tx, policy).await;
        }
        FRAME_TYPE_TCP_REQUEST => {
            if let Some(auth_user) = authed_user.get() {
                handle_tcp_request(send, recv, peer, inbound_name, auth_user, router).await;
            }
        }
        _ => {}
    }
}

async fn handle_http3_request(
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
    authed_user_slot: Arc<OnceLock<String>>,
    auth_tx: watch::Sender<bool>,
    policy: &Hy2ServerPolicy,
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
    let method = get(":method").unwrap_or("GET");
    let path = get(":path").unwrap_or("/");
    let authority = get(":authority").or_else(|| get("host"));

    if method == "POST"
        && path == "/auth"
        && let Some(user_name) = get("hysteria-auth").and_then(|presented| {
            policy
                .passwords
                .iter()
                .find(|(_, expected)| expected == presented)
                .map(|(name, _)| name.as_str())
        })
    {
        debug!(user = user_name, "hysteria2 user authenticated");
        let _ = authed_user_slot.set(user_name.to_owned());
        let _ = auth_tx.send(true);
        let padding = random_padding(64, 512);
        let section = qpack_encode_response_fields(&[
            (":status", "233"),
            ("hysteria-udp", "true"),
            ("hysteria-cc-rx", policy.cc_rx_header.as_ref()),
            ("hysteria-padding", &padding),
            ("content-length", "0"),
        ]);
        let _ = send.write_all(&h3_headers_frame(&section)).await;
        let _ = send.finish();
        return;
    }

    if let Some(masq) = &policy.masquerade {
        serve_masquerade(send, masq, method, path, authority, &fields).await;
    } else {
        let padding = random_padding(64, 512);
        let section = qpack_encode_response_fields(&[
            (":status", "404"),
            ("hysteria-udp", "false"),
            ("hysteria-cc-rx", "0"),
            ("hysteria-padding", &padding),
            ("content-length", "0"),
        ]);
        let _ = send.write_all(&h3_headers_frame(&section)).await;
        let _ = send.finish();
    }
}

fn h3_data_frame(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 8 + body.len());
    write_varint(&mut out, H3_FRAME_DATA);
    write_varint(&mut out, body.len() as u64);
    out.extend_from_slice(body);
    out
}

async fn write_h3_response(
    send: &mut quinn::SendStream,
    status: u16,
    headers: &[(&str, &str)],
    body: &[u8],
) {
    let status_str = status.to_string();
    let len_str = body.len().to_string();
    let mut all = Vec::with_capacity(2 + headers.len());
    all.push((":status", status_str.as_str()));
    all.extend_from_slice(headers);
    if !headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-length"))
    {
        all.push(("content-length", len_str.as_str()));
    }
    let section = qpack_encode_response_fields(&all);
    let _ = send.write_all(&h3_headers_frame(&section)).await;
    if !body.is_empty() {
        let _ = send.write_all(&h3_data_frame(body)).await;
    }
    let _ = send.finish();
}

async fn serve_masquerade(
    send: &mut quinn::SendStream,
    masq: &Hysteria2MasqueradeConfig,
    method: &str,
    path: &str,
    authority: Option<&str>,
    req_headers: &[(String, String)],
) {
    match masq {
        Hysteria2MasqueradeConfig::String {
            status_code,
            headers,
            content,
        } => {
            let status = status_code.unwrap_or(200);
            let lowered: Vec<(String, &str)> = headers
                .iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), v.as_str()))
                .collect();
            let refs: Vec<(&str, &str)> = lowered.iter().map(|(k, v)| (k.as_str(), *v)).collect();
            write_h3_response(send, status, &refs, content.as_bytes()).await;
        }
        Hysteria2MasqueradeConfig::File { directory } => {
            if let Some(resolved) = resolve_safe_masq_file(Path::new(directory), path)
                && let Ok(bytes) = tokio::fs::read(&resolved).await
            {
                let ctype = guess_content_type(&resolved);
                write_h3_response(send, 200, &[("content-type", ctype)], &bytes).await;
                return;
            }
            write_h3_response(send, 404, &[("content-type", "text/plain")], b"Not Found").await;
        }
        Hysteria2MasqueradeConfig::Proxy { url, rewrite_host } => {
            match fetch_masquerade_proxy(url, *rewrite_host, method, path, authority, req_headers)
                .await
            {
                Ok((status, resp_headers, body)) => {
                    let refs: Vec<(&str, &str)> = resp_headers
                        .iter()
                        .map(|(k, v)| (k.as_str(), v.as_str()))
                        .collect();
                    write_h3_response(send, status, &refs, &body).await;
                }
                Err(err) => {
                    debug!(error = %err, "hysteria2 masquerade reverse proxy failed");
                    write_h3_response(send, 502, &[("content-type", "text/plain")], b"Bad Gateway")
                        .await;
                }
            }
        }
    }
}

fn resolve_safe_masq_file(root: &Path, req_path: &str) -> Option<PathBuf> {
    let raw_path = req_path.split(['?', '#']).next().unwrap_or("/");
    let trimmed = raw_path.trim_start_matches('/');
    if trimmed.contains('\0') {
        return None;
    }
    let mut rel = PathBuf::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Normal(seg) => rel.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    let canonical_root = std::fs::canonicalize(root).ok()?;
    let mut candidate = canonical_root.join(&rel);
    if candidate.is_dir() {
        candidate.push("index.html");
    }
    let canonical_file = std::fs::canonicalize(&candidate).ok()?;
    canonical_file
        .starts_with(&canonical_root)
        .then_some(canonical_file)
}

fn guess_content_type(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js" | "mjs") => "application/javascript; charset=utf-8",
        Some("json") => "application/json",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("svg") => "image/svg+xml",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn is_valid_http_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn is_valid_http_header_value(s: &str) -> bool {
    s.bytes().all(|b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

fn is_valid_http_vchar_nonempty(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

fn build_masquerade_proxy_request(
    host_header: &str,
    rewrite_host: bool,
    method: &str,
    req_path: &str,
    authority: Option<&str>,
    req_headers: &[(String, String)],
) -> std::io::Result<String> {
    if !is_valid_http_vchar_nonempty(req_path) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid masquerade request path",
        ));
    }
    if let Some(auth) = authority
        && !is_valid_http_vchar_nonempty(auth)
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid masquerade request authority",
        ));
    }
    let effective_host = if rewrite_host {
        host_header
    } else {
        authority.unwrap_or(host_header)
    };
    if !is_valid_http_vchar_nonempty(effective_host) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid masquerade host header",
        ));
    }
    let clean_path = if req_path.starts_with('/') {
        req_path
    } else {
        "/"
    };
    let safe_method = match method {
        "GET" | "HEAD" | "POST" | "OPTIONS" => method,
        _ => "GET",
    };

    let mut wire_req = format!("{safe_method} {clean_path} HTTP/1.1\r\nHost: {effective_host}\r\n");
    for (k, v) in req_headers {
        if k.starts_with(':') {
            continue;
        }
        if !is_valid_http_token(k) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid masquerade header name",
            ));
        }
        if !is_valid_http_header_value(v) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid masquerade header value",
            ));
        }
        let kl = k.to_ascii_lowercase();
        if kl.starts_with("hysteria-")
            || matches!(
                kl.as_str(),
                "host" | "connection" | "transfer-encoding" | "content-length" | "accept-encoding"
            )
        {
            continue;
        }
        wire_req.push_str(&format!("{k}: {v}\r\n"));
    }
    wire_req.push_str("Accept-Encoding: identity\r\nConnection: close\r\n\r\n");
    Ok(wire_req)
}

async fn fetch_masquerade_proxy(
    base_url: &str,
    rewrite_host: bool,
    method: &str,
    req_path: &str,
    authority: Option<&str>,
    req_headers: &[(String, String)],
) -> std::io::Result<(u16, Vec<(String, String)>, Vec<u8>)> {
    let uri: http::Uri = base_url.parse().map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid masquerade proxy url: {e}"),
        )
    })?;
    let is_https = uri
        .scheme_str()
        .is_some_and(|s| s.eq_ignore_ascii_case("https"));
    let host = uri
        .host()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing host"))?;
    let port = uri.port_u16().unwrap_or(if is_https { 443 } else { 80 });
    let host_header = if uri.port_u16().is_some() {
        format!("{host}:{port}")
    } else {
        host.to_owned()
    };
    let wire_req = build_masquerade_proxy_request(
        &host_header,
        rewrite_host,
        method,
        req_path,
        authority,
        req_headers,
    )?;

    let tcp = TcpStream::connect((host, port)).await?;
    let _ = tcp.set_nodelay(true);
    let mut raw = Vec::new();
    if is_https {
        let mut builder = SslConnector::builder(SslMethod::tls())
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        builder.set_default_verify_paths().ok();
        let cfg = builder
            .build()
            .configure()
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let mut tls = tokio_boring::connect(cfg, host, tcp)
            .await
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        tls.write_all(wire_req.as_bytes()).await?;
        let mut limited = tls.take(MAX_MASQUERADE_BODY as u64 + 64 * 1024);
        limited.read_to_end(&mut raw).await?;
    } else {
        let mut tcp = tcp;
        tcp.write_all(wire_req.as_bytes()).await?;
        let mut limited = tcp.take(MAX_MASQUERADE_BODY as u64 + 64 * 1024);
        limited.read_to_end(&mut raw).await?;
    }

    let hdr_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "malformed HTTP"))?;
    let hdr_text = std::str::from_utf8(&raw[..hdr_end])
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "non-UTF8 headers"))?;
    let mut lines = hdr_text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(502);
    let mut chunked = false;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim();
            if kl == "transfer-encoding" && vt.eq_ignore_ascii_case("chunked") {
                chunked = true;
            }
            if !matches!(
                kl.as_str(),
                "connection" | "keep-alive" | "transfer-encoding" | "upgrade"
            ) {
                headers.push((kl, vt.to_owned()));
            }
        }
    }
    let body_raw = &raw[hdr_end + 4..];
    let body = if chunked {
        decode_chunked_body(body_raw)
    } else {
        body_raw[..body_raw.len().min(MAX_MASQUERADE_BODY)].to_vec()
    };
    Ok((status, headers, body))
}

fn decode_chunked_body(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = data.windows(2).position(|w| w == b"\r\n") {
        let Ok(len_str) = std::str::from_utf8(&data[..pos]) else {
            break;
        };
        let hex = len_str.split(';').next().unwrap_or("").trim();
        let Ok(len) = usize::from_str_radix(hex, 16) else {
            break;
        };
        data = &data[pos + 2..];
        if len == 0 || data.len() < len || out.len() + len > MAX_MASQUERADE_BODY {
            break;
        }
        out.extend_from_slice(&data[..len]);
        data = if data.len() >= len + 2 {
            &data[len + 2..]
        } else {
            &[]
        };
    }
    out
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
    let _ = tokio::task::coop::unconstrained(async { tokio::try_join!(c2u, u2c) }).await;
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

    #[test]
    fn masquerade_file_path_traversal_is_blocked() {
        let dir = std::env::temp_dir().join(format!("honk-hy2-masq-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("index.html"), b"ok").unwrap();

        assert!(resolve_safe_masq_file(&dir, "/").is_some());
        assert!(resolve_safe_masq_file(&dir, "/../etc/passwd").is_none());
        assert!(resolve_safe_masq_file(&dir, "/index.html?x=1").is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fragmented_udp_datagrams_reassemble_and_plan() {
        let payload = vec![0x5A; 2500];
        let packets: Vec<Vec<u8>> = plan_udp_message(7, 42, "1.1.1.1:53", &payload, 900)
            .unwrap()
            .collect();
        assert!(packets.len() >= 3);

        let mut defrag = Defragmenter::new(MAX_UDP_SIZE);
        let sentinel = SocketAddr::from(([0, 0, 0, 0], 0));
        let mut assembled = None;
        for pkt in packets {
            let raw = RawUdpDatagram::decode(Bytes::from(pkt)).unwrap();
            assert_eq!(raw.addr_str(), "1.1.1.1:53");
            if let Some((buf, _)) = defrag.feed(
                raw.packet_id,
                raw.frag_id,
                raw.frag_total,
                Some(sentinel),
                raw.into_payload(),
            ) {
                assembled = Some(buf.into_vec());
            }
        }
        assert_eq!(assembled.as_deref(), Some(payload.as_slice()));
    }

    #[test]
    fn masquerade_proxy_strips_hysteria_headers_and_preserves_legit() {
        let headers = vec![
            (":method".to_owned(), "POST".to_owned()),
            (":path".to_owned(), "/auth".to_owned()),
            ("Hysteria-Auth".to_owned(), "secret-password".to_owned()),
            ("hysteria-cc-rx".to_owned(), "12500000".to_owned()),
            ("HYSTERIA-PADDING".to_owned(), "abcdef".to_owned()),
            ("user-agent".to_owned(), "Mozilla/5.0".to_owned()),
            ("accept".to_owned(), "text/html".to_owned()),
        ];
        let req = build_masquerade_proxy_request(
            "upstream.example",
            false,
            "POST",
            "/auth",
            Some("front.example"),
            &headers,
        )
        .expect("valid masquerade request");

        let lowered = req.to_ascii_lowercase();
        assert!(!lowered.contains("hysteria-auth"));
        assert!(!lowered.contains("secret-password"));
        assert!(!lowered.contains("hysteria-cc-rx"));
        assert!(!lowered.contains("hysteria-padding"));
        assert!(req.starts_with("POST /auth HTTP/1.1\r\nHost: front.example\r\n"));
        assert!(req.contains("user-agent: Mozilla/5.0\r\n"));
        assert!(req.contains("accept: text/html\r\n"));
    }

    #[test]
    fn masquerade_proxy_rejects_crlf_and_nul_injection() {
        // Malformed path (CR, LF, NUL, space)
        for bad_path in [
            "/ok\r\nX-Injected: 1",
            "/ok\nX-Injected: 1",
            "/ok\0evil",
            "/ok HTTP/1.1",
            "",
        ] {
            assert!(
                build_masquerade_proxy_request(
                    "upstream.example",
                    true,
                    "GET",
                    bad_path,
                    Some("front.example"),
                    &[],
                )
                .is_err(),
                "expected path {bad_path:?} to be rejected"
            );
        }

        // Malformed authority (CR, LF, NUL, space)
        for bad_auth in [
            "front.example\r\nX-Injected: 1",
            "front.example\nX-Injected: 1",
            "front.example\0evil",
            "front.example evil",
            "",
        ] {
            assert!(
                build_masquerade_proxy_request(
                    "upstream.example",
                    false,
                    "GET",
                    "/",
                    Some(bad_auth),
                    &[],
                )
                .is_err(),
                "expected authority {bad_auth:?} to be rejected"
            );
        }

        // Malformed header name (CRLF, NUL, space, colon, empty)
        for bad_name in [
            "x-bad\r\nname",
            "x-bad\nname",
            "x-bad\0name",
            "x-bad name",
            "x-bad:name",
            "",
        ] {
            let headers = vec![(bad_name.to_owned(), "val".to_owned())];
            assert!(
                build_masquerade_proxy_request(
                    "upstream.example",
                    true,
                    "GET",
                    "/",
                    Some("front.example"),
                    &headers,
                )
                .is_err(),
                "expected header name {bad_name:?} to be rejected"
            );
        }

        // Malformed header value (CR, LF, NUL)
        for bad_val in ["ok\r\nX-Evil: 1", "ok\nX-Evil: 1", "ok\0evil"] {
            let headers = vec![("user-agent".to_owned(), bad_val.to_owned())];
            assert!(
                build_masquerade_proxy_request(
                    "upstream.example",
                    true,
                    "GET",
                    "/",
                    Some("front.example"),
                    &headers,
                )
                .is_err(),
                "expected header value {bad_val:?} to be rejected"
            );
        }
    }
}
