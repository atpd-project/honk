//! Combined SOCKS5 + HTTP CONNECT inbound listener.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use honk_adapter::PacketTransport;
use honk_config::inbound::MixedInboundConfig;
use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tracing::debug;

const MAX_UDP_SESSIONS: usize = 256;
const UDP_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

use crate::socks_addr::{decode_socks_addr_slice, encode_socket_addr, read_socks_addr};
use crate::{InboundMeta, InboundRouter, TargetAddr, relay_bidirectional};

pub async fn spawn(
    cfg: MixedInboundConfig,
    listen: SocketAddr,
    router: Arc<dyn InboundRouter>,
) -> anyhow::Result<JoinHandle<()>> {
    if cfg.tls.as_ref().is_some_and(|t| t.is_active()) {
        anyhow::bail!("mixed inbound does not support TLS listener yet");
    }
    if cfg.username.is_some() != cfg.password.is_some() {
        anyhow::bail!("mixed inbound username and password must both be set or both omitted");
    }
    let listener = crate::bind_tcp_listener(listen).await?;
    let name = cfg.tag.clone();
    let users: Arc<Vec<(String, String)>> = Arc::new(
        cfg.effective_users()
            .into_iter()
            .map(|u| (u.name, u.credential))
            .collect(),
    );

    Ok(tokio::spawn(async move {
        loop {
            let Ok((stream, src_addr)) = listener.accept().await else {
                continue;
            };
            let _ = stream.set_nodelay(true);
            let router = Arc::clone(&router);
            let name = name.clone();
            let users = Arc::clone(&users);
            tokio::spawn(async move {
                if let Err(err) = handle_conn(stream, src_addr, &name, &users, router).await {
                    debug!(inbound = %name, %src_addr, error = %err, "mixed inbound error");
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

fn authenticate_user_pass(users: &[(String, String)], user: &[u8], pass: &[u8]) -> Option<String> {
    let mut matched: Option<String> = None;
    for (want_u, want_p) in users {
        let ok =
            constant_time_eq(user, want_u.as_bytes()) & constant_time_eq(pass, want_p.as_bytes());
        if ok && matched.is_none() {
            matched = Some(want_u.clone());
        }
    }
    matched
}

fn parse_basic_auth(header_val: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    let trimmed = header_val.trim();
    let (scheme, encoded) = trimmed.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .ok()?;
    let sep = decoded.iter().position(|&b| b == b':')?;
    Some((decoded[..sep].to_vec(), decoded[sep + 1..].to_vec()))
}

async fn handle_conn(
    stream: TcpStream,
    src_addr: SocketAddr,
    name: &str,
    users: &[(String, String)],
    router: Arc<dyn InboundRouter>,
) -> io::Result<()> {
    let mut first = [0u8; 1];
    stream.peek(&mut first).await?;
    match first[0] {
        0x05 => handle_socks5(stream, src_addr, name, users, router).await,
        0x04 => handle_socks4(stream, src_addr, name, users, router).await,
        _ => handle_http(stream, src_addr, name, users, router).await,
    }
}

async fn read_nul_terminated(stream: &mut TcpStream, limit: usize) -> io::Result<String> {
    let mut out = Vec::new();
    loop {
        let b = stream.read_u8().await?;
        if b == 0 {
            break;
        }
        if out.len() >= limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SOCKS4 string exceeds limit",
            ));
        }
        out.push(b);
    }
    String::from_utf8(out).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8"))
}

async fn handle_socks4(
    mut stream: TcpStream,
    src_addr: SocketAddr,
    name: &str,
    users: &[(String, String)],
    router: Arc<dyn InboundRouter>,
) -> io::Result<()> {
    let mut hdr = [0u8; 8];
    stream.read_exact(&mut hdr).await?;
    let [ver, cmd, port_hi, port_lo, ip0, ip1, ip2, ip3] = hdr;
    let userid = read_nul_terminated(&mut stream, 512).await?;
    let is_4a = ip0 == 0 && ip1 == 0 && ip2 == 0 && ip3 != 0;
    let domain = if is_4a {
        Some(read_nul_terminated(&mut stream, 255).await?)
    } else {
        None
    };

    if ver != 0x04 || cmd != 0x01 {
        stream.write_all(&[0x00, 0x5B, 0, 0, 0, 0, 0, 0]).await?;
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported SOCKS4 command or version",
        ));
    }

    let auth_user = if !users.is_empty() {
        let Some(matched) = authenticate_user_pass(users, userid.as_bytes(), b"") else {
            stream.write_all(&[0x00, 0x5D, 0, 0, 0, 0, 0, 0]).await?;
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS4 auth failed",
            ));
        };
        Some(matched)
    } else {
        None
    };

    let port = u16::from_be_bytes([port_hi, port_lo]);
    let target = match domain {
        Some(host) => {
            if host.is_empty() {
                stream.write_all(&[0x00, 0x5B, 0, 0, 0, 0, 0, 0]).await?;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "empty SOCKS4a domain",
                ));
            }
            TargetAddr::Domain(host, port)
        }
        None => TargetAddr::Ip(SocketAddr::from(([ip0, ip1, ip2, ip3], port))),
    };

    let meta = InboundMeta {
        inbound_name: name.to_owned(),
        inbound_type: "mixed",
        protocol: if is_4a { "socks4a" } else { "socks4" },
        auth_user,
        src_addr,
    };
    let upstream = match router.open_tcp(&meta, &target).await {
        Ok(u) => u,
        Err(e) => {
            let _ = stream.write_all(&[0x00, 0x5B, 0, 0, 0, 0, 0, 0]).await;
            return Err(e);
        }
    };
    stream.write_all(&[0x00, 0x5A, 0, 0, 0, 0, 0, 0]).await?;
    relay_bidirectional(stream, upstream, name).await;
    Ok(())
}

async fn handle_socks5(
    mut stream: TcpStream,
    src_addr: SocketAddr,
    name: &str,
    users: &[(String, String)],
    router: Arc<dyn InboundRouter>,
) -> io::Result<()> {
    let ver = stream.read_u8().await?;
    if ver != 0x05 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad SOCKS5 ver"));
    }
    let nmethods = stream.read_u8().await? as usize;
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;

    let auth_user = if !users.is_empty() {
        if !methods.contains(&0x02) {
            stream.write_all(&[0x05, 0xFF]).await?;
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS5 auth required",
            ));
        }
        stream.write_all(&[0x05, 0x02]).await?;
        let auth_ver = stream.read_u8().await?;
        let ulen = stream.read_u8().await? as usize;
        let mut ubuf = vec![0u8; ulen];
        stream.read_exact(&mut ubuf).await?;
        let plen = stream.read_u8().await? as usize;
        let mut pbuf = vec![0u8; plen];
        stream.read_exact(&mut pbuf).await?;
        let matched = if auth_ver == 0x01 {
            authenticate_user_pass(users, &ubuf, &pbuf)
        } else {
            None
        };
        let Some(matched) = matched else {
            stream.write_all(&[0x01, 0x01]).await?;
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS5 bad credentials",
            ));
        };
        stream.write_all(&[0x01, 0x00]).await?;
        Some(matched)
    } else {
        stream.write_all(&[0x05, 0x00]).await?;
        None
    };

    let mut hdr = [0u8; 3];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        stream
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SOCKS5 version in request",
        ));
    }
    match hdr[1] {
        0x01 => {
            let target = read_socks_addr(&mut stream).await?;
            let meta = InboundMeta {
                inbound_name: name.to_owned(),
                inbound_type: "mixed",
                protocol: "socks5",
                auth_user,
                src_addr,
            };
            let upstream = match router.open_tcp(&meta, &target).await {
                Ok(s) => s,
                Err(err) => {
                    let _ = stream
                        .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    return Err(err);
                }
            };
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            relay_bidirectional(stream, upstream, name).await;
            Ok(())
        }
        0x03 => handle_socks5_udp_associate(stream, src_addr, name, auth_user, router).await,
        _ => {
            stream
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unsupported SOCKS5 command",
            ))
        }
    }
}

struct UdpAssocSession {
    transport: Arc<dyn PacketTransport>,
    last_active: Arc<Mutex<Instant>>,
    reply_task: JoinHandle<()>,
}

impl Drop for UdpAssocSession {
    fn drop(&mut self) {
        self.reply_task.abort();
    }
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

fn same_peer_addr(a: SocketAddr, b: SocketAddr) -> bool {
    normalize_ip(a.ip()) == normalize_ip(b.ip()) && a.port() == b.port()
}

fn prune_udp_sessions(
    sessions: &mut HashMap<TargetAddr, UdpAssocSession>,
    now: Instant,
    idle_timeout: Duration,
) {
    sessions.retain(|_, s| {
        !s.reply_task.is_finished()
            && now.saturating_duration_since(*s.last_active.lock()) < idle_timeout
    });
}

async fn handle_socks5_udp_associate(
    stream: TcpStream,
    src_addr: SocketAddr,
    name: &str,
    auth_user: Option<String>,
    router: Arc<dyn InboundRouter>,
) -> io::Result<()> {
    handle_socks5_udp_associate_with_limits(
        stream,
        src_addr,
        name,
        auth_user,
        router,
        MAX_UDP_SESSIONS,
        UDP_SESSION_IDLE_TIMEOUT,
    )
    .await
}

async fn handle_socks5_udp_associate_with_limits(
    mut stream: TcpStream,
    src_addr: SocketAddr,
    name: &str,
    auth_user: Option<String>,
    router: Arc<dyn InboundRouter>,
    max_sessions: usize,
    idle_timeout: Duration,
) -> io::Result<()> {
    let client_hint = read_socks_addr(&mut stream).await?;
    let bind_addr = SocketAddr::new(stream.local_addr()?.ip(), 0);
    let udp_sock = Arc::new(UdpSocket::bind(bind_addr).await?);
    let local_udp = udp_sock.local_addr()?;

    let mut reply = Vec::with_capacity(24);
    reply.extend_from_slice(&[0x05, 0x00, 0x00]);
    encode_socket_addr(local_udp, &mut reply);
    stream.write_all(&reply).await?;

    let peer_ip = normalize_ip(src_addr.ip());
    let mut bound_client: Option<SocketAddr> = match client_hint {
        TargetAddr::Ip(hint)
            if hint.port() != 0
                && (hint.ip().is_unspecified() || normalize_ip(hint.ip()) == peer_ip) =>
        {
            Some(SocketAddr::new(src_addr.ip(), hint.port()))
        }
        _ => None,
    };

    let mut sessions: HashMap<TargetAddr, UdpAssocSession> = HashMap::new();
    let mut udp_buf = vec![0u8; 65535];
    let mut ctrl_buf = [0u8; 64];
    let cleanup_period = idle_timeout.clamp(Duration::from_millis(50), Duration::from_secs(15));
    let mut cleanup = tokio::time::interval(cleanup_period);
    cleanup.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            ctrl = stream.read(&mut ctrl_buf) => {
                match ctrl {
                    Ok(0) | Err(_) => break,
                    Ok(_) => continue,
                }
            }
            _ = cleanup.tick() => {
                prune_udp_sessions(&mut sessions, Instant::now(), idle_timeout);
            }
            recv = udp_sock.recv_from(&mut udp_buf) => {
                let Ok((n, client_udp)) = recv else {
                    break;
                };
                if normalize_ip(client_udp.ip()) != peer_ip {
                    debug!(
                        inbound = %name,
                        %client_udp,
                        %peer_ip,
                        "dropping SOCKS5 UDP packet from mismatched peer IP"
                    );
                    continue;
                }
                match bound_client {
                    Some(expected) if !same_peer_addr(client_udp, expected) => {
                        debug!(
                            inbound = %name,
                            %client_udp,
                            %expected,
                            "dropping SOCKS5 UDP packet from unexpected client port"
                        );
                        continue;
                    }
                    None => {
                        bound_client = Some(client_udp);
                    }
                    Some(_) => {}
                }
                if n < 4 || udp_buf[0] != 0 || udp_buf[1] != 0 || udp_buf[2] != 0 {
                    continue;
                }
                let Ok((target, consumed)) = decode_socks_addr_slice(&udp_buf[3..n]) else {
                    continue;
                };
                let payload = &udp_buf[3 + consumed..n];
                let now = Instant::now();
                let existing = sessions.get(&target).and_then(|s| {
                    if s.reply_task.is_finished() {
                        None
                    } else {
                        *s.last_active.lock() = now;
                        Some(Arc::clone(&s.transport))
                    }
                });
                let transport = if let Some(t) = existing {
                    t
                } else {
                    sessions.remove(&target);
                    if sessions.len() >= max_sessions {
                        prune_udp_sessions(&mut sessions, now, idle_timeout);
                    }
                    if sessions.len() >= max_sessions {
                        debug!(
                            inbound = %name,
                            %src_addr,
                            max_sessions,
                            "SOCKS5 UDP session cap reached; dropping packet"
                        );
                        continue;
                    }
                    let meta = InboundMeta {
                        inbound_name: name.to_owned(),
                        inbound_type: "mixed",
                        protocol: "socks5-udp",
                        auth_user: auth_user.clone(),
                        src_addr,
                    };
                    let Ok(t) = router.open_udp(&meta, &target).await else {
                        continue;
                    };
                    let last_active = Arc::new(Mutex::new(now));
                    let reply_t = Arc::clone(&t);
                    let reply_sock = Arc::clone(&udp_sock);
                    let reply_active = Arc::clone(&last_active);
                    let reply_task = tokio::spawn(async move {
                        let mut rbuf = vec![0u8; 65535];
                        let mut out = Vec::with_capacity(2048);
                        while let Ok((rn, remote_src)) = reply_t.recv_packet(&mut rbuf).await {
                            *reply_active.lock() = Instant::now();
                            out.clear();
                            out.extend_from_slice(&[0x00, 0x00, 0x00]);
                            encode_socket_addr(remote_src, &mut out);
                            out.extend_from_slice(&rbuf[..rn]);
                            if reply_sock.send_to(&out, client_udp).await.is_err() {
                                break;
                            }
                        }
                    });
                    sessions.insert(
                        target,
                        UdpAssocSession {
                            transport: Arc::clone(&t),
                            last_active,
                            reply_task,
                        },
                    );
                    t
                };
                let _ = transport.send_packet(payload).await;
            }
        }
    }

    sessions.clear();
    Ok(())
}

async fn handle_http(
    mut stream: TcpStream,
    src_addr: SocketAddr,
    name: &str,
    users: &[(String, String)],
    router: Arc<dyn InboundRouter>,
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "empty HTTP"));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 16 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP header too large",
            ));
        }
    };

    let head = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 HTTP header"))?;
    let mut lines = head.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing request line"))?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("");

    let auth_user = if !users.is_empty() {
        let mut matched = None;
        for line in head.lines() {
            if let Some((k, v)) = line.split_once(':')
                && k.eq_ignore_ascii_case("proxy-authorization")
                && let Some((u, p)) = parse_basic_auth(v)
                && let Some(user) = authenticate_user_pass(users, &u, &p)
            {
                matched = Some(user);
                break;
            }
        }
        let Some(matched) = matched else {
            stream
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\nContent-Length: 0\r\n\r\n")
                .await?;
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "HTTP proxy auth failed",
            ));
        };
        Some(matched)
    } else {
        None
    };

    let meta = InboundMeta {
        inbound_name: name.to_owned(),
        inbound_type: "mixed",
        protocol: "http",
        auth_user,
        src_addr,
    };

    if method.eq_ignore_ascii_case("CONNECT") {
        let target = parse_authority(raw_target, 443)?;
        let upstream = router.open_tcp(&meta, &target).await?;
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        if buf.len() > header_end {
            let mut upstream = upstream;
            upstream.write_all(&buf[header_end..]).await?;
            relay_bidirectional(stream, upstream, name).await;
        } else {
            relay_bidirectional(stream, upstream, name).await;
        }
        return Ok(());
    }

    // Plain HTTP proxy request (e.g. GET http://host:port/path HTTP/1.1)
    let stripped = raw_target
        .strip_prefix("http://")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "expected http:// URI"))?;
    let (authority, _) = stripped.split_once('/').unwrap_or((stripped, ""));
    let target = parse_authority(authority, 80)?;
    let sanitized = sanitize_plain_http_proxy_request(&buf, header_end);
    let mut upstream = router.open_tcp(&meta, &target).await?;
    upstream.write_all(&sanitized).await?;
    relay_bidirectional(stream, upstream, name).await;
    Ok(())
}

/// Strip proxy credentials and hop-by-hop connection headers before forwarding
/// a plain HTTP proxy request upstream, and force `Connection: close` so
/// subsequent unauthenticated requests cannot reuse the upstream socket.
fn sanitize_plain_http_proxy_request(buf: &[u8], header_end: usize) -> Vec<u8> {
    let head = std::str::from_utf8(&buf[..header_end.saturating_sub(4)]).unwrap_or("");
    let mut out = Vec::with_capacity(buf.len() + 24);
    let mut lines = head.split("\r\n");
    if let Some(req_line) = lines.next() {
        out.extend_from_slice(req_line.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    for line in lines {
        if let Some((k, _)) = line.split_once(':') {
            let name = k.trim();
            if name.eq_ignore_ascii_case("proxy-authorization")
                || name.eq_ignore_ascii_case("proxy-connection")
                || name.eq_ignore_ascii_case("connection")
            {
                continue;
            }
        }
        out.extend_from_slice(line.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    out.extend_from_slice(&buf[header_end..]);
    out
}

fn parse_authority(authority: &str, default_port: u16) -> io::Result<TargetAddr> {
    if let Ok(addr) = authority.parse::<SocketAddr>() {
        return Ok(TargetAddr::Ip(addr));
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (ip_str, after) = rest
            .split_once(']')
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad IPv6 authority"))?;
        let port = after
            .strip_prefix(':')
            .map(|p| p.parse::<u16>())
            .transpose()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad port"))?
            .unwrap_or(default_port);
        (ip_str, port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad port"))?;
        (h, port)
    } else {
        (authority, default_port)
    };
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        Ok(TargetAddr::Ip(SocketAddr::new(ip, port)))
    } else if !host.is_empty() {
        Ok(TargetAddr::Domain(host.to_owned(), port))
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty target host",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    struct RecordingRouter {
        last_user: Mutex<Option<String>>,
    }

    impl RecordingRouter {
        fn new() -> Self {
            Self {
                last_user: Mutex::new(None),
            }
        }

        fn take_user(&self) -> Option<String> {
            self.last_user.lock().take()
        }
    }

    #[async_trait]
    impl InboundRouter for RecordingRouter {
        async fn open_tcp(
            &self,
            meta: &InboundMeta,
            _target: &TargetAddr,
        ) -> io::Result<Box<dyn honk_adapter::AsyncReadWrite>> {
            *self.last_user.lock() = meta.auth_user.clone();
            let (client, mut server) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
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
    async fn plain_http_proxy_strips_proxy_auth_and_forces_connection_close() {
        struct CaptureRouter {
            last_user: Mutex<Option<String>>,
            captured: Arc<Mutex<Vec<u8>>>,
        }

        #[async_trait]
        impl InboundRouter for CaptureRouter {
            async fn open_tcp(
                &self,
                meta: &InboundMeta,
                _target: &TargetAddr,
            ) -> io::Result<Box<dyn honk_adapter::AsyncReadWrite>> {
                *self.last_user.lock() = meta.auth_user.clone();
                let (client, mut server) = tokio::io::duplex(4096);
                let captured = Arc::clone(&self.captured);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    if let Ok(n) = server.read(&mut buf).await
                        && n > 0
                    {
                        captured.lock().extend_from_slice(&buf[..n]);
                    }
                    let _ = server
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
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

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(Vec::new()));
        let router = Arc::new(CaptureRouter {
            last_user: Mutex::new(None),
            captured: Arc::clone(&captured),
        });
        let users = Arc::new(vec![("alice".to_owned(), "pw1".to_owned())]);

        let srv_router: Arc<dyn InboundRouter> = Arc::clone(&router) as Arc<dyn InboundRouter>;
        let srv_users = Arc::clone(&users);
        let srv = tokio::spawn(async move {
            let (s, peer) = listener.accept().await.unwrap();
            let _ = handle_conn(s, peer, "mixed-http-strip", &srv_users, srv_router).await;
        });

        let mut cli = TcpStream::connect(addr).await.unwrap();
        let token = base64::engine::general_purpose::STANDARD.encode(b"alice:pw1");
        let req = format!(
            "POST http://example.com/submit HTTP/1.1\r\n\
             Host: example.com\r\n\
             pRoXy-AuThOrIzAtIoN: Basic {token}\r\n\
             Proxy-Connection: keep-alive\r\n\
             Connection: keep-alive\r\n\
             Content-Length: 4\r\n\
             X-Custom: kept\r\n\
             \r\n\
             body"
        );
        cli.write_all(req.as_bytes()).await.unwrap();
        cli.shutdown().await.unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), cli.read_to_end(&mut resp))
            .await
            .expect("plain http proxy response timed out")
            .unwrap();
        srv.await.unwrap();

        assert!(String::from_utf8_lossy(&resp).contains("200 OK"));
        assert_eq!(router.last_user.lock().as_deref(), Some("alice"));

        let forwarded = String::from_utf8(captured.lock().clone()).unwrap();
        let lower = forwarded.to_ascii_lowercase();
        assert!(
            !lower.contains("proxy-authorization"),
            "Proxy-Authorization must be stripped: {forwarded}"
        );
        assert!(
            !lower.contains("proxy-connection"),
            "Proxy-Connection must be stripped: {forwarded}"
        );
        assert!(
            !lower.contains("keep-alive"),
            "Connection: keep-alive must be replaced: {forwarded}"
        );
        assert!(forwarded.contains("X-Custom: kept\r\n"));
        assert!(forwarded.ends_with("Connection: close\r\n\r\nbody"));
    }

    #[test]
    fn constant_time_and_basic_auth_helpers() {
        let users = vec![
            ("alice".to_owned(), "pw1".to_owned()),
            ("bob".to_owned(), "pw2:colon".to_owned()),
        ];
        assert_eq!(
            authenticate_user_pass(&users, b"alice", b"pw1").as_deref(),
            Some("alice")
        );
        assert_eq!(
            authenticate_user_pass(&users, b"bob", b"pw2:colon").as_deref(),
            Some("bob")
        );
        assert!(authenticate_user_pass(&users, b"alice", b"wrong").is_none());
        assert!(authenticate_user_pass(&users, b"alice", b"").is_none());

        let encoded = base64::engine::general_purpose::STANDARD.encode(b"bob:pw2:colon");
        let parsed = parse_basic_auth(&format!("basic {encoded}")).expect("parse basic auth");
        assert_eq!(parsed, (b"bob".to_vec(), b"pw2:colon".to_vec()));
        assert!(parse_basic_auth("Bearer token").is_none());
    }

    #[tokio::test]
    async fn spawn_rejects_half_credentials() {
        let router: Arc<dyn InboundRouter> = Arc::new(RecordingRouter::new());
        let listen: SocketAddr = "127.0.0.1:0".parse().unwrap();

        let only_user = MixedInboundConfig {
            tag: "mixed-half-u".into(),
            listen: Some("127.0.0.1:0".into()),
            username: Some("alice".into()),
            ..Default::default()
        };
        assert!(spawn(only_user, listen, Arc::clone(&router)).await.is_err());

        let only_pass = MixedInboundConfig {
            tag: "mixed-half-p".into(),
            listen: Some("127.0.0.1:0".into()),
            password: Some("secret".into()),
            ..Default::default()
        };
        assert!(spawn(only_pass, listen, router).await.is_err());
    }

    #[tokio::test]
    async fn mixed_socks5_multi_user_auth_success_and_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = Arc::new(RecordingRouter::new());
        let users = Arc::new(vec![
            ("alice".to_owned(), "pw1".to_owned()),
            ("bob".to_owned(), "pw2".to_owned()),
        ]);

        // 1. Valid user ("bob") succeeds and populates auth_user.
        let srv_router: Arc<dyn InboundRouter> = Arc::clone(&router) as Arc<dyn InboundRouter>;
        let srv_users = Arc::clone(&users);
        let srv = tokio::spawn(async move {
            let (s, peer) = listener.accept().await.unwrap();
            let _ = handle_conn(s, peer, "mixed-test", &srv_users, srv_router).await;
            listener
        });

        let mut cli = TcpStream::connect(addr).await.unwrap();
        cli.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut resp = [0u8; 2];
        cli.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0x02]);

        cli.write_all(&[0x01, 3, b'b', b'o', b'b', 3, b'p', b'w', b'2'])
            .await
            .unwrap();
        cli.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x01, 0x00]);

        // CONNECT 127.0.0.1:80
        cli.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
            .await
            .unwrap();
        let mut connect_resp = [0u8; 10];
        cli.read_exact(&mut connect_resp).await.unwrap();
        assert_eq!(connect_resp[1], 0x00);
        assert_eq!(router.take_user().as_deref(), Some("bob"));
        drop(cli);
        let listener = srv.await.unwrap();

        // 2. Wrong password is rejected with status 0x01.
        let srv_router: Arc<dyn InboundRouter> = Arc::clone(&router) as Arc<dyn InboundRouter>;
        let srv_users = Arc::clone(&users);
        let srv = tokio::spawn(async move {
            let (s, peer) = listener.accept().await.unwrap();
            let res = handle_conn(s, peer, "mixed-test", &srv_users, srv_router).await;
            assert!(res.is_err());
        });

        let mut cli = TcpStream::connect(addr).await.unwrap();
        cli.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        cli.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0x02]);
        cli.write_all(&[0x01, 3, b'b', b'o', b'b', 3, b'b', b'a', b'd'])
            .await
            .unwrap();
        cli.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x01, 0x01]);
        assert!(router.take_user().is_none());
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn mixed_http_connect_multi_user_auth_success_and_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = Arc::new(RecordingRouter::new());
        let users = Arc::new(vec![
            ("alice".to_owned(), "pw1".to_owned()),
            ("bob".to_owned(), "pw2".to_owned()),
        ]);

        // 1. Valid user ("alice") succeeds and populates auth_user.
        let srv_router: Arc<dyn InboundRouter> = Arc::clone(&router) as Arc<dyn InboundRouter>;
        let srv_users = Arc::clone(&users);
        let srv = tokio::spawn(async move {
            let (s, peer) = listener.accept().await.unwrap();
            let _ = handle_conn(s, peer, "mixed-test", &srv_users, srv_router).await;
            listener
        });

        let mut cli = TcpStream::connect(addr).await.unwrap();
        let token = base64::engine::general_purpose::STANDARD.encode(b"alice:pw1");
        let req = format!(
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic {token}\r\n\r\n"
        );
        cli.write_all(req.as_bytes()).await.unwrap();
        let mut resp = [0u8; 64];
        let n = cli.read(&mut resp).await.unwrap();
        assert!(std::str::from_utf8(&resp[..n]).unwrap().contains("200"));
        assert_eq!(router.take_user().as_deref(), Some("alice"));
        drop(cli);
        let listener = srv.await.unwrap();

        // 2. Missing/bad credentials receives 407.
        let srv_router: Arc<dyn InboundRouter> = Arc::clone(&router) as Arc<dyn InboundRouter>;
        let srv_users = Arc::clone(&users);
        let srv = tokio::spawn(async move {
            let (s, peer) = listener.accept().await.unwrap();
            let res = handle_conn(s, peer, "mixed-test", &srv_users, srv_router).await;
            assert!(res.is_err());
        });

        let mut cli = TcpStream::connect(addr).await.unwrap();
        cli.write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .await
            .unwrap();
        let n = cli.read(&mut resp).await.unwrap();
        assert!(std::str::from_utf8(&resp[..n]).unwrap().contains("407"));
        assert!(router.take_user().is_none());
        srv.await.unwrap();
    }

    #[derive(Debug)]
    struct EchoPacketTransport {
        target: SocketAddr,
        tx: tokio::sync::mpsc::Sender<Vec<u8>>,
        rx: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<Vec<u8>>>,
    }

    #[async_trait]
    impl PacketTransport for EchoPacketTransport {
        fn relay_addr(&self) -> SocketAddr {
            self.target
        }

        async fn send_packet(&self, data: &[u8]) -> io::Result<()> {
            self.tx
                .send(data.to_vec())
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "closed"))
        }

        async fn recv_packet(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            let mut rx = self.rx.lock().await;
            let Some(pkt) = rx.recv().await else {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
            };
            let n = pkt.len().min(buf.len());
            buf[..n].copy_from_slice(&pkt[..n]);
            Ok((n, self.target))
        }
    }

    struct UdpEchoRouter {
        open_count: AtomicUsize,
    }

    impl UdpEchoRouter {
        fn new() -> Self {
            Self {
                open_count: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait]
    impl InboundRouter for UdpEchoRouter {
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
            target: &TargetAddr,
        ) -> io::Result<Arc<dyn PacketTransport>> {
            self.open_count.fetch_add(1, Ordering::SeqCst);
            let addr = match target {
                TargetAddr::Ip(addr) => *addr,
                TargetAddr::Domain(_, port) => SocketAddr::from(([127, 0, 0, 1], *port)),
            };
            let (tx, rx) = tokio::sync::mpsc::channel(16);
            Ok(Arc::new(EchoPacketTransport {
                target: addr,
                tx,
                rx: tokio::sync::Mutex::new(rx),
            }))
        }
    }

    fn build_socks5_udp_datagram(target: SocketAddr, payload: &[u8]) -> Vec<u8> {
        let mut pkt = Vec::with_capacity(24 + payload.len());
        pkt.extend_from_slice(&[0x00, 0x00, 0x00]);
        encode_socket_addr(target, &mut pkt);
        pkt.extend_from_slice(payload);
        pkt
    }

    async fn read_udp_associate_reply(stream: &mut TcpStream) -> SocketAddr {
        let mut hdr = [0u8; 3];
        stream.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr, [0x05, 0x00, 0x00]);
        let TargetAddr::Ip(addr) = read_socks_addr(stream).await.unwrap() else {
            panic!("expected IP reply from UDP ASSOCIATE");
        };
        addr
    }

    #[tokio::test]
    async fn socks5_udp_associate_drops_mismatched_source_ip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = Arc::new(UdpEchoRouter::new());
        let srv_router: Arc<dyn InboundRouter> = Arc::clone(&router) as Arc<dyn InboundRouter>;

        // Simulate a TCP control peer on a different IP than 127.0.0.1.
        let fake_peer = SocketAddr::from(([198, 51, 100, 10], 40000));
        let srv = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            handle_socks5_udp_associate_with_limits(
                s,
                fake_peer,
                "mixed-udp-test",
                None,
                srv_router,
                MAX_UDP_SESSIONS,
                UDP_SESSION_IDLE_TIMEOUT,
            )
            .await
            .unwrap();
        });

        let mut ctrl = TcpStream::connect(addr).await.unwrap();
        // Send DST.ADDR = 0.0.0.0:0 for UDP ASSOCIATE body.
        ctrl.write_all(&[0x01, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let relay_udp = read_udp_associate_reply(&mut ctrl).await;

        let attacker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = SocketAddr::from(([198, 51, 100, 1], 53));
        attacker
            .send_to(&build_socks5_udp_datagram(target, b"spoofed"), relay_udp)
            .await
            .unwrap();

        let mut buf = [0u8; 128];
        let recv =
            tokio::time::timeout(Duration::from_millis(150), attacker.recv_from(&mut buf)).await;
        assert!(recv.is_err(), "mismatched source IP must not receive reply");
        assert_eq!(router.open_count.load(Ordering::SeqCst), 0);

        drop(ctrl);
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn socks5_udp_associate_forwards_matching_ip_and_pins_client_port() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = Arc::new(UdpEchoRouter::new());
        let srv_router: Arc<dyn InboundRouter> = Arc::clone(&router) as Arc<dyn InboundRouter>;

        // Use IPv4-mapped IPv6 peer IP to verify dual-stack normalization.
        let mapped_peer = SocketAddr::new(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), 40001);
        let srv = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            handle_socks5_udp_associate_with_limits(
                s,
                mapped_peer,
                "mixed-udp-test",
                None,
                srv_router,
                MAX_UDP_SESSIONS,
                UDP_SESSION_IDLE_TIMEOUT,
            )
            .await
            .unwrap();
        });

        let mut ctrl = TcpStream::connect(addr).await.unwrap();
        ctrl.write_all(&[0x01, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let relay_udp = read_udp_associate_reply(&mut ctrl).await;

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = SocketAddr::from(([198, 51, 100, 2], 53));
        client
            .send_to(&build_socks5_udp_datagram(target, b"hello"), relay_udp)
            .await
            .unwrap();

        let mut buf = [0u8; 128];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..3], &[0x00, 0x00, 0x00]);
        let (reply_src, consumed) = decode_socks_addr_slice(&buf[3..n]).unwrap();
        assert_eq!(reply_src, TargetAddr::Ip(target));
        assert_eq!(&buf[3 + consumed..n], b"hello");
        assert_eq!(router.open_count.load(Ordering::SeqCst), 1);

        // A second UDP socket on the same IP (different port) must be dropped once pinned.
        let other_port = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target2 = SocketAddr::from(([198, 51, 100, 3], 53));
        other_port
            .send_to(&build_socks5_udp_datagram(target2, b"hijack"), relay_udp)
            .await
            .unwrap();
        let hijack_recv =
            tokio::time::timeout(Duration::from_millis(150), other_port.recv_from(&mut buf)).await;
        assert!(
            hijack_recv.is_err(),
            "unexpected client port must be dropped"
        );
        assert_eq!(router.open_count.load(Ordering::SeqCst), 1);

        drop(ctrl);
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn socks5_udp_associate_enforces_session_cap() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = Arc::new(UdpEchoRouter::new());
        let srv_router: Arc<dyn InboundRouter> = Arc::clone(&router) as Arc<dyn InboundRouter>;

        let srv = tokio::spawn(async move {
            let (s, peer) = listener.accept().await.unwrap();
            handle_socks5_udp_associate_with_limits(
                s,
                peer,
                "mixed-udp-cap",
                None,
                srv_router,
                2,
                Duration::from_secs(60),
            )
            .await
            .unwrap();
        });

        let mut ctrl = TcpStream::connect(addr).await.unwrap();
        ctrl.write_all(&[0x01, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let relay_udp = read_udp_associate_reply(&mut ctrl).await;

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 128];

        // First two distinct targets succeed.
        for octet in [1u8, 2u8] {
            let target = SocketAddr::from(([198, 51, 100, octet], 53));
            client
                .send_to(&build_socks5_udp_datagram(target, b"ok"), relay_udp)
                .await
                .unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            let (reply_src, consumed) = decode_socks_addr_slice(&buf[3..n]).unwrap();
            assert_eq!(reply_src, TargetAddr::Ip(target));
            assert_eq!(&buf[3 + consumed..n], b"ok");
        }
        assert_eq!(router.open_count.load(Ordering::SeqCst), 2);

        // Third distinct target exceeds the cap of 2 and is dropped.
        let target3 = SocketAddr::from(([198, 51, 100, 3], 53));
        client
            .send_to(&build_socks5_udp_datagram(target3, b"over-cap"), relay_udp)
            .await
            .unwrap();
        let capped =
            tokio::time::timeout(Duration::from_millis(150), client.recv_from(&mut buf)).await;
        assert!(capped.is_err(), "packet beyond session cap must be dropped");
        assert_eq!(router.open_count.load(Ordering::SeqCst), 2);

        drop(ctrl);
        srv.await.unwrap();
    }
}
