//! Combined SOCKS5 + HTTP CONNECT inbound listener.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use base64::Engine as _;
use honk_config::inbound::MixedInboundConfig;
use honk_outbound::proxy::PacketTransport;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tracing::debug;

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
    let listener = crate::bind_tcp_listener(listen).await?;
    let name = cfg.tag.clone();
    let creds = cfg
        .username
        .as_deref()
        .zip(cfg.password.as_deref())
        .map(|(u, p)| (u.to_owned(), p.to_owned()));

    Ok(tokio::spawn(async move {
        loop {
            let Ok((stream, src_addr)) = listener.accept().await else {
                continue;
            };
            let _ = stream.set_nodelay(true);
            let router = Arc::clone(&router);
            let name = name.clone();
            let creds = creds.clone();
            tokio::spawn(async move {
                if let Err(err) = handle_conn(stream, src_addr, &name, creds.as_ref(), router).await
                {
                    debug!(inbound = %name, %src_addr, error = %err, "mixed inbound error");
                }
            });
        }
    }))
}

async fn handle_conn(
    stream: TcpStream,
    src_addr: SocketAddr,
    name: &str,
    creds: Option<&(String, String)>,
    router: Arc<dyn InboundRouter>,
) -> io::Result<()> {
    let mut first = [0u8; 1];
    stream.peek(&mut first).await?;
    match first[0] {
        0x05 => handle_socks5(stream, src_addr, name, creds, router).await,
        0x04 => handle_socks4(stream, src_addr, name, creds, router).await,
        _ => handle_http(stream, src_addr, name, creds, router).await,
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
    creds: Option<&(String, String)>,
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

    if let Some((want_u, want_p)) = creds
        && (!want_p.is_empty() || userid != *want_u)
    {
        stream.write_all(&[0x00, 0x5D, 0, 0, 0, 0, 0, 0]).await?;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SOCKS4 auth failed",
        ));
    }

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
        auth_user: None,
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
    creds: Option<&(String, String)>,
    router: Arc<dyn InboundRouter>,
) -> io::Result<()> {
    let ver = stream.read_u8().await?;
    if ver != 0x05 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad SOCKS5 ver"));
    }
    let nmethods = stream.read_u8().await? as usize;
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;

    if let Some((want_u, want_p)) = creds {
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
        if auth_ver != 0x01 || ubuf != want_u.as_bytes() || pbuf != want_p.as_bytes() {
            stream.write_all(&[0x01, 0x01]).await?;
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS5 bad credentials",
            ));
        }
        stream.write_all(&[0x01, 0x00]).await?;
    } else {
        stream.write_all(&[0x05, 0x00]).await?;
    }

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
                auth_user: creds.map(|(u, _)| u.clone()),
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
        0x03 => {
            handle_socks5_udp_associate(
                stream,
                src_addr,
                name,
                creds.map(|(u, _)| u.clone()),
                router,
            )
            .await
        }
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

async fn handle_socks5_udp_associate(
    mut stream: TcpStream,
    src_addr: SocketAddr,
    name: &str,
    auth_user: Option<String>,
    router: Arc<dyn InboundRouter>,
) -> io::Result<()> {
    let _client_hint = read_socks_addr(&mut stream).await?;
    let bind_addr = SocketAddr::new(stream.local_addr()?.ip(), 0);
    let udp_sock = Arc::new(UdpSocket::bind(bind_addr).await?);
    let local_udp = udp_sock.local_addr()?;

    let mut reply = Vec::with_capacity(24);
    reply.extend_from_slice(&[0x05, 0x00, 0x00]);
    encode_socket_addr(local_udp, &mut reply);
    stream.write_all(&reply).await?;

    let mut sessions: HashMap<TargetAddr, (Arc<dyn PacketTransport>, JoinHandle<()>)> =
        HashMap::new();
    let mut udp_buf = vec![0u8; 65535];
    let mut ctrl_buf = [0u8; 64];

    loop {
        tokio::select! {
            ctrl = stream.read(&mut ctrl_buf) => {
                match ctrl {
                    Ok(0) | Err(_) => break,
                    Ok(_) => continue,
                }
            }
            recv = udp_sock.recv_from(&mut udp_buf) => {
                let Ok((n, client_udp)) = recv else {
                    break;
                };
                if n < 4 || udp_buf[0] != 0 || udp_buf[1] != 0 || udp_buf[2] != 0 {
                    continue;
                }
                let Ok((target, consumed)) = decode_socks_addr_slice(&udp_buf[3..n]) else {
                    continue;
                };
                let payload = &udp_buf[3 + consumed..n];
                let transport = if let Some((t, _)) = sessions.get(&target) {
                    Arc::clone(t)
                } else {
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
                    let reply_t = Arc::clone(&t);
                    let reply_sock = Arc::clone(&udp_sock);
                    let reply_task = tokio::spawn(async move {
                        let mut rbuf = vec![0u8; 65535];
                        let mut out = Vec::with_capacity(2048);
                        while let Ok((rn, remote_src)) = reply_t.recv_packet(&mut rbuf).await {
                            out.clear();
                            out.extend_from_slice(&[0x00, 0x00, 0x00]);
                            encode_socket_addr(remote_src, &mut out);
                            out.extend_from_slice(&rbuf[..rn]);
                            if reply_sock.send_to(&out, client_udp).await.is_err() {
                                break;
                            }
                        }
                    });
                    sessions.insert(target, (Arc::clone(&t), reply_task));
                    t
                };
                let _ = transport.send_packet(payload).await;
            }
        }
    }

    for (_, (_, task)) in sessions.drain() {
        task.abort();
    }
    Ok(())
}

async fn handle_http(
    mut stream: TcpStream,
    src_addr: SocketAddr,
    name: &str,
    creds: Option<&(String, String)>,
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

    if let Some((want_u, want_p)) = creds {
        let expected = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("{want_u}:{want_p}"))
        );
        let authorized = head.lines().any(|line| {
            line.split_once(':').is_some_and(|(k, v)| {
                k.eq_ignore_ascii_case("proxy-authorization") && v.trim() == expected
            })
        });
        if !authorized {
            stream
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\nContent-Length: 0\r\n\r\n")
                .await?;
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "HTTP proxy auth failed",
            ));
        }
    }

    let meta = InboundMeta {
        inbound_name: name.to_owned(),
        inbound_type: "mixed",
        protocol: "http",
        auth_user: creds.map(|(u, _)| u.clone()),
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
    let mut upstream = router.open_tcp(&meta, &target).await?;
    upstream.write_all(&buf).await?;
    relay_bidirectional(stream, upstream, name).await;
    Ok(())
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
