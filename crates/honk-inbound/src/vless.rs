use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use anyhow::Context as _;
use boring::ssl::{SslAcceptor, SslFiletype, SslMethod};
use honk_config::inbound::InboundConfig;
use honk_outbound::proxy::PacketTransport;
use rand::RngExt as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tracing::debug;

use crate::reality::{self, RealityAcceptResult, RealityServerConfig};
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

struct VlessUser {
    name: String,
    uuid: [u8; 16],
    vision: bool,
}

pub async fn spawn(
    cfg: InboundConfig,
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

    let reality_cfg = match (&cfg.reality_dest, &cfg.reality_private_key) {
        (Some(dest), Some(priv_key)) => Some(Arc::new(RealityServerConfig::new(
            dest.clone(),
            priv_key,
            &cfg.reality_short_ids,
            cfg.reality_server_names.clone(),
        )?)),
        (None, None) => None,
        _ => anyhow::bail!("vless REALITY requires both reality_dest and reality_private_key"),
    };

    let tls_acceptor = match (&cfg.tls_cert, &cfg.tls_key) {
        (Some(cert), Some(key)) => Some(Arc::new(build_tls_acceptor(cert, key)?)),
        (None, None) => None,
        _ => anyhow::bail!("vless inbound requires both tls_cert and tls_key when TLS is enabled"),
    };

    let listener = TcpListener::bind(listen).await?;
    let name = cfg.name.clone();
    Ok(tokio::spawn(async move {
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(pair) => pair,
                Err(err) => {
                    debug!(inbound = %name, error = %err, "vless accept error");
                    continue;
                }
            };
            let accepted = std::time::Instant::now();
            let _ = stream.set_nodelay(true);
            let router = Arc::clone(&router);
            let name = name.clone();
            let tls_acceptor = tls_acceptor.clone();
            let reality_cfg = reality_cfg.clone();
            let users = Arc::clone(&users);
            tokio::spawn(async move {
                let res = if let Some(rcfg) = reality_cfg {
                    match reality::accept(stream, &rcfg).await {
                        Ok(RealityAcceptResult::Authenticated(tls_stream)) => {
                            handle_client(tls_stream, peer, &users, &name, router).await
                        }
                        Ok(RealityAcceptResult::FallbackHandled) => Ok(()),
                        Err(err) => Err(err),
                    }
                } else {
                    match tls_acceptor {
                        Some(acceptor) => {
                            match tokio_boring::accept(
                                &acceptor,
                                crate::HandshakeBufferedStream::new(stream, accepted),
                            )
                            .await
                            {
                                Ok(mut tls_stream) => {
                                    tls_stream.get_mut().finish_handshake();
                                    handle_client(tls_stream, peer, &users, &name, router).await
                                }
                                Err(err) => {
                                    debug!(inbound = %name, %peer, error = %err, "vless TLS accept failed");
                                    return;
                                }
                            }
                        }
                        None => handle_client(stream, peer, &users, &name, router).await,
                    }
                };
                if let Err(err) = res {
                    debug!(inbound = %name, %peer, error = %err, "vless client ended");
                }
            });
        }
    }))
}

fn build_tls_acceptor(cert_path: &str, key_path: &str) -> anyhow::Result<SslAcceptor> {
    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
    builder.set_read_ahead(true);
    builder
        .set_certificate_chain_file(cert_path)
        .with_context(|| format!("failed to load TLS certificate chain '{cert_path}'"))?;
    builder
        .set_private_key_file(key_path, SslFiletype::PEM)
        .with_context(|| format!("failed to load TLS private key '{key_path}'"))?;
    builder
        .check_private_key()
        .context("TLS certificate and private key do not match")?;
    Ok(builder.build())
}

async fn handle_client<S>(
    stream: S,
    peer: SocketAddr,
    users: &[VlessUser],
    inbound_name: &str,
    router: Arc<dyn InboundRouter>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut reader = BufReader::with_capacity(512, stream);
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
        protocol: "vless",
        src_addr: peer,
    };

    if cmd == CMD_MUX {
        return handle_xudp(reader, meta, router).await;
    }

    let port = reader.read_u16().await?;
    let target = read_vless_addr(&mut reader, port).await?;

    let use_vision = vision_enabled || client_flow.as_deref() == Some(VISION_FLOW);

    match cmd {
        CMD_TCP => {
            let mut upstream = router.open_tcp(&meta, &target).await?;
            let leftover = reader.buffer().to_vec();
            let mut stream = reader.into_inner();
            if use_vision {
                relay_vision(stream, leftover, upstream, expected_uuid, inbound_name).await
            } else {
                if !leftover.is_empty() {
                    upstream.write_all(&leftover).await?;
                }
                stream.write_all(&[VLESS_VERSION, 0x00]).await?;
                relay_bidirectional(stream, upstream, inbound_name).await;
                Ok(())
            }
        }
        CMD_UDP => {
            let udp = router.open_udp(&meta, &target).await?;
            reader.write_all(&[VLESS_VERSION, 0x00]).await?;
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

/// XTLS Vision server-side framing:
/// - Client -> Upstream: strips leading 16-byte UUID and Vision padding headers
///   (`command`, `content_len`, `padding_len`) until `END` (1) or `DIRECT` (2),
///   then relays raw bytes.
/// - Upstream -> Client: sends VLESS response `[0, 0]` + 16-byte UUID + a single
///   `VISION_CMD_END` padded frame carrying the first upstream chunk, then relays
///   remaining upstream bytes raw.
///
/// Once both sides exit the initial Vision framing phase, both streams are
/// reunited/unsplit back into unshared handles and passed to `relay_bidirectional`
/// so bulk throughput matches `trojan-tls` without `tokio::io::split` locking or
/// small sequential buffers.
async fn relay_vision<S>(
    client: S,
    leftover: Vec<u8>,
    upstream: Box<dyn honk_outbound::proxy::AsyncReadWrite>,
    uuid: [u8; 16],
    inbound_name: &str,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if (*upstream).as_any().is::<TcpStream>() {
        let tcp = *upstream
            .into_any()
            .downcast::<TcpStream>()
            .expect("checked TcpStream");
        let (u_read, u_write) = tcp.into_split();
        match relay_vision_phase1(client, leftover, u_read, u_write, uuid).await {
            Ok((client, u_read, u_write, c2u_eof, u2c_eof)) => {
                let upstream = u_read.reunite(u_write).expect("matching TcpStream halves");
                finish_vision_relay(client, upstream, c2u_eof, u2c_eof, inbound_name).await;
            }
            Err(err) => {
                debug!(inbound = inbound_name, error = %err, "vless vision relay ended");
            }
        }
    } else {
        let (u_read, u_write) = tokio::io::split(upstream);
        match relay_vision_phase1(client, leftover, u_read, u_write, uuid).await {
            Ok((client, u_read, u_write, c2u_eof, u2c_eof)) => {
                let upstream = u_read.unsplit(u_write);
                finish_vision_relay(client, upstream, c2u_eof, u2c_eof, inbound_name).await;
            }
            Err(err) => {
                debug!(inbound = inbound_name, error = %err, "vless vision relay ended");
            }
        }
    }
    Ok(())
}

async fn relay_vision_phase1<S, R, W>(
    client: S,
    leftover: Vec<u8>,
    mut u_read: R,
    mut u_write: W,
    uuid: [u8; 16],
) -> io::Result<(S, R, W, bool, bool)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (mut c_read, mut c_write) = tokio::io::split(client);
    let (c2u_done_tx, mut c2u_done_rx) = tokio::sync::oneshot::channel::<()>();

    let c2u = async move {
        let mut init_cursor = io::Cursor::new(leftover);
        let eof_in_header = {
            let mut init_reader = AsyncReadExt::chain(&mut init_cursor, &mut c_read);
            let mut first_block = true;
            let mut content_buf = Vec::new();
            let mut pad_buf = Vec::new();
            let mut hit_eof = false;
            loop {
                if first_block {
                    let mut client_uuid = [0u8; 16];
                    match init_reader.read_exact(&mut client_uuid).await {
                        Ok(_) => {}
                        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                            hit_eof = true;
                            break;
                        }
                        Err(e) => return Err(e),
                    }
                    if !constant_time_eq(&client_uuid, &uuid) {
                        // Fallback: if peer did not send Vision UUID prefix, forward raw bytes.
                        u_write.write_all(&client_uuid).await?;
                        break;
                    }
                    first_block = false;
                }
                let mut hdr = [0u8; 5];
                match init_reader.read_exact(&mut hdr).await {
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                        hit_eof = true;
                        break;
                    }
                    Err(e) => return Err(e),
                }
                let cmd = hdr[0];
                let content_len = u16::from_be_bytes([hdr[1], hdr[2]]) as usize;
                let pad_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                if content_len > 0 {
                    content_buf.resize(content_len, 0);
                    init_reader.read_exact(&mut content_buf).await?;
                    u_write.write_all(&content_buf).await?;
                }
                if pad_len > 0 {
                    pad_buf.resize(pad_len, 0);
                    init_reader.read_exact(&mut pad_buf).await?;
                }
                match cmd {
                    VISION_CMD_CONTINUE => continue,
                    VISION_CMD_END | VISION_CMD_DIRECT => break,
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unknown VLESS Vision padding command {cmd}"),
                        ));
                    }
                }
            }
            hit_eof
        };
        if eof_in_header {
            let _ = u_write.shutdown().await;
        } else {
            let pos = init_cursor.position() as usize;
            let rem = init_cursor.into_inner();
            if pos < rem.len() {
                u_write.write_all(&rem[pos..]).await?;
            }
        }
        let _ = c2u_done_tx.send(());
        Ok::<_, io::Error>((c_read, u_write, eof_in_header))
    };

    let u2c = async move {
        let mut buf = vec![0u8; usize::from(u16::MAX)];
        let n = u_read.read(&mut buf).await?;
        let pad_len: usize = if n < 900 {
            rand::rng().random_range(16..=64)
        } else {
            0
        };
        let mut out = Vec::with_capacity(2 + 16 + 5 + n + pad_len);
        out.extend_from_slice(&[VLESS_VERSION, 0x00]);
        out.extend_from_slice(&uuid);
        out.push(VISION_CMD_END);
        out.extend_from_slice(&(n as u16).to_be_bytes());
        out.extend_from_slice(&(pad_len as u16).to_be_bytes());
        out.extend_from_slice(&buf[..n]);
        if pad_len > 0 {
            let start = out.len();
            out.resize(start + pad_len, 0);
            rand::rng().fill(&mut out[start..]);
        }
        c_write.write_all(&out).await?;
        c_write.flush().await?;

        let mut u2c_eof = n == 0;
        if !u2c_eof && c2u_done_rx.try_recv().is_err() {
            // While client is still sending Vision padding frames (e.g. inner TLS
            // handshake), keep forwarding upstream flights without stalling.
            loop {
                tokio::select! {
                    biased;
                    _ = &mut c2u_done_rx => break,
                    res = u_read.read(&mut buf) => {
                        let k = res?;
                        if k == 0 {
                            u2c_eof = true;
                            break;
                        }
                        c_write.write_all(&buf[..k]).await?;
                    }
                }
            }
        }
        Ok::<_, io::Error>((u_read, c_write, u2c_eof))
    };

    let ((c_read, u_write, c2u_eof), (u_read, c_write, u2c_eof)) =
        tokio::task::coop::unconstrained(async { tokio::try_join!(c2u, u2c) }).await?;
    Ok((c_read.unsplit(c_write), u_read, u_write, c2u_eof, u2c_eof))
}

async fn finish_vision_relay<S, U>(
    mut client: S,
    mut upstream: U,
    c2u_eof: bool,
    u2c_eof: bool,
    inbound_name: &str,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match (c2u_eof, u2c_eof) {
        (false, false) => relay_bidirectional(client, upstream, inbound_name).await,
        (true, false) => {
            let _ = upstream.shutdown().await;
            let mut reader = BufReader::with_capacity(256 * 1024, &mut upstream);
            let _ = tokio::io::copy_buf(&mut reader, &mut client).await;
            let _ = client.shutdown().await;
        }
        (false, true) => {
            let _ = client.shutdown().await;
            let mut reader = BufReader::with_capacity(256 * 1024, &mut client);
            let _ = tokio::io::copy_buf(&mut reader, &mut upstream).await;
            let _ = upstream.shutdown().await;
        }
        (true, true) => {
            let _ = client.shutdown().await;
            let _ = upstream.shutdown().await;
        }
    }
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
    let (mut reader, writer) = tokio::io::split(stream);
    let writer = Arc::new(Mutex::new(writer));
    let mut sessions: HashMap<u16, (Arc<dyn PacketTransport>, JoinHandle<()>)> = HashMap::new();
    let mut meta_buf = Vec::new();
    let mut payload_buf = Vec::new();

    loop {
        let meta_len = match reader.read_u16().await {
            Ok(n) => n as usize,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => {
                for (_, (_, t)) in sessions.drain() {
                    t.abort();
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
                    let reply_udp = Arc::clone(&udp);
                    let reply_writer = Arc::clone(&writer);
                    let reply_task = tokio::spawn(async move {
                        let mut rbuf = vec![0u8; 65535];
                        let mut frame = Vec::with_capacity(2048);
                        while let Ok((n, remote_src)) = reply_udp.recv_packet(&mut rbuf).await {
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
                        }
                    });
                    sessions.insert(id, (udp, reply_task));
                }
                if has_data && let Some((udp, _)) = sessions.get(&id) {
                    let _ = udp.send_packet(&payload_buf).await;
                }
            }
            XUDP_STATUS_END => {
                if let Some((_, task)) = sessions.remove(&id) {
                    task.abort();
                }
            }
            XUDP_STATUS_KEEPALIVE => {}
            _ => break,
        }
    }

    for (_, (_, task)) in sessions.drain() {
        task.abort();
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

    fn encode_vision_frame(cmd: u8, payload: &[u8], pad_len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + payload.len() + pad_len);
        out.push(cmd);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.extend_from_slice(&(pad_len as u16).to_be_bytes());
        out.extend_from_slice(payload);
        out.resize(out.len() + pad_len, 0xaa);
        out
    }

    #[tokio::test]
    async fn relay_vision_reunites_streams_and_relays_bulk_bidirectionally() {
        let uuid = [0x11u8; 16];
        let (mut client_peer, client_stream) = tokio::io::duplex(256 * 1024);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (up_res, acc_res) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let up_stream = up_res.unwrap();
        let (mut server_peer, _) = acc_res.unwrap();

        // First Vision frame arrives in `leftover`, followed by END + bulk raw bytes.
        let mut leftover = Vec::new();
        leftover.extend_from_slice(&uuid);
        leftover.extend_from_slice(&encode_vision_frame(VISION_CMD_CONTINUE, b"GET ", 7));

        let relay = tokio::spawn(async move {
            relay_vision(
                client_stream,
                leftover,
                Box::new(up_stream),
                uuid,
                "test-vision",
            )
            .await
            .unwrap();
        });

        let upstream_task = tokio::spawn(async move {
            let mut req = [0u8; 9];
            server_peer.read_exact(&mut req).await.unwrap();
            assert_eq!(&req, b"GET /bulk");

            // Send > 64 KiB + raw tail to exercise both Phase 1 first frame and Phase 2 relay_bidirectional.
            let body: Vec<u8> = (0..(300 * 1024)).map(|i| (i % 251) as u8).collect();
            server_peer.write_all(&body).await.unwrap();
            server_peer.shutdown().await.unwrap();

            let mut post_req = Vec::new();
            server_peer.read_to_end(&mut post_req).await.unwrap();
            assert_eq!(post_req, b"tail-after-end");
            body
        });

        client_peer
            .write_all(&encode_vision_frame(VISION_CMD_END, b"/bulk", 5))
            .await
            .unwrap();
        client_peer.write_all(b"tail-after-end").await.unwrap();
        client_peer.shutdown().await.unwrap();

        let mut hdr = [0u8; 2 + 16 + 5];
        client_peer.read_exact(&mut hdr).await.unwrap();
        assert_eq!(&hdr[..2], &[VLESS_VERSION, 0x00]);
        assert_eq!(&hdr[2..18], &uuid);
        assert_eq!(hdr[18], VISION_CMD_END);
        let first_len = u16::from_be_bytes([hdr[19], hdr[20]]) as usize;
        let pad_len = u16::from_be_bytes([hdr[21], hdr[22]]) as usize;
        assert!(first_len > 0);

        let mut first_payload = vec![0u8; first_len];
        client_peer.read_exact(&mut first_payload).await.unwrap();
        let mut pad = vec![0u8; pad_len];
        client_peer.read_exact(&mut pad).await.unwrap();

        let mut rest = Vec::new();
        client_peer.read_to_end(&mut rest).await.unwrap();
        let mut got = first_payload;
        got.extend_from_slice(&rest);

        let expected = upstream_task.await.unwrap();
        assert_eq!(got.len(), expected.len());
        assert_eq!(got, expected);
        relay.await.unwrap();
    }

    #[tokio::test]
    async fn relay_vision_early_client_eof_still_drains_upstream_reply() {
        let uuid = [0x22u8; 16];
        let (mut client_peer, client_stream) = tokio::io::duplex(4096);
        let (up_stream, mut server_peer) = tokio::io::duplex(4096);

        let relay = tokio::spawn(async move {
            relay_vision(
                client_stream,
                Vec::new(),
                Box::new(up_stream),
                uuid,
                "test-vision-eof",
            )
            .await
            .unwrap();
        });

        client_peer.write_all(&uuid[..4]).await.unwrap();
        client_peer.shutdown().await.unwrap();

        let mut req = Vec::new();
        server_peer.read_to_end(&mut req).await.unwrap();
        assert!(req.is_empty());

        server_peer.write_all(b"bye").await.unwrap();
        server_peer.shutdown().await.unwrap();

        let mut hdr = [0u8; 2 + 16 + 5];
        client_peer.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[18], VISION_CMD_END);
        let len = u16::from_be_bytes([hdr[19], hdr[20]]) as usize;
        let pad_len = u16::from_be_bytes([hdr[21], hdr[22]]) as usize;
        let mut payload = vec![0u8; len];
        client_peer.read_exact(&mut payload).await.unwrap();
        let mut pad = vec![0u8; pad_len];
        client_peer.read_exact(&mut pad).await.unwrap();
        assert_eq!(&payload, b"bye");

        let mut eof = [0u8; 1];
        assert_eq!(client_peer.read(&mut eof).await.unwrap(), 0);
        relay.await.unwrap();
    }
}
