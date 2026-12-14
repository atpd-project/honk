use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use anyhow::Context as _;
use boring::ssl::{SslAcceptor, SslFiletype, SslMethod};
use honk_config::inbound::InboundConfig;
use honk_outbound::proxy::PacketTransport;
use rand::RngExt as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::TcpListener;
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
                            handle_client(
                                crate::CoalescedRead::new(tls_stream),
                                peer,
                                &users,
                                &name,
                                router,
                            )
                            .await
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
                                    handle_client(
                                        crate::CoalescedRead::new(tls_stream),
                                        peer,
                                        &users,
                                        &name,
                                        router,
                                    )
                                    .await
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
                stream.flush().await?;
                relay_bidirectional(stream, upstream, inbound_name).await;
                Ok(())
            }
        }
        CMD_UDP => {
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
/// Runs setup concurrently on `&mut client` and `&mut upstream` without `tokio::io::split`
/// locking, then hands off straight to `copy_bidirectional_with_sizes` once both
/// sides enter raw passthrough.
async fn relay_vision<S, U>(
    mut client: S,
    leftover: Vec<u8>,
    mut upstream: U,
    uuid: [u8; 16],
    inbound_name: &str,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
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
        ReadFirst,
        WriteFirst {
            frame: Vec<u8>,
            pos: usize,
            eof_after: bool,
        },
        FlushFirst {
            eof_after: bool,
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
    let mut c2u = C2uState::NeedUuid {
        buf: [0u8; 16],
        filled: 0,
    };
    let mut u2c = U2cState::ReadFirst;
    let mut first_buf = [0u8; 8192];
    let mut pad_scratch = [0u8; 4096];
    let mut c2u_content_buf = Vec::new();
    let mut c2u_raw_buf = Vec::new();
    let mut u2c_raw_buf = Vec::new();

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
                    U2cState::ReadFirst => {
                        let mut rb = ReadBuf::new(&mut first_buf);
                        match Pin::new(&mut upstream).poll_read(cx, &mut rb) {
                            Poll::Pending => {
                                u2c_pending = true;
                                break;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                let pad_len: usize = if n < 900 {
                                    rand::rng().random_range(16..=64)
                                } else {
                                    0
                                };
                                let mut frame = Vec::with_capacity(2 + 16 + 5 + n + pad_len);
                                frame.extend_from_slice(&[VLESS_VERSION, 0x00]);
                                frame.extend_from_slice(&uuid);
                                frame.push(VISION_CMD_END);
                                frame.extend_from_slice(&(n as u16).to_be_bytes());
                                frame.extend_from_slice(&(pad_len as u16).to_be_bytes());
                                frame.extend_from_slice(&first_buf[..n]);
                                if pad_len > 0 {
                                    let start = frame.len();
                                    frame.resize(start + pad_len, 0);
                                    rand::rng().fill(&mut frame[start..]);
                                }
                                u2c = U2cState::WriteFirst {
                                    frame,
                                    pos: 0,
                                    eof_after: n == 0,
                                };
                            }
                        }
                    }
                    U2cState::WriteFirst {
                        frame,
                        pos,
                        eof_after,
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
                        u2c = U2cState::FlushFirst {
                            eof_after: *eof_after,
                        };
                    }
                    U2cState::FlushFirst { eof_after } => {
                        match Pin::new(&mut client).poll_flush(cx) {
                            Poll::Pending => {
                                u2c_pending = true;
                                break;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                if *eof_after {
                                    u2c = U2cState::ShutdownClient;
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
                                &leftover,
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
                                &leftover,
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
                            match cmd {
                                VISION_CMD_CONTINUE => {
                                    c2u = C2uState::NeedHdr {
                                        buf: [0u8; 5],
                                        filled: 0,
                                    };
                                }
                                VISION_CMD_END | VISION_CMD_DIRECT => {
                                    c2u = C2uState::FlushLeftover;
                                }
                                _ => {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        format!("unknown VLESS Vision padding command {cmd}"),
                                    )));
                                }
                            }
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
                                &leftover,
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
                            match cmd {
                                VISION_CMD_CONTINUE => {
                                    c2u = C2uState::NeedHdr {
                                        buf: [0u8; 5],
                                        filled: 0,
                                    };
                                }
                                VISION_CMD_END | VISION_CMD_DIRECT => {
                                    c2u = C2uState::FlushLeftover;
                                }
                                _ => {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        format!("unknown VLESS Vision padding command {cmd}"),
                                    )));
                                }
                            }
                        }
                    }
                    C2uState::SkipPad { rem, cmd } => {
                        while *rem > 0 {
                            let take = (*rem).min(pad_scratch.len());
                            match poll_read_c2u(
                                &leftover,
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
                        let cmd = *cmd;
                        match cmd {
                            VISION_CMD_CONTINUE => {
                                c2u = C2uState::NeedHdr {
                                    buf: [0u8; 5],
                                    filled: 0,
                                };
                            }
                            VISION_CMD_END | VISION_CMD_DIRECT => {
                                c2u = C2uState::FlushLeftover;
                            }
                            _ => {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!("unknown VLESS Vision padding command {cmd}"),
                                )));
                            }
                        }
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
    drop((c2u, u2c, c2u_content_buf, c2u_raw_buf, u2c_raw_buf));

    let res = match handoff {
        Ok(VisionHandoff::Bidi) => {
            tokio::task::coop::unconstrained(tokio::io::copy_bidirectional_with_sizes(
                &mut client,
                &mut upstream,
                RAW_BUF_SIZE,
                RAW_BUF_SIZE,
            ))
            .await
            .map(|_| ())
        }
        Ok(VisionHandoff::U2cOnly) => copy_one_way(&mut upstream, &mut client).await,
        Ok(VisionHandoff::C2uOnly) => copy_one_way(&mut client, &mut upstream).await,
        Ok(VisionHandoff::Done) => Ok(()),
        Err(e) => Err(e),
    };
    if let Err(err) = res {
        debug!(inbound = inbound_name, error = %err, "vless vision relay ended");
    }
    Ok(())
}

/// One-way copy on tokio's copy loop, which keeps reading while a write is
/// pending, with the same 256 KiB buffer as `relay_bidirectional`. tokio only
/// exposes the sized loop bidirectionally, so the reverse leg is an empty
/// reader into a sink that ends at once. Shuts `writer` down at EOF.
async fn copy_one_way<R, W>(reader: &mut R, writer: &mut W) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut src = tokio::io::join(reader, tokio::io::sink());
    let mut dst = tokio::io::join(tokio::io::empty(), writer);
    // tokio::io::copy_bidirectional_with_sizes asserts both buffer sizes are > 0.
    tokio::io::copy_bidirectional_with_sizes(&mut src, &mut dst, 256 * 1024, 1)
        .await
        .map(|_| ())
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
                            if w.flush().await.is_err() {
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
            relay_vision(server_client, Vec::new(), server_upstream, uuid, "test")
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
            relay_vision(server_client, Vec::new(), server_upstream, uuid, "test")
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
}
