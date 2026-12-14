//! Shadowsocks AEAD (AES-128-GCM / AES-256-GCM / ChaCha20-Poly1305) TCP & UDP server
//! backed by BoringSSL 5.2.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use boring::aead::{AeadCtx, Algorithm};
use hkdf::Hkdf;
use honk_config::inbound::InboundConfig;
use md5::{Digest, Md5};
use parking_lot::Mutex;
use rand::RngExt;
use sha1::Sha1;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tracing::debug;

use crate::socks_addr::{decode_socks_addr_slice, encode_socket_addr};
use crate::{InboundMeta, InboundRouter, TargetAddr};

const MAX_CHUNK: usize = 0x3FFF;
const TAG_LEN: usize = 16;
const NONCE_LEN: usize = 12;

#[derive(Clone, Copy)]
enum CipherKind {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl CipherKind {
    fn from_method(method: &str) -> anyhow::Result<Self> {
        match method.trim().to_ascii_lowercase().as_str() {
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => Ok(Self::ChaCha20Poly1305),
            other => anyhow::bail!("unsupported Shadowsocks method '{other}'"),
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }

    fn new_ctx(self, subkey: &[u8]) -> io::Result<AeadCtx> {
        let alg = match self {
            Self::Aes128Gcm => Algorithm::aes_128_gcm(),
            Self::Aes256Gcm => Algorithm::aes_256_gcm(),
            Self::ChaCha20Poly1305 => Algorithm::chacha20_poly1305(),
        };
        AeadCtx::new_default_tag(&alg, subkey).map_err(io::Error::other)
    }
}

fn evp_bytes_to_key(password: &str, key_len: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(key_len + 16);
    let mut prev: Vec<u8> = Vec::new();
    while key.len() < key_len {
        let mut h = Md5::new();
        h.update(&prev);
        h.update(password.as_bytes());
        prev = h.finalize().to_vec();
        key.extend_from_slice(&prev);
    }
    key.truncate(key_len);
    key
}

fn derive_subkey(master: &[u8], salt: &[u8], out: &mut [u8]) {
    let hk = Hkdf::<Sha1>::new(Some(salt), master);
    hk.expand(b"ss-subkey", out)
        .expect("valid HKDF-SHA1 length");
}

fn inc_nonce(nonce: &mut [u8; NONCE_LEN]) {
    for b in nonce.iter_mut() {
        let (v, carry) = b.overflowing_add(1);
        *b = v;
        if !carry {
            break;
        }
    }
}

pub async fn spawn(
    cfg: InboundConfig,
    listen: SocketAddr,
    router: Arc<dyn InboundRouter>,
) -> anyhow::Result<Vec<JoinHandle<()>>> {
    let kind = CipherKind::from_method(cfg.method.as_deref().unwrap_or(""))?;
    let master_key = Arc::new(evp_bytes_to_key(
        cfg.password.as_deref().unwrap_or(""),
        kind.key_len(),
    ));
    let mut tasks = Vec::new();

    // TCP listener
    let tcp_listener = TcpListener::bind(listen).await?;
    let tcp_name = cfg.name.clone();
    let tcp_key = Arc::clone(&master_key);
    let tcp_router = Arc::clone(&router);
    tasks.push(tokio::spawn(async move {
        loop {
            let Ok((stream, src_addr)) = tcp_listener.accept().await else {
                continue;
            };
            let _ = stream.set_nodelay(true);
            let name = tcp_name.clone();
            let key = Arc::clone(&tcp_key);
            let router = Arc::clone(&tcp_router);
            tokio::spawn(async move {
                if let Err(err) = handle_tcp(stream, src_addr, &name, kind, &key, router).await {
                    debug!(inbound = %name, %src_addr, error = %err, "SS TCP inbound error");
                }
            });
        }
    }));

    // Optional UDP listener
    if cfg.udp {
        let udp_socket = Arc::new(UdpSocket::bind(listen).await?);
        let udp_name = cfg.name.clone();
        tasks.push(tokio::spawn(async move {
            run_udp(udp_socket, udp_name, kind, master_key, router).await;
        }));
    }

    Ok(tasks)
}

async fn read_aead_chunk<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    ctx: &AeadCtx,
    nonce: &mut [u8; NONCE_LEN],
    out: &mut Vec<u8>,
) -> io::Result<bool> {
    let mut len_buf = [0u8; 2 + TAG_LEN];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
        Err(err) => return Err(err),
    }
    let (len_ct, len_tag) = len_buf.split_at_mut(2);
    ctx.open_in_place(nonce, len_ct, len_tag, b"")
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS len auth failed"))?;
    inc_nonce(nonce);
    let payload_len = (u16::from_be_bytes([len_ct[0], len_ct[1]]) as usize) & MAX_CHUNK;
    if payload_len == 0 {
        return Ok(false);
    }

    out.resize(payload_len + TAG_LEN, 0);
    reader.read_exact(out).await?;
    let (ct, tag) = out.split_at_mut(payload_len);
    ctx.open_in_place(nonce, ct, tag, b"")
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS payload auth failed"))?;
    inc_nonce(nonce);
    out.truncate(payload_len);
    Ok(true)
}

async fn write_aead_chunk<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    ctx: &AeadCtx,
    nonce: &mut [u8; NONCE_LEN],
    plain: &[u8],
    scratch: &mut [u8],
) -> io::Result<()> {
    let mut pos = 0usize;
    for slice in plain.chunks(MAX_CHUNK) {
        let chunk_wire_len = 2 + TAG_LEN + slice.len() + TAG_LEN;
        let seg = &mut scratch[pos..pos + chunk_wire_len];
        seg[..2].copy_from_slice(&(slice.len() as u16).to_be_bytes());
        let (l_body, rest) = seg.split_at_mut(2);
        let (l_tag, p_part) = rest.split_at_mut(TAG_LEN);
        ctx.seal_in_place(nonce, l_body, l_tag, b"")
            .map_err(io::Error::other)?;
        inc_nonce(nonce);

        p_part[..slice.len()].copy_from_slice(slice);
        let (p_body, p_tag) = p_part.split_at_mut(slice.len());
        ctx.seal_in_place(nonce, p_body, p_tag, b"")
            .map_err(io::Error::other)?;
        inc_nonce(nonce);
        pos += chunk_wire_len;
    }
    if pos > 0 {
        writer.write_all(&scratch[..pos]).await?;
    }
    Ok(())
}

async fn handle_tcp(
    mut stream: TcpStream,
    src_addr: SocketAddr,
    name: &str,
    kind: CipherKind,
    master_key: &[u8],
    router: Arc<dyn InboundRouter>,
) -> io::Result<()> {
    let key_len = kind.key_len();
    let mut rx_salt = [0u8; 32];
    stream.read_exact(&mut rx_salt[..key_len]).await?;
    let mut rx_subkey = [0u8; 32];
    derive_subkey(master_key, &rx_salt[..key_len], &mut rx_subkey[..key_len]);
    let rx_ctx = kind.new_ctx(&rx_subkey[..key_len])?;
    let mut rx_nonce = [0u8; NONCE_LEN];

    let mut first_plain = Vec::with_capacity(2048);
    if !read_aead_chunk(&mut stream, &rx_ctx, &mut rx_nonce, &mut first_plain).await? {
        return Ok(());
    }
    let (target, consumed) = decode_socks_addr_slice(&first_plain)?;
    let meta = InboundMeta {
        inbound_name: name.to_owned(),
        protocol: "ss",
        src_addr,
    };
    let upstream = router.open_tcp(&meta, &target).await?;
    let mut tx_salt = [0u8; 32];
    rand::rng().fill(&mut tx_salt[..key_len]);
    let mut tx_subkey = [0u8; 32];
    derive_subkey(master_key, &tx_salt[..key_len], &mut tx_subkey[..key_len]);
    let tx_ctx = kind.new_ctx(&tx_subkey[..key_len])?;
    let tx_nonce = [0u8; NONCE_LEN];

    let initial_payload = &first_plain[consumed..];
    if (*upstream).as_any().is::<TcpStream>() {
        let tcp = *upstream
            .into_any()
            .downcast::<TcpStream>()
            .expect("checked TcpStream");
        let (up_r, up_w) = tcp.into_split();
        relay_ss_tcp(
            stream,
            up_r,
            up_w,
            initial_payload,
            rx_ctx,
            rx_nonce,
            tx_ctx,
            tx_nonce,
            &tx_salt[..key_len],
        )
        .await
    } else {
        let (up_r, up_w) = tokio::io::split(upstream);
        relay_ss_tcp(
            stream,
            up_r,
            up_w,
            initial_payload,
            rx_ctx,
            rx_nonce,
            tx_ctx,
            tx_nonce,
            &tx_salt[..key_len],
        )
        .await
    }
}

/// Read and decrypt Shadowsocks AEAD/2022 chunks from `c_r`, writing each read's
/// plaintext to `up_w` in one `write_all`. The read buffer starts at one chunk and
/// doubles up to 256 KiB only while reads fill it, so idle connections stay small.
pub(crate) async fn relay_aead_c2u<R, W>(
    mut c_r: R,
    mut up_w: W,
    rx_ctx: AeadCtx,
    mut rx_nonce: [u8; NONCE_LEN],
    len_mask: usize,
    stop_on_zero: bool,
) -> io::Result<()>
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    const RX_MAX: usize = 256 * 1024;
    let chunk_max = 2 + TAG_LEN + len_mask + TAG_LEN;
    let mut rx_buf = Vec::with_capacity(chunk_max);
    let mut pending_len: Option<usize> = None;

    loop {
        let mut eof = false;
        let mut rx_pos = 0usize;
        // Plaintext is compacted to the front: each chunk yields fewer bytes than it consumes.
        let mut plain_end = 0usize;
        loop {
            let avail = rx_buf.len() - rx_pos;
            if let Some(payload_len) = pending_len {
                let need = payload_len + TAG_LEN;
                if avail < need {
                    break;
                }
                let (ct, tag) = rx_buf[rx_pos..rx_pos + need].split_at_mut(payload_len);
                rx_ctx.open_in_place(&rx_nonce, ct, tag, b"").map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "SS payload auth failed")
                })?;
                inc_nonce(&mut rx_nonce);
                rx_buf.copy_within(rx_pos..rx_pos + payload_len, plain_end);
                plain_end += payload_len;
                rx_pos += need;
                pending_len = None;
            } else {
                let need = 2 + TAG_LEN;
                if avail < need {
                    break;
                }
                let (len_ct, len_tag) = rx_buf[rx_pos..rx_pos + need].split_at_mut(2);
                rx_ctx
                    .open_in_place(&rx_nonce, len_ct, len_tag, b"")
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "SS len auth failed")
                    })?;
                inc_nonce(&mut rx_nonce);
                let payload_len = (u16::from_be_bytes([len_ct[0], len_ct[1]]) as usize) & len_mask;
                rx_pos += need;
                if stop_on_zero && payload_len == 0 {
                    eof = true;
                    break;
                }
                pending_len = Some(payload_len);
            }
        }

        if plain_end > 0 {
            up_w.write_all(&rx_buf[..plain_end]).await?;
        }
        if eof {
            break;
        }
        rx_buf.drain(..rx_pos);
        if rx_buf.capacity() - rx_buf.len() < chunk_max {
            rx_buf.reserve(chunk_max);
        }
        let spare = rx_buf.capacity() - rx_buf.len();
        let n = c_r.read_buf(&mut rx_buf).await?;
        if n == 0 {
            if rx_buf.is_empty() && pending_len.is_none() {
                break;
            }
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        if n == spare && rx_buf.capacity() < RX_MAX {
            rx_buf.reserve(rx_buf.capacity());
        }
    }
    let _ = up_w.shutdown().await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn relay_ss_tcp<R, W>(
    stream: TcpStream,
    mut up_r: R,
    mut up_w: W,
    initial_payload: &[u8],
    rx_ctx: AeadCtx,
    rx_nonce: [u8; NONCE_LEN],
    tx_ctx: AeadCtx,
    mut tx_nonce: [u8; NONCE_LEN],
    tx_salt: &[u8],
) -> io::Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    if !initial_payload.is_empty() {
        up_w.write_all(initial_payload).await?;
    }

    let (c_r, mut c_w) = stream.into_split();
    c_w.write_all(tx_salt).await?;

    let c2u = relay_aead_c2u(c_r, up_w, rx_ctx, rx_nonce, MAX_CHUNK, true);
    let u2c = async move {
        const MAX_BATCH_CHUNKS: usize = 16;
        let max_read = MAX_BATCH_CHUNKS * MAX_CHUNK;
        let mut read_buf = vec![0u8; MAX_CHUNK];
        let mut scratch = vec![0u8; 2 + TAG_LEN + MAX_CHUNK + TAG_LEN];
        loop {
            let n = up_r.read(&mut read_buf).await?;
            if n == 0 {
                break;
            }
            let needed = n + n.div_ceil(MAX_CHUNK) * (2 + 2 * TAG_LEN);
            if scratch.len() < needed {
                scratch.resize(needed, 0);
            }
            write_aead_chunk(
                &mut c_w,
                &tx_ctx,
                &mut tx_nonce,
                &read_buf[..n],
                &mut scratch,
            )
            .await?;
            if n == read_buf.len() && read_buf.len() < max_read {
                let next = (read_buf.len() * 2).min(max_read);
                read_buf.resize(next, 0);
            }
        }
        let _ = c_w.shutdown().await;
        Ok::<(), io::Error>(())
    };
    let _ = tokio::task::coop::unconstrained(async { tokio::try_join!(c2u, u2c) }).await;
    Ok(())
}

struct UdpSessionEntry {
    transport: Arc<dyn honk_outbound::proxy::PacketTransport>,
    last_active: Arc<Mutex<Instant>>,
    reply_task: JoinHandle<()>,
}

async fn run_udp(
    socket: Arc<UdpSocket>,
    name: String,
    kind: CipherKind,
    master_key: Arc<Vec<u8>>,
    router: Arc<dyn InboundRouter>,
) {
    let sessions: Arc<Mutex<HashMap<(SocketAddr, TargetAddr), UdpSessionEntry>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut buf = vec![0u8; 65535];
    let key_len = kind.key_len();

    loop {
        let Ok((n, client_addr)) = socket.recv_from(&mut buf).await else {
            continue;
        };
        if n <= key_len + TAG_LEN {
            continue;
        }
        let (salt, rest) = buf[..n].split_at(key_len);
        let mut subkey = [0u8; 32];
        derive_subkey(&master_key, salt, &mut subkey[..key_len]);
        let Ok(ctx) = kind.new_ctx(&subkey[..key_len]) else {
            continue;
        };
        let mut plain = rest.to_vec();
        let ct_len = plain.len() - TAG_LEN;
        let (ct, tag) = plain.split_at_mut(ct_len);
        if ctx.open_in_place(&[0u8; NONCE_LEN], ct, tag, b"").is_err() {
            continue;
        }
        plain.truncate(ct_len);
        let Ok((target, consumed)) = decode_socks_addr_slice(&plain) else {
            continue;
        };
        let payload = &plain[consumed..];
        let key = (client_addr, target.clone());

        let transport = {
            let mut map = sessions.lock();
            if map.len() > 4096 {
                let cutoff = Instant::now() - Duration::from_secs(60);
                map.retain(|_, v| {
                    let alive = *v.last_active.lock() > cutoff;
                    if !alive {
                        v.reply_task.abort();
                    }
                    alive
                });
            }
            map.get(&key).map(|entry| {
                *entry.last_active.lock() = Instant::now();
                Arc::clone(&entry.transport)
            })
        };

        let transport = match transport {
            Some(t) => t,
            None => {
                let meta = InboundMeta {
                    inbound_name: name.clone(),
                    protocol: "ss-udp",
                    src_addr: client_addr,
                };
                let Ok(t) = router.open_udp(&meta, &target).await else {
                    continue;
                };
                let last_active = Arc::new(Mutex::new(Instant::now()));
                let reply_sock = Arc::clone(&socket);
                let reply_t = Arc::clone(&t);
                let reply_key = Arc::clone(&master_key);
                let reply_active = Arc::clone(&last_active);
                let reply_task = tokio::spawn(async move {
                    let mut rbuf = vec![0u8; 65535];
                    let mut out = Vec::with_capacity(2048);
                    while let Ok((rn, peer)) = reply_t.recv_packet(&mut rbuf).await {
                        *reply_active.lock() = Instant::now();
                        out.clear();
                        let mut tx_salt = [0u8; 32];
                        rand::rng().fill(&mut tx_salt[..key_len]);
                        let mut tx_subkey = [0u8; 32];
                        derive_subkey(&reply_key, &tx_salt[..key_len], &mut tx_subkey[..key_len]);
                        let Ok(tx_ctx) = kind.new_ctx(&tx_subkey[..key_len]) else {
                            continue;
                        };
                        out.extend_from_slice(&tx_salt[..key_len]);
                        let body_start = out.len();
                        encode_socket_addr(peer, &mut out);
                        out.extend_from_slice(&rbuf[..rn]);
                        let body_len = out.len() - body_start;
                        out.resize(body_start + body_len + TAG_LEN, 0);
                        let (body, tag) = out[body_start..].split_at_mut(body_len);
                        if tx_ctx
                            .seal_in_place(&[0u8; NONCE_LEN], body, tag, b"")
                            .is_ok()
                        {
                            let _ = reply_sock.send_to(&out, client_addr).await;
                        }
                    }
                });
                sessions.lock().insert(
                    key,
                    UdpSessionEntry {
                        transport: Arc::clone(&t),
                        last_active,
                        reply_task,
                    },
                );
                t
            }
        };

        let _ = transport.send_packet(payload).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn relay_aead_c2u_coalesces_chunks_and_stops_on_zero_chunk() {
        let key = [0x42u8; 16];
        let tx_ctx = CipherKind::Aes128Gcm.new_ctx(&key).unwrap();
        let rx_ctx = CipherKind::Aes128Gcm.new_ctx(&key).unwrap();
        let mut tx_nonce = [0u8; NONCE_LEN];
        let rx_nonce = [0u8; NONCE_LEN];

        let (mut client, server) = tokio::io::duplex(256 * 1024);
        let (sink_w, mut sink_r) = tokio::io::duplex(256 * 1024);

        let payload: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
        let mut scratch = vec![0u8; payload.len() + 3 * (2 + 2 * TAG_LEN)];
        write_aead_chunk(&mut client, &tx_ctx, &mut tx_nonce, &payload, &mut scratch)
            .await
            .unwrap();
        // Zero-length chunk terminates SS AEAD stream.
        let mut zero_len = [0u8; 2 + TAG_LEN];
        let (z_pt, z_tag) = zero_len.split_at_mut(2);
        tx_ctx.seal_in_place(&tx_nonce, z_pt, z_tag, b"").unwrap();
        client.write_all(&zero_len).await.unwrap();
        drop(client);

        relay_aead_c2u(server, sink_w, rx_ctx, rx_nonce, MAX_CHUNK, true)
            .await
            .unwrap();

        let mut got = Vec::new();
        sink_r.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, payload);
    }

    fn seal_chunk(ctx: &AeadCtx, nonce: &mut [u8; NONCE_LEN], plain: &[u8], out: &mut Vec<u8>) {
        let mut len = (plain.len() as u16).to_be_bytes().to_vec();
        len.extend_from_slice(&[0u8; TAG_LEN]);
        let (l_body, l_tag) = len.split_at_mut(2);
        ctx.seal_in_place(nonce, l_body, l_tag, b"").unwrap();
        inc_nonce(nonce);
        out.extend_from_slice(&len);
        let mut body = plain.to_vec();
        body.extend_from_slice(&[0u8; TAG_LEN]);
        let (p_body, p_tag) = body.split_at_mut(plain.len());
        ctx.seal_in_place(nonce, p_body, p_tag, b"").unwrap();
        inc_nonce(nonce);
        out.extend_from_slice(&body);
    }

    fn legacy_terminator(ctx: &AeadCtx, nonce: &mut [u8; NONCE_LEN], out: &mut Vec<u8>) {
        let mut zero = [0u8; 2 + TAG_LEN];
        let (z_body, z_tag) = zero.split_at_mut(2);
        ctx.seal_in_place(nonce, z_body, z_tag, b"").unwrap();
        inc_nonce(nonce);
        out.extend_from_slice(&zero);
    }

    /// Feeds `wire` through a `pipe`-byte duplex while the relay runs.
    async fn run_relay(
        wire: Vec<u8>,
        pipe: usize,
        len_mask: usize,
        stop_on_zero: bool,
    ) -> (io::Result<()>, Vec<u8>) {
        let key = [0x42u8; 16];
        let rx_ctx = CipherKind::Aes128Gcm.new_ctx(&key).unwrap();
        let (mut client, server) = tokio::io::duplex(pipe);
        let (sink_w, mut sink_r) = tokio::io::duplex(64 * 1024);
        let writer = tokio::spawn(async move {
            let _ = client.write_all(&wire).await;
        });
        let mut got = Vec::new();
        let (res, _) = tokio::join!(
            relay_aead_c2u(
                server,
                sink_w,
                rx_ctx,
                [0u8; NONCE_LEN],
                len_mask,
                stop_on_zero
            ),
            sink_r.read_to_end(&mut got)
        );
        writer.await.unwrap();
        (res, got)
    }

    fn test_ctx() -> AeadCtx {
        CipherKind::Aes128Gcm.new_ctx(&[0x42u8; 16]).unwrap()
    }

    #[tokio::test]
    async fn relay_aead_c2u_reassembles_chunks_from_one_byte_reads() {
        let ctx = test_ctx();
        let mut nonce = [0u8; NONCE_LEN];
        let payload: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
        let mut wire = Vec::new();
        for chunk in payload.chunks(MAX_CHUNK) {
            seal_chunk(&ctx, &mut nonce, chunk, &mut wire);
        }
        legacy_terminator(&ctx, &mut nonce, &mut wire);

        let (res, got) = run_relay(wire, 1, MAX_CHUNK, true).await;
        res.unwrap();
        assert_eq!(got, payload);
    }

    #[tokio::test]
    async fn relay_aead_c2u_ss2022_skips_empty_chunks_and_grows_past_256k() {
        let ctx = test_ctx();
        let mut nonce = [0u8; NONCE_LEN];
        let payload: Vec<u8> = (0..700_000u32).map(|i| (i % 253) as u8).collect();
        let mut wire = Vec::new();
        for (i, chunk) in payload.chunks(0xFFFF).enumerate() {
            seal_chunk(&ctx, &mut nonce, chunk, &mut wire);
            if i == 1 {
                // SS2022 empty chunks carry a payload tag and do not end the stream.
                seal_chunk(&ctx, &mut nonce, &[], &mut wire);
            }
        }

        let (res, got) = run_relay(wire, 64 * 1024, 0xFFFF, false).await;
        res.unwrap();
        assert_eq!(got.len(), payload.len());
        assert_eq!(got, payload);
    }

    #[tokio::test]
    async fn relay_aead_c2u_rejects_a_stream_cut_mid_chunk() {
        let ctx = test_ctx();
        let mut nonce = [0u8; NONCE_LEN];
        let mut wire = Vec::new();
        seal_chunk(&ctx, &mut nonce, b"complete", &mut wire);
        seal_chunk(&ctx, &mut nonce, &[7u8; 1000], &mut wire);
        wire.truncate(wire.len() - 5);

        let (res, got) = run_relay(wire, 16, MAX_CHUNK, true).await;
        assert_eq!(res.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(got, b"complete");
    }

    #[tokio::test]
    async fn relay_aead_c2u_rejects_a_tampered_payload() {
        let ctx = test_ctx();
        let mut nonce = [0u8; NONCE_LEN];
        let mut wire = Vec::new();
        seal_chunk(&ctx, &mut nonce, &[9u8; 100], &mut wire);
        wire[2 + TAG_LEN + 10] ^= 1;

        let (res, got) = run_relay(wire, 1024, MAX_CHUNK, true).await;
        assert_eq!(res.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert!(got.is_empty());
    }
}
