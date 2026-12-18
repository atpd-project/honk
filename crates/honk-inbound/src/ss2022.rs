//! Shadowsocks 2022 (SIP022) TCP & UDP server backed by BoringSSL 5.2 + BLAKE3.
//!
//! Supports both single-user (`password: '<base64-psk>'`) and sing-box-compatible
//! multi-user EIH (`password: '<server-iPSK>'` + `user: '<name>:<user-uPSK>'`).

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aes_gcm::aes::cipher::{BlockCipherDecrypt as _, BlockCipherEncrypt as _, KeyInit as _};
use base64::Engine as _;
use boring::aead::{AeadCtx, Algorithm};
use honk_config::inbound::SsInboundConfig;
use parking_lot::Mutex;
use rand::RngExt as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(test)]
use tokio::net::TcpListener;
use tokio::net::{TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tracing::debug;

use crate::socks_addr::{decode_socks_addr_slice, encode_socket_addr};
use crate::{InboundMeta, InboundRouter, TargetAddr};

const HEADER_TYPE_CLIENT: u8 = 0;
const HEADER_TYPE_SERVER: u8 = 1;
pub(super) const TAG_LEN: usize = 16;
pub(super) const NONCE_LEN: usize = 12;
const MAX_TIME_DIFF_SECS: u64 = 30;
const MAX_CHUNK: usize = 0xFFFF;
/// Sealed length field that precedes every chunk payload.
pub(super) const CHUNK_HDR: usize = 2 + TAG_LEN;
/// One chunk in wire order: sealed length, payload, payload tag.
#[cfg_attr(windows, allow(dead_code))]
const CHUNK_SLOT: usize = CHUNK_HDR + MAX_CHUNK + TAG_LEN;
/// 4 × 64 KiB chunks (256 KiB plaintext batch) amortizes vectored reads and
/// AEAD seals under bulk downloads.
const READ_SLOTS: usize = 4;
/// TCP client salt replay cache TTL (>= 60s to cover ±30s timestamp skew with margin).
const SALT_REPLAY_TTL: Duration = Duration::from_secs(90);
/// Hard cap on tracked TCP client salts to bound memory under connection floods.
const SALT_REPLAY_MAX_ENTRIES: usize = 65_536;
/// Idle TTL for UDP NAT sessions.
const UDP_SESSION_IDLE_TTL: Duration = Duration::from_secs(60);
/// Hard cap on active UDP NAT sessions.
const UDP_MAX_SESSIONS: usize = 2048;
/// Idle TTL for per-session UDP replay windows (>= 60s to cover ±30s timestamp skew).
const UDP_REPLAY_SESSION_TTL: Duration = Duration::from_secs(90);
/// Hard cap on tracked UDP client sessions in the replay tracker.
const UDP_MAX_REPLAY_SESSIONS: usize = 4096;
/// SIP022 / WireGuard-style 1024-packet sliding window backed by a 2048-bit
/// (32 × 64-bit) ring bitmap so in-window packet IDs never alias `last`'s word.
const UDP_REPLAY_WINDOW_SIZE: u64 = 1024;
const SW_BLOCK_BIT_LOG: u32 = 6;
const SW_RING_BLOCKS: usize = 32;
const SW_BLOCK_MASK: usize = SW_RING_BLOCKS - 1;
const SW_BIT_MASK: u64 = (1 << SW_BLOCK_BIT_LOG) - 1;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct SaltKey {
    bytes: [u8; 32],
    len: u8,
}

impl SaltKey {
    fn from_slice(salt: &[u8]) -> Self {
        let mut bytes = [0u8; 32];
        let len = salt.len().min(bytes.len());
        bytes[..len].copy_from_slice(&salt[..len]);
        Self {
            bytes,
            len: len as u8,
        }
    }
}

struct SaltReplayState {
    entries: HashMap<SaltKey, Instant>,
    order: VecDeque<(SaltKey, Instant)>,
}

/// Bounded TTL replay filter for SS-2022 TCP client request salts.
struct SaltReplayFilter {
    ttl: Duration,
    max_entries: usize,
    state: Mutex<SaltReplayState>,
}

impl SaltReplayFilter {
    fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            ttl,
            max_entries: max_entries.max(1),
            state: Mutex::new(SaltReplayState {
                entries: HashMap::new(),
                order: VecDeque::new(),
            }),
        }
    }

    fn check_and_insert(&self, salt: &[u8]) -> bool {
        self.check_and_insert_at(salt, Instant::now())
    }

    fn check_and_insert_at(&self, salt: &[u8], now: Instant) -> bool {
        let key = SaltKey::from_slice(salt);
        let mut state = self.state.lock();

        // Prune expired entries from the front of the insertion queue.
        while let Some(&(_, inserted_at)) = state.order.front() {
            if now.saturating_duration_since(inserted_at) >= self.ttl {
                if let Some((old_key, old_ts)) = state.order.pop_front()
                    && state.entries.get(&old_key) == Some(&old_ts)
                {
                    state.entries.remove(&old_key);
                }
            } else {
                break;
            }
        }

        if let Some(&inserted_at) = state.entries.get(&key)
            && now.saturating_duration_since(inserted_at) < self.ttl
        {
            return false;
        }

        // Enforce hard capacity bound by evicting oldest entries first.
        while state.entries.len() >= self.max_entries {
            let Some((old_key, old_ts)) = state.order.pop_front() else {
                state.entries.clear();
                break;
            };
            if state.entries.get(&old_key) == Some(&old_ts) {
                state.entries.remove(&old_key);
            }
        }

        state.entries.insert(key, now);
        state.order.push_back((key, now));
        true
    }
}

/// WireGuard / SIP022-style sliding-window bitmap for UDP packet IDs.
struct PacketReplayWindow {
    last: u64,
    ring: [u64; SW_RING_BLOCKS],
}

impl PacketReplayWindow {
    fn new() -> Self {
        Self {
            last: 0,
            ring: [0; SW_RING_BLOCKS],
        }
    }

    fn check(&self, packet_id: u64) -> bool {
        if packet_id > self.last {
            return true;
        }
        if self.last - packet_id >= UDP_REPLAY_WINDOW_SIZE {
            return false;
        }
        let block_index = ((packet_id >> SW_BLOCK_BIT_LOG) as usize) & SW_BLOCK_MASK;
        let bit_index = packet_id & SW_BIT_MASK;
        (self.ring[block_index] >> bit_index) & 1 == 0
    }

    fn record(&mut self, packet_id: u64) {
        let block_index = packet_id >> SW_BLOCK_BIT_LOG;
        if packet_id > self.last {
            let mut last_block = self.last >> SW_BLOCK_BIT_LOG;
            let diff = (block_index - last_block).min(SW_RING_BLOCKS as u64);
            for _ in 0..diff {
                last_block = last_block.wrapping_add(1);
                self.ring[(last_block as usize) & SW_BLOCK_MASK] = 0;
            }
            self.last = packet_id;
        }
        let slot = (block_index as usize) & SW_BLOCK_MASK;
        let bit_index = packet_id & SW_BIT_MASK;
        self.ring[slot] |= 1u64 << bit_index;
    }
}

struct UdpReplaySession {
    window: PacketReplayWindow,
    last_active: Instant,
}

/// Per-`client_session_id` UDP replay window table with idle TTL and hard cap.
struct UdpReplayTracker {
    sessions: HashMap<u64, UdpReplaySession>,
    ttl: Duration,
    max_sessions: usize,
}

impl UdpReplayTracker {
    fn new(ttl: Duration, max_sessions: usize) -> Self {
        Self {
            sessions: HashMap::new(),
            ttl,
            max_sessions: max_sessions.max(1),
        }
    }

    /// Fast read-only pre-check for active sessions before AEAD decryption.
    fn check_existing(&self, session_id: u64, packet_id: u64, now: Instant) -> bool {
        self.sessions.get(&session_id).is_none_or(|s| {
            now.saturating_duration_since(s.last_active) >= self.ttl || s.window.check(packet_id)
        })
    }

    /// Validates and records `packet_id` for `session_id` after AEAD authentication.
    fn check_and_record_at(&mut self, session_id: u64, packet_id: u64, now: Instant) -> bool {
        if let Some(entry) = self.sessions.get_mut(&session_id) {
            if now.saturating_duration_since(entry.last_active) < self.ttl {
                if !entry.window.check(packet_id) {
                    return false;
                }
                entry.window.record(packet_id);
                entry.last_active = now;
                return true;
            }
            entry.window = PacketReplayWindow::new();
            entry.window.record(packet_id);
            entry.last_active = now;
            return true;
        }

        if self.sessions.len() >= self.max_sessions {
            self.sessions
                .retain(|_, v| now.saturating_duration_since(v.last_active) < self.ttl);
            if self.sessions.len() >= self.max_sessions
                && let Some((&oldest_sid, _)) =
                    self.sessions.iter().min_by_key(|(_, v)| v.last_active)
            {
                self.sessions.remove(&oldest_sid);
            }
        }

        let mut window = PacketReplayWindow::new();
        window.record(packet_id);
        self.sessions.insert(
            session_id,
            UdpReplaySession {
                window,
                last_active: now,
            },
        );
        true
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ss2022Cipher {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl Ss2022Cipher {
    pub(crate) fn parse(method: &str) -> Option<Self> {
        match method.trim().to_ascii_lowercase().as_str() {
            "2022-blake3-aes-128-gcm" => Some(Self::Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Some(Self::Aes256Gcm),
            "2022-blake3-chacha20-poly1305" => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }

    fn boring_alg(self) -> Algorithm {
        match self {
            Self::Aes128Gcm => Algorithm::aes_128_gcm(),
            Self::Aes256Gcm => Algorithm::aes_256_gcm(),
            Self::ChaCha20Poly1305 => Algorithm::chacha20_poly1305(),
        }
    }

    fn is_aes(self) -> bool {
        matches!(self, Self::Aes128Gcm | Self::Aes256Gcm)
    }
}

struct Ss2022ServerKey {
    cipher: Ss2022Cipher,
    /// Single-user PSK, or server identity PSK (`iPSK`) when `users` is non-empty.
    server_psk: Vec<u8>,
    /// Multi-user lookup table: `BLAKE3(uPSK)[..16] -> (user_name, uPSK)`.
    users_by_hash: HashMap<[u8; 16], (String, Vec<u8>)>,
    /// Bounded TTL cache rejecting replayed TCP client request salts.
    salt_replay: SaltReplayFilter,
}

impl Ss2022ServerKey {
    fn from_config(cfg: &SsInboundConfig, cipher: Ss2022Cipher) -> anyhow::Result<Self> {
        let key_len = cipher.key_len();
        let server_psk_str = cfg
            .password
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!("SS-2022 inbound '{}' requires password (PSK)", cfg.tag)
            })?;
        let server_psk = decode_psk(server_psk_str, key_len)?;

        let mut users_by_hash = HashMap::new();
        if !cfg.users.is_empty() {
            if !cipher.is_aes() {
                anyhow::bail!(
                    "SS-2022 multi-user EIH is only supported on AES ciphers (not {})",
                    cfg.method.as_deref().unwrap_or("")
                );
            }
            for u in &cfg.users {
                let upsk = decode_psk(&u.credential, key_len)?;
                let hash = blake3::hash(&upsk);
                let mut key_id = [0u8; 16];
                key_id.copy_from_slice(&hash.as_bytes()[..16]);
                users_by_hash.insert(key_id, (u.name.clone(), upsk));
            }
        }
        Ok(Self {
            cipher,
            server_psk,
            users_by_hash,
            salt_replay: SaltReplayFilter::new(SALT_REPLAY_TTL, SALT_REPLAY_MAX_ENTRIES),
        })
    }

    fn is_multi_user(&self) -> bool {
        !self.users_by_hash.is_empty()
    }

    fn resolve_user_psk(&self, salt: &[u8], eih: Option<&[u8; 16]>) -> io::Result<(&str, &[u8])> {
        if !self.is_multi_user() {
            return Ok(("default", &self.server_psk));
        }
        let eih_block = eih.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "missing SS-2022 EIH block")
        })?;
        let id_subkey = derive_subkey(
            "shadowsocks 2022 identity subkey",
            &self.server_psk,
            salt,
            self.cipher.key_len(),
        );
        let mut plain = *eih_block;
        aes_ecb_decrypt(&id_subkey, &mut plain)?;
        self.users_by_hash
            .get(&plain)
            .map(|(name, psk)| (name.as_str(), psk.as_slice()))
            .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "unknown SS-2022 user"))
    }
}

pub(crate) async fn spawn(
    cfg: SsInboundConfig,
    listen: SocketAddr,
    cipher: Ss2022Cipher,
    router: Arc<dyn InboundRouter>,
) -> anyhow::Result<Vec<JoinHandle<()>>> {
    let key = Arc::new(Ss2022ServerKey::from_config(&cfg, cipher)?);
    let mux_enabled = cfg.multiplex.as_ref().is_some_and(|m| m.enabled);
    let server_transport = crate::transport::ServerTransport::from_config(cfg.transport.as_ref())?;
    let mut handles = Vec::new();

    let tcp_listener = crate::bind_tcp_listener(listen).await?;
    let tcp_key = Arc::clone(&key);
    let tcp_router = Arc::clone(&router);
    let tcp_name = cfg.tag.clone();
    handles.push(tokio::spawn(async move {
        loop {
            let (stream, peer) = match tcp_listener.accept().await {
                Ok(pair) => pair,
                Err(err) => {
                    debug!(inbound = %tcp_name, error = %err, "SS-2022 TCP accept error");
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            let key = Arc::clone(&tcp_key);
            let router = Arc::clone(&tcp_router);
            let name = tcp_name.clone();
            let server_transport = server_transport.clone();
            tokio::spawn(async move {
                if matches!(server_transport, crate::transport::ServerTransport::Raw) {
                    if let Err(err) = handle_tcp(stream, peer, &key, &name, mux_enabled, router).await
                    {
                        debug!(inbound = %name, %peer, error = %err, "SS-2022 TCP client ended");
                    }
                    return;
                }
                let handler_name = name.clone();
                let handler: crate::transport::StreamHandler = Arc::new(move |logical| {
                    let key = Arc::clone(&key);
                    let router = Arc::clone(&router);
                    let name = handler_name.clone();
                    Box::pin(async move {
                        if let Err(err) =
                            handle_tcp(logical, peer, &key, &name, mux_enabled, router).await
                        {
                            debug!(inbound = %name, %peer, error = %err, "SS-2022 TCP client ended");
                        }
                    })
                });
                if let Err(err) = server_transport.serve_connection(Box::new(stream), handler).await {
                    debug!(inbound = %name, %peer, error = %err, "SS-2022 transport ended");
                }
            });
        }
    }));

    if cfg.udp_enabled() && cipher.is_aes() {
        let udp_sock = Arc::new(UdpSocket::bind(listen).await?);
        let udp_key = Arc::clone(&key);
        let udp_router = router;
        let udp_name = cfg.tag.clone();
        handles.push(tokio::spawn(async move {
            run_udp_loop(udp_sock, udp_key, udp_name, udp_router).await;
        }));
    }

    Ok(handles)
}

async fn handle_tcp<S: ClientSplit>(
    mut stream: S,
    peer: SocketAddr,
    key: &Ss2022ServerKey,
    inbound_name: &str,
    mux_enabled: bool,
    router: Arc<dyn InboundRouter>,
) -> io::Result<()> {
    let key_len = key.cipher.key_len();
    let mut client_salt = vec![0u8; key_len];
    stream.read_exact(&mut client_salt).await?;

    let eih = if key.is_multi_user() {
        let mut block = [0u8; 16];
        stream.read_exact(&mut block).await?;
        Some(block)
    } else {
        None
    };

    let (user_name, user_psk) = key.resolve_user_psk(&client_salt, eih.as_ref())?;
    let req_subkey = derive_subkey(
        "shadowsocks 2022 session subkey",
        user_psk,
        &client_salt,
        key_len,
    );
    let req_aead = AeadCtx::new_default_tag(&key.cipher.boring_alg(), &req_subkey)
        .map_err(io::Error::other)?;
    let mut req_nonce = [0u8; NONCE_LEN];

    // Fixed-length request header: [type(1), timestamp(8), var_len(2)] + 16B tag = 27B
    let mut enc_fixed = [0u8; 11 + TAG_LEN];
    stream.read_exact(&mut enc_fixed).await?;
    let fixed = aead_open(&req_aead, &mut req_nonce, &enc_fixed)?;
    if fixed.len() != 11 || fixed[0] != HEADER_TYPE_CLIENT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid SS-2022 client header type",
        ));
    }
    let ts = u64::from_be_bytes(fixed[1..9].try_into().unwrap());
    validate_timestamp(ts)?;
    if !key.salt_replay.check_and_insert(&client_salt) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "replayed SS-2022 client salt",
        ));
    }
    let var_len = u16::from_be_bytes([fixed[9], fixed[10]]) as usize;
    if var_len == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty SS-2022 variable header",
        ));
    }

    // Variable-length request header: [socks_addr, pad_len(2), padding, initial_payload...]
    let mut enc_var = vec![0u8; var_len + TAG_LEN];
    stream.read_exact(&mut enc_var).await?;
    let var_plain = aead_open(&req_aead, &mut req_nonce, &enc_var)?;
    let (target, consumed) = decode_socks_addr_slice(&var_plain)?;
    if consumed + 2 > var_plain.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SS-2022 variable header truncated before padding length",
        ));
    }
    let pad_len = u16::from_be_bytes([var_plain[consumed], var_plain[consumed + 1]]) as usize;
    let payload_start = consumed + 2 + pad_len;
    if payload_start > var_plain.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SS-2022 variable header padding overflow",
        ));
    }
    let initial_payload = &var_plain[payload_start..];

    debug!(
        inbound = inbound_name,
        user = user_name,
        %peer,
        ?target,
        "SS-2022 TCP session authenticated"
    );

    let meta = InboundMeta {
        inbound_name: inbound_name.to_owned(),
        inbound_type: "ss",
        protocol: "ss-2022",
        auth_user: (!user_name.is_empty()).then(|| user_name.to_owned()),
        src_addr: peer,
    };
    let mut server_salt = vec![0u8; key_len];
    rand::rng().fill(server_salt.as_mut_slice());
    let resp_subkey = derive_subkey(
        "shadowsocks 2022 session subkey",
        user_psk,
        &server_salt,
        key_len,
    );
    let resp_aead = AeadCtx::new_default_tag(&key.cipher.boring_alg(), &resp_subkey)
        .map_err(io::Error::other)?;

    if mux_enabled && crate::mux::is_mux_target(&target) {
        let (mux_side, ss_side) = tokio::io::duplex(256 * 1024);
        let (u_read, u_write) = tokio::io::split(ss_side);
        let mux_task = tokio::spawn(async move {
            let _ = crate::mux::serve_mux_session(mux_side, meta, router).await;
        });
        let res = relay_ss2022_tcp(
            stream,
            u_read,
            u_write,
            initial_payload,
            req_aead,
            req_nonce,
            resp_aead,
            server_salt,
            client_salt,
            key_len,
        )
        .await;
        mux_task.abort();
        return res;
    }

    let upstream = router.open_tcp(&meta, &target).await?;

    if (*upstream).as_any().is::<TcpStream>() {
        let tcp = *upstream
            .into_any()
            .downcast::<TcpStream>()
            .expect("checked TcpStream");
        let (u_read, u_write) = tcp.into_split();
        relay_ss2022_tcp(
            stream,
            u_read,
            u_write,
            initial_payload,
            req_aead,
            req_nonce,
            resp_aead,
            server_salt,
            client_salt,
            key_len,
        )
        .await
    } else {
        let (u_read, u_write) = tokio::io::split(upstream);
        relay_ss2022_tcp(
            stream,
            u_read,
            u_write,
            initial_payload,
            req_aead,
            req_nonce,
            resp_aead,
            server_salt,
            client_salt,
            key_len,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
async fn relay_ss2022_tcp<S, R, W>(
    stream: S,
    mut u_read: R,
    mut u_write: W,
    initial_payload: &[u8],
    req_aead: AeadCtx,
    req_nonce: [u8; NONCE_LEN],
    resp_aead: AeadCtx,
    server_salt: Vec<u8>,
    client_salt: Vec<u8>,
    key_len: usize,
) -> io::Result<()>
where
    S: ClientSplit,
    R: tokio::io::AsyncRead + ChunkSource + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    if !initial_payload.is_empty() {
        u_write.write_all(initial_payload).await?;
    }

    let (c_r, mut c_write) = stream.split_client();

    let c2u = crate::ss::relay_aead_c2u(c_r, u_write, req_aead, req_nonce, MAX_CHUNK, false);

    let u2c = async move {
        let mut resp_nonce = [0u8; NONCE_LEN];
        const PAYLOAD_OFF: usize = 2 + TAG_LEN;
        const INIT_READ: usize = 16 * 1024;
        let mut first_buf = vec![0u8; PAYLOAD_OFF + INIT_READ + TAG_LEN];
        let first_n = u_read
            .read(&mut first_buf[PAYLOAD_OFF..PAYLOAD_OFF + INIT_READ])
            .await?;

        // Response fixed header: [type=1(1), ts(8), client_salt(key_len), first_len(2)]
        let mut resp_hdr = Vec::with_capacity(1 + 8 + key_len + 2);
        resp_hdr.push(HEADER_TYPE_SERVER);
        resp_hdr.extend_from_slice(&unix_timestamp().to_be_bytes());
        resp_hdr.extend_from_slice(&client_salt);
        resp_hdr.extend_from_slice(&(first_n as u16).to_be_bytes());
        let enc_hdr = aead_seal(&resp_aead, &mut resp_nonce, &resp_hdr)?;

        let mut init_frame =
            Vec::with_capacity(server_salt.len() + enc_hdr.len() + first_n + TAG_LEN);
        init_frame.extend_from_slice(&server_salt);
        init_frame.extend_from_slice(&enc_hdr);
        if first_n > 0 {
            let (p_pt, p_tag) =
                first_buf[PAYLOAD_OFF..PAYLOAD_OFF + first_n + TAG_LEN].split_at_mut(first_n);
            resp_aead
                .seal_in_place(&resp_nonce, p_pt, p_tag, b"")
                .map_err(io::Error::other)?;
            increment_nonce(&mut resp_nonce);
            init_frame.extend_from_slice(&first_buf[PAYLOAD_OFF..PAYLOAD_OFF + first_n + TAG_LEN]);
        }
        c_write.write_all(&init_frame).await?;

        if first_n > 0 {
            let mut slots = 1;
            first_buf.resize(CHUNK_SLOT, 0);
            loop {
                let n = if slots == 1 {
                    let mut bufs = [io::IoSliceMut::new(
                        &mut first_buf[CHUNK_HDR..CHUNK_HDR + MAX_CHUNK],
                    )];
                    u_read.read_slots(&mut bufs).await?
                } else {
                    let (chunks, _) = first_buf.as_chunks_mut::<CHUNK_SLOT>();
                    let mut chunks = chunks.iter_mut();
                    let mut bufs: [io::IoSliceMut<'_>; READ_SLOTS] = std::array::from_fn(|_| {
                        let slot = chunks.next().expect("slots == READ_SLOTS");
                        io::IoSliceMut::new(&mut slot[CHUNK_HDR..CHUNK_HDR + MAX_CHUNK])
                    });
                    u_read.read_slots(&mut bufs).await?
                };
                if n == 0 {
                    break;
                }
                let wire = seal_slots(&resp_aead, &mut resp_nonce, &mut first_buf, n, MAX_CHUNK)?;
                c_write.write_all(&first_buf[..wire]).await?;
                if R::MULTI_SLOT && n == slots * MAX_CHUNK && slots < READ_SLOTS {
                    slots = READ_SLOTS;
                    first_buf.resize(slots * CHUNK_SLOT, 0);
                }
            }
        }
        let _ = c_write.shutdown().await;
        Ok::<(), io::Error>(())
    };

    let _ = tokio::task::coop::unconstrained(async { tokio::try_join!(c2u, u2c) }).await;
    Ok(())
}

async fn run_udp_loop(
    sock: Arc<UdpSocket>,
    key: Arc<Ss2022ServerKey>,
    inbound_name: String,
    router: Arc<dyn InboundRouter>,
) {
    struct UdpSession {
        transport: Arc<dyn honk_adapter::PacketTransport>,
        last_active: Arc<Mutex<Instant>>,
        reply_task: JoinHandle<()>,
    }

    let sessions: Arc<Mutex<HashMap<(SocketAddr, TargetAddr), UdpSession>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut replay_tracker = UdpReplayTracker::new(UDP_REPLAY_SESSION_TTL, UDP_MAX_REPLAY_SESSIONS);
    let mut buf = vec![0u8; 65535];

    loop {
        let (n, peer) = match sock.recv_from(&mut buf).await {
            Ok(pair) => pair,
            Err(err) => {
                debug!(inbound = %inbound_name, error = %err, "SS-2022 UDP recv error");
                continue;
            }
        };
        let min_len = 16 + if key.is_multi_user() { 16 } else { 0 } + TAG_LEN + 11;
        if n < min_len {
            continue;
        }

        let mut sep_hdr = [0u8; 16];
        sep_hdr.copy_from_slice(&buf[..16]);
        if aes_ecb_decrypt(&key.server_psk, &mut sep_hdr).is_err() {
            continue;
        }
        let client_session_id = &sep_hdr[..8];
        let client_sid_u64 = u64::from_be_bytes(client_session_id.try_into().unwrap());
        let packet_id = u64::from_be_bytes(sep_hdr[8..16].try_into().unwrap());
        let now = Instant::now();
        if !replay_tracker.check_existing(client_sid_u64, packet_id, now) {
            continue;
        }
        let nonce: [u8; 12] = sep_hdr[4..16].try_into().unwrap();

        let (user_psk, body_off, udp_user_name) = if key.is_multi_user() {
            let mut eih = [0u8; 16];
            eih.copy_from_slice(&buf[16..32]);
            let mut xored = eih;
            for i in 0..16 {
                xored[i] ^= sep_hdr[i];
            }
            if aes_ecb_decrypt(&key.server_psk, &mut xored).is_err() {
                continue;
            }
            let Some((user_name, psk)) = key.users_by_hash.get(&xored) else {
                continue;
            };
            (psk.as_slice(), 32, Some(user_name.as_str()))
        } else {
            (key.server_psk.as_slice(), 16, None)
        };

        let subkey = derive_subkey(
            "shadowsocks 2022 session subkey",
            user_psk,
            client_session_id,
            key.cipher.key_len(),
        );
        let Ok(aead) = AeadCtx::new_default_tag(&key.cipher.boring_alg(), &subkey) else {
            continue;
        };
        let ct_len = n - body_off;
        if ct_len < TAG_LEN {
            continue;
        }
        let mut plain = buf[body_off..n].to_vec();
        let (ct, tag) = plain.split_at_mut(ct_len - TAG_LEN);
        if aead.open_in_place(&nonce, ct, tag, b"").is_err() {
            continue;
        }
        plain.truncate(ct_len - TAG_LEN);
        if plain.len() < 11 || plain[0] != HEADER_TYPE_CLIENT {
            continue;
        }
        let ts = u64::from_be_bytes(plain[1..9].try_into().unwrap());
        if validate_timestamp(ts).is_err() {
            continue;
        }
        if !replay_tracker.check_and_record_at(client_sid_u64, packet_id, now) {
            continue;
        }
        let pad_len = u16::from_be_bytes([plain[9], plain[10]]) as usize;
        let addr_start = 11 + pad_len;
        if addr_start >= plain.len() {
            continue;
        }
        let Ok((target, addr_consumed)) = decode_socks_addr_slice(&plain[addr_start..]) else {
            continue;
        };
        let payload = &plain[addr_start + addr_consumed..];

        let map_key = (peer, target.clone());
        let existing = {
            let map = sessions.lock();
            map.get(&map_key).map(|entry| {
                *entry.last_active.lock() = Instant::now();
                Arc::clone(&entry.transport)
            })
        };
        let transport = if let Some(t) = existing {
            t
        } else {
            let meta = InboundMeta {
                inbound_name: inbound_name.clone(),
                inbound_type: "ss",
                protocol: "ss-2022-udp",
                auth_user: udp_user_name.map(str::to_owned),
                src_addr: peer,
            };
            let Ok(t) = router.open_udp(&meta, &target).await else {
                continue;
            };
            let reply_t = Arc::clone(&t);
            let reply_sock = Arc::clone(&sock);
            let reply_server_psk = key.server_psk.clone();
            let reply_user_psk = user_psk.to_vec();
            let reply_cipher = key.cipher;
            let client_sid: [u8; 8] = client_session_id.try_into().unwrap();
            let last_active = Arc::new(Mutex::new(Instant::now()));
            let reply_active = Arc::clone(&last_active);
            let reply_task = tokio::spawn(async move {
                let mut srv_sid = [0u8; 8];
                rand::rng().fill(&mut srv_sid);
                let srv_subkey = derive_subkey(
                    "shadowsocks 2022 session subkey",
                    &reply_user_psk,
                    &srv_sid,
                    reply_cipher.key_len(),
                );
                let Ok(srv_aead) =
                    AeadCtx::new_default_tag(&reply_cipher.boring_alg(), &srv_subkey)
                else {
                    return;
                };
                let mut pkt_id = 0u64;
                let mut rbuf = vec![0u8; 65535];
                while let Ok((rn, src_addr)) = reply_t.recv_packet(&mut rbuf).await {
                    *reply_active.lock() = Instant::now();
                    let mut sep = [0u8; 16];
                    sep[..8].copy_from_slice(&srv_sid);
                    sep[8..16].copy_from_slice(&pkt_id.to_be_bytes());
                    pkt_id = pkt_id.wrapping_add(1);
                    let resp_nonce: [u8; 12] = sep[4..16].try_into().unwrap();

                    let mut body = Vec::with_capacity(19 + 32 + rn);
                    body.push(HEADER_TYPE_SERVER);
                    body.extend_from_slice(&unix_timestamp().to_be_bytes());
                    body.extend_from_slice(&client_sid);
                    body.extend_from_slice(&0u16.to_be_bytes()); // pad_len = 0
                    encode_socket_addr(src_addr, &mut body);
                    body.extend_from_slice(&rbuf[..rn]);

                    let body_len = body.len();
                    let mut enc_body = Vec::with_capacity(body_len + TAG_LEN);
                    enc_body.extend_from_slice(&body);
                    enc_body.resize(body_len + TAG_LEN, 0);
                    let (pt, tag) = enc_body.split_at_mut(body_len);
                    if srv_aead.seal_in_place(&resp_nonce, pt, tag, b"").is_err() {
                        continue;
                    }
                    if aes_ecb_encrypt(&reply_server_psk, &mut sep).is_err() {
                        continue;
                    }
                    let mut packet = Vec::with_capacity(16 + enc_body.len());
                    packet.extend_from_slice(&sep);
                    packet.extend_from_slice(&enc_body);
                    let _ = reply_sock.send_to(&packet, peer).await;
                }
            });
            let mut map = sessions.lock();
            if map.len() >= UDP_MAX_SESSIONS {
                let now = Instant::now();
                map.retain(|_, v| {
                    let alive =
                        now.saturating_duration_since(*v.last_active.lock()) < UDP_SESSION_IDLE_TTL;
                    if !alive {
                        v.reply_task.abort();
                    }
                    alive
                });
                if map.len() >= UDP_MAX_SESSIONS
                    && let Some(oldest_key) = map
                        .iter()
                        .min_by_key(|(_, v)| *v.last_active.lock())
                        .map(|(k, _)| k.clone())
                    && let Some(evicted) = map.remove(&oldest_key)
                {
                    evicted.reply_task.abort();
                }
            }
            if let Some(old) = map.insert(
                map_key,
                UdpSession {
                    transport: Arc::clone(&t),
                    last_active,
                    reply_task,
                },
            ) {
                old.reply_task.abort();
            }
            t
        };
        let _ = transport.send_packet(payload).await;
    }
}

fn decode_psk(raw: &str, key_len: usize) -> anyhow::Result<Vec<u8>> {
    let psk = base64::engine::general_purpose::STANDARD
        .decode(raw.trim())
        .map_err(|e| anyhow::anyhow!("invalid base64 SS-2022 PSK: {e}"))?;
    if psk.len() != key_len {
        anyhow::bail!(
            "SS-2022 PSK length mismatch: expected {key_len} bytes, got {}",
            psk.len()
        );
    }
    Ok(psk)
}

fn derive_subkey(context: &str, psk: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    let mut mat = Vec::with_capacity(psk.len() + salt.len());
    mat.extend_from_slice(psk);
    mat.extend_from_slice(salt);
    blake3::derive_key(context, &mat)[..key_len].to_vec()
}

fn aes_ecb_encrypt(key: &[u8], block: &mut [u8; 16]) -> io::Result<()> {
    match key.len() {
        16 => {
            let c = aes_gcm::aes::Aes128::new_from_slice(key).map_err(io::Error::other)?;
            c.encrypt_block(block.into());
            Ok(())
        }
        32 => {
            let c = aes_gcm::aes::Aes256::new_from_slice(key).map_err(io::Error::other)?;
            c.encrypt_block(block.into());
            Ok(())
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid AES key length",
        )),
    }
}

fn aes_ecb_decrypt(key: &[u8], block: &mut [u8; 16]) -> io::Result<()> {
    match key.len() {
        16 => {
            let c = aes_gcm::aes::Aes128::new_from_slice(key).map_err(io::Error::other)?;
            c.decrypt_block(block.into());
            Ok(())
        }
        32 => {
            let c = aes_gcm::aes::Aes256::new_from_slice(key).map_err(io::Error::other)?;
            c.decrypt_block(block.into());
            Ok(())
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid AES key length",
        )),
    }
}

fn aead_open(ctx: &AeadCtx, nonce: &mut [u8; NONCE_LEN], ciphertext: &[u8]) -> io::Result<Vec<u8>> {
    if ciphertext.len() < TAG_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SS-2022 ciphertext shorter than tag",
        ));
    }
    let plain_len = ciphertext.len() - TAG_LEN;
    let mut out = ciphertext.to_vec();
    let (ct, tag) = out.split_at_mut(plain_len);
    ctx.open_in_place(nonce, ct, tag, b"")
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "SS-2022 AEAD decrypt failed"))?;
    out.truncate(plain_len);
    increment_nonce(nonce);
    Ok(out)
}

fn aead_seal(ctx: &AeadCtx, nonce: &mut [u8; NONCE_LEN], plaintext: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(plaintext.len() + TAG_LEN);
    out.extend_from_slice(plaintext);
    out.resize(plaintext.len() + TAG_LEN, 0);
    let (pt, tag) = out.split_at_mut(plaintext.len());
    ctx.seal_in_place(nonce, pt, tag, b"")
        .map_err(io::Error::other)?;
    increment_nonce(nonce);
    Ok(out)
}

/// Splits an inbound client stream into independent read/write halves.
/// `TcpStream` uses lock-free `into_split()`, while boxed transports fall back
/// to `tokio::io::split`.
pub(super) trait ClientSplit:
    tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send
{
    type Read: tokio::io::AsyncRead + Unpin + Send;
    type Write: tokio::io::AsyncWrite + Unpin + Send;

    fn split_client(self) -> (Self::Read, Self::Write);
}

impl ClientSplit for TcpStream {
    type Read = tokio::net::tcp::OwnedReadHalf;
    type Write = tokio::net::tcp::OwnedWriteHalf;

    fn split_client(self) -> (Self::Read, Self::Write) {
        self.into_split()
    }
}

impl<'a> ClientSplit for Box<dyn honk_adapter::AsyncReadWrite + 'a> {
    type Read = tokio::io::ReadHalf<Self>;
    type Write = tokio::io::WriteHalf<Self>;

    fn split_client(self) -> (Self::Read, Self::Write) {
        tokio::io::split(self)
    }
}

/// Target reads that fill the payload areas of consecutive chunk slots.
pub(super) trait ChunkSource {
    /// Whether this source can populate more than the first slot in one read.
    const MULTI_SLOT: bool;

    /// Fills `bufs` in order; returns 0 only at EOF.
    fn read_slots(
        &mut self,
        bufs: &mut [io::IoSliceMut<'_>],
    ) -> impl std::future::Future<Output = io::Result<usize>> + Send;
}

impl ChunkSource for tokio::net::tcp::OwnedReadHalf {
    const MULTI_SLOT: bool = true;

    async fn read_slots(&mut self, bufs: &mut [io::IoSliceMut<'_>]) -> io::Result<usize> {
        loop {
            self.readable().await?;
            match self.try_read_vectored(bufs) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                result => return result,
            }
        }
    }
}

impl<T: tokio::io::AsyncRead + Send> ChunkSource for tokio::io::ReadHalf<T> {
    const MULTI_SLOT: bool = false;

    async fn read_slots(&mut self, bufs: &mut [io::IoSliceMut<'_>]) -> io::Result<usize> {
        self.read(&mut bufs[0]).await
    }
}

/// Seals `n` bytes that a [`ChunkSource`] read into the payload areas of the
/// slots in `buf` (each slot holds up to `max_chunk` payload bytes). Every slot
/// but the last is full, so the sealed chunks are contiguous: returns their
/// total wire length from the front of `buf`.
pub(super) fn seal_slots(
    aead: &AeadCtx,
    nonce: &mut [u8; NONCE_LEN],
    buf: &mut [u8],
    mut n: usize,
    max_chunk: usize,
) -> io::Result<usize> {
    let slot_size = CHUNK_HDR + max_chunk + TAG_LEN;
    let mut wire = 0;
    for slot in buf.chunks_mut(slot_size) {
        if n == 0 {
            break;
        }
        let len = n.min(max_chunk);
        slot[..2].copy_from_slice(&(len as u16).to_be_bytes());
        let (l_pt, rest) = slot.split_at_mut(2);
        let (l_tag, body) = rest.split_at_mut(TAG_LEN);
        aead.seal_in_place(nonce, l_pt, l_tag, b"")
            .map_err(io::Error::other)?;
        increment_nonce(nonce);
        let (b_pt, b_tag) = body[..len + TAG_LEN].split_at_mut(len);
        aead.seal_in_place(nonce, b_pt, b_tag, b"")
            .map_err(io::Error::other)?;
        increment_nonce(nonce);
        wire += CHUNK_HDR + len + TAG_LEN;
        n -= len;
    }
    Ok(wire)
}

pub(super) fn increment_nonce(nonce: &mut [u8; NONCE_LEN]) {
    for b in nonce.iter_mut() {
        let (next, carry) = b.overflowing_add(1);
        *b = next;
        if !carry {
            break;
        }
    }
}

fn unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn validate_timestamp(ts: u64) -> io::Result<()> {
    let now = unix_timestamp();
    if now.abs_diff(ts) > MAX_TIME_DIFF_SECS {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("SS-2022 timestamp skew too large (client={ts}, server={now})"),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn aead() -> AeadCtx {
        AeadCtx::new_default_tag(&Algorithm::aes_256_gcm(), &[7u8; 32]).unwrap()
    }

    /// Lays `payload` into consecutive slot payload areas, as `readv` does.
    fn fill_slots(payload: &[u8]) -> Vec<u8> {
        let slots = payload.len().div_ceil(MAX_CHUNK).max(1);
        let mut buf = vec![0u8; slots * CHUNK_SLOT];
        for (slot, part) in buf.chunks_mut(CHUNK_SLOT).zip(payload.chunks(MAX_CHUNK)) {
            slot[CHUNK_HDR..CHUNK_HDR + part.len()].copy_from_slice(part);
        }
        buf
    }

    fn open_wire(mut wire: &mut [u8], nonce: &mut [u8; NONCE_LEN]) -> Vec<u8> {
        let ctx = aead();
        let mut out = Vec::new();
        while !wire.is_empty() {
            let (hdr, rest) = wire.split_at_mut(CHUNK_HDR);
            let (l_ct, l_tag) = hdr.split_at_mut(2);
            ctx.open_in_place(nonce, l_ct, l_tag, b"").unwrap();
            increment_nonce(nonce);
            let len = u16::from_be_bytes([l_ct[0], l_ct[1]]) as usize;
            let (body, rest) = rest.split_at_mut(len + TAG_LEN);
            let (b_ct, b_tag) = body.split_at_mut(len);
            ctx.open_in_place(nonce, b_ct, b_tag, b"").unwrap();
            increment_nonce(nonce);
            out.extend_from_slice(b_ct);
            wire = rest;
        }
        out
    }

    #[test]
    fn seal_slots_emits_contiguous_chunks_at_every_slot_boundary() {
        for n in [
            1,
            MAX_CHUNK - 1,
            MAX_CHUNK,
            MAX_CHUNK + 1,
            2 * MAX_CHUNK,
            3 * MAX_CHUNK + 7,
            4 * MAX_CHUNK,
        ] {
            let payload: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
            let mut buf = fill_slots(&payload);
            let mut seal_nonce = [0u8; NONCE_LEN];
            let wire = seal_slots(&aead(), &mut seal_nonce, &mut buf, n, MAX_CHUNK).unwrap();
            let chunks = n.div_ceil(MAX_CHUNK);
            assert_eq!(wire, n + chunks * (CHUNK_HDR + TAG_LEN), "n={n}");
            let mut open_nonce = [0u8; NONCE_LEN];
            assert_eq!(
                open_wire(&mut buf[..wire], &mut open_nonce),
                payload,
                "n={n}"
            );
            assert_eq!(open_nonce, seal_nonce, "n={n}");
        }
    }

    #[test]
    fn seal_slots_with_nothing_read_emits_nothing() {
        let mut buf = vec![0u8; CHUNK_SLOT];
        let mut nonce = [0u8; NONCE_LEN];
        assert_eq!(
            seal_slots(&aead(), &mut nonce, &mut buf, 0, MAX_CHUNK).unwrap(),
            0
        );
        assert_eq!(nonce, [0u8; NONCE_LEN]);
    }

    #[tokio::test]
    async fn tcp_read_slots_preserves_order_across_partial_reads_and_eof() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, accepted) = tokio::join!(
            TcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        let (mut u_read, _u_write) = accepted.unwrap().0.into_split();
        let mut peer = client.unwrap();
        let payload: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let writer = {
            let payload = payload.clone();
            tokio::spawn(async move {
                for part in payload.chunks(70_001) {
                    peer.write_all(part).await.unwrap();
                    tokio::task::yield_now().await;
                }
                peer.shutdown().await.unwrap();
            })
        };
        let mut got = Vec::new();
        let mut buf = vec![0u8; 4 * CHUNK_SLOT];
        loop {
            let n = {
                let mut bufs: Vec<_> = buf
                    .chunks_mut(CHUNK_SLOT)
                    .map(|slot| io::IoSliceMut::new(&mut slot[CHUNK_HDR..CHUNK_HDR + MAX_CHUNK]))
                    .collect();
                u_read.read_slots(&mut bufs).await.unwrap()
            };
            if n == 0 {
                break;
            }
            assert!(n <= 4 * MAX_CHUNK);
            let mut left = n;
            for slot in buf.chunks(CHUNK_SLOT) {
                let take = left.min(MAX_CHUNK);
                got.extend_from_slice(&slot[CHUNK_HDR..CHUNK_HDR + take]);
                left -= take;
                if left == 0 {
                    break;
                }
            }
        }
        writer.await.unwrap();
        assert_eq!(got, payload);
    }

    #[test]
    fn salt_replay_filter_rejects_duplicates_allows_distinct_and_evicts_expired() {
        let filter = SaltReplayFilter::new(Duration::from_secs(90), 2);
        let t0 = Instant::now();
        let salt_a = [1u8; 16];
        let salt_b = [2u8; 16];
        let salt_c = [3u8; 16];

        assert!(filter.check_and_insert_at(&salt_a, t0));
        assert!(!filter.check_and_insert_at(&salt_a, t0 + Duration::from_secs(10)));
        assert!(filter.check_and_insert_at(&salt_b, t0 + Duration::from_secs(20)));
        assert!(!filter.check_and_insert_at(&salt_b, t0 + Duration::from_secs(30)));

        // Capacity bound (2) evicts the oldest entry (salt_a) when salt_c arrives.
        assert!(filter.check_and_insert_at(&salt_c, t0 + Duration::from_secs(40)));
        assert!(!filter.check_and_insert_at(&salt_b, t0 + Duration::from_secs(41)));
        assert!(!filter.check_and_insert_at(&salt_c, t0 + Duration::from_secs(41)));

        // Once TTL (90s) elapses, previously seen salts are evicted and accepted again.
        let after_ttl = t0 + Duration::from_secs(140);
        assert!(filter.check_and_insert_at(&salt_b, after_ttl));
        assert!(filter.check_and_insert_at(&salt_c, after_ttl));
    }

    #[tokio::test]
    async fn tcp_handle_rejects_replayed_salt_and_allows_distinct_salt() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingRouter {
            open_tcp_calls: AtomicUsize,
        }

        #[async_trait::async_trait]
        impl InboundRouter for CountingRouter {
            async fn open_tcp(
                &self,
                _meta: &InboundMeta,
                _target: &TargetAddr,
            ) -> io::Result<Box<dyn honk_adapter::AsyncReadWrite>> {
                self.open_tcp_calls.fetch_add(1, Ordering::SeqCst);
                Err(io::Error::new(io::ErrorKind::ConnectionRefused, "stub"))
            }

            async fn open_udp(
                &self,
                _meta: &InboundMeta,
                _target: &TargetAddr,
            ) -> io::Result<Arc<dyn honk_adapter::PacketTransport>> {
                Err(io::Error::new(io::ErrorKind::Unsupported, "stub"))
            }
        }

        fn build_client_handshake(psk: &[u8; 16], salt: &[u8; 16]) -> Vec<u8> {
            let subkey = derive_subkey("shadowsocks 2022 session subkey", psk, salt, 16);
            let ctx =
                AeadCtx::new_default_tag(&Ss2022Cipher::Aes128Gcm.boring_alg(), &subkey).unwrap();
            let mut nonce = [0u8; NONCE_LEN];

            let mut var_plain = Vec::new();
            var_plain.extend_from_slice(&[1, 127, 0, 0, 1, 0, 80]); // IPv4 127.0.0.1:80
            var_plain.extend_from_slice(&0u16.to_be_bytes()); // pad_len = 0
            var_plain.extend_from_slice(b"hello");

            let mut fixed_plain = Vec::with_capacity(11);
            fixed_plain.push(HEADER_TYPE_CLIENT);
            fixed_plain.extend_from_slice(&unix_timestamp().to_be_bytes());
            fixed_plain.extend_from_slice(&(var_plain.len() as u16).to_be_bytes());

            let enc_fixed = aead_seal(&ctx, &mut nonce, &fixed_plain).unwrap();
            let enc_var = aead_seal(&ctx, &mut nonce, &var_plain).unwrap();

            let mut wire = Vec::with_capacity(salt.len() + enc_fixed.len() + enc_var.len());
            wire.extend_from_slice(salt);
            wire.extend_from_slice(&enc_fixed);
            wire.extend_from_slice(&enc_var);
            wire
        }

        let psk = [0x42u8; 16];
        let key = Ss2022ServerKey {
            cipher: Ss2022Cipher::Aes128Gcm,
            server_psk: psk.to_vec(),
            users_by_hash: HashMap::new(),
            salt_replay: SaltReplayFilter::new(SALT_REPLAY_TTL, SALT_REPLAY_MAX_ENTRIES),
        };
        let router = Arc::new(CountingRouter {
            open_tcp_calls: AtomicUsize::new(0),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let handshake_a = build_client_handshake(&psk, &[0x11u8; 16]);
        let handshake_b = build_client_handshake(&psk, &[0x22u8; 16]);

        // 1st connection with salt A passes replay filter and reaches router.open_tcp.
        let (mut c1, accepted1) = tokio::join!(TcpStream::connect(addr), listener.accept());
        c1.as_mut().unwrap().write_all(&handshake_a).await.unwrap();
        drop(c1);
        let (s1, p1) = accepted1.unwrap();
        let err1 = handle_tcp(s1, p1, &key, "ss2022-test", false, Arc::clone(&router) as _)
            .await
            .unwrap_err();
        assert_eq!(err1.kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(router.open_tcp_calls.load(Ordering::SeqCst), 1);

        // Replaying the exact same handshake with salt A is rejected immediately.
        let (mut c2, accepted2) = tokio::join!(TcpStream::connect(addr), listener.accept());
        c2.as_mut().unwrap().write_all(&handshake_a).await.unwrap();
        drop(c2);
        let (s2, p2) = accepted2.unwrap();
        let err2 = handle_tcp(s2, p2, &key, "ss2022-test", false, Arc::clone(&router) as _)
            .await
            .unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(router.open_tcp_calls.load(Ordering::SeqCst), 1);

        // Distinct salt B succeeds and reaches router.open_tcp.
        let (mut c3, accepted3) = tokio::join!(TcpStream::connect(addr), listener.accept());
        c3.as_mut().unwrap().write_all(&handshake_b).await.unwrap();
        drop(c3);
        let (s3, p3) = accepted3.unwrap();
        let err3 = handle_tcp(s3, p3, &key, "ss2022-test", false, Arc::clone(&router) as _)
            .await
            .unwrap_err();
        assert_eq!(err3.kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(router.open_tcp_calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn udp_sliding_window_accepts_in_order_out_of_order_and_rejects_dups_and_old() {
        let mut w = PacketReplayWindow::new();

        // Packet 0 accepted once, then rejected on replay.
        assert!(w.check(0));
        w.record(0);
        assert!(!w.check(0));

        // In-order packets accepted.
        for id in 1..=3 {
            assert!(w.check(id));
            w.record(id);
            assert!(!w.check(id));
        }

        // Jump ahead and accept out-of-order packets within window.
        assert!(w.check(50));
        w.record(50);
        for id in [10, 49, 4] {
            assert!(w.check(id));
            w.record(id);
            assert!(!w.check(id));
        }

        // Advance to exact window boundary (1024): packet 0 is too old, unseen 5 is still in window.
        assert!(w.check(UDP_REPLAY_WINDOW_SIZE));
        w.record(UDP_REPLAY_WINDOW_SIZE);
        assert!(!w.check(0));
        assert!(!w.check(UDP_REPLAY_WINDOW_SIZE));
        assert!(w.check(5));
        w.record(5);
        assert!(!w.check(5));

        // Large jump clears old ring words and enforces bounds up to u64::MAX.
        assert!(w.check(u64::MAX));
        w.record(u64::MAX);
        assert!(!w.check(u64::MAX));
        assert!(!w.check(u64::MAX - UDP_REPLAY_WINDOW_SIZE));
        assert!(w.check(u64::MAX - UDP_REPLAY_WINDOW_SIZE + 1));
        w.record(u64::MAX - UDP_REPLAY_WINDOW_SIZE + 1);
        assert!(!w.check(u64::MAX - UDP_REPLAY_WINDOW_SIZE + 1));
    }

    #[test]
    fn udp_replay_tracker_isolates_sessions_and_enforces_cap_and_ttl() {
        let mut tracker = UdpReplayTracker::new(Duration::from_secs(90), 2);
        let t0 = Instant::now();

        // Distinct client_session_ids have independent packet-id windows.
        assert!(tracker.check_and_record_at(100, 0, t0));
        assert!(!tracker.check_existing(100, 0, t0));
        assert!(!tracker.check_and_record_at(100, 0, t0));
        assert!(tracker.check_and_record_at(200, 0, t0 + Duration::from_secs(1)));

        // Hard cap (2) evicts the least-recently-active session (100) when session 300 arrives.
        assert!(tracker.check_and_record_at(300, 0, t0 + Duration::from_secs(2)));
        assert_eq!(tracker.sessions.len(), 2);
        assert!(!tracker.sessions.contains_key(&100));
        assert!(!tracker.check_and_record_at(200, 0, t0 + Duration::from_secs(3)));

        // After TTL elapses, an idle session's window resets cleanly.
        let after_ttl = t0 + Duration::from_secs(100);
        assert!(tracker.check_existing(200, 0, after_ttl));
        assert!(tracker.check_and_record_at(200, 0, after_ttl));
    }
}
