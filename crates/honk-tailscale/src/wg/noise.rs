//! Noise_IKpsk2 and Tailscale hybrid Noise_IKhfs+psk2_25519+MLKEM768 handshake state machine.

use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use blake2::digest::Mac as _;
use blake2::digest::consts::{U16, U24};
use blake2::{Blake2s256, Blake2sMac, Digest as _};
use boring::mlkem::{Algorithm, MlKemPrivateKey, MlKemPublicKey};
use bytes::BytesMut;
use chacha20poly1305::aead::{AeadInOut as _, KeyInit as _};
use chacha20poly1305::{ChaCha20Poly1305, Key, XChaCha20Poly1305, XNonce};
use parking_lot::Mutex;
use rand::RngExt as _;
use subtle::ConstantTimeEq as _;
use x25519_dalek::{PublicKey, SharedSecret, StaticSecret};

use super::WireGuardError;
use super::packet::{
    COOKIE_NONCE_LEN, KEY_LEN, MLKEM768_CT_LEN, MLKEM768_EK_LEN, MSG_INIT, MSG_RESP, TAG_LEN,
    TIMESTAMP_LEN, WG_COOKIE_LEN, WG_HYBRID_INIT_LEN, WG_HYBRID_RESP_LEN, WG_INIT_LEN, WG_RESP_LEN,
    WgPacketKind, is_handshake_retry, parse_packet, write_type_word,
};
use super::session::Session;

pub const LABEL_MAC1: &[u8; 8] = b"mac1----";
pub const LABEL_COOKIE: &[u8; 8] = b"cookie--";

const NOISE_CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const HYBRID_NOISE_CONSTRUCTION: &[u8] = b"Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s";
const WG_IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";

#[derive(Clone, Copy)]
struct InitialConstants {
    chain_key: [u8; KEY_LEN],
    hash: [u8; KEY_LEN],
    hybrid_chain_key: [u8; KEY_LEN],
    hybrid_hash: [u8; KEY_LEN],
}

fn initial_constants() -> &'static InitialConstants {
    static CONSTS: OnceLock<InitialConstants> = OnceLock::new();
    CONSTS.get_or_init(|| {
        let chain_key = b2s_hash(&[NOISE_CONSTRUCTION]);
        let hash = b2s_hash(&[&chain_key, WG_IDENTIFIER]);
        let hybrid_chain_key = b2s_hash(&[HYBRID_NOISE_CONSTRUCTION]);
        let hybrid_hash = b2s_hash(&[&hybrid_chain_key, WG_IDENTIFIER]);
        InitialConstants {
            chain_key,
            hash,
            hybrid_chain_key,
            hybrid_hash,
        }
    })
}

#[inline]
pub fn b2s_hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// RFC 2104 HMAC-BLAKE2s-256 (64-byte internal block).
pub fn b2s_hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        k_block[..32].copy_from_slice(&b2s_hash(&[key]));
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Blake2s256::new();
    inner.update(ipad);
    for p in parts {
        inner.update(p);
    }
    let inner_digest = inner.finalize();

    let mut outer = Blake2s256::new();
    outer.update(opad);
    outer.update(inner_digest);
    outer.finalize().into()
}

#[inline]
pub fn b2s_keyed_mac_16(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    let mut mac = Blake2sMac::<U16>::new_from_slice(key).expect("blake2s mac16 key");
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

#[inline]
pub fn b2s_keyed_mac_24(key: &[u8], parts: &[&[u8]]) -> [u8; 24] {
    let mut mac = Blake2sMac::<U24>::new_from_slice(key).expect("blake2s mac24 key");
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

#[inline]
fn kdf1(chain_key: &mut [u8; KEY_LEN], input: &[u8]) {
    let prk = b2s_hmac(chain_key, &[input]);
    *chain_key = b2s_hmac(&prk, &[&[0x01]]);
}

#[inline]
fn kdf2(chain_key: &mut [u8; KEY_LEN], key_out: &mut [u8; KEY_LEN], input: &[u8]) {
    let prk = b2s_hmac(chain_key, &[input]);
    let t1 = b2s_hmac(&prk, &[&[0x01]]);
    let t2 = b2s_hmac(&prk, &[&t1, &[0x02]]);
    *chain_key = t1;
    key_out.copy_from_slice(&t2);
}

#[inline]
fn kdf3(
    chain_key: &mut [u8; KEY_LEN],
    tau_out: &mut [u8; KEY_LEN],
    key_out: &mut [u8; KEY_LEN],
    input: &[u8],
) {
    let prk = b2s_hmac(chain_key, &[input]);
    let t1 = b2s_hmac(&prk, &[&[0x01]]);
    let t2 = b2s_hmac(&prk, &[&t1, &[0x02]]);
    let t3 = b2s_hmac(&prk, &[&t2, &[0x03]]);
    *chain_key = t1;
    tau_out.copy_from_slice(&t2);
    key_out.copy_from_slice(&t3);
}

#[inline]
fn aead_seal_chacha(dst: &mut [u8], key: &[u8; KEY_LEN], counter: u64, plain: &[u8], aad: &[u8]) {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    dst[..plain.len()].copy_from_slice(plain);
    let key: Key = (*key).into();
    let cipher = ChaCha20Poly1305::new(&key);
    let tag = cipher
        .encrypt_inout_detached(&nonce.into(), aad, (&mut dst[..plain.len()]).into())
        .expect("chacha20poly1305 seal");
    dst[plain.len()..].copy_from_slice(tag.as_slice());
}

#[inline]
fn aead_open_chacha(
    dst: &mut [u8],
    key: &[u8; KEY_LEN],
    counter: u64,
    sealed: &[u8],
    aad: &[u8],
) -> Result<(), WireGuardError> {
    if sealed.len() < TAG_LEN || sealed.len() - TAG_LEN != dst.len() {
        return Err(WireGuardError::InvalidAeadTag);
    }
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    let ct_len = dst.len();
    dst.copy_from_slice(&sealed[..ct_len]);
    let tag_arr: [u8; TAG_LEN] = sealed[ct_len..]
        .try_into()
        .map_err(|_| WireGuardError::InvalidAeadTag)?;
    let key: Key = (*key).into();
    let cipher = ChaCha20Poly1305::new(&key);
    cipher
        .decrypt_inout_detached(&nonce.into(), aad, dst.into(), &tag_arr.into())
        .map_err(|_| WireGuardError::InvalidAeadTag)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Tai64N {
    secs: u64,
    nano: u32,
}

impl Tai64N {
    fn zero() -> Self {
        Self { secs: 0, nano: 0 }
    }

    fn parse(bytes: &[u8; TIMESTAMP_LEN]) -> Self {
        let secs = u64::from_be_bytes(bytes[0..8].try_into().unwrap());
        let nano = u32::from_be_bytes(bytes[8..12].try_into().unwrap());
        Self { secs, nano }
    }

    fn after(&self, other: &Self) -> bool {
        (self.secs > other.secs) || (self.secs == other.secs && self.nano > other.nano)
    }
}

struct TimeStamper {
    duration_at_start: Duration,
    instant_at_start: Instant,
}

impl TimeStamper {
    fn new() -> Self {
        Self {
            duration_at_start: SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or(Duration::ZERO),
            instant_at_start: Instant::now(),
        }
    }

    fn stamp(&self) -> [u8; TIMESTAMP_LEN] {
        const TAI64_BASE: u64 = 0x4000_0000_0000_000a;
        let elapsed = Instant::now().saturating_duration_since(self.instant_at_start)
            + self.duration_at_start;
        let mut out = [0u8; TIMESTAMP_LEN];
        out[0..8].copy_from_slice(&(elapsed.as_secs() + TAI64_BASE).to_be_bytes());
        out[8..12].copy_from_slice(&elapsed.subsec_nanos().to_be_bytes());
        out
    }
}

/// Shared collision-free allocator for random 24-bit WireGuard local session indices.
#[derive(Clone, Default)]
pub struct IndexTable {
    used: Arc<Mutex<std::collections::HashSet<u32>>>,
}

impl IndexTable {
    pub fn from_os_rng() -> Self {
        Self::default()
    }

    pub fn new_index(&self) -> u32 {
        let mut guard = self.used.lock();
        let mut rng = rand::rng();
        loop {
            let idx: u32 = rng.random::<u32>() & 0x00ff_ffff;
            if idx != 0 && guard.insert(idx) {
                return idx;
            }
        }
    }

    pub fn release(&self, idx: u32) {
        if idx != 0 {
            self.used.lock().remove(&idx);
        }
    }
}

struct InitSentState {
    local_index: u32,
    hash: [u8; KEY_LEN],
    chain_key: [u8; KEY_LEN],
    ephemeral_private: StaticSecret,
    local_kem: Option<MlKemPrivateKey>,
    time_sent: Instant,
}

fn random_ephemeral_secret() -> StaticSecret {
    let mut bytes = [0u8; KEY_LEN];
    rand::fill(&mut bytes);
    StaticSecret::from(bytes)
}

enum HandshakeState {
    Idle,
    InitSent(InitSentState),
    InitReceived {
        hash: [u8; KEY_LEN],
        chain_key: [u8; KEY_LEN],
        peer_ephemeral_public: PublicKey,
        peer_index: u32,
        peer_kem: Option<MlKemPublicKey>,
        inbound_is_retry: bool,
    },
    Expired,
}

#[derive(Default)]
struct Cookies {
    last_mac1: Option<[u8; TAG_LEN]>,
    index: u32,
    write_cookie: Option<[u8; TAG_LEN]>,
}

struct NoiseParams {
    static_public: PublicKey,
    static_private: StaticSecret,
    peer_static_public: PublicKey,
    static_shared: SharedSecret,
    sending_mac1_key: [u8; KEY_LEN],
    preshared_key: Option<[u8; KEY_LEN]>,
}

impl NoiseParams {
    fn new(
        static_private: StaticSecret,
        static_public: PublicKey,
        peer_static_public: PublicKey,
        preshared_key: Option<[u8; KEY_LEN]>,
    ) -> Self {
        let static_shared = static_private.diffie_hellman(&peer_static_public);
        let sending_mac1_key = b2s_hash(&[LABEL_MAC1, peer_static_public.as_bytes()]);
        Self {
            static_public,
            static_private,
            peer_static_public,
            static_shared,
            sending_mac1_key,
            preshared_key,
        }
    }
}

pub struct Handshake {
    params: NoiseParams,
    index_table: IndexTable,
    hybrid: bool,
    previous: HandshakeState,
    state: HandshakeState,
    cookies: Cookies,
    last_handshake_timestamp: Tai64N,
    stamper: TimeStamper,
}

impl Handshake {
    pub fn new(
        static_private: StaticSecret,
        static_public: PublicKey,
        peer_static_public: PublicKey,
        index_table: IndexTable,
        preshared_key: Option<[u8; KEY_LEN]>,
        hybrid: bool,
    ) -> Self {
        Self {
            params: NoiseParams::new(
                static_private,
                static_public,
                peer_static_public,
                preshared_key,
            ),
            index_table,
            hybrid,
            previous: HandshakeState::Idle,
            state: HandshakeState::Idle,
            cookies: Cookies::default(),
            last_handshake_timestamp: Tai64N::zero(),
            stamper: TimeStamper::new(),
        }
    }

    pub fn set_hybrid(&mut self, hybrid: bool) {
        self.hybrid = hybrid;
    }

    pub fn set_static_private(&mut self, static_private: StaticSecret, static_public: PublicKey) {
        self.params = NoiseParams::new(
            static_private,
            static_public,
            self.params.peer_static_public,
            self.params.preshared_key,
        );
        self.reset();
    }

    pub fn reset(&mut self) {
        self.release_state_indices();
        self.state = HandshakeState::Idle;
        self.previous = HandshakeState::Idle;
        self.last_handshake_timestamp = Tai64N::zero();
    }

    pub fn is_expired(&self) -> bool {
        matches!(self.state, HandshakeState::Expired)
    }

    pub fn set_expired(&mut self) {
        self.release_state_indices();
        self.state = HandshakeState::Expired;
        self.previous = HandshakeState::Expired;
    }

    pub fn is_in_progress(&self) -> bool {
        matches!(
            self.state,
            HandshakeState::InitSent(_) | HandshakeState::InitReceived { .. }
        )
    }

    pub fn timer(&self) -> Option<Instant> {
        match &self.state {
            HandshakeState::InitSent(s) => Some(s.time_sent),
            _ => None,
        }
    }

    pub fn has_cookie(&self) -> bool {
        self.cookies.write_cookie.is_some()
    }

    pub fn clear_cookie(&mut self) {
        self.cookies.write_cookie = None;
    }

    fn release_state_indices(&mut self) {
        if let HandshakeState::InitSent(s) = &self.state {
            self.index_table.release(s.local_index);
        }
        if let HandshakeState::InitSent(s) = &self.previous {
            self.index_table.release(s.local_index);
        }
    }

    fn finalize_macs(&mut self, msg: &mut [u8], local_index: u32) {
        let len = msg.len();
        let smac2 = len - TAG_LEN;
        let smac1 = smac2 - TAG_LEN;

        let mac1 = b2s_keyed_mac_16(&self.params.sending_mac1_key, &[&msg[..smac1]]);
        msg[smac1..smac2].copy_from_slice(&mac1);
        self.cookies.last_mac1 = Some(mac1);
        self.cookies.index = local_index;

        if let Some(cookie) = self.cookies.write_cookie {
            let mac2 = b2s_keyed_mac_16(&cookie, &[&msg[..smac2]]);
            msg[smac2..].copy_from_slice(&mac2);
        } else {
            msg[smac2..].fill(0);
        }
    }

    /// Build a WireGuard initiation frame (`148` B classical or `1348` B hybrid PQ).
    pub fn format_handshake_initiation(&mut self, is_retry: bool) -> bytes::Bytes {
        let consts = initial_constants();
        let hybrid = self.hybrid;
        let (mut chain_key, mut hash, local_kem) = if hybrid {
            let (ek, dk) =
                MlKemPrivateKey::generate(Algorithm::MlKem768).expect("ML-KEM-768 keygen");
            (consts.hybrid_chain_key, consts.hybrid_hash, Some((ek, dk)))
        } else {
            (consts.chain_key, consts.hash, None)
        };

        let ephemeral_private = random_ephemeral_secret();
        let ephemeral_public = PublicKey::from(&ephemeral_private);
        let local_index = self.index_table.new_index();

        hash = b2s_hash(&[&hash, self.params.peer_static_public.as_bytes()]);
        kdf1(&mut chain_key, ephemeral_public.as_bytes());
        hash = b2s_hash(&[&hash, ephemeral_public.as_bytes()]);

        let ss = ephemeral_private.diffie_hellman(&self.params.peer_static_public);
        let mut key = [0u8; KEY_LEN];
        kdf2(&mut chain_key, &mut key, ss.as_bytes());

        let msg_len = if hybrid {
            WG_HYBRID_INIT_LEN
        } else {
            WG_INIT_LEN
        };
        let mut out = BytesMut::zeroed(msg_len);
        write_type_word(&mut out, MSG_INIT, hybrid && is_retry);
        out[4..8].copy_from_slice(&local_index.to_le_bytes());
        out[8..40].copy_from_slice(ephemeral_public.as_bytes());

        let mut off = 40;
        let local_kem_dk = if let Some((ek, dk)) = local_kem {
            let kem_len = MLKEM768_EK_LEN + TAG_LEN;
            aead_seal_chacha(&mut out[off..off + kem_len], &key, 0, ek.as_bytes(), &hash);
            hash = b2s_hash(&[&hash, &out[off..off + kem_len]]);
            off += kem_len;

            aead_seal_chacha(
                &mut out[off..off + KEY_LEN + TAG_LEN],
                &key,
                1,
                self.params.static_public.as_bytes(),
                &hash,
            );
            hash = b2s_hash(&[&hash, &out[off..off + KEY_LEN + TAG_LEN]]);
            off += KEY_LEN + TAG_LEN;
            Some(dk)
        } else {
            aead_seal_chacha(
                &mut out[off..off + KEY_LEN + TAG_LEN],
                &key,
                0,
                self.params.static_public.as_bytes(),
                &hash,
            );
            hash = b2s_hash(&[&hash, &out[off..off + KEY_LEN + TAG_LEN]]);
            off += KEY_LEN + TAG_LEN;
            None
        };

        kdf2(
            &mut chain_key,
            &mut key,
            self.params.static_shared.as_bytes(),
        );
        let ts = self.stamper.stamp();
        aead_seal_chacha(
            &mut out[off..off + TIMESTAMP_LEN + TAG_LEN],
            &key,
            0,
            &ts,
            &hash,
        );
        hash = b2s_hash(&[&hash, &out[off..off + TIMESTAMP_LEN + TAG_LEN]]);

        self.finalize_macs(&mut out, local_index);

        let next_state = HandshakeState::InitSent(InitSentState {
            local_index,
            hash,
            chain_key,
            ephemeral_private,
            local_kem: local_kem_dk,
            time_sent: Instant::now(),
        });
        if let HandshakeState::InitSent(prev) =
            std::mem::replace(&mut self.previous, HandshakeState::Idle)
        {
            self.index_table.release(prev.local_index);
        }
        self.previous = std::mem::replace(&mut self.state, next_state);
        out.freeze()
    }

    /// Consume an incoming WireGuard initiation frame and return `(response_wire, Session)`.
    pub fn receive_handshake_initialization(
        &mut self,
        pkt: &[u8],
    ) -> Result<(bytes::Bytes, Session), WireGuardError> {
        let Some(WgPacketKind::Init(msg)) = parse_packet(pkt) else {
            return Err(WireGuardError::InvalidPacket);
        };
        let has_kem = msg.len() == WG_HYBRID_INIT_LEN;
        if has_kem != self.hybrid {
            return Err(WireGuardError::WrongProtocolVariant);
        }
        let inbound_is_retry = has_kem && is_handshake_retry(msg);

        let peer_index = u32::from_le_bytes(msg[4..8].try_into().unwrap());
        let mut peer_eph_bytes = [0u8; KEY_LEN];
        peer_eph_bytes.copy_from_slice(&msg[8..40]);
        let peer_ephemeral_public = PublicKey::from(peer_eph_bytes);

        let consts = initial_constants();
        let (mut chain_key, mut hash) = if has_kem {
            (consts.hybrid_chain_key, consts.hybrid_hash)
        } else {
            (consts.chain_key, consts.hash)
        };
        hash = b2s_hash(&[&hash, self.params.static_public.as_bytes()]);
        kdf1(&mut chain_key, peer_ephemeral_public.as_bytes());
        hash = b2s_hash(&[&hash, peer_ephemeral_public.as_bytes()]);

        let ephemeral_shared = self
            .params
            .static_private
            .diffie_hellman(&peer_ephemeral_public);
        let mut key = [0u8; KEY_LEN];
        kdf2(&mut chain_key, &mut key, ephemeral_shared.as_bytes());

        let mut off = 40;
        let peer_kem = if has_kem {
            let kem_len = MLKEM768_EK_LEN + TAG_LEN;
            let mut ek_bytes = vec![0u8; MLKEM768_EK_LEN];
            aead_open_chacha(&mut ek_bytes, &key, 0, &msg[off..off + kem_len], &hash)?;
            hash = b2s_hash(&[&hash, &msg[off..off + kem_len]]);
            off += kem_len;
            let ek = MlKemPublicKey::from_slice(Algorithm::MlKem768, &ek_bytes)
                .map_err(|_| WireGuardError::InvalidPacket)?;
            Some(ek)
        } else {
            None
        };

        let mut peer_static = [0u8; KEY_LEN];
        let static_nonce = if has_kem { 1 } else { 0 };
        aead_open_chacha(
            &mut peer_static,
            &key,
            static_nonce,
            &msg[off..off + KEY_LEN + TAG_LEN],
            &hash,
        )?;
        hash = b2s_hash(&[&hash, &msg[off..off + KEY_LEN + TAG_LEN]]);
        off += KEY_LEN + TAG_LEN;

        if peer_static
            .ct_eq(self.params.peer_static_public.as_bytes())
            .unwrap_u8()
            != 1
        {
            return Err(WireGuardError::WrongKey);
        }

        kdf2(
            &mut chain_key,
            &mut key,
            self.params.static_shared.as_bytes(),
        );
        let mut ts_bytes = [0u8; TIMESTAMP_LEN];
        aead_open_chacha(
            &mut ts_bytes,
            &key,
            0,
            &msg[off..off + TIMESTAMP_LEN + TAG_LEN],
            &hash,
        )?;
        hash = b2s_hash(&[&hash, &msg[off..off + TIMESTAMP_LEN + TAG_LEN]]);

        let timestamp = Tai64N::parse(&ts_bytes);
        if !timestamp.after(&self.last_handshake_timestamp) {
            return Err(WireGuardError::WrongTai64nTimestamp);
        }
        self.last_handshake_timestamp = timestamp;
        self.release_state_indices();
        self.previous = HandshakeState::Idle;
        self.state = HandshakeState::InitReceived {
            hash,
            chain_key,
            peer_ephemeral_public,
            peer_index,
            peer_kem,
            inbound_is_retry,
        };

        Ok(self.format_handshake_response())
    }

    fn format_handshake_response(&mut self) -> (bytes::Bytes, Session) {
        let prev = std::mem::replace(&mut self.state, HandshakeState::Idle);
        let HandshakeState::InitReceived {
            mut hash,
            mut chain_key,
            peer_ephemeral_public,
            peer_index,
            peer_kem,
            inbound_is_retry,
        } = prev
        else {
            unreachable!("format_handshake_response called without InitReceived state");
        };

        let local_index = self.index_table.new_index();
        let ephemeral_private = random_ephemeral_secret();
        let ephemeral_public = PublicKey::from(&ephemeral_private);

        hash = b2s_hash(&[&hash, ephemeral_public.as_bytes()]);
        kdf1(&mut chain_key, ephemeral_public.as_bytes());

        let ss_ee = ephemeral_private.diffie_hellman(&peer_ephemeral_public);
        let has_kem = peer_kem.is_some();
        let resp_len = if has_kem {
            WG_HYBRID_RESP_LEN
        } else {
            WG_RESP_LEN
        };
        let mut out = BytesMut::zeroed(resp_len);
        write_type_word(&mut out, MSG_RESP, has_kem && inbound_is_retry);
        out[4..8].copy_from_slice(&local_index.to_le_bytes());
        out[8..12].copy_from_slice(&peer_index.to_le_bytes());
        out[12..44].copy_from_slice(ephemeral_public.as_bytes());

        let mut off = 44;
        let mut key = [0u8; KEY_LEN];
        if let Some(peer_kem) = peer_kem {
            kdf2(&mut chain_key, &mut key, ss_ee.as_bytes());
            let (ct, kem_ss) = peer_kem.encapsulate().expect("ML-KEM-768 encapsulate");
            let ct_len = MLKEM768_CT_LEN + TAG_LEN;
            aead_seal_chacha(&mut out[off..off + ct_len], &key, 0, &ct, &hash);
            hash = b2s_hash(&[&hash, &out[off..off + ct_len]]);
            off += ct_len;
            kdf1(&mut chain_key, &kem_ss);
        } else {
            kdf1(&mut chain_key, ss_ee.as_bytes());
        }

        let ss_es = ephemeral_private.diffie_hellman(&self.params.peer_static_public);
        kdf1(&mut chain_key, ss_es.as_bytes());

        let psk = self.params.preshared_key.unwrap_or([0u8; KEY_LEN]);
        let mut tau = [0u8; KEY_LEN];
        kdf3(&mut chain_key, &mut tau, &mut key, &psk);
        hash = b2s_hash(&[&hash, &tau]);

        aead_seal_chacha(&mut out[off..off + TAG_LEN], &key, 0, &[], &hash);
        self.finalize_macs(&mut out, local_index);

        let (k1, k2) = split_transport_keys(&chain_key);
        let session = Session::new(local_index, peer_index, k1, k2);
        (out.freeze(), session)
    }

    /// Consume an incoming WireGuard response frame and derive the initiator's symmetric session.
    pub fn receive_handshake_response(&mut self, pkt: &[u8]) -> Result<Session, WireGuardError> {
        let Some(WgPacketKind::Resp(msg)) = parse_packet(pkt) else {
            return Err(WireGuardError::InvalidPacket);
        };
        let has_kem = msg.len() == WG_HYBRID_RESP_LEN;
        let peer_index = u32::from_le_bytes(msg[4..8].try_into().unwrap());
        let local_index = u32::from_le_bytes(msg[8..12].try_into().unwrap());

        let matched_state = match (&self.state, &self.previous) {
            (HandshakeState::InitSent(s), _) if s.local_index == local_index => true,
            (_, HandshakeState::InitSent(s)) if s.local_index == local_index => false,
            _ => return Err(WireGuardError::UnexpectedPacket),
        };

        let init = if matched_state {
            match std::mem::replace(&mut self.state, HandshakeState::Idle) {
                HandshakeState::InitSent(s) => s,
                _ => unreachable!(),
            }
        } else {
            match std::mem::replace(&mut self.previous, HandshakeState::Idle) {
                HandshakeState::InitSent(s) => s,
                _ => unreachable!(),
            }
        };

        let expecting_kem = init.local_kem.is_some();
        if has_kem != expecting_kem || has_kem != self.hybrid {
            if matched_state {
                self.state = HandshakeState::InitSent(init);
            } else {
                self.previous = HandshakeState::InitSent(init);
            }
            return Err(WireGuardError::WrongProtocolVariant);
        }

        let mut peer_eph_bytes = [0u8; KEY_LEN];
        peer_eph_bytes.copy_from_slice(&msg[12..44]);
        let peer_ephemeral_public = PublicKey::from(peer_eph_bytes);

        let mut hash = b2s_hash(&[&init.hash, peer_ephemeral_public.as_bytes()]);
        let mut chain_key = init.chain_key;
        kdf1(&mut chain_key, peer_ephemeral_public.as_bytes());

        let ss_ee = init
            .ephemeral_private
            .diffie_hellman(&peer_ephemeral_public);
        let mut off = 44;
        let mut key = [0u8; KEY_LEN];
        if has_kem {
            let Some(local_kem) = &init.local_kem else {
                return Err(WireGuardError::WrongProtocolVariant);
            };
            kdf2(&mut chain_key, &mut key, ss_ee.as_bytes());
            let ct_len = MLKEM768_CT_LEN + TAG_LEN;
            let mut ct_bytes = vec![0u8; MLKEM768_CT_LEN];
            if aead_open_chacha(&mut ct_bytes, &key, 0, &msg[off..off + ct_len], &hash).is_err() {
                self.restore_failed_init(matched_state, init);
                return Err(WireGuardError::InvalidAeadTag);
            }
            hash = b2s_hash(&[&hash, &msg[off..off + ct_len]]);
            off += ct_len;
            let Ok(kem_ss) = local_kem.decapsulate(&ct_bytes) else {
                self.restore_failed_init(matched_state, init);
                return Err(WireGuardError::InvalidPacket);
            };
            kdf1(&mut chain_key, &kem_ss);
        } else {
            kdf1(&mut chain_key, ss_ee.as_bytes());
        }

        let ss_se = self
            .params
            .static_private
            .diffie_hellman(&peer_ephemeral_public);
        kdf1(&mut chain_key, ss_se.as_bytes());

        let psk = self.params.preshared_key.unwrap_or([0u8; KEY_LEN]);
        let mut tau = [0u8; KEY_LEN];
        kdf3(&mut chain_key, &mut tau, &mut key, &psk);
        hash = b2s_hash(&[&hash, &tau]);

        if aead_open_chacha(&mut [], &key, 0, &msg[off..off + TAG_LEN], &hash).is_err() {
            self.restore_failed_init(matched_state, init);
            return Err(WireGuardError::InvalidAeadTag);
        }

        // Release the other in-flight initiation slot if present.
        self.release_state_indices();
        self.state = HandshakeState::Idle;
        self.previous = HandshakeState::Idle;

        let (k1, k2) = split_transport_keys(&chain_key);
        Ok(Session::new(init.local_index, peer_index, k2, k1))
    }

    fn restore_failed_init(&mut self, matched_state: bool, init: InitSentState) {
        if matched_state {
            self.state = HandshakeState::InitSent(init);
        } else {
            self.previous = HandshakeState::InitSent(init);
        }
    }

    /// Consume a WireGuard cookie reply and store the decrypted cookie for future `mac2` tags.
    pub fn receive_cookie_reply(&mut self, pkt: &[u8]) -> Result<(), WireGuardError> {
        if pkt.len() != WG_COOKIE_LEN {
            return Err(WireGuardError::InvalidPacket);
        }
        let receiver_idx = u32::from_le_bytes(pkt[4..8].try_into().unwrap());
        let Some(last_mac1) = self.cookies.last_mac1 else {
            return Err(WireGuardError::UnexpectedPacket);
        };
        if receiver_idx != self.cookies.index {
            return Err(WireGuardError::UnexpectedPacket);
        }

        let cookie_key: Key =
            b2s_hash(&[LABEL_COOKIE, self.params.peer_static_public.as_bytes()]).into();
        let cipher = XChaCha20Poly1305::new(&cookie_key);
        let nonce_arr: [u8; COOKIE_NONCE_LEN] = pkt[8..8 + COOKIE_NONCE_LEN]
            .try_into()
            .map_err(|_| WireGuardError::InvalidPacket)?;
        let nonce: XNonce = nonce_arr.into();
        let ct_start = 8 + COOKIE_NONCE_LEN;
        let mut cookie = [0u8; TAG_LEN];
        cookie.copy_from_slice(&pkt[ct_start..ct_start + TAG_LEN]);
        let tag_arr: [u8; TAG_LEN] = pkt[ct_start + TAG_LEN..]
            .try_into()
            .map_err(|_| WireGuardError::InvalidPacket)?;
        cipher
            .decrypt_inout_detached(
                &nonce,
                &last_mac1,
                (&mut cookie[..]).into(),
                &tag_arr.into(),
            )
            .map_err(|_| WireGuardError::InvalidAeadTag)?;

        self.cookies.write_cookie = Some(cookie);
        Ok(())
    }
}

#[inline]
fn split_transport_keys(chain_key: &[u8; KEY_LEN]) -> ([u8; KEY_LEN], [u8; KEY_LEN]) {
    let prk = b2s_hmac(chain_key, &[&[]]);
    let t1 = b2s_hmac(&prk, &[&[0x01]]);
    let t2 = b2s_hmac(&prk, &[&t1, &[0x02]]);
    (t1, t2)
}
