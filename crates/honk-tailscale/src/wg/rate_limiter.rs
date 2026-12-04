//! WireGuard handshake `mac1`/`mac2` anti-DoS rate limiter and `XChaCha20-Poly1305` cookie reply issuer.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use chacha20poly1305::aead::{AeadInOut as _, KeyInit as _};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use parking_lot::Mutex;
use subtle::ConstantTimeEq as _;

use super::noise::{LABEL_COOKIE, LABEL_MAC1, b2s_hash, b2s_keyed_mac_16, b2s_keyed_mac_24};
use super::packet::{
    COOKIE_NONCE_LEN, MSG_COOKIE_REPLY, TAG_LEN, WG_COOKIE_LEN, WgPacketKind, is_handshake_retry,
    parse_packet,
};

const COOKIE_REFRESH: u64 = 128;
const RESET_PERIOD: Duration = Duration::from_secs(1);

struct IpCounts {
    counts: HashMap<IpAddr, u64>,
    last_reset: Instant,
}

pub struct RateLimiter {
    nonce_key: [u8; 32],
    secret_key: [u8; 16],
    start_time: Instant,
    nonce_ctr: AtomicU64,
    mac1_key: [u8; 32],
    cookie_key: Key,
    limit: u64,
    ip_counts: Mutex<IpCounts>,
}

impl RateLimiter {
    pub fn new(public_key: &[u8; 32], limit: u64) -> Self {
        let mut secret_key = [0u8; 16];
        let mut nonce_key = [0u8; 32];
        rand::fill(&mut secret_key);
        rand::fill(&mut nonce_key);
        Self {
            nonce_key,
            secret_key,
            start_time: Instant::now(),
            nonce_ctr: AtomicU64::new(0),
            mac1_key: b2s_hash(&[LABEL_MAC1, public_key]),
            cookie_key: b2s_hash(&[LABEL_COOKIE, public_key]).into(),
            limit,
            ip_counts: Mutex::new(IpCounts {
                counts: HashMap::new(),
                last_reset: Instant::now(),
            }),
        }
    }

    pub fn try_reset_count(&self) {
        let now = Instant::now();
        let mut counts = self.ip_counts.lock();
        if now.duration_since(counts.last_reset) >= RESET_PERIOD {
            counts.counts.clear();
            counts.last_reset = now;
        }
    }

    fn current_cookie(&self, addr: SocketAddr) -> [u8; 16] {
        let mut addr_bytes = [0u8; 18];
        match addr.ip() {
            IpAddr::V4(v4) => addr_bytes[..4].copy_from_slice(&v4.octets()),
            IpAddr::V6(v6) => addr_bytes[..16].copy_from_slice(&v6.octets()),
        }
        addr_bytes[16..18].copy_from_slice(&addr.port().to_be_bytes());
        let counter = Instant::now()
            .saturating_duration_since(self.start_time)
            .as_secs()
            / COOKIE_REFRESH;
        b2s_keyed_mac_16(&self.secret_key, &[&counter.to_le_bytes(), &addr_bytes])
    }

    fn is_under_load(&self, ip: IpAddr) -> bool {
        let mut counts = self.ip_counts.lock();
        let entry = counts.counts.entry(ip).or_insert(0);
        *entry += 1;
        *entry > self.limit
    }

    fn build_cookie_reply(&self, idx: u32, cookie: [u8; 16], mac1: &[u8]) -> Bytes {
        let ctr = self.nonce_ctr.fetch_add(1, Ordering::Relaxed);
        let nonce = b2s_keyed_mac_24(&self.nonce_key, &[&ctr.to_le_bytes()]);

        let mut out = BytesMut::zeroed(WG_COOKIE_LEN);
        out[0] = MSG_COOKIE_REPLY;
        out[4..8].copy_from_slice(&idx.to_le_bytes());
        out[8..8 + COOKIE_NONCE_LEN].copy_from_slice(&nonce);

        let cipher = XChaCha20Poly1305::new(&self.cookie_key);
        let ct_start = 8 + COOKIE_NONCE_LEN;
        out[ct_start..ct_start + 16].copy_from_slice(&cookie);
        let nonce_arr: XNonce = nonce.into();
        let tag = cipher
            .encrypt_inout_detached(&nonce_arr, mac1, (&mut out[ct_start..ct_start + 16]).into())
            .expect("XChaCha20-Poly1305 cookie seal");
        out[ct_start + 16..].copy_from_slice(tag.as_slice());
        out.freeze()
    }

    /// Validate `mac1` (and `mac2` when under load) on incoming WireGuard handshakes.
    /// Returns `Ok(())` if the packet may proceed, `Err(Some(cookie_reply))` if overloaded without
    /// a valid `mac2`, or `Err(None)` if invalid.
    pub fn verify_packet(&self, src_addr: SocketAddr, pkt: &[u8]) -> Result<(), Option<Bytes>> {
        let Some(kind) = parse_packet(pkt) else {
            return Err(None);
        };
        let (sender_idx, mac1, mac2, prefix_end) = match kind {
            WgPacketKind::Init(b) | WgPacketKind::Resp(b) => {
                let smac2 = b.len() - TAG_LEN;
                let smac1 = smac2 - TAG_LEN;
                let idx = u32::from_le_bytes(b[4..8].try_into().map_err(|_| None)?);
                (idx, &b[smac1..smac2], &b[smac2..], smac1)
            }
            WgPacketKind::CookieReply(_) | WgPacketKind::Data(_) => return Ok(()),
        };

        let _retry_hint = is_handshake_retry(pkt);
        let expected_mac1 = b2s_keyed_mac_16(&self.mac1_key, &[&pkt[..prefix_end]]);
        if expected_mac1.ct_eq(mac1).unwrap_u8() != 1 {
            return Err(None);
        }

        if !self.is_under_load(src_addr.ip()) {
            return Ok(());
        }

        let cookie = self.current_cookie(src_addr);
        let expected_mac2 = b2s_keyed_mac_16(&cookie, &[&pkt[..prefix_end + TAG_LEN]]);
        if expected_mac2.ct_eq(mac2).unwrap_u8() == 1 {
            return Ok(());
        }

        Err(Some(self.build_cookie_reply(sender_idx, cookie, mac1)))
    }
}
