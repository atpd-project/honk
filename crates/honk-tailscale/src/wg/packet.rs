//! WireGuard wire packet layouts for classical (`Noise_IKpsk2`) and Tailscale hybrid PQ (`Noise_IKhfs+psk2_25519+MLKEM768`) frames.

/// WireGuard message type codes (low 31 bits of the little-endian 32-bit header word).
pub const MSG_INIT: u8 = 1;
pub const MSG_RESP: u8 = 2;
pub const MSG_COOKIE_REPLY: u8 = 3;
pub const MSG_DATA: u8 = 4;

/// Bit 31 of the little-endian handshake `Type` word (`0x80` in byte 3), set by Tailscale
/// on retried hybrid handshakes so `dispatch_to_peer` mirrors them over DERP.
pub const HANDSHAKE_RETRY_MASK: u32 = 1 << 31;

/// Poly1305 AEAD tag length / BLAKE2s MAC length.
pub const TAG_LEN: usize = 16;
pub const KEY_LEN: usize = 32;
pub const TIMESTAMP_LEN: usize = 12;
pub const COOKIE_NONCE_LEN: usize = 24;

/// ML-KEM-768 encapsulation key and ciphertext wire sizes.
pub const MLKEM768_EK_LEN: usize = 1184;
pub const MLKEM768_CT_LEN: usize = 1088;

/// Standard WireGuard handshake initiation length (`148` bytes).
pub const WG_INIT_LEN: usize = 148;
/// Tailscale hybrid WireGuard initiation length (`148 + 1184 + 16 = 1348` bytes).
pub const WG_HYBRID_INIT_LEN: usize = WG_INIT_LEN + MLKEM768_EK_LEN + TAG_LEN;

/// Standard WireGuard handshake response length (`92` bytes).
pub const WG_RESP_LEN: usize = 92;
/// Tailscale hybrid WireGuard response length (`92 + 1088 + 16 = 1196` bytes).
pub const WG_HYBRID_RESP_LEN: usize = WG_RESP_LEN + MLKEM768_CT_LEN + TAG_LEN;

/// Cookie reply message length (`64` bytes).
pub const WG_COOKIE_LEN: usize = 64;

/// WireGuard transport data header length (`16` bytes) and minimum data packet length (`32` bytes).
pub const WG_DATA_HEADER_LEN: usize = 16;
pub const WG_DATA_MIN_LEN: usize = WG_DATA_HEADER_LEN + TAG_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WgPacketKind<'a> {
    Init(&'a [u8]),
    Resp(&'a [u8]),
    CookieReply(&'a [u8]),
    Data(&'a [u8]),
}

/// Parse the 4-byte little-endian type word, stripping Tailscale's [`HANDSHAKE_RETRY_MASK`] on
/// handshake initiation and response messages while requiring strict zero reserved bytes on
/// cookie reply and data frames.
pub fn parse_packet(buf: &[u8]) -> Option<WgPacketKind<'_>> {
    let type_word = u32::from_le_bytes(buf.get(0..4)?.try_into().ok()?);
    let masked = type_word & !HANDSHAKE_RETRY_MASK;
    match masked {
        1 if matches!(buf.len(), WG_INIT_LEN | WG_HYBRID_INIT_LEN) => Some(WgPacketKind::Init(buf)),
        2 if matches!(buf.len(), WG_RESP_LEN | WG_HYBRID_RESP_LEN) => Some(WgPacketKind::Resp(buf)),
        3 if type_word == 3 && buf.len() == WG_COOKIE_LEN => Some(WgPacketKind::CookieReply(buf)),
        4 if type_word == 4 && buf.len() >= WG_DATA_MIN_LEN => Some(WgPacketKind::Data(buf)),
        _ => None,
    }
}

/// Returns `true` if `buf` is a WireGuard initiation or response carrying Tailscale's
/// retry flag (`HANDSHAKE_RETRY_MASK`).
pub fn is_handshake_retry(buf: &[u8]) -> bool {
    let Ok(bytes): Result<[u8; 4], _> = buf.get(0..4).unwrap_or(&[]).try_into() else {
        return false;
    };
    let word = u32::from_le_bytes(bytes);
    let kind = word & !HANDSHAKE_RETRY_MASK;
    (word & HANDSHAKE_RETRY_MASK) != 0
        && ((kind == u32::from(MSG_INIT) && matches!(buf.len(), WG_INIT_LEN | WG_HYBRID_INIT_LEN))
            || (kind == u32::from(MSG_RESP)
                && matches!(buf.len(), WG_RESP_LEN | WG_HYBRID_RESP_LEN)))
}

/// Encode the 4-byte little-endian `Type` field (setting bit 31 when `is_retry` is true).
#[inline]
pub fn write_type_word(dst: &mut [u8], msg_type: u8, is_retry: bool) {
    let mut word = u32::from(msg_type);
    if is_retry {
        word |= HANDSHAKE_RETRY_MASK;
    }
    dst[0..4].copy_from_slice(&word.to_le_bytes());
}
