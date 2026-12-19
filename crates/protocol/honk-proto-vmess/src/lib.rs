//! Pure VMess AEAD protocol codec (alterId = 0): KDF, AuthID, request/response
//! headers, SHAKE128/AEAD chunk length coders, and AEAD/plain body chunk framing.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use honk_transport::addr::{self, SocksAddr};
use honk_transport::error::NodeFailure;
use md5::{Digest, Md5};
use rand::{Rng as _, RngExt as _};
use sha2::Sha256;
use std::io;
use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt};

/// VMess protocol version byte.
pub const VMESS_VERSION: u8 = 0x01;
/// Request options: ChunkStream | ChunkMasking — what Xray's outbound sets
/// for chunk-framed VMess streams (`proxy/vmess/outbound/outbound.go`).
pub const REQUEST_OPTION: u8 = 0x01 | 0x04;
pub const REQUEST_OPTION_GLOBAL_PADDING: u8 = 0x08;
pub const REQUEST_OPTION_AUTHENTICATED_LENGTH: u8 = 0x10;
/// Raw unchunked stream (`zero` security).
pub const REQUEST_OPTION_NONE: u8 = 0x00;
pub const AUTH_LEN_KDF_SALT: &[u8] = b"auth_len";
pub const MAX_GLOBAL_PADDING: u16 = 64;
/// Security nibbles (`SecurityType_*`).
pub const SECURITY_AES128_GCM: u8 = 0x03;
pub const SECURITY_CHACHA20_POLY1305: u8 = 0x04;
pub const SECURITY_NONE: u8 = 0x05;

/// Request commands (`CMD_TCP` / `CMD_UDP` / `CMD_MUX`).
pub const CMD_TCP: u8 = 0x01;
pub const CMD_UDP: u8 = 0x02;
pub const CMD_MUX: u8 = 0x03;

/// Suffix for cmd_key derivation (`vmess.Account.ID.CmdKey`).
pub const CMD_KEY_SUFFIX: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
/// Seed of the chained KDF (`aead/kdf.go` KDFSaltConstVMessAEADKDF).
pub const KDF_SALT_SEED: &[u8] = b"VMess AEAD KDF";
pub const KDF_SALT_AUTH_ID: &[u8] = b"AES Auth ID Encryption";
pub const KDF_SALT_HEADER_LEN_KEY: &[u8] = b"VMess Header AEAD Key_Length";
pub const KDF_SALT_HEADER_LEN_IV: &[u8] = b"VMess Header AEAD Nonce_Length";
pub const KDF_SALT_HEADER_KEY: &[u8] = b"VMess Header AEAD Key";
pub const KDF_SALT_HEADER_IV: &[u8] = b"VMess Header AEAD Nonce";
pub const KDF_SALT_RESP_LEN_KEY: &[u8] = b"AEAD Resp Header Len Key";
pub const KDF_SALT_RESP_LEN_IV: &[u8] = b"AEAD Resp Header Len IV";
pub const KDF_SALT_RESP_KEY: &[u8] = b"AEAD Resp Header Key";
pub const KDF_SALT_RESP_IV: &[u8] = b"AEAD Resp Header IV";
/// AES-GCM tag length in bytes.
pub const GCM_TAG_LEN: usize = 16;
/// Maximum plaintext per body chunk (Xray `buf.Size` - tag - size field,
/// no global padding).
pub const CHUNK_MAX_LEN: usize = 16384 - GCM_TAG_LEN - 2;

#[cfg(target_arch = "x86_64")]
fn aes_gcm_hardware_available() -> bool {
    std::is_x86_feature_detected!("aes")
        && std::is_x86_feature_detected!("pclmulqdq")
        && std::is_x86_feature_detected!("sse4.1")
        && std::is_x86_feature_detected!("ssse3")
}

#[cfg(target_arch = "aarch64")]
fn aes_gcm_hardware_available() -> bool {
    std::arch::is_aarch64_feature_detected!("aes")
        && std::arch::is_aarch64_feature_detected!("pmull")
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn aes_gcm_hardware_available() -> bool {
    false
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmessSecurity {
    Aes128Gcm,
    ChaCha20Poly1305,
    None,
    Zero,
}

impl VmessSecurity {
    pub fn resolve(encryption: Option<&str>) -> anyhow::Result<Self> {
        let value = encryption.map(str::trim).filter(|v| !v.is_empty());
        match value {
            None => Ok(Self::auto()),
            Some(v) if v.eq_ignore_ascii_case("auto") => Ok(Self::auto()),
            Some(v) if v.eq_ignore_ascii_case("aes-128-gcm") => Ok(Self::Aes128Gcm),
            Some(v)
                if v.eq_ignore_ascii_case("chacha20-poly1305")
                    || v.eq_ignore_ascii_case("chacha20-ietf-poly1305") =>
            {
                Ok(Self::ChaCha20Poly1305)
            }
            Some(v) if v.eq_ignore_ascii_case("none") => Ok(Self::None),
            Some(v) if v.eq_ignore_ascii_case("zero") => Ok(Self::Zero),
            Some(v) => anyhow::bail!("unsupported VMess cipher: {v}"),
        }
    }

    pub fn auto() -> Self {
        if aes_gcm_hardware_available() {
            Self::Aes128Gcm
        } else {
            Self::ChaCha20Poly1305
        }
    }

    pub fn request_option(self, global_padding: bool, authenticated_length: bool) -> u8 {
        match self {
            Self::Zero => REQUEST_OPTION_NONE,
            Self::None => REQUEST_OPTION,
            Self::Aes128Gcm | Self::ChaCha20Poly1305 => {
                let mut opt = REQUEST_OPTION;
                if global_padding {
                    opt |= REQUEST_OPTION_GLOBAL_PADDING;
                }
                if authenticated_length {
                    opt |= REQUEST_OPTION_AUTHENTICATED_LENGTH;
                }
                opt
            }
        }
    }

    pub fn supports_aead_chunk_options(self) -> bool {
        matches!(self, Self::Aes128Gcm | Self::ChaCha20Poly1305)
    }

    pub fn wire_byte(self) -> u8 {
        match self {
            Self::Aes128Gcm => SECURITY_AES128_GCM,
            Self::ChaCha20Poly1305 => SECURITY_CHACHA20_POLY1305,
            Self::None | Self::Zero => SECURITY_NONE,
        }
    }

    /// Native `CMD_UDP=2` relies on chunk boundaries per datagram, so `zero`
    /// degrades to chunked `none`.
    pub fn packet_security(self) -> Self {
        match self {
            Self::Zero => Self::None,
            other => other,
        }
    }
}

pub fn chacha20_key(key16: &[u8; 16]) -> [u8; 32] {
    let first: [u8; 16] = Md5::digest(key16).into();
    let second: [u8; 16] = Md5::digest(first).into();
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&first);
    out[16..].copy_from_slice(&second);
    out
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    use hmac::Mac;
    let mut mac = <hmac::Hmac<Sha256>>::new_from_slice(key).expect("HMAC key length is free");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

/// HMAC block pads for a key that fits the 64-byte block (every KDF path
/// element does, so the >64-byte pre-hash branch never applies).
fn hmac_pads(key: &[u8]) -> ([u8; 64], [u8; 64]) {
    debug_assert!(key.len() <= 64);
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for (i, &b) in key.iter().enumerate() {
        ipad[i] ^= b;
        opad[i] ^= b;
    }
    (ipad, opad)
}

/// The chained hash of `aead/kdf.go`: `chain[0]` is the innermost HMAC key
/// (the salt seed); each further element wraps the previous hash as an HMAC
/// whose "hash function" is the previous level — `H_k(m) = H_{k-1}(opad_k
/// || H_{k-1}(ipad_k || m))`. Verified byte-identical to both Xray-core's
/// `KDF` and sing-vmess's `KDF` against their Go sources.
fn chain_hash(chain: &[&[u8]], msg: &[u8]) -> [u8; 32] {
    if let &[seed] = chain {
        return hmac_sha256(seed, msg);
    }
    let (rest, last) = chain.split_at(chain.len() - 1);
    let (ipad, opad) = hmac_pads(last[0]);
    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let inner = chain_hash(rest, &inner);
    let mut outer = Vec::with_capacity(64 + 32);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner);
    chain_hash(rest, &outer)
}

pub fn kdf(key: &[u8], salt: &[u8], extra: &[&[u8]]) -> [u8; 32] {
    let mut chain: Vec<&[u8]> = Vec::with_capacity(2 + extra.len());
    chain.push(KDF_SALT_SEED);
    chain.push(salt);
    chain.extend_from_slice(extra);
    chain_hash(&chain, key)
}

pub fn kdf16(key: &[u8], salt: &[u8], extra: &[&[u8]]) -> [u8; 16] {
    kdf(key, salt, extra)[..16]
        .try_into()
        .expect("slice length")
}

pub fn kdf12(key: &[u8], salt: &[u8], extra: &[&[u8]]) -> [u8; 12] {
    kdf(key, salt, extra)[..12]
        .try_into()
        .expect("slice length")
}

/// CRC-32 IEEE (gzip polynomial), used by the auth ID
/// (`crc32.ChecksumIEEE` in `aead/authid.go`).
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// FNV-1a 32 (`hash/fnv` in `EncodeRequestHeader`; Go's `Sum` appends
/// big-endian).
pub fn fnv1a32(data: &[u8]) -> u32 {
    let mut h = 0x811C_9DC5u32;
    for &b in data {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmessChunkOptions {
    pub global_padding: bool,
    pub authenticated_length: bool,
}

/// Per-connection session material (`encoding.NewClientSession`).
#[derive(Clone)]
pub struct Session {
    pub req_key: [u8; 16],
    pub req_iv: [u8; 16],
    pub resp_key: [u8; 16],
    pub resp_iv: [u8; 16],
    pub resp_header: u8,
    pub security: VmessSecurity,
    pub ambiguous_header_io: bool,
    pub global_padding: bool,
    pub authenticated_length: bool,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("req_key", &"[REDACTED]")
            .field("req_iv", &"[REDACTED]")
            .field("resp_key", &"[REDACTED]")
            .field("resp_iv", &"[REDACTED]")
            .field("resp_header", &self.resp_header)
            .field("security", &self.security)
            .field("ambiguous_header_io", &self.ambiguous_header_io)
            .field("global_padding", &self.global_padding)
            .field("authenticated_length", &self.authenticated_length)
            .finish()
    }
}

impl Session {
    pub fn with_options(
        security: VmessSecurity,
        ambiguous_header_io: bool,
        options: VmessChunkOptions,
    ) -> Self {
        let mut rng = rand::rng();
        let mut req_key = [0u8; 16];
        let mut req_iv = [0u8; 16];
        rng.fill_bytes(&mut req_key);
        rng.fill_bytes(&mut req_iv);
        // Response body keys derive from the request keys
        // (encoding/client.go NewClientSession).
        let resp_key: [u8; 16] = Sha256::digest(req_key)[..16]
            .try_into()
            .expect("sha256 > 16");
        let resp_iv: [u8; 16] = Sha256::digest(req_iv)[..16]
            .try_into()
            .expect("sha256 > 16");
        let enabled = security.supports_aead_chunk_options();
        Self {
            req_key,
            req_iv,
            resp_key,
            resp_iv,
            resp_header: rng.random(),
            security,
            ambiguous_header_io,
            global_padding: enabled && options.global_padding,
            authenticated_length: enabled && options.authenticated_length,
        }
    }
}

/// Derive the command key: `MD5(uuid || CMD_KEY_SUFFIX)`.
pub fn derive_cmd_key(uuid: &[u8]) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(uuid);
    h.update(CMD_KEY_SUFFIX);
    h.finalize().into()
}

/// `CreateAuthID`: AES-128 single-block encryption of
/// `ts(8 BE) | rand(4) | crc32(ts|rand)(4 BE)` under the auth-ID key.
pub fn create_auth_id(cmd_key: &[u8; 16], ts: u64, rand4: [u8; 4]) -> [u8; 16] {
    use aes_gcm::aes::cipher::BlockCipherEncrypt;
    let mut block = [0u8; 16];
    block[..8].copy_from_slice(&ts.to_be_bytes());
    block[8..12].copy_from_slice(&rand4);
    let crc = crc32_ieee(&block[..12]);
    block[12..].copy_from_slice(&crc.to_be_bytes());
    let key = kdf16(cmd_key, KDF_SALT_AUTH_ID, &[]);
    let cipher = aes_gcm::aes::Aes128::new_from_slice(&key).expect("key length");
    cipher.encrypt_block((&mut block).into());
    block
}

/// Header plaintext per `EncodeRequestHeader` (fnv checksum included).
#[cfg(any(test, feature = "test-util"))]
pub fn build_header_plain(
    session: &Session,
    padding_len: u8,
    padding: &[u8],
    target: SocketAddr,
    target_domain: Option<&str>,
) -> anyhow::Result<Vec<u8>> {
    build_header_plain_with_cmd(
        session,
        CMD_TCP,
        padding_len,
        padding,
        Some(target),
        target_domain,
    )
}

pub fn build_header_plain_with_cmd(
    session: &Session,
    command: u8,
    padding_len: u8,
    padding: &[u8],
    target: Option<SocketAddr>,
    target_domain: Option<&str>,
) -> anyhow::Result<Vec<u8>> {
    debug_assert_eq!(padding_len as usize, padding.len());
    let addr_len = match (command, target) {
        (CMD_MUX, _) => 0,
        (_, Some(target)) => {
            let addr = SocksAddr::new(target, target_domain)?;
            addr.encoded_len()
        }
        (_, None) => anyhow::bail!("VMess request command {command} requires target"),
    };
    let mut plain = Vec::with_capacity(41 + addr_len + padding.len() + 4);
    plain.push(VMESS_VERSION);
    plain.extend_from_slice(&session.req_iv);
    plain.extend_from_slice(&session.req_key);
    plain.push(session.resp_header);
    plain.push(
        session
            .security
            .request_option(session.global_padding, session.authenticated_length),
    );
    plain.push((padding_len << 4) | session.security.wire_byte());
    plain.push(0);
    plain.push(command);
    if command != CMD_MUX
        && let Some(target) = target
    {
        let addr = SocksAddr::new(target, target_domain)?;
        plain.extend_from_slice(&target.port().to_be_bytes());
        // V2Ray writes port first, then ATYP + address
        // (protocol.AddressSerializer with PortThenAddress).
        match &addr {
            SocksAddr::V4(v4) => {
                plain.push(addr::ATYP_VMESS.ipv4);
                plain.extend_from_slice(&v4.ip().octets());
            }
            SocksAddr::V6(v6) => {
                plain.push(addr::ATYP_VMESS.ipv6);
                plain.extend_from_slice(&v6.ip().octets());
            }
            SocksAddr::Domain(domain, _) => {
                plain.push(addr::ATYP_VMESS.domain);
                plain.push(domain.len() as u8);
                plain.extend_from_slice(domain.as_bytes());
            }
        }
    }
    plain.extend_from_slice(padding);
    plain.extend_from_slice(&fnv1a32(&plain).to_be_bytes());
    Ok(plain)
}

/// `SealVMessAEADHeader`: auth_id | enc_len | conn_nonce | enc_header,
/// both AEAD blocks authenticated with auth_id as AAD.
pub fn seal_request_header(
    cmd_key: &[u8; 16],
    auth_id: &[u8; 16],
    conn_nonce: &[u8; 8],
    plain: &[u8],
) -> Vec<u8> {
    let extra: [&[u8]; 2] = [auth_id, conn_nonce];
    let len_key = kdf16(cmd_key, KDF_SALT_HEADER_LEN_KEY, &extra);
    let len_nonce = kdf12(cmd_key, KDF_SALT_HEADER_LEN_IV, &extra);
    let hdr_key = kdf16(cmd_key, KDF_SALT_HEADER_KEY, &extra);
    let hdr_nonce = kdf12(cmd_key, KDF_SALT_HEADER_IV, &extra);

    let mut out = Vec::with_capacity(16 + 18 + 8 + plain.len() + GCM_TAG_LEN);
    out.extend_from_slice(auth_id);
    out.extend_from_slice(&seal_aad(
        &len_key,
        &len_nonce,
        &(plain.len() as u16).to_be_bytes(),
        auth_id,
    ));
    out.extend_from_slice(conn_nonce);
    out.extend_from_slice(&seal_aad(&hdr_key, &hdr_nonce, plain, auth_id));
    out
}

pub fn seal_aad(key: &[u8; 16], nonce: &[u8; 12], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let cipher = aes_gcm::Aes128Gcm::new_from_slice(key).expect("valid key length");
    cipher
        .encrypt(
            <&aes_gcm::aead::Nonce<aes_gcm::Aes128Gcm>>::try_from(nonce.as_slice())
                .expect("nonce size"),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("seal")
}

pub fn open(
    key: &[u8; 16],
    nonce: &[u8; 12],
    ciphertext: &[u8],
) -> Result<Vec<u8>, aes_gcm::aead::Error> {
    let cipher = aes_gcm::Aes128Gcm::new_from_slice(key).expect("valid key length");
    cipher.decrypt(
        <&aes_gcm::aead::Nonce<aes_gcm::Aes128Gcm>>::try_from(nonce.as_slice())
            .expect("nonce size"),
        ciphertext,
    )
}

#[cfg(any(test, feature = "test-util"))]
pub fn open_aad(
    key: &[u8; 16],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, aes_gcm::aead::Error> {
    let cipher = aes_gcm::Aes128Gcm::new_from_slice(key).expect("valid key length");
    cipher.decrypt(
        <&aes_gcm::aead::Nonce<aes_gcm::Aes128Gcm>>::try_from(nonce.as_slice())
            .expect("nonce size"),
        Payload {
            msg: ciphertext,
            aad,
        },
    )
}

pub fn request_header_with_options(
    uuid_bytes: &[u8],
    target: SocketAddr,
    target_domain: Option<&str>,
    security: VmessSecurity,
    ambiguous_header_io: bool,
    options: VmessChunkOptions,
) -> anyhow::Result<(Vec<u8>, Session)> {
    request_header_with_cmd_options(
        uuid_bytes,
        CMD_TCP,
        Some(target),
        target_domain,
        security,
        ambiguous_header_io,
        options,
    )
}

pub fn request_header_with_cmd_options(
    uuid_bytes: &[u8],
    command: u8,
    target: Option<SocketAddr>,
    target_domain: Option<&str>,
    security: VmessSecurity,
    ambiguous_header_io: bool,
    options: VmessChunkOptions,
) -> anyhow::Result<(Vec<u8>, Session)> {
    let cmd_key = derive_cmd_key(uuid_bytes);
    let session = Session::with_options(security, ambiguous_header_io, options);

    let mut rng = rand::rng();
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let auth_id = create_auth_id(&cmd_key, ts, rng.random());
    let conn_nonce: [u8; 8] = rng.random();
    // dice.Roll(16): 0..=15 — the length lives in the high nibble.
    let padding_len: u8 = rng.random_range(0..16);
    let mut padding = vec![0u8; padding_len as usize];
    rng.fill_bytes(&mut padding);

    let plain = build_header_plain_with_cmd(
        &session,
        command,
        padding_len,
        &padding,
        target,
        target_domain,
    )?;
    let header_wire = seal_request_header(&cmd_key, &auth_id, &conn_nonce, &plain);
    Ok((header_wire, session))
}

/// `ShakeSizeParser` (encoding/auth.go): a SHAKE128 stream over the body IV
/// yielding the 2-byte XOR mask for each chunk's length field, in order.
struct ShakeSizeParser(shake::ShakeReader<168>);

impl ShakeSizeParser {
    fn new(iv: &[u8; 16]) -> Self {
        use sha3::digest::{ExtendableOutput, Update};
        let mut h = shake::Shake128::default();
        h.update(iv);
        Self(h.finalize_xof())
    }

    fn next_mask(&mut self) -> [u8; 2] {
        use sha3::digest::XofReader;
        let mut mask = [0u8; 2];
        self.0.read(&mut mask);
        mask
    }

    fn next_padding(&mut self) -> usize {
        usize::from(u16::from_be_bytes(self.next_mask()) % MAX_GLOBAL_PADDING)
    }
}

enum ChunkSizeCoder {
    Mask {
        shake: ShakeSizeParser,
        global_padding: bool,
    },
    AuthLen {
        ctx: boring::aead::AeadCtx,
        iv: [u8; 16],
        next: Option<u16>,
        padding_shake: Option<ShakeSizeParser>,
    },
}

impl ChunkSizeCoder {
    fn len_field_size(&self) -> usize {
        match self {
            Self::Mask { .. } => 2,
            Self::AuthLen { .. } => 2 + GCM_TAG_LEN,
        }
    }

    fn next_padding(&mut self) -> usize {
        match self {
            Self::Mask {
                shake,
                global_padding: true,
            } => shake.next_padding(),
            Self::Mask {
                global_padding: false,
                ..
            } => 0,
            Self::AuthLen {
                padding_shake: Some(shake),
                ..
            } => shake.next_padding(),
            Self::AuthLen {
                padding_shake: None,
                ..
            } => 0,
        }
    }

    fn encode_chunk_len(
        &mut self,
        payload_and_tag_len: usize,
        out: &mut Vec<u8>,
    ) -> io::Result<usize> {
        let padding_len = self.next_padding();
        match self {
            Self::Mask { shake, .. } => {
                let total = u16::try_from(payload_and_tag_len + padding_len).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "VMess chunk length overflow")
                })?;
                let mask = shake.next_mask();
                let [a, b] = total.to_be_bytes();
                out.extend_from_slice(&[a ^ mask[0], b ^ mask[1]]);
                Ok(padding_len)
            }
            Self::AuthLen { ctx, iv, next, .. } => {
                let count = next.ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "VMess authenticated length nonce budget exhausted",
                    )
                })?;
                *next = count.checked_add(1);
                let data_len = payload_and_tag_len
                    .checked_add(padding_len)
                    .and_then(|n| n.checked_sub(GCM_TAG_LEN))
                    .and_then(|n| u16::try_from(n).ok())
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "VMess chunk length overflow")
                    })?;
                let nonce = chunk_nonce(iv, count);
                let start = out.len();
                out.resize(start + 2 + GCM_TAG_LEN, 0);
                out[start..start + 2].copy_from_slice(&data_len.to_be_bytes());
                let (body, tag) = out[start..].split_at_mut(2);
                ctx.seal_in_place(&nonce, body, tag, b"")
                    .map_err(io::Error::other)?;
                Ok(padding_len)
            }
        }
    }

    fn decode_chunk_len(&mut self, encoded: &[u8]) -> io::Result<(usize, usize)> {
        match self {
            Self::Mask {
                shake,
                global_padding,
            } => {
                if encoded.len() != 2 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid VMess length slice",
                    ));
                }
                let padding_len = if *global_padding {
                    shake.next_padding()
                } else {
                    0
                };
                let mask = shake.next_mask();
                let raw_len = usize::from(u16::from_be_bytes([
                    encoded[0] ^ mask[0],
                    encoded[1] ^ mask[1],
                ]));
                let data_len = raw_len.checked_sub(padding_len).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("bad VMess length chunk: length={raw_len}, padding={padding_len}"),
                    )
                })?;
                Ok((data_len, padding_len))
            }
            Self::AuthLen {
                ctx,
                iv,
                next,
                padding_shake,
            } => {
                if encoded.len() != 2 + GCM_TAG_LEN {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid VMess AEAD length slice",
                    ));
                }
                let count = next.ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "VMess authenticated length nonce budget exhausted",
                    )
                })?;
                *next = count.checked_add(1);
                let nonce = chunk_nonce(iv, count);
                let mut buf = [0u8; 2 + GCM_TAG_LEN];
                buf.copy_from_slice(encoded);
                let (body, tag) = buf.split_at_mut(2);
                ctx.open_in_place(&nonce, body, tag, b"").map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        NodeFailure(
                            anyhow::anyhow!("VMess chunk length decrypt failed: {e}")
                                .context("VMess response body"),
                        ),
                    )
                })?;
                let raw_len = usize::from(u16::from_be_bytes([body[0], body[1]])) + GCM_TAG_LEN;
                let padding_len = padding_shake
                    .as_mut()
                    .map_or(0, ShakeSizeParser::next_padding);
                let data_len = raw_len.checked_sub(padding_len).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "bad VMess AEAD length chunk: length={raw_len}, padding={padding_len}"
                        ),
                    )
                })?;
                Ok((data_len, padding_len))
            }
        }
    }
}

/// `GenerateChunkNonce`: the 12-byte nonce is the body IV's first 12 bytes
/// with the first two replaced by the big-endian chunk counter.
pub fn chunk_nonce(iv: &[u8; 16], count: u16) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..2].copy_from_slice(&count.to_be_bytes());
    nonce[2..].copy_from_slice(&iv[2..12]);
    nonce
}

enum BodyCipher {
    Encrypted {
        ctx: boring::aead::AeadCtx,
        iv: [u8; 16],
        next: Option<u16>,
    },
    Plain,
}

/// Per-direction body chunk coder: SHAKE128 length masking or AEAD authenticated
/// length + optional global padding + AEAD payload (or unauthenticated `none`
/// chunks). `zero` bypasses chunk framing entirely.
pub struct BodyChunks {
    cipher: BodyCipher,
    size: ChunkSizeCoder,
}

impl BodyChunks {
    #[cfg(any(test, feature = "test-util"))]
    pub fn new(key: &[u8; 16], iv: &[u8; 16]) -> anyhow::Result<Self> {
        Self::for_security(VmessSecurity::Aes128Gcm, key, iv)
    }

    #[cfg(any(test, feature = "test-util"))]
    pub fn for_security(
        security: VmessSecurity,
        key: &[u8; 16],
        iv: &[u8; 16],
    ) -> anyhow::Result<Self> {
        Self::for_security_with_options(security, key, iv, key, iv, VmessChunkOptions::default())
    }

    #[cfg(any(test, feature = "test-util"))]
    pub fn set_next_nonce(&mut self, value: Option<u16>) {
        match &mut self.cipher {
            BodyCipher::Encrypted { next, .. } => *next = value,
            BodyCipher::Plain => panic!("set_next_nonce called on Plain VMess cipher"),
        }
    }

    #[cfg(any(test, feature = "test-util"))]
    pub fn encode_chunk_len_bytes(&mut self, payload_and_tag_len: usize) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(self.size.len_field_size());
        self.size.encode_chunk_len(payload_and_tag_len, &mut out)?;
        Ok(out)
    }

    pub fn for_session(session: &Session, upload: bool) -> anyhow::Result<Self> {
        let (key, iv) = if upload {
            (&session.req_key, &session.req_iv)
        } else {
            (&session.resp_key, &session.resp_iv)
        };
        Self::for_security_with_options(
            session.security,
            &session.req_key,
            &session.req_iv,
            key,
            iv,
            VmessChunkOptions {
                global_padding: session.global_padding,
                authenticated_length: session.authenticated_length,
            },
        )
    }

    pub fn for_security_with_options(
        security: VmessSecurity,
        req_key: &[u8; 16],
        req_iv: &[u8; 16],
        key: &[u8; 16],
        iv: &[u8; 16],
        options: VmessChunkOptions,
    ) -> anyhow::Result<Self> {
        let cipher = match security {
            VmessSecurity::Aes128Gcm => BodyCipher::Encrypted {
                ctx: boring::aead::AeadCtx::new_default_tag(
                    &boring::aead::Algorithm::aes_128_gcm(),
                    key,
                )?,
                iv: *iv,
                next: Some(0),
            },
            VmessSecurity::ChaCha20Poly1305 => BodyCipher::Encrypted {
                ctx: boring::aead::AeadCtx::new_default_tag(
                    &boring::aead::Algorithm::chacha20_poly1305(),
                    &chacha20_key(key),
                )?,
                iv: *iv,
                next: Some(0),
            },
            VmessSecurity::None => BodyCipher::Plain,
            VmessSecurity::Zero => {
                anyhow::bail!("zero security does not use VMess chunk framing")
            }
        };
        let use_aead_opts = security.supports_aead_chunk_options();
        let size = if use_aead_opts && options.authenticated_length {
            let len_key16 = kdf16(req_key, AUTH_LEN_KDF_SALT, &[]);
            let ctx = match security {
                VmessSecurity::Aes128Gcm => boring::aead::AeadCtx::new_default_tag(
                    &boring::aead::Algorithm::aes_128_gcm(),
                    &len_key16,
                )?,
                VmessSecurity::ChaCha20Poly1305 => boring::aead::AeadCtx::new_default_tag(
                    &boring::aead::Algorithm::chacha20_poly1305(),
                    &chacha20_key(&len_key16),
                )?,
                _ => unreachable!(),
            };
            ChunkSizeCoder::AuthLen {
                ctx,
                iv: *req_iv,
                next: Some(0),
                padding_shake: options.global_padding.then(|| ShakeSizeParser::new(iv)),
            }
        } else {
            ChunkSizeCoder::Mask {
                shake: ShakeSizeParser::new(iv),
                global_padding: use_aead_opts && options.global_padding,
            }
        };
        Ok(Self { cipher, size })
    }

    pub fn len_field_size(&self) -> usize {
        self.size.len_field_size()
    }

    pub fn tag_len(&self) -> usize {
        match &self.cipher {
            BodyCipher::Encrypted { .. } => GCM_TAG_LEN,
            BodyCipher::Plain => 0,
        }
    }

    pub fn into_terminator(self) -> io::Result<Option<([u8; 12], boring::aead::AeadCtx)>> {
        match self.cipher {
            BodyCipher::Encrypted { iv, next, ctx } => {
                let count = next.ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "VMess AEAD nonce budget exhausted",
                    )
                })?;
                Ok(Some((chunk_nonce(&iv, count), ctx)))
            }
            BodyCipher::Plain => Ok(None),
        }
    }

    /// Seal one chunk into `out`: encoded length field + optional AEAD(payload) + optional padding.
    pub fn seal_chunk_into(&mut self, payload: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        debug_assert!(payload.len() <= CHUNK_MAX_LEN);
        let tag_len = self.tag_len();
        let len_size = self.len_field_size();
        out.reserve(len_size + payload.len() + tag_len + usize::from(MAX_GLOBAL_PADDING));
        let base = out.len();
        let padding_len = self.size.encode_chunk_len(payload.len() + tag_len, out)?;
        out.extend_from_slice(payload);
        if let BodyCipher::Encrypted { ctx, iv, next } = &mut self.cipher {
            let count = next.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "VMess AEAD nonce budget exhausted",
                )
            })?;
            *next = count.checked_add(1);
            let nonce = chunk_nonce(iv, count);
            out.resize(out.len() + GCM_TAG_LEN, 0);
            let (body, tag) = out[base + len_size..].split_at_mut(payload.len());
            ctx.seal_in_place(&nonce, body, tag, b"")
                .map_err(io::Error::other)?;
        }
        if padding_len > 0 {
            let start = out.len();
            out.resize(start + padding_len, 0);
            rand::rng().fill_bytes(&mut out[start..]);
        }
        Ok(())
    }

    /// Seal one chunk: encoded length field + optional AEAD(payload) + optional padding.
    pub fn seal_chunk(&mut self, payload: &[u8]) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(
            self.len_field_size()
                + payload.len()
                + self.tag_len()
                + usize::from(MAX_GLOBAL_PADDING),
        );
        self.seal_chunk_into(payload, &mut out)?;
        Ok(out)
    }

    #[cfg(any(test, feature = "test-util"))]
    pub fn decode_len(&mut self, encoded: [u8; 2]) -> u16 {
        self.size
            .decode_chunk_len(&encoded)
            .expect("test decode_len")
            .0 as u16
    }

    pub fn decode_len_and_padding(&mut self, encoded: &[u8]) -> io::Result<(usize, usize)> {
        self.size.decode_chunk_len(encoded)
    }

    #[cfg(any(test, feature = "test-util"))]
    pub async fn read_chunk(
        &mut self,
        reader: &mut (impl AsyncRead + Unpin),
        length: usize,
    ) -> anyhow::Result<Vec<u8>> {
        self.read_chunk_padded(reader, length, 0).await
    }

    pub async fn read_chunk_padded(
        &mut self,
        reader: &mut (impl AsyncRead + Unpin),
        length: usize,
        padding_len: usize,
    ) -> anyhow::Result<Vec<u8>> {
        if let BodyCipher::Encrypted { next: None, .. } = &self.cipher {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "VMess AEAD nonce budget exhausted",
            )
            .into());
        }
        let mut chunk = vec![0; length];
        reader.read_exact(&mut chunk).await?;
        if padding_len > 0 {
            let mut pad = [0u8; MAX_GLOBAL_PADDING as usize];
            reader.read_exact(&mut pad[..padding_len]).await?;
        }
        if let BodyCipher::Encrypted { ctx, iv, next } = &mut self.cipher {
            let count = next.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "VMess AEAD nonce budget exhausted",
                )
            })?;
            *next = count.checked_add(1);
            let nonce = chunk_nonce(iv, count);
            let payload_len = length
                .checked_sub(GCM_TAG_LEN)
                .ok_or_else(|| anyhow::anyhow!("short VMess chunk"))?;
            let (body, tag) = chunk.split_at_mut(payload_len);
            ctx.open_in_place(&nonce, body, tag, b"").map_err(|e| {
                NodeFailure(
                    anyhow::anyhow!("VMess response chunk decrypt failed: {e}")
                        .context("VMess response body"),
                )
            })?;
            chunk.truncate(payload_len);
        }
        Ok(chunk)
    }
}

fn response_header_fault(error: anyhow::Error) -> anyhow::Error {
    NodeFailure(error.context("VMess response header")).into()
}

fn header_read_error(error: io::Error, ambiguous_header_io: bool) -> anyhow::Error {
    if ambiguous_header_io {
        // A raw carrier error can come from any preceding hop.
        error.into()
    } else {
        response_header_fault(error.into())
    }
}

async fn read_response_header_tail(
    reader: &mut (impl AsyncRead + Unpin),
    mut tail: &mut [u8],
    ambiguous_header_io: bool,
) -> anyhow::Result<()> {
    while !tail.is_empty() {
        let n = reader
            .read(tail)
            .await
            .map_err(|error| header_read_error(error, ambiguous_header_io))?;
        if n == 0 {
            let error = io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated VMess response header",
            );
            return Err(header_read_error(error, ambiguous_header_io));
        }
        tail = &mut tail[n..];
    }
    Ok(())
}

/// `DecodeResponseHeader`: AEAD-sealed length then AEAD-sealed payload,
/// keyed from the response body key/IV with no AAD.
pub async fn read_response_header<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    session: &Session,
) -> anyhow::Result<bool> {
    let mut len_ct = [0u8; 2 + GCM_TAG_LEN];
    let received = reader
        .read(&mut len_ct)
        .await
        .map_err(|error| header_read_error(error, session.ambiguous_header_io))?;
    // sing-vmess writes its response header lazily with the first target data;
    // no response bytes cannot distinguish target closure from a carrier fault.
    if received == 0 {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
    }
    read_response_header_tail(reader, &mut len_ct[received..], session.ambiguous_header_io).await?;
    let len_plain = open(
        &kdf16(&session.resp_key, KDF_SALT_RESP_LEN_KEY, &[]),
        &kdf12(&session.resp_iv, KDF_SALT_RESP_LEN_IV, &[]),
        &len_ct,
    )
    .map_err(|e| {
        response_header_fault(anyhow::anyhow!(
            "VMess response header length decrypt failed: {e:?}"
        ))
    })?;
    let hdr_len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
    if !(4..=256).contains(&hdr_len) {
        return Err(response_header_fault(anyhow::anyhow!(
            "invalid VMess response header length {hdr_len}"
        )));
    }

    let mut hdr_ct = vec![0u8; hdr_len + GCM_TAG_LEN];
    read_response_header_tail(reader, &mut hdr_ct, session.ambiguous_header_io).await?;
    let hdr = open(
        &kdf16(&session.resp_key, KDF_SALT_RESP_KEY, &[]),
        &kdf12(&session.resp_iv, KDF_SALT_RESP_IV, &[]),
        &hdr_ct,
    )
    .map_err(|e| {
        response_header_fault(anyhow::anyhow!(
            "VMess response header decrypt failed: {e:?}"
        ))
    })?;
    if hdr[0] != session.resp_header {
        return Err(response_header_fault(anyhow::anyhow!(
            "unexpected VMess response header byte {:#x}, expected {:#x}",
            hdr[0],
            session.resp_header
        )));
    }
    // hdr[1] option, hdr[2] command id, hdr[3] command data length; the
    // command data rides inside the same header block and carries nothing
    // a plain TCP outbound needs.
    Ok(hdr[2] == 0 || hdr.len() >= 4 + usize::from(hdr[3]))
}

#[cfg(test)]
mod tests {
    use super::*;

    const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
    const CMD_KEY: &str = "b50d916ac0cec067981af8e5f38a758f";
    const AUTH_ID_KEY: &str = "1415ba74ca8b3d041a8f583fb4116315";
    const AUTH_ID: &str = "7997d3314952dc37e0b284331b6bb2e7";
    const HEADER_PLAIN: &str = "0122222222222222222222222222222222111111111111111111111111111111115a053300010050015db8d822aabbcc15eba2f4";
    const HEADER_WIRE: &str = "7997d3314952dc37e0b284331b6bb2e71a963074b6c9f5cd7c0825ace93c69df311f0102030405060708301fcaedd9021cf0eaab9deb25afab08b13d78f0b0ff69acfc123dd0ba0d9b6c24d5edbfbcd20d23d7fd0a9f3d59a64835ccd0253af09feb22cc2affb2942c159c5acdc2";
    const RESP_KEY: &str = "b8f12ea8c9a95d4b4641b03d9fa5a71a";
    const RESP_IV: &str = "3dc30fbac8417f76943e9c10e15eeacb";
    const CHUNK0: &str = "cce0f4cf6e664ef12db2501e5fc2333f0d54118144ce186c4913a9a33a";
    const CHUNK1: &str = "821e7f5df60be7f0159bdf89de3bda5c55c920d471fda4d17d24ddb5fd";
    const CHUNK_TERM: &str = "f25f875b48011300760c657294fca053c869";
    const RESP_HEADER_WIRE: &str =
        "1ed5e218e618e8c5350363b980c93de5efa06015b5dc7a63f67ab72353ff9aa4f47a9ee044da";
    const RCHUNK0: &str = "a519478d162a2f176b9d3e71216983fc910451176407bbc97aa4daccb61c4740c0";
    const RCHUNK1: &str = "7baab45ea2ec0a90ad19bc5cacb263341906c9224a32ff3ce1dd65f2c0f7817120";

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn fixed_cmd_key() -> [u8; 16] {
        hex(CMD_KEY).try_into().unwrap()
    }

    fn fixed_session() -> Session {
        Session {
            req_key: [0x11; 16],
            req_iv: [0x22; 16],
            resp_key: hex(RESP_KEY).try_into().unwrap(),
            resp_iv: hex(RESP_IV).try_into().unwrap(),
            resp_header: 0x5a,
            security: VmessSecurity::Aes128Gcm,
            ambiguous_header_io: false,
            global_padding: false,
            authenticated_length: false,
        }
    }

    #[test]
    fn test_derive_cmd_key_vector() {
        let uuid = uuid::Uuid::parse_str(UUID).unwrap();
        assert_eq!(derive_cmd_key(uuid.as_bytes()), fixed_cmd_key());
    }

    #[test]
    fn test_kdf_auth_id_key_vector() {
        assert_eq!(
            kdf16(&fixed_cmd_key(), KDF_SALT_AUTH_ID, &[]).to_vec(),
            hex(AUTH_ID_KEY)
        );
    }

    #[test]
    fn test_auth_id_vector() {
        let auth_id = create_auth_id(&fixed_cmd_key(), 1_700_000_000, [0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(auth_id.to_vec(), hex(AUTH_ID));
    }

    #[test]
    fn test_request_header_plain_vector() {
        let session = fixed_session();
        let target: SocketAddr = "93.184.216.34:80".parse().unwrap();
        let plain = build_header_plain(&session, 3, &[0xaa, 0xbb, 0xcc], target, None).unwrap();
        assert_eq!(plain, hex(HEADER_PLAIN));
    }

    #[test]
    fn test_request_header_wire_vector() {
        let session = fixed_session();
        let target: SocketAddr = "93.184.216.34:80".parse().unwrap();
        let plain = build_header_plain(&session, 3, &[0xaa, 0xbb, 0xcc], target, None).unwrap();
        let wire = seal_request_header(
            &fixed_cmd_key(),
            &hex(AUTH_ID).try_into().unwrap(),
            &[1, 2, 3, 4, 5, 6, 7, 8],
            &plain,
        );
        assert_eq!(wire, hex(HEADER_WIRE));
    }

    #[test]
    fn test_body_chunk_vectors() {
        let session = fixed_session();
        let mut body = BodyChunks::new(&session.req_key, &session.req_iv).unwrap();
        let c0 = body.seal_chunk(b"hello vmess").unwrap();
        let c1 = body.seal_chunk(b"hello vmess").unwrap();
        let term = body.seal_chunk(b"").unwrap();
        assert_eq!(c0, hex(CHUNK0));
        assert_eq!(c1, hex(CHUNK1));
        assert_eq!(term, hex(CHUNK_TERM));
    }

    #[tokio::test]
    async fn test_response_decode_vectors() {
        let session = fixed_session();
        let mut wire = hex(RESP_HEADER_WIRE);
        wire.extend_from_slice(&hex(RCHUNK0));
        wire.extend_from_slice(&hex(RCHUNK1));

        let mut cursor: &[u8] = &wire;
        read_response_header(&mut cursor, &session).await.unwrap();

        let mut body = BodyChunks::new(&session.resp_key, &session.resp_iv).unwrap();
        let mut out = Vec::new();
        for _ in 0..2 {
            let mut len_buf = [0u8; 2];
            cursor.read_exact(&mut len_buf).await.unwrap();
            let chunk_len = body.decode_len(len_buf) as usize;
            out.extend(body.read_chunk(&mut cursor, chunk_len).await.unwrap());
        }
        assert_eq!(out, b"HTTP/1.1 200 OKHTTP/1.1 200 OK");
        assert!(cursor.is_empty());
    }

    #[tokio::test]
    async fn test_response_header_mismatch_fails() {
        let session = Session {
            resp_header: 0x5b,
            ..fixed_session()
        };
        let wire = hex(RESP_HEADER_WIRE);
        let mut cursor: &[u8] = &wire;
        assert!(read_response_header(&mut cursor, &session).await.is_err());
    }

    #[test]
    fn test_crc32_ieee() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn test_fnv1a32() {
        assert_eq!(fnv1a32(b"hello"), 0x4F9F_2CAB);
    }

    #[test]
    fn test_chunk_nonce_layout() {
        let iv = [0x22; 16];
        let nonce = chunk_nonce(&iv, 0x0102);
        assert_eq!(nonce[..2], [0x01, 0x02]);
        assert_eq!(nonce[2..], [0x22; 10]);
    }

    #[tokio::test]
    async fn test_body_chunk_roundtrip() {
        let session = fixed_session();
        let mut tx = BodyChunks::new(&session.req_key, &session.req_iv).unwrap();
        let mut rx = BodyChunks::new(&session.req_key, &session.req_iv).unwrap();
        for payload in [&b"hello vmess aead"[..], &vec![0xAB; CHUNK_MAX_LEN][..]] {
            let wire = tx.seal_chunk(payload).unwrap();
            let len = rx.decode_len([wire[0], wire[1]]) as usize;
            assert_eq!(len, payload.len() + GCM_TAG_LEN);
            let plain = rx.read_chunk(&mut &wire[2..], len).await.unwrap();
            assert_eq!(plain, payload);
        }
    }
}
