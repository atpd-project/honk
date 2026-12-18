#![cfg_attr(test, allow(clippy::clone_on_ref_ptr, clippy::redundant_clone))]
//! Shadowsocks AEAD and Shadowsocks 2022 (SIP022) ciphers, stream/UDP codecs,
//! and SIP003 `v2ray-plugin` framing.

pub mod aead2022;
pub mod stream;
pub mod udp;
pub mod v2ray_plugin;

use hkdf::Hkdf;
use honk_adapter::AsyncReadWrite;
use honk_config::node::{ShadowsocksConfig, ShadowsocksPlugin};
use honk_transport::ProxyStream;
use honk_transport::addr;
use rand::Rng;
use sha1::Sha1;
use std::fmt;
use std::net::SocketAddr;
use tokio::io::AsyncWriteExt;

pub use aead2022::{Ss2022Method, Ss2022UdpSession};
pub use stream::{LegacyPrologue, Ss2022Prologue, SsStream, SsTransport};
pub use udp::{LegacyUdpCrypto, SsUdpCrypto, SsUdpTransport, UdpDatagram, dial_udp_transport};

pub const SS_SUBKEY_INFO: &[u8] = b"ss-subkey";
pub const CHUNK_MAX_LEN: usize = 0x3FFF; // 2^14 - 1
/// Maximum plaintext bytes per SIP022 (Shadowsocks 2022) AEAD chunk (2^16 - 1).
pub const CHUNK_MAX_LEN_2022: usize = 0xFFFF;
/// Maximum plaintext payload accepted in one bulk stream batch (16 × 0x3FFF).
/// Aligned to `CHUNK_MAX_LEN` so saturated reads never emit a tiny tail chunk.
pub const RELAY_BATCH: usize = 16 * CHUNK_MAX_LEN;

/// Whether `method` names a Shadowsocks 2022 (SIP022) cipher.
pub fn is_2022_method(method: &str) -> bool {
    matches!(
        method.to_lowercase().as_str(),
        "2022-blake3-aes-128-gcm" | "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305"
    )
}

/// Cipher configuration shared by all supported AEAD methods.
pub struct CipherConf {
    pub key_len: usize,
    pub salt_len: usize,
    pub nonce_len: usize,
    pub tag_len: usize,
}

impl CipherConf {
    pub fn for_method(method: &str) -> anyhow::Result<Self> {
        let (key_len, salt_len, nonce_len) = match method.to_lowercase().as_str() {
            "aes-128-gcm" | "2022-blake3-aes-128-gcm" => (16, 16, 12),
            "aes-192-gcm" => (24, 24, 12),
            "aes-256-gcm"
            | "chacha20-ietf-poly1305"
            | "chacha20-poly1305"
            | "2022-blake3-aes-256-gcm"
            | "2022-blake3-chacha20-poly1305" => (32, 32, 12),
            "xchacha20-ietf-poly1305" | "xchacha20-poly1305" => (32, 32, 24),
            _ => anyhow::bail!("unsupported Shadowsocks cipher: {}", method),
        };
        Ok(Self {
            key_len,
            salt_len,
            nonce_len,
            tag_len: 16,
        })
    }
}

type Aes192GcmInner = aes_gcm::AesGcm<aes::Aes192, aes_gcm::aead::consts::U12>;

pub enum AeadCipher {
    Aes128Gcm(boring::aead::AeadCtx),
    Aes192Gcm(Box<Aes192GcmInner>),
    Aes256Gcm(boring::aead::AeadCtx),
    ChaCha20Poly1305(boring::aead::AeadCtx),
    XChaCha20Poly1305(Box<chacha20poly1305::XChaCha20Poly1305>),
}

/// Map a BoringSSL failure into the RustCrypto-shaped error callers use.
fn aead_err(_: boring::error::ErrorStack) -> aes_gcm::aead::Error {
    aes_gcm::aead::Error
}

fn rustcrypto_seal_with_aad_into<C: aes_gcm::aead::AeadInOut>(
    cipher: &C,
    nonce: &[u8],
    plaintext: &[u8],
    aad: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), aes_gcm::aead::Error> {
    out.extend_from_slice(plaintext);
    let start = out.len() - plaintext.len();
    let nonce: &aes_gcm::aead::Nonce<C> = nonce.try_into().map_err(|_| aes_gcm::aead::Error)?;
    let tag = cipher.encrypt_inout_detached(
        nonce,
        aad,
        aes_gcm::aead::inout::InOutBuf::from(&mut out[start..]),
    )?;
    out.extend_from_slice(&tag);
    Ok(())
}

fn rustcrypto_open_with_aad_in_place<C: aes_gcm::aead::AeadInOut>(
    cipher: &C,
    nonce: &[u8],
    ct: &mut [u8],
    tag: &[u8],
    aad: &[u8],
) -> Result<(), aes_gcm::aead::Error> {
    let nonce: &aes_gcm::aead::Nonce<C> = nonce.try_into().map_err(|_| aes_gcm::aead::Error)?;
    let tag: &aes_gcm::aead::Tag<C> = tag.try_into().map_err(|_| aes_gcm::aead::Error)?;
    cipher.decrypt_inout_detached(nonce, aad, aes_gcm::aead::inout::InOutBuf::from(ct), tag)
}

impl AeadCipher {
    pub fn new(method: &str, key: &[u8]) -> anyhow::Result<Self> {
        use aes_gcm::aead::KeyInit as _;
        use boring::aead::Algorithm;
        match method.to_lowercase().as_str() {
            "aes-128-gcm" | "2022-blake3-aes-128-gcm" => Ok(AeadCipher::Aes128Gcm(
                boring::aead::AeadCtx::new_default_tag(&Algorithm::aes_128_gcm(), key)?,
            )),
            "aes-192-gcm" => Ok(AeadCipher::Aes192Gcm(Box::new(
                Aes192GcmInner::new_from_slice(key)?,
            ))),
            "aes-256-gcm" | "2022-blake3-aes-256-gcm" => Ok(AeadCipher::Aes256Gcm(
                boring::aead::AeadCtx::new_default_tag(&Algorithm::aes_256_gcm(), key)?,
            )),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" | "2022-blake3-chacha20-poly1305" => {
                Ok(AeadCipher::ChaCha20Poly1305(
                    boring::aead::AeadCtx::new_default_tag(&Algorithm::chacha20_poly1305(), key)?,
                ))
            }
            "xchacha20-ietf-poly1305" | "xchacha20-poly1305" => Self::new_xchacha20(key),
            _ => anyhow::bail!("unsupported Shadowsocks cipher: {}", method),
        }
    }

    pub fn new_vless(use_aes: bool, key: &[u8]) -> anyhow::Result<Self> {
        Self::new(
            if use_aes {
                "aes-256-gcm"
            } else {
                "chacha20-poly1305"
            },
            key,
        )
    }

    /// XChaCha20-Poly1305 with a 24-byte nonce, used by the Shadowsocks 2022
    /// chacha UDP construction (keyed directly with the PSK).
    pub fn new_xchacha20(key: &[u8]) -> anyhow::Result<Self> {
        use aes_gcm::aead::KeyInit;
        Ok(AeadCipher::XChaCha20Poly1305(Box::new(
            chacha20poly1305::XChaCha20Poly1305::new_from_slice(key)?,
        )))
    }

    pub fn seal(&self, nonce: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, aes_gcm::aead::Error> {
        use aes_gcm::aead::Aead;
        match self {
            AeadCipher::Aes128Gcm(_)
            | AeadCipher::Aes256Gcm(_)
            | AeadCipher::ChaCha20Poly1305(_) => {
                let mut out = Vec::with_capacity(plaintext.len() + 16);
                self.seal_into(nonce, plaintext, &mut out)?;
                Ok(out)
            }
            AeadCipher::Aes192Gcm(c) => {
                let nonce: &aes_gcm::aead::Nonce<Aes192GcmInner> =
                    nonce.try_into().map_err(|_| aes_gcm::aead::Error)?;
                c.encrypt(nonce, plaintext)
            }
            AeadCipher::XChaCha20Poly1305(c) => {
                let nonce: &chacha20poly1305::XNonce =
                    nonce.try_into().map_err(|_| aes_gcm::aead::Error)?;
                c.encrypt(nonce, plaintext)
            }
        }
    }

    pub fn open(&self, nonce: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, aes_gcm::aead::Error> {
        use aes_gcm::aead::Aead;
        match self {
            AeadCipher::Aes128Gcm(_)
            | AeadCipher::Aes256Gcm(_)
            | AeadCipher::ChaCha20Poly1305(_) => {
                let mut buf = ciphertext.to_vec();
                let n = self.open_in_place(nonce, &mut buf)?;
                buf.truncate(n);
                Ok(buf)
            }
            AeadCipher::Aes192Gcm(c) => {
                let nonce: &aes_gcm::aead::Nonce<Aes192GcmInner> =
                    nonce.try_into().map_err(|_| aes_gcm::aead::Error)?;
                c.decrypt(nonce, ciphertext)
            }
            AeadCipher::XChaCha20Poly1305(c) => {
                let nonce: &chacha20poly1305::XNonce =
                    nonce.try_into().map_err(|_| aes_gcm::aead::Error)?;
                c.decrypt(nonce, ciphertext)
            }
        }
    }

    /// Encrypt `plaintext`, appending ciphertext+tag to `out` (no allocation
    /// once `out` has capacity) — the hot-path batch form of [`Self::seal`].
    pub fn seal_into(
        &self,
        nonce: &[u8],
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), aes_gcm::aead::Error> {
        self.seal_with_aad_into(nonce, plaintext, b"", out)
    }

    pub fn seal_with_aad_into(
        &self,
        nonce: &[u8],
        plaintext: &[u8],
        aad: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), aes_gcm::aead::Error> {
        match self {
            AeadCipher::Aes128Gcm(c)
            | AeadCipher::Aes256Gcm(c)
            | AeadCipher::ChaCha20Poly1305(c) => boring_seal_into(c, nonce, plaintext, aad, out),
            AeadCipher::Aes192Gcm(c) => {
                rustcrypto_seal_with_aad_into(c.as_ref(), nonce, plaintext, aad, out)
            }
            AeadCipher::XChaCha20Poly1305(c) => {
                rustcrypto_seal_with_aad_into(c.as_ref(), nonce, plaintext, aad, out)
            }
        }
    }

    /// Decrypt `buf` in place (ciphertext+tag → plaintext, tag stripped) and
    /// return the plaintext length — the hot-path form of [`Self::open`].
    pub fn open_in_place(
        &self,
        nonce: &[u8],
        buf: &mut [u8],
    ) -> Result<usize, aes_gcm::aead::Error> {
        self.open_with_aad_in_place(nonce, buf, b"")
    }

    pub fn open_with_aad_in_place(
        &self,
        nonce: &[u8],
        buf: &mut [u8],
        aad: &[u8],
    ) -> Result<usize, aes_gcm::aead::Error> {
        let tag_len = self.tag_len();
        if buf.len() < tag_len {
            return Err(aes_gcm::aead::Error);
        }
        let (ct, tag) = buf.split_at_mut(buf.len() - tag_len);
        match self {
            AeadCipher::Aes128Gcm(c)
            | AeadCipher::Aes256Gcm(c)
            | AeadCipher::ChaCha20Poly1305(c) => {
                c.open_in_place(nonce, ct, tag, aad).map_err(aead_err)?;
            }
            AeadCipher::Aes192Gcm(c) => {
                rustcrypto_open_with_aad_in_place(c.as_ref(), nonce, ct, tag, aad)?;
            }
            AeadCipher::XChaCha20Poly1305(c) => {
                rustcrypto_open_with_aad_in_place(c.as_ref(), nonce, ct, tag, aad)?;
            }
        }
        Ok(buf.len() - tag_len)
    }

    pub fn seal_in_place(
        &self,
        nonce: &[u8],
        plaintext_in_out: &mut [u8],
        tag_out: &mut [u8],
    ) -> Result<(), aes_gcm::aead::Error> {
        use aes_gcm::aead::AeadInOut;
        match self {
            AeadCipher::Aes128Gcm(c)
            | AeadCipher::Aes256Gcm(c)
            | AeadCipher::ChaCha20Poly1305(c) => c
                .seal_in_place(nonce, plaintext_in_out, tag_out, b"")
                .map(|_| ())
                .map_err(aead_err),
            AeadCipher::Aes192Gcm(c) => {
                let nonce: &aes_gcm::aead::Nonce<Aes192GcmInner> =
                    nonce.try_into().map_err(|_| aes_gcm::aead::Error)?;
                let tag = c.encrypt_inout_detached(
                    nonce,
                    b"",
                    aes_gcm::aead::inout::InOutBuf::from(plaintext_in_out),
                )?;
                tag_out.copy_from_slice(&tag);
                Ok(())
            }
            AeadCipher::XChaCha20Poly1305(c) => {
                let nonce: &chacha20poly1305::XNonce =
                    nonce.try_into().map_err(|_| aes_gcm::aead::Error)?;
                let tag = c.encrypt_inout_detached(
                    nonce,
                    b"",
                    aes_gcm::aead::inout::InOutBuf::from(plaintext_in_out),
                )?;
                tag_out.copy_from_slice(&tag);
                Ok(())
            }
        }
    }

    pub fn tag_len(&self) -> usize {
        16
    }
}

/// BoringSSL in-place seal appending to `out` (shared by the three
/// BoringSSL-backed variants).
fn boring_seal_into(
    ctx: &boring::aead::AeadCtx,
    nonce: &[u8],
    plaintext: &[u8],
    aad: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), aes_gcm::aead::Error> {
    use foreign_types::ForeignTypeRef as _;

    let need = plaintext
        .len()
        .checked_add(16)
        .ok_or(aes_gcm::aead::Error)?;
    out.reserve(need);
    let old_len = out.len();
    let dst = out.spare_capacity_mut().as_mut_ptr().cast::<u8>();
    let mut out_tag_len = need;
    // SAFETY: `dst` points to `need` writable bytes reserved in `out`, `plaintext`
    // and `aad` never alias `out`, and `set_len` commits only the `out_tag_len`
    // bytes initialized by `EVP_AEAD_CTX_seal_scatter`.
    let ok = unsafe {
        boring_sys::EVP_AEAD_CTX_seal_scatter(
            ctx.as_ptr(),
            std::ptr::null_mut(),
            dst,
            &mut out_tag_len,
            need,
            nonce.as_ptr(),
            nonce.len(),
            std::ptr::null(),
            0,
            plaintext.as_ptr(),
            plaintext.len(),
            aad.as_ptr(),
            aad.len(),
        )
    };
    if ok != 1 || out_tag_len != need {
        return Err(aes_gcm::aead::Error);
    }
    unsafe { out.set_len(old_len + out_tag_len) };
    Ok(())
}

impl fmt::Debug for AeadCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AeadCipher::Aes128Gcm(_) => f.write_str("Aes128Gcm"),
            AeadCipher::Aes192Gcm(_) => f.write_str("Aes192Gcm"),
            AeadCipher::Aes256Gcm(_) => f.write_str("Aes256Gcm"),
            AeadCipher::ChaCha20Poly1305(_) => f.write_str("ChaCha20Poly1305"),
            AeadCipher::XChaCha20Poly1305(_) => f.write_str("XChaCha20Poly1305"),
        }
    }
}

/// Derive the master key from the password using OpenSSL's EVP_BytesToKey.
pub fn master_key(password: &str, key_len: usize) -> Vec<u8> {
    use md5::{Digest, Md5};
    let mut key = Vec::with_capacity(key_len);
    let mut last = Vec::new();
    while key.len() < key_len {
        let mut h = Md5::new();
        h.update(&last);
        h.update(password.as_bytes());
        last = h.finalize().to_vec();
        key.extend_from_slice(&last);
    }
    key.truncate(key_len);
    key
}

/// Wrap `server` in a legacy Shadowsocks AEAD stream and write the salt plus
/// an optional sealed `initial_payload` (e.g. SS target address or Trojan header).
pub async fn start_legacy_aead_stream<T: stream::SsTransport>(
    method: &str,
    password: &str,
    mut server: T,
    initial_payload: &[u8],
) -> anyhow::Result<stream::SsStream<T>> {
    let conf = CipherConf::for_method(method)?;
    let master_key = master_key(password, conf.key_len);
    let mut send_salt = vec![0u8; conf.salt_len];
    rand::rng().fill_bytes(&mut send_salt);
    let mut send_subkey = vec![0u8; conf.key_len];
    hkdf_sha1_derive(&master_key, &send_salt, &mut send_subkey);
    let send_cipher = AeadCipher::new(method, &send_subkey)?;
    let mut prologue = Vec::with_capacity(
        conf.salt_len
            + if initial_payload.is_empty() {
                0
            } else {
                initial_payload.len() + 64
            },
    );
    prologue.extend_from_slice(&send_salt);

    let mut send_nonce = vec![0u8; conf.nonce_len];
    if !initial_payload.is_empty() {
        seal_chunks_append(
            &send_cipher,
            &mut send_nonce,
            initial_payload,
            &mut prologue,
        )?;
    }
    server.write_all(&prologue).await?;
    server.flush().await?;

    let prologue = stream::LegacyPrologue {
        conf,
        master_key,
        method: method.to_string(),
    };
    Ok(stream::SsStream::new_legacy(
        server,
        send_cipher,
        send_nonce,
        prologue,
    ))
}

/// Shared dial tail: run the cipher-family prologue on the connected
/// server stream and return the inline codec stream (no relay task).
pub async fn start_relay<T: stream::SsTransport>(
    method: &str,
    password: &str,
    server: T,
    header: Vec<u8>,
    target: SocketAddr,
    target_domain: Option<&str>,
) -> anyhow::Result<ProxyStream> {
    let prologue = async {
        let stream: Box<dyn AsyncReadWrite> = if is_2022_method(method) {
            let method_2022 = Ss2022Method::new(method, password)?;
            Box::new(aead2022::dial_stream(server, method_2022, header).await?)
        } else {
            Box::new(start_legacy_aead_stream(method, password, server, &header).await?)
        };
        anyhow::Ok(stream)
    };
    let stream = honk_transport::flow_observation::request_write(std::pin::pin!(prologue)).await?;
    Ok(ProxyStream {
        stream,
        target_addr: target,
        target_domain: target_domain.map(str::to_string),
    })
}

pub fn supported_plugin(config: &ShadowsocksConfig) -> anyhow::Result<ShadowsocksPlugin> {
    match config.resolve_plugin() {
        Ok(ShadowsocksPlugin::Unsupported) => anyhow::bail!(
            "Shadowsocks plugin '{}' is unsupported",
            config.plugin.as_deref().unwrap_or("")
        ),
        Ok(plugin) => Ok(plugin),
        Err(reason) => anyhow::bail!("{reason}"),
    }
}

pub fn validate_dial_config(config: &ShadowsocksConfig) -> anyhow::Result<()> {
    let method = config.encryption.as_deref().unwrap_or("aes-128-gcm");
    let password = config.password.as_deref().unwrap_or("");
    if is_2022_method(method) {
        Ss2022Method::new(method, password)?;
    } else {
        CipherConf::for_method(method)?;
    }
    supported_plugin(config)?;
    Ok(())
}

/// Seal `payload` as Shadowsocks chunks into `out` (cleared first). One
/// allocation-free pass in steady state.
pub fn seal_chunks_into(
    cipher: &AeadCipher,
    nonce: &mut [u8],
    payload: &[u8],
    out: &mut Vec<u8>,
) -> anyhow::Result<()> {
    out.clear();
    seal_chunks_append(cipher, nonce, payload, out)
}

/// Seal `payload` as legacy Shadowsocks chunks (`CHUNK_MAX_LEN`), appending onto `out`.
pub fn seal_chunks_append(
    cipher: &AeadCipher,
    nonce: &mut [u8],
    payload: &[u8],
    out: &mut Vec<u8>,
) -> anyhow::Result<()> {
    seal_chunks_append_with_limit(cipher, nonce, payload, CHUNK_MAX_LEN, out)
}

/// Seal `payload` as Shadowsocks chunks up to `max_chunk_len` bytes each,
/// appending onto `out`.
pub fn seal_chunks_append_with_limit(
    cipher: &AeadCipher,
    nonce: &mut [u8],
    payload: &[u8],
    max_chunk_len: usize,
    out: &mut Vec<u8>,
) -> anyhow::Result<()> {
    let max_chunk_len = max_chunk_len.clamp(1, u16::MAX as usize);
    let chunks = payload.len().div_ceil(max_chunk_len);
    out.reserve(payload.len() + chunks * (2 + 2 * cipher.tag_len()));
    let mut offset = 0;
    while offset < payload.len() {
        let end = (offset + max_chunk_len).min(payload.len());
        let chunk = &payload[offset..end];
        let len = (chunk.len() as u16).to_be_bytes();
        cipher
            .seal_into(nonce, &len, out)
            .map_err(|e| anyhow::anyhow!("encrypt length failed: {:?}", e))?;
        increment_nonce(nonce);
        cipher
            .seal_into(nonce, chunk, out)
            .map_err(|e| anyhow::anyhow!("encrypt payload failed: {:?}", e))?;
        increment_nonce(nonce);
        offset = end;
    }
    Ok(())
}

/// Batched chunk-decrypting reader: decrypts complete chunks in place and
/// compacts plaintext at the front; returns `(plaintext_len, carry)`.
pub fn decrypt_chunks_in_place(
    cipher: &AeadCipher,
    nonce: &mut [u8],
    pending_len: &mut Option<u16>,
    buf: &mut [u8],
    total: usize,
    tag_len: usize,
) -> anyhow::Result<(usize, usize)> {
    let len_field = 2 + tag_len;
    let mut pos = 0;
    let mut out_len = 0;
    loop {
        let len = match *pending_len {
            Some(len) => len as usize,
            None => {
                if pos + len_field > total {
                    break;
                }
                cipher
                    .open_in_place(nonce, &mut buf[pos..pos + len_field])
                    .map_err(|e| anyhow::anyhow!("decrypt length failed: {:?}", e))?;
                increment_nonce(nonce);
                let len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
                *pending_len = Some(len as u16);
                len
            }
        };
        let chunk_end = pos + len_field + len + tag_len;
        if chunk_end > total {
            break;
        }
        cipher
            .open_in_place(nonce, &mut buf[pos + len_field..chunk_end])
            .map_err(|e| anyhow::anyhow!("decrypt payload failed: {:?}", e))?;
        increment_nonce(nonce);
        *pending_len = None;
        buf.copy_within(pos + len_field..pos + len_field + len, out_len);
        out_len += len;
        pos = chunk_end;
    }
    let carry = total - pos;
    if carry > 0 && pos != out_len {
        buf.copy_within(pos..total, out_len);
    }
    Ok((out_len, carry))
}

/// Derive a per-session subkey with HKDF-SHA1.
pub fn hkdf_sha1_derive(master_key: &[u8], salt: &[u8], okm: &mut [u8]) {
    let hk = Hkdf::<Sha1>::new(Some(salt), master_key);
    hk.expand(SS_SUBKEY_INFO, okm)
        .expect("valid HKDF output length");
}

/// Increment a nonce treating it as a little-endian counter.
pub fn increment_nonce(nonce: &mut [u8]) {
    for byte in nonce.iter_mut() {
        if *byte == 0xFF {
            *byte = 0;
        } else {
            *byte += 1;
            break;
        }
    }
}

pub fn encode_target_address(target: SocketAddr, domain: Option<&str>) -> anyhow::Result<Vec<u8>> {
    addr::encode_address(target, domain).map_err(Into::into)
}
