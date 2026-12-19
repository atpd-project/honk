//! TLS 1.3 keylog capture, secret storage, and cipher key derivation.

use std::io;
use std::sync::{LazyLock, Mutex};

use boring::aead::{AeadCtx, Algorithm};
use boring::ex_data::Index;
use boring::ssl::{Ssl, SslRef};
use hkdf::Hkdf;
use sha2::{Sha256, Sha384};

#[derive(Clone, Copy)]
pub(super) struct SecretBuf {
    bytes: [u8; 48],
    len: u8,
}

impl Default for SecretBuf {
    fn default() -> Self {
        Self {
            bytes: [0u8; 48],
            len: 0,
        }
    }
}

impl std::ops::Deref for SecretBuf {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }
}

#[derive(Clone, Default)]
pub(super) struct Tls13Secrets {
    pub(super) client_traffic_secret_0: Option<SecretBuf>,
    pub(super) server_traffic_secret_0: Option<SecretBuf>,
}

pub(super) static TLS13_SECRETS_INDEX: LazyLock<Index<Ssl, Mutex<Tls13Secrets>>> =
    LazyLock::new(|| Ssl::new_ex_index().expect("BoringSSL SSL ex_data index"));

/// Installed on shared TLS connector/acceptor builders. No-op unless the
/// connection explicitly attached `TLS13_SECRETS_INDEX`.
pub fn capture_tls13_keylog(ssl: &SslRef, line: &str) {
    let Some(slot) = ssl.ex_data(*TLS13_SECRETS_INDEX) else {
        return;
    };
    let mut parts = line.split_ascii_whitespace();
    let Some(label) = parts.next() else {
        return;
    };
    let is_client = match label {
        "CLIENT_TRAFFIC_SECRET_0" => true,
        "SERVER_TRAFFIC_SECRET_0" => false,
        _ => return,
    };
    let Some(_client_random) = parts.next() else {
        return;
    };
    let Some(secret_hex) = parts.next() else {
        return;
    };
    let Some(secret) = decode_hex(secret_hex) else {
        return;
    };
    if let Ok(mut guard) = slot.lock() {
        if is_client {
            guard.client_traffic_secret_0 = Some(secret);
        } else {
            guard.server_traffic_secret_0 = Some(secret);
        }
    }
}

fn decode_hex(hex: &str) -> Option<SecretBuf> {
    let bytes = hex.as_bytes();
    let out_len = bytes.len() / 2;
    if !bytes.len().is_multiple_of(2) || out_len > 48 {
        return None;
    }
    let mut out = SecretBuf {
        bytes: [0u8; 48],
        len: out_len as u8,
    };
    for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.bytes[i] = (hi << 4) | lo;
    }
    Some(out)
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Tls13Cipher {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl Tls13Cipher {
    pub(super) fn from_standard_name(name: &str) -> Option<Self> {
        match name {
            "TLS_AES_128_GCM_SHA256" => Some(Self::Aes128GcmSha256),
            "TLS_AES_256_GCM_SHA384" => Some(Self::Aes256GcmSha384),
            "TLS_CHACHA20_POLY1305_SHA256" => Some(Self::ChaCha20Poly1305Sha256),
            _ => None,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    pub(super) fn secret_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => 32,
            Self::Aes256GcmSha384 => 48,
        }
    }

    fn algorithm(self) -> Algorithm {
        match self {
            Self::Aes128GcmSha256 => Algorithm::aes_128_gcm(),
            Self::Aes256GcmSha384 => Algorithm::aes_256_gcm(),
            Self::ChaCha20Poly1305Sha256 => Algorithm::chacha20_poly1305(),
        }
    }

    fn hkdf_expand_label(self, secret: &[u8], label: &[u8], out: &mut [u8]) -> io::Result<()> {
        let full_len = 6 + label.len();
        debug_assert!(full_len <= 255);
        let mut info = [0u8; 64];
        let len_bytes = (out.len() as u16).to_be_bytes();
        info[0] = len_bytes[0];
        info[1] = len_bytes[1];
        info[2] = full_len as u8;
        info[3..9].copy_from_slice(b"tls13 ");
        info[9..9 + label.len()].copy_from_slice(label);
        let ctx_idx = 9 + label.len();
        info[ctx_idx] = 0; // empty context
        let info_slice = &info[..=ctx_idx];

        let ok = match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => {
                Hkdf::<Sha256>::from_prk(secret)
                    .ok()
                    .and_then(|hk| hk.expand(info_slice, out).ok())
                    .is_some()
            }
            Self::Aes256GcmSha384 => Hkdf::<Sha384>::from_prk(secret)
                .ok()
                .and_then(|hk| hk.expand(info_slice, out).ok())
                .is_some(),
        };
        if !ok {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "TLS 1.3 HKDF-Expand-Label failed",
            ));
        }
        Ok(())
    }

    pub(super) fn derive_traffic_keys(self, secret: &[u8]) -> io::Result<(AeadCtx, [u8; 12])> {
        let mut key = [0u8; 32];
        let key_len = self.key_len();
        self.hkdf_expand_label(secret, b"key", &mut key[..key_len])?;
        let mut iv = [0u8; 12];
        self.hkdf_expand_label(secret, b"iv", &mut iv)?;
        let ctx = AeadCtx::new_default_tag(&self.algorithm(), &key[..key_len])
            .map_err(|e| io::Error::other(format!("BoringSSL AEAD init failed: {e}")))?;
        Ok((ctx, iv))
    }

    pub(super) fn next_traffic_secret(self, secret: &[u8]) -> io::Result<SecretBuf> {
        let len = self.secret_len();
        let mut next = SecretBuf {
            bytes: [0u8; 48],
            len: len as u8,
        };
        self.hkdf_expand_label(secret, b"traffic upd", &mut next.bytes[..len])?;
        Ok(next)
    }
}
