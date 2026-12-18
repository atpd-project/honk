//! Pure BoringSSL 5.2 REALITY server handshake (zero runtime `rustls`).
//!
//! 1. Reads the initial TLS ClientHello record from the accepted TCP stream.
//! 2. Parses SNI, `client_random`, `session_id`, and X25519 `key_share`.
//! 3. Authenticates the REALITY client using X25519 + HKDF-SHA256("REALITY") + AES-128-GCM.
//! 4. On authentication failure (active probe / browser), splices the raw ClientHello
//!    and bidirectional TCP traffic transparently to `reality_dest`.
//! 5. On authentication success, synthesizes a minimal Ed25519 X.509 v3 certificate
//!    whose signature is `HMAC-SHA512(auth_key, ed25519_raw_pub)` and hands the
//!    prepended stream to BoringSSL `tokio_boring::accept`.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Context as _;
use base64::{Engine as _, engine::general_purpose};
use boring::aead::{AeadCtx, Algorithm as AeadAlgorithm};
use boring::derive::Deriver;
use boring::pkey::{Id, PKey};
use boring::ssl::{SslAcceptor, SslMethod, SslVersion};
use boring::x509::X509;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::{Sha256, Sha512};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

const TLS_RECORD_HANDSHAKE: u8 = 0x16;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_KEY_SHARE: u16 = 0x0033;
const GROUP_X25519: u16 = 0x001d;
const GROUP_X25519_MLKEM768: u16 = 0x11ec;
const MAX_CLIENT_HELLO_LEN: usize = 16 * 1024;
const MAX_TIME_DIFF_SECS: i64 = 120;

#[derive(Clone)]
pub(crate) struct RealityServerConfig {
    pub dest: String,
    pub private_key: [u8; 32],
    pub short_ids: Vec<[u8; 8]>,
    pub server_names: Vec<String>,
    pub max_time_diff_secs: i64,
}

impl RealityServerConfig {
    pub(crate) fn new(
        dest: String,
        private_key_raw: &str,
        short_id_hexes: &[String],
        server_names: Vec<String>,
    ) -> anyhow::Result<Self> {
        let key_bytes =
            decode_b64_flexible(private_key_raw).context("invalid reality_private_key base64")?;
        let private_key: [u8; 32] = key_bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("reality_private_key must decode to 32 bytes"))?;
        let mut short_ids = Vec::with_capacity(short_id_hexes.len());
        for hex in short_id_hexes {
            short_ids.push(parse_short_id(hex)?);
        }
        if short_ids.is_empty() {
            short_ids.push([0u8; 8]);
        }
        if server_names.is_empty() {
            tracing::warn!(
                dest = %dest,
                "REALITY server_names is empty; any ClientHello SNI will be accepted"
            );
        }
        if short_ids.iter().all(|id| id == &[0u8; 8]) {
            tracing::warn!(
                dest = %dest,
                "REALITY short_ids contains only empty/all-zero entries"
            );
        }
        Ok(Self {
            dest,
            private_key,
            short_ids,
            server_names,
            max_time_diff_secs: MAX_TIME_DIFF_SECS,
        })
    }

    pub(crate) fn with_max_time_diff_secs(mut self, secs: i64) -> Self {
        self.max_time_diff_secs = secs.max(1);
        self
    }
}

pub(crate) enum RealityAcceptResult {
    Authenticated(tokio_boring::SslStream<PrependStream<TcpStream>>),
    /// Connection was transparently proxied to `reality_dest` and completed.
    FallbackHandled,
}

/// Read the initial TLS record, authenticate REALITY, and either complete a
/// BoringSSL TLS 1.3 handshake or fall back transparently to `cfg.dest`.
pub(crate) async fn accept(
    mut stream: TcpStream,
    cfg: &RealityServerConfig,
) -> io::Result<RealityAcceptResult> {
    let handshake_deadline = tokio::time::Instant::now() + crate::DEFAULT_HANDSHAKE_TIMEOUT;
    let mut record_hdr = [0u8; 5];
    tokio::time::timeout_at(handshake_deadline, stream.read_exact(&mut record_hdr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "REALITY handshake timed out"))??;
    let record_len = u16::from_be_bytes([record_hdr[3], record_hdr[4]]) as usize;
    if record_hdr[0] != TLS_RECORD_HANDSHAKE || record_len == 0 || record_len > MAX_CLIENT_HELLO_LEN
    {
        let mut raw = Vec::with_capacity(5);
        raw.extend_from_slice(&record_hdr);
        fallback_splice(stream, &raw, &cfg.dest).await?;
        return Ok(RealityAcceptResult::FallbackHandled);
    }

    let mut raw = vec![0u8; 5 + record_len];
    raw[..5].copy_from_slice(&record_hdr);
    tokio::time::timeout_at(handshake_deadline, stream.read_exact(&mut raw[5..]))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "REALITY handshake timed out"))??;

    let handshake = &raw[5..];
    let Some(auth_key) = authenticate_client_hello(handshake, cfg) else {
        fallback_splice(stream, &raw, &cfg.dest).await?;
        return Ok(RealityAcceptResult::FallbackHandled);
    };

    let acceptor = build_ephemeral_acceptor(&auth_key).map_err(io::Error::other)?;
    let prepended = PrependStream::new(stream, raw);
    let tls_stream = tokio::time::timeout_at(
        handshake_deadline,
        tokio_boring::accept(&acceptor, prepended),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "REALITY handshake timed out"))?
    .map_err(|e| io::Error::other(format!("REALITY BoringSSL accept failed: {e}")))?;
    Ok(RealityAcceptResult::Authenticated(tls_stream))
}

async fn fallback_splice(client: TcpStream, initial: &[u8], dest: &str) -> io::Result<()> {
    fallback_splice_with_timeout(
        client,
        initial,
        dest,
        crate::DEFAULT_HANDSHAKE_TIMEOUT,
        crate::FALLBACK_SPLICE_IDLE_TIMEOUT,
    )
    .await
}

async fn fallback_splice_with_timeout(
    mut client: TcpStream,
    initial: &[u8],
    dest: &str,
    connect_timeout: Duration,
    idle_timeout: Duration,
) -> io::Result<()> {
    let mut remote = tokio::time::timeout(connect_timeout, TcpStream::connect(dest))
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "REALITY fallback connect timed out",
            )
        })??;
    let _ = remote.set_nodelay(true);
    tokio::time::timeout(connect_timeout, remote.write_all(initial))
        .await
        .map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, "REALITY fallback write timed out")
        })??;
    let _ = copy_bidirectional_idle_timeout(&mut client, &mut remote, idle_timeout).await;
    Ok(())
}

async fn copy_bidirectional_idle_timeout<A, B>(
    a: &mut A,
    b: &mut B,
    idle_timeout: Duration,
) -> io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let mut a_buf = [0u8; 16 * 1024];
    let mut b_buf = [0u8; 16 * 1024];
    let mut a_eof = false;
    let mut b_eof = false;
    let sleep = tokio::time::sleep(idle_timeout);
    tokio::pin!(sleep);

    while !(a_eof && b_eof) {
        tokio::select! {
            _ = &mut sleep => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "REALITY fallback splice idle timeout",
                ));
            }
            res = a.read(&mut a_buf), if !a_eof => {
                match res? {
                    0 => {
                        a_eof = true;
                        let _ = b.shutdown().await;
                    }
                    n => {
                        tokio::time::timeout(idle_timeout, b.write_all(&a_buf[..n]))
                            .await
                            .map_err(|_| io::Error::new(
                                io::ErrorKind::TimedOut,
                                "REALITY fallback splice write timed out",
                            ))??;
                        sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                    }
                }
            }
            res = b.read(&mut b_buf), if !b_eof => {
                match res? {
                    0 => {
                        b_eof = true;
                        let _ = a.shutdown().await;
                    }
                    n => {
                        tokio::time::timeout(idle_timeout, a.write_all(&b_buf[..n]))
                            .await
                            .map_err(|_| io::Error::new(
                                io::ErrorKind::TimedOut,
                                "REALITY fallback splice write timed out",
                            ))??;
                        sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                    }
                }
            }
        }
    }
    Ok(())
}

struct ParsedClientHello<'a> {
    random: &'a [u8; 32],
    session_id_offset: usize,
    session_id: &'a [u8; 32],
    sni: Option<&'a str>,
    x25519_pub: [u8; 32],
}

fn parse_client_hello(hs: &[u8]) -> Option<ParsedClientHello<'_>> {
    if hs.len() < 4 + 2 + 32 + 1 || hs[0] != TLS_HANDSHAKE_CLIENT_HELLO {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    if 4 + hs_len > hs.len() {
        return None;
    }
    let body = &hs[4..4 + hs_len];
    let mut pos = 2; // legacy_version
    let random: &[u8; 32] = body.get(pos..pos + 32)?.try_into().ok()?;
    pos += 32;

    let sid_len = *body.get(pos)? as usize;
    pos += 1;
    if sid_len != 32 {
        return None;
    }
    let session_id_offset = 4 + pos;
    let session_id: &[u8; 32] = body.get(pos..pos + 32)?.try_into().ok()?;
    pos += 32;

    // cipher_suites
    let cs_len = u16::from_be_bytes(body.get(pos..pos + 2)?.try_into().ok()?) as usize;
    pos += 2 + cs_len;
    // compression_methods
    let comp_len = *body.get(pos)? as usize;
    pos += 1 + comp_len;
    // extensions
    let ext_total = u16::from_be_bytes(body.get(pos..pos + 2)?.try_into().ok()?) as usize;
    pos += 2;
    let ext_end = pos.checked_add(ext_total)?;
    if ext_end > body.len() {
        return None;
    }

    let mut sni: Option<&str> = None;
    let mut x25519_pub: Option<[u8; 32]> = None;

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        let ext_data = body.get(pos..pos + ext_len)?;
        pos += ext_len;

        match ext_type {
            EXT_SERVER_NAME if ext_data.len() >= 5 => {
                let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                if 2 + list_len <= ext_data.len() && ext_data[2] == 0 {
                    let name_len = u16::from_be_bytes([ext_data[3], ext_data[4]]) as usize;
                    if let Some(raw_sni) = ext_data.get(5..5 + name_len) {
                        sni = std::str::from_utf8(raw_sni).ok();
                    }
                }
            }
            EXT_KEY_SHARE if ext_data.len() >= 2 => {
                let shares_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                let mut sp = 2;
                let se = (2 + shares_len).min(ext_data.len());
                while sp + 4 <= se {
                    let group = u16::from_be_bytes([ext_data[sp], ext_data[sp + 1]]);
                    let klen = u16::from_be_bytes([ext_data[sp + 2], ext_data[sp + 3]]) as usize;
                    sp += 4;
                    let kdata = ext_data.get(sp..sp + klen)?;
                    sp += klen;
                    if group == GROUP_X25519 && klen == 32 {
                        x25519_pub = kdata.try_into().ok();
                    } else if group == GROUP_X25519_MLKEM768 && klen == 1216 && x25519_pub.is_none()
                    {
                        // X25519MLKEM768: 1184B ML-KEM-768 encapsulation key + 32B X25519 key.
                        x25519_pub = kdata[1184..1216].try_into().ok();
                    }
                }
            }
            _ => {}
        }
    }

    Some(ParsedClientHello {
        random,
        session_id_offset,
        session_id,
        sni,
        x25519_pub: x25519_pub?,
    })
}

fn is_all_zero_secret(secret: &[u8]) -> bool {
    secret.is_empty() || secret.iter().fold(0u8, |acc, &b| acc | b) == 0
}

fn authenticate_client_hello(hs: &[u8], cfg: &RealityServerConfig) -> Option<[u8; 32]> {
    let parsed = parse_client_hello(hs)?;

    if !cfg.server_names.is_empty() {
        let sni = parsed.sni?;
        if !cfg
            .server_names
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(sni))
        {
            return None;
        }
    }

    // X25519 ECDH via BoringSSL (wrap raw 32B keys in RFC 8410 PKCS#8 / SPKI DER).
    let mut priv_der = [0u8; 48];
    priv_der[..16].copy_from_slice(&[
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04,
        0x20,
    ]);
    priv_der[16..].copy_from_slice(&cfg.private_key);
    let mut pub_der = [0u8; 44];
    pub_der[..12].copy_from_slice(&[
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00,
    ]);
    pub_der[12..].copy_from_slice(&parsed.x25519_pub);
    let priv_pkey = PKey::private_key_from_der(&priv_der).ok()?;
    let peer_pkey = PKey::public_key_from_der(&pub_der).ok()?;
    let mut deriver = Deriver::new(&priv_pkey).ok()?;
    deriver.set_peer(&peer_pkey).ok()?;
    let shared = deriver.derive_to_vec().ok()?;
    if is_all_zero_secret(&shared) {
        tracing::warn!("REALITY rejected all-zero X25519 shared secret");
        return None;
    }

    // HKDF-SHA256(ikm = shared, salt = random[..20], info = "REALITY") -> auth_key[32]
    let hk = Hkdf::<Sha256>::new(Some(&parsed.random[..20]), &shared);
    let mut auth_key = [0u8; 32];
    hk.expand(b"REALITY", &mut auth_key).ok()?;

    // Zero out the 32-byte session_id in the ClientHello handshake message for AAD.
    let mut aad = hs.to_vec();
    aad[parsed.session_id_offset..parsed.session_id_offset + 32].fill(0);

    let mut plain = [0u8; 16];
    plain.copy_from_slice(&parsed.session_id[..16]);
    let tag = &parsed.session_id[16..32];
    let nonce = &parsed.random[20..32];

    let aead = AeadCtx::new_default_tag(&AeadAlgorithm::aes_256_gcm(), &auth_key).ok()?;
    aead.open_in_place(nonce, &mut plain, tag, &aad).ok()?;

    // Plaintext layout: [ver_x, ver_y, ver_z, 0, timestamp_u32_be(4..8), short_id(8..16)]
    let client_ts = u32::from_be_bytes(plain[4..8].try_into().ok()?) as i64;
    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    if (now_ts - client_ts).abs() > cfg.max_time_diff_secs {
        return None;
    }

    let short_id = &plain[8..16];
    if !cfg.short_ids.iter().any(|allowed| allowed == short_id) {
        return None;
    }

    Some(auth_key)
}

fn build_ephemeral_acceptor(auth_key: &[u8; 32]) -> anyhow::Result<SslAcceptor> {
    let pkey = PKey::generate(Id::ED25519)?;
    let mut raw_pub = [0u8; 32];
    pkey.raw_public_key(&mut raw_pub)?;

    let mut mac =
        Hmac::<Sha512>::new_from_slice(auth_key).expect("HMAC-SHA512 accepts 32-byte key");
    mac.update(&raw_pub);
    let hmac_sig = mac.finalize().into_bytes();

    let cert_der = build_reality_x509_der(&raw_pub, hmac_sig.as_slice());
    let cert = X509::from_der(&cert_der).context("parse synthesized REALITY X.509 cert")?;

    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
    builder.set_min_proto_version(Some(SslVersion::TLS1_3))?;
    builder.set_max_proto_version(Some(SslVersion::TLS1_3))?;
    builder.set_certificate(&cert)?;
    builder.set_private_key(&pkey)?;
    Ok(builder.build())
}

/// Build a minimal X.509 v3 DER certificate carrying `ed25519_pub` (32B) and
/// `signature` (64B HMAC-SHA512), matching Xray/sing-box/honk REALITY verification.
fn build_reality_x509_der(ed25519_pub: &[u8; 32], signature: &[u8]) -> Vec<u8> {
    // OID 1.3.101.112 (id-Ed25519): 06 03 2B 65 70
    let ed25519_alg = der_tlv(0x30, &[0x06, 0x03, 0x2b, 0x65, 0x70]);

    // Version [0] EXPLICIT INTEGER 2 (v3)
    let version = der_tlv(0xa0, &der_tlv(0x02, &[0x02]));
    // Serial number: INTEGER 1
    let serial = der_tlv(0x02, &[0x01]);
    // Empty issuer & subject DN: SEQUENCE {}
    let empty_name = der_tlv(0x30, &[]);
    // Validity: UTCTime 2024-01-01 to 2035-01-01
    let mut validity_inner = Vec::new();
    validity_inner.extend_from_slice(&der_tlv(0x17, b"240101000000Z"));
    validity_inner.extend_from_slice(&der_tlv(0x17, b"350101000000Z"));
    let validity = der_tlv(0x30, &validity_inner);

    // SubjectPublicKeyInfo: SEQUENCE { ed25519_alg, BIT STRING (0x00 || pub) }
    let mut pub_bits = Vec::with_capacity(33);
    pub_bits.push(0x00);
    pub_bits.extend_from_slice(ed25519_pub);
    let mut spki_inner = Vec::new();
    spki_inner.extend_from_slice(&ed25519_alg);
    spki_inner.extend_from_slice(&der_tlv(0x03, &pub_bits));
    let spki = der_tlv(0x30, &spki_inner);

    let mut tbs_inner = Vec::new();
    tbs_inner.extend_from_slice(&version);
    tbs_inner.extend_from_slice(&serial);
    tbs_inner.extend_from_slice(&ed25519_alg);
    tbs_inner.extend_from_slice(&empty_name);
    tbs_inner.extend_from_slice(&validity);
    tbs_inner.extend_from_slice(&empty_name);
    tbs_inner.extend_from_slice(&spki);
    let tbs = der_tlv(0x30, &tbs_inner);

    let mut sig_bits = Vec::with_capacity(1 + signature.len());
    sig_bits.push(0x00);
    sig_bits.extend_from_slice(signature);
    let sig_tlv = der_tlv(0x03, &sig_bits);

    let mut cert_inner = Vec::new();
    cert_inner.extend_from_slice(&tbs);
    cert_inner.extend_from_slice(&ed25519_alg);
    cert_inner.extend_from_slice(&sig_tlv);
    der_tlv(0x30, &cert_inner)
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + value.len());
    out.push(tag);
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(value);
    out
}

fn decode_b64_flexible(raw: &str) -> anyhow::Result<Vec<u8>> {
    let trimmed = raw.trim();
    for engine in [
        &general_purpose::URL_SAFE_NO_PAD,
        &general_purpose::URL_SAFE,
        &general_purpose::STANDARD_NO_PAD,
        &general_purpose::STANDARD,
    ] {
        if let Ok(bytes) = engine.decode(trimmed) {
            return Ok(bytes);
        }
    }
    anyhow::bail!("invalid base64")
}

fn parse_short_id(hex: &str) -> anyhow::Result<[u8; 8]> {
    let hex = hex.trim();
    anyhow::ensure!(
        hex.len() <= 16 && hex.len().is_multiple_of(2),
        "reality_short_id must be even-length hex <= 16 chars"
    );
    let mut out = [0u8; 8];
    for (i, pair) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(pair[0]).ok_or_else(|| anyhow::anyhow!("invalid short_id hex"))?;
        let lo = hex_nibble(pair[1]).ok_or_else(|| anyhow::anyhow!("invalid short_id hex"))?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Replays already-read prefix bytes before delegating reads to `inner`.
pub(crate) struct PrependStream<S> {
    inner: S,
    prefix: Vec<u8>,
    offset: usize,
}

impl<S> std::fmt::Debug for PrependStream<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrependStream")
            .field(
                "remaining",
                &(self.prefix.len().saturating_sub(self.offset)),
            )
            .finish_non_exhaustive()
    }
}

impl<S> PrependStream<S> {
    pub(crate) fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            prefix,
            offset: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrependStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() {
            let remaining = &self.prefix[self.offset..];
            let n = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..n]);
            self.offset += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrependStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_all_zero_x25519_shared_secret() {
        assert!(is_all_zero_secret(&[]));
        assert!(is_all_zero_secret(&[0u8; 32]));
        let mut s = [0u8; 32];
        s[0] = 1;
        assert!(!is_all_zero_secret(&s));
        let mut s = [0u8; 32];
        s[15] = 0x80;
        assert!(!is_all_zero_secret(&s));
        let mut s = [0u8; 32];
        s[31] = 0x01;
        assert!(!is_all_zero_secret(&s));
    }

    #[test]
    fn builds_valid_ed25519_reality_x509_with_hmac_signature() {
        let auth_key = [0x42u8; 32];
        let pkey = PKey::generate(Id::ED25519).unwrap();
        let mut raw_pub = [0u8; 32];
        pkey.raw_public_key(&mut raw_pub).unwrap();
        let mut mac = Hmac::<Sha512>::new_from_slice(&auth_key).unwrap();
        mac.update(&raw_pub);
        let expected_sig = mac.finalize().into_bytes();

        let der = build_reality_x509_der(&raw_pub, expected_sig.as_slice());
        let cert = X509::from_der(&der).expect("BoringSSL parses synthesized REALITY cert");
        assert_eq!(cert.public_key().unwrap().id(), Id::ED25519);
        assert_eq!(cert.signature().as_slice(), expected_sig.as_slice());
    }

    #[tokio::test]
    async fn fallback_splice_idle_timeout_terminates_idle_connection() {
        let (mut a_srv, _a_cli) = tokio::io::duplex(1024);
        let (mut b_srv, _b_cli) = tokio::io::duplex(1024);
        let err = tokio::time::timeout(
            Duration::from_secs(2),
            copy_bidirectional_idle_timeout(&mut a_srv, &mut b_srv, Duration::from_millis(50)),
        )
        .await
        .expect("idle timeout must fire promptly")
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);

        let dest_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest_addr = dest_listener.local_addr().unwrap();
        let dest_task = tokio::spawn(async move {
            let (mut remote, _) = dest_listener.accept().await.unwrap();
            let mut init = [0u8; 5];
            remote.read_exact(&mut init).await.unwrap();
            assert_eq!(&init, b"GET /");
            // Stay idle until fallback_splice closes the connection on timeout.
            let mut eof = [0u8; 1];
            let n = remote.read(&mut eof).await.unwrap();
            assert_eq!(n, 0);
        });

        let front_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_addr = front_listener.local_addr().unwrap();
        let (client_hold, accepted) =
            tokio::join!(TcpStream::connect(front_addr), front_listener.accept());
        let _client_hold = client_hold.unwrap();
        let (server_side, _) = accepted.unwrap();

        tokio::time::timeout(
            Duration::from_secs(2),
            fallback_splice_with_timeout(
                server_side,
                b"GET /",
                &dest_addr.to_string(),
                Duration::from_secs(1),
                Duration::from_millis(50),
            ),
        )
        .await
        .expect("fallback_splice_with_timeout must terminate idle connection")
        .unwrap();

        tokio::time::timeout(Duration::from_secs(2), dest_task)
            .await
            .expect("dest peer must observe EOF after idle timeout")
            .unwrap();
    }
}
