//! REALITY client handshake for VLESS+REALITY (xtls-rprx-vision) outbounds.
//!
//! Byte layout and key schedule follow Xray-core
//! `transport/internet/reality/reality.go`: the ephemeral X25519 private key
//! is preset into the ClientHello key_share (patched BoringSSL hook), and
//! the legacy session_id carries
//! `AES-256-GCM(authKey).Seal(version | 0x00 | timestamp | short_id)` where
//! `authKey = HKDF-SHA256(shared, salt = client_random[..20], "REALITY")`
//! and the AAD is the whole ClientHello with the session_id slot zeroed.
//!
//! Server authentication replaces PKI: a REALITY server presents an ed25519
//! certificate whose signature equals
//! `HMAC-SHA512(authKey, ed25519_raw_public_key)`. An ordinary mask-target
//! certificate does not satisfy this check, even if it is PKI-valid.
//! Authentication failure never yields an ordinary TLS proxy connection.

use std::ffi::c_void;
use std::os::raw::{c_int, c_long};
use std::sync::LazyLock;

use anyhow::Context as _;
use base64::Engine as _;
use base64::engine::general_purpose;
use boring::error::ErrorStack;
use boring::pkey::Id;
use boring::ssl::SslRef;
use foreign_types::ForeignTypeRef as _;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use honk_config::node::Node;
use sha2::{Sha256, Sha512};

use crate::tls::TlsStream;

const HKDF_INFO: &[u8] = b"REALITY";
const SESSION_ID_OFFSET: usize = 39;
const SESSION_ID_LEN: usize = 32;
const HELLO_RETRY_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// Parsed REALITY handshake parameters for one node.
#[derive(Clone, Debug, Default)]
pub struct RealityConfig {
    /// Server's X25519 public key (share-link `pbk`, base64url-decoded).
    pub public_key: [u8; 32],
    /// Share-link `sid`, right-zero-padded to 8 bytes.
    pub short_id: [u8; 8],
    /// SNI sent in the ClientHello (`node.sni`, falling back to the host).
    pub server_name: String,
    /// Optional post-quantum ML-DSA-65 public verification key (`pqv`).
    pub mldsa65_verify: Option<[u8; honk_config::node::MLDSA65_VERIFY_KEY_LEN]>,
    /// Optional TLS 1.3 cipher suite allowlist enforced after ServerHello.
    pub cipher_suites: Vec<u16>,
    /// Per-node TLS fragmentation policy merged with globals at handshake time.
    #[doc(hidden)]
    pub fragment: crate::tls::fragment::NodeFragmentPolicy,
}

#[derive(Debug, thiserror::Error)]
#[error("REALITY server presented a real certificate (potential MITM or redirection)")]
pub struct RealityMaskCertificate;

/// REALITY parameters from a node, or `None` when the node is not REALITY.
///
/// Like pinSHA256, these keys are security assertions: an unparseable
/// public key or short id fails closed instead of degrading the handshake.
pub fn parse_reality_config(node: &Node) -> anyhow::Result<Option<RealityConfig>> {
    let Some(tls) = node.tls() else {
        return Ok(None);
    };
    let Some(encoded) = tls
        .effective_reality_public_key()
        .map_err(anyhow::Error::msg)?
    else {
        return Ok(None);
    };
    let public_key = decode_public_key(encoded).ok_or_else(|| {
        anyhow::anyhow!(
            "node '{}': invalid reality_public_key (expected a base64url 32-byte X25519 key)",
            node.name
        )
    })?;
    let short_id =
        parse_short_id(tls.reality_short_id.as_deref().unwrap_or("")).ok_or_else(|| {
            anyhow::anyhow!(
                "node '{}': invalid reality_short_id (expected even-length hex, at most 8 bytes)",
                node.name
            )
        })?;
    let mldsa65_verify = tls
        .reality_mldsa65_verify
        .as_deref()
        .map(|encoded| {
            honk_config::node::decode_reality_mldsa65_verify(encoded).ok_or_else(|| {
                anyhow::anyhow!(
                    "node '{}': invalid reality_mldsa65_verify (expected a base64url 1952-byte ML-DSA-65 key)",
                    node.name
                )
            })
        })
        .transpose()?;
    let mut cipher_suites = Vec::with_capacity(tls.reality_cipher_suites.len());
    for suite in &tls.reality_cipher_suites {
        let id = honk_config::node::reality_cipher_suite_id(suite).ok_or_else(|| {
            anyhow::anyhow!(
                "node '{}': unsupported REALITY cipher suite '{}'",
                node.name,
                suite
            )
        })?;
        if !cipher_suites.contains(&id) {
            cipher_suites.push(id);
        }
    }
    let server_name = tls
        .sni
        .clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| node.host.clone());
    Ok(Some(RealityConfig {
        public_key,
        short_id,
        server_name,
        mldsa65_verify,
        cipher_suites,
        fragment: crate::tls::fragment::NodeFragmentPolicy::from_tls_options(tls),
    }))
}

/// TLS client handshake with a REALITY server over `stream`, including the
/// post-handshake ed25519 server authentication (fail-closed).
pub async fn reality_connect<S>(
    stream: S,
    config: &RealityConfig,
    chrome: bool,
) -> anyhow::Result<TlsStream<S>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    reality_connect_with_key_shares(stream, config, chrome, true, None).await
}

pub async fn reality_connect_with_key_shares<S>(
    stream: S,
    config: &RealityConfig,
    chrome: bool,
    hybrid: bool,
    alpn: Option<&[u8]>,
) -> anyhow::Result<TlsStream<S>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    reality_connect_with_key_shares_and_retainer(stream, config, chrome, hybrid, alpn, |_| None)
        .await
}

pub async fn reality_connect_with_key_shares_and_retainer<S>(
    stream: S,
    config: &RealityConfig,
    chrome: bool,
    hybrid: bool,
    alpn: Option<&[u8]>,
    retain_error: fn(&std::io::Error) -> Option<std::io::Error>,
) -> anyhow::Result<TlsStream<S>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let connector = crate::tls::build_reality_connector(chrome)?;
    let mut cfg = connector.configure()?;
    if let Some(alpn) = alpn {
        cfg.set_alpn_protos(alpn)?;
    }
    if chrome {
        cfg.set_permute_extensions(true);
        // Real Chrome GREASEs ECH whenever it holds no ECH keys.
        cfg.set_enable_ech_grease(true);
        crate::tls::add_chrome_alps(&mut cfg)?;
    }
    setup_reality_ssl(&cfg, config, hybrid)?;
    let policy = config
        .fragment
        .merge(crate::tls::fragment::global_fragment_policy());
    let stream = crate::tls::fragment::FragmentStream::new(stream, policy);
    let tls = tokio_boring::connect(cfg, &config.server_name, stream)
        .await
        .map_err(|e| {
            let context = format!("REALITY handshake with {} failed", config.server_name);
            match e.as_io_error().and_then(retain_error) {
                Some(cause) => anyhow::Error::new(cause).context(context),
                None => anyhow::anyhow!("{context}: {e}"),
            }
        })?;
    let state = unsafe {
        boring_sys::SSL_get_ex_data(tls.ssl().as_ptr(), reality_ex_index())
            .cast::<RealityHandshake>()
    };
    anyhow::ensure!(
        !state.is_null(),
        "REALITY ClientHello fixup state missing (callback never ran?)"
    );
    let state_ref = unsafe { &*state };
    verify_server_certificate(tls.ssl(), config, state_ref)?;
    Ok(tls)
}

fn decode_public_key(encoded: &str) -> Option<[u8; 32]> {
    for engine in [
        &general_purpose::URL_SAFE_NO_PAD,
        &general_purpose::URL_SAFE,
        &general_purpose::STANDARD_NO_PAD,
        &general_purpose::STANDARD,
    ] {
        if let Ok(bytes) = engine.decode(encoded)
            && let Ok(key) = <[u8; 32]>::try_from(bytes.as_slice())
        {
            return Some(key);
        }
    }
    None
}

/// Empty short id is valid (all zeros); anything else must be even-length
/// hex of at most 8 bytes, right-zero-padded.
fn parse_short_id(s: &str) -> Option<[u8; 8]> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) || s.len() > 16 {
        return None;
    }
    let mut out = [0u8; 8];
    for (i, b) in out.iter_mut().enumerate().take(s.len() / 2) {
        *b = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

/// Session id + auth key for one ClientHello. `aad` is the full handshake
/// message with the session_id slot already zeroed. Separated from the
/// callback so the byte-level construction stays unit-testable.
fn reality_session_id(
    eph_priv: &[u8; 32],
    server_pub: &[u8; 32],
    client_random: &[u8; 32],
    short_id: &[u8; 8],
    timestamp: u32,
    aad: &[u8],
) -> Option<([u8; 32], [u8; 32])> {
    let mut shared = [0u8; 32];
    let ok =
        unsafe { boring_sys::X25519(shared.as_mut_ptr(), eph_priv.as_ptr(), server_pub.as_ptr()) };
    if ok != 1 {
        return None;
    }
    let hkdf = Hkdf::<Sha256>::new(Some(&client_random[..20]), &shared);
    let mut auth_key = [0u8; 32];
    hkdf.expand(HKDF_INFO, &mut auth_key).ok()?;

    let mut plain = [0u8; 16];
    // Client version: servers reject one below their minClientVer. 1.8.2 is what sing-box and mihomo send.
    plain[..3].copy_from_slice(&[1, 8, 2]);
    plain[4..8].copy_from_slice(&timestamp.to_be_bytes());
    plain[8..].copy_from_slice(short_id);

    let ctx =
        boring::aead::AeadCtx::new_default_tag(&boring::aead::Algorithm::aes_256_gcm(), &auth_key)
            .ok()?;
    let mut tag = [0u8; 16];
    ctx.seal_in_place(&client_random[20..32], &mut plain, &mut tag, aad)
        .ok()?;
    let mut session_id = [0u8; 32];
    session_id[..16].copy_from_slice(&plain);
    session_id[16..].copy_from_slice(&tag);
    Some((session_id, auth_key))
}

/// Per-connection authentication state owned by the SSL object. REALITY seals
/// exactly one ClientHello: resealing after HRR would reuse the GCM key/nonce.
struct RealityHandshake {
    eph_priv: [u8; 32],
    server_pub: [u8; 32],
    short_id: [u8; 8],
    auth_key: [u8; 32],
    sealed: bool,
    capture_hellos: bool,
    client_hello: Option<Vec<u8>>,
    server_hello: Option<Vec<u8>>,
    rejected_hrr: bool,
}

fn reality_ex_index() -> c_int {
    static INDEX: LazyLock<c_int> = LazyLock::new(|| unsafe {
        boring_sys::SSL_get_ex_new_index(
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            None,
            Some(reality_state_free),
        )
    });
    *INDEX
}

unsafe extern "C" fn reality_state_free(
    _parent: *mut c_void,
    ptr: *mut c_void,
    _ad: *mut boring_sys::CRYPTO_EX_DATA,
    _index: c_int,
    _argl: c_long,
    _argp: *mut c_void,
) {
    if !ptr.is_null() {
        drop(unsafe { Box::from_raw(ptr.cast::<RealityHandshake>()) });
    }
}

/// Rewrites the serialized ClientHello in place (patched BoringSSL hook;
/// `reality/wire_tests.rs` verifies the production wire layout):
/// [0..4] handshake header, [4..6] legacy_version, [6..38] client_random,
/// [38] session_id_len, [39..71] session_id. Returning 0 aborts the
/// handshake — a REALITY ClientHello must never go out unauthenticated.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub extern "C" fn reality_fixup_cb(
    ssl: *mut boring_sys::SSL,
    msg: *mut u8,
    msg_len: usize,
) -> c_int {
    unsafe {
        let state = boring_sys::SSL_get_ex_data(ssl, reality_ex_index()).cast::<RealityHandshake>();
        if state.is_null() || msg.is_null() || msg_len < SESSION_ID_OFFSET + SESSION_ID_LEN {
            return 0;
        }
        let state = &mut *state;
        if state.sealed {
            return 0;
        }
        let msg = std::slice::from_raw_parts_mut(msg, msg_len);
        if msg[0] != 1 || msg[38] != SESSION_ID_LEN as u8 {
            return 0;
        }
        let mut client_random = [0u8; 32];
        client_random.copy_from_slice(&msg[6..38]);
        msg[SESSION_ID_OFFSET..SESSION_ID_OFFSET + SESSION_ID_LEN].fill(0);
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0);
        match reality_session_id(
            &state.eph_priv,
            &state.server_pub,
            &client_random,
            &state.short_id,
            timestamp,
            msg,
        ) {
            Some((session_id, auth_key)) => {
                msg[SESSION_ID_OFFSET..SESSION_ID_OFFSET + SESSION_ID_LEN]
                    .copy_from_slice(&session_id);
                state.auth_key = auth_key;
                state.sealed = true;
                if state.capture_hellos {
                    state.client_hello = Some(msg.to_vec());
                }
                1
            }
            None => 0,
        }
    }
}

unsafe extern "C" fn reality_msg_callback(
    write_p: c_int,
    _version: c_int,
    content_type: c_int,
    buf: *const c_void,
    len: usize,
    ssl: *mut boring_sys::SSL,
    _arg: *mut c_void,
) {
    // Only incoming TLS handshake records carry ServerHello with 4-byte header.
    if write_p != 0 || content_type != 22 || buf.is_null() || len < 38 || ssl.is_null() {
        return;
    }
    unsafe {
        let state = boring_sys::SSL_get_ex_data(ssl, reality_ex_index()).cast::<RealityHandshake>();
        if state.is_null() {
            return;
        }
        let state = &mut *state;
        if !state.capture_hellos {
            return;
        }
        let msg = std::slice::from_raw_parts(buf.cast::<u8>(), len);
        if msg[0] != 2 {
            return;
        }
        if msg[6..38] == HELLO_RETRY_RANDOM || state.server_hello.is_some() {
            state.rejected_hrr = true;
            return;
        }
        state.server_hello = Some(msg.to_vec());
    }
}

pub fn setup_reality_ssl(ssl: &SslRef, config: &RealityConfig, hybrid: bool) -> anyhow::Result<()> {
    // CertificateVerify still needs an offered Ed25519 signature scheme even
    // when ordinary chain verification is disabled. This deliberately differs
    // from the Chrome-derived list; it is not an exact browser fingerprint.
    let sigalgs = c"ed25519:ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:\
ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512";
    let ok = unsafe { boring_sys::SSL_set1_sigalgs_list(ssl.as_ptr(), sigalgs.as_ptr()) };
    if ok != 1 {
        return Err(ErrorStack::get()).context("SSL_set1_sigalgs_list");
    }
    let mut state = Box::new(RealityHandshake {
        eph_priv: [0u8; 32],
        server_pub: config.public_key,
        short_id: config.short_id,
        auth_key: [0u8; 32],
        sealed: false,
        capture_hellos: config.mldsa65_verify.is_some(),
        client_hello: None,
        server_hello: None,
        rejected_hrr: false,
    });
    let ok = unsafe { boring_sys::RAND_bytes(state.eph_priv.as_mut_ptr(), state.eph_priv.len()) };
    if ok != 1 {
        return Err(ErrorStack::get()).context("RAND_bytes");
    }
    // Preset the ephemeral key so the key_share extension carries its public
    // half; the server reads it back out of the ClientHello.
    let ok = unsafe {
        boring_sys::SSL_set1_client_x25519_private_key(ssl.as_ptr(), state.eph_priv.as_ptr())
    };
    if ok != 1 {
        return Err(ErrorStack::get()).context("SSL_set1_client_x25519_private_key");
    }
    // New REALITY servers require the hybrid share first, but authenticate
    // against the preset standalone X25519 share when both are present.
    let groups = if hybrid {
        c"X25519MLKEM768:X25519"
    } else {
        c"X25519"
    };
    let ok = unsafe { boring_sys::SSL_set1_groups_list(ssl.as_ptr(), groups.as_ptr()) };
    if ok != 1 {
        return Err(ErrorStack::get()).context("SSL_set1_groups_list");
    }
    if hybrid {
        crate::tls::set_chrome_key_shares_ssl_ref(ssl)?;
    }
    let ok = unsafe {
        boring_sys::SSL_set_ex_data(
            ssl.as_ptr(),
            reality_ex_index(),
            Box::into_raw(state).cast(),
        )
    };
    if ok != 1 {
        return Err(ErrorStack::get()).context("SSL_set_ex_data");
    }
    if config.mldsa65_verify.is_some() {
        unsafe {
            boring_sys::SSL_set_msg_callback(ssl.as_ptr(), Some(reality_msg_callback));
            boring_sys::SSL_set_msg_callback_arg(ssl.as_ptr(), std::ptr::null_mut());
        }
    }
    unsafe { boring_sys::SSL_set_client_hello_fixup_cb(ssl.as_ptr(), Some(reality_fixup_cb)) };
    Ok(())
}

/// REALITY server authentication: the Ed25519 leaf signature must equal
/// HMAC-SHA512(authKey, raw public key), plus optional ML-DSA-65 extension
/// verification and TLS 1.3 cipher suite enforcement.
fn verify_server_certificate(
    ssl: &SslRef,
    config: &RealityConfig,
    state: &RealityHandshake,
) -> anyhow::Result<()> {
    let cert = ssl
        .peer_certificate()
        .context("REALITY server presented no certificate")?;
    let pkey = cert.public_key()?;
    if pkey.id() != Id::ED25519 {
        return Err(RealityMaskCertificate.into());
    }
    let mut raw_pub = [0u8; 32];
    let raw_pub = pkey
        .raw_public_key(&mut raw_pub)
        .context("read ed25519 public key")?;
    let mut mac =
        Hmac::<Sha512>::new_from_slice(&state.auth_key).expect("HMAC accepts any key length");
    mac.update(raw_pub);
    mac.verify_slice(cert.signature().as_slice()).map_err(|_| {
        anyhow::anyhow!("REALITY certificate authentication failed (potential MITM or redirection)")
    })?;
    if let Some(verify_key) = &config.mldsa65_verify {
        anyhow::ensure!(
            !state.rejected_hrr,
            "REALITY ML-DSA-65 rejected HelloRetryRequest"
        );
        let client_hello = state
            .client_hello
            .as_deref()
            .context("REALITY ML-DSA-65 missing ClientHello transcript")?;
        let server_hello = state
            .server_hello
            .as_deref()
            .context("REALITY ML-DSA-65 missing ServerHello transcript")?;
        verify_mldsa65_extension(
            &cert,
            &state.auth_key,
            raw_pub,
            client_hello,
            server_hello,
            verify_key,
        )?;
    }
    if !config.cipher_suites.is_empty() {
        let cipher = ssl
            .current_cipher()
            .context("REALITY missing negotiated cipher suite")?;
        let suite_id = unsafe { boring_sys::SSL_CIPHER_get_protocol_id(cipher.as_ptr()) };
        anyhow::ensure!(
            config.cipher_suites.contains(&suite_id),
            "REALITY negotiated cipher suite 0x{suite_id:04x} is not permitted"
        );
    }
    Ok(())
}

fn verify_mldsa65_extension(
    cert: &boring::x509::X509Ref,
    auth_key: &[u8; 32],
    ed25519_pub: &[u8],
    client_hello: &[u8],
    server_hello: &[u8],
    verify_key_bytes: &[u8; honk_config::node::MLDSA65_VERIFY_KEY_LEN],
) -> anyhow::Result<()> {
    let cert_ptr = cert.as_ptr();
    let count = unsafe { boring_sys::X509_get_ext_count(cert_ptr) };
    let mut found_sig: Option<&[u8]> = None;
    for index in 0..count {
        let ext = unsafe { boring_sys::X509_get_ext(cert_ptr, index) };
        if ext.is_null() {
            continue;
        }
        let oid = unsafe { boring_sys::X509_EXTENSION_get_object(ext) };
        if oid.is_null() {
            continue;
        }
        let oid_bytes = unsafe {
            std::slice::from_raw_parts(boring_sys::OBJ_get0_data(oid), boring_sys::OBJ_length(oid))
        };
        if oid_bytes == [0u8] {
            anyhow::ensure!(found_sig.is_none(), "duplicate REALITY ML-DSA-65 extension");
            anyhow::ensure!(
                unsafe { boring_sys::X509_EXTENSION_get_critical(ext) } == 0,
                "REALITY ML-DSA-65 extension must not be critical"
            );
            let data = unsafe { boring_sys::X509_EXTENSION_get_data(ext) };
            anyhow::ensure!(!data.is_null(), "REALITY ML-DSA-65 extension data missing");
            let sig_len = unsafe { boring_sys::ASN1_STRING_length(data) };
            anyhow::ensure!(sig_len >= 0, "invalid REALITY ML-DSA-65 extension length");
            let sig_ptr = unsafe { boring_sys::ASN1_STRING_get0_data(data) };
            anyhow::ensure!(
                !sig_ptr.is_null(),
                "REALITY ML-DSA-65 extension bytes missing"
            );
            found_sig = Some(unsafe { std::slice::from_raw_parts(sig_ptr, sig_len as usize) });
        }
    }
    let signature =
        found_sig.context("REALITY ML-DSA-65 signature extension (OID 0.0) required")?;
    anyhow::ensure!(
        signature.len() == boring_sys::MLDSA65_SIGNATURE_BYTES as usize,
        "invalid REALITY ML-DSA-65 signature length"
    );

    let mut mac = Hmac::<Sha512>::new_from_slice(auth_key).expect("HMAC accepts any key length");
    mac.update(ed25519_pub);
    mac.update(client_hello);
    mac.update(server_hello);
    let digest = mac.finalize().into_bytes();

    let mut pk = std::mem::MaybeUninit::<boring_sys::MLDSA65_public_key>::uninit();
    let mut cbs = boring_sys::CBS {
        data: verify_key_bytes.as_ptr(),
        len: verify_key_bytes.len(),
    };
    let parsed = unsafe { boring_sys::MLDSA65_parse_public_key(pk.as_mut_ptr(), &mut cbs) };
    anyhow::ensure!(
        parsed == 1 && cbs.len == 0,
        "invalid REALITY ML-DSA-65 public key"
    );
    let pk = unsafe { pk.assume_init() };
    let verified = unsafe {
        boring_sys::MLDSA65_verify(
            &pk,
            signature.as_ptr(),
            signature.len(),
            digest.as_ptr(),
            digest.len(),
            std::ptr::null(),
            0,
        )
    };
    anyhow::ensure!(verified == 1, "REALITY ML-DSA-65 verification failed");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    }

    /// Cross-checked against an independent Go stdlib implementation
    /// (crypto/ecdh + crypto/hkdf + crypto/aes/cipher) of the reality.go
    /// key schedule.
    #[test]
    fn session_id_matches_reference_vector() {
        let eph_priv = [0x42u8; 32];
        let server_pub: [u8; 32] = general_purpose::URL_SAFE_NO_PAD
            .decode("ubLKoDOT4sSoWuztLwduKc9szHmp4lvmKbMk4-1O518")
            .unwrap()
            .try_into()
            .unwrap();
        let mut client_random = [0u8; 32];
        for (i, b) in client_random.iter_mut().enumerate() {
            *b = i as u8;
        }
        let short_id: [u8; 8] = [0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18];
        // Fake ClientHello: header, legacy_version, random, sid_len=32,
        // zeroed session_id slot, then arbitrary extension bytes.
        let mut msg = vec![0x01, 0x00, 0x00, 0x4d, 0x03, 0x03];
        msg.extend_from_slice(&client_random);
        msg.push(0x20);
        msg.extend_from_slice(&[0u8; 32]);
        msg.extend(0xa0u8..0xb0);

        let (session_id, auth_key) = reality_session_id(
            &eph_priv,
            &server_pub,
            &client_random,
            &short_id,
            1_754_300_000,
            &msg,
        )
        .unwrap();
        assert_eq!(
            auth_key.as_slice(),
            unhex("5becfd7970ef3964e9a57b8b5c5d45b6cb97644e88458e3c8d61f53e3ae4015e").as_slice()
        );
        assert_eq!(
            session_id.as_slice(),
            unhex("7cf7dbdbd3a5640bceef2afc7951caf688e887f4857ab2b59c1355022da4e0ff").as_slice()
        );
    }

    /// AAD covers the zeroed session_id slot: mutating any covered byte
    /// must change the seal.
    #[test]
    fn session_id_binds_full_client_hello() {
        let eph_priv = [0x42u8; 32];
        let server_pub = [0x07u8; 32];
        let client_random = [0x33u8; 32];
        let short_id = [0u8; 8];
        let mut msg = vec![0x01, 0x00, 0x00, 0x4d, 0x03, 0x03];
        msg.extend_from_slice(&client_random);
        msg.push(0x20);
        msg.extend_from_slice(&[0u8; 32]);
        msg.extend(0xa0u8..0xb0);
        let (sid_a, _) =
            reality_session_id(&eph_priv, &server_pub, &client_random, &short_id, 1, &msg).unwrap();
        msg[80] ^= 1;
        let (sid_b, _) =
            reality_session_id(&eph_priv, &server_pub, &client_random, &short_id, 1, &msg).unwrap();
        assert_ne!(sid_a, sid_b);
    }

    #[test]
    fn short_id_boundaries() {
        assert_eq!(parse_short_id("").unwrap(), [0u8; 8]);
        assert_eq!(parse_short_id("ab").unwrap(), [0xab, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            parse_short_id("a1b2c3d4e5f60718").unwrap(),
            [0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18]
        );
        assert!(parse_short_id("A1B2").is_some(), "uppercase hex is valid");
        assert!(parse_short_id("abc").is_none(), "odd-length hex");
        assert!(
            parse_short_id("a1b2c3d4e5f6071890").is_none(),
            "over 8 bytes"
        );
        assert!(parse_short_id("zz").is_none(), "non-hex");
    }

    #[test]
    fn public_key_decode_variants() {
        let lab = decode_public_key("ubLKoDOT4sSoWuztLwduKc9szHmp4lvmKbMk4-1O518");
        assert!(lab.is_some());
        let raw = [0x11u8; 32];
        assert_eq!(
            decode_public_key(&general_purpose::URL_SAFE.encode(raw)).unwrap(),
            raw
        );
        assert_eq!(
            decode_public_key(&general_purpose::STANDARD.encode(raw)).unwrap(),
            raw
        );
        assert!(decode_public_key("dG9vLXNob3J0").is_none(), "wrong length");
        assert!(decode_public_key("!!!").is_none());
    }

    fn reality_node() -> Node {
        Node {
            outbound: honk_config::node::OutboundConfig::Vless(Default::default()),
            ..Default::default()
        }
    }

    #[test]
    fn parse_config_none_without_reality_intent() {
        let mut node = reality_node();
        for enabled in [false, true] {
            node.tls_mut().unwrap().enabled = enabled;
            assert!(parse_reality_config(&node).unwrap().is_none());
        }
    }

    #[test]
    fn parse_config_rejects_reality_intent_without_nonblank_key() {
        for (key, short_id, spider_x) in [
            (Some(""), None, None),
            (Some(" \t"), None, None),
            (None, Some("a1b2"), None),
            (None, Some(""), None),
            (None, None, Some("/")),
            (None, None, Some("")),
        ] {
            let mut node = reality_node();
            let tls = node.tls_mut().unwrap();
            tls.reality_public_key = key.map(str::to_owned);
            tls.reality_short_id = short_id.map(str::to_owned);
            tls.reality_spider_x = spider_x.map(str::to_owned);
            assert!(parse_reality_config(&node).is_err());
        }
    }

    #[test]
    fn parse_config_sni_fallback_and_errors() {
        let mut node = reality_node();
        node.name = "r".into();
        node.host = "203.0.113.9".into();
        let tls = node.tls_mut().unwrap();
        tls.reality_public_key = Some("ubLKoDOT4sSoWuztLwduKc9szHmp4lvmKbMk4-1O518".into());
        tls.reality_short_id = Some("a1b2".into());
        let cfg = parse_reality_config(&node).unwrap().unwrap();
        assert_eq!(cfg.server_name, "203.0.113.9", "no sni: falls back to host");
        assert_eq!(cfg.short_id, [0xa1, 0xb2, 0, 0, 0, 0, 0, 0]);

        node.tls_mut().unwrap().sni = Some("dl.google.com".into());
        let cfg = parse_reality_config(&node).unwrap().unwrap();
        assert_eq!(cfg.server_name, "dl.google.com");

        for short_id in [None, Some("")] {
            node.tls_mut().unwrap().reality_short_id = short_id.map(str::to_owned);
            let cfg = parse_reality_config(&node).unwrap().unwrap();
            assert_eq!(cfg.short_id, [0; 8]);
        }

        let mut missing_pbk = reality_node();
        missing_pbk.tls_mut().unwrap().reality_mldsa65_verify =
            Some(general_purpose::URL_SAFE_NO_PAD.encode([0x22u8; 1952]));
        assert!(parse_reality_config(&missing_pbk).is_err());

        let mut missing_pbk_cs = reality_node();
        missing_pbk_cs.tls_mut().unwrap().reality_cipher_suites =
            vec!["TLS_AES_128_GCM_SHA256".into()];
        assert!(parse_reality_config(&missing_pbk_cs).is_err());

        let mut pq_node = reality_node();
        let pqv = general_purpose::URL_SAFE_NO_PAD.encode([0x33u8; 1952]);
        let pq_tls = pq_node.tls_mut().unwrap();
        pq_tls.reality_public_key = Some("ubLKoDOT4sSoWuztLwduKc9szHmp4lvmKbMk4-1O518".into());
        pq_tls.reality_mldsa65_verify = Some(pqv);
        pq_tls.reality_cipher_suites = vec![
            "TLS_AES_256_GCM_SHA384".into(),
            "TLS_AES_128_GCM_SHA256".into(),
        ];
        let cfg = parse_reality_config(&pq_node).unwrap().unwrap();
        assert_eq!(cfg.mldsa65_verify, Some([0x33u8; 1952]));
        assert_eq!(cfg.cipher_suites, vec![0x1302, 0x1301]);

        let mut bad = reality_node();
        bad.tls_mut().unwrap().reality_public_key = Some("not-a-key".into());
        assert!(
            parse_reality_config(&bad).is_err(),
            "bad key must fail closed"
        );

        let mut bad = reality_node();
        let tls = bad.tls_mut().unwrap();
        tls.reality_public_key = Some("ubLKoDOT4sSoWuztLwduKc9szHmp4lvmKbMk4-1O518".into());
        tls.reality_short_id = Some("abc".into());
        assert!(
            parse_reality_config(&bad).is_err(),
            "bad sid must fail closed"
        );
    }

    #[test]
    fn mldsa65_extension_verification_and_transcript_binding() {
        let mut pub_bytes = [0u8; 1952];
        let mut seed = [0u8; 32];
        let mut priv_key = std::mem::MaybeUninit::<boring_sys::MLDSA65_private_key>::uninit();
        unsafe {
            assert_eq!(
                boring_sys::MLDSA65_generate_key(
                    pub_bytes.as_mut_ptr(),
                    seed.as_mut_ptr(),
                    priv_key.as_mut_ptr(),
                ),
                1
            );
        }
        let priv_key = unsafe { priv_key.assume_init() };

        let auth_key = [0x44u8; 32];
        let ed_pub = [0x55u8; 32];
        let client_hello = b"\x01client-hello-transcript";
        let server_hello = b"\x02server-hello-transcript";

        let mut mac = Hmac::<Sha512>::new_from_slice(&auth_key).unwrap();
        mac.update(&ed_pub);
        mac.update(client_hello);
        mac.update(server_hello);
        let digest = mac.finalize().into_bytes();

        let mut sig = vec![0u8; boring_sys::MLDSA65_SIGNATURE_BYTES as usize];
        unsafe {
            assert_eq!(
                boring_sys::MLDSA65_sign(
                    sig.as_mut_ptr(),
                    &priv_key,
                    digest.as_ptr(),
                    digest.len(),
                    std::ptr::null(),
                    0,
                ),
                1
            );
        }

        let build_cert = |ext: Option<(bool, Vec<u8>)>, dup: bool| {
            let key = boring::pkey::PKey::generate(Id::ED25519).unwrap();
            let rc_key = rcgen::KeyPair::try_from(key.private_key_to_der_pkcs8().unwrap()).unwrap();
            let mut params = rcgen::CertificateParams::default();
            if let Some((critical, bytes)) = ext {
                let mut custom = rcgen::CustomExtension::from_oid_content(&[0, 0], bytes.clone());
                custom.set_criticality(critical);
                params.custom_extensions.push(custom);
                if dup {
                    params
                        .custom_extensions
                        .push(rcgen::CustomExtension::from_oid_content(&[0, 0], bytes));
                }
            }
            let cert = params.self_signed(&rc_key).unwrap();
            boring::x509::X509::from_der(cert.der()).unwrap()
        };

        let valid_cert = build_cert(Some((false, sig.clone())), false);
        verify_mldsa65_extension(
            &valid_cert,
            &auth_key,
            &ed_pub,
            client_hello,
            server_hello,
            &pub_bytes,
        )
        .unwrap();

        // Tampered transcript or wrong verify key must reject.
        assert!(
            verify_mldsa65_extension(
                &valid_cert,
                &auth_key,
                &ed_pub,
                b"\x01Client-hello-transcript",
                server_hello,
                &pub_bytes,
            )
            .is_err()
        );
        let mut wrong_pub = pub_bytes;
        wrong_pub[0] ^= 0xff;
        assert!(
            verify_mldsa65_extension(
                &valid_cert,
                &auth_key,
                &ed_pub,
                client_hello,
                server_hello,
                &wrong_pub,
            )
            .is_err()
        );

        // Missing, critical, duplicate, or truncated extensions must reject.
        for bad_cert in [
            build_cert(None, false),
            build_cert(Some((true, sig.clone())), false),
            build_cert(Some((false, sig.clone())), true),
            build_cert(Some((false, sig[..sig.len() - 1].to_vec())), false),
        ] {
            assert!(
                verify_mldsa65_extension(
                    &bad_cert,
                    &auth_key,
                    &ed_pub,
                    client_hello,
                    server_hello,
                    &pub_bytes,
                )
                .is_err()
            );
        }
    }
}
