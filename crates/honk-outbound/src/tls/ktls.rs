//! Kernel TLS transmit offload for TLS 1.3 client streams (Linux).
//!
//! After the handshake the client write key moves into the socket
//! (`TCP_ULP "tls"` + `TLS_TX`), so application writes go to the socket as
//! plaintext and the kernel seals the records. Reads stay on BoringSSL.
//!
//! BoringSSL's public C API has no TLS 1.3 traffic-secret getter
//! (`SSL_get_traffic_secrets` is C++-only), so the secret is captured from the
//! keylog callback into an ex_data cell armed per connection.
//!
//! Known limit: a peer KeyUpdate with `update_requested` is never answered.
//! BoringSSL queues its reply for the next `SSL_write`, which never happens
//! once the kernel owns the write side, so this side keeps its send key. Go,
//! rustls and Xray peers accept that.

use boring::ssl::{ConnectConfiguration, SslContextBuilder};

#[cfg(target_os = "linux")]
use boring::ex_data::Index;
#[cfg(target_os = "linux")]
use boring::ssl::{Ssl, SslVersion};

#[cfg(target_os = "linux")]
/// Captured client traffic secret; zeroed when the SSL frees it unused.
#[derive(Default)]
struct SecretCell(parking_lot::Mutex<Option<Vec<u8>>>);

#[cfg(target_os = "linux")]
impl Drop for SecretCell {
    fn drop(&mut self) {
        if let Some(secret) = self.0.get_mut() {
            secret.fill(0);
        }
    }
}

#[cfg(target_os = "linux")]
fn secret_index() -> Option<Index<Ssl, SecretCell>> {
    static INDEX: std::sync::LazyLock<Option<Index<Ssl, SecretCell>>> =
        std::sync::LazyLock::new(|| Ssl::new_ex_index().ok());
    *INDEX
}

/// Installs the secret-capturing keylog callback on a client context.
pub(crate) fn install_keylog(builder: &mut SslContextBuilder) {
    #[cfg(target_os = "linux")]
    builder.set_keylog_callback(|ssl, line| {
        let Some(rest) = line.strip_prefix("CLIENT_TRAFFIC_SECRET_0 ") else {
            return;
        };
        let Some(cell) = secret_index().and_then(|index| ssl.ex_data(index)) else {
            return;
        };
        if let Some(secret) = rest.split(' ').nth(1).and_then(decode_hex) {
            *cell.0.lock() = Some(secret);
        }
    });
    #[cfg(not(target_os = "linux"))]
    let _ = builder;
}

/// Arms one connection so its keylog line is kept for [`enable_tx`].
pub(crate) fn arm(cfg: &mut ConnectConfiguration) {
    #[cfg(target_os = "linux")]
    if !state::ulp_unsupported()
        && let Some(index) = secret_index()
    {
        cfg.set_ex_data(index, SecretCell::default());
    }
    #[cfg(not(target_os = "linux"))]
    let _ = cfg;
}

#[cfg(target_os = "linux")]
fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for i in (0..hex.len()).step_by(2) {
        out.push(u8::from_str_radix(hex.get(i..i + 2)?, 16).ok()?);
    }
    Some(out)
}

#[cfg(target_os = "linux")]
mod state {
    use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

    static ULP_UNSUPPORTED: AtomicBool = AtomicBool::new(false);
    // Bit per kernel cipher type (51..=54) whose TLS_TX setsockopt returned EINVAL.
    static CIPHER_UNSUPPORTED: AtomicU8 = AtomicU8::new(0);

    pub(super) fn ulp_unsupported() -> bool {
        ULP_UNSUPPORTED.load(Ordering::Relaxed)
    }

    pub(super) fn latch_ulp() {
        if !ULP_UNSUPPORTED.swap(true, Ordering::Relaxed) {
            tracing::debug!("kernel TLS unavailable; TLS writes stay in userspace");
        }
    }

    fn bit(cipher: u16) -> u8 {
        1 << (cipher - 51)
    }

    pub(super) fn cipher_unsupported(cipher: u16) -> bool {
        CIPHER_UNSUPPORTED.load(Ordering::Relaxed) & bit(cipher) != 0
    }

    pub(super) fn latch_cipher(cipher: u16) {
        CIPHER_UNSUPPORTED.fetch_or(bit(cipher), Ordering::Relaxed);
    }
}

#[cfg(target_os = "linux")]
const SOL_TLS: libc::c_int = 282;
#[cfg(target_os = "linux")]
const TLS_TX: libc::c_int = 1;
#[cfg(target_os = "linux")]
const TLS_SET_RECORD_TYPE: libc::c_int = 1;
#[cfg(target_os = "linux")]
const TLS_1_3_VERSION: u16 = 0x0304;
#[cfg(target_os = "linux")]
const TLS_CIPHER_AES_GCM_128: u16 = 51;
#[cfg(target_os = "linux")]
const TLS_CIPHER_AES_GCM_256: u16 = 52;
#[cfg(target_os = "linux")]
const TLS_CIPHER_CHACHA20_POLY1305: u16 = 54;

/// Moves the write side of a freshly handshaken TLS 1.3 stream into the
/// kernel. Must run before any application `SSL_write`: the kernel starts at
/// BoringSSL's write sequence, and records BoringSSL sealed but has not
/// flushed would be lost. Returns whether the kernel now owns the writes.
pub(crate) fn enable_tx(
    tls: &mut super::TlsStream<crate::transport_quality::tcp::ObservedTcp>,
) -> bool {
    #[cfg(target_os = "linux")]
    {
        enable_tx_linux(tls)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = tls;
        false
    }
}

#[cfg(target_os = "linux")]
fn enable_tx_linux(tls: &mut super::TlsStream<crate::transport_quality::tcp::ObservedTcp>) -> bool {
    use foreign_types::ForeignTypeRef;
    use hkdf::Hkdf;
    use sha2::{Sha256, Sha384};
    use std::os::fd::AsRawFd;

    let ssl = tls.ssl();
    let Some(mut secret) = secret_index()
        .and_then(|index| ssl.ex_data(index))
        .and_then(|cell| cell.0.lock().take())
    else {
        return false;
    };
    if ssl.version2() != Some(SslVersion::TLS1_3) || state::ulp_unsupported() {
        secret.fill(0);
        return false;
    }
    let Some((cipher, key_len)) = ssl.current_cipher().and_then(|c| match c.protocol_id() {
        0x1301 => Some((TLS_CIPHER_AES_GCM_128, 16)),
        0x1302 => Some((TLS_CIPHER_AES_GCM_256, 32)),
        0x1303 => Some((TLS_CIPHER_CHACHA20_POLY1305, 32)),
        _ => None,
    }) else {
        secret.fill(0);
        return false;
    };
    // SAFETY: `ssl` is a live SSL owned by `tls`.
    let seq = unsafe { boring_sys::SSL_get_write_sequence(ssl.as_ptr()) };
    let stage_empty = tls.get_ref().stage_len() == 0 && !tls.get_ref().is_staging();
    if state::cipher_unsupported(cipher) {
        secret.fill(0);
        return false;
    }
    if seq != 0 || !stage_empty {
        debug_assert!(false, "kTLS switch after application writes");
        secret.fill(0);
        return false;
    }

    let mut key = [0u8; 32];
    let mut iv = [0u8; 12];
    let key = &mut key[..key_len];
    let derived = if cipher == TLS_CIPHER_AES_GCM_256 {
        Hkdf::<Sha384>::from_prk(&secret).ok().and_then(|prk| {
            crate::quic::hkdf_expand_label(&prk, b"key", key).ok()?;
            crate::quic::hkdf_expand_label(&prk, b"iv", &mut iv).ok()
        })
    } else {
        Hkdf::<Sha256>::from_prk(&secret).ok().and_then(|prk| {
            crate::quic::hkdf_expand_label(&prk, b"key", key).ok()?;
            crate::quic::hkdf_expand_label(&prk, b"iv", &mut iv).ok()
        })
    };
    secret.fill(0);
    if derived.is_none() {
        return false;
    }

    // struct tls12_crypto_info_*: version, cipher_type, iv, key, salt, rec_seq,
    // all byte arrays after the two u16s, so the packed bytes are the layout.
    // GCM splits the 12-byte IV into a 4-byte salt and 8-byte iv; ChaCha has no salt.
    let mut info = Vec::with_capacity(4 + 12 + 32 + 4 + 8);
    info.extend_from_slice(&TLS_1_3_VERSION.to_ne_bytes());
    info.extend_from_slice(&cipher.to_ne_bytes());
    if cipher == TLS_CIPHER_CHACHA20_POLY1305 {
        info.extend_from_slice(&iv);
        info.extend_from_slice(key);
    } else {
        info.extend_from_slice(&iv[4..]);
        info.extend_from_slice(key);
        info.extend_from_slice(&iv[..4]);
    }
    info.extend_from_slice(&seq.to_be_bytes());
    key.fill(0);
    iv.fill(0);

    let fd = tls.get_ref().as_raw_fd();
    let ulp = b"tls";
    // SAFETY: valid fd and buffers for the given lengths.
    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_TCP,
            libc::TCP_ULP,
            ulp.as_ptr().cast(),
            ulp.len() as libc::socklen_t,
        )
    };
    if ret != 0 {
        let errno = std::io::Error::last_os_error().raw_os_error();
        if matches!(
            errno,
            Some(libc::ENOENT | libc::EOPNOTSUPP | libc::ENOPROTOOPT | libc::EPERM)
        ) {
            state::latch_ulp();
        }
        info.fill(0);
        return false;
    }
    // SAFETY: as above.
    let ret = unsafe {
        libc::setsockopt(
            fd,
            SOL_TLS,
            TLS_TX,
            info.as_ptr().cast(),
            info.len() as libc::socklen_t,
        )
    };
    let errno = (ret != 0).then(|| std::io::Error::last_os_error().raw_os_error());
    info.fill(0);
    match errno {
        None => {
            tls.get_mut().set_ktls_tx();
            true
        }
        Some(errno) => {
            // The ULP without TLS_TX passes bytes through, so BoringSSL keeps writing.
            if errno == Some(libc::EINVAL) {
                state::latch_cipher(cipher);
            }
            false
        }
    }
}

/// Sends a TLS close_notify alert through the kernel record layer.
#[cfg(target_os = "linux")]
pub(crate) fn send_close_notify(fd: std::os::fd::RawFd) -> std::io::Result<()> {
    const ALERT: u8 = 21;
    let mut payload = [1u8, 0]; // warning, close_notify
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr().cast(),
        iov_len: payload.len(),
    };
    // SAFETY: CMSG_SPACE/LEN are pure size computations.
    let space = unsafe { libc::CMSG_SPACE(1) } as usize;
    let mut control = vec![0u8; space];
    // SAFETY: zeroed msghdr is valid; fields are set below.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = space as _;
    // SAFETY: `control` holds one cmsg of CMSG_SPACE(1) bytes.
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = SOL_TLS;
        (*cmsg).cmsg_type = TLS_SET_RECORD_TYPE;
        (*cmsg).cmsg_len = libc::CMSG_LEN(1) as _;
        *libc::CMSG_DATA(cmsg) = ALERT;
    }
    // SAFETY: msg points at live buffers for the call.
    let sent = unsafe { libc::sendmsg(fd, &msg, libc::MSG_NOSIGNAL) };
    match sent {
        n if n < 0 => Err(std::io::Error::last_os_error()),
        n if n as usize == payload.len() => Ok(()),
        _ => Err(std::io::ErrorKind::WriteZero.into()),
    }
}
