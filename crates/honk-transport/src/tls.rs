//! BoringSSL TLS client with native and Chrome-oriented profiles plus ECH.
//!
//! The emulation configures GREASE, permuted extensions, hybrid key shares,
//! ALPS and certificate compression; it does not promise exact browser identity.
//!
//! ECH: when a node carries an ECHConfigList (`ech_config` / `ech_config_path`)
//! the connector offers real ECH via `SSL_set1_ech_config_list`; `ech_enabled`
//! without a static config triggers DNS HTTPS-RR discovery (RFC 9460) at
//! connect time; when no supported ECHConfig is selected, Chrome mode sends
//! ECH GREASE like a real browser.
//!
//! Controlled by global config: tls_implementation ("tls"|"utls"), utls_imitate
//! (only the Chrome profile exists; other values warn and fall back).

use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};

use anyhow::Context as _;
use boring::error::ErrorStack;
use boring::ex_data::Index;
use boring::ssl::{
    CertificateCompressionAlgorithm, CertificateCompressor, ConnectConfiguration, Ssl,
    SslConnector, SslContextBuilder, SslMethod, SslRef, SslSession, SslSessionCacheMode,
    SslVerifyMode, SslVersion,
};
use boring::x509::X509;
use boring::x509::store::X509StoreBuilder;
use foreign_types::ForeignTypeRef;
use honk_config::node::{
    Node, decode_and_validate_ech_config_list, ech_discovery_name, validate_ech_config_list,
};

pub mod fragment;
pub mod record13;
pub use fragment::set_tls_fragment;
pub use record13::{FastTlsStream, accept_fast_tcp, capture_tls13_keylog};

/// TLS client stream produced by [`TlsConnector::connect`].
pub type TlsStream<S> = tokio_boring::SslStream<fragment::FragmentStream<S>>;

/// Greedy-read wrapper for TLS streams.
///
/// BoringSSL `SSL_read` returns at most one record (~16 KiB) per call, so
/// a relay loop with a larger buffer would otherwise run a full
/// read→write iteration per record. Drain the inner stream until the
/// caller's buffer is full or the inner stream pends, delivering one
/// batch per wakeup. Writes pass through unchanged.
#[derive(Debug)]
pub struct BatchRead<S> {
    inner: S,
    pending_error: Option<io::Error>,
}

impl<S> BatchRead<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            pending_error: None,
        }
    }

    #[cfg(any(unix, test))]
    pub fn get_ref(&self) -> &S {
        &self.inner
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for BatchRead<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        use std::task::Poll;
        let start = buf.filled().len();
        loop {
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            if let Some(error) = self.pending_error.take() {
                return Poll::Ready(Err(error));
            }
            let before = buf.filled().len();
            match std::pin::Pin::new(&mut self.inner).poll_read(cx, buf) {
                Poll::Ready(Ok(())) => {
                    if buf.filled().len() == before {
                        return Poll::Ready(Ok(())); // EOF: deliver what we have
                    }
                }
                Poll::Ready(Err(error)) => {
                    if buf.filled().len() > start {
                        self.pending_error = Some(error);
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(error));
                }
                Poll::Pending => {
                    return if buf.filled().len() > start {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Pending
                    };
                }
            }
        }
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for BatchRead<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// TLS stream wrapper over [`crate::transport_quality::tcp::ObservedTcp`] that:
/// - avoids a redundant `EAGAIN` `recv` after short, self-contained TLS records
///   when BoringSSL holds no buffered plaintext; and
/// - coalesces bulk (`> 16 KiB`) TLS record writes into one `TcpStream` write.
#[derive(Debug)]
pub struct TlsBatchStream {
    inner: TlsStream<crate::transport_quality::tcp::ObservedTcp>,
    pending_error: Option<io::Error>,
}

const TLS_RECORD_MAX: usize = 16 * 1024;
const TLS_WRITE_STAGE_LIMIT: usize = 128 * 1024;

impl TlsBatchStream {
    pub fn new(inner: TlsStream<crate::transport_quality::tcp::ObservedTcp>) -> Self {
        Self {
            inner,
            pending_error: None,
        }
    }

    #[cfg(any(unix, test))]
    pub fn get_ref(&self) -> &TlsStream<crate::transport_quality::tcp::ObservedTcp> {
        &self.inner
    }
}

impl tokio::io::AsyncRead for TlsBatchStream {
    #[inline]
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        use std::task::Poll;
        let start = buf.filled().len();
        loop {
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            if let Some(error) = self.pending_error.take() {
                return Poll::Ready(Err(error));
            }
            let before = buf.filled().len();
            match std::pin::Pin::new(&mut self.inner).poll_read(cx, buf) {
                Poll::Ready(Ok(())) => {
                    let read = buf.filled().len() - before;
                    if read == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    // Self-contained HTTP/RPC responses sit inside a single
                    // short TLS record; return on the first recv unless full
                    // bulk records are streaming.
                    if before == start && read < 16_000 && self.inner.ssl().pending() == 0 {
                        return Poll::Ready(Ok(()));
                    }
                }
                Poll::Ready(Err(error)) => {
                    if buf.filled().len() > start {
                        self.pending_error = Some(error);
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(error));
                }
                Poll::Pending => {
                    return if buf.filled().len() > start {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Pending
                    };
                }
            }
        }
    }
}

struct StageGuard<'a>(&'a mut TlsStream<crate::transport_quality::tcp::ObservedTcp>);

impl Drop for StageGuard<'_> {
    fn drop(&mut self) {
        self.0.get_mut().set_staging(false);
    }
}

impl tokio::io::AsyncWrite for TlsBatchStream {
    #[inline]
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        use std::task::Poll;
        let this = self.as_mut().get_mut();
        if buf.len() <= TLS_RECORD_MAX {
            return std::pin::Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        // One TLS write stages every record it produces; capping the input
        // keeps the stage inside its reserve instead of growing it for the
        // life of the connection (AnyTLS batches reach 256 KiB).
        let buf = &buf[..buf.len().min(TLS_WRITE_STAGE_LIMIT)];
        if this.inner.get_mut().stage_len() > 0 {
            std::task::ready!(this.inner.get_mut().poll_flush_stage(cx))?;
        }
        this.inner.get_mut().set_staging(true);
        let guard = StageGuard(&mut this.inner);
        let mut written = 0usize;
        let mut terminal = None;
        while written < buf.len() && guard.0.get_mut().stage_len() < TLS_WRITE_STAGE_LIMIT {
            match std::pin::Pin::new(&mut *guard.0).poll_write(cx, &buf[written..]) {
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(n)) => written += n,
                Poll::Ready(Err(e)) => {
                    terminal = Some(Err(e));
                    break;
                }
                Poll::Pending => {
                    terminal = Some(Ok(()));
                    break;
                }
            }
        }
        drop(guard);
        if written > 0 {
            if let Poll::Ready(Err(e)) = this.inner.get_mut().poll_flush_stage(cx) {
                return Poll::Ready(Err(e));
            }
            return Poll::Ready(Ok(written));
        }
        match terminal {
            Some(Err(e)) => Poll::Ready(Err(e)),
            Some(Ok(())) => Poll::Pending,
            None => Poll::Ready(Ok(0)),
        }
    }

    #[inline]
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if !self.inner.get_ref().is_staging() && self.inner.get_ref().stage_len() == 0 {
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// Chrome's TLS 1.3 signature-algorithm list (order matters).
pub const CHROME_SIGALGS: &str = "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:\
     ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:\
     rsa_pss_rsae_sha512:rsa_pkcs1_sha512";
// Chrome 131+: MLKEM hybrid first. Requires boring's `mlkem` feature.
pub const CHROME_CURVES: &str = "X25519MLKEM768:X25519:P-256:P-384";
pub const CHROME_ALPN_WIRE: &[u8] = b"\x02h2\x08http/1.1";
const HTTP11_ALPN_WIRE: &[u8] = b"\x08http/1.1";

const FIREFOX_SIGALGS: &str = "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:\
     ecdsa_secp521r1_sha512:rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:\
     rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512";
const FIREFOX_CURVES: &str = "X25519MLKEM768:X25519:P-256:P-384:P-521";
const SAFARI_SIGALGS: &str = "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:\
     ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:\
     rsa_pss_rsae_sha512:rsa_pkcs1_sha512";
const SAFARI_CURVES: &str = "X25519:P-256:P-384:P-521";
const CLASSICAL_CURVES: &str = "X25519:P-256:P-384";

/// Chrome's TLS 1.2 cipher list (TLS 1.3 ciphers are implicit and always
/// lead). Order is irrelevant to JA4 (it sorts), the set is not.
pub const CHROME_CIPHER_LIST: &str = "ECDHE-ECDSA-AES128-GCM-SHA256:\
     ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:\
     ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:\
     ECDHE-RSA-CHACHA20-POLY1305:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:\
     AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA";

// BoringSSL group IDs (ssl.h) for SSL_set1_client_key_shares: Chrome sends
// exactly two shares, MLKEM hybrid then X25519.
const SSL_GROUP_X25519_MLKEM768: u16 = 0x11ec;
const SSL_GROUP_X25519: u16 = 29;

/// Brotli certificate-compression algorithm (RFC 8879), as advertised by Chrome.
pub struct BrotliCertCompression;

impl CertificateCompressor for BrotliCertCompression {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::BROTLI;
    const CAN_COMPRESS: bool = true;
    const CAN_DECOMPRESS: bool = true;

    fn compress<W: io::Write>(&self, input: &[u8], output: &mut W) -> io::Result<()> {
        // write_all + drop finalizes the brotli stream (same pattern as
        // boring's own cert-compression tests).
        let mut writer = brotli::CompressorWriter::new(output, 4096, 5, 22);
        io::Write::write_all(&mut writer, input)
    }

    fn decompress<W: io::Write>(&self, input: &[u8], output: &mut W) -> io::Result<()> {
        let mut reader = brotli::Decompressor::new(input, 4096);
        io::copy(&mut reader, output)?;
        Ok(())
    }
}

/// ClientHello browser fingerprint profile (BoringSSL emulation).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum UtlsProfile {
    #[default]
    None,
    Chrome {
        new_alps: bool,
    },
    Firefox,
    Edge {
        new_alps: bool,
    },
    Safari,
    Android,
    Browser360,
    Qq,
    Randomized,
}

impl UtlsProfile {
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.is_empty() || lower == "chrome" || lower == "chrome_auto" {
            return Some(Self::Chrome { new_alps: false });
        }
        if lower.starts_with("chrome_") || lower.starts_with("chrome-") {
            return Some(Self::Chrome {
                new_alps: version_uses_new_alps(&lower, "chrome"),
            });
        }
        if lower == "firefox" || lower.starts_with("firefox_") || lower.starts_with("firefox-") {
            return Some(Self::Firefox);
        }
        if lower == "edge" || lower.starts_with("edge_") || lower.starts_with("edge-") {
            return Some(Self::Edge {
                new_alps: version_uses_new_alps(&lower, "edge"),
            });
        }
        if lower == "safari"
            || lower == "ios"
            || lower.starts_with("safari_")
            || lower.starts_with("safari-")
            || lower.starts_with("ios_")
            || lower.starts_with("ios-")
        {
            return Some(Self::Safari);
        }
        if lower == "android" || lower.starts_with("android_") || lower.starts_with("android-") {
            return Some(Self::Android);
        }
        if lower == "360" {
            return Some(Self::Browser360);
        }
        if lower == "qq" {
            return Some(Self::Qq);
        }
        if lower == "random" {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let idx = (COUNTER.fetch_add(1, Ordering::Relaxed) % 4) as usize;
            return Some(
                [
                    Self::Chrome { new_alps: true },
                    Self::Firefox,
                    Self::Edge { new_alps: true },
                    Self::Safari,
                ][idx],
            );
        }
        if lower == "randomized" {
            return Some(Self::Randomized);
        }
        None
    }

    pub fn is_enabled(self) -> bool {
        self != Self::None
    }

    pub fn uses_alps(self) -> bool {
        matches!(
            self,
            Self::Chrome { .. } | Self::Edge { .. } | Self::Randomized
        )
    }

    pub fn uses_new_alps(self) -> bool {
        matches!(
            self,
            Self::Chrome { new_alps: true } | Self::Edge { new_alps: true } | Self::Randomized
        )
    }

    pub fn apply_ctx(self, builder: &mut SslContextBuilder) -> anyhow::Result<()> {
        match self {
            Self::None => Ok(()),
            Self::Chrome { .. } | Self::Edge { .. } | Self::Randomized => apply_chrome_ctx(builder),
            Self::Firefox => {
                builder.set_grease_enabled(false);
                builder.set_sigalgs_list(FIREFOX_SIGALGS)?;
                builder.set_curves_list(FIREFOX_CURVES)?;
                Ok(())
            }
            Self::Safari => {
                builder.set_grease_enabled(true);
                builder.set_sigalgs_list(SAFARI_SIGALGS)?;
                builder.set_curves_list(SAFARI_CURVES)?;
                Ok(())
            }
            Self::Android | Self::Browser360 | Self::Qq => {
                builder.set_grease_enabled(true);
                builder.set_sigalgs_list(CHROME_SIGALGS)?;
                builder.set_curves_list(CLASSICAL_CURVES)?;
                builder.add_certificate_compression_algorithm(BrotliCertCompression)?;
                Ok(())
            }
        }
    }

    pub fn apply_ssl(
        self,
        ssl: &mut SslRef,
        custom_curves: bool,
        alps: bool,
    ) -> anyhow::Result<()> {
        match self {
            Self::None => Ok(()),
            Self::Chrome { .. } | Self::Edge { .. } | Self::Randomized => {
                ssl.set_permute_extensions(true);
                if !custom_curves {
                    set_chrome_key_shares_ssl_ref(ssl)?;
                }
                ssl.set_enable_ech_grease(true);
                if alps {
                    add_alps_ssl_ref(ssl, self.uses_new_alps())?;
                }
                Ok(())
            }
            Self::Firefox => {
                if !custom_curves {
                    set_chrome_key_shares_ssl_ref(ssl)?;
                }
                ssl.set_enable_ech_grease(true);
                Ok(())
            }
            Self::Safari => {
                if !custom_curves {
                    set_x25519_key_share_ssl_ref(ssl)?;
                }
                Ok(())
            }
            Self::Android | Self::Browser360 | Self::Qq => {
                ssl.set_permute_extensions(true);
                if !custom_curves {
                    set_x25519_key_share_ssl_ref(ssl)?;
                }
                Ok(())
            }
        }
    }
}

/// BoringSSL connector carrying per-node ECH settings and the global
/// fingerprint mode. Clone-cheap (Arc inside); build once per node.
#[derive(Clone, Debug)]
pub struct TlsConnector {
    connector: SslConnector,
    ctx_id: u64,
    resumable: bool,
    utls: UtlsProfile,
    alps: bool,
    custom_curves: bool,
    disable_sni: bool,
    ech_config_list: Option<Arc<Vec<u8>>>,
    /// `ech_enabled` without a static config: discover via DNS HTTPS RR at
    /// connect time (best-effort, fail-open).
    ech_discovery: bool,
    fragment: fragment::NodeFragmentPolicy,
}

impl TlsConnector {
    fn fragment_policy(&self) -> fragment::FragmentPolicy {
        self.fragment.merge(fragment::global_fragment_policy())
    }
    /// Per-connection `Ssl` configuration: applies the parts of the browser
    /// profile that only exist per-SSL (permuted extensions, key shares,
    /// ALPS, ECH) plus `disable_sni` — BoringSSL has no ctx-level API for these.
    pub fn configuration(&self, ech: Option<&[u8]>) -> anyhow::Result<ConnectConfiguration> {
        let mut cfg = self.connector.configure()?;
        if self.disable_sni {
            cfg.set_use_server_name_indication(false);
        }
        if self.utls.is_enabled() {
            self.utls
                .apply_ssl(&mut cfg, self.custom_curves, self.alps)?;
        }
        if let Some(list) = ech {
            cfg.set_ech_config_list(list)?;
        }
        Ok(cfg)
    }

    /// Whether `connect` to `domain` may query DNS for its ECHConfigList.
    pub fn discovers_ech(&self, domain: &str) -> bool {
        self.ech_discovery && ech_discovery_name(domain).is_some()
    }

    #[cfg(any(test, feature = "test-util"))]
    pub fn context_ptr(&self) -> usize {
        self.connector.context().as_ptr() as usize
    }

    #[cfg(any(test, feature = "test-util"))]
    pub fn is_chrome(&self) -> bool {
        self.utls.is_enabled()
    }

    pub async fn connect_configuration(
        &self,
        domain: &str,
    ) -> anyhow::Result<(ConnectConfiguration, bool)> {
        match &self.ech_config_list {
            Some(list) => Ok((self.configuration(Some(list.as_slice()))?, true)),
            None if self.ech_discovery => {
                let ech = discover_ech_config(domain).await;
                Ok((self.configuration(ech.as_deref())?, ech.is_some()))
            }
            None => Ok((self.configuration(None)?, false)),
        }
    }

    fn attach_session_ticket(
        &self,
        cfg: &mut ConnectConfiguration,
        domain: &str,
    ) -> Option<SessionAttempt> {
        if !self.resumable {
            return None;
        }
        let key = SessionTicketKey {
            ctx_id: self.ctx_id,
            server_name: domain.to_ascii_lowercase(),
        };
        cfg.set_ex_data(*SESSION_KEY_INDEX, key.clone());
        let offered_ptr = take_session_ticket(&key).and_then(|session| {
            let ptr = ForeignTypeRef::as_ptr(&*session) as usize;
            // SAFETY: `ctx_id` uniquely identifies `self.connector`'s `SslContext`,
            // and `session` was stored under that exact context in `new_session_callback`.
            unsafe { cfg.set_session(&session) }.ok().map(|()| ptr)
        });
        Some(SessionAttempt { key, offered_ptr })
    }

    /// TLS client handshake over `stream`, verifying the peer against
    /// `domain` (unless the node skips verification).
    pub async fn connect<S>(&self, domain: &str, stream: S) -> anyhow::Result<TlsStream<S>>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        self.connect_with_error_retainer(domain, stream, |_| None)
            .await
    }

    /// TLS client handshake over `stream` with an optional typed I/O error
    /// retainer so callers can preserve structured carrier causes across the
    /// BoringSSL handshake error boundary.
    pub async fn connect_with_error_retainer<S>(
        &self,
        domain: &str,
        stream: S,
        retain_error: fn(&std::io::Error) -> Option<std::io::Error>,
    ) -> anyhow::Result<TlsStream<S>>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let (mut cfg, has_ech) = self.connect_configuration(domain).await?;
        let session_attempt = self.attach_session_ticket(&mut cfg, domain);
        let stream = fragment::FragmentStream::new(stream, self.fragment_policy());
        match tokio_boring::connect(cfg, domain, stream).await {
            Ok(stream) => {
                if has_ech {
                    tracing::debug!(
                        ech_accepted = stream.ssl().ech_accepted(),
                        sni = domain,
                        "TLS handshake completed"
                    );
                }
                Ok(stream)
            }
            Err(e) => {
                evict_session_attempt(session_attempt);
                // ECH rejection: the server may hand us fresh retry configs.
                // NB: SSL_get0_ech_retry_configs asserts unless the failure
                // reason really is ECH_REJECTED — gate on the error text.
                let rejected = e.to_string().contains("ECH_REJECTED");
                if rejected
                    && let Some(ssl) = e.ssl()
                    && ssl.get_ech_retry_configs().is_some()
                {
                    tracing::debug!(
                        sni = domain,
                        "ECH rejected; server offered retry ECH configs (not persisted)"
                    );
                }
                if let Some(cause) = e.as_io_error().and_then(retain_error) {
                    return Err(anyhow::Error::new(cause)
                        .context(format!("TLS handshake with {domain} failed")));
                }
                Err(anyhow::anyhow!("TLS handshake with {domain} failed: {e}"))
            }
        }
    }

    /// Client TLS handshake over `ObservedTcp` that promotes negotiated TLS 1.3
    /// streams to the zero-BIO [`FastTlsStream::Record13`] record layer.
    pub async fn connect_fast(
        &self,
        domain: &str,
        stream: crate::transport_quality::tcp::ObservedTcp,
    ) -> anyhow::Result<(
        FastTlsStream<crate::transport_quality::tcp::ObservedTcp>,
        Option<Vec<u8>>,
    )> {
        self.connect_fast_with_error_retainer(domain, stream, |_| None)
            .await
    }

    /// Client TLS handshake over `ObservedTcp` with a typed I/O error retainer.
    pub async fn connect_fast_with_error_retainer(
        &self,
        domain: &str,
        stream: crate::transport_quality::tcp::ObservedTcp,
        retain_error: fn(&std::io::Error) -> Option<std::io::Error>,
    ) -> anyhow::Result<(
        FastTlsStream<crate::transport_quality::tcp::ObservedTcp>,
        Option<Vec<u8>>,
    )> {
        let (mut cfg, has_ech) = self.connect_configuration(domain).await?;
        let session_attempt = self.attach_session_ticket(&mut cfg, domain);
        match record13::connect_fast_config(cfg, domain, stream, self.fragment_policy()).await {
            Ok((stream, alpn)) => {
                if has_ech {
                    tracing::debug!(sni = domain, "TLS fast handshake completed");
                }
                Ok((stream, alpn))
            }
            Err(e) => {
                evict_session_attempt(session_attempt);
                let err_msg = match &e {
                    boring::ssl::HandshakeError::SetupFailure(err) => err.to_string(),
                    boring::ssl::HandshakeError::Failure(s) => s.error().to_string(),
                    boring::ssl::HandshakeError::WouldBlock(_) => {
                        "handshake interrupted".to_string()
                    }
                };
                if let boring::ssl::HandshakeError::Failure(s) = &e {
                    if err_msg.contains("ECH_REJECTED") && s.ssl().get_ech_retry_configs().is_some()
                    {
                        tracing::debug!(
                            sni = domain,
                            "ECH rejected; server offered retry ECH configs (not persisted)"
                        );
                    }
                    if let Some(cause) = s.error().io_error().and_then(retain_error) {
                        return Err(anyhow::Error::new(cause)
                            .context(format!("TLS handshake with {domain} failed")));
                    }
                }
                Err(anyhow::anyhow!(
                    "TLS handshake with {domain} failed: {err_msg}"
                ))
            }
        }
    }
}

/// Chrome sends X25519MLKEM768 and X25519 key shares, in that order.
/// BoringSSL exposes this only through FFI.
pub fn set_chrome_key_shares_ssl_ref(ssl: &boring::ssl::SslRef) -> anyhow::Result<()> {
    let shares = [SSL_GROUP_X25519_MLKEM768, SSL_GROUP_X25519];
    let ok = unsafe {
        boring_sys::SSL_set1_client_key_shares(ssl.as_ptr(), shares.as_ptr(), shares.len())
    };
    if ok != 1 {
        return Err(ErrorStack::get()).context("SSL_set1_client_key_shares");
    }
    Ok(())
}

fn set_x25519_key_share_ssl_ref(ssl: &boring::ssl::SslRef) -> anyhow::Result<()> {
    let shares = [SSL_GROUP_X25519];
    let ok = unsafe {
        boring_sys::SSL_set1_client_key_shares(ssl.as_ptr(), shares.as_ptr(), shares.len())
    };
    if ok != 1 {
        return Err(ErrorStack::get()).context("SSL_set1_client_key_shares");
    }
    Ok(())
}

fn add_alps_ssl_ref(ssl: &boring::ssl::SslRef, use_new: bool) -> anyhow::Result<()> {
    let ok = unsafe {
        boring_sys::SSL_set_alps_use_new_codepoint(ssl.as_ptr(), i32::from(use_new));
        boring_sys::SSL_add_application_settings(
            ssl.as_ptr(),
            b"h2".as_ptr(),
            2,
            std::ptr::null(),
            0,
        )
    };
    if ok != 1 {
        return Err(ErrorStack::get()).context("SSL_add_application_settings");
    }
    Ok(())
}

/// Add h2 ALPS. `chrome_133`+ profiles use codepoint `0x44cd`;
/// `chrome_auto` and earlier Chrome versions keep `0x4469` compatibility.
pub fn add_chrome_alps(cfg: &mut ConnectConfiguration) -> anyhow::Result<()> {
    let use_new = USE_NEW_ALPS.load(Ordering::Acquire);
    add_alps_ssl_ref(cfg, use_new)
}

/// Mozilla root CAs (full DER certs) loaded into a BoringSSL store.
///
/// The store is built once per process (~150 parsed certs, ~0.8 MiB) and
/// every caller gets a refcounted clone (`X509_STORE_up_ref`) — with a
/// per-node-per-probe-cycle call pattern, building it fresh each time would
/// pin hundreds of megabytes in connector caches.
pub fn root_store() -> Result<boring::x509::store::X509Store, ErrorStack> {
    static ROOT_STORE: LazyLock<Option<boring::x509::store::X509Store>> =
        LazyLock::new(|| build_root_store().ok());
    match &*ROOT_STORE {
        Some(store) => Ok(store.clone()),
        None => build_root_store(),
    }
}

fn build_root_store() -> Result<boring::x509::store::X509Store, ErrorStack> {
    let mut builder = X509StoreBuilder::new()?;
    for der in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
        if let Ok(cert) = X509::from_der(der.as_ref()) {
            builder.add_cert(cert)?;
        }
    }
    Ok(builder.build())
}

/// Resolve the node's ECHConfigList, if any. Explicit `ech_config` wins over
/// `ech_config_path`. `ech_enabled` without configs is handled separately at
/// connect time via DNS HTTPS-RR discovery ([`discover_ech_config`]).
pub fn load_ech_config_list(node: &Node) -> anyhow::Result<Option<Vec<u8>>> {
    load_ech_config_list_with_reader(node, |path| read_dependency(node, path))
}

fn read_dependency(node: &Node, path: &str) -> anyhow::Result<String> {
    let path = honk_config::paths::resolve_dependency_path(path);
    std::fs::read_to_string(&path)
        .with_context(|| format!("node {}: read {}", node.name, path.display()))
}

fn load_ech_config_list_with_reader(
    node: &Node,
    read: impl FnOnce(&str) -> anyhow::Result<String>,
) -> anyhow::Result<Option<Vec<u8>>> {
    let Some(tls) = node.tls() else {
        return Ok(None);
    };
    if let Some(encoded) = &tls.ech_config {
        return decode_and_validate_ech_config_list(encoded)
            .map_err(anyhow::Error::msg)
            .map(Some)
            .with_context(|| format!("node {}: ech_config", node.name));
    }
    if let Some(path) = &tls.ech_config_path {
        let contents = read(path)?;
        return decode_and_validate_ech_config_list(&contents)
            .map_err(anyhow::Error::msg)
            .map(Some)
            .with_context(|| format!("node {}: ech_config_path", node.name));
    }
    Ok(None)
}
/// Validate fail-closed per-node TLS inputs without allocating an SSL_CTX or
/// root store. Runtime registries use this before publication; connectors are
/// built lazily when a node first enters the active working set.
pub fn validate_connector_config(node: &Node) -> anyhow::Result<()> {
    validate_connector_config_with_ech_reader(node, |path| read_dependency(node, path))
}

/// Validate the same TLS inputs using caller-authorized, captured ECH bytes.
/// Inline ECH takes precedence; this never performs discovery or constructs a connector.
pub fn validate_connector_config_with_ech_reader(
    node: &Node,
    read: impl FnOnce(&str) -> anyhow::Result<String>,
) -> anyhow::Result<()> {
    if node.tls().is_some_and(|tls| !tls.alpn.is_empty()) {
        node.validate_protocol()?;
    }
    load_ech_config_list_with_reader(node, read)?;
    if let Some(pin) = node.tls().and_then(|tls| tls.pin_sha256.as_deref())
        && parse_pin_sha256(pin).is_none()
    {
        anyhow::bail!(
            "node '{}': invalid tls_pin_sha256 (expected 64 hex chars)",
            node.name
        );
    }
    if let Some(tls) = node.tls() {
        let min_v = tls
            .min_version
            .as_deref()
            .map(parse_ssl_version)
            .transpose()?;
        let max_v = tls
            .max_version
            .as_deref()
            .map(parse_ssl_version)
            .transpose()?;
        if let (Some(min_raw), Some(max_raw)) =
            (tls.min_version.as_deref(), tls.max_version.as_deref())
            && honk_config::node::parse_tls_version_code(min_raw)
                > honk_config::node::parse_tls_version_code(max_raw)
        {
            anyhow::bail!(
                "node '{}': TLS min_version cannot exceed max_version",
                node.name
            );
        }
        let _ = (min_v, max_v);
        boring_cipher_list(&tls.cipher_suites)?;
        if let Some(fp) = tls.utls_fingerprint.as_deref()
            && UtlsProfile::parse(fp).is_none()
        {
            anyhow::bail!("node '{}': unsupported uTLS fingerprint '{fp}'", node.name);
        }
        if let Some(ca_pem) = load_pem_bundle(
            &node.name,
            &tls.certificate,
            tls.certificate_path.as_deref(),
            "certificate",
        )? {
            build_custom_ca_store(&ca_pem)?;
        }
        let client_cert = load_pem_bundle(
            &node.name,
            &tls.client_certificate,
            tls.client_certificate_path.as_deref(),
            "client_certificate",
        )?;
        let client_key = load_pem_bundle(
            &node.name,
            &tls.client_key,
            tls.client_key_path.as_deref(),
            "client_key",
        )?;
        if client_cert.is_some() != client_key.is_some() {
            anyhow::bail!(
                "node '{}': TLS mTLS requires both client_certificate and client_key",
                node.name
            );
        }
    }
    Ok(())
}

static USE_CHROME_TLS: LazyLock<AtomicBool> = LazyLock::new(|| AtomicBool::new(false));
static USE_NEW_ALPS: LazyLock<AtomicBool> = LazyLock::new(|| AtomicBool::new(false));
static GLOBAL_UTLS_PROFILE: LazyLock<parking_lot::RwLock<UtlsProfile>> =
    LazyLock::new(|| parking_lot::RwLock::new(UtlsProfile::Chrome { new_alps: false }));

fn version_uses_new_alps(imitate: &str, prefix: &str) -> bool {
    let Some(rest) = imitate.strip_prefix(prefix) else {
        return false;
    };
    let rest = rest.trim_start_matches(['_', '-']);
    let digits_len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits_len == 0 {
        return false;
    }
    rest[..digits_len]
        .parse::<u16>()
        .is_ok_and(|major| major >= 133)
}

/// Set the process-wide default TLS mode (`"tls"` or `"utls"`).
pub fn set_tls_mode(implementation: &str) {
    let chrome = implementation.eq_ignore_ascii_case("utls");
    USE_CHROME_TLS.store(chrome, Ordering::Release);
    tracing::info!("TLS mode: {} (uTLS fingerprint={})", implementation, chrome);
}

/// Set the process-wide default uTLS fingerprint profile.
pub fn set_utls_imitate(imitate: &str) {
    let requested = imitate.trim();
    match UtlsProfile::parse(requested) {
        Some(profile) => {
            USE_NEW_ALPS.store(profile.uses_new_alps(), Ordering::Release);
            *GLOBAL_UTLS_PROFILE.write() = profile;
        }
        None => {
            USE_NEW_ALPS.store(false, Ordering::Release);
            *GLOBAL_UTLS_PROFILE.write() = UtlsProfile::Chrome { new_alps: false };
            tracing::warn!(
                "utls_imitate '{}' is unrecognized; falling back to Chrome profile",
                requested
            );
        }
    }
}

/// uTLS fingerprint active (global `tls_implementation: utls`).
pub fn chrome_mode() -> bool {
    USE_CHROME_TLS.load(Ordering::Acquire)
}

pub fn effective_utls_profile(per_node: Option<&str>) -> anyhow::Result<UtlsProfile> {
    if let Some(fp) = per_node.map(str::trim).filter(|s| !s.is_empty()) {
        UtlsProfile::parse(fp).ok_or_else(|| anyhow::anyhow!("unsupported uTLS fingerprint '{fp}'"))
    } else if chrome_mode() {
        Ok(*GLOBAL_UTLS_PROFILE.read())
    } else {
        Ok(UtlsProfile::None)
    }
}

/// Process-wide cache for DNS-discovered ECHConfigLists (RFC 9460 HTTPS RR).
struct EchCacheEntry {
    config: Option<Vec<u8>>,
    expires: std::time::Instant,
}

const MAX_ECH_CACHE_ENTRIES: usize = 256;

static ECH_DISCOVERY_CACHE: LazyLock<
    parking_lot::Mutex<std::collections::HashMap<String, EchCacheEntry>>,
> = LazyLock::new(Default::default);

fn insert_ech_cache_entry(
    cache: &mut std::collections::HashMap<String, EchCacheEntry>,
    key: String,
    entry: EchCacheEntry,
    now: std::time::Instant,
) {
    if !cache.contains_key(&key) && cache.len() >= MAX_ECH_CACHE_ENTRIES {
        cache.retain(|_, existing| existing.expires > now);
        while cache.len() >= MAX_ECH_CACHE_ENTRIES {
            let Some(evict) = cache
                .iter()
                .min_by(|(k1, e1), (k2, e2)| e1.expires.cmp(&e2.expires).then_with(|| k1.cmp(k2)))
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            cache.remove(&evict);
        }
    }
    cache.insert(key, entry);
}

/// Discover a domain's ECHConfigList via DNS HTTPS records (RFC 9460),
/// cached per domain (positive: record TTL clamped to 60s..1d; negative:
/// 5 min). Best-effort and fail-open: any failure yields `None`, unlike
/// explicit `ech_config` which is fail-closed.
pub async fn discover_ech_config(domain: &str) -> Option<Vec<u8>> {
    let key = ech_discovery_name(domain)?.to_ascii_lowercase();
    if let Some(hit) = ECH_DISCOVERY_CACHE.lock().get(&key)
        && hit.expires > std::time::Instant::now()
    {
        return hit.config.clone();
    }
    let (config, ttl) = match tokio::time::timeout(
        std::time::Duration::from_secs(3),
        crate::bootstrap::query_ech_config(&key),
    )
    .await
    {
        Ok(Ok(Some((ech, ttl)))) => match validate_ech_config_list(&ech) {
            Ok(()) => (Some(ech), ttl.clamp(60, 86400)),
            Err(_) => {
                tracing::debug!(
                    domain = %key,
                    "ignoring malformed ECHConfigList from DNS HTTPS RR"
                );
                (None, 300)
            }
        },
        _ => (None, 300),
    };
    if config.is_some() {
        tracing::debug!(domain = %key, "discovered ECH config via DNS HTTPS RR");
    }
    let now = std::time::Instant::now();
    insert_ech_cache_entry(
        &mut ECH_DISCOVERY_CACHE.lock(),
        key,
        EchCacheEntry {
            config: config.clone(),
            expires: now + std::time::Duration::from_secs(ttl as u64),
        },
        now,
    );
    config
}

/// Build the shared BoringSSL trust and protocol defaults.
///
/// `SslConnector::builder` parses the OS CA bundle into the context's own
/// cert store (~0.8 MiB of C heap) and `set_verify_cert_store` would only
/// override it for verification, leaving that copy resident. Replacing the
/// store itself frees the copy and shares the process-wide one.
fn base_builder(
    skip_cert_verify: bool,
    read_ahead: bool,
) -> anyhow::Result<boring::ssl::SslConnectorBuilder> {
    let mut builder = SslConnector::builder(SslMethod::tls())?;
    builder.set_min_proto_version(Some(SslVersion::TLS1_2))?;
    builder.set_max_proto_version(Some(SslVersion::TLS1_3))?;
    builder.set_read_ahead(read_ahead);
    builder.set_cert_store(root_store()?);
    builder.set_keylog_callback(record13::capture_tls13_keylog);
    builder.set_verify(if skip_cert_verify {
        SslVerifyMode::NONE
    } else {
        SslVerifyMode::PEER
    });
    Ok(builder)
}

/// Everything that shapes an `SslConnector` context. Building one costs the
/// OS CA bundle parse (several ms of CPU, transient C heap), so dials share
/// contexts per shape instead of building one per connection.
#[derive(Clone, PartialEq, Eq, Hash)]
struct ConnectorKey {
    reality: bool,
    skip_verify: bool,
    read_ahead: bool,
    pin: Option<[u8; 32]>,
    alpn: Option<Vec<u8>>,
    curves: Option<String>,
    min_version: Option<u8>,
    max_version: Option<u8>,
    cipher_list: Option<String>,
    ca_hash: Option<[u8; 32]>,
    client_identity_hash: Option<[u8; 32]>,
    utls: UtlsProfile,
}

/// Shapes only multiply with distinct pins or ALPN overrides; past this the
/// cache restarts empty. Handshakes in flight keep their own context clone.
// ponytail: restart-on-full instead of an LRU; add one if pinned fleets thrash it.
const MAX_SHARED_CONNECTORS: usize = 128;
const SESSION_TICKETS_CAP: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct SessionTicketKey {
    ctx_id: u64,
    server_name: String,
}

struct SessionAttempt {
    key: SessionTicketKey,
    offered_ptr: Option<usize>,
}

#[derive(Clone)]
struct CachedConnector {
    connector: SslConnector,
    ctx_id: u64,
}

static SESSION_KEY_INDEX: LazyLock<Index<Ssl, SessionTicketKey>> = LazyLock::new(|| {
    Ssl::new_ex_index::<SessionTicketKey>().expect("alloc BoringSSL session ticket ex_data index")
});

fn session_tickets() -> &'static parking_lot::Mutex<lru::LruCache<SessionTicketKey, SslSession>> {
    static CACHE: LazyLock<parking_lot::Mutex<lru::LruCache<SessionTicketKey, SslSession>>> =
        LazyLock::new(|| {
            parking_lot::Mutex::new(lru::LruCache::new(
                std::num::NonZeroUsize::new(SESSION_TICKETS_CAP).expect("non-zero capacity"),
            ))
        });
    &CACHE
}

fn store_session_ticket(key: SessionTicketKey, session: SslSession) {
    session_tickets().lock().put(key, session);
}

fn take_session_ticket(key: &SessionTicketKey) -> Option<SslSession> {
    session_tickets().lock().get(key).cloned()
}

fn evict_session_ticket_if_current(key: &SessionTicketKey, offered_ptr: usize) {
    let mut cache = session_tickets().lock();
    let matches = cache
        .peek(key)
        .is_some_and(|current| ForeignTypeRef::as_ptr(&**current) as usize == offered_ptr);
    if matches {
        cache.pop(key);
    }
}

fn evict_session_attempt(attempt: Option<SessionAttempt>) {
    if let Some(attempt) = attempt
        && let Some(offered_ptr) = attempt.offered_ptr
    {
        evict_session_ticket_if_current(&attempt.key, offered_ptr);
    }
}

fn enable_client_session_cache(builder: &mut SslContextBuilder) {
    builder.set_session_cache_mode(SslSessionCacheMode::CLIENT);
    builder.set_new_session_callback(|ssl, session| store_session_for(ssl, session));
}

/// Caches `session` under the ticket key `attach_session_ticket` put on `ssl`.
fn store_session_for(ssl: &SslRef, session: SslSession) {
    if let Some(key) = ssl.ex_data(*SESSION_KEY_INDEX) {
        store_session_ticket(key.clone(), session);
    }
}

/// Whether `ssl` was set up to cache the session tickets it receives.
fn caches_session_tickets(ssl: &SslRef) -> bool {
    ssl.ex_data(*SESSION_KEY_INDEX).is_some()
}

fn shared_connector(
    key: ConnectorKey,
    build: impl FnOnce() -> anyhow::Result<SslConnector>,
) -> anyhow::Result<(SslConnector, u64)> {
    static NEXT_CTX_ID: AtomicU64 = AtomicU64::new(1);
    static CACHE: LazyLock<
        parking_lot::Mutex<std::collections::HashMap<ConnectorKey, CachedConnector>>,
    > = LazyLock::new(Default::default);
    let mut cache = CACHE.lock();
    if let Some(entry) = cache.get(&key) {
        return Ok((entry.connector.clone(), entry.ctx_id));
    }
    let connector = build()?;
    let ctx_id = NEXT_CTX_ID.fetch_add(1, Ordering::Relaxed);
    if cache.len() >= MAX_SHARED_CONNECTORS {
        cache.clear();
    }
    cache.insert(
        key,
        CachedConnector {
            connector: connector.clone(),
            ctx_id,
        },
    );
    Ok((connector, ctx_id))
}

/// Parse a `pinSHA256` value (hex, optionally colon-separated) into 32 bytes.
pub fn parse_pin_sha256(s: &str) -> Option<[u8; 32]> {
    let hex: String = s
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .collect();
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(hex.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

/// Custom verify callback matching the peer leaf certificate's SHA-256
/// against a configured pin (`pinSHA256` semantics: replaces PKI chain and
/// hostname verification entirely).
pub fn pin_sha256_custom_verify(
    pin: [u8; 32],
) -> impl Fn(&mut boring::ssl::SslRef) -> Result<(), boring::ssl::SslVerifyError> + Send + Sync + 'static
{
    move |ssl| {
        let matches = ssl
            .peer_certificate()
            .and_then(|cert| cert.digest(boring::hash::MessageDigest::sha256()).ok())
            .is_some_and(|digest| digest.as_ref() == pin);
        if matches {
            Ok(())
        } else {
            Err(boring::ssl::SslVerifyError::Invalid(
                boring::ssl::SslAlert::BAD_CERTIFICATE,
            ))
        }
    }
}

/// Custom verify callback pinning the peer leaf certificate's SubjectPublicKeyInfo
/// (SPKI) SHA-256 hash — used by Cloudflare WARP MASQUE (`peer_public_key`).
pub fn pin_spki_sha256_custom_verify(
    pin: [u8; 32],
) -> impl Fn(&mut boring::ssl::SslRef) -> Result<(), boring::ssl::SslVerifyError> + Send + Sync + 'static
{
    use sha2::Digest as _;
    move |ssl| {
        let matches = ssl
            .peer_certificate()
            .and_then(|cert| cert.public_key().ok())
            .and_then(|pkey| pkey.public_key_to_der().ok())
            .is_some_and(|spki_der| {
                let digest = sha2::Sha256::digest(&spki_der);
                digest.as_slice() == pin
            });
        if matches {
            Ok(())
        } else {
            Err(boring::ssl::SslVerifyError::Invalid(
                boring::ssl::SslAlert::BAD_CERTIFICATE,
            ))
        }
    }
}

/// Build a BoringSSL `SslConnector` configured for mTLS (client cert + key PEM)
/// and optional SPKI SHA-256 pinning (used by WARP MASQUE HTTP/2 fallback).
pub fn build_mtls_ssl_connector(
    alpn: &[&[u8]],
    client_cert_pem: &[u8],
    client_key_pem: &[u8],
    pin_spki_sha256: Option<[u8; 32]>,
    skip_cert_verify: bool,
) -> anyhow::Result<boring::ssl::SslConnector> {
    let mut builder = boring::ssl::SslConnector::builder(boring::ssl::SslMethod::tls())?;
    builder.set_min_proto_version(Some(boring::ssl::SslVersion::TLS1_2))?;
    let cert = boring::x509::X509::from_pem(client_cert_pem)?;
    let pkey = boring::pkey::PKey::private_key_from_pem(client_key_pem)?;
    builder.set_certificate(&cert)?;
    builder.set_private_key(&pkey)?;
    builder.check_private_key()?;
    if !alpn.is_empty() {
        let alpn_wire: Vec<u8> = alpn
            .iter()
            .flat_map(|p| std::iter::once(p.len() as u8).chain(p.iter().copied()))
            .collect();
        builder.set_alpn_protos(&alpn_wire)?;
    }
    if let Some(pin) = pin_spki_sha256 {
        builder.set_custom_verify_callback(SslVerifyMode::PEER, pin_spki_sha256_custom_verify(pin));
    } else if skip_cert_verify {
        builder.set_verify(SslVerifyMode::NONE);
    } else {
        builder.set_verify(SslVerifyMode::PEER);
        builder.set_verify_cert_store(root_store()?)?;
    }
    Ok(builder.build())
}

pub fn apply_chrome_ctx(builder: &mut SslContextBuilder) -> anyhow::Result<()> {
    builder.set_grease_enabled(true);
    builder.set_sigalgs_list(CHROME_SIGALGS)?;
    builder.set_curves_list(CHROME_CURVES)?;
    builder.add_certificate_compression_algorithm(BrotliCertCompression)?;
    Ok(())
}

pub fn build_connector(node: &Node) -> anyhow::Result<TlsConnector> {
    let tls = node.tls().ok_or_else(|| {
        anyhow::anyhow!(
            "internal configuration error: node '{}' protocol '{}' has no TLS options",
            node.name,
            node.protocol().as_str()
        )
    })?;
    let http1_only = node
        .transport()
        .is_some_and(|transport| matches!(transport.transport.as_str(), "ws" | "httpupgrade"))
        || node.http().and_then(|http| http.http_version.as_deref()) == Some("http/1.1");
    let h2_only = node
        .transport()
        .is_some_and(|transport| matches!(transport.transport.as_str(), "grpc" | "xhttp"))
        || node.http().and_then(|http| http.http_version.as_deref()) == Some("h2")
        || node.naive().is_some();
    let read_ahead = node.vless().is_none_or(|vless| !vless.is_vision());
    let ech_config_list = load_ech_config_list(node)?;
    if !tls.alpn.is_empty() {
        node.validate_protocol()?;
    }
    build_connector_from_tls(
        &node.name,
        tls,
        ech_config_list,
        http1_only,
        h2_only,
        read_ahead,
    )
}

pub fn boring_curves_list(groups: &[String]) -> anyhow::Result<Option<String>> {
    if groups.is_empty() {
        return Ok(None);
    }
    let mut names = Vec::with_capacity(groups.len());
    for group in groups {
        let mapped = match honk_config::node::canonical_tls_key_exchange_group(group) {
            Some("X25519MLKEM768") => "X25519MLKEM768",
            Some("SecP256r1MLKEM768") => "SecP256r1MLKEM768",
            Some("X25519") => "X25519",
            Some("SecP256r1") => "P-256",
            Some("SecP384r1") => "P-384",
            _ => anyhow::bail!("unsupported TLS key_exchange_group '{group}'"),
        };
        if !names.contains(&mapped) {
            names.push(mapped);
        }
    }
    Ok(Some(names.join(":")))
}

pub fn parse_ssl_version(raw: &str) -> anyhow::Result<SslVersion> {
    match raw.trim() {
        "1.0" => Ok(SslVersion::TLS1),
        "1.1" => Ok(SslVersion::TLS1_1),
        "1.2" => Ok(SslVersion::TLS1_2),
        "1.3" => Ok(SslVersion::TLS1_3),
        other => {
            anyhow::bail!("unsupported TLS version '{other}' (expected 1.0, 1.1, 1.2, or 1.3)")
        }
    }
}

pub fn boring_cipher_list(suites: &[String]) -> anyhow::Result<Option<String>> {
    if suites.is_empty() {
        return Ok(None);
    }
    let mut tls12 = Vec::new();
    for raw in suites {
        let Some(canonical) = honk_config::node::canonical_tls_cipher_suite(raw) else {
            anyhow::bail!("unsupported TLS cipher suite '{raw}'");
        };
        let mapped = match canonical {
            "TLS_RSA_WITH_AES_128_CBC_SHA" => Some("AES128-SHA"),
            "TLS_RSA_WITH_AES_256_CBC_SHA" => Some("AES256-SHA"),
            "TLS_RSA_WITH_AES_128_GCM_SHA256" => Some("AES128-GCM-SHA256"),
            "TLS_RSA_WITH_AES_256_GCM_SHA384" => Some("AES256-GCM-SHA384"),
            "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA" => Some("ECDHE-ECDSA-AES128-SHA"),
            "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA" => Some("ECDHE-ECDSA-AES256-SHA"),
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA" => Some("ECDHE-RSA-AES128-SHA"),
            "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA" => Some("ECDHE-RSA-AES256-SHA"),
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" => Some("ECDHE-ECDSA-AES128-GCM-SHA256"),
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" => Some("ECDHE-ECDSA-AES256-GCM-SHA384"),
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" => Some("ECDHE-RSA-AES128-GCM-SHA256"),
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" => Some("ECDHE-RSA-AES256-GCM-SHA384"),
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256" => {
                Some("ECDHE-ECDSA-CHACHA20-POLY1305")
            }
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256" => Some("ECDHE-RSA-CHACHA20-POLY1305"),
            // TLS 1.3 cipher suites are always managed by BoringSSL's TLS 1.3 suite list.
            "TLS_AES_128_GCM_SHA256"
            | "TLS_AES_256_GCM_SHA384"
            | "TLS_CHACHA20_POLY1305_SHA256" => None,
            _ => unreachable!("canonical_tls_cipher_suite returned unknown suite"),
        };
        if let Some(name) = mapped
            && !tls12.contains(&name)
        {
            tls12.push(name);
        }
    }
    Ok((!tls12.is_empty()).then(|| tls12.join(":")))
}

pub fn load_pem_bundle(
    name: &str,
    inline: &[String],
    path: Option<&str>,
    label: &str,
) -> anyhow::Result<Option<Vec<u8>>> {
    if inline.is_empty() && path.is_none() {
        return Ok(None);
    }
    let mut out = Vec::new();
    if !inline.is_empty() {
        out.extend_from_slice(inline.join("\n").as_bytes());
        out.push(b'\n');
    }
    if let Some(p) = path {
        let resolved = honk_config::paths::resolve_dependency_path(p);
        let bytes = std::fs::read(&resolved)
            .with_context(|| format!("node '{name}': read TLS {label} {}", resolved.display()))?;
        out.extend_from_slice(&bytes);
        out.push(b'\n');
    }
    Ok(Some(out))
}

pub fn build_custom_ca_store(pem: &[u8]) -> anyhow::Result<boring::x509::store::X509Store> {
    let certs = X509::stack_from_pem(pem).context("invalid custom TLS CA certificate PEM")?;
    anyhow::ensure!(
        !certs.is_empty(),
        "custom TLS CA certificate PEM contains no certificates"
    );
    let mut builder = X509StoreBuilder::new()?;
    for cert in certs {
        builder.add_cert(cert)?;
    }
    Ok(builder.build())
}

pub fn apply_client_identity(
    builder: &mut SslContextBuilder,
    cert_pem: &[u8],
    key_pem: &[u8],
) -> anyhow::Result<()> {
    let certs = X509::stack_from_pem(cert_pem).context("invalid mTLS client certificate PEM")?;
    anyhow::ensure!(
        !certs.is_empty(),
        "mTLS client certificate PEM contains no certificates"
    );
    let pkey = boring::pkey::PKey::private_key_from_pem(key_pem)
        .context("invalid mTLS client private key PEM")?;
    builder.set_certificate(&certs[0])?;
    for extra in &certs[1..] {
        builder.add_extra_chain_cert(extra.clone())?;
    }
    builder.set_private_key(&pkey)?;
    builder
        .check_private_key()
        .context("mTLS client certificate and private key do not match")?;
    Ok(())
}

fn sha256_bytes(parts: &[&[u8]]) -> [u8; 32] {
    use sha2::Digest as _;
    let mut hasher = sha2::Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

pub fn build_connector_from_tls(
    name: &str,
    tls: &honk_config::node::TlsOptions,
    ech_config_list: Option<Vec<u8>>,
    http1_only: bool,
    h2_only: bool,
    read_ahead: bool,
) -> anyhow::Result<TlsConnector> {
    let utls = effective_utls_profile(tls.utls_fingerprint.as_deref())?;
    let chrome = utls.is_enabled();
    let pin = match tls.pin_sha256.as_deref() {
        Some(s) => Some(parse_pin_sha256(s).ok_or_else(|| {
            // pinSHA256 is a security assertion: an unparseable pin
            // must fail closed, never degrade to plain PKI.
            anyhow::anyhow!("node '{name}': invalid tls_pin_sha256 (expected 64 hex chars)",)
        })?),
        None => None,
    };
    let min_version_code = match tls.min_version.as_deref() {
        Some(raw) => Some(
            honk_config::node::parse_tls_version_code(raw).ok_or_else(|| {
                anyhow::anyhow!("node '{name}': unsupported TLS min_version '{raw}'")
            })?,
        ),
        None => None,
    };
    let max_version_code = match tls.max_version.as_deref() {
        Some(raw) => Some(
            honk_config::node::parse_tls_version_code(raw).ok_or_else(|| {
                anyhow::anyhow!("node '{name}': unsupported TLS max_version '{raw}'")
            })?,
        ),
        None => None,
    };
    if let (Some(min_v), Some(max_v)) = (min_version_code, max_version_code)
        && min_v > max_v
    {
        anyhow::bail!("node '{name}': TLS min_version cannot exceed max_version");
    }
    let min_ssl_version = tls
        .min_version
        .as_deref()
        .map(parse_ssl_version)
        .transpose()?;
    let max_ssl_version = tls
        .max_version
        .as_deref()
        .map(parse_ssl_version)
        .transpose()?;
    let cipher_list = boring_cipher_list(&tls.cipher_suites)?;
    let ca_pem = load_pem_bundle(
        name,
        &tls.certificate,
        tls.certificate_path.as_deref(),
        "certificate",
    )?;
    let client_cert_pem = load_pem_bundle(
        name,
        &tls.client_certificate,
        tls.client_certificate_path.as_deref(),
        "client_certificate",
    )?;
    let client_key_pem = load_pem_bundle(
        name,
        &tls.client_key,
        tls.client_key_path.as_deref(),
        "client_key",
    )?;
    if client_cert_pem.is_some() != client_key_pem.is_some() {
        anyhow::bail!("node '{name}': TLS mTLS requires both client_certificate and client_key");
    }
    let ca_hash = ca_pem.as_deref().map(|bytes| sha256_bytes(&[bytes]));
    let client_identity_hash = match (&client_cert_pem, &client_key_pem) {
        (Some(cert), Some(key)) => Some(sha256_bytes(&[cert, b"\0", key])),
        _ => None,
    };
    let custom_alpn = if tls.alpn.is_empty() {
        None
    } else {
        let mut wire = Vec::with_capacity(tls.alpn.iter().map(|proto| 1 + proto.len()).sum());
        for proto in &tls.alpn {
            wire.push(proto.len() as u8);
            wire.extend_from_slice(proto.as_bytes());
        }
        Some(wire)
    };
    let alps = utls.uses_alps()
        && if tls.alpn.is_empty() {
            !http1_only
        } else {
            tls.alpn.iter().any(|protocol| protocol == "h2")
        };
    let default_alpn = if h2_only {
        Some(b"\x02h2".as_slice())
    } else {
        chrome.then_some(if http1_only {
            HTTP11_ALPN_WIRE
        } else {
            CHROME_ALPN_WIRE
        })
    };
    let alpn_wire = custom_alpn.as_deref().or(default_alpn);
    let skip_verify = tls.skip_cert_verify || pin.is_some();
    let curves = boring_curves_list(&tls.key_exchange_groups)?;
    let custom_curves = curves.is_some();
    let key = ConnectorKey {
        reality: false,
        skip_verify,
        read_ahead,
        pin,
        alpn: alpn_wire.map(<[u8]>::to_vec),
        curves: curves.clone(),
        min_version: min_version_code,
        max_version: max_version_code,
        cipher_list: cipher_list.clone(),
        ca_hash,
        client_identity_hash,
        utls,
    };
    let resumable = pin.is_none();
    let (connector, ctx_id) = shared_connector(key, || {
        let mut builder = base_builder(skip_verify, read_ahead)?;
        if let Some(min_v) = min_ssl_version {
            builder.set_min_proto_version(Some(min_v))?;
        }
        if let Some(max_v) = max_ssl_version {
            builder.set_max_proto_version(Some(max_v))?;
        }
        if let Some(pin) = pin {
            builder.set_session_cache_mode(SslSessionCacheMode::OFF);
            builder.set_custom_verify_callback(SslVerifyMode::PEER, pin_sha256_custom_verify(pin));
        } else {
            if let Some(ref pem) = ca_pem
                && !skip_verify
            {
                builder.set_cert_store(build_custom_ca_store(pem)?);
            }
            enable_client_session_cache(&mut builder);
        }
        if let (Some(cert_pem), Some(key_pem)) = (&client_cert_pem, &client_key_pem) {
            apply_client_identity(&mut builder, cert_pem, key_pem)?;
        }
        if utls.is_enabled() {
            utls.apply_ctx(&mut builder)?;
        }
        if let Some(ref ciphers) = cipher_list {
            builder.set_cipher_list(ciphers)?;
        }
        if let Some(ref curves_list) = curves {
            builder.set_curves_list(curves_list)?;
        }
        if let Some(alpn_wire) = alpn_wire {
            builder.set_alpn_protos(alpn_wire)?;
        }
        Ok(builder.build())
    })?;

    Ok(TlsConnector {
        connector,
        ctx_id,
        resumable,
        utls,
        alps,
        custom_curves,
        disable_sni: tls.disable_sni,
        ech_discovery: tls.uses_ech_discovery(),
        ech_config_list: ech_config_list.map(Arc::new),
        fragment: fragment::NodeFragmentPolicy::from_tls_options(tls),
    })
}

/// BoringSSL connector for DNS upstreams (DoT/DoH): caller-chosen ALPN,
/// webpki verification, the global uTLS fingerprint mode applies.
pub fn build_dns_connector(
    skip_cert_verify: bool,
    alpn_wire: &[u8],
) -> anyhow::Result<TlsConnector> {
    let utls = effective_utls_profile(None)?;
    let key = ConnectorKey {
        reality: false,
        skip_verify: skip_cert_verify,
        read_ahead: true,
        pin: None,
        alpn: (!alpn_wire.is_empty()).then(|| alpn_wire.to_vec()),
        curves: None,
        min_version: None,
        max_version: None,
        cipher_list: None,
        ca_hash: None,
        client_identity_hash: None,
        utls,
    };
    let (connector, ctx_id) = shared_connector(key, || {
        let mut builder = base_builder(skip_cert_verify, true)?;
        enable_client_session_cache(&mut builder);
        if utls.is_enabled() {
            utls.apply_ctx(&mut builder)?;
        }
        if !alpn_wire.is_empty() {
            builder.set_alpn_protos(alpn_wire)?;
        }
        Ok(builder.build())
    })?;
    Ok(TlsConnector {
        connector,
        ctx_id,
        resumable: true,
        utls,
        alps: utls.uses_alps() && alpn_wire.windows(3).any(|proto| proto == b"\x02h2"),
        custom_curves: false,
        disable_sni: false,
        ech_config_list: None,
        ech_discovery: false,
        fragment: fragment::NodeFragmentPolicy::default(),
    })
}

/// ALPN wire offering HTTP/2 with HTTP/1.1 fallback (Chrome / Go-client
/// style: the server picks).
const PROBE_ALPN_WIRE: &[u8] = b"\x02h2\x08http/1.1";

/// Connector for urltest-style latency probes. Offers `h2,http/1.1` — the
/// probe dispatches on the negotiated protocol (HTTP/1.1 HEAD or a real H2
/// session), so h2-only and h2-preferring endpoints (gstatic & co.) work,
/// and in Chrome mode the offer matches the browser fingerprint anyway.
pub fn build_http_probe_connector(skip_cert_verify: bool) -> anyhow::Result<TlsConnector> {
    build_dns_connector(skip_cert_verify, PROBE_ALPN_WIRE)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod ech_tests;

#[cfg(test)]
mod pin_tests;

#[cfg(test)]
mod batch_read_tests;

/// REALITY's TLS-1.3-only connector; authentication runs post-handshake in
/// `reality::verify_server_certificate`. Chrome mode configures the ctx-level
/// emulation fields. REALITY callers never restore a cached SSL session.
pub fn build_reality_connector(chrome: bool) -> anyhow::Result<SslConnector> {
    let utls = if chrome {
        UtlsProfile::Chrome {
            new_alps: USE_NEW_ALPS.load(Ordering::Acquire),
        }
    } else {
        UtlsProfile::None
    };
    let key = ConnectorKey {
        reality: true,
        skip_verify: true,
        read_ahead: false,
        pin: None,
        alpn: None,
        curves: None,
        min_version: None,
        max_version: None,
        cipher_list: None,
        ca_hash: None,
        client_identity_hash: None,
        utls,
    };
    shared_connector(key, || {
        let mut builder = base_builder(true, false)?;
        builder.set_session_cache_mode(SslSessionCacheMode::OFF);
        builder.set_min_proto_version(Some(SslVersion::TLS1_3))?;
        if chrome {
            apply_chrome_ctx(&mut builder)?;
            builder.set_cipher_list(CHROME_CIPHER_LIST)?;
            builder.set_alpn_protos(CHROME_ALPN_WIRE)?;
            builder.enable_ocsp_stapling();
            builder.enable_signed_cert_timestamps();
        }
        Ok(builder.build())
    })
    .map(|(connector, _)| connector)
}
