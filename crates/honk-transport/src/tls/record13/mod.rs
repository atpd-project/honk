//! Post-handshake TLS 1.3 record layer backed directly by BoringSSL `EVP_AEAD`.
//!
//! BoringSSL performs the full TLS handshake (preserving Chrome uTLS, ECH,
//! ALPN, certificate verification, and pin checks). Once a TLS 1.3 handshake
//! completes on an exact record boundary, ownership of the underlying
//! `ObservedTcp` is reclaimed via `SslStream::into_inner()` and subsequent
//! application records are encrypted/decrypted directly in Rust with
//! `boring::aead::AeadCtx` — eliminating per-poll `Waker::clone`, BoringSSL
//! BIO callback round-trips, and `ObservedTcp::stage` copies.
//!
//! TLS 1.2 or unsupported cipher suites fall back transparently to BoringSSL.

mod bridge;
mod io;
mod keylog;
mod stream;

use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};

use boring::ssl::{ConnectConfiguration, HandshakeError, SslVersion};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::transport_quality::tcp::ObservedTcp;

pub(super) use bridge::ExactRecordBridge;
pub use bridge::FallbackBoringStream;
use bridge::{ExactHandshakeFuture, TicketSink};
pub use keylog::capture_tls13_keylog;
use keylog::{TLS13_SECRETS_INDEX, Tls13Cipher, Tls13Secrets};
pub use stream::Tls13RecordStream;

pub trait PipelineTcp {
    fn pipeline_tcp(&self) -> Option<&tokio::net::TcpStream> {
        None
    }
}

impl PipelineTcp for ObservedTcp {
    fn pipeline_tcp(&self) -> Option<&tokio::net::TcpStream> {
        Some(self.tcp_ref())
    }
}

impl PipelineTcp for tokio::net::TcpStream {
    fn pipeline_tcp(&self) -> Option<&tokio::net::TcpStream> {
        Some(self)
    }
}

const TLS_RECORD_HDR_LEN: usize = 5;
const TLS_RECORD_MAX_PLAIN: usize = 16 * 1024;
const TLS_AEAD_TAG_LEN: usize = 16;
const TLS_RECORD_OVERHEAD: usize = TLS_RECORD_HDR_LEN + 1 + TLS_AEAD_TAG_LEN;
const TLS_MAX_CIPHERTEXT_LEN: usize = TLS_RECORD_MAX_PLAIN + 256;

const CONTENT_CHANGE_CIPHER_SPEC: u8 = 0x14;
const CONTENT_ALERT: u8 = 0x15;
const CONTENT_HANDSHAKE: u8 = 0x16;
const CONTENT_APPLICATION_DATA: u8 = 0x17;

const HANDSHAKE_NEW_SESSION_TICKET: u8 = 4;
const HANDSHAKE_KEY_UPDATE: u8 = 24;

const SEND_BATCH_PLAIN: usize = 128 * 1024;
const SEND_BUF_CAP: usize =
    256 * 1024 + (256 * 1024 / TLS_RECORD_MAX_PLAIN + 2) * TLS_RECORD_OVERHEAD;
const RECV_BUF_INIT: usize = 8 * 1024;
const RECV_BUF_BULK: usize = 256 * 1024 + 4096;

/// Rekey TX proactively well before the RFC 8446 AEAD record limit.
const TX_REKEY_RECORD_LIMIT: u64 = 1u64 << 23;

/// Fast TLS stream: pure-Rust TLS 1.3 record layer when negotiated,
/// transparent BoringSSL fallback otherwise.
#[derive(Debug)]
pub enum FastTlsStream<S> {
    Record13(Box<Tls13RecordStream<S>>),
    Boring(Box<FallbackBoringStream<S>>),
}

impl<S> FastTlsStream<S> {
    #[cfg(any(unix, test))]
    pub fn get_ref(&self) -> &S {
        match self {
            Self::Record13(s) => s.get_ref(),
            Self::Boring(s) => s.get_ref(),
        }
    }

    pub fn get_mut(&mut self) -> &mut S {
        match self {
            Self::Record13(s) => s.get_mut(),
            Self::Boring(s) => s.get_mut(),
        }
    }

    pub fn is_record13(&self) -> bool {
        matches!(self, Self::Record13(_))
    }

    pub fn can_direct_tcp(&self) -> bool {
        matches!(self, Self::Record13(s) if s.can_direct_inner())
    }

    pub fn set_one_record_per_read(&mut self, enabled: bool) {
        if let Self::Record13(s) = self {
            s.set_one_record_per_read(enabled);
        }
    }

    pub fn enable_direct_rx(&mut self) {
        if let Self::Record13(s) = self {
            s.enable_direct_rx();
        }
    }

    pub fn enable_direct_tx(&mut self) -> bool {
        match self {
            Self::Record13(s) => s.enable_direct_tx(),
            Self::Boring(_) => false,
        }
    }

    pub fn try_into_direct_tcp(self) -> Result<(S, Vec<u8>), Self> {
        match self {
            Self::Record13(s) => s.try_into_direct_inner().map_err(Self::Record13),
            other @ Self::Boring(_) => Err(other),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + PipelineTcp + Unpin> AsyncRead for FastTlsStream<S> {
    #[inline]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.as_mut().get_mut() {
            Self::Record13(s) => Pin::new(s).poll_read(cx, buf),
            Self::Boring(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + PipelineTcp + Unpin> AsyncWrite for FastTlsStream<S> {
    #[inline]
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.as_mut().get_mut() {
            Self::Record13(s) => Pin::new(s).poll_write(cx, buf),
            Self::Boring(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    #[inline]
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.as_mut().get_mut() {
            Self::Record13(s) => Pin::new(s).poll_flush(cx),
            Self::Boring(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.as_mut().get_mut() {
            Self::Record13(s) => Pin::new(s).poll_shutdown(cx),
            Self::Boring(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

type FastHandshakeResult<S> =
    Result<(FastTlsStream<S>, Option<Vec<u8>>), HandshakeError<ExactRecordBridge<S>>>;

fn promote_tls13_stream<S>(
    mut ssl_stream: boring::ssl::SslStream<ExactRecordBridge<S>>,
    is_server: bool,
) -> FastHandshakeResult<S> {
    let alpn = ssl_stream
        .ssl()
        .selected_alpn_protocol()
        .map(<[u8]>::to_vec);
    let can_promote = ssl_stream.ssl().version2() == Some(SslVersion::TLS1_3)
        && ssl_stream.ssl().pending() == 0
        && ssl_stream.get_ref().at_record_boundary();

    if can_promote
        && let Some(cipher) = ssl_stream
            .ssl()
            .current_cipher()
            .and_then(|c| c.standard_name())
            .and_then(Tls13Cipher::from_standard_name)
        && let Some((tx_secret, rx_secret)) = ssl_stream
            .ssl()
            .ex_data(*TLS13_SECRETS_INDEX)
            .and_then(|slot| slot.lock().ok())
            .and_then(|s| {
                let c = s.client_traffic_secret_0?;
                let sv = s.server_traffic_secret_0?;
                if is_server {
                    Some((sv, c))
                } else {
                    Some((c, sv))
                }
            })
        && tx_secret.len() == cipher.secret_len()
        && rx_secret.len() == cipher.secret_len()
    {
        let (inner, prefill) = ssl_stream.get_mut().detach();
        match Tls13RecordStream::new(inner, cipher, tx_secret, rx_secret) {
            Ok(mut fast) => {
                fast.prefill_rx(prefill);
                if !is_server && super::caches_session_tickets(ssl_stream.ssl()) {
                    fast.tickets = Some(TicketSink(ssl_stream));
                }
                return Ok((FastTlsStream::Record13(Box::new(fast)), alpn));
            }
            Err(_) => {
                // `inner` was already moved; key derivation on valid BoringSSL
                // secrets cannot fail unless OOM. Surface as setup failure.
                return Err(HandshakeError::SetupFailure(
                    boring::error::ErrorStack::get(),
                ));
            }
        }
    }

    ssl_stream.get_mut().disable_record_cap();
    ssl_stream.get_mut().fragment = None;
    Ok((
        FastTlsStream::Boring(Box::new(FallbackBoringStream(ssl_stream))),
        alpn,
    ))
}

/// Complete a BoringSSL client handshake and promote TLS 1.3 connections to
/// [`Tls13RecordStream`] when the cipher suite and traffic secrets are ready.
pub(super) async fn connect_fast_config(
    cfg: ConnectConfiguration,
    domain: &str,
    stream: ObservedTcp,
    fragment_policy: super::fragment::FragmentPolicy,
) -> FastHandshakeResult<ObservedTcp> {
    let mut mid = cfg
        .setup_connect(
            domain,
            ExactRecordBridge::new_with_fragment(stream, fragment_policy),
        )
        .map_err(HandshakeError::SetupFailure)?;
    mid.ssl_mut()
        .set_ex_data(*TLS13_SECRETS_INDEX, Mutex::new(Tls13Secrets::default()));
    let ssl_stream = ExactHandshakeFuture(Some(mid)).await?;
    promote_tls13_stream(ssl_stream, false)
}

async fn accept_fast_stream<S: AsyncRead + AsyncWrite + PipelineTcp + Unpin>(
    acceptor: &boring::ssl::SslAcceptor,
    stream: S,
) -> std::io::Result<FastTlsStream<S>> {
    let mut mid = acceptor
        .setup_accept(ExactRecordBridge::new(stream))
        .map_err(|err| std::io::Error::other(err.to_string()))?;
    mid.ssl_mut()
        .set_ex_data(*TLS13_SECRETS_INDEX, Mutex::new(Tls13Secrets::default()));
    let ssl_stream = ExactHandshakeFuture(Some(mid))
        .await
        .map_err(|err| match err {
            HandshakeError::SetupFailure(e) => std::io::Error::other(e.to_string()),
            HandshakeError::Failure(s) => {
                if let Some(io_err) = s.error().io_error() {
                    std::io::Error::new(io_err.kind(), s.error().to_string())
                } else {
                    std::io::Error::other(s.error().to_string())
                }
            }
            HandshakeError::WouldBlock(_) => std::io::Error::other("TLS handshake interrupted"),
        })?;
    let (fast, _alpn) = promote_tls13_stream(ssl_stream, true).map_err(|err| match err {
        HandshakeError::SetupFailure(e) => std::io::Error::other(e.to_string()),
        _ => std::io::Error::other("TLS 1.3 promotion failed"),
    })?;
    Ok(fast)
}

/// Complete a BoringSSL server handshake on `stream` and promote TLS 1.3
/// connections to [`Tls13RecordStream`].
pub async fn accept_fast_tcp(
    acceptor: &boring::ssl::SslAcceptor,
    stream: tokio::net::TcpStream,
) -> std::io::Result<FastTlsStream<tokio::net::TcpStream>> {
    accept_fast_stream(acceptor, stream).await
}

#[cfg(test)]
mod tests;
