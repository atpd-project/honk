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

use std::io;
use std::pin::Pin;
use std::sync::{LazyLock, Mutex};
use std::task::{Context, Poll, Waker};

use boring::aead::{AeadCtx, Algorithm};
use boring::ex_data::Index;
use boring::ssl::{
    ConnectConfiguration, HandshakeError, MidHandshakeSslStream, Ssl, SslRef, SslVersion,
};
use hkdf::Hkdf;
use sha2::{Sha256, Sha384};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::transport_quality::tcp::ObservedTcp;
use crate::tx_pipeline::{PIPELINE_BULK_THRESHOLD, PIPELINE_MIN_WRITE, TxPipeline};

pub(crate) trait PipelineTcp {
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
    client_traffic_secret_0: Option<SecretBuf>,
    server_traffic_secret_0: Option<SecretBuf>,
}

static TLS13_SECRETS_INDEX: LazyLock<Index<Ssl, Mutex<Tls13Secrets>>> =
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
enum Tls13Cipher {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl Tls13Cipher {
    fn from_standard_name(name: &str) -> Option<Self> {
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

    fn secret_len(self) -> usize {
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

    fn derive_traffic_keys(self, secret: &[u8]) -> io::Result<(AeadCtx, [u8; 12])> {
        let mut key = [0u8; 32];
        let key_len = self.key_len();
        self.hkdf_expand_label(secret, b"key", &mut key[..key_len])?;
        let mut iv = [0u8; 12];
        self.hkdf_expand_label(secret, b"iv", &mut iv)?;
        let ctx = AeadCtx::new_default_tag(&self.algorithm(), &key[..key_len])
            .map_err(|e| io::Error::other(format!("BoringSSL AEAD init failed: {e}")))?;
        Ok((ctx, iv))
    }

    fn next_traffic_secret(self, secret: &[u8]) -> io::Result<SecretBuf> {
        let len = self.secret_len();
        let mut next = SecretBuf {
            bytes: [0u8; 48],
            len: len as u8,
        };
        self.hkdf_expand_label(secret, b"traffic upd", &mut next.bytes[..len])?;
        Ok(next)
    }
}

/// Safe async-to-sync BIO bridge used during the BoringSSL handshake (and for
/// TLS 1.2 fallback). While `cap_records` is true, reads are bounded to exact
/// 5-byte TLS record headers and record bodies so BoringSSL's internal
/// `read_buffer` never over-reads past `ServerFinished`.
pub(super) struct ExactRecordBridge<S> {
    stream: Option<S>,
    waker: Option<Waker>,
    cap_records: bool,
    hdr: [u8; TLS_RECORD_HDR_LEN],
    hdr_pos: usize,
    rec_rem: usize,
    rx_buf: Vec<u8>,
    rx_off: usize,
    fragment: Option<super::fragment::FragmentWriter>,
}

impl<S> ExactRecordBridge<S> {
    fn new(stream: S) -> Self {
        Self::new_with_fragment(stream, super::fragment::FragmentPolicy::default())
    }

    fn new_with_fragment(stream: S, policy: super::fragment::FragmentPolicy) -> Self {
        Self {
            stream: Some(stream),
            waker: None,
            cap_records: true,
            hdr: [0u8; TLS_RECORD_HDR_LEN],
            hdr_pos: 0,
            rec_rem: 0,
            rx_buf: Vec::new(),
            rx_off: 0,
            fragment: policy
                .is_active()
                .then(|| super::fragment::FragmentWriter::new(policy)),
        }
    }

    fn at_record_boundary(&self) -> bool {
        self.hdr_pos == 0 && self.rec_rem == 0
    }

    fn disable_record_cap(&mut self) {
        self.cap_records = false;
    }

    /// Takes the socket and any bytes read past the handshake, leaving the
    /// bridge without a stream: later reads and writes fail with `NotConnected`.
    fn detach(&mut self) -> (S, Vec<u8>) {
        let stream = self
            .stream
            .take()
            .expect("ExactRecordBridge detached twice");
        let mut prefill = std::mem::take(&mut self.rx_buf);
        prefill.drain(..self.rx_off);
        self.rx_off = 0;
        (stream, prefill)
    }

    fn record_consumed(&mut self, data: &[u8]) {
        if !self.cap_records || data.is_empty() {
            return;
        }
        if self.rec_rem > 0 {
            self.rec_rem -= data.len();
        } else {
            self.hdr[self.hdr_pos..self.hdr_pos + data.len()].copy_from_slice(data);
            self.hdr_pos += data.len();
            if self.hdr_pos == TLS_RECORD_HDR_LEN {
                self.rec_rem = u16::from_be_bytes([self.hdr[3], self.hdr[4]]) as usize;
                self.hdr_pos = 0;
            }
        }
    }
}

fn detached() -> io::Error {
    io::Error::from(io::ErrorKind::NotConnected)
}

impl<S: AsyncRead + Unpin> io::Read for ExactRecordBridge<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let max_len = if !self.cap_records {
            buf.len()
        } else if self.rec_rem > 0 {
            buf.len().min(self.rec_rem)
        } else {
            buf.len().min(TLS_RECORD_HDR_LEN - self.hdr_pos)
        };
        if max_len == 0 {
            return Ok(0);
        }

        if self.rx_off < self.rx_buf.len() {
            let n = (self.rx_buf.len() - self.rx_off).min(max_len);
            buf[..n].copy_from_slice(&self.rx_buf[self.rx_off..self.rx_off + n]);
            self.rx_off += n;
            if self.rx_off == self.rx_buf.len() {
                self.rx_buf.clear();
                self.rx_off = 0;
            }
            self.record_consumed(&buf[..n]);
            return Ok(n);
        }

        let waker = self
            .waker
            .as_ref()
            .expect("BUG: missing waker in ExactRecordBridge");
        let mut cx = Context::from_waker(waker);

        let stream = self.stream.as_mut().ok_or_else(detached)?;
        if !self.cap_records {
            let mut rb = ReadBuf::new(&mut buf[..max_len]);
            return match Pin::new(stream).poll_read(&mut cx, &mut rb) {
                Poll::Ready(Ok(())) => Ok(rb.filled().len()),
                Poll::Ready(Err(e)) => Err(e),
                Poll::Pending => Err(io::Error::from(io::ErrorKind::WouldBlock)),
            };
        }

        // Batch-read the server handshake flight in one syscall (4 KiB) so
        // BoringSSL's 5-byte header + body reads are served from memory instead
        // of ~10 separate socket reads (a major win on Windows IOCP).
        const HANDSHAKE_READ_AHEAD: usize = 4096;
        self.rx_buf.resize(HANDSHAKE_READ_AHEAD, 0);
        let poll = {
            let mut rb = ReadBuf::new(&mut self.rx_buf);
            let res = Pin::new(stream).poll_read(&mut cx, &mut rb);
            (res, rb.filled().len())
        };
        match poll {
            (Poll::Ready(Ok(())), filled) => {
                self.rx_buf.truncate(filled);
                self.rx_off = 0;
                if filled == 0 {
                    return Ok(0);
                }
                let n = filled.min(max_len);
                buf[..n].copy_from_slice(&self.rx_buf[..n]);
                self.rx_off = n;
                if self.rx_off == filled {
                    self.rx_buf.clear();
                    self.rx_off = 0;
                }
                self.record_consumed(&buf[..n]);
                Ok(n)
            }
            (Poll::Ready(Err(e)), _) => {
                self.rx_buf.clear();
                self.rx_off = 0;
                Err(e)
            }
            (Poll::Pending, _) => {
                self.rx_buf.clear();
                self.rx_off = 0;
                Err(io::Error::from(io::ErrorKind::WouldBlock))
            }
        }
    }
}

fn poll_to_io<T>(poll: Poll<io::Result<T>>) -> io::Result<T> {
    match poll {
        Poll::Ready(r) => r,
        Poll::Pending => Err(io::Error::from(io::ErrorKind::WouldBlock)),
    }
}

impl<S: AsyncWrite + Unpin> io::Write for ExactRecordBridge<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let waker = self
            .waker
            .as_ref()
            .expect("BUG: missing waker in ExactRecordBridge");
        let mut cx = Context::from_waker(waker);
        let stream = self.stream.as_mut().ok_or_else(detached)?;
        match self.fragment.as_mut() {
            Some(writer) => poll_to_io(writer.poll_write(&mut cx, stream, buf)),
            None => poll_to_io(Pin::new(stream).poll_write(&mut cx, buf)),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        let waker = self
            .waker
            .as_ref()
            .expect("BUG: missing waker in ExactRecordBridge");
        let mut cx = Context::from_waker(waker);
        let stream = self.stream.as_mut().ok_or_else(detached)?;
        if let Some(writer) = self.fragment.as_mut() {
            poll_to_io(writer.drain_queue(&mut cx, stream))?;
        }
        poll_to_io(Pin::new(stream).poll_flush(&mut cx))
    }
}

struct ExactHandshakeFuture<S>(Option<MidHandshakeSslStream<ExactRecordBridge<S>>>);

impl<S: AsyncRead + AsyncWrite + Unpin> std::future::Future for ExactHandshakeFuture<S> {
    type Output =
        Result<boring::ssl::SslStream<ExactRecordBridge<S>>, HandshakeError<ExactRecordBridge<S>>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut mid = self.0.take().expect("future polled after completion");
        mid.get_mut().waker = Some(cx.waker().clone());
        mid.ssl_mut().set_task_waker(Some(cx.waker().clone()));
        match mid.handshake() {
            Ok(mut stream) => {
                stream.get_mut().waker = None;
                stream.ssl_mut().set_task_waker(None);
                Poll::Ready(Ok(stream))
            }
            Err(HandshakeError::WouldBlock(mut mid)) => {
                mid.get_mut().waker = None;
                mid.ssl_mut().set_task_waker(None);
                self.0 = Some(mid);
                Poll::Pending
            }
            Err(HandshakeError::Failure(mut mid)) => {
                mid.get_mut().waker = None;
                mid.ssl_mut().set_task_waker(None);
                Poll::Ready(Err(HandshakeError::Failure(mid)))
            }
            Err(err @ HandshakeError::SetupFailure(_)) => Poll::Ready(Err(err)),
        }
    }
}

const FALLBACK_KEEPS_STREAM: &str = "FallbackBoringStream bridge is never detached";

/// Fallback stream when a connection negotiates TLS 1.2 or an unsupported suite.
pub struct FallbackBoringStream<S>(boring::ssl::SslStream<ExactRecordBridge<S>>);

impl<S> std::fmt::Debug for FallbackBoringStream<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FallbackBoringStream")
            .finish_non_exhaustive()
    }
}

impl<S> FallbackBoringStream<S> {
    #[cfg(any(unix, test))]
    pub(crate) fn get_ref(&self) -> &S {
        self.0
            .get_ref()
            .stream
            .as_ref()
            .expect(FALLBACK_KEEPS_STREAM)
    }

    pub(crate) fn get_mut(&mut self) -> &mut S {
        self.0
            .get_mut()
            .stream
            .as_mut()
            .expect(FALLBACK_KEEPS_STREAM)
    }
}

#[inline]
fn cvt_io<T>(r: io::Result<T>) -> Poll<io::Result<T>> {
    match r {
        Ok(v) => Poll::Ready(Ok(v)),
        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
        Err(e) => Poll::Ready(Err(e)),
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for FallbackBoringStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        use std::io::Read as _;
        self.0.get_mut().waker = Some(cx.waker().clone());
        let dst = buf.initialize_unfilled();
        let res = self.0.read(dst);
        self.0.get_mut().waker = None;
        match cvt_io(res) {
            Poll::Ready(Ok(n)) => {
                buf.advance(n);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for FallbackBoringStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        use std::io::Write as _;
        self.0.get_mut().waker = Some(cx.waker().clone());
        let res = self.0.write(buf);
        self.0.get_mut().waker = None;
        cvt_io(res)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        use std::io::Write as _;
        self.0.get_mut().waker = Some(cx.waker().clone());
        let res = self.0.flush();
        self.0.get_mut().waker = None;
        cvt_io(res)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        use boring::ssl::{ErrorCode, ShutdownResult};
        self.0.get_mut().waker = Some(cx.waker().clone());
        let res = self.0.shutdown();
        self.0.get_mut().waker = None;
        match res {
            Ok(ShutdownResult::Sent | ShutdownResult::Received) => {}
            Err(ref e) if e.code() == ErrorCode::ZERO_RETURN => {}
            Err(ref e) if e.code() == ErrorCode::WANT_READ || e.code() == ErrorCode::WANT_WRITE => {
                return Poll::Pending;
            }
            Err(e) => {
                return Poll::Ready(Err(e.into_io_error().unwrap_or_else(io::Error::other)));
            }
        }
        Pin::new(
            self.0
                .get_mut()
                .stream
                .as_mut()
                .expect(FALLBACK_KEEPS_STREAM),
        )
        .poll_shutdown(cx)
    }
}

/// The handshake's `Ssl`, kept after promotion only to turn NewSessionTicket
/// messages into resumable sessions; its bridge no longer owns the socket.
struct TicketSink<S>(boring::ssl::SslStream<ExactRecordBridge<S>>);

impl<S> TicketSink<S> {
    fn accept(&mut self, msg: &[u8]) {
        use foreign_types::{ForeignType as _, ForeignTypeRef as _};

        let ssl = self.0.ssl_mut();
        // SAFETY: `ssl` is a completed TLS 1.3 client handshake and `msg` is one
        // whole NewSessionTicket message, header included.
        let session = unsafe {
            boring_sys::SSL_process_tls13_new_session_ticket(ssl.as_ptr(), msg.as_ptr(), msg.len())
        };
        if session.is_null() {
            // A ticket we cannot use only costs a future full handshake.
            drop(boring::error::ErrorStack::get());
            return;
        }
        // SAFETY: BoringSSL hands ownership of the new session to the caller.
        super::store_session_for(ssl, unsafe { boring::ssl::SslSession::from_ptr(session) });
    }
}

/// Pure-Rust TLS 1.3 record stream over an arbitrary `AsyncRead + AsyncWrite`,
/// using BoringSSL `EVP_AEAD` directly with zero BIO callbacks or `Waker::clone`.
pub struct Tls13RecordStream<S> {
    inner: S,
    cipher: Tls13Cipher,
    tx_secret: SecretBuf,
    tx_aead: AeadCtx,
    tx_iv: [u8; 12],
    tx_seq: u64,
    rx_secret: SecretBuf,
    rx_aead: AeadCtx,
    rx_iv: [u8; 12],
    rx_seq: u64,
    send_buf: Vec<u8>,
    send_off: usize,
    recv_buf: Vec<u8>,
    rx_off: usize,
    rx_len: usize,
    plain_off: usize,
    plain_end: usize,
    eof: bool,
    close_notify_queued: bool,
    one_record_per_read: bool,
    direct_rx: bool,
    direct_tx: bool,
    tx_pipeline: Option<TxPipeline>,
    tx_pipeline_tried: bool,
    bulk_tx_bytes: u64,
    tickets: Option<TicketSink<S>>,
}

impl<S> std::fmt::Debug for Tls13RecordStream<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tls13RecordStream")
            .field("cipher", &self.cipher)
            .field("tx_seq", &self.tx_seq)
            .field("rx_seq", &self.rx_seq)
            .finish_non_exhaustive()
    }
}

impl<S> Tls13RecordStream<S> {
    fn new(
        inner: S,
        cipher: Tls13Cipher,
        tx_secret: SecretBuf,
        rx_secret: SecretBuf,
    ) -> io::Result<Self> {
        let (tx_aead, tx_iv) = cipher.derive_traffic_keys(&tx_secret)?;
        let (rx_aead, rx_iv) = cipher.derive_traffic_keys(&rx_secret)?;
        Ok(Self {
            inner,
            cipher,
            tx_secret,
            tx_aead,
            tx_iv,
            tx_seq: 0,
            rx_secret,
            rx_aead,
            rx_iv,
            rx_seq: 0,
            send_buf: Vec::new(),
            send_off: 0,
            recv_buf: Vec::new(),
            rx_off: 0,
            rx_len: 0,
            plain_off: 0,
            plain_end: 0,
            eof: false,
            close_notify_queued: false,
            one_record_per_read: false,
            direct_rx: false,
            direct_tx: false,
            tx_pipeline: None,
            tx_pipeline_tried: false,
            bulk_tx_bytes: 0,
            tickets: None,
        })
    }

    fn prefill_rx(&mut self, data: Vec<u8>) {
        if !data.is_empty() {
            self.rx_len = data.len();
            self.rx_off = 0;
            self.recv_buf = data;
        }
    }

    #[cfg(any(unix, test))]
    pub(crate) fn get_ref(&self) -> &S {
        &self.inner
    }

    pub(crate) fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    pub fn can_direct_inner(&self) -> bool {
        self.tx_pipeline.is_none() && !self.close_notify_queued && !self.eof
    }

    pub fn set_one_record_per_read(&mut self, enabled: bool) {
        self.one_record_per_read = enabled;
    }

    pub fn enable_direct_rx(&mut self) {
        self.direct_rx = true;
        self.one_record_per_read = false;
    }

    pub fn enable_direct_tx(&mut self) -> bool {
        if self.tx_pipeline.is_some()
            || self.send_off < self.send_buf.len()
            || self.close_notify_queued
            || self.eof
        {
            return false;
        }
        self.direct_tx = true;
        self.send_buf = Vec::new();
        self.send_off = 0;
        true
    }

    /// Fail-closed unwrap of the inner transport and any unread post-Direct bytes.
    pub fn try_into_direct_inner(self: Box<Self>) -> Result<(S, Vec<u8>), Box<Self>> {
        if !self.direct_rx
            || !self.direct_tx
            || self.tx_pipeline.is_some()
            || self.send_off < self.send_buf.len()
            || self.close_notify_queued
            || self.eof
        {
            return Err(self);
        }
        let mut prefix = Vec::with_capacity(
            self.plain_end.saturating_sub(self.plain_off) + self.rx_len.saturating_sub(self.rx_off),
        );
        if self.plain_off < self.plain_end {
            prefix.extend_from_slice(&self.recv_buf[self.plain_off..self.plain_end]);
        }
        if self.rx_off < self.rx_len {
            prefix.extend_from_slice(&self.recv_buf[self.rx_off..self.rx_len]);
        }
        Ok((self.inner, prefix))
    }

    #[inline]
    fn make_nonce(iv: &[u8; 12], seq: u64) -> [u8; 12] {
        let mut nonce = *iv;
        let seq_bytes = seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_bytes[i];
        }
        nonce
    }

    fn rekey_tx(&mut self) -> io::Result<()> {
        let next = self.cipher.next_traffic_secret(&self.tx_secret)?;
        let (aead, iv) = self.cipher.derive_traffic_keys(&next)?;
        self.tx_secret = next;
        self.tx_aead = aead;
        self.tx_iv = iv;
        self.tx_seq = 0;
        Ok(())
    }

    fn rekey_rx(&mut self) -> io::Result<()> {
        let next = self.cipher.next_traffic_secret(&self.rx_secret)?;
        let (aead, iv) = self.cipher.derive_traffic_keys(&next)?;
        self.rx_secret = next;
        self.rx_aead = aead;
        self.rx_iv = iv;
        self.rx_seq = 0;
        Ok(())
    }

    /// Seal one TLS 1.3 record (`<= TLS_RECORD_MAX_PLAIN`) directly into `dst`
    /// using BoringSSL `EVP_AEAD_CTX_seal_scatter` without copying `payload`
    /// or zero-filling the tail.
    fn seal_record_into_buf(
        tx_aead: &AeadCtx,
        tx_iv: &[u8; 12],
        tx_seq: &mut u64,
        content_type: u8,
        payload: &[u8],
        dst: &mut Vec<u8>,
    ) -> io::Result<()> {
        use foreign_types::ForeignTypeRef as _;

        debug_assert!(payload.len() <= TLS_RECORD_MAX_PLAIN);
        let cipher_len = payload.len() + 1 + TLS_AEAD_TAG_LEN;
        let hdr = [
            CONTENT_APPLICATION_DATA,
            0x03,
            0x03,
            (cipher_len >> 8) as u8,
            cipher_len as u8,
        ];
        let nonce = Self::make_nonce(tx_iv, *tx_seq);
        *tx_seq += 1;

        let needed = TLS_RECORD_HDR_LEN + cipher_len;
        if dst.capacity() - dst.len() < needed {
            let target = (dst.len() + needed).max(if payload.len() > 4096 {
                SEND_BUF_CAP
            } else {
                needed.max(512)
            });
            dst.reserve(target - dst.len());
        }
        let start = dst.len();
        dst.extend_from_slice(&hdr);
        let cipher_start = dst.len();
        let out_ptr = dst.spare_capacity_mut().as_mut_ptr().cast::<u8>();
        let max_out_tag_len = 1 + TLS_AEAD_TAG_LEN;
        let mut out_tag_len = max_out_tag_len;
        let content_byte = [content_type];
        // SAFETY: `dst` has at least `cipher_len == payload.len() + max_out_tag_len`
        // spare writable bytes; `payload`, `content_byte`, `nonce`, and `hdr` do
        // not alias `dst`; `set_len` commits only after BoringSSL succeeds.
        let ok = unsafe {
            let out_tag_ptr = out_ptr.add(payload.len());
            boring_sys::EVP_AEAD_CTX_seal_scatter(
                tx_aead.as_ptr(),
                out_ptr,
                out_tag_ptr,
                &mut out_tag_len,
                max_out_tag_len,
                nonce.as_ptr(),
                nonce.len(),
                payload.as_ptr(),
                payload.len(),
                content_byte.as_ptr(),
                content_byte.len(),
                hdr.as_ptr(),
                hdr.len(),
            )
        };
        if ok != 1 || out_tag_len != max_out_tag_len {
            dst.truncate(start);
            return Err(io::Error::other("TLS 1.3 record seal failed"));
        }
        unsafe { dst.set_len(cipher_start + payload.len() + out_tag_len) };
        Ok(())
    }

    /// Seal one TLS 1.3 record (`<= TLS_RECORD_MAX_PLAIN`) directly into `send_buf`.
    fn seal_record_into(&mut self, content_type: u8, payload: &[u8]) -> io::Result<()> {
        Self::seal_record_into_buf(
            &self.tx_aead,
            &self.tx_iv,
            &mut self.tx_seq,
            content_type,
            payload,
            &mut self.send_buf,
        )
    }

    fn queue_key_update_and_rekey_tx(&mut self) -> io::Result<()> {
        // RFC 8446 §4.6.3: KeyUpdate { update_not_requested(0) }
        if self.tx_pipeline.is_some() {
            let mut ctrl = Vec::with_capacity(64);
            Self::seal_record_into_buf(
                &self.tx_aead,
                &self.tx_iv,
                &mut self.tx_seq,
                CONTENT_HANDSHAKE,
                &[HANDSHAKE_KEY_UPDATE, 0, 0, 1, 0],
                &mut ctrl,
            )?;
            if let Some(pipe) = &self.tx_pipeline {
                pipe.push_control(ctrl)?;
            }
            return self.rekey_tx();
        }
        self.seal_record_into(CONTENT_HANDSHAKE, &[HANDSHAKE_KEY_UPDATE, 0, 0, 1, 0])?;
        self.rekey_tx()
    }

    #[inline]
    fn compact_send_buf(&mut self) {
        if self.send_off > 0 {
            let rem = self.send_buf.len() - self.send_off;
            if rem == 0 {
                self.send_buf.clear();
            } else {
                self.send_buf.copy_within(self.send_off.., 0);
                self.send_buf.truncate(rem);
            }
            self.send_off = 0;
        }
    }

    fn poll_flush_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while self.send_off < self.send_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.send_buf[self.send_off..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS 1.3 underlying write returned 0",
                    )));
                }
                Poll::Ready(Ok(n)) => self.send_off += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.send_buf.clear();
        self.send_off = 0;
        Poll::Ready(Ok(()))
    }

    fn ensure_recv_space(&mut self, min_free: usize) {
        if self.rx_off == self.rx_len {
            self.rx_off = 0;
            self.rx_len = 0;
        }
        if self.recv_buf.len() - self.rx_len < min_free && self.rx_off > 0 {
            let rem = self.rx_len - self.rx_off;
            self.recv_buf.copy_within(self.rx_off..self.rx_len, 0);
            self.rx_off = 0;
            self.rx_len = rem;
        }
        let needed_total = self.rx_len + min_free;
        if self.recv_buf.len() < needed_total {
            let new_len = if self.recv_buf.is_empty() && needed_total <= RECV_BUF_INIT {
                RECV_BUF_INIT
            } else {
                needed_total.max(RECV_BUF_BULK)
            };
            self.recv_buf.resize(new_len, 0);
        }
    }

    fn handle_post_handshake(&mut self, mut payload: &[u8]) -> io::Result<()> {
        while !payload.is_empty() {
            if payload.len() < 4 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated TLS 1.3 post-handshake message",
                ));
            }
            let msg_type = payload[0];
            let msg_len = ((payload[1] as usize) << 16)
                | ((payload[2] as usize) << 8)
                | (payload[3] as usize);
            if payload.len() < 4 + msg_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "incomplete TLS 1.3 post-handshake message",
                ));
            }
            let (msg, rest) = payload.split_at(4 + msg_len);
            let body = &msg[4..];
            payload = rest;
            match msg_type {
                HANDSHAKE_NEW_SESSION_TICKET => {
                    if let Some(tickets) = self.tickets.as_mut() {
                        tickets.accept(msg);
                    }
                }
                HANDSHAKE_KEY_UPDATE => {
                    if body.len() != 1 || body[0] > 1 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "malformed TLS 1.3 KeyUpdate",
                        ));
                    }
                    self.rekey_rx()?;
                    if body[0] == 1 && !self.direct_tx {
                        self.queue_key_update_and_rekey_tx()?;
                    }
                }
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected TLS 1.3 post-handshake message type {other}"),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Decrypt as many complete records already in `recv_buf` as fit into `out`.
    /// Returns `Ok(true)` if any application data was delivered or EOF reached.
    fn drain_records_into(&mut self, out: &mut ReadBuf<'_>) -> io::Result<bool> {
        let start_filled = out.filled().len();
        loop {
            let avail = self.rx_len - self.rx_off;
            if avail < TLS_RECORD_HDR_LEN {
                break;
            }
            let hdr = [
                self.recv_buf[self.rx_off],
                self.recv_buf[self.rx_off + 1],
                self.recv_buf[self.rx_off + 2],
                self.recv_buf[self.rx_off + 3],
                self.recv_buf[self.rx_off + 4],
            ];
            let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            if rec_len > TLS_MAX_CIPHERTEXT_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("TLS 1.3 record length {rec_len} exceeds RFC limit"),
                ));
            }
            let total = TLS_RECORD_HDR_LEN + rec_len;
            if avail < total {
                break;
            }
            let body_start = self.rx_off + TLS_RECORD_HDR_LEN;
            let body_end = self.rx_off + total;
            self.rx_off = body_end;

            match hdr[0] {
                CONTENT_CHANGE_CIPHER_SPEC => {
                    // RFC 8446 §5 middlebox compatibility dummy CCS.
                    continue;
                }
                CONTENT_ALERT => {
                    // Unencrypted fatal/close alert from peer.
                    if rec_len >= 2 && self.recv_buf[body_start + 1] == 0 {
                        self.eof = true;
                        return Ok(true);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "received unencrypted TLS alert",
                    ));
                }
                CONTENT_APPLICATION_DATA => {}
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected TLS 1.3 outer record type {other}"),
                    ));
                }
            }

            if rec_len < 1 + TLS_AEAD_TAG_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS 1.3 record too short for tag",
                ));
            }
            let nonce = Self::make_nonce(&self.rx_iv, self.rx_seq);
            self.rx_seq += 1;

            let ct_end = body_end - TLS_AEAD_TAG_LEN;
            let ct_len = ct_end - body_start;

            // Fast path: decrypt directly into the caller's ReadBuf via
            // EVP_AEAD_CTX_open_gather to avoid an extra plaintext memcpy.
            if out.remaining() >= ct_len {
                use foreign_types::ForeignTypeRef as _;

                // SAFETY: we only write initialized decrypted bytes into the
                // unfilled prefix via BoringSSL and never de-initialize bytes.
                let dst_ptr = unsafe { out.unfilled_mut() }.as_mut_ptr().cast::<u8>();
                // SAFETY: `dst_ptr` points to at least `ct_len` writable bytes
                // inside `out` and does not alias `self.recv_buf`, `nonce`, or `hdr`.
                let ok = unsafe {
                    boring_sys::EVP_AEAD_CTX_open_gather(
                        self.rx_aead.as_ptr(),
                        dst_ptr,
                        nonce.as_ptr(),
                        nonce.len(),
                        self.recv_buf.as_ptr().add(body_start),
                        ct_len,
                        self.recv_buf.as_ptr().add(ct_end),
                        TLS_AEAD_TAG_LEN,
                        hdr.as_ptr(),
                        hdr.len(),
                    )
                };
                if ok != 1 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "TLS 1.3 record decrypt failed",
                    ));
                }
                // SAFETY: `EVP_AEAD_CTX_open_gather` initialized `ct_len` bytes at `dst_ptr`.
                let plain = unsafe { std::slice::from_raw_parts(dst_ptr, ct_len) };

                // RFC 8446 §5.4: strip zero padding, last non-zero byte is inner content type.
                let mut inner_end = ct_len;
                while inner_end > 0 && plain[inner_end - 1] == 0 {
                    inner_end -= 1;
                }
                if inner_end == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "TLS 1.3 record missing inner content type",
                    ));
                }
                let inner_type = plain[inner_end - 1];
                let plain_len = inner_end - 1;

                match inner_type {
                    CONTENT_APPLICATION_DATA => {
                        if plain_len == 0 {
                            continue;
                        }
                        // SAFETY: `ct_len >= plain_len` bytes at the front of
                        // `out.unfilled_mut()` were initialized above.
                        unsafe {
                            out.assume_init(plain_len);
                        }
                        out.advance(plain_len);
                        if self.one_record_per_read || out.remaining() == 0 {
                            return Ok(true);
                        }
                    }
                    CONTENT_HANDSHAKE => {
                        let msg = plain[..plain_len].to_vec();
                        self.handle_post_handshake(&msg)?;
                    }
                    CONTENT_ALERT => {
                        if plain_len >= 2 && plain[1] == 0 {
                            self.eof = true;
                            return Ok(true);
                        }
                        let desc = if plain_len >= 2 { plain[1] } else { 0 };
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionReset,
                            format!("TLS 1.3 peer alert {desc}"),
                        ));
                    }
                    other => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unexpected TLS 1.3 inner content type {other}"),
                        ));
                    }
                }
                continue;
            }

            let mut tag = [0u8; TLS_AEAD_TAG_LEN];
            tag.copy_from_slice(&self.recv_buf[ct_end..body_end]);
            self.rx_aead
                .open_in_place(&nonce, &mut self.recv_buf[body_start..ct_end], &tag, &hdr)
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "TLS 1.3 record decrypt failed")
                })?;

            // RFC 8446 §5.4: strip zero padding, last non-zero byte is inner content type.
            let mut inner_end = ct_end;
            while inner_end > body_start && self.recv_buf[inner_end - 1] == 0 {
                inner_end -= 1;
            }
            if inner_end == body_start {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS 1.3 record missing inner content type",
                ));
            }
            let inner_type = self.recv_buf[inner_end - 1];
            let plain_end = inner_end - 1;

            match inner_type {
                CONTENT_APPLICATION_DATA => {
                    let plain_len = plain_end - body_start;
                    if plain_len == 0 {
                        continue;
                    }
                    let take = plain_len.min(out.remaining());
                    out.put_slice(&self.recv_buf[body_start..body_start + take]);
                    if take < plain_len {
                        self.plain_off = body_start + take;
                        self.plain_end = plain_end;
                        return Ok(true);
                    }
                    if self.one_record_per_read || out.remaining() == 0 {
                        return Ok(true);
                    }
                }
                CONTENT_HANDSHAKE => {
                    let msg = self.recv_buf[body_start..plain_end].to_vec();
                    self.handle_post_handshake(&msg)?;
                }
                CONTENT_ALERT => {
                    if plain_end - body_start >= 2 && self.recv_buf[body_start + 1] == 0 {
                        self.eof = true;
                        return Ok(true);
                    }
                    let desc = if plain_end - body_start >= 2 {
                        self.recv_buf[body_start + 1]
                    } else {
                        0
                    };
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        format!("TLS 1.3 peer alert {desc}"),
                    ));
                }
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected TLS 1.3 inner content type {other}"),
                    ));
                }
            }
        }
        Ok(out.filled().len() > start_filled)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Tls13RecordStream<S> {
    #[inline]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.plain_off < this.plain_end {
            let take = (this.plain_end - this.plain_off).min(buf.remaining());
            buf.put_slice(&this.recv_buf[this.plain_off..this.plain_off + take]);
            this.plain_off += take;
            if this.plain_off == this.plain_end {
                this.plain_off = 0;
                this.plain_end = 0;
            }
            return Poll::Ready(Ok(()));
        }
        if this.eof {
            return Poll::Ready(Ok(()));
        }
        if this.direct_rx {
            if this.rx_off < this.rx_len {
                let take = (this.rx_len - this.rx_off).min(buf.remaining());
                buf.put_slice(&this.recv_buf[this.rx_off..this.rx_off + take]);
                this.rx_off += take;
                if this.rx_off == this.rx_len {
                    this.recv_buf = Vec::new();
                    this.rx_off = 0;
                    this.rx_len = 0;
                }
                return Poll::Ready(Ok(()));
            }
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }

        loop {
            let delivered = this.drain_records_into(buf)?;
            if this.send_off < this.send_buf.len() {
                let _ = this.poll_flush_send(cx);
            }
            if delivered {
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            // Determine minimum space needed for the next record so large records
            // never stall on a small initial buffer.
            let avail = this.rx_len - this.rx_off;
            let min_free = if avail >= TLS_RECORD_HDR_LEN {
                let rec_len = u16::from_be_bytes([
                    this.recv_buf[this.rx_off + 3],
                    this.recv_buf[this.rx_off + 4],
                ]) as usize;
                (TLS_RECORD_HDR_LEN + rec_len)
                    .saturating_sub(avail)
                    .max(4096)
            } else {
                4096
            };
            this.ensure_recv_space(min_free);
            let mut rb = ReadBuf::new(&mut this.recv_buf[this.rx_len..]);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.rx_len += n;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncWrite + PipelineTcp + Unpin> AsyncWrite for Tls13RecordStream<S> {
    #[inline]
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if this.direct_tx {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if buf.len() >= PIPELINE_MIN_WRITE {
            this.bulk_tx_bytes = this.bulk_tx_bytes.saturating_add(buf.len() as u64);
            if this.tx_pipeline.is_none()
                && !this.tx_pipeline_tried
                && this.bulk_tx_bytes >= PIPELINE_BULK_THRESHOLD
                && this.send_off == this.send_buf.len()
            {
                this.tx_pipeline_tried = true;
                if let Some(tcp) = this.inner.pipeline_tcp() {
                    this.tx_pipeline = TxPipeline::try_spawn_from_tcp(tcp);
                }
            }
        }

        if this.tx_pipeline.is_some() {
            let mut dst = std::task::ready!(
                this.tx_pipeline
                    .as_ref()
                    .unwrap()
                    .poll_acquire(cx, SEND_BATCH_PLAIN + 512)
            )?;
            let max_plain = SEND_BATCH_PLAIN.min(buf.len());
            let mut written = 0usize;
            while written < max_plain {
                let chunk_len = (max_plain - written).min(TLS_RECORD_MAX_PLAIN);
                if this.tx_seq >= TX_REKEY_RECORD_LIMIT {
                    Self::seal_record_into_buf(
                        &this.tx_aead,
                        &this.tx_iv,
                        &mut this.tx_seq,
                        CONTENT_HANDSHAKE,
                        &[HANDSHAKE_KEY_UPDATE, 0, 0, 1, 0],
                        &mut dst,
                    )?;
                    this.rekey_tx()?;
                }
                Self::seal_record_into_buf(
                    &this.tx_aead,
                    &this.tx_iv,
                    &mut this.tx_seq,
                    CONTENT_APPLICATION_DATA,
                    &buf[written..written + chunk_len],
                    &mut dst,
                )?;
                written += chunk_len;
            }
            this.tx_pipeline.as_ref().unwrap().push(dst);
            return Poll::Ready(Ok(written));
        }

        let mut flush_pending = false;
        if this.send_off < this.send_buf.len() {
            match this.poll_flush_send(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    this.compact_send_buf();
                    flush_pending = true;
                }
            }
        }

        let remaining_cap = SEND_BUF_CAP.saturating_sub(this.send_buf.len());
        if remaining_cap < TLS_RECORD_MAX_PLAIN + TLS_RECORD_OVERHEAD && flush_pending {
            return Poll::Pending;
        }

        let max_plain = SEND_BATCH_PLAIN.min(buf.len());
        let mut written = 0usize;
        while written < max_plain {
            let chunk_len = (max_plain - written).min(TLS_RECORD_MAX_PLAIN);
            if this.send_buf.len() + chunk_len + TLS_RECORD_OVERHEAD > SEND_BUF_CAP && written > 0 {
                break;
            }
            if this.tx_seq >= TX_REKEY_RECORD_LIMIT {
                this.queue_key_update_and_rekey_tx()?;
            }
            this.seal_record_into(CONTENT_APPLICATION_DATA, &buf[written..written + chunk_len])?;
            written += chunk_len;
        }

        if !flush_pending && let Poll::Ready(Err(e)) = this.poll_flush_send(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(written))
    }

    #[inline]
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if this.direct_tx {
            return Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        }
        let first = bufs
            .iter()
            .find(|b| !b.is_empty())
            .map_or(&[][..], |b| &**b);
        Pin::new(this).poll_write(cx, first)
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        self.direct_tx && self.inner.is_write_vectored()
    }

    #[inline]
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.direct_tx {
            return Pin::new(&mut this.inner).poll_flush(cx);
        }
        if let Some(pipe) = &this.tx_pipeline {
            return pipe.poll_flush(cx);
        }
        if this.send_off < this.send_buf.len() {
            std::task::ready!(this.poll_flush_send(cx))?;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.direct_tx {
            return Pin::new(&mut this.inner).poll_shutdown(cx);
        }
        if let Some(pipe) = &this.tx_pipeline {
            if !this.close_notify_queued {
                this.close_notify_queued = true;
                let mut alert = Vec::with_capacity(64);
                Self::seal_record_into_buf(
                    &this.tx_aead,
                    &this.tx_iv,
                    &mut this.tx_seq,
                    CONTENT_ALERT,
                    &[1, 0],
                    &mut alert,
                )?;
                pipe.push_control(alert)?;
            }
            return pipe.poll_shutdown(cx);
        }
        if !this.close_notify_queued {
            this.close_notify_queued = true;
            // RFC 8446 §6.1: Alert { level: warning(1), description: close_notify(0) }
            this.seal_record_into(CONTENT_ALERT, &[1, 0])?;
        }
        if this.send_off < this.send_buf.len() {
            std::task::ready!(this.poll_flush_send(cx))?;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// Fast TLS stream: pure-Rust TLS 1.3 record layer when negotiated,
/// transparent BoringSSL fallback otherwise.
#[derive(Debug)]
pub enum FastTlsStream<S> {
    Record13(Box<Tls13RecordStream<S>>),
    Boring(Box<FallbackBoringStream<S>>),
}

impl<S> FastTlsStream<S> {
    #[cfg(any(unix, test))]
    pub(crate) fn get_ref(&self) -> &S {
        match self {
            Self::Record13(s) => s.get_ref(),
            Self::Boring(s) => s.get_ref(),
        }
    }

    pub(crate) fn get_mut(&mut self) -> &mut S {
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
    ) -> Poll<io::Result<()>> {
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
    ) -> Poll<io::Result<usize>> {
        match self.as_mut().get_mut() {
            Self::Record13(s) => Pin::new(s).poll_write(cx, buf),
            Self::Boring(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    #[inline]
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().get_mut() {
            Self::Record13(s) => Pin::new(s).poll_flush(cx),
            Self::Boring(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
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
) -> io::Result<FastTlsStream<S>> {
    let mut mid = acceptor
        .setup_accept(ExactRecordBridge::new(stream))
        .map_err(|err| io::Error::other(err.to_string()))?;
    mid.ssl_mut()
        .set_ex_data(*TLS13_SECRETS_INDEX, Mutex::new(Tls13Secrets::default()));
    let ssl_stream = ExactHandshakeFuture(Some(mid))
        .await
        .map_err(|err| match err {
            HandshakeError::SetupFailure(e) => io::Error::other(e.to_string()),
            HandshakeError::Failure(s) => {
                if let Some(io_err) = s.error().io_error() {
                    io::Error::new(io_err.kind(), s.error().to_string())
                } else {
                    io::Error::other(s.error().to_string())
                }
            }
            HandshakeError::WouldBlock(_) => io::Error::other("TLS handshake interrupted"),
        })?;
    let (fast, _alpn) = promote_tls13_stream(ssl_stream, true).map_err(|err| match err {
        HandshakeError::SetupFailure(e) => io::Error::other(e.to_string()),
        _ => io::Error::other("TLS 1.3 promotion failed"),
    })?;
    Ok(fast)
}

/// Complete a BoringSSL server handshake on `stream` and promote TLS 1.3
/// connections to [`Tls13RecordStream`].
pub async fn accept_fast_tcp(
    acceptor: &boring::ssl::SslAcceptor,
    stream: tokio::net::TcpStream,
) -> io::Result<FastTlsStream<tokio::net::TcpStream>> {
    accept_fast_stream(acceptor, stream).await
}

#[cfg(test)]
mod tests;
