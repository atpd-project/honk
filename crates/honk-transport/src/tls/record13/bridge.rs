//! Async-to-sync BoringSSL BIO bridge, handshake future, TLS 1.2 fallback
//! stream, and post-promotion `NewSessionTicket` sink.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use boring::ssl::{HandshakeError, MidHandshakeSslStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::TLS_RECORD_HDR_LEN;

/// Safe async-to-sync BIO bridge used during the BoringSSL handshake (and for
/// TLS 1.2 fallback). While `cap_records` is true, reads are bounded to exact
/// 5-byte TLS record headers and record bodies so BoringSSL's internal
/// `read_buffer` never over-reads past `ServerFinished`.
pub(in crate::tls) struct ExactRecordBridge<S> {
    stream: Option<S>,
    waker: Option<Waker>,
    cap_records: bool,
    hdr: [u8; TLS_RECORD_HDR_LEN],
    hdr_pos: usize,
    rec_rem: usize,
    rx_buf: Vec<u8>,
    rx_off: usize,
    pub(super) fragment: Option<super::super::fragment::FragmentWriter>,
}

impl<S> ExactRecordBridge<S> {
    pub(super) fn new(stream: S) -> Self {
        Self::new_with_fragment(stream, super::super::fragment::FragmentPolicy::default())
    }

    pub(super) fn new_with_fragment(
        stream: S,
        policy: super::super::fragment::FragmentPolicy,
    ) -> Self {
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
                .then(|| super::super::fragment::FragmentWriter::new(policy)),
        }
    }

    pub(super) fn at_record_boundary(&self) -> bool {
        self.hdr_pos == 0 && self.rec_rem == 0
    }

    pub(super) fn disable_record_cap(&mut self) {
        self.cap_records = false;
    }

    /// Takes the socket and any bytes read past the handshake, leaving the
    /// bridge without a stream: later reads and writes fail with `NotConnected`.
    pub(super) fn detach(&mut self) -> (S, Vec<u8>) {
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

pub(super) struct ExactHandshakeFuture<S>(
    pub(super) Option<MidHandshakeSslStream<ExactRecordBridge<S>>>,
);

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
pub struct FallbackBoringStream<S>(pub(super) boring::ssl::SslStream<ExactRecordBridge<S>>);

impl<S> std::fmt::Debug for FallbackBoringStream<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FallbackBoringStream")
            .finish_non_exhaustive()
    }
}

impl<S> FallbackBoringStream<S> {
    #[cfg(any(unix, test))]
    pub fn get_ref(&self) -> &S {
        self.0
            .get_ref()
            .stream
            .as_ref()
            .expect(FALLBACK_KEEPS_STREAM)
    }

    pub fn get_mut(&mut self) -> &mut S {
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
pub(super) struct TicketSink<S>(pub(super) boring::ssl::SslStream<ExactRecordBridge<S>>);

impl<S> TicketSink<S> {
    pub(super) fn accept(&mut self, msg: &[u8]) {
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
        super::super::store_session_for(ssl, unsafe { boring::ssl::SslSession::from_ptr(session) });
    }
}
