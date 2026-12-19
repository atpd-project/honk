//! Greedy-read and bulk-write coalescing wrappers for TLS streams.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use super::TlsStream;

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
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let start = buf.filled().len();
        loop {
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            if let Some(error) = self.pending_error.take() {
                return Poll::Ready(Err(error));
            }
            let before = buf.filled().len();
            match Pin::new(&mut self.inner).poll_read(cx, buf) {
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

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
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
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let start = buf.filled().len();
        loop {
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            if let Some(error) = self.pending_error.take() {
                return Poll::Ready(Err(error));
            }
            let before = buf.filled().len();
            match Pin::new(&mut self.inner).poll_read(cx, buf) {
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
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if buf.len() <= TLS_RECORD_MAX {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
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
            match Pin::new(&mut *guard.0).poll_write(cx, &buf[written..]) {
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
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.inner.get_ref().is_staging() && self.inner.get_ref().stage_len() == 0 {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
