use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use quinn::{RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::error::quic_carrier_io_error;

/// A proxy-carrier QUIC stream as a single `AsyncRead + AsyncWrite` object.
///
/// Connection loss carries [`crate::error::NodeFailure`]; stream resets do not.
/// End-to-end QUIC users should use Quinn's streams directly.
///
/// Dropping the send half finishes the stream (sends FIN), which is what the
/// relay's half-close semantics rely on. The [`StreamDropGuard`] lets the
/// owning protocol track open-stream counts (for idle connection reaping)
/// without wrapping the stream again.
pub struct QuicBiStream {
    send: SendStream,
    recv: RecvStream,
    guard: StreamDropGuard,
}

/// Fires the registered callback when dropped. Lives inside [`QuicBiStream`];
/// users that split the stream into its raw quinn halves
/// ([`QuicBiStream::into_parts`]) keep the guard for the same lifetime
/// accounting.
pub struct StreamDropGuard(Option<Box<dyn Fn() + Send + Sync>>);

impl Drop for StreamDropGuard {
    fn drop(&mut self) {
        if let Some(f) = self.0.take() {
            f();
        }
    }
}

impl std::fmt::Debug for QuicBiStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicBiStream")
            .field("send", &self.send)
            .field("recv", &self.recv)
            .finish_non_exhaustive()
    }
}

impl QuicBiStream {
    pub fn new(send: SendStream, recv: RecvStream) -> Self {
        Self {
            send,
            recv,
            guard: StreamDropGuard(None),
        }
    }

    /// Register a callback fired when this stream object is dropped.
    pub fn with_on_drop(mut self, f: impl Fn() + Send + Sync + 'static) -> Self {
        self.guard.0 = Some(Box::new(f));
        self
    }

    /// Poll one cancellation-safe scatter write. `chunks` retains exactly the
    /// unsent suffix when progress is made.
    pub fn poll_write_chunks(
        &mut self,
        cx: &mut Context<'_>,
        chunks: &mut [Bytes],
        unobserved_prefix: usize,
    ) -> Poll<io::Result<usize>> {
        use std::future::Future;

        #[cfg(feature = "flow-observation")]
        if let Some(request) = crate::flow_observation::RequestWrite::current() {
            // Hy2's lazy opener belongs to the intermediate hop. Only the accepted suffix
            // can provide evidence for the final request.
            let (written, receipt) = std::task::ready!(
                std::pin::pin!(
                    self.send
                        .write_chunks_with_receipt_after(chunks, unobserved_prefix)
                )
                .poll(cx)
            )
            .map_err(|error| quic_carrier_io_error(io::Error::other(error)))?;
            if written.bytes > unobserved_prefix {
                request.track(receipt);
            }
            return Poll::Ready(Ok(written.bytes));
        }
        #[cfg(not(feature = "flow-observation"))]
        let _ = unobserved_prefix;
        let result = std::pin::pin!(self.send.write_chunks(chunks)).poll(cx);
        result.map(|result| {
            result
                .map(|written| written.bytes)
                .map_err(|error| quic_carrier_io_error(io::Error::other(error)))
        })
    }

    /// Split into the raw quinn halves plus the drop guard (open-stream
    /// accounting) — for users that drive the halves separately, e.g. UDP
    /// session bridges.
    #[cfg(any(test, feature = "test-util"))]
    pub fn into_parts(self) -> (SendStream, RecvStream, StreamDropGuard) {
        (self.send, self.recv, self.guard)
    }
}

impl AsyncRead for QuicBiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // Fully-qualified calls: quinn's inherent `poll_read`/`poll_write`
        // methods (different error types) would shadow the trait methods.
        AsyncRead::poll_read(Pin::new(&mut self.recv), cx, buf).map_err(quic_carrier_io_error)
    }
}

impl AsyncWrite for QuicBiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        #[cfg(feature = "flow-observation")]
        if let Some(request) = crate::flow_observation::RequestWrite::current() {
            let (n, receipt) =
                std::task::ready!(std::pin::pin!(self.send.write_with_receipt(buf)).poll(cx))
                    .map_err(|error| quic_carrier_io_error(error.into()))?;
            if n != 0 {
                request.track(receipt);
            }
            return Poll::Ready(Ok(n));
        }
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf).map_err(quic_carrier_io_error)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx).map_err(quic_carrier_io_error)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx).map_err(quic_carrier_io_error)
    }
}
