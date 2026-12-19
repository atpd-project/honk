use std::sync::atomic::Ordering;

#[derive(Debug, thiserror::Error)]
#[error("client-side relay connection closed")]
pub(crate) struct ClientIoError;

#[derive(Debug)]
pub(super) struct RelayError {
    pub(super) error: std::io::Error,
    client: bool,
}

impl RelayError {
    pub(super) fn new(error: std::io::Error, client_side: bool) -> Self {
        let client = client_side
            && matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::NotConnected
                    | std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::TimedOut
                    | std::io::ErrorKind::HostUnreachable
                    | std::io::ErrorKind::NetworkUnreachable
            );
        Self { error, client }
    }

    pub(super) fn into_anyhow(self) -> anyhow::Error {
        let error = anyhow::Error::new(self.error);
        if self.client {
            error.context(ClientIoError)
        } else {
            error
        }
    }
}

/// Statistics for a relayed connection.
#[derive(Debug, Clone, Default)]
pub struct RelayStats {
    /// Bytes sent from client to proxy
    pub client_to_proxy: u64,
    /// Bytes sent from proxy to client
    pub proxy_to_client: u64,
    /// Total bytes transferred
    pub total_bytes: u64,
    /// Duration in milliseconds
    pub duration_ms: u64,
}

/// Shared outbound byte aggregate updated on every relay read/splice.
#[derive(Clone)]
pub enum AggregateCounter {
    Atomic(std::sync::Arc<std::sync::atomic::AtomicU64>),
    Sharded(std::sync::Arc<crate::stats::ShardedCounter>),
}

impl AggregateCounter {
    #[inline]
    pub(crate) fn add(&self, bytes: u64) {
        match self {
            Self::Atomic(counter) => {
                counter.fetch_add(bytes, Ordering::Relaxed);
            }
            Self::Sharded(counter) => counter.add(bytes),
        }
    }
}

impl From<std::sync::Arc<std::sync::atomic::AtomicU64>> for AggregateCounter {
    fn from(value: std::sync::Arc<std::sync::atomic::AtomicU64>) -> Self {
        Self::Atomic(value)
    }
}

impl From<std::sync::Arc<crate::stats::ShardedCounter>> for AggregateCounter {
    fn from(value: std::sync::Arc<crate::stats::ShardedCounter>) -> Self {
        Self::Sharded(value)
    }
}

/// Live relay counters, source-arrival notification and accepted-write observation.
#[derive(Clone)]
pub struct RelayProgress {
    pub upload: std::sync::Arc<std::sync::atomic::AtomicU64>,
    pub download: std::sync::Arc<std::sync::atomic::AtomicU64>,
    pub outbound_upload: Option<AggregateCounter>,
    pub outbound_download: Option<AggregateCounter>,
    /// First nonempty upstream read, independent of client write backpressure.
    pub first_response: Option<std::sync::Arc<dyn Fn() + Send + Sync>>,
    /// Accepted destination writes as `(upload_bytes, download_bytes)`.
    pub on_transfer: Option<std::sync::Arc<dyn Fn(u64, u64) + Send + Sync>>,
}

pub type OptionalRelayProgress = Option<RelayProgress>;

/// Preserve read-based live accounting while observing accepted writes.
pub(crate) struct RelayIo<S> {
    inner: S,
    counter: std::sync::Arc<std::sync::atomic::AtomicU64>,
    aggregate: Option<AggregateCounter>,
    on_progress: Option<std::sync::Arc<dyn Fn() + Send + Sync>>,
    on_transfer: Option<std::sync::Arc<dyn Fn(u64, u64) + Send + Sync>>,
    write_is_upload: bool,
}

impl<S> RelayIo<S> {
    pub(crate) fn wrap(
        inner: S,
        counter: std::sync::Arc<std::sync::atomic::AtomicU64>,
        aggregate: Option<AggregateCounter>,
        on_progress: Option<std::sync::Arc<dyn Fn() + Send + Sync>>,
        on_transfer: Option<std::sync::Arc<dyn Fn(u64, u64) + Send + Sync>>,
        write_is_upload: bool,
    ) -> Self {
        Self {
            inner,
            counter,
            aggregate,
            on_progress,
            on_transfer,
            write_is_upload,
        }
    }

    #[inline]
    fn transferred(&self, n: usize) {
        if n > 0
            && let Some(callback) = &self.on_transfer
        {
            if self.write_is_upload {
                callback(n as u64, 0);
            } else {
                callback(0, n as u64);
            }
        }
    }
}

/// Pairs the relay ends so client reads count as upload and proxy reads as
/// download; only the proxy side reports the first upstream byte.
#[cfg(unix)]
pub(super) fn relay_io_pair<S1, S2>(
    client: S1,
    proxy: S2,
    progress: &RelayProgress,
) -> (RelayIo<S1>, RelayIo<S2>) {
    (
        RelayIo::wrap(
            client,
            progress.upload.clone(),
            progress.outbound_upload.clone(),
            None,
            progress.on_transfer.clone(),
            false,
        ),
        RelayIo::wrap(
            proxy,
            progress.download.clone(),
            progress.outbound_download.clone(),
            progress.first_response.clone(),
            progress.on_transfer.clone(),
            true,
        ),
    )
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for RelayIo<S> {
    #[inline]
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let poll = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &poll {
            let n = buf.filled().len() - before;
            if n > 0 {
                self.counter
                    .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
                if let Some(aggregate) = &self.aggregate {
                    aggregate.add(n as u64);
                }
                if let Some(callback) = self.on_progress.take() {
                    callback();
                }
            }
        }
        poll
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for RelayIo<S> {
    #[inline]
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let n = std::task::ready!(std::pin::Pin::new(&mut self.inner).poll_write(cx, data))?;
        self.transferred(n);
        std::task::Poll::Ready(Ok(n))
    }
    #[inline]
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    #[inline]
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
    #[inline]
    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let n =
            std::task::ready!(std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, bufs))?;
        self.transferred(n);
        std::task::Poll::Ready(Ok(n))
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}
