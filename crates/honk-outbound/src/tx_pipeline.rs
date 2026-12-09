//! Bounded two-stage async TX pipeline for bulk encrypted streams.
//!
//! Single-stream bulk uploads (`iperf3 -P 1`) are bottlenecked on one core
//! running `recv → encrypt → send` serially. When a stream crosses the bulk
//! threshold (`>= 256 KiB` of `>= 16 KiB` writes), [`TxPipeline`] spawns a
//! dedicated writer task on a duplicated TCP fd so the producer core overlaps
//! `recv + encrypt` with the consumer core's kernel `send()`.
//!
//! Short/chatty flows (HTTP KeepAlive, 1000 idle connections) never activate a
//! pipeline, paying zero task/memory overhead. A process-wide concurrency cap
//! avoids oversubscribing cores under multi-stream fan-out.

use std::collections::VecDeque;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use parking_lot::Mutex;
use tokio::io::AsyncWriteExt as _;

/// Maximum in-flight sealed buffers per active bulk stream (4 × 128 KiB ≈ 512 KiB).
const MAX_IN_FLIGHT: usize = 4;

/// Maximum concurrent TX pipelines across the process so 8-stream workloads do
/// not oversubscribe cores with extra writer tasks.
const MAX_CONCURRENT_PIPELINES: usize = 4;

static ACTIVE_PIPELINES: AtomicUsize = AtomicUsize::new(0);

/// Bulk byte threshold (`>= 16 KiB` writes) before spawning a TX pipeline.
pub(crate) const PIPELINE_BULK_THRESHOLD: u64 = 256 * 1024;
/// Minimum single write size counted as bulk traffic (excludes HTTP KeepAlive).
pub(crate) const PIPELINE_MIN_WRITE: usize = 16 * 1024;

struct RingState {
    ready: VecDeque<Vec<u8>>,
    free: Vec<Vec<u8>>,
    in_flight: bool,
    prod_waker: Option<Waker>,
    cons_waker: Option<Waker>,
    flush_requested: bool,
    shutdown_requested: bool,
    shutdown_done: bool,
    closed: bool,
    error: Option<io::Error>,
}

impl RingState {
    fn new() -> Self {
        Self {
            ready: VecDeque::with_capacity(MAX_IN_FLIGHT),
            free: Vec::with_capacity(MAX_IN_FLIGHT),
            in_flight: false,
            prod_waker: None,
            cons_waker: None,
            flush_requested: false,
            shutdown_requested: false,
            shutdown_done: false,
            closed: false,
            error: None,
        }
    }
}

struct ActiveSlotGuard;

impl Drop for ActiveSlotGuard {
    fn drop(&mut self) {
        ACTIVE_PIPELINES.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(crate) struct TxPipeline {
    state: Arc<Mutex<RingState>>,
    _slot: ActiveSlotGuard,
}

impl std::fmt::Debug for TxPipeline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TxPipeline").finish_non_exhaustive()
    }
}

impl Drop for TxPipeline {
    fn drop(&mut self) {
        let mut st = self.state.lock();
        st.closed = true;
        if let Some(w) = st.cons_waker.take() {
            w.wake();
        }
    }
}

impl TxPipeline {
    /// Try to acquire a global concurrency slot and spawn a writer task on a
    /// duplicated fd of `tcp`. Returns `None` if the concurrency cap is full or
    /// `dup`/`from_std` fails.
    #[cfg(unix)]
    pub(crate) fn try_spawn_from_tcp(tcp: &tokio::net::TcpStream) -> Option<Self> {
        use std::os::unix::io::{AsRawFd as _, FromRawFd as _};

        // Claim a slot atomically without exceeding MAX_CONCURRENT_PIPELINES.
        let mut cur = ACTIVE_PIPELINES.load(Ordering::Acquire);
        loop {
            if cur >= MAX_CONCURRENT_PIPELINES {
                return None;
            }
            match ACTIVE_PIPELINES.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(next) => cur = next,
            }
        }
        let slot = ActiveSlotGuard;

        let dup_fd = unsafe { libc::fcntl(tcp.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if dup_fd < 0 {
            return None;
        }
        // SAFETY: `F_DUPFD_CLOEXEC` returned a fresh valid owned socket fd that
        // inherits `O_NONBLOCK` from Tokio's `TcpStream`.
        let std_tcp = unsafe { std::net::TcpStream::from_raw_fd(dup_fd) };
        let Ok(writer) = tokio::net::TcpStream::from_std(std_tcp) else {
            return None;
        };

        Some(Self::spawn_with_writer(writer, slot))
    }

    #[cfg(not(unix))]
    pub(crate) fn try_spawn_from_tcp(_tcp: &tokio::net::TcpStream) -> Option<Self> {
        None
    }

    fn spawn_with_writer<W>(mut writer: W, slot: ActiveSlotGuard) -> Self
    where
        W: tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let state = Arc::new(Mutex::new(RingState::new()));
        let consumer_state = Arc::clone(&state);
        tokio::spawn(async move {
            loop {
                let next_buf = std::future::poll_fn(|cx| {
                    let mut st = consumer_state.lock();
                    if let Some(buf) = st.ready.pop_front() {
                        st.in_flight = true;
                        return Poll::Ready(Ok(Some(buf)));
                    }
                    if st.flush_requested {
                        st.flush_requested = false;
                        if let Some(w) = st.prod_waker.take() {
                            w.wake();
                        }
                    }
                    if st.shutdown_requested {
                        return Poll::Ready(Ok(None));
                    }
                    if st.closed {
                        return Poll::Ready(Err(()));
                    }
                    st.cons_waker = Some(cx.waker().clone());
                    Poll::Pending
                })
                .await;

                match next_buf {
                    Ok(Some(mut buf)) => {
                        let res = writer.write_all(&buf).await;
                        let mut st = consumer_state.lock();
                        st.in_flight = false;
                        match res {
                            Ok(()) => {
                                buf.clear();
                                if st.free.len() < MAX_IN_FLIGHT {
                                    st.free.push(buf);
                                }
                                if let Some(w) = st.prod_waker.take() {
                                    w.wake();
                                }
                            }
                            Err(e) => {
                                st.error = Some(e);
                                st.closed = true;
                                if let Some(w) = st.prod_waker.take() {
                                    w.wake();
                                }
                                break;
                            }
                        }
                    }
                    Ok(None) => {
                        let res = writer.shutdown().await;
                        let mut st = consumer_state.lock();
                        if let Err(e) = res {
                            st.error = Some(e);
                        }
                        st.shutdown_done = true;
                        st.closed = true;
                        if let Some(w) = st.prod_waker.take() {
                            w.wake();
                        }
                        break;
                    }
                    Err(()) => break,
                }
            }
        });
        Self { state, _slot: slot }
    }

    /// Acquire a recycled (or fresh) buffer for sealing if the queue has room.
    #[inline]
    pub(crate) fn poll_acquire(
        &self,
        cx: &mut Context<'_>,
        cap_hint: usize,
    ) -> Poll<io::Result<Vec<u8>>> {
        let mut st = self.state.lock();
        if let Some(err) = st.error.take() {
            return Poll::Ready(Err(err));
        }
        if st.closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TX pipeline closed",
            )));
        }
        let queued = st.ready.len() + usize::from(st.in_flight);
        if queued >= MAX_IN_FLIGHT {
            st.prod_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let mut buf = st
            .free
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(cap_hint));
        buf.clear();
        Poll::Ready(Ok(buf))
    }

    /// Push a sealed ciphertext buffer to the consumer task (strict FIFO).
    #[inline]
    pub(crate) fn push(&self, buf: Vec<u8>) {
        if buf.is_empty() {
            let mut st = self.state.lock();
            if st.free.len() < MAX_IN_FLIGHT {
                st.free.push(buf);
            }
            return;
        }
        let mut st = self.state.lock();
        st.ready.push_back(buf);
        if let Some(w) = st.cons_waker.take() {
            w.wake();
        }
    }

    /// Push a small control record (e.g. TLS 1.3 KeyUpdate) unconditionally
    /// without waiting for a slot so RX-triggered rekeying never deadlocks.
    pub(crate) fn push_control(&self, buf: Vec<u8>) -> io::Result<()> {
        let mut st = self.state.lock();
        if let Some(err) = st.error.take() {
            return Err(err);
        }
        if st.closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TX pipeline closed",
            ));
        }
        st.ready.push_back(buf);
        if let Some(w) = st.cons_waker.take() {
            w.wake();
        }
        Ok(())
    }

    /// Wait until all queued buffers have been written to the socket.
    pub(crate) fn poll_flush(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut st = self.state.lock();
        if let Some(err) = st.error.take() {
            return Poll::Ready(Err(err));
        }
        if st.ready.is_empty() && !st.in_flight {
            return Poll::Ready(Ok(()));
        }
        if st.closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TX pipeline closed during flush",
            )));
        }
        st.flush_requested = true;
        st.prod_waker = Some(cx.waker().clone());
        if let Some(w) = st.cons_waker.take() {
            w.wake();
        }
        Poll::Pending
    }

    /// Drain all queued buffers and shut down the underlying write half.
    pub(crate) fn poll_shutdown(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut st = self.state.lock();
        if let Some(err) = st.error.take() {
            return Poll::Ready(Err(err));
        }
        if st.shutdown_done {
            return Poll::Ready(Ok(()));
        }
        st.shutdown_requested = true;
        st.prod_waker = Some(cx.waker().clone());
        if let Some(w) = st.cons_waker.take() {
            w.wake();
        }
        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt as _;

    #[tokio::test]
    async fn tx_pipeline_preserves_order_and_flushes_cleanly() {
        let (tx, mut rx) = tokio::io::duplex(4096);
        let pipe = TxPipeline::spawn_with_writer(tx, ActiveSlotGuard);
        ACTIVE_PIPELINES.fetch_add(1, Ordering::AcqRel);

        let reader = tokio::spawn(async move {
            let mut got = Vec::new();
            rx.read_to_end(&mut got).await.unwrap();
            got
        });

        let mut expected = Vec::new();
        for i in 0..32u8 {
            let chunk = vec![i; 8192];
            expected.extend_from_slice(&chunk);
            let mut buf = std::future::poll_fn(|cx| pipe.poll_acquire(cx, 8192))
                .await
                .unwrap();
            buf.extend_from_slice(&chunk);
            pipe.push(buf);
        }
        std::future::poll_fn(|cx| pipe.poll_flush(cx))
            .await
            .unwrap();
        std::future::poll_fn(|cx| pipe.poll_shutdown(cx))
            .await
            .unwrap();

        let got = reader.await.unwrap();
        assert_eq!(got, expected);
    }
}
