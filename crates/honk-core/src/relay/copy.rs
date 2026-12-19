use super::drain::{self, CopyProgress};
use super::io::{OptionalRelayProgress, RelayError, RelayIo, RelayStats};
use futures::FutureExt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::debug;

// 144 KiB = 147,456 bytes: fits two maximum SS-2022 AEAD wire chunks
// (2 × 65,569 = 131,138 bytes) plus carry headroom, avoiding a per-chunk
// extra copy in SsStream::poll_read while keeping single-stream bubbles bounded.
pub(super) const RELAY_BUF_SIZE: usize = 144 * 1024;
// Idle and chatty flows keep this small buffer; one saturated read marks a
// bulk flow, which uses the full frame size until an idle check window passes.
pub(super) const RELAY_BUF_MIN: usize = 4 * 1024;
// Cap bytes relayed per poll at 1 MiB (8 × 128 KiB frames) so a single bulk
// stream yields before overflowing sibling veth queues without hurting peak
// single- or 8-stream throughput.
const RELAY_POLL_BUDGET_BYTES: usize = 1024 * 1024;
// Idle check window before shrinking back to RELAY_BUF_MIN (60-120 s without
// reads, avoiding churn across 30 s keepalives).
pub(super) const RELAY_BUF_IDLE_SHRINK: std::time::Duration = std::time::Duration::from_secs(60);

struct IdleShrink {
    sleep: std::pin::Pin<Box<tokio::time::Sleep>>,
    armed_read: u64,
}

#[allow(clippy::large_enum_variant)]
enum RelayBuffer {
    Inline([std::mem::MaybeUninit<u8>; RELAY_BUF_MIN]),
    Bulk(Box<[std::mem::MaybeUninit<u8>]>),
}

impl RelayBuffer {
    fn inline() -> Self {
        Self::Inline([std::mem::MaybeUninit::uninit(); RELAY_BUF_MIN])
    }

    fn as_slice(&self) -> &[std::mem::MaybeUninit<u8>] {
        match self {
            Self::Inline(buf) => buf,
            Self::Bulk(buf) => buf,
        }
    }

    fn as_mut_slice(&mut self) -> &mut [std::mem::MaybeUninit<u8>] {
        match self {
            Self::Inline(buf) => buf,
            Self::Bulk(buf) => buf,
        }
    }

    fn len(&self) -> usize {
        self.as_slice().len()
    }

    fn promote_bulk(&mut self) -> bool {
        if matches!(self, Self::Inline(_)) {
            *self = Self::Bulk(Box::new_uninit_slice(RELAY_BUF_SIZE));
            true
        } else {
            false
        }
    }
}

fn poll_idle_shrink(
    idle_shrink: &mut Option<IdleShrink>,
    buffer: &mut RelayBuffer,
    initialized: &mut usize,
    read_total: u64,
    cx: &mut std::task::Context<'_>,
) {
    use std::future::Future;

    if buffer.len() <= RELAY_BUF_MIN {
        return;
    }
    let shrink = idle_shrink.get_or_insert_with(|| IdleShrink {
        sleep: Box::pin(tokio::time::sleep(RELAY_BUF_IDLE_SHRINK)),
        armed_read: read_total,
    });
    let mut should_shrink = false;
    // Re-poll after reset so the task waker is registered for the new deadline.
    while shrink.sleep.as_mut().poll(cx).is_ready() {
        if read_total == shrink.armed_read {
            should_shrink = true;
            break;
        }
        shrink.armed_read = read_total;
        shrink
            .sleep
            .as_mut()
            .reset(tokio::time::Instant::now() + RELAY_BUF_IDLE_SHRINK);
    }
    if should_shrink {
        *buffer = RelayBuffer::inline();
        *initialized = 0;
        *idle_shrink = None;
    }
}

/// Stops both copy directions where neither holds unwritten bytes, so the
/// relay can hand the connection to another engine without cancelling a
/// write.
///
/// A direction parks only at its read boundary and only while the other is
/// suspended in a read, which drops nothing. Both copy futures run in one
/// task, so the flags change only between their polls.
pub(super) struct Park<'a> {
    /// The owner's own condition for handing over, on top of the read boundary.
    pub(super) gate: &'a (dyn Fn() -> bool + Sync),
    pub(super) waiting: [AtomicBool; 2],
    pub(super) taken: AtomicBool,
}

impl Park<'_> {
    pub(super) fn side(upload: bool) -> usize {
        usize::from(!upload)
    }

    /// Claims the park for the direction at its read boundary.
    pub(super) fn take(&self, upload: bool) -> bool {
        let claim = !self.taken()
            && self.waiting[Self::side(!upload)].load(Ordering::Relaxed)
            && (self.gate)();
        if claim {
            self.taken.store(true, Ordering::Relaxed);
        }
        claim
    }

    pub(super) fn set_waiting(&self, upload: bool, waiting: bool) {
        self.waiting[Self::side(upload)].store(waiting, Ordering::Relaxed);
    }

    pub(super) fn taken(&self) -> bool {
        self.taken.load(Ordering::Relaxed)
    }
}

/// Copy one direction until EOF, then half-close the destination's write
/// side. The drain starts at source EOF, before a buffered final flush or
/// shutdown can block. A taken `park` returns without closing either side.
pub(super) async fn copy_way<R, W>(
    rd: &mut R,
    wr: &mut W,
    progress: &CopyProgress,
    eof: &tokio::sync::Notify,
    upload: bool,
    park: Option<&Park<'_>>,
    flush_writer: bool,
) -> Result<(), RelayError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    use std::pin::Pin;
    use std::task::{Poll, ready};

    let read_error = |error| RelayError::new(error, upload);
    let write_error = |error| RelayError::new(error, !upload);
    // Sniffing or protocol setup may already have buffered bytes before the
    // relay starts, independently of bytes read by this copy loop.
    if flush_writer {
        wr.flush().await.map_err(write_error)?;
    }
    let parked = {
        let mut buffer = RelayBuffer::inline();
        let mut initialized = 0usize;
        let mut pos = 0usize;
        let mut len = 0usize;
        let mut idle_shrink: Option<IdleShrink> = None;
        let mut read_total = 0u64;
        let mut write_total = 0u64;
        let mut need_flush = false;
        let mut promote_bulk = false;

        std::future::poll_fn(|cx| {
            let mut made_progress = false;
            let mut poll_bytes = 0usize;
            loop {
                while pos < len {
                    // SAFETY: `poll_read` initialized `buffer[..len]` via `ReadBuf::uninit`.
                    let pending = unsafe {
                        std::slice::from_raw_parts(
                            buffer.as_slice().as_ptr().add(pos).cast::<u8>(),
                            len - pos,
                        )
                    };
                    match Pin::new(&mut *wr).poll_write(cx, pending) {
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(Err(write_error(
                                std::io::ErrorKind::WriteZero.into(),
                            )));
                        }
                        Poll::Ready(Ok(written)) => {
                            need_flush = true;
                            pos += written;
                            poll_bytes += written;
                            write_total += written as u64;
                            progress.written.store(write_total, Ordering::Relaxed);
                        }
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(write_error(error))),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                pos = 0;
                len = 0;

                if poll_bytes >= RELAY_POLL_BUDGET_BYTES {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }

                if made_progress
                    && let Some(park) = park
                    && park.waiting[Park::side(!upload)].load(Ordering::Relaxed)
                    && (park.gate)()
                {
                    if need_flush && flush_writer {
                        ready!(Pin::new(&mut *wr).poll_flush(cx)).map_err(write_error)?;
                        need_flush = false;
                    }
                    if park.take(upload) {
                        return Poll::Ready(Ok(true));
                    }
                }

                if promote_bulk {
                    if buffer.promote_bulk() {
                        initialized = 0;
                    }
                    promote_bulk = false;
                }

                let mut chunk = tokio::io::ReadBuf::uninit(buffer.as_mut_slice());
                if initialized > 0 {
                    // SAFETY: `buffer[..initialized]` was initialized by prior
                    // `poll_read` calls on this buffer (reset on promote/shrink).
                    unsafe { chunk.assume_init(initialized) };
                }
                let poll = Pin::new(&mut *rd).poll_read(cx, &mut chunk);
                initialized = chunk.initialized().len();
                match poll {
                    Poll::Ready(Ok(())) => {
                        if let Some(park) = park {
                            park.set_waiting(upload, false);
                        }
                        let read = chunk.filled().len();
                        if read == 0 {
                            eof.notify_one();
                            return Poll::Ready(Ok(false));
                        }
                        made_progress = true;
                        len = read;
                        read_total += read as u64;
                        progress.read.store(read_total, Ordering::Relaxed);
                        if read == buffer.len() && read < RELAY_BUF_SIZE {
                            promote_bulk = true;
                        }
                    }
                    Poll::Ready(Err(error)) => {
                        if let Some(park) = park {
                            park.set_waiting(upload, false);
                        }
                        return Poll::Ready(Err(read_error(error)));
                    }
                    Poll::Pending => {
                        if need_flush && flush_writer {
                            // copy_buf waits here without flushing buffered protocol writes.
                            let flushed = Pin::new(&mut *wr).poll_flush(cx);
                            if let Some(park) = park {
                                park.set_waiting(upload, matches!(flushed, Poll::Ready(Ok(()))));
                            }
                            ready!(flushed).map_err(write_error)?;
                            need_flush = false;
                        }
                        if let Some(park) = park {
                            if park.take(upload) {
                                return Poll::Ready(Ok(true));
                            }
                            park.set_waiting(upload, true);
                        }
                        poll_idle_shrink(
                            &mut idle_shrink,
                            &mut buffer,
                            &mut initialized,
                            read_total,
                            cx,
                        );
                        return Poll::Pending;
                    }
                }
            }
        })
        .await?
    };
    if parked {
        return Ok(());
    }
    if flush_writer {
        wr.flush().await.map_err(write_error)?;
    }
    wr.shutdown().await.map_err(write_error)
}

/// Relay a TCP connection between client and proxy.
///
/// This is the core forwarding function. It reads from the client and
/// writes to the proxy, and vice versa, until either side closes.
///
/// Both sides are generic over the async I/O traits so they can be plain
/// TCP sockets or TLS-wrapped streams (or boxed trait objects).
pub async fn relay_tcp<S1, S2>(
    mut client: S1,
    mut proxy: S2,
    client_addr: SocketAddr,
    target_addr: SocketAddr,
) -> anyhow::Result<RelayStats>
where
    S1: AsyncRead + AsyncWrite + Send + Unpin,
    S2: AsyncRead + AsyncWrite + Send + Unpin,
{
    let start = tokio::time::Instant::now();

    debug!("TCP relay started: {} → {}", client_addr, target_addr);

    let result = copy_phase(&mut client, &mut proxy, None).await;
    // A borrowed socket may still need a half-close on exit. Poll once to
    // bound cleanup even when a protocol shutdown is backpressured.
    let _ = client.shutdown().now_or_never();
    let _ = proxy.shutdown().now_or_never();
    relay_outcome(result, start, client_addr, target_addr)
}

/// Relay a TCP connection between a physical `TcpStream` client and a generic proxy stream,
/// splitting the client socket lock-free via `TcpStream::split`.
pub(super) async fn relay_tcp_split_client<S2>(
    client: &mut TcpStream,
    mut proxy: S2,
    client_addr: SocketAddr,
    target_addr: SocketAddr,
    progress: OptionalRelayProgress,
) -> anyhow::Result<RelayStats>
where
    S2: AsyncRead + AsyncWrite + Send + Unpin,
{
    let start = tokio::time::Instant::now();
    debug!("TCP relay started: {} → {}", client_addr, target_addr);

    let (cr, cw) = client.split();
    let (pr, pw) = split_single_task(&mut proxy);
    let result = match progress {
        Some(progress) => {
            let cr = RelayIo::wrap(
                cr,
                progress.upload.clone(),
                progress.outbound_upload.clone(),
                None,
                progress.on_transfer.clone(),
                false,
            );
            let cw = RelayIo::wrap(
                cw,
                progress.upload,
                progress.outbound_upload,
                None,
                progress.on_transfer.clone(),
                false,
            );
            let pr = RelayIo::wrap(
                pr,
                progress.download.clone(),
                progress.outbound_download.clone(),
                progress.first_response,
                progress.on_transfer.clone(),
                true,
            );
            let pw = RelayIo::wrap(
                pw,
                progress.download,
                progress.outbound_download,
                None,
                progress.on_transfer,
                true,
            );
            copy_halves(cr, cw, pr, pw, None, true, false).await
        }
        None => copy_halves(cr, cw, pr, pw, None, true, false).await,
    };

    let _ = client.shutdown().now_or_never();
    let _ = proxy.shutdown().now_or_never();
    relay_outcome(result, start, client_addr, target_addr)
}

/// Copies both directions until they finish or, with an armed `park`, until
/// one direction takes it. A parked phase shuts nothing down.
pub(super) async fn copy_phase<S1, S2>(
    client: &mut S1,
    proxy: &mut S2,
    park: Option<&Park<'_>>,
) -> Result<(u64, u64), RelayError>
where
    S1: AsyncRead + AsyncWrite + Send + Unpin,
    S2: AsyncRead + AsyncWrite + Send + Unpin,
{
    let (cr, cw) = split_single_task(client);
    let (pr, pw) = split_single_task(proxy);
    copy_halves(cr, cw, pr, pw, park, true, true).await
}

struct SplitHalf<'a, S> {
    ptr: std::ptr::NonNull<S>,
    _marker: std::marker::PhantomData<&'a mut S>,
}

// SAFETY: `SplitHalf` is private to `relay_tcp_split_client` and `copy_phase`,
// whose `copy_halves` task pins both directions in one `poll_fn` and never
// polls the read and write halves concurrently.
unsafe impl<S: Send> Send for SplitHalf<'_, S> {}

fn split_single_task<S>(stream: &mut S) -> (SplitHalf<'_, S>, SplitHalf<'_, S>) {
    let ptr = std::ptr::NonNull::from(stream);
    (
        SplitHalf {
            ptr,
            _marker: std::marker::PhantomData,
        },
        SplitHalf {
            ptr,
            _marker: std::marker::PhantomData,
        },
    )
}

impl<S: AsyncRead + Unpin> AsyncRead for SplitHalf<'_, S> {
    #[inline]
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        // SAFETY: `copy_halves` polls `c2p` and `p2c` sequentially on one task.
        let inner = unsafe { self.ptr.as_mut() };
        std::pin::Pin::new(inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SplitHalf<'_, S> {
    #[inline]
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        // SAFETY: `copy_halves` polls `c2p` and `p2c` sequentially on one task.
        let inner = unsafe { self.ptr.as_mut() };
        std::pin::Pin::new(inner).poll_write(cx, buf)
    }

    #[inline]
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        // SAFETY: `copy_halves` polls `c2p` and `p2c` sequentially on one task.
        let inner = unsafe { self.ptr.as_mut() };
        std::pin::Pin::new(inner).poll_flush(cx)
    }

    #[inline]
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        // SAFETY: `copy_halves` polls `c2p` and `p2c` sequentially on one task.
        let inner = unsafe { self.ptr.as_mut() };
        std::pin::Pin::new(inner).poll_shutdown(cx)
    }

    #[inline]
    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        // SAFETY: `copy_halves` polls `c2p` and `p2c` sequentially on one task.
        let inner = unsafe { self.ptr.as_mut() };
        std::pin::Pin::new(inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        // SAFETY: `copy_halves` polls `c2p` and `p2c` sequentially on one task.
        unsafe { self.ptr.as_ref() }.is_write_vectored()
    }
}

async fn copy_halves<CR, CW, PR, PW>(
    mut cr: CR,
    mut cw: CW,
    mut pr: PR,
    mut pw: PW,
    park: Option<&Park<'_>>,
    flush_c2p: bool,
    flush_p2c: bool,
) -> Result<(u64, u64), RelayError>
where
    CR: AsyncRead + Unpin,
    CW: AsyncWrite + Unpin,
    PR: AsyncRead + Unpin,
    PW: AsyncWrite + Unpin,
{
    let upload = CopyProgress::default();
    let download = CopyProgress::default();
    let eof = tokio::sync::Notify::new();
    let cutoff = async {
        // Reset the idle budget only for byte movement at the copy boundary.
        eof.notified().await;
        drain::drain_copy_idle(&upload, &download).await;
    };
    use std::sync::Arc;
    use std::sync::atomic::AtomicU8;
    use std::task::{Poll, Waker};

    const C2P_READY: u8 = 1 << 0;
    const P2C_READY: u8 = 1 << 1;

    // Per-direction wakers: a wake on one socket polls only that direction,
    // so an idle TLS side is not re-polled (an `SSL_read` FFI round trip)
    // for every wake on the other.
    struct HalfWakeState {
        ready: AtomicU8,
        parent: futures::task::AtomicWaker,
    }

    struct HalfWaker {
        bit: u8,
        state: Arc<HalfWakeState>,
    }

    impl std::task::Wake for HalfWaker {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            if self.state.ready.fetch_or(self.bit, Ordering::AcqRel) == 0 {
                self.state.parent.wake();
            }
        }
    }

    let taken = || park.is_some_and(Park::taken);
    let c2p = copy_way(&mut cr, &mut pw, &upload, &eof, true, park, flush_c2p);
    let p2c = copy_way(&mut pr, &mut cw, &download, &eof, false, park, flush_p2c);
    tokio::pin!(c2p, p2c);
    let state = Arc::new(HalfWakeState {
        ready: AtomicU8::new(C2P_READY | P2C_READY),
        parent: futures::task::AtomicWaker::new(),
    });
    let waker_c2p = Waker::from(Arc::new(HalfWaker {
        bit: C2P_READY,
        state: Arc::clone(&state),
    }));
    let waker_p2c = Waker::from(Arc::new(HalfWaker {
        bit: P2C_READY,
        state: Arc::clone(&state),
    }));
    let mut c2p_done = false;
    let mut p2c_done = false;
    let copy = std::future::poll_fn(|cx| {
        state.parent.register(cx.waker());
        let mut spins = 0u8;
        loop {
            let bits = if spins == 0 || state.ready.load(Ordering::Acquire) != 0 {
                state.ready.swap(0, Ordering::AcqRel)
            } else {
                return Poll::Pending;
            };
            if bits == 0 {
                return Poll::Pending;
            }
            if (bits & C2P_READY) != 0 && !c2p_done {
                let mut cx_c2p = std::task::Context::from_waker(&waker_c2p);
                if let Poll::Ready(result) = c2p.as_mut().poll(&mut cx_c2p) {
                    result?;
                    c2p_done = true;
                    if p2c_done || taken() {
                        return Poll::Ready(Ok::<(), RelayError>(()));
                    }
                }
            }
            if (bits & P2C_READY) != 0 && !p2c_done {
                let mut cx_p2c = std::task::Context::from_waker(&waker_p2c);
                if let Poll::Ready(result) = p2c.as_mut().poll(&mut cx_p2c) {
                    result?;
                    p2c_done = true;
                    if c2p_done || taken() {
                        return Poll::Ready(Ok::<(), RelayError>(()));
                    }
                }
            }
            spins += 1;
            if spins >= 2 {
                if state.ready.load(Ordering::Acquire) != 0 {
                    cx.waker().wake_by_ref();
                }
                return Poll::Pending;
            }
        }
    });
    // A pending codec can exhaust the copy task's budget before the timer is polled.
    tokio::select! {
        biased;
        result = copy => result?,
        () = tokio::task::unconstrained(cutoff) => (),
    }
    Ok((
        upload.written.load(Ordering::Relaxed),
        download.written.load(Ordering::Relaxed),
    ))
}

pub(super) fn relay_outcome(
    result: Result<(u64, u64), RelayError>,
    start: tokio::time::Instant,
    client_addr: SocketAddr,
    target_addr: SocketAddr,
) -> anyhow::Result<RelayStats> {
    let duration_ms = start.elapsed().as_millis() as u64;
    match result {
        Ok((c2p_bytes, p2c_bytes)) => {
            let stats = RelayStats {
                client_to_proxy: c2p_bytes,
                proxy_to_client: p2c_bytes,
                total_bytes: c2p_bytes + p2c_bytes,
                duration_ms,
            };

            debug!(
                "TCP relay complete: {} → {} ({} bytes in {}ms)",
                client_addr, target_addr, stats.total_bytes, duration_ms
            );

            Ok(stats)
        }
        Err(e) => Err(e.into_anyhow()),
    }
}
