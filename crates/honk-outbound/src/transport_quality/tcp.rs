use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use super::{CarrierSample, CarrierSampler, TransportQuality};

/// Lives with the physical I/O owner, never with a logical mux stream.
#[derive(Debug, Default)]
pub(crate) struct TcpPressure {
    sampler: Option<CarrierSampler>,
    last_sample: Option<Instant>,
}

impl TcpPressure {
    pub(crate) fn new(socket: &TcpStream) -> Self {
        let sampler = TransportQuality::current().and_then(|quality| {
            let peer = socket.peer_addr().ok()?;
            Some(CarrierSampler::new(
                quality,
                peer.ip().to_canonical().is_ipv6(),
            ))
        });
        Self {
            sampler,
            last_sample: None,
        }
    }

    #[inline]
    pub(crate) fn observe(&mut self, socket: &TcpStream) {
        let Some(sampler) = self.sampler.as_mut() else {
            return;
        };
        if !sampler.quality.is_enabled() {
            if sampler.has_baseline_sample() {
                sampler.reset();
            }
            return;
        }
        let now = Instant::now();
        if self
            .last_sample
            .is_some_and(|last| now.saturating_duration_since(last) < Duration::from_secs(1))
        {
            return;
        }
        self.last_sample = Some(now);
        sampler.observe(read_sample(socket, now));
    }
}

#[cfg(test)]
impl TcpPressure {
    /// The socket sample the carrier sampler holds as its baseline; `None`
    /// without a sampler or before the first sample.
    pub(crate) fn delivered_sample(&self) -> Option<CarrierSample> {
        self.sampler.as_ref()?.previous
    }
}

/// The observer is dormant through TLS/REALITY authentication and has no I/O
/// authority: it neither owns another descriptor nor changes a poll result.
#[derive(Debug)]
pub(crate) struct ObservedTcp {
    inner: TcpStream,
    pressure: TcpPressure,
    active: bool,
    stage: Vec<u8>,
    stage_off: usize,
    staging: bool,
    read_ahead: Option<Box<[u8]>>,
    ahead_pos: usize,
    ahead_end: usize,
}

#[cfg(unix)]
impl std::os::fd::AsFd for ObservedTcp {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.inner.as_fd()
    }
}

#[cfg(unix)]
impl std::os::fd::AsRawFd for ObservedTcp {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        std::os::fd::AsRawFd::as_raw_fd(&self.inner)
    }
}

pub(crate) const STAGE_RESERVE: usize = 128 * 1024 + 8192;

/// Matches the `Record13` receive buffer: BoringSSL reads each TLS record as
/// an exact 5-byte header then its body, so without this every record costs
/// two `recv` calls.
const READ_AHEAD_LEN: usize = 128 * 1024;

impl ObservedTcp {
    pub(crate) fn new(inner: TcpStream) -> Self {
        let pressure = TcpPressure::new(&inner);
        Self {
            inner,
            pressure,
            active: false,
            stage: Vec::new(),
            stage_off: 0,
            staging: false,
            read_ahead: None,
            ahead_pos: 0,
            ahead_end: 0,
        }
    }

    pub(crate) fn tcp_ref(&self) -> &TcpStream {
        &self.inner
    }

    pub(crate) fn try_into_tcp(self) -> Result<TcpStream, Box<Self>> {
        if !self.staging && self.stage_off == self.stage.len() && !self.has_read_ahead() {
            Ok(self.inner)
        } else {
            Err(Box::new(self))
        }
    }

    /// Serves small reads from one large `recv`. Only for owners that never
    /// read the socket around this wrapper while [`Self::has_read_ahead`].
    pub(crate) fn enable_read_ahead(&mut self) {
        self.read_ahead
            .get_or_insert_with(|| vec![0; READ_AHEAD_LEN].into_boxed_slice());
    }

    /// Received bytes not yet returned by `poll_read`.
    pub(crate) fn has_read_ahead(&self) -> bool {
        self.ahead_pos < self.ahead_end
    }

    pub(crate) fn set_staging(&mut self, enabled: bool) {
        if enabled {
            self.compact_stage();
            if self.stage.capacity() < STAGE_RESERVE {
                self.stage.reserve(STAGE_RESERVE - self.stage.len());
            }
        }
        self.staging = enabled;
    }

    fn compact_stage(&mut self) {
        if self.stage_off > 0 {
            let remaining = self.stage.len() - self.stage_off;
            self.stage.copy_within(self.stage_off.., 0);
            self.stage.truncate(remaining);
            self.stage_off = 0;
        }
    }

    #[cfg(test)]
    pub(crate) fn stage_capacity(&self) -> usize {
        self.stage.capacity()
    }

    pub(crate) fn stage_len(&self) -> usize {
        self.stage.len() - self.stage_off
    }

    pub(crate) fn is_staging(&self) -> bool {
        self.staging
    }

    pub(crate) fn poll_flush_stage(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.stage_off < self.stage.len() {
            let n = match Pin::new(&mut self.inner).poll_write(cx, &self.stage[self.stage_off..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "tcp stage write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            };
            self.stage_off += n;
            self.observe();
        }
        if !self.stage.is_empty() {
            self.stage.clear();
            self.stage_off = 0;
        }
        Poll::Ready(Ok(()))
    }

    pub(crate) fn activate(&mut self) {
        self.active = true;
        self.pressure.observe(&self.inner);
    }

    #[inline]
    fn observe(&mut self) {
        if self.active {
            self.pressure.observe(&self.inner);
        }
    }

    /// Lends the socket to a relay that bypasses this wrapper's I/O while
    /// keeping its pressure sampler attached to the same carrier.
    #[cfg(feature = "rprx")]
    pub(crate) fn raw_parts(&mut self) -> (&TcpStream, RawObserver<'_>) {
        let Self {
            inner,
            pressure,
            active,
            ..
        } = self;
        (
            inner,
            RawObserver {
                socket: inner,
                pressure,
                active: *active,
            },
        )
    }
}

/// Pressure sampling for I/O performed directly on a lent [`ObservedTcp`] socket.
#[cfg(feature = "rprx")]
pub struct RawObserver<'a> {
    socket: &'a TcpStream,
    pressure: &'a mut TcpPressure,
    active: bool,
}

#[cfg(feature = "rprx")]
impl RawObserver<'_> {
    /// Call after the lent socket made progress; sampling keeps its one-second gate.
    pub fn observe(&mut self) {
        if self.active {
            self.pressure.observe(self.socket);
        }
    }
}

impl AsyncRead for ObservedTcp {
    #[inline]
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(ahead) = this.read_ahead.as_deref_mut() {
            if this.ahead_pos == this.ahead_end && buf.remaining() < ahead.len() {
                let mut fill = ReadBuf::new(ahead);
                std::task::ready!(Pin::new(&mut this.inner).poll_read(cx, &mut fill))?;
                this.ahead_pos = 0;
                this.ahead_end = fill.filled().len();
            }
            if this.ahead_pos < this.ahead_end {
                let n = (this.ahead_end - this.ahead_pos).min(buf.remaining());
                buf.put_slice(&ahead[this.ahead_pos..this.ahead_pos + n]);
                this.ahead_pos += n;
                this.observe();
                return Poll::Ready(Ok(()));
            }
        }
        let before = buf.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        if matches!(&result, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            this.observe();
        }
        result
    }
}

impl AsyncWrite for ObservedTcp {
    #[inline]
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.staging {
            this.stage.extend_from_slice(buf);
            return Poll::Ready(Ok(buf.len()));
        }
        if this.stage_off < this.stage.len() {
            std::task::ready!(this.poll_flush_stage(cx))?;
        }
        let result = Pin::new(&mut this.inner).poll_write(cx, buf);
        if matches!(&result, Poll::Ready(Ok(n)) if *n > 0) {
            this.observe();
        }
        result
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.staging {
            let mut total = 0;
            for slice in bufs {
                this.stage.extend_from_slice(slice);
                total += slice.len();
            }
            return Poll::Ready(Ok(total));
        }
        if this.stage_off < this.stage.len() {
            std::task::ready!(this.poll_flush_stage(cx))?;
        }
        let result = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        if matches!(&result, Poll::Ready(Ok(n)) if *n > 0) {
            this.observe();
        }
        result
    }

    fn is_write_vectored(&self) -> bool {
        !self.staging && self.stage_off == self.stage.len() && self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.stage_off < this.stage.len() {
            std::task::ready!(this.poll_flush_stage(cx))?;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.stage_off < this.stage.len() {
            std::task::ready!(this.poll_flush_stage(cx))?;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

fn unknown_sample(at: Instant) -> CarrierSample {
    CarrierSample {
        at,
        rtt: None,
        acknowledged: None,
        transmitted: None,
        lost: None,
        lost_bytes: None,
        tx_bytes: None,
        rx_bytes: None,
        tx_datagrams: None,
        rx_datagrams: None,
    }
}

#[cfg(not(target_os = "linux"))]
fn read_sample(_socket: &TcpStream, at: Instant) -> CarrierSample {
    unknown_sample(at)
}

#[cfg(target_os = "linux")]
fn read_sample(socket: &TcpStream, at: Instant) -> CarrierSample {
    use std::os::fd::{AsFd, AsRawFd};

    // SAFETY: tcp_info is a C integer-only struct with a valid zero value. The
    // borrowed fd cannot outlive this synchronous call or race owner teardown.
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of_val(&info) as libc::socklen_t;
    let fd = socket.as_fd();
    // SAFETY: both writable pointers cover their declared sizes, getsockopt
    // respects the supplied capacity, and no pointer or fd escapes this call.
    let result = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&mut info as *mut libc::tcp_info).cast(),
            &mut length,
        )
    };
    if result != 0 {
        return unknown_sample(at);
    }
    sample_from_info(&info, length as usize, at)
}

#[cfg(target_os = "linux")]
fn sample_from_info(info: &libc::tcp_info, length: usize, at: Instant) -> CarrierSample {
    macro_rules! field {
        ($field:ident) => {
            (length
                >= std::mem::offset_of!(libc::tcp_info, $field)
                    + std::mem::size_of_val(&info.$field))
            .then_some(u64::from(info.$field))
        };
    }
    // Linux TCP_ESTABLISHED is 1; libc does not export the state enum.
    // Closed sockets must not turn the final kernel snapshot into new evidence.
    if field!(tcpi_state) != Some(1) {
        return unknown_sample(at);
    }
    CarrierSample {
        at,
        rtt: field!(tcpi_rtt)
            .filter(|rtt| *rtt > 0)
            .map(Duration::from_micros),
        acknowledged: field!(tcpi_bytes_acked),
        transmitted: field!(tcpi_data_segs_out),
        lost: field!(tcpi_total_retrans),
        lost_bytes: field!(tcpi_bytes_retrans),
        tx_bytes: field!(tcpi_bytes_sent),
        rx_bytes: field!(tcpi_bytes_received),
        tx_datagrams: None,
        rx_datagrams: None,
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
