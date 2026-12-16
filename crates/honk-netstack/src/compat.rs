//! Self-contained runtime, socket, and memory-pressure primitives used by `honk-netstack`.

use std::io::{self, IoSlice};
use std::ops::Deref;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, Interest, ReadBuf};
use tokio::net::TcpStream;

pub const CONGESTION_CONTROLLERS: [&str; 3] = ["cubic", "reno", "bbr"];

pub mod sync {
    use std::sync::{Mutex, MutexGuard, PoisonError};

    /// Locks `mutex`, recovering the guard if a panicking holder poisoned it.
    pub fn lock<T: ?Sized>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
        mutex.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

pub mod pressure {
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

    use super::sync::lock;

    #[repr(u8)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
    pub enum MemoryPressure {
        #[default]
        None = 0,
        Warning = 1,
        Critical = 2,
    }

    static PRESSURE: AtomicU8 = AtomicU8::new(0);
    static NEXT_PUBLISHER: AtomicU64 = AtomicU64::new(1);
    static PUBLISHERS: Mutex<BTreeMap<u64, MemoryPressure>> = Mutex::new(BTreeMap::new());

    fn update_slot(id: u64, pressure: MemoryPressure) {
        let mut table = lock(&PUBLISHERS);
        if pressure == MemoryPressure::None {
            table.remove(&id);
        } else {
            table.insert(id, pressure);
        }
        let effective = table
            .values()
            .copied()
            .max()
            .unwrap_or(MemoryPressure::None);
        PRESSURE.store(effective as u8, Ordering::Relaxed);
    }

    pub struct PressurePublisher {
        id: u64,
    }

    impl Default for PressurePublisher {
        fn default() -> Self {
            Self::new()
        }
    }

    impl PressurePublisher {
        pub fn new() -> Self {
            let id = NEXT_PUBLISHER.fetch_add(1, Ordering::Relaxed);
            Self { id }
        }

        pub fn set(&self, pressure: MemoryPressure) {
            update_slot(self.id, pressure);
        }
    }

    impl Drop for PressurePublisher {
        fn drop(&mut self) {
            update_slot(self.id, MemoryPressure::None);
        }
    }

    #[inline]
    pub fn under_memory_pressure() -> bool {
        PRESSURE.load(Ordering::Relaxed) != 0
    }
}

/// Keeps a socket's lifetime ticket with every owner of the socket.
pub struct OwnedTcp {
    stream: TcpStream,
    guard: Option<Arc<dyn Send + Sync>>,
}

impl OwnedTcp {
    pub fn new(stream: TcpStream, guard: Option<Arc<dyn Send + Sync>>) -> Self {
        Self { stream, guard }
    }

    pub fn stream(&self) -> &TcpStream {
        &self.stream
    }

    /// A duplicate may close before the original during a concurrent reset.
    pub fn share_guard(&self, stream: TcpStream) -> Self {
        Self::new(stream, self.guard.clone())
    }

    pub fn into_std(self) -> io::Result<(std::net::TcpStream, Option<Arc<dyn Send + Sync>>)> {
        Ok((self.stream.into_std()?, self.guard))
    }
}

impl From<TcpStream> for OwnedTcp {
    fn from(stream: TcpStream) -> Self {
        Self::new(stream, None)
    }
}

impl Deref for OwnedTcp {
    type Target = TcpStream;

    fn deref(&self) -> &Self::Target {
        &self.stream
    }
}

impl AsyncRead for OwnedTcp {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_read(cx, buffer)
    }
}

impl AsyncWrite for OwnedTcp {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, bytes)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffers: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write_vectored(cx, buffers)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

/// Moves a user-space stack's buffered bytes to and from a bare socket; `Ready(Ok(0))` is EOF.
pub trait DirectIo: Send {
    fn poll_send_to(&mut self, cx: &mut Context<'_>, socket: &TcpStream)
    -> Poll<io::Result<usize>>;

    fn poll_recv_from(
        &mut self,
        cx: &mut Context<'_>,
        socket: &TcpStream,
    ) -> Poll<io::Result<usize>>;

    fn attach_owned(&mut self, _socket: &mut Option<OwnedTcp>) -> Option<Box<dyn Attached>> {
        None
    }
}

/// A connection a stack serves from an attached socket.
pub trait Attached: Send {
    fn moved(&self) -> (u64, u64);
    fn poll_done(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
}

/// Tokio's reactor watching a socket that another reactor owns (Linux/Android).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub struct SocketObserver(tokio::io::unix::AsyncFd<Source>);

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub struct SocketObserver(std::convert::Infallible);

#[cfg(any(target_os = "linux", target_os = "android"))]
struct Source(Arc<dyn std::os::fd::AsRawFd + Send + Sync>);

#[cfg(any(target_os = "linux", target_os = "android"))]
impl std::os::fd::AsRawFd for Source {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.0.as_raw_fd()
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl SocketObserver {
    pub const AVAILABLE: bool = true;

    pub fn register(
        source: Arc<dyn std::os::fd::AsRawFd + Send + Sync>,
        interest: Interest,
    ) -> io::Result<Self> {
        // SAFETY: the source Arc keeps the descriptor open and stable until deregistration.
        unsafe { tokio::io::unix::AsyncFd::register_with_interest(Source(source), interest) }
            .map(Self)
            .map_err(|error| error.into_parts().1)
    }

    pub fn poll_read_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.poll_read_ready(cx).map(|result| result.map(|_| ()))
    }

    pub fn poll_write_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.poll_write_ready(cx).map(|result| result.map(|_| ()))
    }

    pub fn try_io<T>(
        &self,
        interest: Interest,
        operation: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<T> {
        self.0.try_io(interest, |_| operation())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
impl SocketObserver {
    pub const AVAILABLE: bool = false;

    pub fn poll_read_ready(&self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.0 {}
    }

    pub fn poll_write_ready(&self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.0 {}
    }

    pub fn try_io<T>(
        &self,
        _interest: Interest,
        _operation: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<T> {
        match self.0 {}
    }
}

/// Bytes a TCP socket's send buffer can still take.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn send_space(stream: &impl std::os::fd::AsFd) -> Option<usize> {
    use std::os::fd::AsRawFd;
    let capacity = socket2::SockRef::from(stream).send_buffer_size().ok()?;
    let mut queued: libc::c_int = 0;
    // SAFETY: the descriptor is borrowed from a live socket, and `TIOCOUTQ` writes one `c_int`.
    let rc = unsafe { libc::ioctl(stream.as_fd().as_raw_fd(), libc::TIOCOUTQ, &mut queued) };
    (rc == 0).then(|| capacity.saturating_sub(usize::try_from(queued).unwrap_or(0)))
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn send_space<T: ?Sized>(_stream: &T) -> Option<usize> {
    None
}

pub const TRY_SEND_VECTORED: bool = cfg!(target_os = "linux");

#[cfg(target_os = "linux")]
pub fn try_send_vectored(
    stream: &impl std::os::fd::AsFd,
    bufs: &[io::IoSlice<'_>],
) -> io::Result<usize> {
    socket2::SockRef::from(stream)
        .send_vectored_with_flags(bufs, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL)
}

#[cfg(not(target_os = "linux"))]
pub fn try_send_vectored<T: ?Sized>(_stream: &T, _bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) async fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (client, server) = tokio::join!(TcpStream::connect(addr), listener.accept());
    let client = client.unwrap();
    let (server, _) = server.unwrap();
    let _ = client.set_nodelay(true);
    let _ = server.set_nodelay(true);
    (client, server)
}
