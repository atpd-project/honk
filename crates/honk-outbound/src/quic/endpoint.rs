use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use quinn::{Endpoint, EndpointConfig};

/// Bind a non-blocking UDP socket with `SO_MARK` set so the local eBPF
/// datapath treats QUIC packets to the proxy server as control-plane traffic
/// and does not re-route them (same bypass as `util::udp_marked_bind`; QUIC
/// needs ownership of the raw socket, so it cannot reuse that helper).
///
/// Public so protocol handlers that wrap the socket themselves (Hysteria2's
/// salamander obfuscation) can reuse the same marking logic.
pub fn marked_udp_socket(ipv6: bool) -> io::Result<std::net::UdpSocket> {
    let bind_addr: SocketAddr = if ipv6 {
        "[::]:0".parse().expect("hardcoded IPv6 bind address")
    } else {
        "0.0.0.0:0".parse().expect("hardcoded IPv4 bind address")
    };
    crate::util::marked_udp_socket(bind_addr)
}

/// Create a client-only quinn [`Endpoint`] on a marked UDP socket for the
/// given address family.
///
/// The endpoint advertises `max_udp_payload_size = 1252` instead of quinn's
/// 1472: on PPPoE/tunneled last miles, larger downlink UDP datagrams are
/// silently black-holed (measured on a CN PPPoE line: ≤1260B echoes pass,
/// 1280B all lost), which kills every QUIC handshake whose ServerHello
/// flight exceeds the threshold. 1252 matches quic-go's default; going
/// lower (e.g. the RFC minimum 1200) shrinks the server's flight allowance
/// below its anti-amplification budget (3× the client Initial) and can
/// deadlock handshakes against large certificate chains.
pub fn client_endpoint(ipv6: bool) -> io::Result<Endpoint> {
    client_endpoint_with_mtu(ipv6, 1252)
}

/// [`client_endpoint`] retaining `owner` through socket/poller teardown and Quinn drivers in `tasks`.
///
/// The caller must keep `tasks` alive through endpoint use. `parent` retains the
/// same driver joins if endpoint setup or its closer is cancelled.
pub fn client_endpoint_with_owner_and_tasks<T>(
    ipv6: bool,
    owner: T,
    tasks: &Arc<crate::runtime::TaskOwner>,
    parent: Option<&Arc<crate::runtime::TaskOwner>>,
) -> io::Result<Endpoint>
where
    T: Send + Sync + 'static,
{
    let runtime = OwnedTaskRuntime::new(tasks, parent)?;
    client_endpoint_with_mtu_and_owner(ipv6, 1252, owner, Some(runtime))
}

pub(crate) fn clamp_quic_payload_size(mtu: u16) -> u16 {
    mtu.clamp(1200, 65527)
}

pub(super) fn default_gso_enabled(_max_udp_payload_size: u16) -> bool {
    true
}
pub(crate) const MAX_QUIC_GSO_SEGMENTS: usize = 16;

pub(crate) fn quic_gso_enabled(mtu: u16) -> bool {
    static GSO_OVERRIDE: std::sync::LazyLock<Option<bool>> = std::sync::LazyLock::new(|| {
        std::env::var("HONK_QUIC_GSO")
            .ok()
            .map(|value| value == "1" || value.eq_ignore_ascii_case("true"))
    });
    (*GSO_OVERRIDE).unwrap_or_else(|| default_gso_enabled(clamp_quic_payload_size(mtu)))
}

pub(crate) fn gso_transmit_segments(enabled: bool, kernel_max: usize) -> usize {
    if enabled {
        kernel_max.min(MAX_QUIC_GSO_SEGMENTS)
    } else {
        1
    }
}

/// [`client_endpoint`] with an explicit advertised `max_udp_payload_size`.
///
/// UDP GSO is enabled by default (capped at `MAX_QUIC_GSO_SEGMENTS`, with
/// automatic single-packet fallback when unsupported by the kernel).
/// `HONK_QUIC_GSO=0|1` overrides that policy process-wide.
pub fn client_endpoint_with_mtu(ipv6: bool, max_udp_payload_size: u16) -> io::Result<Endpoint> {
    client_endpoint_with_mtu_and_owner(ipv6, max_udp_payload_size, (), None)
}

/// [`client_endpoint_with_mtu`] scoped to a known peer: loopback peers bind a
/// loopback local socket so `SO_BINDTODEVICE` on the WAN interface is skipped.
pub(crate) fn client_endpoint_for_peer(
    peer: SocketAddr,
    max_udp_payload_size: u16,
) -> io::Result<Endpoint> {
    if peer.ip().to_canonical().is_loopback() {
        let bind_addr: SocketAddr = if peer.is_ipv6() {
            "[::1]:0".parse().expect("hardcoded IPv6 loopback bind")
        } else {
            "127.0.0.1:0".parse().expect("hardcoded IPv4 loopback bind")
        };
        let socket = crate::util::marked_udp_socket(bind_addr)?;
        return client_endpoint_from_socket(socket, max_udp_payload_size, (), None);
    }
    client_endpoint_with_mtu(peer.is_ipv6(), max_udp_payload_size)
}

/// [`client_endpoint_with_mtu`] binding its UDP socket via `dialer`.
pub(crate) fn client_endpoint_with_dialer(
    ipv6: bool,
    max_udp_payload_size: u16,
    dialer: &crate::dialer::OutboundDialer,
) -> io::Result<Endpoint> {
    use crate::dialer::Dialer as _;
    let socket = dialer.bind_udp_std(ipv6)?;
    client_endpoint_from_socket(socket, max_udp_payload_size, (), None)
}

fn client_endpoint_with_mtu_and_owner<T>(
    ipv6: bool,
    max_udp_payload_size: u16,
    owner: T,
    runtime: Option<Arc<dyn quinn::Runtime>>,
) -> io::Result<Endpoint>
where
    T: Send + Sync + 'static,
{
    let socket = marked_udp_socket(ipv6)?;
    client_endpoint_from_socket(socket, max_udp_payload_size, owner, runtime)
}

fn client_endpoint_from_socket<T>(
    socket: std::net::UdpSocket,
    max_udp_payload_size: u16,
    owner: T,
    runtime: Option<Arc<dyn quinn::Runtime>>,
) -> io::Result<Endpoint>
where
    T: Send + Sync + 'static,
{
    let max_udp_payload_size = clamp_quic_payload_size(max_udp_payload_size);
    let runtime = runtime
        .or_else(quinn::default_runtime)
        .ok_or_else(|| io::Error::other("no async runtime available for QUIC"))?;
    let io = tokio::net::UdpSocket::from_std(socket)?;
    let inner = quinn::udp::UdpSocketState::new((&io).into())?;
    let socket = Arc::new(NoGsoUdpSocket::new(
        io,
        inner,
        quic_gso_enabled(max_udp_payload_size),
        usize::from(max_udp_payload_size),
        owner,
    ));
    Endpoint::new_with_abstract_socket(
        endpoint_config_with_mtu(max_udp_payload_size)?,
        None,
        socket,
        runtime,
    )
}

/// Windows runs Hysteria2 endpoints, their connection drivers and the relays
/// of their streams on one dedicated `current_thread` runtime: quinn's
/// per-connection lock and wakeups bouncing across worker threads cost 40-60%
/// of 4-stream throughput there.
#[cfg(windows)]
pub(crate) fn quic_thread() -> &'static tokio::runtime::Handle {
    static HANDLE: std::sync::LazyLock<tokio::runtime::Handle> = std::sync::LazyLock::new(|| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build QUIC runtime");
        let handle = runtime.handle().clone();
        std::thread::Builder::new()
            .name("honk-quic".into())
            .spawn(move || runtime.block_on(std::future::pending::<()>()))
            .expect("spawn QUIC runtime thread");
        handle
    });
    &HANDLE
}

/// Builds an endpoint on [`quic_thread`]: `build` creates its socket there and
/// gets a runtime that keeps quinn's later tasks and timers there too.
#[cfg(windows)]
pub(crate) fn on_quic_thread(
    build: impl FnOnce(Arc<dyn quinn::Runtime>) -> io::Result<Endpoint>,
) -> io::Result<Endpoint> {
    let _enter = quic_thread().enter();
    let runtime = quinn::default_runtime()
        .ok_or_else(|| io::Error::other("no async runtime available for QUIC"))?;
    build(Arc::new(QuicThreadRuntime(runtime)))
}

/// [`client_endpoint_with_mtu`] driven by `runtime`.
#[cfg(windows)]
pub(crate) fn client_endpoint_with_runtime(
    ipv6: bool,
    max_udp_payload_size: u16,
    runtime: Arc<dyn quinn::Runtime>,
) -> io::Result<Endpoint> {
    client_endpoint_with_mtu_and_owner(ipv6, max_udp_payload_size, (), Some(runtime))
}

/// Enters [`quic_thread`] so tasks, timers and sockets quinn creates land on it.
#[cfg(windows)]
#[derive(Debug)]
struct QuicThreadRuntime(Arc<dyn quinn::Runtime>);

#[cfg(windows)]
impl quinn::Runtime for QuicThreadRuntime {
    fn new_timer(&self, deadline: std::time::Instant) -> Pin<Box<dyn quinn::AsyncTimer>> {
        let _enter = quic_thread().enter();
        self.0.new_timer(deadline)
    }

    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        let _enter = quic_thread().enter();
        self.0.spawn(future);
    }

    fn wrap_udp_socket(
        &self,
        socket: std::net::UdpSocket,
    ) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
        let _enter = quic_thread().enter();
        self.0.wrap_udp_socket(socket)
    }

    fn now(&self) -> std::time::Instant {
        self.0.now()
    }
}

#[derive(Debug)]
pub(super) struct OwnedTaskRuntime {
    inner: Arc<dyn quinn::Runtime>,
    tasks: std::sync::Weak<crate::runtime::TaskOwner>,
    parent: Option<std::sync::Weak<crate::runtime::TaskOwner>>,
}

impl OwnedTaskRuntime {
    pub(super) fn new(
        tasks: &Arc<crate::runtime::TaskOwner>,
        parent: Option<&Arc<crate::runtime::TaskOwner>>,
    ) -> io::Result<Arc<Self>> {
        Ok(Arc::new(Self {
            inner: quinn::default_runtime()
                .ok_or_else(|| io::Error::other("no async runtime available for QUIC"))?,
            tasks: Arc::downgrade(tasks),
            parent: parent.map(Arc::downgrade),
        }))
    }
}

impl quinn::Runtime for OwnedTaskRuntime {
    fn new_timer(&self, deadline: std::time::Instant) -> Pin<Box<dyn quinn::AsyncTimer>> {
        self.inner.new_timer(deadline)
    }

    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        let Some(tasks) = self.tasks.upgrade() else {
            return;
        };
        let (start, started) = tokio::sync::oneshot::channel();
        let Ok(task) = crate::runtime::spawn_joinable(Some(&tasks), async move {
            if started.await.is_ok() {
                future.await;
            }
        }) else {
            return;
        };
        if self.parent.as_ref().is_some_and(|parent| {
            parent
                .upgrade()
                .is_none_or(|parent| !parent.retain_joinable(task.clone()))
        }) {
            task.abort();
            return;
        }
        let _ = start.send(());
    }

    fn wrap_udp_socket(
        &self,
        socket: std::net::UdpSocket,
    ) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
        self.inner.wrap_udp_socket(socket)
    }

    fn now(&self) -> std::time::Instant {
        self.inner.now()
    }
}

/// EndpointConfig advertising `max_udp_payload_size` (see `client_endpoint`
/// for why 1252 is the safe default on PMTU-black-holed last miles).
pub(crate) fn endpoint_config_with_mtu(mtu: u16) -> io::Result<EndpointConfig> {
    let mut config = EndpointConfig::default();
    config
        .max_udp_payload_size(clamp_quic_payload_size(mtu))
        .map_err(io::Error::other)?;
    Ok(config)
}

/// GSO policy. UDP GSO is enabled by default (matching quic-go/quinn) with
/// batches capped at 16 segments and kernel fallback when unsupported.
/// Set `HONK_QUIC_GSO=0` on PPPoE uplinks that drop trailing GSO segments;
/// `HONK_QUIC_GSO=0|1` forces either mode.
///
/// This is quinn's own `runtime/tokio.rs` socket with only
/// [`max_transmit_segments`](quinn::AsyncUdpSocket::max_transmit_segments)
/// made policy-driven; ECN, GRO receives, and pktinfo stay unchanged.
struct NoGsoUdpSocket<T> {
    io: tokio::net::UdpSocket,
    inner: quinn::udp::UdpSocketState,
    gso: bool,
    #[cfg(windows)]
    max_udp_payload_size: usize,
    #[cfg(windows)]
    has_pending: std::sync::atomic::AtomicBool,
    #[cfg(windows)]
    pending: parking_lot::Mutex<Option<(Vec<u8>, SocketAddr)>>,
    _owner: T,
}

impl<T> NoGsoUdpSocket<T> {
    fn new(
        io: tokio::net::UdpSocket,
        inner: quinn::udp::UdpSocketState,
        gso: bool,
        max_udp_payload_size: usize,
        owner: T,
    ) -> Self {
        #[cfg(not(windows))]
        let _ = max_udp_payload_size;
        Self {
            io,
            inner,
            gso,
            #[cfg(windows)]
            max_udp_payload_size,
            #[cfg(windows)]
            has_pending: std::sync::atomic::AtomicBool::new(false),
            #[cfg(windows)]
            pending: parking_lot::Mutex::new(None),
            _owner: owner,
        }
    }
}

#[cfg(any(windows, test))]
const WINDOWS_MIN_COALESCE_STRIDE: usize = 256;

/// Coalesce up to `dst.len() / stride` ready UDP datagrams from the same peer
/// into a single `RecvMeta` batch (`meta.stride` = datagram stride).
///
/// On Windows `quinn_udp::BATCH_SIZE == 1` and kernel URO is disabled by
/// default (`quinn#2041`), yet Quinn allocates `bufs[0]` with `64 * MTU`
/// capacity and splits `meta[0]` by `meta[0].stride`. Coalescing ready packets
/// here avoids per-packet `WSARecvMsg` + `cmsg` overhead and lets Quinn's
/// `ConnectionDriver` process a full burst before emitting a single ACK.
#[cfg(any(windows, test))]
fn coalesce_recv_into<F>(
    dst: &mut [u8],
    pending: &mut Option<(Vec<u8>, SocketAddr)>,
    max_udp_payload_size: usize,
    min_coalesce_stride: usize,
    mut try_recv: F,
) -> io::Result<quinn::udp::RecvMeta>
where
    F: FnMut(&mut [u8]) -> io::Result<(usize, SocketAddr)>,
{
    let (mut total, stride, peer) = if let Some((pkt, addr)) = pending.take() {
        let n = pkt.len().min(dst.len());
        dst[..n].copy_from_slice(&pkt[..n]);
        (n, n, addr)
    } else {
        loop {
            match try_recv(dst) {
                Ok((0, _)) => continue,
                Ok((n, addr)) => break (n, n, addr),
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                Err(e) => return Err(e),
            }
        }
    };

    if stride >= min_coalesce_stride {
        let min_tail = max_udp_payload_size.max(stride);
        while dst.len().saturating_sub(total) >= min_tail {
            match try_recv(&mut dst[total..]) {
                Ok((0, _)) => continue,
                Ok((n, addr)) if addr == peer && n == stride => {
                    total += n;
                }
                Ok((n, addr)) if addr == peer && n < stride => {
                    total += n;
                    break;
                }
                Ok((n, addr)) => {
                    *pending = Some((dst[total..total + n].to_vec(), addr));
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                Err(_) => break,
            }
        }
    }

    Ok(quinn::udp::RecvMeta {
        addr: peer,
        len: total,
        stride,
        ecn: None,
        dst_ip: None,
    })
}

impl<T> std::fmt::Debug for NoGsoUdpSocket<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NoGsoUdpSocket")
            .field("io", &self.io)
            .field("inner", &self.inner)
            .field("gso", &self.gso)
            .finish_non_exhaustive()
    }
}

impl<T: Send + Sync + 'static> quinn::AsyncUdpSocket for NoGsoUdpSocket<T> {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(NoGsoUdpPoller { socket: self })
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> io::Result<()> {
        #[cfg(windows)]
        if transmit.segment_size.is_none() && transmit.src_ip.is_none() && transmit.ecn.is_none() {
            return match self.io.try_send_to(transmit.contents, transmit.destination) {
                Ok(_) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(e),
                Err(_) => Ok(()),
            };
        }
        self.io.try_io(tokio::io::Interest::WRITABLE, || {
            self.inner.send((&self.io).into(), transmit)
        })
    }

    fn try_send_with_status(&self, transmit: &quinn::udp::Transmit) -> io::Result<bool> {
        if let Some(stride) = transmit.segment_size
            && (stride == 0
                || transmit.contents.len().div_ceil(stride) > self.max_transmit_segments())
        {
            return Ok(false);
        }
        #[cfg(windows)]
        if transmit.segment_size.is_none() && transmit.src_ip.is_none() && transmit.ecn.is_none() {
            return match self.io.try_send_to(transmit.contents, transmit.destination) {
                Ok(_) => Ok(true),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(e),
                Err(_) => Ok(false),
            };
        }
        self.io.try_io(tokio::io::Interest::WRITABLE, || {
            self.inner.send_with_status((&self.io).into(), transmit)
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        #[cfg(windows)]
        {
            use std::sync::atomic::Ordering;

            if bufs.is_empty() || meta.is_empty() {
                return Poll::Ready(Ok(0));
            }
            loop {
                let mut stashed = if self.has_pending.load(Ordering::Acquire) {
                    let mut guard = self.pending.lock();
                    let taken = guard.take();
                    self.has_pending.store(false, Ordering::Release);
                    taken
                } else {
                    None
                };
                if stashed.is_none() {
                    std::task::ready!(self.io.poll_recv_ready(cx))?;
                }
                let res = coalesce_recv_into(
                    &mut bufs[0],
                    &mut stashed,
                    self.max_udp_payload_size,
                    WINDOWS_MIN_COALESCE_STRIDE,
                    |buf| self.io.try_recv_from(buf),
                );
                if let Some(rem) = stashed {
                    let mut guard = self.pending.lock();
                    *guard = Some(rem);
                    self.has_pending.store(true, Ordering::Release);
                }
                match res {
                    Ok(m) => {
                        meta[0] = m;
                        return Poll::Ready(Ok(1));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }
        }
        #[cfg(not(windows))]
        loop {
            std::task::ready!(self.io.poll_recv_ready(cx))?;
            match self.io.try_io(tokio::io::Interest::READABLE, || {
                self.inner.recv((&self.io).into(), bufs, meta)
            }) {
                Ok(res) => return Poll::Ready(Ok(res)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }

    fn max_transmit_segments(&self) -> usize {
        gso_transmit_segments(self.gso, self.inner.max_gso_segments())
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.gro_segments()
    }
}

struct NoGsoUdpPoller<T> {
    socket: Arc<NoGsoUdpSocket<T>>,
}

impl<T> std::fmt::Debug for NoGsoUdpPoller<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NoGsoUdpPoller")
            .field("socket", &self.socket)
            .finish()
    }
}

impl<T: Send + Sync + 'static> quinn::UdpPoller for NoGsoUdpPoller<T> {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.socket.io.poll_send_ready(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quinn::AsyncUdpSocket;
    use tokio::sync::{OwnedSemaphorePermit, Semaphore};

    struct SocketOwner {
        local_addr: SocketAddr,
        _permit: OwnedSemaphorePermit,
    }

    impl Drop for SocketOwner {
        fn drop(&mut self) {
            let _socket = std::net::UdpSocket::bind(self.local_addr)
                .expect("UDP socket must close before its credit is released");
        }
    }

    #[tokio::test]
    async fn poller_retains_owner_until_socket_teardown() {
        let io = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_addr = io.local_addr().unwrap();
        let inner = quinn::udp::UdpSocketState::new((&io).into()).unwrap();
        let capacity = Arc::new(Semaphore::new(1));
        let socket = Arc::new(NoGsoUdpSocket::new(
            io,
            inner,
            false,
            1252,
            SocketOwner {
                local_addr,
                _permit: capacity.clone().acquire_owned().await.unwrap(),
            },
        ));
        let mut poller = socket.clone().create_io_poller();
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx))
            .await
            .unwrap();
        socket
            .try_send(&quinn::udp::Transmit {
                destination: peer.local_addr().unwrap(),
                ecn: None,
                contents: b"owned",
                segment_size: None,
                src_ip: None,
            })
            .unwrap();
        let mut received = [0; 5];
        let (len, source) = peer.recv_from(&mut received).await.unwrap();
        assert_eq!(&received[..len], b"owned");
        assert_eq!(source, local_addr);

        drop(socket);
        assert_eq!(capacity.available_permits(), 0);
        assert_eq!(
            std::net::UdpSocket::bind(local_addr).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
        std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx))
            .await
            .unwrap();
        drop(poller);
        assert_eq!(capacity.available_permits(), 1);
    }

    #[tokio::test]
    async fn quic_status_respects_honk_socket_boundaries() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            for gso in [false, true] {
                let io = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let inner = quinn::udp::UdpSocketState::new((&io).into()).unwrap();
                let socket = NoGsoUdpSocket::new(io, inner, gso, 1252, ());
                let source = socket.local_addr().unwrap();
                let cap = socket.max_transmit_segments();
                let destination = peer.local_addr().unwrap();
                socket.io.writable().await.unwrap();
                let submit = |contents: &[u8], segment_size| {
                    socket
                        .try_send_with_status(&quinn::udp::Transmit {
                            destination,
                            ecn: None,
                            contents,
                            segment_size,
                            src_ip: None,
                        })
                        .unwrap()
                };
                assert!(!submit(b"invalid", Some(0)));
                assert!(!submit(&vec![0xee; cap * 64 + 1], Some(64)));
                #[cfg(target_os = "linux")]
                assert!(
                    !submit(&vec![0; 65536], None),
                    "tolerated EMSGSIZE is not submission"
                );
                let payload: Vec<_> = (0..cap * 64 - 1).map(|i| i as u8).collect();
                for (bytes, stride) in [
                    (b"plain".as_slice(), None),
                    (b"equal", Some(5)),
                    (b"short", Some(9)),
                    (&payload, Some(64)),
                ] {
                    assert!(submit(bytes, stride));
                    for expected in bytes.chunks(stride.unwrap_or(bytes.len())) {
                        let mut buf = [0; 128];
                        let (n, from) = peer.recv_from(&mut buf).await.unwrap();
                        assert_eq!(from, source);
                        assert_eq!(&buf[..n], expected);
                    }
                }
            }
        })
        .await
        .expect("native UDP submission or receipt timed out");
    }

    #[test]
    fn windows_coalesce_recv_batches_equal_and_short_tail_and_stashes_mismatch() {
        let peer_a: SocketAddr = "127.0.0.1:40001".parse().unwrap();
        let peer_b: SocketAddr = "127.0.0.1:40002".parse().unwrap();
        let mut queue: std::collections::VecDeque<io::Result<(Vec<u8>, SocketAddr)>> = [
            Ok((vec![0x11; 300], peer_a)),
            Ok((vec![0x22; 300], peer_a)),
            Ok((vec![0x33; 120], peer_a)),
            Ok((vec![0x44; 300], peer_a)),
            Ok((vec![0x55; 300], peer_b)),
            Ok((vec![0x66; 400], peer_b)),
        ]
        .into_iter()
        .collect();
        let mut recv = |buf: &mut [u8]| match queue.pop_front() {
            Some(Ok((pkt, addr))) => {
                assert!(buf.len() >= pkt.len(), "tail guard must prevent truncation");
                buf[..pkt.len()].copy_from_slice(&pkt);
                Ok((pkt.len(), addr))
            }
            Some(Err(e)) => Err(e),
            None => Err(io::Error::from(io::ErrorKind::WouldBlock)),
        };

        let mut buf = vec![0u8; 4096];
        let mut pending = None;

        // Batch 1: two 300B packets + shorter 120B tail from peer_a.
        let m1 = coalesce_recv_into(
            &mut buf,
            &mut pending,
            1452,
            WINDOWS_MIN_COALESCE_STRIDE,
            &mut recv,
        )
        .unwrap();
        assert_eq!(m1.addr, peer_a);
        assert_eq!(m1.stride, 300);
        assert_eq!(m1.len, 720);
        assert_eq!(&buf[..300], &[0x11; 300]);
        assert_eq!(&buf[300..600], &[0x22; 300]);
        assert_eq!(&buf[600..720], &[0x33; 120]);
        assert!(pending.is_none());

        // Batch 2: 300B from peer_a, then peer_b packet is stashed.
        let m2 = coalesce_recv_into(
            &mut buf,
            &mut pending,
            1452,
            WINDOWS_MIN_COALESCE_STRIDE,
            &mut recv,
        )
        .unwrap();
        assert_eq!(m2.addr, peer_a);
        assert_eq!(m2.stride, 300);
        assert_eq!(m2.len, 300);
        assert_eq!(&buf[..300], &[0x44; 300]);
        assert!(pending.is_some());

        // Batch 3: stashed 300B from peer_b, then larger 400B from peer_b is stashed.
        let m3 = coalesce_recv_into(
            &mut buf,
            &mut pending,
            1452,
            WINDOWS_MIN_COALESCE_STRIDE,
            &mut recv,
        )
        .unwrap();
        assert_eq!(m3.addr, peer_b);
        assert_eq!(m3.stride, 300);
        assert_eq!(m3.len, 300);
        assert_eq!(&buf[..300], &[0x55; 300]);
        assert!(pending.is_some());

        // Batch 4: stashed 400B from peer_b, followed by WouldBlock.
        let m4 = coalesce_recv_into(
            &mut buf,
            &mut pending,
            1452,
            WINDOWS_MIN_COALESCE_STRIDE,
            &mut recv,
        )
        .unwrap();
        assert_eq!(m4.addr, peer_b);
        assert_eq!(m4.stride, 400);
        assert_eq!(m4.len, 400);
        assert_eq!(&buf[..400], &[0x66; 400]);
        assert!(pending.is_none());
    }
}
