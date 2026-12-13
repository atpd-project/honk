//! Socket transport abstraction preventing self-capture routing loops.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpStream, UdpSocket};

/// Combined async stream trait returned by [`TailscaleTransport::connect_tcp`].
pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send + Sync {}

impl<T> AsyncReadWrite for T where T: AsyncRead + AsyncWrite + Unpin + Send + Sync + ?Sized {}

/// Underlying socket factory injected by `honk-core` so all control, DERP, STUN,
/// and WireGuard traffic carries `bypass_mark()` (and future `dial_over` detours).
#[async_trait::async_trait]
pub trait TailscaleTransport: Send + Sync + 'static {
    /// Open a TCP stream to `addr` marked against transparent proxy re-capture.
    async fn connect_tcp(
        &self,
        addr: SocketAddr,
        timeout: Duration,
    ) -> io::Result<Box<dyn AsyncReadWrite>>;

    /// Bind a non-blocking UDP socket (`0.0.0.0:0` or `[::]:0`) with bypass mark.
    async fn bind_udp(&self, ipv6: bool) -> io::Result<Arc<UdpSocket>>;

    /// Resolve a control or DERP host name. `honk-core` overrides this with its marked
    /// bootstrap resolver so lookups never go through unmarked libc NSS.
    async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        Ok(tokio::net::lookup_host((host, port)).await?.collect())
    }
}

/// Direct socket transport setting Linux `SO_MARK` (`bypass_mark`) on every socket.
#[derive(Debug, Clone)]
pub struct MarkedDirectTransport {
    /// Netfilter / eBPF bypass mark (`global.so_mark_from_dae` / `0x100`).
    pub mark: u32,
    /// Optional detour node/group reserved for future `dial_over` proxy chaining.
    pub detour: Option<String>,
}

impl MarkedDirectTransport {
    /// Create a direct transport using `mark` and optional reserved `detour` name.
    pub fn new(mark: u32, detour: Option<String>) -> Self {
        Self { mark, detour }
    }

    fn apply_mark(sock: &Socket, mark: u32) -> io::Result<()> {
        if mark == 0 {
            return Ok(());
        }
        #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
        match sock.set_mark(mark) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                static ONCE: std::sync::Once = std::sync::Once::new();
                ONCE.call_once(|| {
                    tracing::debug!(
                        "SO_MARK denied (unprivileged); continuing without bypass mark"
                    );
                });
            }
            Err(e) => return Err(e),
        }
        #[cfg(not(any(target_os = "android", target_os = "fuchsia", target_os = "linux")))]
        let _ = sock;
        Ok(())
    }
}

#[async_trait::async_trait]
impl TailscaleTransport for MarkedDirectTransport {
    async fn connect_tcp(
        &self,
        addr: SocketAddr,
        timeout: Duration,
    ) -> io::Result<Box<dyn AsyncReadWrite>> {
        let domain = if addr.is_ipv6() {
            Domain::IPV6
        } else {
            Domain::IPV4
        };
        let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        Self::apply_mark(&sock, self.mark)?;
        sock.set_nonblocking(true)?;
        let tcp_sock = tokio::net::TcpSocket::from_std_stream(sock.into());
        let stream: TcpStream = tokio::time::timeout(timeout, tcp_sock.connect(addr))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TCP connect timed out"))??;
        let _ = stream.set_nodelay(true);
        Ok(Box::new(stream))
    }

    async fn bind_udp(&self, ipv6: bool) -> io::Result<Arc<UdpSocket>> {
        let (domain, bind_addr) = if ipv6 {
            (
                Domain::IPV6,
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            )
        } else {
            (
                Domain::IPV4,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            )
        };
        let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        if ipv6 {
            let _ = sock.set_only_v6(true);
        }
        Self::apply_mark(&sock, self.mark)?;
        sock.set_nonblocking(true)?;
        sock.bind(&bind_addr.into())?;
        Ok(Arc::new(UdpSocket::from_std(sock.into())?))
    }
}
