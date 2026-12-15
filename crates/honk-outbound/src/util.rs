//! Low-level outbound networking helpers.

use std::io;
#[cfg(any(target_os = "linux", target_os = "android", test))]
use std::net::IpAddr;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::OnceLock;
use std::time::Duration;
use tokio::net::TcpStream;

/// Low-level socket options shared between [`crate::dialer::OutboundDialer`] and `util`.
#[derive(Clone, Debug, Default)]
pub(crate) struct SocketDialOptions {
    pub(crate) mark: Option<u32>,
    pub(crate) bind_interface: Option<String>,
    pub(crate) bind_addr_v4: Option<Ipv4Addr>,
    pub(crate) bind_addr_v6: Option<Ipv6Addr>,
    pub(crate) tcp_fast_open: bool,
    pub(crate) tcp_multi_path: bool,
    pub(crate) udp_fragment: Option<bool>,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod socket_registration;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use socket_registration::{
    SocketRegistrar, SocketRegistrationGuard, install_socket_registrar, register_socket,
};

const EINPROGRESS: i32 = libc::EINPROGRESS;

/// A failed TCP connect to the proxy endpoint, before any proxy handshake.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct ProxyConnectFailure(#[source] io::Error);

static BYPASS_MARK: OnceLock<u32> = OnceLock::new();

/// Process-wide mark for originated sockets; initialize before startup network I/O.
pub fn init_bypass_mark(mark: u32) -> io::Result<()> {
    if *BYPASS_MARK.get_or_init(|| mark) != mark {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "socket bypass mark is already initialized to a different value",
        ));
    }
    Ok(())
}

/// Effective process mark, retaining the legacy default for standalone users.
pub fn bypass_mark() -> u32 {
    BYPASS_MARK
        .get()
        .copied()
        .unwrap_or(honk_ebpf_common::DAE_BYPASS_MARK)
}

/// Interface honk's own bypass-marked sockets bind to (`SO_BINDTODEVICE`).
/// On Android, netd's VPN uid-range rules capture root sockets and fwmarkd
/// rewrites their mark on connect; only an `oif`-bound socket reaches the
/// per-network rule above them. None leaves sockets unbound.
static WAN_DEVICE: parking_lot::RwLock<Option<String>> = parking_lot::RwLock::new(None);

/// Set or clear the interface for [`set_mark_best_effort`] sockets. Only
/// honk-core's Android startup and interface watcher call this.
pub fn set_wan_device(name: Option<&str>) {
    let mut device = WAN_DEVICE.write();
    if device.as_deref() != name {
        tracing::info!(device = ?name, "outbound sockets bind to the WAN interface");
        *device = name.map(str::to_owned);
    }
}

/// The device for a socket marked `mark` whose peer (or local bind) address
/// is `peer`: only honk's own bypass identity binds, and loopback never does.
/// A `direct(mark: ...)` socket keeps its policy-route lookup.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn wan_device_for(device: Option<&str>, mark: u32, peer: Option<IpAddr>) -> Option<&str> {
    if mark != bypass_mark() || peer.is_some_and(|ip| ip.to_canonical().is_loopback()) {
        return None;
    }
    device
}

/// Set `SO_MARK` best-effort, then bind to the WAN device (see
/// [`set_wan_device`]). In production honk runs as root (eBPF load requires
/// it) so both apply; unprivileged environments (CI, local tests) get EPERM,
/// where we log once and continue unmarked — the bypass is irrelevant there
/// because no eBPF datapath is loaded. Non-EPERM errors are real failures and
/// propagate, including a bind to a device that has just disappeared.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn set_mark_best_effort(
    socket: &socket2::Socket,
    mark: u32,
    peer: Option<IpAddr>,
) -> io::Result<()> {
    register_socket(socket)?;
    set_mark_result_best_effort(socket.set_mark(mark))?;
    let device = WAN_DEVICE.read();
    match wan_device_for(device.as_deref(), mark, peer) {
        Some(device) => set_mark_result_best_effort(socket.bind_device(Some(device.as_bytes()))),
        None => Ok(()),
    }
}

/// Apply the best-effort `SO_MARK` error contract to an already attempted
/// mark operation. This is also the deterministic injection seam for callers.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn set_mark_result_best_effort(result: io::Result<()>) -> io::Result<()> {
    match result {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            static ONCE: std::sync::Once = std::sync::Once::new();
            ONCE.call_once(|| {
                tracing::debug!("SO_MARK denied (unprivileged); continuing without bypass mark");
            });
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// Apply TCP keepalive tuning (idle 15s, interval 10s, 3 probes) via
/// socket2's safe API — no raw setsockopt. The first probe must fire well
/// inside a server's idle-kill window (AnyTLS servers drop idle sessions
/// around 30s): with a 60s first probe, warm mux sessions silently became
/// corpses that only a real flow would discover (mihomo #1891).
#[cfg(any(target_os = "linux", target_os = "android"))]
fn apply_tcp_keepalive(socket: &socket2::Socket) -> io::Result<()> {
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(15))
        .with_interval(Duration::from_secs(10))
        .with_retries(3);
    socket.set_tcp_keepalive(&keepalive)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn apply_sockopt_int(
    fd: std::os::fd::BorrowedFd<'_>,
    level: libc::c_int,
    name: libc::c_int,
    val: libc::c_int,
    ignore_unsupported: bool,
) -> io::Result<()> {
    use std::os::fd::AsRawFd as _;
    // Safety: `val` is a stack-local `c_int` whose address and size are valid for `setsockopt`.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            level,
            name,
            (&val as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if ignore_unsupported
        && matches!(
            err.raw_os_error(),
            Some(libc::ENOPROTOOPT | libc::EOPNOTSUPP)
        )
    {
        return Ok(());
    }
    Err(err)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn bind_socket_interface(
    socket: &socket2::Socket,
    opts: &SocketDialOptions,
    mark: Option<u32>,
    peer: Option<IpAddr>,
) -> io::Result<()> {
    if let Some(iface) = opts.bind_interface.as_deref() {
        if !peer.is_some_and(|ip| ip.to_canonical().is_loopback()) {
            return socket.bind_device(Some(iface.as_bytes()));
        }
        return Ok(());
    }
    if let Some(mark) = mark {
        let device = WAN_DEVICE.read();
        if let Some(device) = wan_device_for(device.as_deref(), mark, peer) {
            return set_mark_result_best_effort(socket.bind_device(Some(device.as_bytes())));
        }
    }
    Ok(())
}

/// Create a nonblocking TCP socket for `addr`, applying mark, interface/source
/// bind, TFO, and optional MPTCP from `opts`.
fn new_tcp_socket_with_options(
    addr: &SocketAddr,
    opts: &SocketDialOptions,
) -> io::Result<socket2::Socket> {
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = if opts.tcp_multi_path {
        #[cfg(target_os = "linux")]
        {
            const IPPROTO_MPTCP: libc::c_int = 262;
            match socket2::Socket::new(
                domain,
                socket2::Type::STREAM,
                Some(socket2::Protocol::from(IPPROTO_MPTCP)),
            ) {
                Ok(s) => s,
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT | libc::EINVAL)
                    ) =>
                {
                    socket2::Socket::new(domain, socket2::Type::STREAM, None)?
                }
                Err(e) => return Err(e),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            socket2::Socket::new(domain, socket2::Type::STREAM, None)?
        }
    } else {
        socket2::Socket::new(domain, socket2::Type::STREAM, None)?
    };
    socket.set_nonblocking(true)?;
    socket.set_tcp_nodelay(true)?;
    socket.set_keepalive(true)?;
    #[cfg(target_os = "windows")]
    let _ = socket.set_recv_buffer_size(512 * 1024);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsFd as _;
        if let Some(mark) = opts.mark {
            register_socket(&socket)?;
            set_mark_result_best_effort(socket.set_mark(mark))?;
        } else {
            register_socket(&socket)?;
        }
        bind_socket_interface(&socket, opts, opts.mark, Some(addr.ip()))?;
        if opts.tcp_fast_open {
            const TCP_FASTOPEN_CONNECT: libc::c_int = 30;
            apply_sockopt_int(
                socket.as_fd(),
                libc::IPPROTO_TCP,
                TCP_FASTOPEN_CONNECT,
                1,
                true,
            )?;
        }
        apply_tcp_keepalive(&socket)?;
    }
    match addr {
        SocketAddr::V4(_) => {
            if let Some(local_ip) = opts.bind_addr_v4 {
                socket.bind(&SocketAddr::new(IpAddr::V4(local_ip), 0).into())?;
            }
        }
        SocketAddr::V6(_) => {
            if let Some(local_ip) = opts.bind_addr_v6 {
                socket.bind(&SocketAddr::new(IpAddr::V6(local_ip), 0).into())?;
            }
        }
    }
    Ok(socket)
}

/// Create a TCP stream to `addr`, optionally setting `SO_MARK` before the
/// handshake so the local eBPF datapath treats it as control-plane traffic
/// and does not re-route it.
pub async fn connect_marked_addr(
    addr: SocketAddr,
    mark: Option<u32>,
    connect_timeout: Duration,
) -> io::Result<TcpStream> {
    let opts = SocketDialOptions {
        mark,
        ..Default::default()
    };
    connect_addr_with_options(addr, &opts, connect_timeout, false).await
}

pub(crate) async fn connect_addr_with_options(
    addr: SocketAddr,
    opts: &SocketDialOptions,
    connect_timeout: Duration,
    proxy: bool,
) -> io::Result<TcpStream> {
    use crate::runtime::flow_observation::{
        ResolutionLocation, TransportAttempt, TransportError, TransportStatus,
    };
    let mut attempt = TransportAttempt::start(Some(addr), ResolutionLocation::Unknown);
    let result = connect_addr_inner(addr, opts, connect_timeout, proxy).await;
    if let Some(attempt) = &mut attempt {
        attempt.finish(
            if result.is_ok() {
                TransportStatus::Succeeded
            } else {
                TransportStatus::Failed
            },
            result.as_ref().err().map(|error| match error.kind() {
                io::ErrorKind::TimedOut => TransportError::Timeout,
                io::ErrorKind::ConnectionRefused => TransportError::ConnectionRefused,
                _ => TransportError::ConnectFailed,
            }),
        );
    }
    result
}

async fn connect_addr_inner(
    addr: SocketAddr,
    opts: &SocketDialOptions,
    connect_timeout: Duration,
    proxy: bool,
) -> io::Result<TcpStream> {
    let socket = new_tcp_socket_with_options(&addr, opts)?;
    let connect_error = |error: io::Error| {
        if proxy
            && matches!(
                error.kind(),
                io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::TimedOut
                    | io::ErrorKind::HostUnreachable
                    | io::ErrorKind::NetworkUnreachable
            )
        {
            io::Error::new(error.kind(), ProxyConnectFailure(error))
        } else {
            error
        }
    };
    match socket.connect(&addr.into()) {
        Ok(()) => {
            let std_stream: std::net::TcpStream = socket.into();
            TcpStream::from_std(std_stream)
        }
        Err(e)
            if e.kind() == io::ErrorKind::WouldBlock || e.raw_os_error() == Some(EINPROGRESS) =>
        {
            let std_stream: std::net::TcpStream = socket.into();
            let stream = TcpStream::from_std(std_stream)?;
            tokio::time::timeout(connect_timeout, stream.writable())
                .await
                .map_err(|_| {
                    connect_error(io::Error::new(io::ErrorKind::TimedOut, "connect timeout"))
                })??;
            if let Some(e) = stream.take_error()? {
                return Err(connect_error(e));
            }
            Ok(stream)
        }
        Err(e) => Err(connect_error(e)),
    }
}

/// Resolve `addr` (`host:port`) and connect to the first available address
/// with the given optional `SO_MARK`.
pub async fn connect_marked(
    addr: &str,
    mark: Option<u32>,
    connect_timeout: Duration,
) -> io::Result<TcpStream> {
    let opts = SocketDialOptions {
        mark,
        ..Default::default()
    };
    connect_with_options(addr, &opts, connect_timeout, false).await
}

pub(crate) async fn connect_with_options(
    addr: &str,
    opts: &SocketDialOptions,
    connect_timeout: Duration,
    proxy: bool,
) -> io::Result<TcpStream> {
    // Server hostnames are resolved through the bootstrap resolver when one
    // is configured, so proxy-server DNS does not depend on the regular
    // (potentially self-intercepted) DNS path — see `bootstrap` module docs.
    let (host, port) = addr
        .rsplit_once(':')
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "expected host:port"))?;
    let port: u16 = port
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad port"))?;
    let resolution = crate::bootstrap::resolve(host);
    // Lookup observation enlarges the resolver future embedded by every dial
    // wrapper above this one; inert builds keep their unboxed resolver.
    #[cfg(feature = "flow-observation")]
    let resolution = Box::pin(resolution);
    let (resolution, selection) =
        crate::runtime::flow_observation::observe_resolution(resolution).await;
    let addrs: Vec<_> = resolution?
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect();
    // Address fallback stays inside one authoritative node; policy selection
    // and its dial-admission accounting remain unchanged.
    crate::address_race::race_resolved_addrs(&addrs, |addr| {
        let selection = &selection;
        async move {
            if let Some(selection) = selection {
                selection.selected_ip(addr.ip());
            }
            connect_addr_with_options(addr, opts, connect_timeout, proxy).await
        }
    })
    .await
    .unwrap_or_else(|| {
        Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no address",
        ))
    })
}

pub(crate) async fn connect_addrs_with_options(
    addrs: &[SocketAddr],
    opts: &SocketDialOptions,
    connect_timeout: Duration,
    proxy: bool,
) -> io::Result<TcpStream> {
    crate::address_race::race_resolved_addrs(addrs, |addr| {
        connect_addr_with_options(addr, opts, connect_timeout, proxy)
    })
    .await
    .unwrap_or_else(|| {
        Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no address",
        ))
    })
}

/// Connect to the first of the already-resolved `addrs` that accepts, racing
/// them the way [`connect_marked`] does.
pub async fn connect_marked_resolved(
    addrs: &[SocketAddr],
    mark: Option<u32>,
    connect_timeout: Duration,
) -> io::Result<TcpStream> {
    let opts = SocketDialOptions {
        mark,
        ..Default::default()
    };
    connect_addrs_with_options(addrs, &opts, connect_timeout, false).await
}

/// Connect to a proxy server from the control plane, bypassing eBPF re-routing.
pub async fn connect_outbound(addr: &str, connect_timeout: Duration) -> io::Result<TcpStream> {
    connect_marked(addr, Some(bypass_mark()), connect_timeout).await
}

/// Connect to a fresh proxy endpoint with socket failure provenance.
pub(crate) async fn connect_proxy(addr: &str, connect_timeout: Duration) -> io::Result<TcpStream> {
    let opts = SocketDialOptions {
        mark: Some(bypass_mark()),
        ..Default::default()
    };
    connect_with_options(addr, &opts, connect_timeout, true).await
}

/// Connect to an already-resolved proxy endpoint with socket failure provenance.
pub(crate) async fn connect_proxy_addr(
    addr: SocketAddr,
    connect_timeout: Duration,
) -> io::Result<TcpStream> {
    let opts = SocketDialOptions {
        mark: Some(bypass_mark()),
        ..Default::default()
    };
    connect_addr_with_options(addr, &opts, connect_timeout, true).await
}

/// Bind a UDP socket with `SO_MARK` set so the local eBPF datapath treats it
/// as control-plane traffic and does not re-route it (Go dae `SoMarkFromDae`
/// parity).  Use for every UDP socket the control plane originates — proxy
/// relay sockets, direct UDP, DNS upstream — otherwise `wan_egress` would
/// classify and redirect the packets back into daens, creating a loop.
/// Single bypass-mark implementation shared with `quic::marked_udp_socket`.
pub fn marked_udp_socket(bind_addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    marked_udp_socket_with_mark(bind_addr, bypass_mark())
}

pub(crate) fn marked_udp_socket_with_mark(
    bind_addr: SocketAddr,
    mark: u32,
) -> io::Result<std::net::UdpSocket> {
    let opts = SocketDialOptions {
        mark: Some(mark),
        ..Default::default()
    };
    marked_udp_socket_with_options(bind_addr, &opts)
}

pub(crate) fn marked_udp_socket_with_options(
    bind_addr: SocketAddr,
    opts: &SocketDialOptions,
) -> io::Result<std::net::UdpSocket> {
    let effective_bind = match bind_addr {
        SocketAddr::V4(v4) if v4.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V4(opts.bind_addr_v4.unwrap_or(*v4.ip())), v4.port())
        }
        SocketAddr::V6(v6) if v6.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V6(opts.bind_addr_v6.unwrap_or(*v6.ip())), v6.port())
        }
        other => other,
    };
    let domain = if effective_bind.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::DGRAM, None)?;
    socket.set_nonblocking(true)?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsFd as _;
        if let Some(mark) = opts.mark {
            register_socket(&socket)?;
            set_mark_result_best_effort(socket.set_mark(mark))?;
        } else {
            register_socket(&socket)?;
        }
        bind_socket_interface(&socket, opts, opts.mark, Some(effective_bind.ip()))?;
        if let Some(fragment) = opts.udp_fragment {
            if effective_bind.is_ipv4() {
                let val = if fragment {
                    libc::IP_PMTUDISC_DONT
                } else {
                    libc::IP_PMTUDISC_DO
                };
                apply_sockopt_int(
                    socket.as_fd(),
                    libc::IPPROTO_IP,
                    libc::IP_MTU_DISCOVER,
                    val,
                    true,
                )?;
            } else {
                let val = if fragment {
                    libc::IPV6_PMTUDISC_DONT
                } else {
                    libc::IPV6_PMTUDISC_DO
                };
                apply_sockopt_int(
                    socket.as_fd(),
                    libc::IPPROTO_IPV6,
                    libc::IPV6_MTU_DISCOVER,
                    val,
                    true,
                )?;
            }
        }
    }
    // QUIC throughput is buffer-bound: the default 208 KiB rmem caps a
    // ~1ms-RTT path at ~2 Gbps (quic-go sets ~7 MiB and lands dae at ~3
    // Gbps). Request 8 MiB; the kernel clamps to 2×rmem_max, and honk-core
    // raises rmem_max/wmem_max at startup when auto-config is enabled.
    // Best-effort: sockets that don't need it (DNS queries) waste nothing
    // because buffers grow on demand.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        const QUIC_SOCK_BUF: usize = 8 << 20;
        let _ = socket.set_recv_buffer_size(QUIC_SOCK_BUF);
        let _ = socket.set_send_buffer_size(QUIC_SOCK_BUF);
    }
    socket.bind(&effective_bind.into())?;
    Ok(socket.into())
}

/// [`marked_udp_socket`] as a tokio socket.
pub async fn udp_marked_bind(bind_addr: SocketAddr) -> io::Result<tokio::net::UdpSocket> {
    tokio::net::UdpSocket::from_std(marked_udp_socket(bind_addr)?)
}

#[cfg(test)]
mod wan_device_tests {
    use super::*;

    #[test]
    fn only_bypass_marked_sockets_off_loopback_bind_the_wan_device() {
        let mark = bypass_mark();
        let peer = |ip: &str| Some(ip.parse::<IpAddr>().unwrap());
        assert_eq!(
            wan_device_for(Some("wlan0"), mark, peer("1.1.1.1")),
            Some("wlan0")
        );
        assert_eq!(
            wan_device_for(Some("wlan0"), mark, peer("0.0.0.0")),
            Some("wlan0")
        );
        assert_eq!(wan_device_for(Some("wlan0"), mark, None), Some("wlan0"));
        for loopback in ["127.0.0.1", "127.0.0.53", "::1", "::ffff:127.0.0.1"] {
            assert_eq!(wan_device_for(Some("wlan0"), mark, peer(loopback)), None);
        }
        // A `direct(mark: ...)` socket keeps its policy-route lookup.
        assert_eq!(
            wan_device_for(Some("wlan0"), mark ^ 0x200, peer("1.1.1.1")),
            None
        );
        assert_eq!(wan_device_for(None, mark, peer("1.1.1.1")), None);
    }
}
