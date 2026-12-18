//! Standalone Linux `IP_TRANSPARENT` TCP + UDP inbound (`type: "tproxy"`).

use std::net::SocketAddr;
use std::sync::Arc;

use honk_config::inbound::TProxyInboundConfig;
use tokio::task::JoinHandle;

use crate::InboundRouter;

#[cfg(target_os = "linux")]
mod platform {
    use std::collections::HashMap;
    use std::io;
    use std::mem::{size_of, zeroed};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
    use std::os::fd::AsRawFd;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use honk_adapter::PacketTransport;
    use honk_config::inbound::TProxyInboundConfig;
    use parking_lot::Mutex;
    use socket2::{Domain, Protocol, Socket, Type};
    use tokio::io::Interest;
    use tokio::net::{TcpListener, UdpSocket};
    use tokio::task::JoinHandle;
    use tracing::{debug, warn};

    use crate::{InboundMeta, InboundRouter, TargetAddr};

    const IP_TRANSPARENT: libc::c_int = 19;
    const IP_RECVORIGDSTADDR: libc::c_int = 20;
    const IP_ORIGDSTADDR: libc::c_int = 20;
    const IPV6_RECVORIGDSTADDR: libc::c_int = 74;
    const IPV6_ORIGDSTADDR: libc::c_int = 74;
    const IPV6_TRANSPARENT: libc::c_int = 75;
    const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
    const MAX_UDP_SESSIONS: usize = 4096;

    pub(super) fn normalize_socket_addr(addr: SocketAddr) -> SocketAddr {
        match addr {
            SocketAddr::V6(v6) => {
                if let Some(v4) = v6.ip().to_ipv4_mapped() {
                    SocketAddr::new(IpAddr::V4(v4), v6.port())
                } else {
                    SocketAddr::V6(v6)
                }
            }
            v4 => v4,
        }
    }

    pub(super) fn is_self_connect(orig_dst: SocketAddr, bound_listen: SocketAddr) -> bool {
        let dst = normalize_socket_addr(orig_dst);
        let listen = normalize_socket_addr(bound_listen);
        if dst.port() != listen.port() {
            return false;
        }
        dst.ip() == listen.ip()
            || (listen.ip().is_unspecified()
                && (dst.ip().is_loopback() || dst.ip().is_unspecified()))
    }

    fn set_int_sockopt(fd: libc::c_int, level: libc::c_int, opt: libc::c_int) -> io::Result<()> {
        let val: libc::c_int = 1;
        // SAFETY: `val` is a valid aligned `c_int` for `setsockopt`.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                level,
                opt,
                (&raw const val).cast::<libc::c_void>(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn bind_transparent_socket(
        listen: SocketAddr,
        ty: Type,
        udp_orig_dst: bool,
    ) -> io::Result<Socket> {
        let domain = if listen.is_ipv6() {
            Domain::IPV6
        } else {
            Domain::IPV4
        };
        let proto = if ty == Type::STREAM {
            Some(Protocol::TCP)
        } else {
            Some(Protocol::UDP)
        };
        let sock = Socket::new(domain, ty, proto)?;
        sock.set_reuse_address(true)?;
        sock.set_nonblocking(true)?;
        let fd = sock.as_raw_fd();
        if listen.is_ipv6() {
            let _ = set_int_sockopt(fd, libc::SOL_IP, IP_TRANSPARENT);
            set_int_sockopt(fd, libc::SOL_IPV6, IPV6_TRANSPARENT)?;
            if udp_orig_dst {
                let _ = set_int_sockopt(fd, libc::SOL_IP, IP_RECVORIGDSTADDR);
                set_int_sockopt(fd, libc::SOL_IPV6, IPV6_RECVORIGDSTADDR)?;
            }
        } else {
            set_int_sockopt(fd, libc::SOL_IP, IP_TRANSPARENT)?;
            if udp_orig_dst {
                set_int_sockopt(fd, libc::SOL_IP, IP_RECVORIGDSTADDR)?;
            }
        }
        sock.bind(&listen.into())?;
        Ok(sock)
    }

    fn decode_sockaddr(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
        match i32::from(storage.ss_family) {
            libc::AF_INET => {
                // SAFETY: `ss_family == AF_INET`; reading aligned/unaligned prefix as `sockaddr_in`.
                let sin: libc::sockaddr_in = unsafe {
                    std::ptr::read_unaligned((storage as *const libc::sockaddr_storage).cast())
                };
                let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                let port = u16::from_be(sin.sin_port);
                Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
            }
            libc::AF_INET6 => {
                // SAFETY: `ss_family == AF_INET6`; reading `sockaddr_in6`.
                let sin6: libc::sockaddr_in6 = unsafe {
                    std::ptr::read_unaligned((storage as *const libc::sockaddr_storage).cast())
                };
                let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                let port = u16::from_be(sin6.sin6_port);
                if let Some(v4) = ip.to_ipv4_mapped() {
                    Some(SocketAddr::V4(SocketAddrV4::new(v4, port)))
                } else {
                    Some(SocketAddr::V6(SocketAddrV6::new(
                        ip,
                        port,
                        sin6.sin6_flowinfo,
                        sin6.sin6_scope_id,
                    )))
                }
            }
            _ => None,
        }
    }

    fn try_recv_with_orig_dst(
        fd: libc::c_int,
        buf: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, SocketAddr)> {
        let mut src_storage: libc::sockaddr_storage = unsafe { zeroed() };
        let mut cbuf = [0u8; 256];
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast::<libc::c_void>(),
            iov_len: buf.len(),
        };
        let mut msg: libc::msghdr = unsafe { zeroed() };
        msg.msg_name = (&raw mut src_storage).cast::<libc::c_void>();
        msg.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr().cast::<libc::c_void>();
        msg.msg_controllen = cbuf.len() as _;

        // SAFETY: `msg` and its pointed buffers stay valid across `recvmsg`.
        let n = unsafe { libc::recvmsg(fd, &raw mut msg, 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let src_addr = decode_sockaddr(&src_storage)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing source addr"))?;

        let mut orig_dst = None;
        // SAFETY: walking validated `msg_control` ancillary data headers produced by `recvmsg`.
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
            while !cmsg.is_null() {
                let hdr = std::ptr::read_unaligned(cmsg);
                let data = libc::CMSG_DATA(cmsg);
                if hdr.cmsg_level == libc::SOL_IP && hdr.cmsg_type == IP_ORIGDSTADDR {
                    let sin = std::ptr::read_unaligned(data.cast::<libc::sockaddr_in>());
                    orig_dst = Some(SocketAddr::V4(SocketAddrV4::new(
                        Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)),
                        u16::from_be(sin.sin_port),
                    )));
                    break;
                }
                if hdr.cmsg_level == libc::SOL_IPV6 && hdr.cmsg_type == IPV6_ORIGDSTADDR {
                    let sin6 = std::ptr::read_unaligned(data.cast::<libc::sockaddr_in6>());
                    orig_dst = Some(SocketAddr::V6(SocketAddrV6::new(
                        Ipv6Addr::from(sin6.sin6_addr.s6_addr),
                        u16::from_be(sin6.sin6_port),
                        sin6.sin6_flowinfo,
                        sin6.sin6_scope_id,
                    )));
                    break;
                }
                cmsg = libc::CMSG_NXTHDR(&raw const msg, cmsg);
            }
        }
        let orig_dst = orig_dst.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "missing IP_ORIGDSTADDR cmsg")
        })?;
        Ok((n as usize, src_addr, orig_dst))
    }

    struct UdpSession {
        transport: Arc<dyn PacketTransport>,
        last_active: Arc<Mutex<Instant>>,
        reply_task: JoinHandle<()>,
    }

    pub(crate) async fn spawn(
        cfg: TProxyInboundConfig,
        listen: SocketAddr,
        router: Arc<dyn InboundRouter>,
    ) -> anyhow::Result<Vec<JoinHandle<()>>> {
        let mut tasks = Vec::new();
        if cfg.allows_tcp() {
            let sock = bind_transparent_socket(listen, Type::STREAM, false)?;
            sock.listen(1024)?;
            let listener = TcpListener::from_std(sock.into())?;
            let bound_listen = listener.local_addr().unwrap_or(listen);
            let router = Arc::clone(&router);
            let name = cfg.tag.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    match listener.accept().await {
                        Ok((stream, src_addr)) => {
                            let _ = stream.set_nodelay(true);
                            let router = Arc::clone(&router);
                            let name = name.clone();
                            tokio::spawn(async move {
                                let Ok(orig_dst) = stream.local_addr() else {
                                    return;
                                };
                                let orig_dst = normalize_socket_addr(orig_dst);
                                if is_self_connect(orig_dst, bound_listen) {
                                    debug!(
                                        inbound = %name,
                                        %src_addr,
                                        %orig_dst,
                                        "ignoring direct non-redirected TCP connection to tproxy listener"
                                    );
                                    return;
                                }
                                let meta = InboundMeta {
                                    inbound_name: name.clone(),
                                    inbound_type: "tproxy",
                                    protocol: "tproxy",
                                    auth_user: None,
                                    src_addr,
                                };
                                match router.open_tcp(&meta, &TargetAddr::Ip(orig_dst)).await {
                                    Ok(upstream) => {
                                        crate::relay_bidirectional(stream, upstream, &name).await;
                                    }
                                    Err(err) => {
                                        debug!(inbound = %name, %orig_dst, error = %err, "tproxy TCP dial failed");
                                    }
                                }
                            });
                        }
                        Err(err) => {
                            warn!(inbound = %name, error = %err, "tproxy TCP accept error");
                        }
                    }
                }
            }));
        }

        if cfg.allows_udp() {
            let sock = bind_transparent_socket(listen, Type::DGRAM, true)?;
            let sock = Arc::new(UdpSocket::from_std(sock.into())?);
            let bound_listen = sock.local_addr().unwrap_or(listen);
            let name = cfg.tag;
            tasks.push(tokio::spawn(async move {
                let sessions: Arc<Mutex<HashMap<(SocketAddr, SocketAddr), UdpSession>>> =
                    Arc::new(Mutex::new(HashMap::new()));
                let mut buf = vec![0u8; 65535];
                loop {
                    let recv_res = sock
                        .async_io(Interest::READABLE, || {
                            try_recv_with_orig_dst(sock.as_raw_fd(), &mut buf)
                        })
                        .await;
                    let (n, src_addr, orig_dst) = match recv_res {
                        Ok(res) => res,
                        Err(err) => {
                            warn!(inbound = %name, error = %err, "tproxy UDP recvmsg error");
                            continue;
                        }
                    };
                    let orig_dst = normalize_socket_addr(orig_dst);
                    if is_self_connect(orig_dst, bound_listen) {
                        debug!(
                            inbound = %name,
                            %src_addr,
                            %orig_dst,
                            "ignoring direct non-redirected UDP packet to tproxy listener"
                        );
                        continue;
                    }
                    let key = (src_addr, orig_dst);
                    let existing = {
                        let mut map = sessions.lock();
                        if map.len() >= MAX_UDP_SESSIONS {
                            let cutoff = Instant::now() - UDP_IDLE_TIMEOUT;
                            map.retain(|_, s| {
                                let alive = *s.last_active.lock() > cutoff;
                                if !alive {
                                    s.reply_task.abort();
                                }
                                alive
                            });
                        }
                        map.get(&key).map(|s| {
                            *s.last_active.lock() = Instant::now();
                            Arc::clone(&s.transport)
                        })
                    };
                    let transport = match existing {
                        Some(t) => t,
                        None => {
                            let meta = InboundMeta {
                                inbound_name: name.clone(),
                                inbound_type: "tproxy",
                                protocol: "tproxy",
                                auth_user: None,
                                src_addr,
                            };
                            let Ok(t) = router.open_udp(&meta, &TargetAddr::Ip(orig_dst)).await
                            else {
                                continue;
                            };
                            let Ok(reply_raw) =
                                bind_transparent_socket(orig_dst, Type::DGRAM, false)
                            else {
                                continue;
                            };
                            let Ok(reply_sock) = UdpSocket::from_std(reply_raw.into()) else {
                                continue;
                            };
                            let last_active = Arc::new(Mutex::new(Instant::now()));
                            let reply_t = Arc::clone(&t);
                            let reply_active = Arc::clone(&last_active);
                            let reply_task = tokio::spawn(async move {
                                let mut rbuf = vec![0u8; 65535];
                                while let Ok((rn, _)) = reply_t.recv_packet(&mut rbuf).await {
                                    *reply_active.lock() = Instant::now();
                                    if reply_sock.send_to(&rbuf[..rn], src_addr).await.is_err() {
                                        break;
                                    }
                                }
                            });
                            sessions.lock().insert(
                                key,
                                UdpSession {
                                    transport: Arc::clone(&t),
                                    last_active,
                                    reply_task,
                                },
                            );
                            t
                        }
                    };
                    let _ = transport.send_packet(&buf[..n]).await;
                }
            }));
        }

        Ok(tasks)
    }
}

#[cfg(not(target_os = "linux"))]
mod platform {
    use std::net::SocketAddr;
    use std::sync::Arc;

    use honk_config::inbound::TProxyInboundConfig;
    use tokio::task::JoinHandle;

    use crate::InboundRouter;

    pub(crate) async fn spawn(
        _cfg: TProxyInboundConfig,
        _listen: SocketAddr,
        _router: Arc<dyn InboundRouter>,
    ) -> anyhow::Result<Vec<JoinHandle<()>>> {
        anyhow::bail!("tproxy inbound is only supported on Linux")
    }
}

pub(crate) async fn spawn(
    cfg: TProxyInboundConfig,
    listen: SocketAddr,
    router: Arc<dyn InboundRouter>,
) -> anyhow::Result<Vec<JoinHandle<()>>> {
    platform::spawn(cfg, listen, router).await
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use super::platform::{is_self_connect, normalize_socket_addr};

    #[test]
    fn tproxy_self_connect_detection() {
        let listen_v4: SocketAddr = "127.0.0.1:7893".parse().unwrap();
        assert!(is_self_connect(
            "127.0.0.1:7893".parse().unwrap(),
            listen_v4
        ));
        let mapped_v4 = SocketAddr::new(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), 7893);
        assert_eq!(normalize_socket_addr(mapped_v4), listen_v4);
        assert!(is_self_connect(mapped_v4, listen_v4));
        assert!(!is_self_connect(
            "127.0.0.1:8080".parse().unwrap(),
            listen_v4
        ));
        assert!(!is_self_connect("1.1.1.1:7893".parse().unwrap(), listen_v4));

        // Unspecified listener rejects loopback/unspecified on the same port,
        // while allowing transparently redirected remote destinations on that port.
        let listen_any: SocketAddr = "[::]:7893".parse().unwrap();
        assert!(is_self_connect("[::1]:7893".parse().unwrap(), listen_any));
        assert!(is_self_connect(mapped_v4, listen_any));
        assert!(is_self_connect(
            "127.0.0.1:7893".parse().unwrap(),
            listen_any
        ));
        assert!(!is_self_connect(
            "93.184.216.34:7893".parse().unwrap(),
            listen_any
        ));
    }
}
