//! Linux `SO_ORIGINAL_DST` transparent TCP inbound (`type: "redirect"`).

use std::net::SocketAddr;
use std::sync::Arc;

use honk_config::inbound::RedirectInboundConfig;
use tokio::task::JoinHandle;

use crate::InboundRouter;

#[cfg(target_os = "linux")]
mod platform {
    use std::io;
    use std::mem::size_of;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
    use std::os::fd::AsRawFd;
    use std::sync::Arc;

    use honk_config::inbound::RedirectInboundConfig;
    use tokio::net::TcpStream;
    use tokio::task::JoinHandle;
    use tracing::{debug, warn};

    use crate::{InboundMeta, InboundRouter, TargetAddr};

    const IP6T_SO_ORIGINAL_DST: libc::c_int = 80;

    pub(crate) fn original_dst(stream: &TcpStream) -> io::Result<SocketAddr> {
        let fd = stream.as_raw_fd();
        let is_v6 = stream.local_addr()?.is_ipv6();
        if is_v6 && let Some(addr) = query_v6_original_dst(fd) {
            return Ok(match addr {
                SocketAddr::V6(v6) => {
                    if let Some(v4) = v6.ip().to_ipv4_mapped() {
                        SocketAddr::V4(SocketAddrV4::new(v4, v6.port()))
                    } else {
                        SocketAddr::V6(v6)
                    }
                }
                other => other,
            });
        }
        query_v4_original_dst(fd)
    }

    pub(super) fn query_v4_original_dst(fd: libc::c_int) -> io::Result<SocketAddr> {
        let mut storage: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let mut len = size_of::<libc::sockaddr_in>() as libc::socklen_t;
        // SAFETY: `storage` is properly sized for `sockaddr_in` and `len` matches.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_IP,
                libc::SO_ORIGINAL_DST,
                (&raw mut storage).cast::<libc::c_void>(),
                &raw mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        let port = u16::from_be(storage.sin_port);
        let ip = Ipv4Addr::from(u32::from_be(storage.sin_addr.s_addr));
        Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)))
    }

    fn query_v6_original_dst(fd: libc::c_int) -> Option<SocketAddr> {
        let mut storage: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        let mut len = size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        // SAFETY: `storage` is properly sized for `sockaddr_in6` and `len` matches.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_IPV6,
                IP6T_SO_ORIGINAL_DST,
                (&raw mut storage).cast::<libc::c_void>(),
                &raw mut len,
            )
        };
        if rc != 0 {
            return None;
        }
        let port = u16::from_be(storage.sin6_port);
        let ip = Ipv6Addr::from(storage.sin6_addr.s6_addr);
        Some(SocketAddr::V6(SocketAddrV6::new(
            ip,
            port,
            storage.sin6_flowinfo,
            storage.sin6_scope_id,
        )))
    }

    pub(crate) async fn spawn(
        cfg: RedirectInboundConfig,
        listen: SocketAddr,
        router: Arc<dyn InboundRouter>,
    ) -> anyhow::Result<JoinHandle<()>> {
        let listener = crate::bind_tcp_listener(listen).await?;
        let name = cfg.tag;
        Ok(tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, src_addr)) => {
                        let _ = stream.set_nodelay(true);
                        let router = Arc::clone(&router);
                        let name = name.clone();
                        tokio::spawn(async move {
                            let orig_dst = match original_dst(&stream) {
                                Ok(dst) if stream.local_addr().ok() != Some(dst) => dst,
                                Ok(dst) => {
                                    debug!(
                                        inbound = %name,
                                        %src_addr,
                                        %dst,
                                        "ignoring direct non-redirected connection to listener"
                                    );
                                    return;
                                }
                                Err(err) => {
                                    debug!(inbound = %name, %src_addr, error = %err, "redirect SO_ORIGINAL_DST lookup failed");
                                    return;
                                }
                            };
                            let meta = InboundMeta {
                                inbound_name: name.clone(),
                                inbound_type: "redirect",
                                protocol: "redirect",
                                auth_user: None,
                                src_addr,
                            };
                            match router.open_tcp(&meta, &TargetAddr::Ip(orig_dst)).await {
                                Ok(upstream) => {
                                    crate::relay_bidirectional(stream, upstream, &name).await;
                                }
                                Err(err) => {
                                    debug!(inbound = %name, %orig_dst, error = %err, "redirect TCP dial failed");
                                }
                            }
                        });
                    }
                    Err(err) => {
                        warn!(inbound = %name, error = %err, "redirect TCP accept error");
                    }
                }
            }
        }))
    }
}

#[cfg(not(target_os = "linux"))]
mod platform {
    use std::net::SocketAddr;
    use std::sync::Arc;

    use honk_config::inbound::RedirectInboundConfig;
    use tokio::task::JoinHandle;

    use crate::InboundRouter;

    pub(crate) async fn spawn(
        _cfg: RedirectInboundConfig,
        _listen: SocketAddr,
        _router: Arc<dyn InboundRouter>,
    ) -> anyhow::Result<JoinHandle<()>> {
        anyhow::bail!("redirect inbound (SO_ORIGINAL_DST) is only supported on Linux")
    }
}

pub(crate) async fn spawn(
    cfg: RedirectInboundConfig,
    listen: SocketAddr,
    router: Arc<dyn InboundRouter>,
) -> anyhow::Result<JoinHandle<()>> {
    platform::spawn(cfg, listen, router).await
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::os::fd::AsRawFd;

    use super::platform::{original_dst, query_v4_original_dst};
    use tokio::net::{TcpListener, TcpStream};

    #[tokio::test]
    async fn non_redirected_socket_behavior() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        assert!(query_v4_original_dst(listener.as_raw_fd()).is_err());

        let addr = listener.local_addr().unwrap();
        let (client, server) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let _c = client.unwrap();
        let (srv, _) = server.unwrap();
        // Without `nf_conntrack` loaded, SO_ORIGINAL_DST returns Err; with `nf_conntrack`
        // active on loopback, the kernel returns the socket's own destination (`addr`).
        if let Ok(orig) = original_dst(&srv) {
            assert_eq!(orig, addr);
        }
    }
}
