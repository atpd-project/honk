//! Bridges `honk-inbound` server listeners into `honk-core`'s routing & outbound stack.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use honk_inbound::{InboundMeta, InboundRouter, TargetAddr};
use honk_outbound::proxy::{AsyncReadWrite, PacketTransport, UdpSocketTransport};
use honk_outbound::runtime::EphemeralRuntimeGuard;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;

use crate::download_route::{Route, SharedOutbounds};

/// Routes accepted inbound connections through `honk-core`'s `Router`,
/// `GroupManager`, and `ProxyRegistry`.
pub struct CoreInboundRouter {
    outbounds: SharedOutbounds,
    dns_service: Option<crate::dns::DnsService>,
}

impl CoreInboundRouter {
    pub(crate) fn new(outbounds: SharedOutbounds) -> Self {
        Self {
            outbounds,
            dns_service: None,
        }
    }

    pub(crate) fn with_dns_service(mut self, dns_service: crate::dns::DnsService) -> Self {
        self.dns_service = Some(dns_service);
        self
    }

    fn resolve_fakeip_target(&self, target: &TargetAddr) -> Option<TargetAddr> {
        let TargetAddr::Ip(addr) = target else {
            return None;
        };
        let domain = self
            .dns_service
            .as_ref()?
            .forwarder()
            .lookup_fakeip(addr.ip())?;
        Some(TargetAddr::Domain(domain, addr.port()))
    }
}

struct GuardedStream {
    inner: Box<dyn AsyncReadWrite>,
    _guard: Option<EphemeralRuntimeGuard>,
}

impl std::fmt::Debug for GuardedStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuardedStream").finish_non_exhaustive()
    }
}

impl AsyncRead for GuardedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(self.inner.as_mut()).poll_read(cx, buf)
    }
}

impl AsyncWrite for GuardedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.inner.as_mut()).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.inner.as_mut()).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.inner.as_mut()).poll_shutdown(cx)
    }
}

#[async_trait]
impl InboundRouter for CoreInboundRouter {
    async fn open_tcp(
        &self,
        meta: &InboundMeta,
        target: &TargetAddr,
    ) -> io::Result<Box<dyn AsyncReadWrite>> {
        let fakeip_target = self.resolve_fakeip_target(target);
        let effective_target = fakeip_target.as_ref().unwrap_or(target);
        let host = effective_target.host_string();
        let port = effective_target.port();
        let decision = self
            .outbounds
            .outbounds()
            .decide_inbound(
                crate::download_route::InboundRoutingContext {
                    inbound: &meta.inbound_name,
                    inbound_type: meta.inbound_type,
                    auth_user: meta.auth_user.as_deref(),
                    src_addr: meta.src_addr,
                    protocol: "tcp",
                },
                (&host, port),
            )
            .await
            .map_err(io::Error::other)?;

        match decision.route {
            Route::Block => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "blocked by routing rule",
            )),
            Route::Direct { .. } => {
                #[cfg(not(target_os = "windows"))]
                let stream = {
                    let stream = match effective_target {
                        TargetAddr::Ip(addr) => tokio::net::TcpStream::connect(*addr).await?,
                        TargetAddr::Domain(domain, p) => {
                            tokio::net::TcpStream::connect((domain.as_str(), *p)).await?
                        }
                    };
                    let _ = stream.set_nodelay(true);
                    stream
                };
                #[cfg(target_os = "windows")]
                let stream = match effective_target {
                    TargetAddr::Ip(addr) => {
                        honk_outbound::util::connect_marked_addr(
                            *addr,
                            None,
                            Duration::from_secs(10),
                        )
                        .await?
                    }
                    TargetAddr::Domain(domain, p) => {
                        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((domain.as_str(), *p))
                            .await?
                            .collect();
                        honk_outbound::util::connect_marked_resolved(
                            &addrs,
                            None,
                            Duration::from_secs(10),
                        )
                        .await?
                    }
                };
                Ok(Box::new(stream))
            }
            Route::Proxy { proxy, .. } => {
                let tunnel = proxy
                    .tunnel(&self.outbounds.proxy_registry, (&host, port))
                    .map_err(io::Error::other)?;
                let (stream, guard) = tunnel.dial_with_guard().await.map_err(io::Error::other)?;
                if guard.is_some() {
                    Ok(Box::new(GuardedStream {
                        inner: stream,
                        _guard: guard,
                    }))
                } else {
                    Ok(stream)
                }
            }
        }
    }

    async fn open_udp(
        &self,
        meta: &InboundMeta,
        target: &TargetAddr,
    ) -> io::Result<Arc<dyn PacketTransport>> {
        let fakeip_target = self.resolve_fakeip_target(target);
        let effective_target = fakeip_target.as_ref().unwrap_or(target);
        let host = effective_target.host_string();
        let port = effective_target.port();
        let decision = self
            .outbounds
            .outbounds()
            .decide_inbound(
                crate::download_route::InboundRoutingContext {
                    inbound: &meta.inbound_name,
                    inbound_type: meta.inbound_type,
                    auth_user: meta.auth_user.as_deref(),
                    src_addr: meta.src_addr,
                    protocol: "udp",
                },
                (&host, port),
            )
            .await
            .map_err(io::Error::other)?;

        match decision.route {
            Route::Block => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "blocked by routing rule",
            )),
            Route::Direct { .. } => {
                let resolved_addr = match effective_target {
                    TargetAddr::Ip(addr) => *addr,
                    TargetAddr::Domain(domain, p) => tokio::net::lookup_host((domain.as_str(), *p))
                        .await?
                        .next()
                        .ok_or_else(|| {
                            io::Error::new(io::ErrorKind::AddrNotAvailable, "UDP DNS lookup empty")
                        })?,
                };
                let bind_addr = match resolved_addr.ip() {
                    IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
                };
                let sock = Arc::new(UdpSocket::bind(bind_addr).await?);
                Ok(Arc::new(UdpSocketTransport::new(sock, resolved_addr)))
            }
            Route::Proxy { proxy, .. } => {
                let resolved_addr = match target {
                    TargetAddr::Ip(addr) => match &fakeip_target {
                        Some(TargetAddr::Domain(domain, p)) => {
                            tokio::net::lookup_host((domain.as_str(), *p))
                                .await
                                .ok()
                                .and_then(|mut it| it.next())
                                .unwrap_or(*addr)
                        }
                        _ => *addr,
                    },
                    TargetAddr::Domain(domain, p) => tokio::net::lookup_host((domain.as_str(), *p))
                        .await?
                        .next()
                        .ok_or_else(|| {
                            io::Error::new(io::ErrorKind::AddrNotAvailable, "UDP DNS lookup empty")
                        })?,
                };
                let node = &proxy.target.node;
                let entry = self
                    .outbounds
                    .proxy_registry
                    .find(node.protocol())
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::Unsupported,
                            format!("no outbound handler for {:?}", node.protocol()),
                        )
                    })?;
                let domain_opt = match effective_target {
                    TargetAddr::Domain(d, _) => Some(d.as_str()),
                    TargetAddr::Ip(_) => None,
                };
                let timeout = Duration::from_secs(10);
                let packet = entry.packet.as_ref().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::Unsupported,
                        format!("outbound {:?} does not support UDP", node.protocol()),
                    )
                })?;
                packet
                    .dial_udp_transport(node, resolved_addr, domain_opt, timeout)
                    .await
                    .map_err(io::Error::other)
            }
        }
    }

    fn handle_l3_icmp(&self, packet: &[u8]) -> Option<Vec<u8>> {
        self.dns_service
            .as_ref()?
            .forwarder()
            .fakeip_store()?
            .build_icmp_echo_reply(packet)
    }
}
