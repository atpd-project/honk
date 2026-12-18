//! Fail-closed Tailscale/Headscale outbound backend trait, registry, and engine adapter.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use honk_adapter::PacketTransport;
use honk_config::node::Node;
use honk_transport::ProxyStream;
use parking_lot::RwLock;

/// Runtime backend supplying tailnet dialing for a named `tailscale { ... }` instance.
#[async_trait]
pub trait TailscaleOutboundBackend: Send + Sync {
    /// True once the tailnet engine has received `SelfNode` and `MapResponse` IPs/peers.
    fn is_ready(&self) -> bool;

    /// Open a TCP stream through the userspace netstack to `target`.
    async fn dial_tcp(
        &self,
        target: SocketAddr,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream>;

    /// Open a framed UDP transport through the userspace netstack to `target`.
    async fn dial_udp(&self, target: SocketAddr) -> anyhow::Result<Arc<dyn PacketTransport>>;
}

#[cfg(feature = "tailscale")]
pub use engine_adapter::TailscalePacketTransport;

#[cfg(feature = "tailscale")]
mod engine_adapter {
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    use super::*;

    struct TailscaleStream(Box<dyn honk_tailscale::transport::AsyncReadWrite>);

    impl std::fmt::Debug for TailscaleStream {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("TailscaleStream").finish_non_exhaustive()
        }
    }

    impl AsyncRead for TailscaleStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut *self.0).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for TailscaleStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut *self.0).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut *self.0).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut *self.0).poll_shutdown(cx)
        }
    }

    pub struct TailscalePacketTransport(pub honk_tailscale::netstack::NetstackUdpSocket);

    impl std::fmt::Debug for TailscalePacketTransport {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("TailscalePacketTransport")
                .field("remote", &self.0.remote_addr())
                .field("local_port", &self.0.local_port())
                .finish()
        }
    }

    #[async_trait]
    impl PacketTransport for TailscalePacketTransport {
        fn relay_addr(&self) -> SocketAddr {
            self.0.remote_addr()
        }

        async fn send_packet(&self, data: &[u8]) -> io::Result<()> {
            self.0.send(data).await.map_err(|err| match err {
                honk_tailscale::netstack::NetstackError::InvalidSize { .. } => {
                    honk_adapter::PacketRejection::InvalidSize.into()
                }
                other => io::Error::other(other.to_string()),
            })
        }

        async fn recv_packet(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            let pkt = self.0.recv().await.ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "tailscale UDP socket closed")
            })?;
            let n = pkt.len().min(buf.len());
            buf[..n].copy_from_slice(&pkt[..n]);
            Ok((n, self.0.remote_addr()))
        }
    }

    #[async_trait]
    impl TailscaleOutboundBackend for honk_tailscale::engine::TailscaleHandle {
        fn is_ready(&self) -> bool {
            honk_tailscale::engine::TailscaleHandle::is_ready(self)
        }

        async fn dial_tcp(
            &self,
            target: SocketAddr,
            connect_timeout: Duration,
        ) -> anyhow::Result<ProxyStream> {
            let stream =
                honk_tailscale::engine::TailscaleHandle::dial_tcp(self, target, connect_timeout)
                    .await?;
            Ok(ProxyStream {
                stream: Box::new(TailscaleStream(stream)),
                target_addr: target,
                target_domain: None,
            })
        }

        async fn dial_udp(&self, target: SocketAddr) -> anyhow::Result<Arc<dyn PacketTransport>> {
            let sock = honk_tailscale::engine::TailscaleHandle::open_udp(self, target).await?;
            Ok(Arc::new(TailscalePacketTransport(sock)))
        }
    }
}

/// Registry mapping synthetic `tailscale` nodes to live [`TailscaleOutboundBackend`]s.
#[derive(Default)]
pub struct TailscaleBackendRegistry {
    backends: RwLock<HashMap<String, Arc<dyn TailscaleOutboundBackend>>>,
}

impl TailscaleBackendRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&self, name: impl Into<String>, backend: Arc<dyn TailscaleOutboundBackend>) {
        self.backends.write().insert(name.into(), backend);
    }

    pub fn remove(&self, name: &str) {
        self.backends.write().remove(name);
    }

    pub fn clear(&self) {
        self.backends.write().clear();
    }

    pub fn ready_backend(&self, node: &Node) -> anyhow::Result<Arc<dyn TailscaleOutboundBackend>> {
        let backend = self
            .backends
            .read()
            .get(&node.name)
            .cloned()
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "tailscale instance '{}' has no registered runtime backend",
                    node.name
                )
            })?;
        if !backend.is_ready() {
            anyhow::bail!(
                "tailscale instance '{}' is not ready (fail-closed)",
                node.name
            );
        }
        Ok(backend)
    }

    pub async fn dial_tcp(
        &self,
        node: &Node,
        target: SocketAddr,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        let backend = self.ready_backend(node)?;
        backend.dial_tcp(target, connect_timeout).await
    }

    pub async fn dial_udp(
        &self,
        node: &Node,
        target: SocketAddr,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        let backend = self.ready_backend(node)?;
        backend.dial_udp(target).await
    }

    pub fn is_ready(&self, node: &Node) -> bool {
        self.backends
            .read()
            .get(&node.name)
            .is_some_and(|backend| backend.is_ready())
    }
}
