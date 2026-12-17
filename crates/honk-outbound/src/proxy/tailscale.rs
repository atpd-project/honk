//! Fail-closed Tailscale/Headscale outbound handler delegating to injected engine handles.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use honk_config::node::Node;
use parking_lot::RwLock;

use super::{PacketOutbound, PacketTransport, ProbeableOutbound, ProxyStream, TcpOutbound};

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
pub(super) use engine_adapter::TailscalePacketTransport;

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

    pub(in crate::proxy) struct TailscalePacketTransport(
        pub(in crate::proxy) honk_tailscale::netstack::NetstackUdpSocket,
    );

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
                    crate::proxy::PacketRejection::InvalidSize.into()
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

/// Outbound handler mapping synthetic `tailscale` nodes to live [`TailscaleOutboundBackend`]s.
#[derive(Default)]
pub struct TailscaleHandler {
    backends: RwLock<HashMap<String, Arc<dyn TailscaleOutboundBackend>>>,
}

impl TailscaleHandler {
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

    fn ready_backend(&self, node: &Node) -> anyhow::Result<Arc<dyn TailscaleOutboundBackend>> {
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
}

#[async_trait]
impl TcpOutbound for TailscaleHandler {
    async fn dial(
        &self,
        node: &Node,
        target: SocketAddr,
        _target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        let backend = self.ready_backend(node)?;
        backend.dial_tcp(target, connect_timeout).await
    }
}

#[async_trait]
impl PacketOutbound for TailscaleHandler {
    async fn dial_udp_transport(
        &self,
        node: &Node,
        target: SocketAddr,
        _target_domain: Option<&str>,
        _connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        let backend = self.ready_backend(node)?;
        backend.dial_udp(target).await
    }
}

#[async_trait]
impl ProbeableOutbound for TailscaleHandler {
    async fn test_connectivity(&self, node: &Node) -> bool {
        self.backends
            .read()
            .get(&node.name)
            .is_some_and(|backend| backend.is_ready())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::proxy::{ProxyRegistry, UdpSocketTransport};
    use honk_config::Config;
    use honk_config::tailscale::TailscaleConfig;

    struct MockTailscaleBackend {
        ready: Arc<AtomicBool>,
        recorded_mark: Arc<parking_lot::Mutex<Option<u32>>>,
    }

    #[async_trait]
    impl TailscaleOutboundBackend for MockTailscaleBackend {
        fn is_ready(&self) -> bool {
            self.ready.load(Ordering::Acquire)
        }

        async fn dial_tcp(
            &self,
            target: SocketAddr,
            connect_timeout: Duration,
        ) -> anyhow::Result<ProxyStream> {
            let mark = crate::util::bypass_mark();
            *self.recorded_mark.lock() = Some(mark);
            let stream =
                crate::util::connect_marked_addr(target, Some(mark), connect_timeout).await?;
            Ok(ProxyStream {
                stream: Box::new(stream),
                target_addr: target,
                target_domain: None,
            })
        }

        async fn dial_udp(&self, target: SocketAddr) -> anyhow::Result<Arc<dyn PacketTransport>> {
            *self.recorded_mark.lock() = Some(crate::util::bypass_mark());
            let sock = crate::util::udp_marked_bind("127.0.0.1:0".parse().unwrap()).await?;
            Ok(Arc::new(UdpSocketTransport::new(Arc::new(sock), target)))
        }
    }

    #[tokio::test]
    async fn tailscale_outbound_uses_bypass_mark_and_fails_closed_before_ready() {
        let registry = ProxyRegistry::default_resolver().unwrap();
        let ready = Arc::new(AtomicBool::new(false));
        let recorded_mark = Arc::new(parking_lot::Mutex::new(None));
        registry.register_tailscale_backend(
            "ts-home",
            Arc::new(MockTailscaleBackend {
                ready: Arc::clone(&ready),
                recorded_mark: Arc::clone(&recorded_mark),
            }),
        );

        let ts_cfg = TailscaleConfig {
            name: "ts-home".into(),
            control_url: "https://controlplane.tailscale.com".into(),
            auth_key: None,
            hostname: None,
            ephemeral: false,
            detour: None,
            accept_routes: false,
            exit_node: None,
            advertise_exit_node: false,
            advertise_routes: Vec::new(),
            advertise_tags: Vec::new(),
            id: TailscaleConfig::derive_id(
                "ts-home",
                "https://controlplane.tailscale.com",
                None,
                false,
                None,
            ),
            ..Default::default()
        };
        let node = Config::builtin_tailscale_node(&ts_cfg);

        // Listener for TCP + UDP loopback once ready.
        let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = tcp_listener.accept().await.unwrap();
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
        });
        let udp_listener = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let (n, peer) = udp_listener.recv_from(&mut buf).await.unwrap();
            udp_listener.send_to(&buf[..n], peer).await.unwrap();
        });

        // Unready -> TCP dial, UDP dial, and connectivity probe must fail closed.
        let handler = registry
            .find(honk_config::types::NodeProtocol::Tailscale)
            .expect("Tailscale registered in ProxyRegistry");
        assert!(
            !handler
                .probeable
                .as_ref()
                .unwrap()
                .test_connectivity(&node)
                .await
        );
        assert!(
            registry
                .dial(&node, tcp_addr, None, Duration::from_secs(2))
                .await
                .is_err()
        );
        assert!(
            handler
                .packet
                .as_ref()
                .unwrap()
                .dial_udp_transport(&node, udp_addr, None, Duration::from_secs(2))
                .await
                .is_err()
        );

        // Flip ready -> TCP & UDP succeed and apply bypass_mark().
        ready.store(true, Ordering::Release);
        assert!(
            handler
                .probeable
                .as_ref()
                .unwrap()
                .test_connectivity(&node)
                .await
        );

        let mut proxy_stream = registry
            .dial(&node, tcp_addr, None, Duration::from_secs(2))
            .await
            .expect("ready tailscale tcp dial");
        proxy_stream.stream.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        proxy_stream.stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping");
        assert_eq!(*recorded_mark.lock(), Some(crate::util::bypass_mark()));

        let udp = handler
            .packet
            .as_ref()
            .unwrap()
            .dial_udp_transport(&node, udp_addr, None, Duration::from_secs(2))
            .await
            .expect("ready tailscale udp dial");
        udp.send_packet(b"udp-hi").await.unwrap();
        let mut ubuf = [0u8; 32];
        let (n, _) = udp.recv_packet(&mut ubuf).await.unwrap();
        assert_eq!(&ubuf[..n], b"udp-hi");
    }
}
