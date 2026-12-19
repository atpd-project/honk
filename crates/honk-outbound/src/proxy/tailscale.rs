//! Fail-closed Tailscale/Headscale outbound handler delegating to `honk-proto-tailscale`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use honk_config::node::Node;
use honk_proto_tailscale::TailscaleBackendRegistry;

pub use honk_proto_tailscale::TailscaleOutboundBackend;

use super::{PacketOutbound, PacketTransport, ProbeableOutbound, ProxyStream, TcpOutbound};

/// Outbound handler mapping synthetic `tailscale` nodes to live [`TailscaleOutboundBackend`]s.
#[derive(Default)]
pub struct TailscaleHandler {
    registry: TailscaleBackendRegistry,
}

impl TailscaleHandler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&self, name: impl Into<String>, backend: Arc<dyn TailscaleOutboundBackend>) {
        self.registry.register(name, backend);
    }

    pub fn remove(&self, name: &str) {
        self.registry.remove(name);
    }

    pub fn clear(&self) {
        self.registry.clear();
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
        self.registry.dial_tcp(node, target, connect_timeout).await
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
        self.registry.dial_udp(node, target).await
    }
}

#[async_trait]
impl ProbeableOutbound for TailscaleHandler {
    async fn test_connectivity(&self, node: &Node) -> bool {
        self.registry.is_ready(node)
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
            let mark = honk_transport::util::bypass_mark();
            *self.recorded_mark.lock() = Some(mark);
            let stream =
                honk_transport::util::connect_marked_addr(target, Some(mark), connect_timeout)
                    .await?;
            Ok(ProxyStream {
                stream: Box::new(stream),
                target_addr: target,
                target_domain: None,
            })
        }

        async fn dial_udp(&self, target: SocketAddr) -> anyhow::Result<Arc<dyn PacketTransport>> {
            *self.recorded_mark.lock() = Some(honk_transport::util::bypass_mark());
            let sock =
                honk_transport::util::udp_marked_bind("127.0.0.1:0".parse().unwrap()).await?;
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
        assert_eq!(
            *recorded_mark.lock(),
            Some(honk_transport::util::bypass_mark())
        );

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
