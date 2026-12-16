//! Bidirectional L3 Endpoint runtime (`endpoints[]`):
//! - `wireguard`: multi-peer WireGuard Noise endpoint (`WgPeerTunn` + `ShardedNetstack`)
//! - `masque`: RFC 9484 `CONNECT-IP` HTTP/3 server endpoint (`BoringQuicServerConfig` + `ShardedNetstack`)

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use honk_config::endpoint::{EndpointConfig, EndpointType};
use honk_inbound::InboundRouter;
use honk_outbound::proxy::{PacketTransport, ProxyStream};

mod bridge;
pub mod masque;
pub mod wireguard;

pub use masque::MasqueEndpoint;
pub use wireguard::WireGuardEndpoint;

/// Three-stage endpoint startup lifecycle mirroring `sing-box` `adapter.Endpoint`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointStartStage {
    /// Validate configuration and register tags before binding sockets.
    Initialize,
    /// Bind listening sockets and start L3 netstacks.
    Start,
    /// Trigger control-plane warm-ups once routers and outbounds are live.
    PostStart,
}

impl EndpointStartStage {
    pub const ALL: [Self; 3] = [Self::Initialize, Self::Start, Self::PostStart];
}

/// Unified bidirectional L3 endpoint adapter.
#[async_trait::async_trait]
pub trait Endpoint: Send + Sync {
    fn tag(&self) -> &str;
    fn kind(&self) -> EndpointType;
    fn is_ready(&self) -> bool;

    async fn start(
        &self,
        stage: EndpointStartStage,
        router: Arc<dyn InboundRouter>,
    ) -> anyhow::Result<()>;

    async fn close(&self) -> anyhow::Result<()>;

    async fn dial_tcp(
        &self,
        target: SocketAddr,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream>;

    async fn dial_udp(&self, target: SocketAddr) -> anyhow::Result<Arc<dyn PacketTransport>>;
}

/// Manages active bidirectional L3 endpoints with atomic 3-stage startup and tag lookup.
#[derive(Default)]
pub struct EndpointManager {
    order: Vec<String>,
    by_tag: HashMap<String, Arc<dyn Endpoint>>,
}

impl EndpointManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_configs(endpoints: &[EndpointConfig]) -> anyhow::Result<Self> {
        let mut manager = Self::new();
        for cfg in endpoints {
            let endpoint: Arc<dyn Endpoint> = match cfg.kind {
                EndpointType::WireGuard => Arc::new(WireGuardEndpoint::new(cfg.clone())),
                EndpointType::Masque => Arc::new(MasqueEndpoint::new(cfg.clone())),
            };
            manager.register(endpoint)?;
        }
        Ok(manager)
    }

    pub fn register(&mut self, endpoint: Arc<dyn Endpoint>) -> anyhow::Result<()> {
        let tag = endpoint.tag().to_owned();
        if tag.is_empty() {
            anyhow::bail!("endpoint tag must not be empty");
        }
        if self.by_tag.contains_key(&tag) {
            anyhow::bail!("duplicate endpoint tag '{tag}'");
        }
        self.order.push(tag.clone());
        self.by_tag.insert(tag, endpoint);
        Ok(())
    }

    pub fn get(&self, tag: &str) -> Option<Arc<dyn Endpoint>> {
        self.by_tag.get(tag).cloned()
    }

    pub fn tags(&self) -> &[String] {
        &self.order
    }

    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    pub fn len(&self) -> usize {
        self.order.len()
    }

    /// Runs `Initialize -> Start -> PostStart` across all registered endpoints.
    /// Rolls back by closing all endpoints if any stage fails.
    pub async fn start_all(&self, router: Arc<dyn InboundRouter>) -> anyhow::Result<()> {
        for stage in EndpointStartStage::ALL {
            for tag in &self.order {
                let ep = &self.by_tag[tag];
                if let Err(err) = ep.start(stage, Arc::clone(&router)).await {
                    let _ = self.close_all().await;
                    return Err(err);
                }
            }
        }
        Ok(())
    }

    pub async fn close_all(&self) -> anyhow::Result<()> {
        for tag in self.order.iter().rev() {
            if let Some(ep) = self.by_tag.get(tag) {
                let _ = ep.close().await;
            }
        }
        Ok(())
    }
}

/// Backward-compatible wrapper around [`EndpointManager`] that aborts endpoints cleanly on drop.
pub struct EndpointServer {
    manager: EndpointManager,
}

impl EndpointServer {
    pub async fn start(
        endpoints: &[EndpointConfig],
        router: Arc<dyn InboundRouter>,
    ) -> anyhow::Result<Self> {
        let manager = EndpointManager::from_configs(endpoints)?;
        manager.start_all(router).await?;
        Ok(Self { manager })
    }

    pub fn manager(&self) -> &EndpointManager {
        &self.manager
    }

    pub fn shutdown(self) {
        drop(self);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    use base64::{Engine as _, engine::general_purpose};
    use honk_config::endpoint::EndpointPeer;
    use honk_inbound::{InboundMeta, TargetAddr};
    use parking_lot::Mutex;

    struct DummyRouter;

    #[async_trait::async_trait]
    impl InboundRouter for DummyRouter {
        async fn open_tcp(
            &self,
            _meta: &InboundMeta,
            _target: &TargetAddr,
        ) -> std::io::Result<Box<dyn honk_outbound::proxy::AsyncReadWrite>> {
            Err(std::io::Error::other("dummy router"))
        }

        async fn open_udp(
            &self,
            _meta: &InboundMeta,
            _target: &TargetAddr,
        ) -> std::io::Result<Arc<dyn PacketTransport>> {
            Err(std::io::Error::other("dummy router"))
        }
    }

    struct MockEndpoint {
        tag: String,
        fail_on: Option<EndpointStartStage>,
        log: Arc<Mutex<Vec<(String, &'static str)>>>,
        ready: AtomicBool,
    }

    #[async_trait::async_trait]
    impl Endpoint for MockEndpoint {
        fn tag(&self) -> &str {
            &self.tag
        }

        fn kind(&self) -> EndpointType {
            EndpointType::WireGuard
        }

        fn is_ready(&self) -> bool {
            self.ready.load(Ordering::Acquire)
        }

        async fn start(
            &self,
            stage: EndpointStartStage,
            _router: Arc<dyn InboundRouter>,
        ) -> anyhow::Result<()> {
            let label = match stage {
                EndpointStartStage::Initialize => "init",
                EndpointStartStage::Start => "start",
                EndpointStartStage::PostStart => "post",
            };
            self.log.lock().push((self.tag.clone(), label));
            if self.fail_on == Some(stage) {
                anyhow::bail!("injected failure at {label}");
            }
            if stage == EndpointStartStage::Start {
                self.ready.store(true, Ordering::Release);
            }
            Ok(())
        }

        async fn close(&self) -> anyhow::Result<()> {
            self.ready.store(false, Ordering::Release);
            self.log.lock().push((self.tag.clone(), "close"));
            Ok(())
        }

        async fn dial_tcp(
            &self,
            _target: SocketAddr,
            _connect_timeout: Duration,
        ) -> anyhow::Result<ProxyStream> {
            anyhow::bail!("mock")
        }

        async fn dial_udp(&self, _target: SocketAddr) -> anyhow::Result<Arc<dyn PacketTransport>> {
            anyhow::bail!("mock")
        }
    }

    #[tokio::test]
    async fn manager_runs_three_stages_in_order_and_looks_up_by_tag() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut mgr = EndpointManager::new();
        mgr.register(Arc::new(MockEndpoint {
            tag: "ep-a".into(),
            fail_on: None,
            log: Arc::clone(&log),
            ready: AtomicBool::new(false),
        }))
        .unwrap();
        mgr.register(Arc::new(MockEndpoint {
            tag: "ep-b".into(),
            fail_on: None,
            log: Arc::clone(&log),
            ready: AtomicBool::new(false),
        }))
        .unwrap();

        mgr.start_all(Arc::new(DummyRouter)).await.unwrap();
        assert!(mgr.get("ep-a").unwrap().is_ready());
        assert!(mgr.get("ep-b").unwrap().is_ready());
        assert!(mgr.get("missing").is_none());

        mgr.close_all().await.unwrap();
        assert!(!mgr.get("ep-a").unwrap().is_ready());
        assert_eq!(
            *log.lock(),
            vec![
                ("ep-a".into(), "init"),
                ("ep-b".into(), "init"),
                ("ep-a".into(), "start"),
                ("ep-b".into(), "start"),
                ("ep-a".into(), "post"),
                ("ep-b".into(), "post"),
                ("ep-b".into(), "close"),
                ("ep-a".into(), "close"),
            ]
        );
    }

    #[test]
    fn manager_rejects_duplicate_endpoint_tags() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut mgr = EndpointManager::new();
        mgr.register(Arc::new(MockEndpoint {
            tag: "wg0".into(),
            fail_on: None,
            log: Arc::clone(&log),
            ready: AtomicBool::new(false),
        }))
        .unwrap();
        let err = mgr
            .register(Arc::new(MockEndpoint {
                tag: "wg0".into(),
                fail_on: None,
                log,
                ready: AtomicBool::new(false),
            }))
            .unwrap_err();
        assert!(err.to_string().contains("duplicate endpoint tag"));
    }

    #[tokio::test]
    async fn manager_rolls_back_started_endpoints_on_stage_failure() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut mgr = EndpointManager::new();
        mgr.register(Arc::new(MockEndpoint {
            tag: "first".into(),
            fail_on: None,
            log: Arc::clone(&log),
            ready: AtomicBool::new(false),
        }))
        .unwrap();
        mgr.register(Arc::new(MockEndpoint {
            tag: "second".into(),
            fail_on: Some(EndpointStartStage::Start),
            log: Arc::clone(&log),
            ready: AtomicBool::new(false),
        }))
        .unwrap();

        let err = mgr.start_all(Arc::new(DummyRouter)).await.unwrap_err();
        assert!(err.to_string().contains("injected failure at start"));
        assert!(!mgr.get("first").unwrap().is_ready());
        assert!(log.lock().contains(&("first".into(), "close")));
    }

    #[tokio::test]
    async fn wireguard_endpoint_starts_on_ephemeral_port_and_closes_cleanly() {
        let priv_key = general_purpose::STANDARD.encode([7u8; 32]);
        let peer_pub = general_purpose::STANDARD.encode([9u8; 32]);
        let cfg = EndpointConfig {
            name: "wg-test".into(),
            kind: EndpointType::WireGuard,
            listen: "127.0.0.1:0".into(),
            local_address: vec!["10.66.0.1/24".into()],
            private_key: Some(priv_key),
            peers: vec![EndpointPeer {
                public_key: peer_pub,
                preshared_key: None,
                endpoint: None,
                allowed_ips: vec!["10.66.0.2/32".into()],
                persistent_keepalive: None,
            }],
            mtu: Some(1280),
            advertise_routes: Vec::new(),
            tls_cert: None,
            tls_key: None,
            path: None,
            username: None,
            password: None,
        };
        let server = EndpointServer::start(&[cfg], Arc::new(DummyRouter))
            .await
            .unwrap();
        let ep = server.manager().get("wg-test").unwrap();
        assert_eq!(ep.kind(), EndpointType::WireGuard);
        assert!(ep.is_ready());
        server.manager().close_all().await.unwrap();
        assert!(!ep.is_ready());
    }

    #[test]
    fn encode_l3_udp_packet_produces_valid_ipv4_and_ipv6_headers() {
        let v4 = bridge::encode_l3_udp_packet(
            "10.0.0.1:1234".parse().unwrap(),
            "10.0.0.2:53".parse().unwrap(),
            b"ping",
        )
        .unwrap();
        assert_eq!(v4[0] >> 4, 4);
        assert_eq!(v4[9], 17);
        assert_eq!(v4.len(), 20 + 8 + 4);

        let v6 = bridge::encode_l3_udp_packet(
            "[fd00::1]:1234".parse().unwrap(),
            "[fd00::2]:53".parse().unwrap(),
            b"ping",
        )
        .unwrap();
        assert_eq!(v6[0] >> 4, 6);
        assert_eq!(v6[6], 17);
        assert_eq!(v6.len(), 40 + 8 + 4);
    }
}
