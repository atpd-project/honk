//! Bypass handler that connects directly without a proxy.

use async_trait::async_trait;
use honk_config::node::Node;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use super::{
    PacketOutbound, PacketTransport, ProbeableOutbound, ProxyStream, TcpOutbound,
    UdpSocketTransport,
};

pub use honk_proto_direct::DirectMark;

#[derive(Default)]
pub struct DirectHandler;

impl DirectHandler {
    pub fn new() -> Self {
        Self
    }

    /// A routed mark replaces, rather than augments, the global bypass mark.
    #[cfg(test)]
    pub(crate) async fn dial_marked(
        target: SocketAddr,
        mark: Option<DirectMark>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        honk_proto_direct::dial_direct_tcp_marked(&Node::default(), target, mark, connect_timeout)
            .await
    }

    /// Create an unpooled direct UDP flow with its mark set before the first send.
    pub(crate) fn dial_udp_marked(
        target: SocketAddr,
        mark: Option<DirectMark>,
    ) -> anyhow::Result<Arc<UdpSocketTransport>> {
        honk_proto_direct::dial_direct_udp_marked(target, mark)
    }
}

#[async_trait]
impl TcpOutbound for DirectHandler {
    async fn dial(
        &self,
        node: &Node,
        target: SocketAddr,
        _target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        honk_proto_direct::dial_direct_tcp_node(node, target, connect_timeout).await
    }

    async fn dial_runtime_marked(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        _target_domain: Option<&str>,
        connect_timeout: Duration,
        mark: DirectMark,
    ) -> anyhow::Result<ProxyStream> {
        honk_proto_direct::dial_direct_tcp_marked(
            &runtime.node,
            target,
            Some(mark),
            connect_timeout,
        )
        .await
    }
}

#[async_trait]
impl PacketOutbound for DirectHandler {
    async fn dial_udp_transport(
        &self,
        node: &Node,
        target: SocketAddr,
        _target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        Ok(honk_proto_direct::dial_direct_udp_node(
            node,
            target,
            connect_timeout,
        )?)
    }

    async fn dial_udp_transport_runtime_marked(
        &self,
        _runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        _target_domain: Option<&str>,
        _connect_timeout: Duration,
        mark: DirectMark,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        Ok(Self::dial_udp_marked(target, Some(mark))?)
    }
}

#[async_trait]
impl ProbeableOutbound for DirectHandler {
    async fn test_connectivity(&self, _node: &Node) -> bool {
        // Direct always "works" - connectivity depends on the actual target
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn direct_connect_respects_one_physical_dial_permit() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                listener.accept().await.unwrap();
            }
        });
        let generation = Arc::new(
            crate::runtime::OutboundRuntimeRegistry::build_reusing(&[], 1, None)
                .unwrap()
                .0,
        );
        let ready = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let first = tokio::spawn({
            let generation = Arc::clone(&generation);
            let ready = Arc::clone(&ready);
            let release = Arc::clone(&release);
            async move {
                generation
                    .scope_dials(async {
                        let _stream = DirectHandler::new()
                            .dial(&Node::default(), addr, None, Duration::from_secs(1))
                            .await
                            .unwrap();
                        ready.notify_one();
                        release.notified().await;
                    })
                    .await;
            }
        });
        ready.notified().await;

        assert!(
            tokio::time::timeout(
                Duration::from_millis(20),
                generation.scope_dials(DirectHandler::new().dial(
                    &Node::default(),
                    addr,
                    None,
                    Duration::from_secs(1),
                )),
            )
            .await
            .is_err()
        );

        release.notify_one();
        first.await.unwrap();
        generation
            .scope_dials(DirectHandler::new().dial(
                &Node::default(),
                addr,
                None,
                Duration::from_secs(1),
            ))
            .await
            .unwrap();
        server.await.unwrap();
    }
}
