use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use honk_config::node::Node;
use tokio::net::TcpStream;

use crate::proxy::{
    MultiTargetTransport, PacketOutbound, PacketTransport, PreparedUdpTransport, ProbeableOutbound,
    ProxyStream, SharedSourceOutbound, TcpOutbound, WarmRequirement, WarmableOutbound,
};

pub use honk_proto_snell::{SnellStream, SnellVersion};

#[derive(Default)]
pub struct SnellHandler;

impl SnellHandler {
    pub fn new() -> Self {
        Self
    }

    #[cfg(test)]
    pub(crate) fn build_snell(
        node: &Node,
        stream: Box<dyn crate::proxy::AsyncReadWrite>,
    ) -> anyhow::Result<(
        honk_proto_snell::Snell<Box<dyn crate::proxy::AsyncReadWrite>>,
        SnellVersion,
    )> {
        honk_proto_snell::build_snell(node, stream)
    }

    async fn dial_udp_stream(
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        Self::prepare_udp_stream(node, target, target_domain, connect_timeout)
            .await?
            .commit()
            .await
    }

    async fn prepare_udp_stream(
        node: &Node,
        target: SocketAddr,
        domain: Option<&str>,
        timeout: Duration,
    ) -> anyhow::Result<PreparedUdpTransport> {
        let transport = honk_proto_snell::open_udp_transport(node, target, domain, timeout).await?;
        Ok(PreparedUdpTransport::ready(
            transport as Arc<dyn PacketTransport>,
        ))
    }

    pub(crate) async fn prepare_udp_source(
        node: &Node,
        target: SocketAddr,
        domain: Option<&str>,
        timeout: Duration,
    ) -> anyhow::Result<PreparedUdpTransport<dyn MultiTargetTransport>> {
        let transport = honk_proto_snell::open_udp_transport(node, target, domain, timeout).await?;
        Ok(PreparedUdpTransport::ready(transport))
    }
}

#[async_trait]
impl TcpOutbound for SnellHandler {
    async fn dial(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        honk_proto_snell::dial_tcp(node, target, target_domain, connect_timeout).await
    }

    async fn dial_with_tcp(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        stream: TcpStream,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        honk_proto_snell::dial_with_tcp(node, target, target_domain, stream, connect_timeout).await
    }

    async fn dial_runtime(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        let node = &runtime.node;
        let config = node.snell();
        let pool = runtime
            .snell_pool()
            .filter(|_| config.is_some_and(|c| c.reuse == Some(true) && c.version != Some(3)));
        let Some(pool) = pool else {
            return self
                .dial(node, target, target_domain, connect_timeout)
                .await;
        };
        honk_proto_snell::dial_pooled(node, pool, target, target_domain, connect_timeout).await
    }
}

#[async_trait]
impl WarmableOutbound for SnellHandler {
    async fn warm(
        &self,
        _runtime: Arc<crate::runtime::NodeRuntime>,
        _connect_timeout: Duration,
        _requirement: WarmRequirement,
    ) -> anyhow::Result<()> {
        Ok(())
    }
}

#[async_trait]
impl PacketOutbound for SnellHandler {
    async fn dial_udp_transport(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        Self::dial_udp_stream(node, target, target_domain, connect_timeout).await
    }

    async fn dial_udp_transport_runtime(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        Self::dial_udp_stream(&runtime.node, target, target_domain, connect_timeout).await
    }

    async fn dial_udp_transport_speculative_runtime(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<PreparedUdpTransport> {
        Self::prepare_udp_stream(&runtime.node, target, target_domain, connect_timeout).await
    }
}

#[async_trait]
impl SharedSourceOutbound for SnellHandler {
    async fn prepare_shared_source(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
        speculative: bool,
    ) -> anyhow::Result<PreparedUdpTransport<dyn MultiTargetTransport>> {
        let _ = speculative;
        Self::prepare_udp_source(&runtime.node, target, target_domain, connect_timeout).await
    }
}

#[async_trait]
impl ProbeableOutbound for SnellHandler {}
