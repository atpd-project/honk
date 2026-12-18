//! WireGuard outbound trait adapter delegating to `honk-proto-wireguard`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use honk_config::node::Node;

use super::{
    PacketOutbound, PacketTransport, ProbeableOutbound, ProxyStream, TcpOutbound, WarmRequirement,
    WarmableOutbound,
};

#[cfg(feature = "tailscale")]
pub use honk_proto_wireguard::WireGuardRuntime;

/// Stub WireGuard runtime when the `tailscale` feature is disabled.
#[cfg(not(feature = "tailscale"))]
#[derive(Debug)]
pub struct WireGuardRuntime;

#[cfg(not(feature = "tailscale"))]
impl WireGuardRuntime {
    pub fn from_node(_node: &Node) -> Self {
        Self
    }
    pub fn retire(&self) {}
    pub fn shutdown(&self) {}
    pub async fn close(&self) {}
    pub fn live_session_count(&self) -> usize {
        0
    }
    pub fn is_ready(&self) -> bool {
        false
    }
}

/// WireGuard outbound handler supporting TCP and UDP tunneling over a single UDP peer.
#[derive(Default)]
pub struct WireGuardHandler;

impl WireGuardHandler {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl TcpOutbound for WireGuardHandler {
    async fn dial(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        #[cfg(feature = "tailscale")]
        {
            honk_proto_wireguard::dial_ephemeral(node, target, target_domain, connect_timeout).await
        }
        #[cfg(not(feature = "tailscale"))]
        {
            let _ = (node, target, target_domain, connect_timeout);
            anyhow::bail!("WireGuard outbound requires the 'tailscale' feature")
        }
    }

    async fn dial_runtime(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        #[cfg(feature = "tailscale")]
        {
            if let crate::runtime::ProtocolRuntime::WireGuard(wg_rt) = &runtime.runtime {
                return wg_rt.dial(target, target_domain, connect_timeout).await;
            }
        }
        self.dial(
            runtime.node.as_ref(),
            target,
            target_domain,
            connect_timeout,
        )
        .await
    }
}

#[async_trait]
impl PacketOutbound for WireGuardHandler {
    async fn dial_udp_transport(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        #[cfg(feature = "tailscale")]
        {
            honk_proto_wireguard::dial_udp_ephemeral(node, target, target_domain, connect_timeout)
                .await
        }
        #[cfg(not(feature = "tailscale"))]
        {
            let _ = (node, target, target_domain, connect_timeout);
            anyhow::bail!("WireGuard outbound requires the 'tailscale' feature")
        }
    }

    async fn dial_udp_transport_runtime(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        #[cfg(feature = "tailscale")]
        {
            if let crate::runtime::ProtocolRuntime::WireGuard(wg_rt) = &runtime.runtime {
                return wg_rt.dial_udp(target, target_domain, connect_timeout).await;
            }
        }
        self.dial_udp_transport(
            runtime.node.as_ref(),
            target,
            target_domain,
            connect_timeout,
        )
        .await
    }
}

#[async_trait]
impl WarmableOutbound for WireGuardHandler {
    async fn warm(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        connect_timeout: Duration,
        _requirement: WarmRequirement,
    ) -> anyhow::Result<()> {
        #[cfg(feature = "tailscale")]
        {
            if let crate::runtime::ProtocolRuntime::WireGuard(wg_rt) = &runtime.runtime {
                return wg_rt.warm(connect_timeout).await;
            }
            let _ = connect_timeout;
            Ok(())
        }
        #[cfg(not(feature = "tailscale"))]
        {
            let _ = (runtime, connect_timeout);
            anyhow::bail!("WireGuard outbound requires the 'tailscale' feature")
        }
    }
}

#[async_trait]
impl ProbeableOutbound for WireGuardHandler {
    async fn test_connectivity(&self, node: &Node) -> bool {
        #[cfg(feature = "tailscale")]
        {
            honk_proto_wireguard::test_connectivity(node).await
        }
        #[cfg(not(feature = "tailscale"))]
        {
            let _ = node;
            false
        }
    }
}

#[cfg(all(test, not(feature = "tailscale")))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn wireguard_without_tailscale_feature_returns_clear_error() {
        let handler = WireGuardHandler::new();
        let err = handler
            .dial(
                &Node::default(),
                "127.0.0.1:80".parse().unwrap(),
                None,
                Duration::from_secs(1),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("tailscale"));
    }
}
