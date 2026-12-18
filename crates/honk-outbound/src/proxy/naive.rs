//! NaiveProxy outbound handler adapter (HTTP/2 + HTTP/3 CONNECT + Variant 1 padding).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use honk_config::node::Node;
use tokio::net::TcpStream;

use super::{
    AsyncReadWrite, MultiTargetTransport, PacketOutbound, PacketTransport, PreparedUdpTransport,
    ProbeableOutbound, ProxyStream, SharedSourceOutbound, TcpOutbound, TunnelDialOptions,
    WarmRequirement, WarmableOutbound,
};

#[cfg(feature = "with-naive-outbound")]
pub use honk_proto_naive::{
    NaivePaddingStream, NaiveRuntime, PaddingType, generate_padding_header,
};

#[cfg(all(test, feature = "with-naive-outbound"))]
mod tests;

#[cfg(not(feature = "with-naive-outbound"))]
#[derive(Debug)]
pub struct NaiveRuntime;

#[cfg(not(feature = "with-naive-outbound"))]
impl NaiveRuntime {
    pub fn from_node(_node: &Node) -> Self {
        Self
    }

    pub fn retire(&self) {}

    pub fn shutdown(&self) {}

    pub(crate) fn set_warm_retained(&self, _retained: bool) {}

    pub(crate) fn reap_unretained_idle(&self) -> usize {
        0
    }

    pub fn live_session_count(&self) -> usize {
        0
    }
}

#[cfg(not(feature = "with-naive-outbound"))]
fn naive_disabled_error() -> anyhow::Error {
    anyhow::anyhow!("NaiveProxy outbound is disabled (build without `with-naive-outbound` feature)")
}

#[cfg(feature = "with-naive-outbound")]
async fn open_uot_transport(
    node: &Node,
    runtime: Option<&crate::runtime::NodeRuntime>,
    target: SocketAddr,
    target_domain: Option<&str>,
    connect_timeout: Duration,
) -> anyhow::Result<Arc<super::uot::StreamUotTransport>> {
    let config = node
        .naive()
        .ok_or_else(|| anyhow::anyhow!("expected Naive outbound config"))?;
    anyhow::ensure!(
        config.udp_over_tcp,
        "NaiveProxy UDP requires udp_over_tcp: true"
    );
    node.validate_protocol()?;
    let uot_addr = SocketAddr::from(([0; 4], 0));
    let stream = match runtime.map(|rt| &rt.runtime) {
        Some(crate::runtime::ProtocolRuntime::Naive(pool)) => {
            honk_proto_naive::dial_pooled_stream(
                pool,
                node,
                uot_addr,
                Some(super::uot::MAGIC_ADDRESS),
                config,
                connect_timeout,
                crate::proxy::retain_typed_io_error,
            )
            .await?
        }
        _ => {
            honk_proto_naive::dial_cold_stream(
                node,
                None,
                uot_addr,
                Some(super::uot::MAGIC_ADDRESS),
                config,
                connect_timeout,
                crate::proxy::retain_typed_io_error,
            )
            .await?
        }
    };
    let request = super::uot::request(false, target, target_domain)?;
    Ok(Arc::new(super::uot::StreamUotTransport::new(
        stream,
        target,
        target_domain.map(Box::from),
        request,
        None,
        None,
    )))
}

/// NaiveProxy outbound handler (HTTP/2 CONNECT + Chrome TLS + padding).
#[derive(Default)]
pub struct NaiveProxyHandler;

impl NaiveProxyHandler {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl TcpOutbound for NaiveProxyHandler {
    fn confirms_target_on_open(&self) -> bool {
        true
    }

    async fn dial(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        #[cfg(feature = "with-naive-outbound")]
        {
            honk_proto_naive::dial_naive_tcp(
                node,
                target,
                target_domain,
                connect_timeout,
                crate::proxy::retain_typed_io_error,
            )
            .await
        }
        #[cfg(not(feature = "with-naive-outbound"))]
        {
            let _ = (node, target, target_domain, connect_timeout);
            Err(naive_disabled_error())
        }
    }

    async fn dial_with_tcp(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        tcp: TcpStream,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        #[cfg(feature = "with-naive-outbound")]
        {
            honk_proto_naive::dial_naive_with_tcp(
                node,
                target,
                target_domain,
                tcp,
                connect_timeout,
                crate::proxy::retain_typed_io_error,
            )
            .await
        }
        #[cfg(not(feature = "with-naive-outbound"))]
        {
            let _ = (node, target, target_domain, tcp, connect_timeout);
            Err(naive_disabled_error())
        }
    }

    async fn dial_runtime(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        #[cfg(feature = "with-naive-outbound")]
        {
            let node = runtime.node.as_ref();
            let config = node
                .naive()
                .ok_or_else(|| anyhow::anyhow!("expected Naive outbound config"))?;
            node.validate_protocol()?;
            let crate::runtime::ProtocolRuntime::Naive(pool) = &runtime.runtime else {
                return self
                    .dial(node, target, target_domain, connect_timeout)
                    .await;
            };

            let wrapped = honk_proto_naive::dial_pooled_stream(
                pool,
                node,
                target,
                target_domain,
                config,
                connect_timeout,
                crate::proxy::retain_typed_io_error,
            )
            .await?;
            Ok(ProxyStream {
                stream: wrapped,
                target_addr: target,
                target_domain: target_domain.map(str::to_owned),
            })
        }
        #[cfg(not(feature = "with-naive-outbound"))]
        {
            let _ = (runtime, target, target_domain, connect_timeout);
            Err(naive_disabled_error())
        }
    }

    async fn dial_over(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        carrier: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        target_domain: Option<&str>,
        options: TunnelDialOptions,
    ) -> anyhow::Result<ProxyStream> {
        #[cfg(feature = "with-naive-outbound")]
        {
            honk_proto_naive::dial_naive_over(
                runtime.node.as_ref(),
                carrier,
                target,
                target_domain,
                options.connect_timeout,
            )
            .await
        }
        #[cfg(not(feature = "with-naive-outbound"))]
        {
            let _ = (runtime, carrier, target, target_domain, options);
            Err(naive_disabled_error())
        }
    }
}

#[async_trait]
impl WarmableOutbound for NaiveProxyHandler {
    async fn warm(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        connect_timeout: Duration,
        _requirement: WarmRequirement,
    ) -> anyhow::Result<()> {
        #[cfg(feature = "with-naive-outbound")]
        {
            let crate::runtime::ProtocolRuntime::Naive(pool) = &runtime.runtime else {
                return Ok(());
            };
            honk_proto_naive::warm_naive_pool(
                pool,
                runtime.node.as_ref(),
                connect_timeout,
                crate::proxy::retain_typed_io_error,
            )
            .await
        }
        #[cfg(not(feature = "with-naive-outbound"))]
        {
            let _ = (runtime, connect_timeout);
            Err(naive_disabled_error())
        }
    }
}

#[async_trait]
impl SharedSourceOutbound for NaiveProxyHandler {
    async fn prepare_shared_source(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
        speculative: bool,
    ) -> anyhow::Result<PreparedUdpTransport<dyn MultiTargetTransport>> {
        let _ = speculative;
        #[cfg(feature = "with-naive-outbound")]
        {
            let transport = open_uot_transport(
                runtime.node.as_ref(),
                Some(&runtime),
                target,
                target_domain,
                connect_timeout,
            )
            .await?;
            crate::runtime::flow_observation::milestone(
                crate::runtime::flow_observation::Milestone::TransportReady,
            );
            Ok(PreparedUdpTransport::ready(
                transport as Arc<dyn MultiTargetTransport>,
            ))
        }
        #[cfg(not(feature = "with-naive-outbound"))]
        {
            let _ = (runtime, target, target_domain, connect_timeout);
            Err(naive_disabled_error())
        }
    }
}

#[async_trait]
impl PacketOutbound for NaiveProxyHandler {
    async fn dial_udp_transport(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        #[cfg(feature = "with-naive-outbound")]
        {
            let transport =
                open_uot_transport(node, None, target, target_domain, connect_timeout).await?;
            crate::runtime::flow_observation::milestone(
                crate::runtime::flow_observation::Milestone::TransportReady,
            );
            Ok(transport)
        }
        #[cfg(not(feature = "with-naive-outbound"))]
        {
            let _ = (node, target, target_domain, connect_timeout);
            Err(naive_disabled_error())
        }
    }

    async fn dial_udp_transport_runtime(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        #[cfg(feature = "with-naive-outbound")]
        {
            let transport = open_uot_transport(
                runtime.node.as_ref(),
                Some(&runtime),
                target,
                target_domain,
                connect_timeout,
            )
            .await?;
            crate::runtime::flow_observation::milestone(
                crate::runtime::flow_observation::Milestone::TransportReady,
            );
            Ok(transport)
        }
        #[cfg(not(feature = "with-naive-outbound"))]
        {
            let _ = (runtime, target, target_domain, connect_timeout);
            Err(naive_disabled_error())
        }
    }
}

#[async_trait]
impl ProbeableOutbound for NaiveProxyHandler {}
