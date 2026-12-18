//! Direct (bypass) TCP and UDP outbound dialing primitives.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use honk_adapter::UdpSocketTransport;
use honk_config::node::Node;
use honk_transport::ProxyStream;
use honk_transport::admission::admit_physical_dial;
use honk_transport::dialer::{Dialer as _, OutboundDialer};
use honk_transport::flow_observation::{Milestone, milestone};
use tracing::debug;

pub use honk_adapter::DirectMark;

const _: () = assert!(DirectMark::CLASSIFIED_MARK == honk_ebpf_common::CLASSIFIED_MARK);

/// Establish a direct TCP connection using `dialer` under physical dial admission.
pub async fn dial_direct_tcp(
    target: SocketAddr,
    dialer: &OutboundDialer,
) -> anyhow::Result<ProxyStream> {
    debug!("Direct dial to {}", target);
    let stream = admit_physical_dial(dialer.dial_tcp_addr(target)).await?;
    milestone(Milestone::TransportReady);
    milestone(Milestone::TargetConfirmed);
    Ok(ProxyStream {
        stream: Box::new(stream),
        target_addr: target,
        target_domain: None,
    })
}

/// Establish a direct TCP connection using `node`'s dialer options.
pub async fn dial_direct_tcp_node(
    node: &Node,
    target: SocketAddr,
    connect_timeout: Duration,
) -> anyhow::Result<ProxyStream> {
    let dialer = OutboundDialer::from_node(node, connect_timeout);
    dial_direct_tcp(target, &dialer).await
}

/// Establish a direct TCP connection with an explicit or default bypass socket mark.
/// A routed mark replaces, rather than augments, the global bypass mark.
pub async fn dial_direct_tcp_marked(
    node: &Node,
    target: SocketAddr,
    mark: Option<DirectMark>,
    connect_timeout: Duration,
) -> anyhow::Result<ProxyStream> {
    let mark = mark.map_or_else(honk_transport::util::bypass_mark, DirectMark::socket_mark);
    let dialer = OutboundDialer::from_node_with_mark(node, Some(mark), connect_timeout);
    dial_direct_tcp(target, &dialer).await
}

/// Bind an unpooled direct UDP socket using `dialer`.
pub fn dial_direct_udp(
    target: SocketAddr,
    dialer: &OutboundDialer,
) -> anyhow::Result<Arc<UdpSocketTransport>> {
    debug!("Direct UDP to {}", target);
    let bind_addr = SocketAddr::new(
        if target.is_ipv4() {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        },
        0,
    );
    let socket = dialer.bind_udp(bind_addr)?;
    milestone(Milestone::TransportReady);
    Ok(Arc::new(UdpSocketTransport::new(Arc::new(socket), target)))
}

/// Bind an unpooled direct UDP socket using `node`'s dialer options.
pub fn dial_direct_udp_node(
    node: &Node,
    target: SocketAddr,
    connect_timeout: Duration,
) -> anyhow::Result<Arc<UdpSocketTransport>> {
    let dialer = OutboundDialer::from_node(node, connect_timeout);
    dial_direct_udp(target, &dialer)
}

/// Create an unpooled direct UDP flow with its mark set before the first send.
pub fn dial_direct_udp_marked(
    target: SocketAddr,
    mark: Option<DirectMark>,
) -> anyhow::Result<Arc<UdpSocketTransport>> {
    let mark = mark.map_or_else(honk_transport::util::bypass_mark, DirectMark::socket_mark);
    let dialer =
        OutboundDialer::from_node_with_mark(&Node::default(), Some(mark), Duration::from_secs(5));
    dial_direct_udp(target, &dialer)
}
