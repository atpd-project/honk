use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use async_trait::async_trait;
use honk_config::node::Node;

use crate::proxy::{
    PacketOutbound, PacketTransport, PreparedUdpTransport, ProbeableOutbound, ProxyStream,
    TcpOutbound, WarmRequirement, WarmableOutbound,
};

#[cfg(test)]
pub(in crate::proxy) use honk_transport::h3_wire::h3;
#[cfg(not(test))]
pub(in crate::proxy) mod h3 {}

#[cfg(test)]
pub(in crate::proxy) mod wire {
    pub use honk_transport::h3_wire::varint::{read_varint_stream, write_varint};
}
#[cfg(not(test))]
pub(in crate::proxy) mod wire {}

fn hysteria2_disabled_error() -> anyhow::Error {
    anyhow::anyhow!("Hysteria2 outbound is disabled (build without `with-quic` feature)")
}

#[cfg(windows)]
pub(crate) fn is_tcp_stream(_stream: &dyn crate::proxy::AsyncReadWrite) -> bool {
    false
}

#[derive(Debug)]
pub struct Hy2UdpTransport {
    target: SocketAddr,
}

#[async_trait]
impl PacketTransport for Hy2UdpTransport {
    fn relay_addr(&self) -> SocketAddr {
        self.target
    }

    async fn send_packet(&self, _data: &[u8]) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            hysteria2_disabled_error(),
        ))
    }

    async fn recv_packet(&self, _buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            hysteria2_disabled_error(),
        ))
    }
}

impl Hy2UdpTransport {
    pub fn server_addr(&self) -> SocketAddr {
        self.target
    }

    pub async fn send_to(
        &self,
        _target: SocketAddr,
        _target_domain: Option<&str>,
        _data: &[u8],
        _admitted: Option<&AtomicBool>,
    ) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            hysteria2_disabled_error(),
        ))
    }
}

#[derive(Debug, Default, Clone)]
pub struct Hysteria2Handler;

impl Hysteria2Handler {
    pub fn new() -> Self {
        Self
    }

    pub async fn prepare_udp_source(
        &self,
        _runtime: Arc<crate::runtime::NodeRuntime>,
        _target: SocketAddr,
        _target_domain: Option<&str>,
        _connect_timeout: Duration,
        _speculative: bool,
    ) -> anyhow::Result<PreparedUdpTransport<Hy2UdpTransport>> {
        Err(hysteria2_disabled_error())
    }
}

#[async_trait]
impl WarmableOutbound for Hysteria2Handler {
    async fn warm(
        &self,
        _runtime: Arc<crate::runtime::NodeRuntime>,
        _connect_timeout: Duration,
        _requirement: WarmRequirement,
    ) -> anyhow::Result<()> {
        Err(hysteria2_disabled_error())
    }
}

#[async_trait]
impl TcpOutbound for Hysteria2Handler {
    async fn dial(
        &self,
        _node: &Node,
        _target: SocketAddr,
        _target_domain: Option<&str>,
        _connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        Err(hysteria2_disabled_error())
    }

    async fn dial_runtime(
        &self,
        _runtime: Arc<crate::runtime::NodeRuntime>,
        _target: SocketAddr,
        _target_domain: Option<&str>,
        _connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        Err(hysteria2_disabled_error())
    }

    async fn dial_with_tcp(
        &self,
        _node: &Node,
        _target: SocketAddr,
        _target_domain: Option<&str>,
        _tcp: tokio::net::TcpStream,
        _connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        Err(hysteria2_disabled_error())
    }
}

#[async_trait]
impl PacketOutbound for Hysteria2Handler {
    async fn dial_udp_transport(
        &self,
        _node: &Node,
        _target: SocketAddr,
        _target_domain: Option<&str>,
        _connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        Err(hysteria2_disabled_error())
    }

    async fn dial_udp_transport_runtime(
        &self,
        _runtime: Arc<crate::runtime::NodeRuntime>,
        _target: SocketAddr,
        _target_domain: Option<&str>,
        _connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        Err(hysteria2_disabled_error())
    }

    async fn dial_udp_transport_speculative_runtime(
        &self,
        _runtime: Arc<crate::runtime::NodeRuntime>,
        _target: SocketAddr,
        _target_domain: Option<&str>,
        _connect_timeout: Duration,
    ) -> anyhow::Result<PreparedUdpTransport> {
        Err(hysteria2_disabled_error())
    }
}

#[async_trait]
impl ProbeableOutbound for Hysteria2Handler {
    async fn test_connectivity(&self, _node: &Node) -> bool {
        false
    }
}
