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

fn tuic_disabled_error() -> anyhow::Error {
    anyhow::anyhow!("TUIC outbound is disabled (build without `with-quic` feature)")
}

#[cfg(windows)]
pub(crate) fn is_tcp_stream(_stream: &dyn crate::proxy::AsyncReadWrite) -> bool {
    false
}

#[derive(Debug)]
pub struct TuicUdpTransport {
    target: SocketAddr,
}

#[async_trait]
impl PacketTransport for TuicUdpTransport {
    fn relay_addr(&self) -> SocketAddr {
        self.target
    }

    async fn send_packet(&self, _data: &[u8]) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            tuic_disabled_error(),
        ))
    }

    async fn recv_packet(&self, _buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            tuic_disabled_error(),
        ))
    }
}

impl TuicUdpTransport {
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
            tuic_disabled_error(),
        ))
    }
}

#[derive(Debug, Default, Clone)]
pub struct TuicHandler;

impl TuicHandler {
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
    ) -> anyhow::Result<PreparedUdpTransport<TuicUdpTransport>> {
        Err(tuic_disabled_error())
    }
}

#[async_trait]
impl WarmableOutbound for TuicHandler {
    async fn warm(
        &self,
        _runtime: Arc<crate::runtime::NodeRuntime>,
        _connect_timeout: Duration,
        _requirement: WarmRequirement,
    ) -> anyhow::Result<()> {
        Err(tuic_disabled_error())
    }
}

#[async_trait]
impl TcpOutbound for TuicHandler {
    async fn dial(
        &self,
        _node: &Node,
        _target: SocketAddr,
        _target_domain: Option<&str>,
        _connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        Err(tuic_disabled_error())
    }

    async fn dial_runtime(
        &self,
        _runtime: Arc<crate::runtime::NodeRuntime>,
        _target: SocketAddr,
        _target_domain: Option<&str>,
        _connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        Err(tuic_disabled_error())
    }

    async fn dial_with_tcp(
        &self,
        _node: &Node,
        _target: SocketAddr,
        _target_domain: Option<&str>,
        _tcp: tokio::net::TcpStream,
        _connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        Err(tuic_disabled_error())
    }
}

#[async_trait]
impl PacketOutbound for TuicHandler {
    async fn dial_udp_transport(
        &self,
        _node: &Node,
        _target: SocketAddr,
        _target_domain: Option<&str>,
        _connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        Err(tuic_disabled_error())
    }

    async fn dial_udp_transport_runtime(
        &self,
        _runtime: Arc<crate::runtime::NodeRuntime>,
        _target: SocketAddr,
        _target_domain: Option<&str>,
        _connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        Err(tuic_disabled_error())
    }

    async fn dial_udp_transport_speculative_runtime(
        &self,
        _runtime: Arc<crate::runtime::NodeRuntime>,
        _target: SocketAddr,
        _target_domain: Option<&str>,
        _connect_timeout: Duration,
    ) -> anyhow::Result<PreparedUdpTransport> {
        Err(tuic_disabled_error())
    }
}

#[async_trait]
impl ProbeableOutbound for TuicHandler {
    async fn test_connectivity(&self, _node: &Node) -> bool {
        false
    }
}
