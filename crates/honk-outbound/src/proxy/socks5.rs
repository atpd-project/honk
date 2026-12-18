//! SOCKS4/4a/5 outbound handler adapter.

use async_trait::async_trait;
use honk_config::node::Node;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpStream;

#[cfg(test)]
use honk_config::node::SocksVersion;
#[cfg(test)]
use honk_proto_socks::*;
#[cfg(test)]
use std::io;
#[cfg(test)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(test)]
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
#[cfg(test)]
use tokio::net::UdpSocket;

use super::{
    AsyncReadWrite, MultiTargetTransport, PacketOutbound, PacketTransport, PreparedUdpTransport,
    ProbeableOutbound, ProxyStream, SharedSourceOutbound, TcpOutbound, TunnelDialOptions,
};

/// Full SOCKS5 proxy handler.
#[derive(Default)]
pub struct Socks5Handler;

impl Socks5Handler {
    pub fn new() -> Self {
        Self
    }

    #[cfg(test)]
    fn username_password_auth_request(username: &str, password: &str) -> anyhow::Result<Vec<u8>> {
        honk_proto_socks::username_password_auth_request(username, password)
    }

    #[cfg(test)]
    async fn handshake<S: AsyncRead + AsyncWrite + Unpin + ?Sized>(
        stream: &mut S,
        target: SocketAddr,
        target_domain: Option<&str>,
        username: Option<&str>,
        password: Option<&str>,
    ) -> anyhow::Result<()> {
        honk_proto_socks::handshake_with_timeout(
            stream,
            target,
            target_domain,
            username,
            password,
            std::time::Duration::from_secs(5),
        )
        .await
    }

    #[cfg(test)]
    async fn handshake_with_timeout<S: AsyncRead + AsyncWrite + Unpin + ?Sized>(
        stream: &mut S,
        target: SocketAddr,
        target_domain: Option<&str>,
        username: Option<&str>,
        password: Option<&str>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<()> {
        honk_proto_socks::handshake_with_timeout(
            stream,
            target,
            target_domain,
            username,
            password,
            connect_timeout,
        )
        .await
    }

    #[cfg(test)]
    async fn socks4_handshake_with_timeout<S: AsyncRead + AsyncWrite + Unpin + ?Sized>(
        stream: &mut S,
        target: SocketAddr,
        target_domain: Option<&str>,
        userid: Option<&str>,
        is_4a: bool,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<()> {
        honk_proto_socks::socks4_handshake_with_timeout(
            stream,
            target,
            target_domain,
            userid,
            is_4a,
            connect_timeout,
        )
        .await
    }

    #[cfg(test)]
    async fn udp_associate(
        stream: &mut TcpStream,
        username: Option<&str>,
        password: Option<&str>,
    ) -> anyhow::Result<SocketAddr> {
        let peer_ip = stream.peer_addr().ok().map(|addr| addr.ip());
        honk_proto_socks::udp_associate_with_timeout(
            stream,
            peer_ip,
            username,
            password,
            std::time::Duration::from_secs(5),
        )
        .await
    }

    #[cfg(test)]
    async fn udp_association(
        node: &Node,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<(UdpSocket, SocketAddr, Box<dyn AsyncReadWrite>)> {
        honk_proto_socks::udp_association(node, connect_timeout).await
    }

    async fn open_uot_transport(
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<Arc<super::uot::StreamUotTransport>> {
        let config = node.socks5().unwrap();
        let addr = format!("{}:{}", node.host(), node.port);
        let stream = crate::dialer::OutboundDialer::from_node(node, connect_timeout)
            .connect_proxy_tcp(&addr)
            .await?;
        let mut stream = Box::new(stream);
        let uot_addr = SocketAddr::from(([0; 4], 0));
        honk_proto_socks::handshake_with_timeout(
            &mut stream,
            uot_addr,
            Some(super::uot::MAGIC_ADDRESS),
            config.username.as_deref(),
            config.password.as_deref(),
            connect_timeout,
        )
        .await?;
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
}

#[async_trait]
impl TcpOutbound for Socks5Handler {
    fn confirms_target_on_open(&self) -> bool {
        true
    }

    async fn dial(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<ProxyStream> {
        honk_proto_socks::dial_tcp(node, target, target_domain, connect_timeout).await
    }

    async fn dial_with_tcp(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        stream: TcpStream,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<ProxyStream> {
        honk_proto_socks::dial_with_tcp(node, target, target_domain, stream, connect_timeout).await
    }

    async fn dial_over(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        carrier: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        target_domain: Option<&str>,
        options: TunnelDialOptions,
    ) -> anyhow::Result<ProxyStream> {
        honk_proto_socks::dial_over(
            runtime.node.as_ref(),
            carrier,
            target,
            target_domain,
            options.connect_timeout,
        )
        .await
    }
}

#[async_trait]
impl SharedSourceOutbound for Socks5Handler {
    async fn prepare_shared_source(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
        speculative: bool,
    ) -> anyhow::Result<PreparedUdpTransport<dyn MultiTargetTransport>> {
        let _ = speculative;
        let config = runtime.node.socks5().unwrap();
        if !config.version.is_v5() {
            anyhow::bail!("SOCKS4/4a does not support UDP");
        }
        if config.udp_over_tcp {
            let transport = Self::open_uot_transport(
                runtime.node.as_ref(),
                target,
                target_domain,
                connect_timeout,
            )
            .await?;
            crate::runtime::flow_observation::milestone(
                crate::runtime::flow_observation::Milestone::TransportReady,
            );
            return Ok(PreparedUdpTransport::ready(
                transport as Arc<dyn MultiTargetTransport>,
            ));
        }
        // Publishes no node state, so a losing preparation just drops the
        // control stream and socket.
        let transport = honk_proto_socks::open_udp(
            runtime.node.as_ref(),
            target,
            target_domain,
            connect_timeout,
        )
        .await?;
        Ok(PreparedUdpTransport::ready(Arc::new(transport)))
    }
}

#[async_trait]
impl PacketOutbound for Socks5Handler {
    async fn dial_udp_transport(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        let config = node.socks5().unwrap();
        if !config.version.is_v5() {
            anyhow::bail!("SOCKS4/4a does not support UDP");
        }
        if config.udp_over_tcp {
            let transport =
                Self::open_uot_transport(node, target, target_domain, connect_timeout).await?;
            crate::runtime::flow_observation::milestone(
                crate::runtime::flow_observation::Milestone::TransportReady,
            );
            return Ok(transport);
        }
        let transport =
            honk_proto_socks::open_udp(node, target, target_domain, connect_timeout).await?;
        crate::runtime::flow_observation::milestone(
            crate::runtime::flow_observation::Milestone::TransportReady,
        );
        Ok(Arc::new(transport))
    }
}

#[async_trait]
impl ProbeableOutbound for Socks5Handler {}

#[cfg(test)]
mod tests;
