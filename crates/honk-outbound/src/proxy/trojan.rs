//! Trojan proxy handler adapter delegating protocol framing and UDP transport
//! to `honk-proto-trojan`.

use async_trait::async_trait;
use honk_config::node::Node;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpStream;

use honk_proto_trojan::{
    TrojanUdpTransport, build_request_header, finish_udp_stream, send_tcp_request,
};

#[cfg(test)]
use honk_proto_trojan::hex_sha224;

use super::{
    AsyncReadWrite, MultiTargetTransport, PacketOutbound, PacketTransport, PreparedUdpTransport,
    ProbeableOutbound, ProxyStream, SharedSourceOutbound, TcpOutbound, TunnelDialOptions,
    WarmRequirement, WarmableOutbound,
};

fn wrap_hop_framing_error(index: usize, error: std::io::Error) -> std::io::Error {
    let error = std::io::Error::new(error.kind(), super::NodeFailure(error.into()));
    super::error::HopIoFailure::io(index, error, false)
}

/// Trojan proxy handler.
#[derive(Debug, Default, Clone, Copy)]
pub struct TrojanHandler;

impl TrojanHandler {
    pub fn new() -> Self {
        Self
    }

    async fn dial_stream(
        node: &Node,
        runtime: Option<&Arc<crate::runtime::NodeRuntime>>,
        target: SocketAddr,
        target_domain: Option<&str>,
        tcp: Option<TcpStream>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<ProxyStream> {
        let password = node.trojan().unwrap().password.as_deref().unwrap_or("");
        let header = build_request_header(password, target, target_domain)?;
        let (stream, preparation) =
            super::transport::prepare_transport(node, runtime, tcp, connect_timeout).await?;
        preparation.commit()?;
        send_tcp_request(node, stream, &header, target, target_domain).await
    }

    async fn dial_mux_carrier(
        runtime: Arc<crate::runtime::NodeRuntime>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
        let (mux_addr, mux_domain) = super::mux::physical_target();
        let stream = Self::dial_stream(
            &runtime.node,
            Some(&runtime),
            mux_addr,
            Some(mux_domain),
            None,
            connect_timeout,
        )
        .await?;
        Ok(stream.stream)
    }

    async fn dial_udp_stream(
        node: &Node,
        runtime: Option<&Arc<crate::runtime::NodeRuntime>>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        Self::prepare_udp_stream(node, runtime, target, target_domain, connect_timeout, false)
            .await?
            .commit()
            .await
    }

    async fn prepare_udp_stream(
        node: &Node,
        runtime: Option<&Arc<crate::runtime::NodeRuntime>>,
        target: SocketAddr,
        domain: Option<&str>,
        timeout: std::time::Duration,
        speculative: bool,
    ) -> anyhow::Result<PreparedUdpTransport> {
        if !crate::descriptor::network_allows_udp(node) {
            anyhow::bail!(
                "Trojan UDP: node network {:?} does not include \"udp\"",
                node.network()
            );
        }
        if let Some(mux) = runtime.and_then(|rt| rt.mux.as_ref()) {
            return mux
                .prepare_udp(
                    runtime.unwrap(),
                    target,
                    domain,
                    timeout,
                    speculative,
                    |t| t as Arc<dyn PacketTransport>,
                    Self::dial_mux_carrier,
                )
                .await;
        }
        if node.trojan().unwrap().multiplex.enabled {
            let domain_owned = domain.map(str::to_owned);
            let transport = super::mux::dial_cold_udp(
                node,
                target,
                domain,
                timeout,
                move |rt, target, _, timeout| {
                    let domain_owned = domain_owned.clone();
                    Box::pin(async move {
                        rt.mux
                            .as_ref()
                            .unwrap()
                            .prepare_udp(
                                &rt,
                                target,
                                domain_owned.as_deref(),
                                timeout,
                                false,
                                |t| t as Arc<dyn PacketTransport>,
                                Self::dial_mux_carrier,
                            )
                            .await?
                            .commit()
                            .await
                    })
                },
            )
            .await?;
            return Ok(PreparedUdpTransport::ready(transport));
        }
        let (transport, preparation) =
            Self::open_udp_stream(node, runtime, target, domain, timeout).await?;
        Ok(Self::commit_udp_stream(
            transport as Arc<dyn PacketTransport>,
            preparation,
        ))
    }

    pub(crate) async fn prepare_udp_source(
        runtime: &Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        domain: Option<&str>,
        timeout: std::time::Duration,
    ) -> anyhow::Result<PreparedUdpTransport<dyn MultiTargetTransport>> {
        if !crate::descriptor::network_allows_udp(&runtime.node) {
            anyhow::bail!(
                "Trojan UDP: node network {:?} does not include \"udp\"",
                runtime.node.network()
            );
        }
        if let Some(mux) = &runtime.mux {
            return mux
                .prepare_udp(
                    runtime,
                    target,
                    domain,
                    timeout,
                    false,
                    |t| t as Arc<dyn MultiTargetTransport>,
                    Self::dial_mux_carrier,
                )
                .await;
        }
        let (transport, preparation) =
            Self::open_udp_stream(&runtime.node, Some(runtime), target, domain, timeout).await?;
        Ok(Self::commit_udp_stream(
            transport as Arc<dyn MultiTargetTransport>,
            preparation,
        ))
    }

    async fn open_udp_stream(
        node: &Node,
        runtime: Option<&Arc<crate::runtime::NodeRuntime>>,
        target: SocketAddr,
        domain: Option<&str>,
        timeout: std::time::Duration,
    ) -> anyhow::Result<(
        Arc<TrojanUdpTransport>,
        super::transport::TransportPreparation,
    )> {
        if !crate::descriptor::network_allows_udp(node) {
            anyhow::bail!(
                "Trojan UDP: node network {:?} does not include \"udp\"",
                node.network()
            );
        }
        let (control, preparation) =
            super::transport::prepare_transport(node, runtime, None, timeout).await?;
        let tls_handoff = super::chain::native_udp_writer_handoff(node);
        let transport = Self::finish_udp(node, target, domain, control, tls_handoff).await?;
        Ok((transport, preparation))
    }

    async fn open_udp_over(
        node: &Node,
        carrier: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        domain: Option<&str>,
        options: TunnelDialOptions,
    ) -> anyhow::Result<Arc<TrojanUdpTransport>> {
        if !node.supports_tunneled_udp() {
            return Err(super::TunnelUnsupported("trojan udp").into());
        }
        let control = super::transport::wrap_tunnel(node, carrier, options).await?;
        Self::finish_udp(node, target, domain, control, None).await
    }

    fn commit_udp_stream<T: ?Sized + Send + Sync + 'static>(
        transport: Arc<T>,
        preparation: super::transport::TransportPreparation,
    ) -> PreparedUdpTransport<T> {
        PreparedUdpTransport::new(async move {
            preparation.commit()?;
            Ok(transport)
        })
    }

    async fn finish_udp(
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        control: Box<dyn AsyncReadWrite>,
        native_tls_handoff: Option<bool>,
    ) -> anyhow::Result<Arc<TrojanUdpTransport>> {
        let exit = super::chain::UDP_EXIT_HOP.try_with(|exit| *exit).ok();
        let tls_handoff = exit.map(|exit| exit.tls_handoff).or(native_tls_handoff);
        let exit_framing = exit.map(|exit| {
            (
                exit.index,
                wrap_hop_framing_error as fn(usize, std::io::Error) -> std::io::Error,
            )
        });
        finish_udp_stream(
            node,
            target,
            target_domain,
            control,
            tls_handoff,
            exit_framing,
        )
        .await
    }
}

#[async_trait]
impl TcpOutbound for TrojanHandler {
    async fn dial(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<ProxyStream> {
        if node.trojan().unwrap().multiplex.enabled {
            let domain = target_domain.map(str::to_owned);
            return super::mux::dial_cold_tcp(
                node,
                target,
                target_domain,
                connect_timeout,
                move |rt, target, _, timeout| {
                    let domain = domain.clone();
                    Box::pin(async move {
                        rt.mux
                            .as_ref()
                            .unwrap()
                            .dial_tcp(
                                &rt,
                                target,
                                domain.as_deref(),
                                timeout,
                                Self::dial_mux_carrier,
                            )
                            .await
                    })
                },
            )
            .await;
        }
        Self::dial_stream(node, None, target, target_domain, None, connect_timeout).await
    }

    async fn dial_with_tcp(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        tcp: TcpStream,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<ProxyStream> {
        anyhow::ensure!(
            !node.trojan().unwrap().multiplex.enabled,
            "Trojan multiplex cannot reuse supplied raw TCP"
        );
        Self::dial_stream(
            node,
            None,
            target,
            target_domain,
            Some(tcp),
            connect_timeout,
        )
        .await
    }

    async fn dial_runtime(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<ProxyStream> {
        if let Some(mux) = &runtime.mux {
            return mux
                .dial_tcp(
                    &runtime,
                    target,
                    target_domain,
                    connect_timeout,
                    Self::dial_mux_carrier,
                )
                .await;
        }
        Self::dial_stream(
            &runtime.node,
            Some(&runtime),
            target,
            target_domain,
            None,
            connect_timeout,
        )
        .await
    }

    async fn dial_over(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        carrier: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        target_domain: Option<&str>,
        options: TunnelDialOptions,
    ) -> anyhow::Result<ProxyStream> {
        let node = &runtime.node;
        let password = node.trojan().unwrap().password.as_deref().unwrap_or("");
        let header = build_request_header(password, target, target_domain)?;
        let stream = super::transport::wrap_tunnel(node, carrier, options).await?;
        send_tcp_request(node, stream, &header, target, target_domain).await
    }
}

#[async_trait]
impl SharedSourceOutbound for TrojanHandler {
    async fn prepare_shared_source(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
        speculative: bool,
    ) -> anyhow::Result<PreparedUdpTransport<dyn MultiTargetTransport>> {
        let _ = speculative;
        Self::prepare_udp_source(&runtime, target, target_domain, connect_timeout).await
    }

    async fn prepare_shared_source_over(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        carrier: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        target_domain: Option<&str>,
        options: TunnelDialOptions,
    ) -> anyhow::Result<Arc<dyn MultiTargetTransport>> {
        Ok(Self::open_udp_over(&runtime.node, carrier, target, target_domain, options).await?)
    }
}

#[async_trait]
impl PacketOutbound for TrojanHandler {
    async fn dial_udp_transport(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        Self::dial_udp_stream(node, None, target, target_domain, connect_timeout).await
    }

    async fn dial_udp_transport_runtime(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        Self::dial_udp_stream(
            &runtime.node,
            Some(&runtime),
            target,
            target_domain,
            connect_timeout,
        )
        .await
    }

    async fn dial_udp_transport_speculative_runtime(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<PreparedUdpTransport> {
        Self::prepare_udp_stream(
            &runtime.node,
            Some(&runtime),
            target,
            target_domain,
            connect_timeout,
            true,
        )
        .await
    }

    async fn dial_udp_over(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        carrier: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        target_domain: Option<&str>,
        options: TunnelDialOptions,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        Ok(Self::open_udp_over(&runtime.node, carrier, target, target_domain, options).await?)
    }
}

#[async_trait]
impl WarmableOutbound for TrojanHandler {
    async fn warm(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        connect_timeout: std::time::Duration,
        _requirement: WarmRequirement,
    ) -> anyhow::Result<()> {
        if let Some(mux) = &runtime.mux {
            return mux
                .warm(&runtime, connect_timeout, Self::dial_mux_carrier)
                .await;
        }
        super::transport::xhttp::XhttpRuntime::warm(&runtime, connect_timeout).await
    }
}

#[async_trait]
impl ProbeableOutbound for TrojanHandler {}

#[cfg(test)]
mod tests {
    use super::*;
    use honk_config::types::NodeProtocol;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn test_pool_ready_streams_transport_gating() {
        let pool_ready_streams =
            crate::descriptor::descriptor(NodeProtocol::Trojan).pool_ready_streams;
        let mut node = Node {
            name: "t".into(),
            address: "127.0.0.1".into(),
            port: 443,
            outbound: honk_config::node::OutboundConfig::Trojan(Default::default()),
            ..Default::default()
        };
        node.transport_mut().unwrap().transport.clear();
        assert!(pool_ready_streams(&node));
        node.transport_mut().unwrap().transport = "tcp".into();
        assert!(pool_ready_streams(&node));
        node.transport_mut().unwrap().transport = "ws".into();
        assert!(!pool_ready_streams(&node));
        node.transport_mut().unwrap().transport = "grpc".into();
        assert!(!pool_ready_streams(&node));
    }

    #[tokio::test]
    async fn bare_tcp_grpc_flushes_trojan_header() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let target: SocketAddr = "93.184.216.34:80".parse().unwrap();
        let password = "pooled-secret";
        let expected = build_request_header(password, target, None).unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut connection = h2::server::handshake(tcp).await.unwrap();
            let (request, _respond) = connection
                .accept()
                .await
                .expect("gRPC request must arrive")
                .expect("gRPC headers must be valid");
            assert_eq!(request.uri().path(), "/pooled/Tun");
            let mut body = request.into_body();
            let driver = tokio::spawn(async move {
                while let Some(request) = connection.accept().await {
                    request.expect("subsequent gRPC request must be valid");
                }
            });

            let mut received = Vec::new();
            loop {
                let data = tokio::time::timeout(std::time::Duration::from_secs(5), body.data())
                    .await
                    .expect("flushed Trojan header must arrive")
                    .expect("gRPC request body must remain open")
                    .expect("gRPC DATA must be valid");
                received.extend_from_slice(&data);
                if received.len() >= 5 {
                    let message_len =
                        u32::from_be_bytes(received[1..5].try_into().unwrap()) as usize;
                    if received.len() >= 5 + message_len {
                        break;
                    }
                }
            }
            driver.abort();

            assert_eq!(received[0], 0, "gRPC message must be uncompressed");
            assert_eq!(
                u32::from_be_bytes(received[1..5].try_into().unwrap()) as usize,
                expected.len() + 2
            );
            assert_eq!(received[5], 0x0a, "protobuf payload must be bytes field 1");
            assert_eq!(received[6] as usize, expected.len());
            assert_eq!(&received[7..], expected.as_slice());
        });

        let mut node = Node {
            name: "trojan-grpc".into(),
            address: server_addr.ip().to_string(),
            port: server_addr.port(),
            outbound: honk_config::node::OutboundConfig::Trojan(honk_config::node::TrojanConfig {
                password: Some(password.into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let transport = node.transport_mut().unwrap();
        transport.transport = "grpc".into();
        transport.grpc_service = Some("pooled".into());

        let tcp = TcpStream::connect(server_addr).await.unwrap();
        let _stream = TrojanHandler::new()
            .dial_with_tcp(&node, target, None, tcp, std::time::Duration::from_secs(3))
            .await
            .unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn dial_over_sends_the_request_through_the_carrier() {
        let target: SocketAddr = "93.184.216.34:80".parse().unwrap();
        let password = "tunnel-secret";
        let (client, mut server) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let mut expected = b"e18a99df762a533a40db57010c34dde76778a0ca43091577bf581b2b".to_vec();
            expected.extend_from_slice(b"\r\n\x01\x03\x0bexample.com\x00\x50\r\nping");
            let mut request = vec![0; expected.len()];
            server.read_exact(&mut request).await.unwrap();
            assert_eq!(request, expected);
            server.write_all(b"pong").await.unwrap();
        });

        let mut node = Node {
            name: "trojan-tunnel".into(),
            address: "198.51.100.1:443".into(),
            host: "must-not-resolve.invalid".into(),
            port: 443,
            outbound: honk_config::node::OutboundConfig::Trojan(honk_config::node::TrojanConfig {
                password: Some(password.into()),
                tls: honk_config::node::TlsOptions {
                    enabled: false,
                    ..Default::default()
                },
                ..Default::default()
            }),
            ..Default::default()
        };
        node.id = node.derive_id();
        let runtime = crate::runtime::NodeRuntime::try_ephemeral(&node).unwrap();
        let mut stream = TrojanHandler::new()
            .dial_over(
                runtime,
                Box::new(client),
                target,
                Some("example.com"),
                TunnelDialOptions::new(std::time::Duration::from_secs(3)),
            )
            .await
            .unwrap();
        stream.stream.write_all(b"ping").await.unwrap();
        stream.stream.flush().await.unwrap();
        let mut reply = [0; 4];
        stream.stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong");
        server.await.unwrap();
    }
}

#[cfg(test)]
mod udp_transport_tests;
