//! ShadowTLS v3 outbound handler adapter.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use honk_config::node::Node;
use tokio::net::TcpStream;

use super::{AsyncReadWrite, ProbeableOutbound, ProxyStream, TcpOutbound, TunnelDialOptions};

/// ShadowTLS v3 standalone/chainable outbound handler.
#[derive(Default)]
pub struct ShadowTlsHandler;

impl ShadowTlsHandler {
    pub fn new() -> Self {
        Self
    }
}

/// Wraps a Shadowsocks transport stream with ShadowTLS v3 (`plugin: shadow-tls`).
pub(crate) async fn wrap_shadow_tls_plugin(
    node_name: &str,
    carrier: Box<dyn AsyncReadWrite>,
    host: &str,
    password: &str,
    connect_timeout: Duration,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    honk_proto_shadowtls::wrap_shadow_tls_plugin(
        node_name,
        carrier,
        host,
        password,
        connect_timeout,
        crate::proxy::retain_typed_io_error,
    )
    .await
}

#[async_trait]
impl TcpOutbound for ShadowTlsHandler {
    async fn dial(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        honk_proto_shadowtls::dial_tcp(
            node,
            target,
            target_domain,
            connect_timeout,
            crate::proxy::retain_typed_io_error,
        )
        .await
    }

    async fn dial_with_tcp(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        server: TcpStream,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        honk_proto_shadowtls::dial_with_tcp(
            node,
            target,
            target_domain,
            server,
            connect_timeout,
            crate::proxy::retain_typed_io_error,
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
        honk_proto_shadowtls::dial_carrier(
            runtime.node.as_ref(),
            carrier,
            target,
            target_domain,
            options.connect_timeout,
            false,
            crate::proxy::retain_typed_io_error,
        )
        .await
    }
}

#[async_trait]
impl ProbeableOutbound for ShadowTlsHandler {}

#[cfg(test)]
mod tests {
    use super::*;
    use honk_config::node::{HttpConfig, OutboundConfig, ShadowsocksConfig, TlsOptions};
    use honk_config::types::NodeProtocol;
    use honk_proto_shadowtls::test_support::{accept_shadow_tls_server, shadow_tls_node};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn shadow_tls_chain_and_shadowsocks_plugin_round_trip() {
        // Verify Chain([ShadowTls, Http]) end-to-end tunnel handoff.
        let chain_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let chain_addr = chain_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (tcp, _) = chain_listener.accept().await.unwrap();
            let mut st = accept_shadow_tls_server(tcp, "chain-secret").await.unwrap();
            let mut req = [0u8; 64];
            let n = st.read(&mut req).await.unwrap();
            let req_str = std::str::from_utf8(&req[..n]).unwrap();
            assert!(req_str.starts_with("CONNECT 127.0.0.1:8080 HTTP/1.1\r\n"));
            st.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            st.flush().await.unwrap();
            let mut msg = [0u8; 4];
            st.read_exact(&mut msg).await.unwrap();
            assert_eq!(&msg, b"echo");
            st.write_all(b"back").await.unwrap();
            st.flush().await.unwrap();
        });

        let hop0 = shadow_tls_node(chain_addr.port(), "chain-secret", "localhost", true);
        let mut hop1 = Node {
            name: "http-over-st".into(),
            address: "127.0.0.1:80".into(),
            host: "127.0.0.1".into(),
            port: 80,
            outbound: OutboundConfig::Http(HttpConfig::default()),
            ..Default::default()
        };
        hop1.id = hop1.derive_id();
        let chain = Node::chain_from_nodes("st-http", &[&hop0, &hop1]).unwrap();
        let generation = Arc::new(
            crate::runtime::OutboundRuntimeRegistry::build(&[chain.clone(), hop0, hop1]).unwrap(),
        );
        let registry = crate::proxy::registry::ProxyRegistry::default_resolver().unwrap();
        let target = SocketAddr::from(([127, 0, 0, 1], 8080));
        let mut tunneled = registry
            .dial_runtime(generation, chain.id, target, None, Duration::from_secs(5))
            .await
            .unwrap();
        tunneled.stream.write_all(b"echo").await.unwrap();
        tunneled.stream.flush().await.unwrap();
        let mut res = [0u8; 4];
        tunneled.stream.read_exact(&mut res).await.unwrap();
        assert_eq!(&res, b"back");

        // Verify Shadowsocks plugin=shadow-tls carries SS ciphertext over ShadowTLS v3.
        let ss_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ss_addr = ss_listener.local_addr().unwrap();
        let ss_server = tokio::spawn(async move {
            let (tcp, _) = ss_listener.accept().await.unwrap();
            let _ = accept_shadow_tls_server(tcp, "plugin-secret").await;
        });
        let mut ss_node = Node {
            name: "ss-st-plugin".into(),
            address: ss_addr.to_string(),
            host: "127.0.0.1".into(),
            port: ss_addr.port(),
            outbound: OutboundConfig::Shadowsocks(ShadowsocksConfig {
                encryption: Some("aes-128-gcm".into()),
                password: Some("ss-secret".into()),
                plugin: Some("shadow-tls".into()),
                plugin_opts: Some("password=plugin-secret;host=localhost".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        ss_node.id = ss_node.derive_id();
        assert_eq!(ss_node.protocol(), NodeProtocol::SS);
        assert!(
            crate::proxy::shadowsocks::ShadowsocksHandler::new()
                .dial(&ss_node, target, None, Duration::from_secs(5))
                .await
                .is_err(),
            "shadow-tls plugin must reject untrusted self-signed certificate"
        );
        let _ = ss_server.await;

        let plugin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let plugin_addr = plugin_listener.local_addr().unwrap();
        let plugin_server = tokio::spawn(async move {
            let (tcp, _) = plugin_listener.accept().await.unwrap();
            let mut st = accept_shadow_tls_server(tcp, "plugin-secret")
                .await
                .unwrap();
            let mut msg = [0u8; 6];
            st.read_exact(&mut msg).await.unwrap();
            assert_eq!(&msg, b"plugin");
            st.write_all(b"ok").await.unwrap();
            st.flush().await.unwrap();
        });
        let tcp = tokio::net::TcpStream::connect(plugin_addr).await.unwrap();
        let tls_opts = TlsOptions {
            enabled: true,
            sni: Some("localhost".into()),
            skip_cert_verify: true,
            ..Default::default()
        };
        let mut wrapped = honk_proto_shadowtls::wrap_shadow_tls_plugin_with_tls(
            "ss-st-plugin",
            Box::new(tcp),
            &tls_opts,
            "localhost",
            "plugin-secret",
            Duration::from_secs(5),
            crate::proxy::retain_typed_io_error,
        )
        .await
        .unwrap();
        wrapped.write_all(b"plugin").await.unwrap();
        wrapped.flush().await.unwrap();
        let mut reply = [0u8; 2];
        wrapped.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ok");
        plugin_server.await.unwrap();
    }
}
