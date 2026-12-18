//! HTTP and HTTPS CONNECT outbound handler adapter (HTTP/1.1, HTTP/2, HTTP/3).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use honk_config::node::Node;
use tokio::net::TcpStream;

pub(super) use honk_proto_http::{
    AbortOnDrop, H2ConnectStream, H2FlushDriverGuard, H2FlushState, H2FlushTrackIo, H3Session,
    basic_auth_header, dial_h3_session, format_authority, open_h2_connect_stream,
    open_h3_connect_stream,
};

use super::{AsyncReadWrite, ProbeableOutbound, ProxyStream, TcpOutbound, TunnelDialOptions};

/// HTTP/HTTPS CONNECT proxy handler supporting HTTP/1.1, HTTP/2, and HTTP/3.
#[derive(Default)]
pub struct HttpProxyHandler;

impl HttpProxyHandler {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl TcpOutbound for HttpProxyHandler {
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
        honk_proto_http::dial(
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
        tcp: TcpStream,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        honk_proto_http::dial_with_tcp(
            node,
            target,
            target_domain,
            tcp,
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
        honk_proto_http::dial_over(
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
impl ProbeableOutbound for HttpProxyHandler {}
