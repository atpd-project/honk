//! Thin `NodeRuntime`-binding adapter over [`honk_transport::v2ray_transport`].

use std::io;
use std::sync::Arc;
use std::time::Duration;

use honk_config::node::Node;
use honk_transport::v2ray_transport::{self as inner, ErrorRetainer};
use tokio::net::TcpStream;

use super::AsyncReadWrite;

#[cfg(any(feature = "rprx", all(test, feature = "flow-observation")))]
pub(crate) use honk_transport::stream::write_request;
pub(crate) use honk_transport::{PrependStream, read_http1_head};
pub(crate) use inner::TransportPreparation;
#[cfg(feature = "rprx")]
pub(super) use inner::WsPeerEnd;
#[cfg(any(feature = "rprx", test))]
pub(crate) use inner::{MaybeFastTls, MaybeTls};
#[cfg(any(feature = "rprx", test))]
pub(super) use inner::{RelayTask, UploadEnd, relay_upload};

fn keep_owned_io_error(error: &io::Error) -> bool {
    super::error::io_node_failure(error) || super::io_target_failure(error)
}

pub(super) const RETAINER: ErrorRetainer = ErrorRetainer {
    retain_borrowed: super::retain_typed_io_error,
    keep_owned: keep_owned_io_error,
};

impl inner::xhttp::XhttpHost for crate::runtime::NodeRuntime {
    fn transport_quality(&self) -> Arc<crate::transport_quality::TransportQuality> {
        crate::runtime::NodeRuntime::transport_quality(self)
    }

    fn acquire_carrier_permit(&self) -> anyhow::Result<Option<tokio::sync::OwnedSemaphorePermit>> {
        crate::runtime::NodeRuntime::acquire_carrier_permit(self)
    }

    #[cfg(feature = "owned-tasks")]
    fn task_owner(&self) -> Option<Arc<crate::tasks::TaskOwner>> {
        crate::runtime::NodeRuntime::task_owner_arc(self)
    }

    fn error_retainer(&self) -> ErrorRetainer {
        RETAINER
    }
}

/// Connect if needed, then apply TLS and `node.transport` wrapping.
pub(crate) async fn wrap_transport(
    node: &Node,
    tcp: Option<TcpStream>,
    connect_timeout: Duration,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    if node.is_xhttp() {
        let owner = crate::runtime::NodeRuntime::try_ephemeral_guarded(node)?;
        let runtime = owner.runtime();
        let stream = wrap_transport_runtime(&runtime, tcp, connect_timeout).await?;
        return Ok(Box::new(crate::proxy::RuntimeOwnedIo {
            inner: stream,
            _owner: owner,
        }));
    }
    let (stream, alpn) = maybe_tls_wrap_with_alpn(node, tcp, connect_timeout).await?;
    wrap_after_tls_with_alpn(node, stream, alpn.as_deref()).await
}

/// Reuse the node-owned physical H2 pool, not a pool of logical protocol streams.
pub(crate) async fn wrap_transport_runtime(
    runtime: &Arc<crate::runtime::NodeRuntime>,
    tcp: Option<TcpStream>,
    connect_timeout: Duration,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    let (stream, preparation) = prepare_transport_runtime(runtime, tcp, connect_timeout).await?;
    preparation.commit()?;
    Ok(stream)
}

pub(super) async fn prepare_transport(
    node: &Node,
    runtime: Option<&Arc<crate::runtime::NodeRuntime>>,
    tcp: Option<TcpStream>,
    timeout: Duration,
) -> anyhow::Result<(Box<dyn AsyncReadWrite>, TransportPreparation)> {
    match runtime {
        Some(runtime) => prepare_transport_runtime(runtime, tcp, timeout).await,
        None => Ok((
            wrap_transport(node, tcp, timeout).await?,
            TransportPreparation::none(),
        )),
    }
}

/// Caller-owned preparation: unpublished XHTTP carriers roll back unless the
/// selected UDP candidate commits them through its existing preparation fence.
pub(crate) async fn prepare_transport_runtime(
    runtime: &Arc<crate::runtime::NodeRuntime>,
    tcp: Option<TcpStream>,
    connect_timeout: Duration,
) -> anyhow::Result<(Box<dyn AsyncReadWrite>, TransportPreparation)> {
    if let Some(xhttp) = &runtime.xhttp {
        let (stream, preparation) = xhttp.prepare(runtime, tcp, connect_timeout).await?;
        return Ok((stream, TransportPreparation::from_xhttp(preparation)));
    }
    let (stream, alpn) = maybe_tls_wrap_with_alpn(&runtime.node, tcp, connect_timeout).await?;
    Ok((
        wrap_after_tls_with_alpn(&runtime.node, stream, alpn.as_deref()).await?,
        TransportPreparation::none(),
    ))
}

#[cfg(any(feature = "rprx", test))]
pub(crate) async fn wrap_after_tls(
    node: &Node,
    stream: Box<dyn AsyncReadWrite>,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    inner::wrap_after_tls(node, stream, RETAINER).await
}

pub(crate) async fn wrap_after_tls_with_alpn(
    node: &Node,
    stream: Box<dyn AsyncReadWrite>,
    alpn: Option<&[u8]>,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    inner::wrap_after_tls_with_alpn(node, stream, alpn, RETAINER).await
}

pub(crate) async fn maybe_tls_wrap(
    node: &Node,
    tcp: Option<TcpStream>,
    connect_timeout: Duration,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    inner::maybe_tls_wrap(node, tcp, connect_timeout, RETAINER).await
}

pub(crate) async fn maybe_tls_wrap_with_alpn(
    node: &Node,
    tcp: Option<TcpStream>,
    connect_timeout: Duration,
) -> anyhow::Result<(Box<dyn AsyncReadWrite>, Option<Vec<u8>>)> {
    inner::maybe_tls_wrap_with_alpn(node, tcp, connect_timeout, RETAINER).await
}

#[cfg(any(feature = "rprx", test))]
pub(crate) async fn maybe_tls_wrap_fast(
    node: &Node,
    tcp: Option<TcpStream>,
    connect_timeout: Duration,
) -> anyhow::Result<(MaybeFastTls, Option<Vec<u8>>)> {
    inner::maybe_tls_wrap_fast(node, tcp, connect_timeout, RETAINER).await
}

#[cfg(any(feature = "rprx", test))]
pub(crate) async fn maybe_tls_wrap_concrete(
    node: &Node,
    tcp: Option<TcpStream>,
    connect_timeout: Duration,
) -> anyhow::Result<MaybeTls> {
    inner::maybe_tls_wrap_concrete(node, tcp, connect_timeout, RETAINER).await
}

pub(crate) async fn wrap_tunnel(
    node: &Node,
    carrier: Box<dyn AsyncReadWrite>,
    options: crate::proxy::TunnelDialOptions,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    inner::wrap_tunnel(node, carrier, options, RETAINER).await
}

#[cfg(test)]
pub(crate) mod grpc {
    use honk_config::node::Node;

    use crate::proxy::AsyncReadWrite;

    pub(crate) async fn wrap_grpc(
        node: &Node,
        inner: Box<dyn AsyncReadWrite>,
    ) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
        honk_transport::v2ray_transport::grpc::wrap_grpc_with_retainer(
            node,
            inner,
            crate::proxy::retain_typed_io_error,
        )
        .await
    }
}

#[cfg(test)]
use grpc::wrap_grpc;
#[cfg(test)]
use inner::encode_uri_path;

#[cfg(test)]
struct ObservedWs;

#[cfg(test)]
impl ObservedWs {
    fn bridge<S: inner::WsCarrier>(
        ws: tokio_tungstenite::WebSocketStream<S>,
        retain_carrier_failure: bool,
    ) -> anyhow::Result<inner::ObservedWs<S>> {
        inner::ObservedWs::bridge_with_retainer(ws, retain_carrier_failure, RETAINER)
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tunnel_tests;
pub(crate) mod xhttp;
