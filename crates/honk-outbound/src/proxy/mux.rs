//! Thin `NodeRuntime`-binding adapter over [`honk_transport::mux`].

use std::future::Future;
use std::net::SocketAddr;
use std::ops::Deref;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use futures_util::FutureExt;
use honk_config::node::{MultiplexOptions, Node};
pub use honk_transport::mux::{MuxUdpTransport, padding, physical_target};

use crate::proxy::{AsyncReadWrite, PacketTransport, PreparedUdpTransport, ProxyStream};
use crate::runtime::NodeRuntime;

#[derive(Debug)]
pub(crate) struct MuxRuntime(honk_transport::mux::MuxRuntime);

impl Deref for MuxRuntime {
    type Target = honk_transport::mux::MuxRuntime;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl MuxRuntime {
    pub(crate) fn new(options: &MultiplexOptions) -> Self {
        Self(honk_transport::mux::MuxRuntime::new(options))
    }

    pub(crate) async fn dial_tcp<F, Fut>(
        &self,
        runtime: &Arc<NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
        open_physical: F,
    ) -> anyhow::Result<ProxyStream>
    where
        F: FnOnce(Arc<NodeRuntime>, Duration) -> Fut + Clone + Send + 'static,
        Fut: Future<Output = anyhow::Result<Box<dyn AsyncReadWrite>>> + Send + 'static,
    {
        let rt = Arc::clone(runtime);
        self.0
            .dial_tcp(target, target_domain, move || {
                open_physical(rt, connect_timeout)
            })
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn prepare_udp<T, F, Fut>(
        &self,
        runtime: &Arc<NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
        speculative: bool,
        project: fn(Arc<MuxUdpTransport>) -> Arc<T>,
        open_physical: F,
    ) -> anyhow::Result<PreparedUdpTransport<T>>
    where
        T: ?Sized + Send + Sync + 'static,
        F: FnOnce(Arc<NodeRuntime>, Duration) -> Fut + Clone + Send + 'static,
        Fut: Future<Output = anyhow::Result<Box<dyn AsyncReadWrite>>> + Send + 'static,
    {
        let rt = Arc::clone(runtime);
        let prepared = self
            .0
            .prepare_udp(target, target_domain, speculative, move || {
                open_physical(rt, connect_timeout)
            })
            .await?;
        let (transport, reservation) = prepared.into_parts();
        match reservation {
            None => Ok(PreparedUdpTransport::ready(project(transport))),
            Some(reservation) => Ok(PreparedUdpTransport::new(async move {
                reservation.commit()?;
                Ok(project(transport))
            })),
        }
    }

    pub(crate) async fn warm<F, Fut>(
        &self,
        runtime: &Arc<NodeRuntime>,
        connect_timeout: Duration,
        open_physical: F,
    ) -> anyhow::Result<()>
    where
        F: FnOnce(Arc<NodeRuntime>, Duration) -> Fut + Clone + Send + 'static,
        Fut: Future<Output = anyhow::Result<Box<dyn AsyncReadWrite>>> + Send + 'static,
    {
        let rt = Arc::clone(runtime);
        runtime
            .scope_tasks(
                self.0
                    .warm(move || open_physical(rt, connect_timeout))
                    .boxed(),
            )
            .await
    }
}

pub(crate) async fn dial_cold_tcp(
    node: &Node,
    target: SocketAddr,
    target_domain: Option<&str>,
    connect_timeout: Duration,
    dial_fn: impl FnOnce(
        Arc<NodeRuntime>,
        SocketAddr,
        Option<&str>,
        Duration,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<ProxyStream>> + Send>>,
) -> anyhow::Result<ProxyStream> {
    let owner = NodeRuntime::try_ephemeral_guarded(node)?;
    let runtime = owner.runtime();
    let stream = dial_fn(runtime, target, target_domain, connect_timeout).await?;
    Ok(ProxyStream {
        stream: Box::new(crate::proxy::RuntimeOwnedIo {
            inner: stream.stream,
            _owner: owner,
        }),
        target_addr: stream.target_addr,
        target_domain: stream.target_domain,
    })
}

pub(crate) async fn dial_cold_udp(
    node: &Node,
    target: SocketAddr,
    target_domain: Option<&str>,
    connect_timeout: Duration,
    dial_fn: impl FnOnce(
        Arc<NodeRuntime>,
        SocketAddr,
        Option<&str>,
        Duration,
    ) -> Pin<
        Box<dyn Future<Output = anyhow::Result<Arc<dyn PacketTransport>>> + Send>,
    >,
) -> anyhow::Result<Arc<dyn PacketTransport>> {
    let owner = NodeRuntime::try_ephemeral_guarded(node)?;
    let runtime = owner.runtime();
    let inner = dial_fn(runtime, target, target_domain, connect_timeout).await?;
    Ok(crate::proxy::packet_transport_with_owner(inner, owner))
}
