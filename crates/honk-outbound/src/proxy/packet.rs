use std::net::SocketAddr;
use std::sync::Arc;

use super::AsyncReadWrite;

pub use honk_adapter::{
    MultiTargetTransport, PacketTransport, QuicSendAttempt, QuicSendToken, UdpSocketTransport,
    packet_transport_with_owner,
};

pub(crate) use honk_transport::FramePoison;
#[cfg(any(feature = "rprx", test))]
pub(crate) use honk_transport::error::send_with_admission_check;

pub(crate) trait MuxSession: crate::session::ManagedSession + Sized + 'static {
    type Stream: AsyncReadWrite + 'static;
    type Packet: PacketTransport + 'static;
    #[cfg(any(feature = "rprx", test))]
    fn check_ready(
        self: Arc<Self>,
    ) -> impl Future<Output = Result<(), crate::session::OpenError>> + Send {
        std::future::ready(match self.state() {
            crate::session::SessionState::Active => Ok(()),
            crate::session::SessionState::Draining => Err(crate::session::OpenError::Draining(
                anyhow::anyhow!("mux carrier is draining"),
            )),
            crate::session::SessionState::Closed => Err(crate::session::OpenError::Session(
                anyhow::anyhow!("mux carrier is closed"),
            )),
        })
    }

    fn open_stream(
        self: Arc<Self>,
        permit: crate::session::SessionPermit<Self>,
        target: SocketAddr,
        target_domain: Option<&str>,
    ) -> impl Future<Output = Result<Self::Stream, crate::session::OpenError>> + Send;

    fn open_packet(
        self: Arc<Self>,
        permit: crate::session::SessionPermit<Self>,
        target: SocketAddr,
        target_domain: Option<&str>,
    ) -> impl Future<Output = Result<Arc<Self::Packet>, crate::session::OpenError>> + Send;
}

/// A prepared UDP transport that is usable only after its final side effects
/// have been committed. Dropping it without [`Self::commit`] abandons the
/// preparation; protocol-specific resources then clean themselves up via
/// normal RAII. Commit failure drops the transport and returns no value.
pub struct PreparedUdpTransport<T: ?Sized = dyn PacketTransport> {
    commit: std::pin::Pin<Box<dyn Future<Output = anyhow::Result<Arc<T>>> + Send>>,
}

impl<T: ?Sized> std::fmt::Debug for PreparedUdpTransport<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedUdpTransport")
            .finish_non_exhaustive()
    }
}

impl<T: ?Sized + Send + Sync + 'static> PreparedUdpTransport<T> {
    pub fn new<Fut>(commit: Fut) -> Self
    where
        Fut: Future<Output = anyhow::Result<Arc<T>>> + Send + 'static,
    {
        Self {
            commit: Box::pin(crate::runtime::TaskScope::capture().scope_owned(commit)),
        }
    }
    /// Wrap an already-authoritative ordinary transport. This deliberately
    /// preserves `dial_udp_transport` semantics for protocols with no
    /// speculative ownership to promote.
    pub fn ready(transport: Arc<T>) -> Self {
        Self::new(async move { Ok(transport) })
    }

    /// Consume the preparation, run its one-shot promotion, then expose the
    /// transport. A failed promotion is fail-closed: the transport is dropped
    /// and cannot be sent on by a caller.
    pub async fn commit(self) -> anyhow::Result<Arc<T>> {
        self.commit.await
    }
}
#[cfg(feature = "with-quic")]
pub(super) async fn prepare_detached_quic_transport<T, P, F, Fut>(
    runtime: Arc<crate::runtime::NodeRuntime>,
    client: Arc<T>,
    prepare: F,
) -> anyhow::Result<PreparedUdpTransport<P>>
where
    T: crate::runtime::QuicRuntimeClient,
    P: ?Sized + PacketTransport + 'static,
    F: FnOnce(Arc<T>) -> Fut,
    Fut: Future<Output = anyhow::Result<Arc<P>>>,
{
    if !matches!(runtime.runtime, crate::runtime::ProtocolRuntime::Quic(_)) {
        anyhow::bail!("node '{}' has no QUIC runtime", runtime.node.name);
    }
    let task_scope = runtime.task_scope();
    let transport = {
        let operation = std::pin::pin!(prepare(Arc::clone(&client)));
        runtime.scope_tasks(operation).await?
    };
    Ok(PreparedUdpTransport::new(task_scope.scope_owned(
        async move {
            let crate::runtime::ProtocolRuntime::Quic(quic) = &runtime.runtime else {
                anyhow::bail!("node '{}' lost its QUIC runtime", runtime.node.name);
            };
            quic.publish_client(client).await?;
            Ok(transport)
        },
    )))
}

#[cfg(all(test, target_os = "linux"))]
mod socket_mark_tests;
