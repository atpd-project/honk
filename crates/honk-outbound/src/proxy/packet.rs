use std::net::SocketAddr;
use std::sync::Arc;

use super::AsyncReadWrite;

pub use honk_adapter::{
    MultiTargetTransport, PacketTransport, QuicSendAttempt, QuicSendToken, UdpSocketTransport,
    packet_transport_with_owner,
};

/// A single send owns `admitted`. After the backend takes custody, poll the
/// same future through its acknowledgement even if the selection changes.
pub(crate) async fn send_with_admission_check(
    send: impl Future<Output = std::io::Result<()>>,
    admitted: &std::sync::atomic::AtomicBool,
    current: &(dyn Fn() -> bool + Send + Sync),
) -> std::io::Result<()> {
    let mut send = std::pin::pin!(send);
    std::future::poll_fn(|cx| {
        if !admitted.load(std::sync::atomic::Ordering::Acquire) && !current() {
            return std::task::Poll::Ready(Err(super::PacketRejection::Cancelled.into()));
        }
        send.as_mut().poll(cx)
    })
    .await
}

/// Poison flag of a reliable stream that carries every destination's frames.
///
/// A write cancelled or failed partway leaves a partial frame, so the flag
/// stays set until the frame completes; dropping the guard never clears it.
/// Callers already hold the stream's writer lock, so `begin` is not a CAS.
#[derive(Debug, Default)]
pub(crate) struct FramePoison(std::sync::atomic::AtomicBool);

impl FramePoison {
    /// Fails fast on a torn stream without marking a new write in flight.
    pub(crate) fn check(&self) -> std::io::Result<()> {
        if self.is_set() {
            return Err(super::FrameInterrupted.into());
        }
        Ok(())
    }

    /// Marks a frame write in flight. From here the write can leave a partial
    /// frame, so the datagram is `admitted`: a later deadline tears the stream
    /// rather than staying packet-local congestion.
    pub(crate) fn begin(
        &self,
        admitted: Option<&std::sync::atomic::AtomicBool>,
    ) -> std::io::Result<FrameWrite<'_>> {
        self.check()?;
        self.0.store(true, std::sync::atomic::Ordering::Release);
        if let Some(admitted) = admitted {
            admitted.store(true, std::sync::atomic::Ordering::Release);
        }
        Ok(FrameWrite(&self.0))
    }

    /// The caller serializes the frame writer. TLS can take custody on its
    /// first poll even if it returns Pending. A byte-counting socket or queue
    /// takes custody only when it reports a positive write.
    pub(crate) async fn write_checked<W: tokio::io::AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
        frame: &[u8],
        admitted: Option<&std::sync::atomic::AtomicBool>,
        tls_handoff: bool,
        current: &(dyn Fn() -> bool + Send + Sync),
    ) -> std::io::Result<()> {
        use std::io::{Error, ErrorKind};
        use tokio::io::AsyncWriteExt;

        self.check()?;
        let accepted = if tls_handoff {
            if !current() {
                return Err(super::PacketRejection::Cancelled.into());
            }
            0
        } else {
            let n = std::future::poll_fn(|cx| {
                if !current() {
                    return std::task::Poll::Ready(Err(super::PacketRejection::Cancelled.into()));
                }
                std::pin::Pin::new(&mut *writer).poll_write(cx, frame)
            })
            .await?;
            if n == 0 {
                return Err(Error::from(ErrorKind::WriteZero));
            }
            n
        };
        let write = self.begin(admitted)?;
        writer.write_all(&frame[accepted..]).await?;
        writer.flush().await?;
        write.complete();
        Ok(())
    }

    pub(crate) fn is_set(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::Acquire)
    }
}

#[must_use]
pub(crate) struct FrameWrite<'a>(&'a std::sync::atomic::AtomicBool);

impl FrameWrite<'_> {
    pub(crate) fn complete(self) {
        self.0.store(false, std::sync::atomic::Ordering::Release);
    }
}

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
