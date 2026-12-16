//! Registry-based outbound dispatch: a static protocol descriptor plus
//! per-capability trait objects (`TcpOutbound`, `PacketOutbound`,
//! `WarmableOutbound`, `ProbeableOutbound`).

pub(crate) mod addr;
pub mod anytls;
pub mod block;
mod chain;
pub mod direct;
pub mod http;
pub mod hysteria2;
pub mod masque;
pub(crate) mod mux;
pub use mux::padding::{H2MUX_BACKEND, PaddingStream, SMUX_BACKEND, YAMUX_BACKEND};
pub mod naive;
pub(crate) mod obfs;
pub mod shadow_tls;
pub mod shadowsocks;
pub mod snell;
pub mod socks5;
pub mod tailscale;
pub(crate) mod transport;
pub mod trojan;
pub mod tuic;
pub(crate) mod uot;
#[cfg(any(feature = "rprx", test))]
pub mod vless;
#[cfg(feature = "rprx")]
pub mod vmess;
pub mod wireguard;

mod error;
mod outbound;
mod packet;
mod registry;

pub use direct::DirectMark;
pub use error::{
    ChainHopFailure, DialFailureScope, FrameInterrupted, MissingProtocolHandler, NodeFailure,
    PacketErrorClass, PacketRejection, TargetFailure, TunnelUnsupported, dial_failure_scope,
    failed_hop, is_frame_interrupted, is_packet_rejection, node_failure, packet_error_class,
    packet_rejection, target_failure, tunnel_unsupported,
};
pub(crate) use error::{
    io_packet_rejection, io_target_failure, node_failure_cause, node_failure_episode,
    quic_carrier_error, quic_carrier_io_error, retain_typed_io_error, send_size_refusal,
    shared_failure_cause,
};
pub use outbound::{
    PacketOutbound, ProbeableOutbound, SharedSourceOutbound, TcpOutbound, TunnelDialOptions,
    WarmOutcome, WarmRequirement, WarmableOutbound,
};
use packet::prepare_detached_quic_transport;
pub(crate) use packet::{FramePoison, MuxSession};
pub use packet::{
    MultiTargetTransport, PacketTransport, PreparedUdpTransport, QuicSendAttempt, QuicSendToken,
    UdpSocketTransport, packet_transport_with_owner,
};
pub use registry::{DialRef, ProtocolEntry, ProxyRegistry};

#[cfg(test)]
pub(crate) fn test_prefix_refusal(next: usize) -> anyhow::Error {
    error::IntermediateTargetFailure::dial(
        next,
        TargetFailure(anyhow::anyhow!("next hop refused")).into(),
    )
}

#[cfg(test)]
use anytls::AnyTlsHandler;
#[cfg(test)]
use async_trait::async_trait;
#[cfg(test)]
use direct::DirectHandler;
#[cfg(test)]
use honk_config::node::Node;
#[cfg(test)]
use honk_config::types::NodeProtocol;
use std::fmt::Debug;
use std::net::SocketAddr;
#[cfg(test)]
use std::sync::Arc;
#[cfg(test)]
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};

/// Trait object-compatible combination of async I/O traits used for proxy streams.
///
/// This allows a `ProxyStream` to hold either a plain `TcpStream` or a
/// TLS-wrapped stream (e.g. `tokio_boring::SslStream<TcpStream>`)
/// without exposing the concrete type to downstream relay code.
///
/// The `as_any`/`into_any` accessors let the relay layer downcast back to a
/// concrete `TcpStream` so direct (unwrapped) connections can use the
/// zero-copy `splice(2)` datapath.
pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Send + Unpin + Debug {
    /// Borrow this stream as `Any` for type checks.
    fn as_any(&self) -> &dyn std::any::Any;
    /// Consume this boxed stream as `Any` for owned downcasts.
    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any>;
}

impl<T> AsyncReadWrite for T
where
    T: AsyncRead + AsyncWrite + Send + Unpin + Debug + 'static,
{
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }
}

/// Opaque owner guard (e.g. a carrier semaphore permit) that must remain alive
/// while a spliced raw [`tokio::net::TcpStream`] is in use.
pub type SpliceGuard = Box<dyn std::any::Any + Send>;

/// Returns `true` when `stream` is a plain-TCP VLESS wrapper that can unwrap
/// into a raw [`tokio::net::TcpStream`] once its request/response header
/// exchange completes.
pub fn is_plain_vless_tcp(stream: &dyn AsyncReadWrite) -> bool {
    #[cfg(feature = "rprx")]
    {
        vless::is_plain_vless_tcp(stream)
    }
    #[cfg(not(feature = "rprx"))]
    {
        let _ = stream;
        false
    }
}

/// Runtime that should run the relay of `stream`, when it is not the caller's.
///
/// Windows Hysteria2 streams relay on [`crate::quic::quic_thread`] beside
/// their QUIC connection driver.
pub fn relay_runtime(stream: &dyn AsyncReadWrite) -> Option<tokio::runtime::Handle> {
    #[cfg(windows)]
    if hysteria2::is_tcp_stream(stream) {
        return Some(crate::quic::quic_thread().clone());
    }
    let _ = stream;
    None
}

/// Unwraps a raw or handshake-completed plain-TCP stream into a
/// [`tokio::net::TcpStream`] plus an optional owner guard for `splice(2)`.
pub fn try_unwrap_plain_tcp(
    stream: Box<dyn AsyncReadWrite>,
) -> Result<(tokio::net::TcpStream, Option<SpliceGuard>), Box<dyn AsyncReadWrite>> {
    if (*stream).as_any().is::<tokio::net::TcpStream>() {
        let tcp = *stream
            .into_any()
            .downcast::<tokio::net::TcpStream>()
            .expect("checked TcpStream");
        return Ok((tcp, None));
    }
    if (*stream)
        .as_any()
        .is::<crate::transport_quality::tcp::ObservedTcp>()
    {
        let observed = *stream
            .into_any()
            .downcast::<crate::transport_quality::tcp::ObservedTcp>()
            .expect("checked ObservedTcp");
        return match observed.try_into_tcp() {
            Ok(tcp) => Ok((tcp, None)),
            Err(observed) => Err(observed),
        };
    }
    #[cfg(feature = "rprx")]
    {
        vless::try_unwrap_plain_vless_tcp(stream)
    }
    #[cfg(not(feature = "rprx"))]
    {
        Err(stream)
    }
}

/// Keeps an owner alive until after the inner I/O is dropped.
///
/// Independently retained I/O handles or driver tasks must retain their own owner.
pub struct RuntimeOwnedIo<S, T> {
    inner: S,
    _owner: T,
}

impl<S, T> RuntimeOwnedIo<S, T> {
    pub fn new(inner: S, owner: T) -> Self {
        Self {
            inner,
            _owner: owner,
        }
    }

    #[cfg(any(feature = "rprx", test))]
    pub(crate) fn into_parts(self) -> (S, T) {
        (self.inner, self._owner)
    }
}

impl<S, T> std::fmt::Debug for RuntimeOwnedIo<S, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimeOwnedIo").finish_non_exhaustive()
    }
}

impl<S: AsyncRead + Unpin, T: Unpin> AsyncRead for RuntimeOwnedIo<S, T> {
    #[inline]
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin, T: Unpin> AsyncWrite for RuntimeOwnedIo<S, T> {
    #[inline]
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    #[inline]
    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    #[inline]
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    #[inline]
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Debug)]
pub struct ProxyStream {
    /// Boxed so it can hold either a plain TCP or TLS-wrapped stream.
    pub stream: Box<dyn AsyncReadWrite>,
    pub target_addr: SocketAddr,
    /// Domain-based routing support.
    pub target_domain: Option<String>,
}

impl ProxyStream {
    /// If the dialled stream is a plain `TcpStream` (direct/bypass
    /// connections), return it as an owned socket so the relay can use the
    /// zero-copy `splice(2)` path. Returns `self` unchanged for wrapped
    /// (TLS/protocol) streams.
    pub fn into_tcp_stream(self) -> Result<tokio::net::TcpStream, Self> {
        // NOTE: `(*stream).as_any()` dispatches through the trait
        // object's vtable. `self.stream.as_any()` would instead resolve to
        // the blanket `impl<T> AsyncReadWrite for T` with T = `Box<dyn
        // AsyncReadWrite>` (tokio implements AsyncRead/AsyncWrite for
        // Box<T>, so the Box itself satisfies the blanket bound), and the
        // returned `Any` would wrap the Box — every downcast would fail.
        if !(*self.stream).as_any().is::<tokio::net::TcpStream>() {
            return Err(self);
        }
        let Self { stream, .. } = self;
        match stream.into_any().downcast::<tokio::net::TcpStream>() {
            Ok(stream) => Ok(*stream),
            // The type was checked immediately above.
            Err(_) => unreachable!("AsyncReadWrite type changed between checks"),
        }
    }

    /// Borrowed file descriptor of the underlying TCP socket, if directly reachable.
    /// Returns `None` for non-TCP carriers; callers must treat `None` conservatively.
    #[cfg(unix)]
    pub fn borrowed_fd(&self) -> Option<std::os::unix::io::BorrowedFd<'_>> {
        use std::os::unix::io::AsFd;
        // Vtable dispatch required — see into_tcp_stream.
        let any = (*self.stream).as_any();
        if let Some(tcp) = any.downcast_ref::<tokio::net::TcpStream>() {
            return Some(tcp.as_fd());
        }
        if let Some(tcp) = any.downcast_ref::<crate::transport_quality::tcp::ObservedTcp>() {
            return Some(tcp.as_fd());
        }
        if let Some(batched) =
            any.downcast_ref::<crate::tls::BatchRead<
                crate::tls::TlsStream<crate::transport_quality::tcp::ObservedTcp>,
            >>()
        {
            return Some(batched.get_ref().get_ref().as_fd());
        }
        if let Some(batched) = any.downcast_ref::<crate::tls::TlsBatchStream>() {
            return Some(batched.get_ref().get_ref().as_fd());
        }
        if let Some(fast) = any
            .downcast_ref::<crate::tls::FastTlsStream<crate::transport_quality::tcp::ObservedTcp>>()
        {
            return Some(fast.get_ref().as_fd());
        }
        None
    }
    pub(crate) fn with_owner<T>(mut self, owner: T) -> Self
    where
        T: Send + Unpin + 'static,
    {
        self.stream = Box::new(RuntimeOwnedIo::new(self.stream, owner));
        self
    }
}

#[cfg(all(any(feature = "rprx", test), target_arch = "x86_64"))]
pub(crate) fn aes_gcm_hardware_available() -> bool {
    std::is_x86_feature_detected!("aes")
        && std::is_x86_feature_detected!("pclmulqdq")
        && std::is_x86_feature_detected!("sse4.1")
        && std::is_x86_feature_detected!("ssse3")
}

#[cfg(all(any(feature = "rprx", test), target_arch = "aarch64"))]
pub(crate) fn aes_gcm_hardware_available() -> bool {
    std::arch::is_aarch64_feature_detected!("aes")
        && std::arch::is_aarch64_feature_detected!("pmull")
}

#[cfg(all(
    any(feature = "rprx", test),
    not(any(target_arch = "x86_64", target_arch = "aarch64"))
))]
pub(crate) fn aes_gcm_hardware_available() -> bool {
    false
}

#[cfg(all(test, feature = "flow-observation"))]
mod request_observation_support;
#[cfg(test)]
mod tests;

#[cfg(test)]
mod runtime_owned_io_tests {
    use super::RuntimeOwnedIo;
    use std::io::Read;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::{OwnedSemaphorePermit, Semaphore};

    struct SocketOwner {
        peer: std::os::unix::net::UnixStream,
        _permit: OwnedSemaphorePermit,
    }

    impl Drop for SocketOwner {
        fn drop(&mut self) {
            assert_eq!(
                self.peer.read(&mut [0]).unwrap(),
                0,
                "stream socket must close before its credit is released"
            );
        }
    }

    #[tokio::test]
    async fn split_stream_retains_owner_until_socket_teardown() {
        let (stream, peer) = std::os::unix::net::UnixStream::pair().unwrap();
        stream.set_nonblocking(true).unwrap();
        peer.set_nonblocking(true).unwrap();
        let capacity = Arc::new(Semaphore::new(1));
        let owner = SocketOwner {
            peer: peer.try_clone().unwrap(),
            _permit: capacity.clone().acquire_owned().await.unwrap(),
        };
        let stream = RuntimeOwnedIo::new(tokio::net::UnixStream::from_std(stream).unwrap(), owner);
        let (mut reader, writer) = tokio::io::split(stream);
        let mut peer = tokio::net::UnixStream::from_std(peer).unwrap();
        drop(writer);
        assert_eq!(capacity.available_permits(), 0);
        peer.write_all(b"reply").await.unwrap();
        let mut reply = [0; 5];
        reader.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"reply");
        assert_eq!(capacity.available_permits(), 0);
        drop(reader);
        assert_eq!(capacity.available_permits(), 1);
    }
}
