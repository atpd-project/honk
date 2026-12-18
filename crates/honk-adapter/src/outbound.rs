//! Core outbound contracts shared across `honk-outbound`, `honk-router`,
//! `honk-inbound`, `honk-endpoint`, `honk-dns`, and `honk-core`.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpStream, UdpSocket};

use crate::transport::{PacketRejection, PacketTransport, QuicSendToken};

/// A direct rule's nonzero policy-routing mark; an unmarked direct flow uses the global mark.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DirectMark(std::num::NonZeroU32);

impl DirectMark {
    /// Final classification flag for native, NFQUEUE and userspace direct packets
    /// (mirrors `honk_ebpf_common::CLASSIFIED_MARK`).
    pub const CLASSIFIED_MARK: u32 = 0x4000_0000;

    /// `None` for `0`, the configuration's "no mark" value.
    pub fn new(mark: u32) -> Option<Self> {
        std::num::NonZeroU32::new(mark).map(Self)
    }

    /// The configured low-30-bit policy value.
    pub fn get(self) -> u32 {
        self.0.get()
    }

    /// Socket/skb mark: the rule mark plus the datapath's final-classification flag.
    pub fn socket_mark(self) -> u32 {
        self.get() | Self::CLASSIFIED_MARK
    }
}

/// Abstract dialer interface for TCP/UDP outbound connection establishment.
#[async_trait]
pub trait Dialer: Send + Sync {
    async fn dial_tcp(&self, addr: &str) -> io::Result<TcpStream>;
    async fn dial_tcp_addr(&self, addr: SocketAddr) -> io::Result<TcpStream>;
    async fn dial_tcp_addrs(&self, addrs: &[SocketAddr]) -> io::Result<TcpStream>;
    fn bind_udp_std(&self, ipv6: bool) -> io::Result<std::net::UdpSocket>;
    fn bind_udp(&self, bind_addr: SocketAddr) -> io::Result<UdpSocket>;
}

/// Result of requesting reusable protocol state. `Ready` means the state is
/// usable after the call; `NotApplicable` means the protocol owns no
/// generation-scoped session or client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WarmOutcome {
    Ready,
    NotApplicable,
}

/// Which property a warm request must establish. Selector ownership needs
/// the shared session; UDP top-N ownership additionally validates that the
/// server admitted UDP on protocols where that is negotiated separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WarmRequirement {
    Session,
    Udp,
}

/// Settings for a hop dialed over a stream tunneled through earlier hops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunnelDialOptions {
    /// Base of the REALITY handshake budget (three times this value). Other
    /// handshakes are bounded by the caller's deadline for the whole chain.
    pub connect_timeout: Duration,
    /// Offer hybrid post-quantum key shares in a REALITY ClientHello. A
    /// caller redials with `false` after a REALITY mask certificate.
    pub reality_key_shares: bool,
}

impl TunnelDialOptions {
    pub fn new(connect_timeout: Duration) -> Self {
        Self {
            connect_timeout,
            reality_key_shares: true,
        }
    }
}

/// A protocol or transport whose handshake cannot run over a stream tunneled
/// through an earlier hop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunnelUnsupported(pub &'static str);

impl fmt::Display for TunnelUnsupported {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} cannot run over a tunneled stream", self.0)
    }
}

impl std::error::Error for TunnelUnsupported {}

/// A frame write on a stream shared by every destination of a source was
/// cancelled or failed partway, so the stream holds a partial frame and no
/// further frame may follow it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameInterrupted;

impl fmt::Display for FrameInterrupted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("shared stream frame write was interrupted")
    }
}

impl std::error::Error for FrameInterrupted {}

impl From<FrameInterrupted> for io::Error {
    fn from(interrupted: FrameInterrupted) -> Self {
        Self::new(io::ErrorKind::BrokenPipe, interrupted)
    }
}

/// Opaque owner guard (e.g. a carrier semaphore permit) that must remain alive
/// while a spliced raw [`tokio::net::TcpStream`] is in use.
pub type SpliceGuard = Box<dyn std::any::Any + Send>;

/// Keeps an owner alive until after the inner I/O is dropped.
///
/// Independently retained I/O handles or driver tasks must retain their own owner.
pub struct RuntimeOwnedIo<S, T> {
    pub inner: S,
    pub _owner: T,
}

impl<S, T> RuntimeOwnedIo<S, T> {
    pub fn new(inner: S, owner: T) -> Self {
        Self {
            inner,
            _owner: owner,
        }
    }

    pub fn into_parts(self) -> (S, T) {
        (self.inner, self._owner)
    }
}

impl<S, T> fmt::Debug for RuntimeOwnedIo<S, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeOwnedIo").finish_non_exhaustive()
    }
}

impl<S: AsyncRead + Unpin, T: Unpin> AsyncRead for RuntimeOwnedIo<S, T> {
    #[inline]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin, T: Unpin> AsyncWrite for RuntimeOwnedIo<S, T> {
    #[inline]
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    #[inline]
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    #[inline]
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    #[inline]
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Completes one asynchronous QUIC packet send exactly once.
#[must_use]
pub struct QuicSendAttempt<'a> {
    transport: &'a dyn PacketTransport,
    token: QuicSendToken,
    completed: bool,
}

impl<'a> QuicSendAttempt<'a> {
    pub fn new(transport: &'a dyn PacketTransport) -> Self {
        Self {
            token: transport.record_quic_send_started(),
            transport,
            completed: false,
        }
    }

    /// Whether this attempt tracks an ACK baseline; non-QUIC transports hand
    /// out an inactive token that never outlives its send.
    pub fn is_active(&self) -> bool {
        self.token.is_active()
    }

    pub fn success(mut self) {
        self.completed = true;
        self.transport.record_quic_send_success(self.token);
    }

    pub fn timeout(mut self) {
        self.completed = true;
        self.transport.record_quic_send_timeout(self.token);
    }

    pub fn failure(mut self) {
        self.completed = true;
        self.transport.record_quic_send_failure(self.token);
    }
}

impl Drop for QuicSendAttempt<'_> {
    fn drop(&mut self) {
        if !self.completed && self.token.is_active() {
            self.transport.record_quic_send_failure(self.token);
        }
    }
}

/// One logical UDP association that can address any destination, the unit a
/// core source scope shares across a client's destinations. Replies must carry
/// the real peer from [`PacketTransport::recv_packet`], never a captured target.
///
/// Implementors give `send_packet` and `send_to` one unboxed inherent helper so
/// the ordinary path pays no second `async_trait` boxing.
#[async_trait]
pub trait MultiTargetTransport: PacketTransport {
    /// `domain` is the name the flow was dialed by, when any. `confirmed`
    /// requests the first-datagram admission of [`PacketTransport::send_packet_confirmed`];
    /// `admitted` is set once the datagram reached the wire path.
    async fn send_to(
        &self,
        target: SocketAddr,
        domain: Option<&str>,
        data: &[u8],
        confirmed: bool,
        admitted: Option<&AtomicBool>,
    ) -> io::Result<()>;
    /// Admit the first datagram of a routed view on this shared source.
    async fn send_to_checked(
        &self,
        _target: SocketAddr,
        _domain: Option<&str>,
        _data: &[u8],
        _admitted: Option<&AtomicBool>,
        _current: &(dyn Fn() -> bool + Send + Sync),
    ) -> io::Result<()> {
        Err(PacketRejection::Policy.into())
    }
    /// Whether this transport has an optimized multi-datagram batch send path
    /// (e.g. Linux `sendmmsg`), so callers only batch when it pays off.
    fn supports_send_batch(&self) -> bool {
        false
    }
    /// Send up to `datagrams.len()` steady-state datagrams to `(target, domain)`
    /// in one call, returning how many were sent from the front.
    async fn send_to_batch(
        &self,
        target: SocketAddr,
        domain: Option<&str>,
        datagrams: &[&[u8]],
    ) -> io::Result<usize> {
        for (idx, data) in datagrams.iter().enumerate() {
            if let Err(err) = self.send_to(target, domain, data, false, None).await {
                return if idx > 0 { Ok(idx) } else { Err(err) };
            }
        }
        Ok(datagrams.len())
    }
    /// Server address reported when a shared association is reused.
    fn carrier_addr(&self) -> Option<SocketAddr> {
        None
    }
    /// Whether a cancelled frame write has torn this transport's reliable
    /// stream, so every later send fails with [`FrameInterrupted`].
    fn frame_stream_torn(&self) -> bool {
        false
    }
}

struct RuntimeOwnedPacketTransport<T> {
    inner: Arc<dyn PacketTransport>,
    _owner: T,
}

impl<T> fmt::Debug for RuntimeOwnedPacketTransport<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeOwnedPacketTransport")
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl<T: Send + Sync> PacketTransport for RuntimeOwnedPacketTransport<T> {
    fn relay_addr(&self) -> SocketAddr {
        self.inner.relay_addr()
    }
    fn allows_full_cone_replies(&self) -> bool {
        self.inner.allows_full_cone_replies()
    }
    fn send_timeout(&self) -> Duration {
        self.inner.send_timeout()
    }
    fn record_quic_send_started(&self) -> QuicSendToken {
        self.inner.record_quic_send_started()
    }
    fn record_quic_send_success(&self, token: QuicSendToken) {
        self.inner.record_quic_send_success(token);
    }
    fn record_quic_send_timeout(&self, token: QuicSendToken) {
        self.inner.record_quic_send_timeout(token);
    }
    fn record_quic_send_failure(&self, token: QuicSendToken) {
        self.inner.record_quic_send_failure(token);
    }
    fn quic_path_stalled(&self) -> bool {
        self.inner.quic_path_stalled()
    }
    fn send_timeout_is_congestion(&self) -> bool {
        self.inner.send_timeout_is_congestion()
    }

    async fn send_packet(&self, data: &[u8]) -> io::Result<()> {
        self.inner.send_packet(data).await
    }

    async fn send_packet_confirmed(&self, data: &[u8]) -> io::Result<()> {
        self.inner.send_packet_confirmed(data).await
    }

    async fn send_packet_checked(
        &self,
        data: &[u8],
        current: &(dyn Fn() -> bool + Send + Sync),
    ) -> io::Result<()> {
        self.inner.send_packet_checked(data, current).await
    }

    async fn recv_packet(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.inner.recv_packet(buf).await
    }
}

/// Keeps `owner` alive until after this wrapper drops its inner transport handle.
///
/// Independent inner handles or driver tasks must retain their own owner.
pub fn packet_transport_with_owner<T>(
    transport: Arc<dyn PacketTransport>,
    owner: T,
) -> Arc<dyn PacketTransport>
where
    T: Send + Sync + 'static,
{
    Arc::new(RuntimeOwnedPacketTransport {
        inner: transport,
        _owner: owner,
    })
}

/// Adapter presenting a raw `UdpSocket` (e.g. the direct handler's
/// bypass-marked socket) as a [`PacketTransport`].
#[derive(Debug)]
pub struct UdpSocketTransport {
    pub socket: Arc<UdpSocket>,
    relay_addr: SocketAddr,
}

impl UdpSocketTransport {
    pub fn new(socket: Arc<UdpSocket>, relay_addr: SocketAddr) -> Self {
        Self { socket, relay_addr }
    }
}

#[async_trait]
impl PacketTransport for UdpSocketTransport {
    fn relay_addr(&self) -> SocketAddr {
        self.relay_addr
    }
    fn send_timeout_is_congestion(&self) -> bool {
        true
    }
    async fn send_packet(&self, data: &[u8]) -> io::Result<()> {
        self.socket.send_to(data, self.relay_addr).await?;
        Ok(())
    }
    async fn recv_packet(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.socket.recv_from(buf).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_mark_zero_and_socket_mark() {
        assert_eq!(DirectMark::new(0), None);
        let mark = DirectMark::new(0x123).unwrap();
        assert_eq!(mark.get(), 0x123);
        assert_eq!(mark.socket_mark(), 0x4000_0123);
    }

    #[test]
    fn tunnel_dial_options_and_errors() {
        let opts = TunnelDialOptions::new(Duration::from_secs(3));
        assert_eq!(opts.connect_timeout, Duration::from_secs(3));
        assert!(opts.reality_key_shares);

        let err = TunnelUnsupported("hysteria2");
        assert_eq!(
            err.to_string(),
            "hysteria2 cannot run over a tunneled stream"
        );

        let io_err: io::Error = FrameInterrupted.into();
        assert_eq!(io_err.kind(), io::ErrorKind::BrokenPipe);
    }
}
