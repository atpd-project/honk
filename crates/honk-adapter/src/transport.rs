//! Core stream, packet transport, and inbound routing contracts shared across
//! `honk-outbound`, `honk-inbound`, `honk-endpoint`, and `honk-core`.

use std::fmt::{self, Debug};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite};

/// Object-safe trait combining `AsyncRead + AsyncWrite + Send + Unpin + Debug`.
///
/// The `as_any`/`into_any` accessors allow the relay layer to downcast back to
/// concrete `TcpStream` instances for zero-copy `splice(2)` datapaths.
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

/// A local packet refusal that must not be treated as transport health.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketRejection {
    Policy,
    InvalidSize,
    Capacity,
    Cancelled,
}

impl fmt::Display for PacketRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Policy => f.write_str("UDP target rejected by policy"),
            Self::InvalidSize => f.write_str("UDP packet size is invalid"),
            Self::Capacity => f.write_str("UDP transport capacity is exhausted"),
            Self::Cancelled => f.write_str("UDP transport preparation was cancelled"),
        }
    }
}

impl std::error::Error for PacketRejection {}

impl From<PacketRejection> for io::Error {
    fn from(rejection: PacketRejection) -> Self {
        let kind = match rejection {
            PacketRejection::Policy => io::ErrorKind::PermissionDenied,
            PacketRejection::InvalidSize => io::ErrorKind::InvalidInput,
            PacketRejection::Capacity => io::ErrorKind::WouldBlock,
            PacketRejection::Cancelled => io::ErrorKind::ConnectionAborted,
        };
        Self::new(kind, rejection)
    }
}

/// Snapshot identifying one asynchronous QUIC packet send.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct QuicSendToken {
    pub ack_epoch: u64,
    pub ack_baseline: u64,
    pub sent_baseline: u64,
    active: bool,
}

impl QuicSendToken {
    pub const INACTIVE: Self = Self {
        ack_epoch: 0,
        ack_baseline: 0,
        sent_baseline: 0,
        active: false,
    };

    pub const fn new(ack_epoch: u64, ack_baseline: u64, sent_baseline: u64) -> Self {
        Self {
            ack_epoch,
            ack_baseline,
            sent_baseline,
            active: true,
        }
    }

    pub const fn is_active(self) -> bool {
        self.active
    }
}

/// Framed UDP packet transport — the production UDP contract.
#[async_trait]
pub trait PacketTransport: Send + Sync + Debug {
    /// The relay target a flow reports as its destination.
    fn relay_addr(&self) -> SocketAddr;
    /// Whether server-carried metadata may authoritatively name a logical
    /// reply source before the endpoint has observed its first response.
    fn allows_full_cone_replies(&self) -> bool {
        false
    }
    /// Per-packet send deadline.
    fn send_timeout(&self) -> Duration {
        Duration::from_secs(5)
    }
    /// Capture the ACK baseline before an asynchronous QUIC send begins.
    fn record_quic_send_started(&self) -> QuicSendToken {
        QuicSendToken::INACTIVE
    }
    /// Record a packet accepted by the QUIC transport.
    fn record_quic_send_success(&self, _token: QuicSendToken) {}
    /// Record a QUIC packet wait that reached its deadline.
    fn record_quic_send_timeout(&self, _token: QuicSendToken) {}
    /// Record a non-timeout send failure.
    fn record_quic_send_failure(&self, _token: QuicSendToken) {}
    /// Whether this transport's shared QUIC path was retired by the watchdog.
    fn quic_path_stalled(&self) -> bool {
        false
    }
    /// Whether a driver send deadline is packet-local congestion rather than tunnel death.
    fn send_timeout_is_congestion(&self) -> bool {
        false
    }
    async fn send_packet(&self, data: &[u8]) -> io::Result<()>;
    /// Stronger admission for a flow's first datagram.
    async fn send_packet_confirmed(&self, data: &[u8]) -> io::Result<()> {
        self.send_packet(data).await
    }
    /// Admit the first datagram under its selecting route's authority.
    async fn send_packet_checked(
        &self,
        _data: &[u8],
        _current: &(dyn Fn() -> bool + Send + Sync),
    ) -> io::Result<()> {
        Err(PacketRejection::Policy.into())
    }
    async fn recv_packet(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)>;
}

/// Target address decoded from an inbound protocol handshake or L3 endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl TargetAddr {
    pub fn port(&self) -> u16 {
        match self {
            Self::Ip(addr) => addr.port(),
            Self::Domain(_, port) => *port,
        }
    }

    pub fn host_string(&self) -> String {
        match self {
            Self::Ip(addr) => addr.ip().to_string(),
            Self::Domain(host, _) => host.clone(),
        }
    }
}

/// Metadata attached to every accepted inbound connection/flow.
#[derive(Debug, Clone)]
pub struct InboundMeta {
    pub inbound_name: String,
    pub inbound_type: &'static str,
    pub protocol: &'static str,
    pub auth_user: Option<String>,
    pub src_addr: SocketAddr,
}

/// Bridge from inbound/endpoint listeners into `Router` & outbounds.
#[async_trait]
pub trait InboundRouter: Send + Sync + 'static {
    async fn open_tcp(
        &self,
        meta: &InboundMeta,
        target: &TargetAddr,
    ) -> io::Result<Box<dyn AsyncReadWrite>>;

    async fn open_udp(
        &self,
        meta: &InboundMeta,
        target: &TargetAddr,
    ) -> io::Result<Arc<dyn PacketTransport>>;

    /// Optionally reply directly to L3 ICMP/ICMPv6 Echo packets (e.g. FakeIP ping).
    fn handle_l3_icmp(&self, _packet: &[u8]) -> Option<Vec<u8>> {
        None
    }
}
