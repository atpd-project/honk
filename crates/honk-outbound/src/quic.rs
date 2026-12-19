#![cfg_attr(not(feature = "with-quic"), allow(dead_code, unused_imports))]

//! Outbound QUIC client session holder and proxied QUIC transport.

use std::io;
use std::sync::{Arc, Weak};

use quinn::{ClientConfig, Connection, Endpoint};
use tokio::sync::Mutex;

use honk_transport::transport_quality::TransportQuality;

pub use honk_transport::quic::*;

mod client;
mod packet_transport;
#[path = "quic/stream.rs"]
mod quic_stream;

pub use packet_transport::{
    PacketTransportEndpoint, packet_transport_endpoint, packet_transport_endpoint_with_metrics,
};
pub(crate) use quic_stream::{QuicConnState, dial_quic_stream, exporter_auth, spawn_conn_reaper};

struct TrackedConnection<C> {
    id: u64,
    connection: Connection,
    _endpoint: crate::runtime::RuntimeEndpoint,
    state: Weak<C>,
    monitor: Arc<QuicClientConnectionMonitor>,
}

struct State<C> {
    /// Endpoint of the most recent dial that completed its handshake (cleared by
    /// [`QuicClient::release_cached`]). Once that connection has closed, holding it
    /// keeps its port bound while the next dial binds, so that dial gets a different
    /// port; [`QuicClient::force_close`] also closes it.
    endpoint: Option<crate::runtime::RuntimeEndpoint>,
    conn: Option<(Connection, Arc<C>)>,
    connections: Vec<TrackedConnection<C>>,
    next_connection_id: u64,
    quality: Option<Arc<TransportQuality>>,

    /// Set by [`QuicClient::force_close`]: future dials fail instead of
    /// re-dialing into a closed client.
    closed: bool,
}

/// Per-server QUIC connection holder.
///
/// Keeps at most one active QUIC connection to the server and re-dials on
/// demand (first use, connection loss, or explicit [`QuicClient::invalidate`]).
/// **Rotation overlaps by construction**: a flow owns its `(Connection,
/// Arc<C>)` pair, so when the holder detects the connection's close reason
/// and dials a fresh one, in-flight streams/datagram flows finish on the
/// old connection while new flows land on the new one — one Active plus
/// one draining, without a hard cut. The generic `C` is the
/// protocol-specific per-connection state (demux maps, background task
/// handles, ...), built by the `setup` closure inside the single-flight
/// critical section so concurrent dialers share exactly one handshake.
pub struct QuicClient<C> {
    server_host: String,
    server_port: u16,
    server_name: String,
    config: ClientConfig,
    /// Optional custom endpoint constructor, called with the address family
    /// (`true` = IPv6) of the resolved server address. Hysteria2 uses this to
    /// run QUIC over a salamander-obfuscated socket; when unset the plain
    /// marked socket from [`client_endpoint`] is used.
    endpoint_factory: Option<Arc<dyn Fn(bool) -> io::Result<Endpoint> + Send + Sync>>,
    /// Attempt QUIC 0-RTT early-data connection when a resumed session ticket is cached.
    zero_rtt: bool,
    /// Advertised `max_udp_payload_size` cap for the default endpoint (see
    /// [`client_endpoint`] for the safe 1252 default).
    mtu: u16,
    flow_control_profiles: Arc<AdaptiveFlowProfiles>,
    state: Arc<Mutex<State<C>>>,
    task_scope: crate::runtime::TaskScope,
}

#[cfg(test)]
mod client_tests;
