#![recursion_limit = "256"]

//! Outbound connection management — proxy handlers, QUIC clients, and runtime registries.
//!
//! ## Modules
//! - `proxy` — Proxy protocol implementations (SOCKS5, Trojan, Shadowsocks, etc.)
//! - `quic` — Shared QUIC client session holders and proxied packet transports
//! - `runtime` — Per-node outbound runtime registries and admission control

pub(crate) use honk_transport::address_race;
pub use honk_transport::bootstrap;
pub use honk_transport::dialer;
pub use honk_transport::reality;
pub use honk_transport::tls;
pub use honk_transport::transport;
pub use honk_transport::transport_quality;
pub(crate) use honk_transport::tx_pipeline;
pub use honk_transport::util;
pub use honk_transport::wire_enum;

pub mod descriptor;
pub mod proxy;
pub mod quic;
pub use quic::boring as quic_boring;
#[cfg(test)]
#[path = "reality/wire_tests.rs"]
mod reality_wire_tests;
pub mod runtime;
mod score_outcome;
pub(crate) mod session;
pub mod shared_error;
#[cfg(test)]
mod test_support;

pub use dialer::{Dialer, OutboundDialer};
pub use proxy::{
    AsyncReadWrite, PacketOutbound, PacketTransport, PreparedUdpTransport, ProbeableOutbound,
    ProtocolEntry, ProxyRegistry, ProxyStream, TcpOutbound, WarmOutcome, WarmRequirement,
    WarmableOutbound,
};
pub use score_outcome::ScoreOutcome;
pub use shared_error::{RouteFailureScopeKey, SharedError, next_episode};
pub use util::{connect_marked, connect_marked_addr, connect_outbound, udp_marked_bind};
