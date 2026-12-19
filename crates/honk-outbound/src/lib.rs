#![recursion_limit = "256"]

//! Outbound connection management — proxy handlers, QUIC clients, and runtime registries.
//!
//! ## Modules
//! - `proxy` — Proxy protocol implementations (SOCKS5, Trojan, Shadowsocks, etc.)
//! - `quic` — Shared QUIC client session holders and proxied packet transports
//! - `runtime` — Per-node outbound runtime registries and admission control

pub mod descriptor;
pub mod proxy;
pub mod quic;
pub use quic::boring as quic_boring;
#[cfg(test)]
#[path = "reality/wire_tests.rs"]
mod reality_wire_tests;
pub mod runtime;
mod score_outcome;
#[cfg(test)]
#[path = "session/tests.rs"]
mod session_tests;
#[cfg(test)]
mod test_support;

pub use honk_transport::dialer::{Dialer, OutboundDialer};
pub use honk_transport::shared_error::{RouteFailureScopeKey, SharedError, next_episode};
pub use honk_transport::util::{
    connect_marked, connect_marked_addr, connect_outbound, udp_marked_bind,
};
pub use proxy::{
    AsyncReadWrite, PacketOutbound, PacketTransport, PreparedUdpTransport, ProbeableOutbound,
    ProtocolEntry, ProxyRegistry, ProxyStream, TcpOutbound, WarmOutcome, WarmRequirement,
    WarmableOutbound,
};
pub use score_outcome::ScoreOutcome;
