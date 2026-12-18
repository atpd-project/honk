#![recursion_limit = "256"]

//! Outbound connection management — proxy handlers, alive tracking, group selection.
//!
//! ## Modules
//! - `proxy` — Proxy protocol implementations (SOCKS5, Trojan, Shadowsocks, etc.)
//! - `alive` — Per-protocol-per-IP-version alive detection with exponential backoff
//! - `group` — Node group manager with load balancing policies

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

pub mod alive;
pub mod descriptor;
pub mod group;
pub mod proxy;
pub mod quic;
pub use quic::boring as quic_boring;
#[cfg(test)]
#[path = "reality/wire_tests.rs"]
mod reality_wire_tests;
pub mod runtime;
pub(crate) mod session;
mod shared_error;
#[cfg(test)]
mod test_support;
pub mod urltest;

pub use dialer::{Dialer, OutboundDialer};
pub use proxy::{
    AsyncReadWrite, PacketOutbound, PacketTransport, PreparedUdpTransport, ProbeableOutbound,
    ProtocolEntry, ProxyRegistry, ProxyStream, TcpOutbound, WarmOutcome, WarmRequirement,
    WarmableOutbound,
};
pub use shared_error::SharedError;
pub use util::{connect_marked, connect_marked_addr, connect_outbound, udp_marked_bind};
