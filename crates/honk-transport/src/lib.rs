#![recursion_limit = "256"]

//! Transport, dialer, TLS, REALITY, and core QUIC building blocks.

pub mod address_race;
pub mod admission;
pub mod bootstrap;
pub mod dialer;
pub mod flow_observation;
pub mod obfs;
pub mod quic;
pub mod reality;
pub mod tasks;
#[cfg(test)]
pub(crate) mod test_support;
pub mod tls;
pub mod transport;
pub mod transport_quality;
pub mod tx_pipeline;
pub mod util;

pub use dialer::{Dialer, OutboundDialer};
pub use quic::boring as quic_boring;
pub use util::{connect_marked, connect_marked_addr, connect_outbound, udp_marked_bind};
