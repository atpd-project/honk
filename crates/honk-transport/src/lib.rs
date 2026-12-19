#![recursion_limit = "256"]

//! Transport, dialer, TLS, REALITY, and core QUIC building blocks.

pub mod addr;
pub mod address_race;
pub mod admission;
pub mod bootstrap;
pub mod dialer;
pub mod error;
pub mod flow_observation;
pub mod h2_connect;
pub mod h3_wire;
pub mod headroom;
pub mod mux;
pub mod obfs;
pub mod quic;
pub mod reality;
pub mod session;
pub mod shared_error;
pub mod stream;
pub mod tasks;
#[cfg(test)]
pub(crate) mod test_support;
pub mod tls;
pub mod transport;
pub mod transport_quality;
pub mod tx_pipeline;
pub mod uot;
pub mod util;
pub mod v2ray_transport;

pub use dialer::{Dialer, OutboundDialer};
pub use quic::boring as quic_boring;
pub use shared_error::SharedError;
pub use stream::{
    FramePoison, FrameWrite, Http1Head, PrependStream, ProxyStream, network_allows_udp,
    read_http1_head,
};
pub use tasks::AbortOnDrop;
pub use util::{connect_marked, connect_marked_addr, connect_outbound, udp_marked_bind};
