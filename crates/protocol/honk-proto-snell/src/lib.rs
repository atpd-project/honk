#![cfg_attr(test, allow(clippy::clone_on_ref_ptr, clippy::redundant_clone))]
//! Snell v3–v6 TCP/UDP outbound codecs, pooling, and dial helpers.

pub mod aead;
pub mod cipher;
pub mod dial;
#[cfg(any(test, feature = "test-util"))]
pub mod obfs_server;
pub mod pool;
pub mod protocol;
pub mod quic_proxy;
pub mod udp;
pub mod v3;
pub mod v4;
pub mod v6;
pub mod v6_shape;

pub use dial::{
    SnellStream, SnellVersion, build_snell, build_snell_with_mode, dial_pooled, dial_tcp,
    dial_with_tcp, open_tcp_udp_stream, open_udp_transport,
};
pub use honk_transport::obfs::{HttpObfs, TlsObfs};
pub use pool::SnellPool;
pub use protocol::{Snell, connect_request, write_header, write_zero_chunk};
pub use udp::SnellUdpTransport;
pub use v6::{SnellV6Mode, V6Codec};
