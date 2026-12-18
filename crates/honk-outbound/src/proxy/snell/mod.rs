//! Snell v3–v6 TCP/UDP outbound adapter delegating to `honk-proto-snell`.

pub mod handler;

pub use handler::SnellHandler;
#[cfg(test)]
pub use honk_proto_snell::obfs_server;
pub use honk_proto_snell::{
    HttpObfs, Snell, SnellPool, SnellStream, SnellUdpTransport, SnellV6Mode, SnellVersion, TlsObfs,
    V6Codec, aead, cipher, connect_request, pool, protocol, quic_proxy, udp, v3, v4, v6, v6_shape,
    write_header, write_zero_chunk,
};

#[cfg(test)]
mod tests;
#[cfg(test)]
mod udp_tests;
