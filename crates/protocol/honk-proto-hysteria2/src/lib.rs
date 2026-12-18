//! Pure Hysteria2 wire framing, Salamander/Gecko UDP obfuscation, port hopping,
//! and UDP datagram fragmentation/encoding primitives.

use std::net::SocketAddr;

pub use honk_transport::h3_wire::h3;
pub mod salamander;
pub mod udp;
pub mod wire;

pub use salamander::{
    HopState, Hy2ObfsMode, Hy2UdpSocket, SALAMANDER_MIN_PSK_LEN, SALAMANDER_SALT_LEN,
    hy2_endpoint_factory_with_mode,
};
#[cfg(any(test, feature = "test-util"))]
pub use salamander::{blake2b256, salamander_open, salamander_seal};
pub use udp::{PreparedPackets, encode_non_default_target, encode_prepared};
pub use wire::{
    AUTH_PADDING_MAX, AUTH_PADDING_MIN, FRAME_TYPE_TCP_REQUEST, HEADER_AUTH, HEADER_CC_RX,
    HEADER_PADDING, HEADER_UDP, MAX_ADDRESS_LENGTH, MAX_MESSAGE_LENGTH, MAX_PADDING_LENGTH,
    MAX_UDP_SIZE, RawUdpDatagram, STATUS_AUTH_OK, TCP_PADDING_MAX, TCP_PADDING_MIN, URL_HOST,
    URL_PATH, UdpInbound, decode_udp_message, encode_tcp_request, encode_udp_message,
    plan_udp_message, random_padding, read_varint_stream, skip_bytes, varint_len, write_varint,
};

/// Auth request: HEADERS frame for `POST https://hysteria/auth`.
/// The receive limit is bytes/s; 0 asks the server to use its configured congestion controller.
pub fn auth_request_frame(password: &str, rx_bytes_per_second: u64) -> Vec<u8> {
    let padding = wire::random_padding(AUTH_PADDING_MIN, AUTH_PADDING_MAX);
    let section = h3::qpack_encode_request_fields(&[
        (":authority", URL_HOST),
        (":method", "POST"),
        (":path", URL_PATH),
        (":scheme", "https"),
        (HEADER_AUTH, password),
        (HEADER_CC_RX, &rx_bytes_per_second.to_string()),
        (HEADER_PADDING, padding.as_str()),
        ("content-length", "0"),
    ]);
    h3::h3_headers_frame(&section)
}

/// `host:port` address string for the wire (domain preferred; IPv6 gets
/// brackets via `SocketAddr`'s `Display`).
pub fn target_string(target: SocketAddr, target_domain: Option<&str>) -> String {
    match target_domain {
        Some(domain) => format!("{domain}:{}", target.port()),
        None => target.to_string(),
    }
}
