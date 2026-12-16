//! Shared stream transport constants and framing utilities used by both
//! `honk-outbound` clients and `honk-inbound` servers (`ws`, `httpupgrade`,
//! `grpc`, `http`, `xhttp`), mirroring `sing-box/transport/`.

/// HTTP/2 client connection preface (RFC 9113 §3.4).
pub const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// RFC 6455 WebSocket `Sec-WebSocket-Accept` GUID.
pub const WS_MAGIC: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Default maximum HTTP/2 DATA frame payload written per chunk.
pub const H2_MAX_WRITE: usize = 16 * 1024;

/// Normalize a stream transport path (`ws`, `http`, `httpupgrade`, `xhttp`),
/// ensuring a leading `/` and falling back to `default_path` when empty.
pub fn normalize_transport_path(raw: Option<&str>, default_path: &str) -> String {
    let trimmed = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_path);
    if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    }
}

/// Build the canonical gRPC `GunService` HTTP/2 `:path` (`/<service>/Tun`).
pub fn grpc_service_path(service_name: Option<&str>) -> String {
    let svc = service_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("GunService");
    format!("/{svc}/Tun")
}
