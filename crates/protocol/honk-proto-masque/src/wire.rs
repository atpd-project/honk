//! RFC 9484 CONNECT-IP / RFC 9297 Capsule & HTTP/3 Datagram wire codecs.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use base64::{Engine as _, engine::general_purpose};
use bytes::{Buf, BytesMut};
use honk_config::node::MasqueConfig;

use honk_transport::h3_wire::varint::write_varint;

pub(super) const CAPSULE_DATAGRAM: u64 = 0x00;
pub(super) const CAPSULE_ADDRESS_ASSIGN: u64 = 0x01;
pub(super) const CAPSULE_ADDRESS_REQUEST: u64 = 0x02;
pub(super) const CAPSULE_ROUTE_ADVERTISEMENT: u64 = 0x03;

pub(super) const H3_SETTINGS_H3_DATAGRAM: u64 = 0x33;
pub(super) const H3_FRAME_DATA: u64 = 0x00;
pub(super) const MAX_CAPSULE_PAYLOAD: usize = 65_536;
const MAX_CAPSULE_BUFFER: usize = MAX_CAPSULE_PAYLOAD * 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct AssignedAddress {
    pub request_id: u64,
    pub ip: IpAddr,
    pub prefix_len: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct AddressRange {
    pub start: IpAddr,
    pub end: IpAddr,
    pub ip_protocol: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Capsule {
    Datagram(Vec<u8>),
    AddressAssign(Vec<AssignedAddress>),
    AddressRequest(Vec<AssignedAddress>),
    RouteAdvertisement(Vec<AddressRange>),
    Unknown { capsule_type: u64, payload: Vec<u8> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MasqueVersion {
    H1,
    H2,
    H3,
}

impl MasqueVersion {
    pub(super) fn candidate_sequence(config: &MasqueConfig) -> Vec<Self> {
        let primary = match config.effective_version() {
            1 => Self::H1,
            2 => Self::H2,
            _ => Self::H3,
        };
        let alpn_allows = |ver: Self| {
            if !config.tls.enabled || config.tls.alpn.is_empty() {
                return true;
            }
            let alpn = match ver {
                Self::H3 => "h3",
                Self::H2 => "h2",
                Self::H1 => "http/1.1",
            };
            config.tls.alpn.iter().any(|item| item == alpn)
        };
        let ordered: &[Self] = if config.disable_version_fallback {
            match primary {
                Self::H3 => &[Self::H3],
                Self::H2 => &[Self::H2],
                Self::H1 => &[Self::H1],
            }
        } else {
            match primary {
                Self::H3 => &[Self::H3, Self::H2, Self::H1],
                Self::H2 => &[Self::H2, Self::H1],
                Self::H1 => &[Self::H1],
            }
        };
        ordered
            .iter()
            .copied()
            .filter(|&ver| {
                (config.tls.enabled || ver != Self::H3)
                    && (!config.warp || ver != Self::H1)
                    && alpn_allows(ver)
            })
            .collect()
    }
}

/// Format an HTTP Host / `:authority` value matching RFC 9110 defaults.
pub(super) fn format_authority(host: &str, port: u16, tls_enabled: bool) -> String {
    let default_port = if tls_enabled { 443 } else { 80 };
    let bracketed = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if port == default_port {
        bracketed
    } else {
        format!("{bracketed}:{port}")
    }
}

pub(super) fn basic_auth_header(username: Option<&str>, password: Option<&str>) -> Option<String> {
    let u = username.unwrap_or("");
    let p = password.unwrap_or("");
    if u.is_empty() && p.is_empty() {
        return None;
    }
    let creds = format!("{u}:{p}");
    Some(format!(
        "Basic {}",
        general_purpose::STANDARD.encode(creds.as_bytes())
    ))
}

/// Decode a QUIC variable-length integer from `buf` if enough bytes exist.
/// Returns `Ok(None)` when incomplete and advances `*buf` on success.
pub(super) fn read_varint_slice(buf: &mut &[u8]) -> Option<(u64, usize)> {
    let &first = buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut val = u64::from(first & 0x3f);
    for &b in &buf[1..len] {
        val = (val << 8) | u64::from(b);
    }
    *buf = &buf[len..];
    Some((val, len))
}

#[derive(Debug)]
pub(super) struct CapsuleDecoder {
    buf: BytesMut,
    include_context_id: bool,
}

impl Default for CapsuleDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl CapsuleDecoder {
    pub(super) fn new() -> Self {
        Self::with_context_id(true)
    }

    pub(super) fn with_context_id(include_context_id: bool) -> Self {
        Self {
            buf: BytesMut::new(),
            include_context_id,
        }
    }

    pub(super) fn feed(&mut self, data: &[u8]) -> io::Result<()> {
        if self.buf.len().saturating_add(data.len()) > MAX_CAPSULE_BUFFER {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "MASQUE capsule buffer overflow",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(())
    }

    pub(super) fn next_capsule(&mut self) -> io::Result<Option<Capsule>> {
        let mut cursor: &[u8] = &self.buf;
        let Some((capsule_type, _)) = read_varint_slice(&mut cursor) else {
            return Ok(None);
        };
        let Some((len, _)) = read_varint_slice(&mut cursor) else {
            return Ok(None);
        };
        let Some(len) = usize::try_from(len)
            .ok()
            .filter(|&n| n <= MAX_CAPSULE_PAYLOAD)
        else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "MASQUE capsule payload exceeds limit",
            ));
        };
        if cursor.len() < len {
            return Ok(None);
        }
        let header_len = self.buf.len() - cursor.len();
        self.buf.advance(header_len);
        let payload = self.buf.split_to(len).to_vec();
        decode_capsule(capsule_type, payload, self.include_context_id).map(Some)
    }
}

pub(super) fn encode_capsule(capsule_type: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + payload.len());
    write_varint(&mut out, capsule_type);
    write_varint(&mut out, payload.len() as u64);
    out.extend_from_slice(payload);
    out
}

/// Encode an RFC 9484 §5 `DATAGRAM` capsule carrying a raw IP packet (`Context ID = 0`).
#[cfg(test)]
pub(super) fn encode_datagram_capsule(packet: &[u8]) -> Vec<u8> {
    encode_datagram_capsule_with_context_id(packet, true)
}

pub(super) fn encode_datagram_capsule_with_context_id(
    packet: &[u8],
    include_context_id: bool,
) -> Vec<u8> {
    if !include_context_id {
        return encode_capsule(CAPSULE_DATAGRAM, packet);
    }
    let payload_len = 1 + packet.len();
    let mut out = Vec::with_capacity(16 + payload_len);
    write_varint(&mut out, CAPSULE_DATAGRAM);
    write_varint(&mut out, payload_len as u64);
    write_varint(&mut out, 0);
    out.extend_from_slice(packet);
    out
}

pub(super) fn encode_h3_datagram(quarter_stream_id: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + payload.len());
    write_varint(&mut out, quarter_stream_id);
    write_varint(&mut out, 0); // RFC 9484 context ID 0 = raw IP packet
    out.extend_from_slice(payload);
    out
}

pub(super) fn decode_h3_datagram(frame: &[u8]) -> Option<(u64, u64, &[u8])> {
    let mut cursor = frame;
    let (quarter_stream_id, _) = read_varint_slice(&mut cursor)?;
    let (context_id, _) = read_varint_slice(&mut cursor)?;
    Some((quarter_stream_id, context_id, cursor))
}

pub(super) fn encode_address_request(items: &[AssignedAddress]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(items.len() * 20);
    for item in items {
        write_varint(&mut payload, item.request_id);
        match item.ip {
            IpAddr::V4(v4) => {
                payload.push(4);
                payload.extend_from_slice(&v4.octets());
                payload.push(item.prefix_len);
            }
            IpAddr::V6(v6) => {
                payload.push(6);
                payload.extend_from_slice(&v6.octets());
                payload.push(item.prefix_len);
            }
        }
    }
    encode_capsule(CAPSULE_ADDRESS_REQUEST, &payload)
}

pub(super) fn encode_route_advertisement(ranges: &[AddressRange]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(ranges.len() * 34);
    for range in ranges {
        match (range.start, range.end) {
            (IpAddr::V4(s), IpAddr::V4(e)) => {
                payload.push(4);
                payload.extend_from_slice(&s.octets());
                payload.extend_from_slice(&e.octets());
            }
            (IpAddr::V6(s), IpAddr::V6(e)) => {
                payload.push(6);
                payload.extend_from_slice(&s.octets());
                payload.extend_from_slice(&e.octets());
            }
            _ => continue,
        }
        payload.push(range.ip_protocol);
    }
    encode_capsule(CAPSULE_ROUTE_ADVERTISEMENT, &payload)
}

fn decode_capsule(
    capsule_type: u64,
    payload: Vec<u8>,
    include_context_id: bool,
) -> io::Result<Capsule> {
    match capsule_type {
        CAPSULE_DATAGRAM => {
            if !include_context_id {
                return Ok(Capsule::Datagram(payload));
            }
            let mut cursor = payload.as_slice();
            let (context_id, _) = read_varint_slice(&mut cursor).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "DATAGRAM: missing context_id")
            })?;
            if context_id == 0 {
                Ok(Capsule::Datagram(cursor.to_vec()))
            } else {
                Ok(Capsule::Unknown {
                    capsule_type: CAPSULE_DATAGRAM,
                    payload,
                })
            }
        }
        CAPSULE_ADDRESS_ASSIGN => {
            decode_address_items(&payload, "ADDRESS_ASSIGN").map(Capsule::AddressAssign)
        }
        CAPSULE_ADDRESS_REQUEST => {
            decode_address_items(&payload, "ADDRESS_REQUEST").map(Capsule::AddressRequest)
        }
        CAPSULE_ROUTE_ADVERTISEMENT => {
            decode_route_advertisement(&payload).map(Capsule::RouteAdvertisement)
        }
        other => Ok(Capsule::Unknown {
            capsule_type: other,
            payload,
        }),
    }
}

fn decode_address_items(payload: &[u8], label: &str) -> io::Result<Vec<AssignedAddress>> {
    let mut cursor = payload;
    let mut items = Vec::new();
    while !cursor.is_empty() {
        let (request_id, _) = read_varint_slice(&mut cursor).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{label}: short request_id"),
            )
        })?;
        let (ip, prefix_len) = read_ip_and_prefix(&mut cursor, label)?;
        items.push(AssignedAddress {
            request_id,
            ip,
            prefix_len,
        });
    }
    Ok(items)
}

fn read_ip_and_prefix(cursor: &mut &[u8], label: &str) -> io::Result<(IpAddr, u8)> {
    let (&version, rest) = cursor.split_first().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{label}: missing ip version"),
        )
    })?;
    *cursor = rest;
    match version {
        4 => {
            if cursor.len() < 5 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{label}: truncated IPv4 entry"),
                ));
            }
            let ip = IpAddr::V4(Ipv4Addr::new(cursor[0], cursor[1], cursor[2], cursor[3]));
            let prefix_len = cursor[4];
            *cursor = &cursor[5..];
            if prefix_len > 32 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{label}: invalid IPv4 prefix length"),
                ));
            }
            Ok((ip, prefix_len))
        }
        6 => {
            if cursor.len() < 17 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{label}: truncated IPv6 entry"),
                ));
            }
            let octets: [u8; 16] = cursor[..16].try_into().expect("checked len");
            let ip = IpAddr::V6(Ipv6Addr::from(octets));
            let prefix_len = cursor[16];
            *cursor = &cursor[17..];
            if prefix_len > 128 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{label}: invalid IPv6 prefix length"),
                ));
            }
            Ok((ip, prefix_len))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{label}: unsupported ip version {version}"),
        )),
    }
}

fn read_ip(cursor: &mut &[u8], version: u8, label: &str) -> io::Result<IpAddr> {
    match version {
        4 => {
            if cursor.len() < 4 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{label}: truncated IPv4 address"),
                ));
            }
            let ip = IpAddr::V4(Ipv4Addr::new(cursor[0], cursor[1], cursor[2], cursor[3]));
            *cursor = &cursor[4..];
            Ok(ip)
        }
        6 => {
            if cursor.len() < 16 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{label}: truncated IPv6 address"),
                ));
            }
            let octets: [u8; 16] = cursor[..16].try_into().expect("checked len");
            *cursor = &cursor[16..];
            Ok(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{label}: unsupported ip version {version}"),
        )),
    }
}

fn decode_route_advertisement(payload: &[u8]) -> io::Result<Vec<AddressRange>> {
    let mut cursor = payload;
    let mut ranges = Vec::new();
    while !cursor.is_empty() {
        let (&version, rest) = cursor.split_first().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "ROUTE_ADVERTISEMENT: missing version",
            )
        })?;
        cursor = rest;
        let start = read_ip(&mut cursor, version, "ROUTE_ADVERTISEMENT")?;
        let end = read_ip(&mut cursor, version, "ROUTE_ADVERTISEMENT")?;
        if start > end {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ROUTE_ADVERTISEMENT: start address exceeds end address",
            ));
        }
        let (&ip_protocol, tail) = cursor.split_first().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "ROUTE_ADVERTISEMENT: missing ip protocol",
            )
        })?;
        cursor = tail;
        ranges.push(AddressRange {
            start,
            end,
            ip_protocol,
        });
    }
    Ok(ranges)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct IpPacketInfo {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub l4_proto: u8,
    pub hop_limit: u8,
}

pub(super) fn inspect_ip_packet(pkt: &[u8]) -> Option<IpPacketInfo> {
    let &first = pkt.first()?;
    match first >> 4 {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = usize::from(first & 0x0f) * 4;
            let total_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
            if ihl < 20 || total_len < ihl || total_len > pkt.len() {
                return None;
            }
            Some(IpPacketInfo {
                src: IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15])),
                dst: IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19])),
                l4_proto: pkt[9],
                hop_limit: pkt[8],
            })
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
            if 40 + payload_len > pkt.len() {
                return None;
            }
            let src_bytes: [u8; 16] = pkt[8..24].try_into().ok()?;
            let dst_bytes: [u8; 16] = pkt[24..40].try_into().ok()?;
            Some(IpPacketInfo {
                src: IpAddr::V6(Ipv6Addr::from(src_bytes)),
                dst: IpAddr::V6(Ipv6Addr::from(dst_bytes)),
                l4_proto: pkt[6],
                hop_limit: pkt[7],
            })
        }
        _ => None,
    }
}

pub(super) fn routes_contain(routes: &[AddressRange], dst: IpAddr, l4_proto: u8) -> bool {
    if routes.is_empty() {
        return true;
    }
    routes.iter().any(|range| {
        (range.ip_protocol == 0 || range.ip_protocol == l4_proto)
            && match (range.start, range.end, dst) {
                (IpAddr::V4(s), IpAddr::V4(e), IpAddr::V4(d)) => s <= d && d <= e,
                (IpAddr::V6(s), IpAddr::V6(e), IpAddr::V6(d)) => s <= d && d <= e,
                _ => false,
            }
    })
}

#[cfg(test)]
mod wire_tests {
    use super::*;

    #[test]
    fn route_advertisement_and_datagram_context_id_roundtrip() {
        let ranges = vec![
            AddressRange {
                start: IpAddr::V4(Ipv4Addr::new(10, 99, 0, 0)),
                end: IpAddr::V4(Ipv4Addr::new(10, 99, 0, 255)),
                ip_protocol: 0,
            },
            AddressRange {
                start: IpAddr::V6("fd99::".parse().unwrap()),
                end: IpAddr::V6("fd99::ffff".parse().unwrap()),
                ip_protocol: 17,
            },
        ];
        let encoded = encode_route_advertisement(&ranges);
        let mut decoder = CapsuleDecoder::new();
        decoder.feed(&encoded).unwrap();
        assert_eq!(
            decoder.next_capsule().unwrap(),
            Some(Capsule::RouteAdvertisement(ranges))
        );

        let pkt = b"\x45\x00\x00\x14";
        let raw_cap = encode_datagram_capsule_with_context_id(pkt, false);
        let mut raw_decoder = CapsuleDecoder::with_context_id(false);
        raw_decoder.feed(&raw_cap).unwrap();
        assert_eq!(
            raw_decoder.next_capsule().unwrap(),
            Some(Capsule::Datagram(pkt.to_vec()))
        );
    }
}
