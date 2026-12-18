use std::net::SocketAddr;
use std::ops::Range;

use bytes::Bytes;

use crate::proxy::addr::dialed_domain_peer;

#[cfg(test)]
pub(crate) use honk_transport::h3_wire::MAX_FIELD_SECTION;
pub use honk_transport::h3_wire::varint::{
    random_padding, read_varint_stream, skip_bytes, varint_len, write_varint,
};

/// Auth request target: `POST https://hysteria/auth` (`protocol/http.go:8-10`).
pub(super) const URL_HOST: &str = "hysteria";
pub(super) const URL_PATH: &str = "/auth";

pub(super) const HEADER_AUTH: &str = "hysteria-auth";
pub(super) const HEADER_UDP: &str = "hysteria-udp";
pub(super) const HEADER_CC_RX: &str = "hysteria-cc-rx";
pub(super) const HEADER_PADDING: &str = "hysteria-padding";

/// Authentication success status (`protocol/http.go:17`).
pub(super) const STATUS_AUTH_OK: u16 = 233;

/// TCP request frame type on a client bi stream (`protocol/proxy.go:16`).
pub(super) const FRAME_TYPE_TCP_REQUEST: u64 = 0x401;

/// DoS guards mirrored from `protocol/proxy.go:19-24`.
pub(super) const MAX_ADDRESS_LENGTH: u64 = 2048;
pub(super) const MAX_MESSAGE_LENGTH: u64 = 2048;
pub(super) const MAX_PADDING_LENGTH: u64 = 4096;
pub const MAX_UDP_SIZE: usize = 4096;

/// Padding ranges (`protocol/padding.go:26-31`).
pub(super) const AUTH_PADDING_MIN: usize = 256;
pub(super) const AUTH_PADDING_MAX: usize = 2048;
pub(super) const TCP_PADDING_MIN: usize = 64;
pub(super) const TCP_PADDING_MAX: usize = 512;

/// TCP request bytes for one bi stream (`protocol/proxy.go:69-85`): frame
/// type `0x401`, address as a varint-length-prefixed string, random padding.
pub(super) fn encode_tcp_request(addr: &str) -> Vec<u8> {
    let padding = random_padding(TCP_PADDING_MIN, TCP_PADDING_MAX);
    let mut out = Vec::with_capacity(8 + addr.len() + padding.len());
    write_varint(&mut out, FRAME_TYPE_TCP_REQUEST);
    write_varint(&mut out, addr.len() as u64);
    out.extend_from_slice(addr.as_bytes());
    write_varint(&mut out, padding.len() as u64);
    out.extend_from_slice(padding.as_bytes());
    out
}

#[derive(Debug)]
enum UdpPeer {
    Ip(SocketAddr),
    Domain { host: Range<usize>, port: u16 },
}

/// One decoded inbound UDP message datagram, see `protocol/proxy.go:162-169`.
#[derive(Debug)]
pub(super) struct UdpInbound {
    pub(super) session_id: u32,
    pub(super) packet_id: u16,
    pub(super) frag_id: u8,
    pub(super) frag_total: u8,
    peer: UdpPeer,
    payload_offset: usize,
    data: Bytes,
}

impl UdpInbound {
    #[inline]
    pub(super) fn peer(&self, dialed: Option<&str>, target: SocketAddr) -> Option<SocketAddr> {
        match &self.peer {
            UdpPeer::Ip(peer) => Some(*peer),
            UdpPeer::Domain { host, port } => {
                dialed_domain_peer(dialed, target, &self.data[host.clone()], *port)
            }
        }
    }

    #[inline]
    pub(super) fn into_payload(mut self) -> Bytes {
        bytes::Buf::advance(&mut self.data, self.payload_offset);
        self.data
    }
}

/// Parsed Hysteria2 UDP datagram with raw address text preserved for inbound dispatch.
#[derive(Debug)]
pub struct RawUdpDatagram {
    pub session_id: u32,
    pub packet_id: u16,
    pub frag_id: u8,
    pub frag_total: u8,
    addr_range: Range<usize>,
    payload_offset: usize,
    data: Bytes,
}

impl RawUdpDatagram {
    pub fn decode(data: Bytes) -> Option<Self> {
        let (session_id, packet_id, frag_id, frag_total, start, end) = parse_udp_header(&data)?;
        Some(Self {
            session_id,
            packet_id,
            frag_id,
            frag_total,
            addr_range: start..end,
            payload_offset: end,
            data,
        })
    }

    pub fn addr_str(&self) -> &str {
        std::str::from_utf8(&self.data[self.addr_range.clone()]).unwrap_or("")
    }

    pub fn into_payload(mut self) -> Bytes {
        bytes::Buf::advance(&mut self.data, self.payload_offset);
        self.data
    }
}

fn parse_udp_header(data: &[u8]) -> Option<(u32, u16, u8, u8, usize, usize)> {
    if data.len() < 9 {
        return None;
    }
    let session_id = u32::from_be_bytes(data[0..4].try_into().ok()?);
    let packet_id = u16::from_be_bytes(data[4..6].try_into().ok()?);
    let frag_id = data[6];
    let frag_total = data[7];
    if frag_total == 0 || frag_id >= frag_total {
        return None;
    }
    let first = data[8];
    let len_len = 1usize << (first >> 6);
    if data.len() < 8 + len_len {
        return None;
    }
    let mut addr_len = (first & 0x3f) as u64;
    for &b in &data[9..8 + len_len] {
        addr_len = (addr_len << 8) | b as u64;
    }
    if addr_len == 0 || addr_len > MAX_ADDRESS_LENGTH {
        return None;
    }
    let start = 8 + len_len;
    let addr_len = usize::try_from(addr_len).ok()?;
    let end = start.checked_add(addr_len)?;
    if data.len() <= end {
        return None;
    }
    std::str::from_utf8(&data[start..end]).ok()?;
    Some((session_id, packet_id, frag_id, frag_total, start, end))
}

/// Decode a UDP message datagram (`protocol/proxy.go:195-221`).
pub(super) fn decode_udp_message(data: Bytes) -> Option<UdpInbound> {
    let (session_id, packet_id, frag_id, frag_total, start, end) = parse_udp_header(&data)?;
    let addr = std::str::from_utf8(&data[start..end]).ok()?;
    let peer = match addr.parse::<SocketAddr>() {
        Ok(peer) => UdpPeer::Ip(peer),
        Err(_) => {
            let (host, port) = addr.rsplit_once(':')?;
            if host.is_empty() || host.contains([':', '[', ']']) {
                return None;
            }
            UdpPeer::Domain {
                host: start..start + host.len(),
                port: port.parse().ok()?,
            }
        }
    };
    Some(UdpInbound {
        session_id,
        packet_id,
        frag_id,
        frag_total,
        peer,
        payload_offset: end,
        data,
    })
}

/// Encode one UDP message datagram (`protocol/proxy.go:180-193`).
pub fn encode_udp_message(
    session_id: u32,
    packet_id: u16,
    frag_id: u8,
    frag_total: u8,
    addr: &str,
    data: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + varint_len(addr.len() as u64) + addr.len() + data.len());
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&packet_id.to_be_bytes());
    out.push(frag_id);
    out.push(frag_total);
    write_varint(&mut out, addr.len() as u64);
    out.extend_from_slice(addr.as_bytes());
    out.extend_from_slice(data);
    out
}

/// Every fragment repeats the full header, including the address (`packet.go:87-116`).
pub fn plan_udp_message<'a>(
    session_id: u32,
    packet_id: u16,
    addr: &'a str,
    data: &'a [u8],
    max_datagram: usize,
) -> anyhow::Result<impl DoubleEndedIterator<Item = Vec<u8>> + ExactSizeIterator + 'a> {
    let header = 8 + varint_len(addr.len() as u64) + addr.len();
    let (chunk, total) = if header + data.len() <= max_datagram {
        (data.len(), 1)
    } else {
        let chunk = max_datagram.saturating_sub(header);
        if chunk == 0 {
            anyhow::bail!("datagram MTU {max_datagram} too small for the UDP message header");
        }
        let total = u8::try_from(data.len().div_ceil(chunk)).map_err(|_| {
            anyhow::anyhow!("UDP payload {} bytes needs too many fragments", data.len())
        })?;
        (chunk, total)
    };
    Ok((0..total).map(move |frag_id| {
        let start = usize::from(frag_id) * chunk;
        let piece = &data[start..data.len().min(start + chunk)];
        encode_udp_message(session_id, packet_id, frag_id, total, addr, piece)
    }))
}
