//! IPv4/IPv6 + TCP/UDP packet parser, serializer, options, and RFC 1071 checksums.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_PSH: u8 = 0x08;
pub const TCP_ACK: u8 = 0x10;

pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

/// Sequence-number comparisons modulo 2^32 (RFC 793 / RFC 9293).
#[inline]
pub fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

#[inline]
pub fn seq_le(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) <= 0
}

#[inline]
pub fn seq_gt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

#[inline]
pub fn seq_ge(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) >= 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum L4Proto {
    Tcp,
    Udp,
}

/// Parsed TCP options (MSS, Window Scale, SACK Permitted, SACK blocks, Timestamps).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TcpOptions {
    pub mss: Option<u16>,
    pub window_scale: Option<u8>,
    pub sack_permitted: bool,
    pub sack_blocks: Vec<(u32, u32)>,
    pub timestamp: Option<(u32, u32)>,
}

/// Decoded TCP segment header + payload slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTcp<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    pub options: TcpOptions,
    pub payload: &'a [u8],
}

/// Decoded UDP datagram header + payload slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedUdp<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: &'a [u8],
}

/// Parsed L3 IPv4 or IPv6 packet containing an L4 payload slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedIp<'a> {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: L4Proto,
    pub payload: &'a [u8],
}

/// Owned L4 payload parsed from an IP packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedPacket<'a> {
    Tcp {
        src: IpAddr,
        dst: IpAddr,
        tcp: ParsedTcp<'a>,
    },
    Udp {
        src: IpAddr,
        dst: IpAddr,
        udp: ParsedUdp<'a>,
    },
}

/// Compute RFC 1071 ones'-complement checksum fold helper.
fn checksum_add_bytes(mut sum: u32, data: &[u8]) -> u32 {
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u32::from(u16::from_be_bytes([data[i], data[i + 1]]));
        i += 2;
    }
    if i < data.len() {
        sum += u32::from(data[i]) << 8;
    }
    sum
}

fn checksum_finish(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Compute IPv4 header checksum.
pub fn ipv4_header_checksum(hdr: &[u8]) -> u16 {
    checksum_finish(checksum_add_bytes(0, hdr))
}

/// Compute TCP/UDP pseudo-header + segment checksum.
pub fn l4_checksum(src: IpAddr, dst: IpAddr, proto: u8, segment: &[u8]) -> u16 {
    let mut sum = 0u32;
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            sum = checksum_add_bytes(sum, &s.octets());
            sum = checksum_add_bytes(sum, &d.octets());
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            sum = checksum_add_bytes(sum, &s.octets());
            sum = checksum_add_bytes(sum, &d.octets());
        }
        _ => return 0,
    }
    sum += u32::from(proto);
    let len = segment.len() as u32;
    sum += (len >> 16) & 0xffff;
    sum += len & 0xffff;
    sum = checksum_add_bytes(sum, segment);
    checksum_finish(sum)
}

/// Parse an L3 IPv4/IPv6 packet and verify header/transport checksums.
pub fn parse_ip_packet(pkt: &[u8]) -> Option<DecodedPacket<'_>> {
    let version = pkt.first()? >> 4;
    let (src, dst, proto_num, l4_slice) = match version {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = usize::from(pkt[0] & 0x0f) * 4;
            if ihl < 20 || pkt.len() < ihl {
                return None;
            }
            let total_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
            if total_len < ihl || total_len > pkt.len() {
                return None;
            }
            if ipv4_header_checksum(&pkt[..ihl]) != 0 {
                return None;
            }
            // No reassembly: a fragment's L4 bytes are not a complete header plus payload.
            if u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3fff != 0 {
                return None;
            }
            let src = IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]));
            let dst = IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));
            (src, dst, pkt[9], &pkt[ihl..total_len])
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
            if 40 + payload_len > pkt.len() {
                return None;
            }
            let src_octets: [u8; 16] = pkt[8..24].try_into().ok()?;
            let dst_octets: [u8; 16] = pkt[24..40].try_into().ok()?;
            (
                IpAddr::V6(Ipv6Addr::from(src_octets)),
                IpAddr::V6(Ipv6Addr::from(dst_octets)),
                pkt[6],
                &pkt[40..40 + payload_len],
            )
        }
        _ => return None,
    };

    match proto_num {
        PROTO_TCP => {
            if l4_slice.len() < 20 {
                return None;
            }
            if l4_checksum(src, dst, PROTO_TCP, l4_slice) != 0 {
                return None;
            }
            let data_offset = usize::from(l4_slice[12] >> 4) * 4;
            if data_offset < 20 || data_offset > l4_slice.len() {
                return None;
            }
            let options = parse_tcp_options(&l4_slice[20..data_offset]);
            Some(DecodedPacket::Tcp {
                src,
                dst,
                tcp: ParsedTcp {
                    src_port: u16::from_be_bytes([l4_slice[0], l4_slice[1]]),
                    dst_port: u16::from_be_bytes([l4_slice[2], l4_slice[3]]),
                    seq: u32::from_be_bytes([l4_slice[4], l4_slice[5], l4_slice[6], l4_slice[7]]),
                    ack: u32::from_be_bytes([l4_slice[8], l4_slice[9], l4_slice[10], l4_slice[11]]),
                    flags: l4_slice[13] & 0x3f,
                    window: u16::from_be_bytes([l4_slice[14], l4_slice[15]]),
                    options,
                    payload: &l4_slice[data_offset..],
                },
            })
        }
        PROTO_UDP => {
            if l4_slice.len() < 8 {
                return None;
            }
            let udp_len = usize::from(u16::from_be_bytes([l4_slice[4], l4_slice[5]]));
            if udp_len < 8 || udp_len > l4_slice.len() {
                return None;
            }
            let udp_bytes = &l4_slice[..udp_len];
            let has_cksum = u16::from_be_bytes([udp_bytes[6], udp_bytes[7]]) != 0;
            if (has_cksum || dst.is_ipv6()) && l4_checksum(src, dst, PROTO_UDP, udp_bytes) != 0 {
                return None;
            }
            Some(DecodedPacket::Udp {
                src,
                dst,
                udp: ParsedUdp {
                    src_port: u16::from_be_bytes([udp_bytes[0], udp_bytes[1]]),
                    dst_port: u16::from_be_bytes([udp_bytes[2], udp_bytes[3]]),
                    payload: &udp_bytes[8..],
                },
            })
        }
        _ => None,
    }
}

fn parse_tcp_options(raw: &[u8]) -> TcpOptions {
    let mut opts = TcpOptions::default();
    let mut i = 0;
    while i < raw.len() {
        match raw[i] {
            0 => break,
            1 => {
                i += 1;
            }
            kind => {
                if i + 1 >= raw.len() {
                    break;
                }
                let len = usize::from(raw[i + 1]);
                if len < 2 || i + len > raw.len() {
                    break;
                }
                let body = &raw[i + 2..i + len];
                match kind {
                    2 if body.len() == 2 => {
                        opts.mss = Some(u16::from_be_bytes([body[0], body[1]]));
                    }
                    3 if body.len() == 1 => {
                        opts.window_scale = Some(body[0].min(14));
                    }
                    4 if body.is_empty() => {
                        opts.sack_permitted = true;
                    }
                    5 if body.len().is_multiple_of(8) => {
                        for chunk in body.as_chunks::<8>().0 {
                            let left = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                            let right =
                                u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
                            opts.sack_blocks.push((left, right));
                        }
                    }
                    8 if body.len() == 8 => {
                        let tsval = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                        let tsecr = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
                        opts.timestamp = Some((tsval, tsecr));
                    }
                    _ => {}
                }
                i += len;
            }
        }
    }
    opts
}

/// Inputs for serializing a complete IPv4/IPv6 + TCP packet.
pub struct TcpPacketSpec<'a> {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    pub options: &'a TcpOptions,
    pub payload: &'a [u8],
}

/// Encode TCP options into `out`, padded with NOPs to a 4-byte boundary.
fn encode_tcp_options(opts: &TcpOptions, out: &mut Vec<u8>) {
    let start = out.len();
    if let Some(mss) = opts.mss {
        out.push(2);
        out.push(4);
        out.extend_from_slice(&mss.to_be_bytes());
    }
    if opts.sack_permitted {
        out.push(4);
        out.push(2);
    }
    if let Some(ws) = opts.window_scale {
        out.push(1); // NOP for alignment
        out.push(3);
        out.push(3);
        out.push(ws.min(14));
    }
    if let Some((tsval, tsecr)) = opts.timestamp {
        out.push(8);
        out.push(10);
        out.extend_from_slice(&tsval.to_be_bytes());
        out.extend_from_slice(&tsecr.to_be_bytes());
    }
    if !opts.sack_blocks.is_empty() {
        let count = opts.sack_blocks.len().min(3);
        out.push(1);
        out.push(1);
        out.push(5);
        out.push((2 + count * 8) as u8);
        for &(left, right) in &opts.sack_blocks[..count] {
            out.extend_from_slice(&left.to_be_bytes());
            out.extend_from_slice(&right.to_be_bytes());
        }
    }
    while !(out.len() - start).is_multiple_of(4) {
        out.push(1);
    }
}

/// Serialize a valid IPv4 or IPv6 TCP packet.
pub fn encode_tcp_packet(spec: &TcpPacketSpec<'_>) -> Option<Vec<u8>> {
    let ip_hdr_len = match (spec.src_ip, spec.dst_ip) {
        (IpAddr::V4(_), IpAddr::V4(_)) => 20,
        (IpAddr::V6(_), IpAddr::V6(_)) => 40,
        _ => return None,
    };
    let mut out = Vec::with_capacity(ip_hdr_len + 40 + spec.payload.len());
    out.resize(ip_hdr_len + 20, 0);
    encode_tcp_options(spec.options, &mut out);
    let tcp_hdr_len = out.len() - ip_hdr_len;
    out.extend_from_slice(spec.payload);
    let total_len = out.len();
    let l4_len = total_len - ip_hdr_len;

    // TCP header
    let tcp = &mut out[ip_hdr_len..total_len];
    tcp[0..2].copy_from_slice(&spec.src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&spec.dst_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&spec.seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&spec.ack.to_be_bytes());
    tcp[12] = ((tcp_hdr_len / 4) as u8) << 4;
    tcp[13] = spec.flags & 0x3f;
    tcp[14..16].copy_from_slice(&spec.window.to_be_bytes());
    let cksum = l4_checksum(spec.src_ip, spec.dst_ip, PROTO_TCP, &tcp[..l4_len]);
    tcp[16..18].copy_from_slice(&cksum.to_be_bytes());

    match (spec.src_ip, spec.dst_ip) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            out[0] = 0x45;
            out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            out[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
            out[8] = 64;
            out[9] = PROTO_TCP;
            out[12..16].copy_from_slice(&src.octets());
            out[16..20].copy_from_slice(&dst.octets());
            let ip_cksum = ipv4_header_checksum(&out[..20]);
            out[10..12].copy_from_slice(&ip_cksum.to_be_bytes());
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            out[0] = 0x60;
            out[4..6].copy_from_slice(&(l4_len as u16).to_be_bytes());
            out[6] = PROTO_TCP;
            out[7] = 64;
            out[8..24].copy_from_slice(&src.octets());
            out[24..40].copy_from_slice(&dst.octets());
        }
        _ => return None,
    }
    Some(out)
}
