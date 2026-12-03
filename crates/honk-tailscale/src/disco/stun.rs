//! Minimal RFC 5389 STUN Binding codec (`XOR-MAPPED-ADDRESS` IPv4/IPv6).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const MSG_BINDING_REQUEST: u16 = 0x0001;
const MSG_BINDING_RESPONSE: u16 = 0x0101;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// Encode a 20-byte RFC 5389 STUN Binding Request.
pub fn encode_binding_request(tx_id: [u8; 12]) -> [u8; 20] {
    let mut out = [0u8; 20];
    out[0..2].copy_from_slice(&MSG_BINDING_REQUEST.to_be_bytes());
    out[2..4].copy_from_slice(&0u16.to_be_bytes());
    out[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    out[8..20].copy_from_slice(&tx_id);
    out
}

/// Encode an RFC 5389 STUN Binding Success Response with `XOR-MAPPED-ADDRESS`.
pub fn encode_binding_response(tx_id: [u8; 12], mapped: SocketAddr) -> Vec<u8> {
    let xor_port = mapped.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    let mut attr = Vec::with_capacity(24);
    attr.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    match mapped.ip() {
        IpAddr::V4(v4) => {
            attr.extend_from_slice(&8u16.to_be_bytes());
            attr.push(0x00);
            attr.push(0x01);
            attr.extend_from_slice(&xor_port.to_be_bytes());
            let raw = u32::from(v4) ^ STUN_MAGIC_COOKIE;
            attr.extend_from_slice(&raw.to_be_bytes());
        }
        IpAddr::V6(v6) => {
            attr.extend_from_slice(&20u16.to_be_bytes());
            attr.push(0x00);
            attr.push(0x02);
            attr.extend_from_slice(&xor_port.to_be_bytes());
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            mask[4..16].copy_from_slice(&tx_id);
            let mut octets = v6.octets();
            for (b, m) in octets.iter_mut().zip(mask.iter()) {
                *b ^= *m;
            }
            attr.extend_from_slice(&octets);
        }
    }

    let mut out = Vec::with_capacity(20 + attr.len());
    out.extend_from_slice(&MSG_BINDING_RESPONSE.to_be_bytes());
    out.extend_from_slice(&(attr.len() as u16).to_be_bytes());
    out.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    out.extend_from_slice(&tx_id);
    out.extend_from_slice(&attr);
    out
}

/// Parse an RFC 5389 STUN Binding Response and return the mapped endpoint.
pub fn decode_binding_response(pkt: &[u8], expected_tx: &[u8; 12]) -> Option<SocketAddr> {
    if pkt.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([pkt[0], pkt[1]]);
    let msg_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    let cookie = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
    if msg_type != MSG_BINDING_RESPONSE
        || cookie != STUN_MAGIC_COOKIE
        || &pkt[8..20] != expected_tx
        || pkt.len() < 20 + msg_len
    {
        return None;
    }

    let mut pos = 20;
    let end = 20 + msg_len;
    let mut fallback = None;
    while pos + 4 <= end {
        let attr_type = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let attr_len = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]) as usize;
        pos += 4;
        if pos + attr_len > end {
            return None;
        }
        let val = &pkt[pos..pos + attr_len];
        if attr_type == ATTR_XOR_MAPPED_ADDRESS
            && let Some(addr) = decode_addr_attr(val, true, expected_tx)
        {
            return Some(addr);
        } else if attr_type == ATTR_MAPPED_ADDRESS
            && let Some(addr) = decode_addr_attr(val, false, expected_tx)
        {
            fallback = Some(addr);
        }
        let padded = (attr_len + 3) & !3;
        pos = pos.saturating_add(padded);
    }
    fallback
}

fn decode_addr_attr(val: &[u8], xor: bool, tx_id: &[u8; 12]) -> Option<SocketAddr> {
    if val.len() < 4 {
        return None;
    }
    let family = val[1];
    let mut port = u16::from_be_bytes([val[2], val[3]]);
    if xor {
        port ^= (STUN_MAGIC_COOKIE >> 16) as u16;
    }
    match family {
        0x01 if val.len() >= 8 => {
            let mut raw = u32::from_be_bytes([val[4], val[5], val[6], val[7]]);
            if xor {
                raw ^= STUN_MAGIC_COOKIE;
            }
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(raw)), port))
        }
        0x02 if val.len() >= 20 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&val[4..20]);
            if xor {
                let mut mask = [0u8; 16];
                mask[..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
                mask[4..16].copy_from_slice(tx_id);
                for (b, m) in octets.iter_mut().zip(mask.iter()) {
                    *b ^= *m;
                }
            }
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        _ => None,
    }
}
