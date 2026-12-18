//! Pure Hysteria2 UDP datagram framing helpers.

use std::io::{self, Write as _};
use std::net::SocketAddr;

use bytes::Bytes;

use crate::wire::{self, MAX_ADDRESS_LENGTH};

pub enum PreparedPackets {
    Single(Option<Bytes>),
    Many(std::vec::IntoIter<Bytes>),
}

impl Iterator for PreparedPackets {
    type Item = Bytes;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Single(packet) => packet.take(),
            Self::Many(packets) => packets.next(),
        }
    }
}

fn decimal_digits_u16(port: u16) -> usize {
    match port {
        0..=9 => 1,
        10..=99 => 2,
        100..=999 => 3,
        1000..=9999 => 4,
        _ => 5,
    }
}

/// Format and encode a non-default target in a synchronous frame so neither
/// the numeric nor the 2 KiB domain buffer enters the async `send_to` future.
pub fn encode_non_default_target(
    session_id: u32,
    packet_id: u16,
    max_datagram: usize,
    target: SocketAddr,
    target_domain: Option<&str>,
    data: &[u8],
) -> io::Result<PreparedPackets> {
    if let Some(domain) = target_domain {
        let port = target.port();
        if domain.len().saturating_add(1 + decimal_digits_u16(port)) > MAX_ADDRESS_LENGTH as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Hysteria2: target address too long",
            ));
        }
        let mut buf = [0u8; MAX_ADDRESS_LENGTH as usize];
        let mut cursor = io::Cursor::new(buf.as_mut_slice());
        write!(cursor, "{domain}:{port}").expect("validated domain address fits stack buffer");
        let len = cursor.position() as usize;
        let addr = std::str::from_utf8(&buf[..len]).expect("formatted address is UTF-8");
        encode_prepared(session_id, packet_id, max_datagram, addr, data)
    } else {
        let mut buf = [0u8; 64];
        let mut cursor = io::Cursor::new(buf.as_mut_slice());
        write!(cursor, "{target}").expect("SocketAddr display fits 64-byte stack buffer");
        let len = cursor.position() as usize;
        let addr = std::str::from_utf8(&buf[..len]).expect("formatted address is UTF-8");
        encode_prepared(session_id, packet_id, max_datagram, addr, data)
    }
}

pub fn encode_prepared(
    session_id: u32,
    packet_id: u16,
    max_datagram: usize,
    addr: &str,
    data: &[u8],
) -> io::Result<PreparedPackets> {
    let mut packets = wire::plan_udp_message(session_id, packet_id, addr, data, max_datagram)
        .map_err(io::Error::other)?;
    if packets.len() == 1 {
        let packet = packets
            .next()
            .expect("single-fragment iterator yields once");
        Ok(PreparedPackets::Single(Some(Bytes::from(packet))))
    } else {
        Ok(PreparedPackets::Many(
            packets.map(Bytes::from).collect::<Vec<_>>().into_iter(),
        ))
    }
}
