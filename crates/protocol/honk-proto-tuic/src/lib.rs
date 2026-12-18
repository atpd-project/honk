//! Pure TUIC v5 wire framing: address encoding/decoding, CONNECT / PACKET /
//! DISSOCIATE / HEARTBEAT headers, and UDP datagram fragmentation.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use honk_transport::addr::{self, SocksAddr};
use honk_transport::quic::recv_read_exact as read_exact;

pub const TUIC_VERSION: u8 = 0x05;

pub const CMD_CONNECT: u8 = 0x01;
pub const CMD_PACKET: u8 = 0x02;
pub const CMD_DISSOCIATE: u8 = 0x03;
pub const CMD_HEARTBEAT: u8 = 0x04;

pub const ATYP_NONE: u8 = 0xff;

/// Static wire bytes for a TUIC v5 HEARTBEAT datagram.
pub const HEARTBEAT_DATAGRAM: &[u8] = &[TUIC_VERSION, CMD_HEARTBEAT];

/// sing-quic default heartbeat interval (`client.go:55-57`).
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);
/// Close the shared QUIC connection after this long without any open stream.
pub const CONN_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// Grace period after sending AUTHENTICATE for the server to reject bad
/// credentials by closing the connection.
pub const AUTH_GRACE: Duration = Duration::ZERO;
/// Per-session inbound queue depth.
pub const UDP_SESSION_QUEUE_CAP: usize = 256;

/// TUIC address: the shared SOCKS5-style address encoded under sing's
/// socksaddr ATYP numbering ([`addr::ATYP_SING`]), plus TUIC's own
/// `ATYP_NONE` (`0xff`) marker used on continuation fragments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TuicAddr {
    None,
    Addr(SocksAddr),
}

impl TuicAddr {
    pub fn new(target: SocketAddr, target_domain: Option<&str>) -> io::Result<Self> {
        Ok(TuicAddr::Addr(SocksAddr::new(target, target_domain)?))
    }

    pub fn encoded_len(&self) -> usize {
        match self {
            TuicAddr::None => 1,
            TuicAddr::Addr(a) => a.encoded_len(),
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            TuicAddr::None => out.push(ATYP_NONE),
            TuicAddr::Addr(a) => a.encode_with(out, addr::ATYP_SING),
        }
    }

    /// Decode from a byte slice, advancing the cursor past the address.
    pub fn decode(cursor: &mut &[u8]) -> io::Result<TuicAddr> {
        if cursor.first() == Some(&ATYP_NONE) {
            *cursor = &cursor[1..];
            return Ok(TuicAddr::None);
        }
        SocksAddr::decode_with(cursor, addr::ATYP_SING).map(TuicAddr::Addr)
    }

    /// Read an address from a QUIC stream (used for inbound UDP-over-stream
    /// packets).
    pub async fn read_from_stream(recv: &mut quinn::RecvStream) -> io::Result<TuicAddr> {
        let mut atyp = [0u8; 1];
        read_exact(recv, &mut atyp).await?;
        if atyp[0] == ATYP_NONE {
            return Ok(TuicAddr::None);
        }
        SocksAddr::read_body(atyp[0], recv, addr::ATYP_SING)
            .await
            .map(TuicAddr::Addr)
    }
}

/// An inbound UDP packet delivered to a session bridge.
#[derive(Debug)]
pub struct UdpInbound {
    pub session_id: u16,
    pub packet_id: u16,
    pub frag_total: u8,
    pub frag_id: u8,
    pub addr: TuicAddr,
    pub data: Vec<u8>,
}

/// Encode a TUIC v5 CONNECT stream header.
pub fn encode_connect_header(addr: &TuicAddr) -> Vec<u8> {
    let mut header = Vec::with_capacity(2 + addr.encoded_len());
    header.push(TUIC_VERSION);
    header.push(CMD_CONNECT);
    addr.encode(&mut header);
    header
}

/// Encode a TUIC v5 DISSOCIATE uni-stream frame.
pub fn encode_dissociate_header(session_id: u16) -> [u8; 4] {
    let [hi, lo] = session_id.to_be_bytes();
    [TUIC_VERSION, CMD_DISSOCIATE, hi, lo]
}

/// Decode a PACKET frame body (everything after `[version, command]`).
pub fn decode_udp_message(data: &[u8]) -> io::Result<UdpInbound> {
    if data.len() < 8 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "short UDP message",
        ));
    }
    let session_id = u16::from_be_bytes(data[0..2].try_into().expect("len checked"));
    let packet_id = u16::from_be_bytes(data[2..4].try_into().expect("len checked"));
    let frag_total = data[4];
    let frag_id = data[5];
    let size = u16::from_be_bytes(data[6..8].try_into().expect("len checked")) as usize;
    let mut cursor = &data[8..];
    let addr = TuicAddr::decode(&mut cursor)?;
    if cursor.len() != size {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "UDP message length mismatch",
        ));
    }
    Ok(UdpInbound {
        session_id,
        packet_id,
        frag_total,
        frag_id,
        addr,
        data: cursor.to_vec(),
    })
}

/// Read a full PACKET frame (after `[version, command]`) from a uni stream.
pub async fn read_udp_message_stream(recv: &mut quinn::RecvStream) -> io::Result<UdpInbound> {
    let mut fixed = [0u8; 8];
    read_exact(recv, &mut fixed).await?;
    let session_id = u16::from_be_bytes(fixed[0..2].try_into().expect("array length"));
    let packet_id = u16::from_be_bytes(fixed[2..4].try_into().expect("array length"));
    let frag_total = fixed[4];
    let frag_id = fixed[5];
    let size = u16::from_be_bytes(fixed[6..8].try_into().expect("array length")) as usize;
    let addr = TuicAddr::read_from_stream(recv).await?;
    let mut data = vec![0u8; size];
    read_exact(recv, &mut data).await?;
    Ok(UdpInbound {
        session_id,
        packet_id,
        frag_total,
        frag_id,
        addr,
        data,
    })
}

/// Encode one PACKET frame (including the `[version, command]` head).
pub fn encode_udp_packet(
    session_id: u16,
    packet_id: u16,
    frag_total: u8,
    frag_id: u8,
    addr: &TuicAddr,
    data: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + addr.encoded_len() + data.len());
    out.push(TUIC_VERSION);
    out.push(CMD_PACKET);
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&packet_id.to_be_bytes());
    out.push(frag_total);
    out.push(frag_id);
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    addr.encode(&mut out);
    out.extend_from_slice(data);
    out
}

/// Build the datagram sequence for one UDP payload, fragmenting like sing's
/// `fragUDPMessage` when it exceeds the datagram MTU: the first fragment
/// carries the address, continuation fragments use ATYP 0xff.
pub fn fragment_udp_packets(
    session_id: u16,
    packet_id: u16,
    addr: &TuicAddr,
    data: &[u8],
    max_datagram: usize,
) -> anyhow::Result<Vec<Vec<u8>>> {
    let first_header = 10 + addr.encoded_len();
    if first_header + data.len() <= max_datagram {
        return Ok(vec![encode_udp_packet(
            session_id, packet_id, 1, 0, addr, data,
        )]);
    }
    let cont_header = 10 + TuicAddr::None.encoded_len();
    let first_cap = max_datagram.saturating_sub(first_header);
    let cont_cap = max_datagram.saturating_sub(cont_header);
    if first_cap == 0 || cont_cap == 0 {
        anyhow::bail!("datagram MTU {max_datagram} too small for the packet header");
    }
    let frag_total = 1 + (data.len() - first_cap).div_ceil(cont_cap);
    if frag_total > u8::MAX as usize {
        anyhow::bail!("UDP payload {} bytes needs too many fragments", data.len());
    }
    let mut out = Vec::with_capacity(frag_total);
    let mut offset = 0;
    for frag_id in 0..frag_total {
        let cap = if frag_id == 0 { first_cap } else { cont_cap };
        let end = (offset + cap).min(data.len());
        let frag_addr = if frag_id == 0 { addr } else { &TuicAddr::None };
        out.push(encode_udp_packet(
            session_id,
            packet_id,
            frag_total as u8,
            frag_id as u8,
            frag_addr,
            &data[offset..end],
        ));
        offset = end;
    }
    Ok(out)
}
