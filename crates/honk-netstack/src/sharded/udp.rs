//! Zero-shard direct IPv4/IPv6 + UDP packet codec and socket handle.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};

use bytes::Bytes;
use parking_lot::Mutex;
use tokio::sync::mpsc;

use super::wire::{PROTO_UDP, ipv4_header_checksum, l4_checksum};
use super::{L3PacketSink, NetstackError};

pub const IPV4_UDP_HDR_LEN: usize = 28;
pub const IPV6_UDP_HDR_LEN: usize = 48;

/// Header-only direct IPv4/IPv6 + UDP packet builder enforcing MTU constraints.
pub struct UdpFrameCodec;

impl UdpFrameCodec {
    /// Encode a single UDP datagram directly into a newly sized IPv4/IPv6 packet.
    pub fn encode(
        src_ip: IpAddr,
        src_port: u16,
        dst: SocketAddr,
        mtu: u16,
        payload: &[u8],
    ) -> Result<Bytes, NetstackError> {
        let total_len = match (src_ip, dst.ip()) {
            (IpAddr::V4(_), IpAddr::V4(_)) => IPV4_UDP_HDR_LEN + payload.len(),
            (IpAddr::V6(_), IpAddr::V6(_)) => IPV6_UDP_HDR_LEN + payload.len(),
            _ => return Err(NetstackError::AddressFamilyMismatch),
        };
        if total_len > usize::from(mtu) {
            return Err(NetstackError::InvalidSize {
                len: total_len,
                max: usize::from(mtu),
            });
        }

        let mut pkt = vec![0u8; total_len];
        let ip_len = match (src_ip, dst.ip()) {
            (IpAddr::V4(_), IpAddr::V4(_)) => 20,
            (IpAddr::V6(_), IpAddr::V6(_)) => 40,
            _ => unreachable!(),
        };
        let udp_len = total_len - ip_len;
        {
            let udp = &mut pkt[ip_len..total_len];
            udp[0..2].copy_from_slice(&src_port.to_be_bytes());
            udp[2..4].copy_from_slice(&dst.port().to_be_bytes());
            udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
            udp[8..].copy_from_slice(payload);
            let mut cksum = l4_checksum(src_ip, dst.ip(), PROTO_UDP, udp);
            if cksum == 0 {
                cksum = 0xffff;
            }
            udp[6..8].copy_from_slice(&cksum.to_be_bytes());
        }

        match (src_ip, dst.ip()) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                pkt[0] = 0x45;
                pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
                pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
                pkt[8] = 64;
                pkt[9] = PROTO_UDP;
                pkt[12..16].copy_from_slice(&s.octets());
                pkt[16..20].copy_from_slice(&d.octets());
                let ip_cksum = ipv4_header_checksum(&pkt[..20]);
                pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());
            }
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                pkt[0] = 0x60;
                pkt[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
                pkt[6] = PROTO_UDP;
                pkt[7] = 64;
                pkt[8..24].copy_from_slice(&s.octets());
                pkt[24..40].copy_from_slice(&d.octets());
            }
            _ => unreachable!(),
        }

        Ok(Bytes::from(pkt))
    }
}

/// Local address, connected remote peer, and receiver of one socket.
type UdpBinding = (SocketAddr, SocketAddr, mpsc::Sender<Bytes>);

pub(crate) struct UdpTable {
    next_port: AtomicU16,
    /// Replies must match the connected tuple, not just the local port.
    sockets: Mutex<HashMap<u16, UdpBinding>>,
}

impl UdpTable {
    pub(crate) fn new() -> Self {
        Self {
            next_port: AtomicU16::new(32768),
            sockets: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn alloc(
        self: &Arc<Self>,
        src_ip: IpAddr,
        dst: SocketAddr,
        mtu: u16,
        sink: Arc<dyn L3PacketSink>,
    ) -> Result<NetstackUdpSocket, NetstackError> {
        let mut guard = self.sockets.lock();
        let port = (0..=u16::MAX)
            .map(|_| {
                let p = self.next_port.fetch_add(1, Ordering::Relaxed);
                1024 + p % (u16::MAX - 1024 + 1)
            })
            .find(|candidate| !guard.contains_key(candidate))
            .ok_or(NetstackError::PortsExhausted)?;
        let (tx, rx) = mpsc::channel(256);
        guard.insert(port, (SocketAddr::new(src_ip, port), dst, tx));
        Ok(NetstackUdpSocket {
            src_ip,
            local_port: port,
            dst,
            mtu,
            sink,
            table: Arc::clone(self),
            rx: tokio::sync::Mutex::new(rx),
        })
    }

    pub(crate) fn is_bound(&self, local: SocketAddr, remote: SocketAddr) -> bool {
        matches!(self.sockets.lock().get(&local.port()), Some((bound, peer, _)) if *bound == local && *peer == remote)
    }

    pub(crate) fn deliver(&self, local: SocketAddr, remote: SocketAddr, payload: &[u8]) -> bool {
        let tx = match self.sockets.lock().get(&local.port()) {
            Some((bound, peer, tx)) if *bound == local && *peer == remote => tx.clone(),
            _ => return false,
        };
        let _ = tx.try_send(Bytes::copy_from_slice(payload));
        true
    }
}

/// Userspace UDP socket bypassing TCP shards for minimum framing overhead.
pub struct NetstackUdpSocket {
    src_ip: IpAddr,
    local_port: u16,
    dst: SocketAddr,
    mtu: u16,
    sink: Arc<dyn L3PacketSink>,
    table: Arc<UdpTable>,
    rx: tokio::sync::Mutex<mpsc::Receiver<Bytes>>,
}

impl NetstackUdpSocket {
    /// Local ephemeral source port assigned to this socket.
    pub fn local_port(&self) -> u16 {
        self.local_port
    }

    /// Target tailnet endpoint address.
    pub fn remote_addr(&self) -> SocketAddr {
        self.dst
    }

    /// Encode and transmit `payload` immediately, failing with [`NetstackError::InvalidSize`]
    /// if the framed IP+UDP packet exceeds `mtu`.
    pub async fn send(&self, payload: &[u8]) -> Result<(), NetstackError> {
        let pkt = UdpFrameCodec::encode(self.src_ip, self.local_port, self.dst, self.mtu, payload)?;
        self.sink.send_packets(&[pkt])
    }

    /// Receive the next UDP datagram payload routed to this socket.
    pub async fn recv(&self) -> Option<Bytes> {
        self.rx.lock().await.recv().await
    }
}

impl Drop for NetstackUdpSocket {
    fn drop(&mut self) {
        self.table.sockets.lock().remove(&self.local_port);
    }
}
