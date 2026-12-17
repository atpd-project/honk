//! Safe-Rust sharded userspace TCP (backed by [`crate::TcpStack`]) and direct UDP engine.

pub mod tcp;
pub mod udp;
pub mod wire;

#[cfg(test)]
mod tests;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use thiserror::Error;
use tokio::sync::mpsc;

use tcp::TcpShard;
use udp::{UdpFrameCodec, UdpTable};
use wire::{DecodedPacket, parse_ip_packet};

pub use tcp::{InboundTcpConn, NetstackTcpStream};
pub use udp::NetstackUdpSocket;

/// An inbound UDP datagram received outside active outbound sockets (for exit/subnet forwarding).
#[derive(Debug, Clone)]
pub struct InboundUdpPacket {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub payload: Bytes,
}

#[derive(Debug, Error)]
pub enum NetstackError {
    #[error("payload size {len} exceeds MTU limit {max}")]
    InvalidSize { len: usize, max: usize },
    #[error("address family mismatch between source and destination")]
    AddressFamilyMismatch,
    #[error("no free UDP source port")]
    PortsExhausted,
    #[error("netstack packet sink closed")]
    SinkClosed,
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

const MAX_DIAL_PORT_ATTEMPTS: usize = 16;

/// Outbound L3 IP packet sink fed in batches by [`ShardedNetstack`].
pub trait L3PacketSink: Send + Sync + 'static {
    fn send_packets(&self, pkts: &[Bytes]) -> Result<(), NetstackError>;
}

/// Destination-sharded userspace TCP/IP + direct UDP engine.
pub struct ShardedNetstack {
    pub mtu: u16,
    pub shard_count: usize,
    pub sink: Arc<dyn L3PacketSink>,
    shards: Vec<Arc<TcpShard>>,
    udp_table: Arc<UdpTable>,
    inbound_udp_tx: Option<mpsc::Sender<InboundUdpPacket>>,
}

impl ShardedNetstack {
    /// Construct a new netstack with configured `mtu` (1280 for Tailscale), `shard_count`, and `sink`.
    pub fn new(mtu: u16, shard_count: usize, sink: Arc<dyn L3PacketSink>) -> Arc<Self> {
        let count = shard_count.max(1);
        let mut shards = Vec::with_capacity(count);
        for idx in 0..count {
            shards.push(TcpShard::spawn(idx, count, mtu, Arc::clone(&sink), None));
        }
        Arc::new(Self {
            mtu,
            shard_count: count,
            sink,
            shards,
            udp_table: Arc::new(UdpTable::new()),
            inbound_udp_tx: None,
        })
    }

    /// Construct a netstack also emitting passive TCP accepts and non-local UDP datagrams.
    pub fn new_with_inbound(
        mtu: u16,
        shard_count: usize,
        sink: Arc<dyn L3PacketSink>,
        inbound_tcp_tx: mpsc::Sender<InboundTcpConn>,
        inbound_udp_tx: mpsc::Sender<InboundUdpPacket>,
    ) -> Arc<Self> {
        let count = shard_count.max(1);
        let mut shards = Vec::with_capacity(count);
        for idx in 0..count {
            shards.push(TcpShard::spawn(
                idx,
                count,
                mtu,
                Arc::clone(&sink),
                Some(inbound_tcp_tx.clone()),
            ));
        }
        Arc::new(Self {
            mtu,
            shard_count: count,
            sink,
            shards,
            udp_table: Arc::new(UdpTable::new()),
            inbound_udp_tx: Some(inbound_udp_tx),
        })
    }

    fn select_shard(&self, local_port: u16, remote: SocketAddr) -> usize {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let mix = |h: &mut u64, bytes: &[u8]| {
            for &b in bytes {
                *h ^= u64::from(b);
                *h = h.wrapping_mul(0x0100_0000_01b3);
            }
        };
        mix(&mut h, &local_port.to_le_bytes());
        match remote.ip() {
            IpAddr::V4(ip) => mix(&mut h, &ip.octets()),
            IpAddr::V6(ip) => mix(&mut h, &ip.octets()),
        }
        mix(&mut h, &remote.port().to_le_bytes());
        (h as usize) % self.shard_count
    }

    /// Demux an inbound L3 IPv4/IPv6 packet into the owning TCP shard or direct UDP socket.
    pub fn deliver_inbound(&self, pkt: &[u8]) {
        match parse_ip_packet(pkt) {
            Some(DecodedPacket::Tcp { src, tcp, .. }) => {
                let shard_idx = self.select_shard(tcp.dst_port, SocketAddr::new(src, tcp.src_port));
                self.shards[shard_idx].enqueue_inbound(Bytes::copy_from_slice(pkt));
            }
            Some(DecodedPacket::Udp { src, dst, udp }) => {
                if !self.udp_table.deliver(
                    SocketAddr::new(dst, udp.dst_port),
                    SocketAddr::new(src, udp.src_port),
                    udp.payload,
                ) && let Some(tx) = &self.inbound_udp_tx
                {
                    let _ = tx.try_send(InboundUdpPacket {
                        src: SocketAddr::new(src, udp.src_port),
                        dst: SocketAddr::new(dst, udp.dst_port),
                        payload: Bytes::copy_from_slice(udp.payload),
                    });
                }
            }
            None => {}
        }
    }

    /// Whether a UDP datagram `remote -> local` is a reply to one of this stack's own sockets.
    pub fn owns_udp_flow(&self, local: SocketAddr, remote: SocketAddr) -> bool {
        self.udp_table.is_bound(local, remote)
    }

    /// Encode and send a raw UDP datagram from `src` to `dst` through the L3 packet sink.
    pub fn send_udp_packet(
        &self,
        src: SocketAddr,
        dst: SocketAddr,
        payload: &[u8],
    ) -> Result<(), NetstackError> {
        let pkt = UdpFrameCodec::encode(src.ip(), src.port(), dst, self.mtu, payload)?;
        self.sink.send_packets(&[pkt])
    }

    /// Actively dial a remote tailnet TCP endpoint.
    pub async fn dial_tcp(
        &self,
        src_ip: IpAddr,
        dst: SocketAddr,
        timeout: Duration,
    ) -> io::Result<NetstackTcpStream> {
        if src_ip.is_ipv4() != dst.ip().is_ipv4() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TCP dial address family mismatch",
            ));
        }
        let deadline = tokio::time::Instant::now() + timeout;
        for _ in 0..MAX_DIAL_PORT_ATTEMPTS {
            let local_port = self.shards[0].alloc_port(0);
            let shard_idx = self.select_shard(local_port, dst);
            let rx = self.shards[shard_idx].enqueue_dial(src_ip, local_port, dst);
            let stream = tokio::time::timeout_at(deadline, rx)
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "TCP dial handshake timed out")
                })?
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "TCP shard dropped dial"))?;
            let stream = match stream {
                Err(e) if e.kind() == io::ErrorKind::AddrInUse => continue,
                Err(e) => return Err(e),
                Ok(stream) => stream,
            };
            tokio::time::timeout_at(
                deadline,
                std::future::poll_fn(|cx| stream.poll_established(cx)),
            )
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "TCP dial handshake timed out")
            })??;
            return Ok(NetstackTcpStream::new(stream));
        }
        Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "no free TCP source port for destination",
        ))
    }

    /// Open a direct-framed UDP socket bound to `(src_ip, ephemeral_port) -> dst`.
    pub fn open_udp(
        &self,
        src_ip: IpAddr,
        dst: SocketAddr,
    ) -> Result<NetstackUdpSocket, NetstackError> {
        if src_ip.is_ipv4() != dst.ip().is_ipv4() {
            return Err(NetstackError::AddressFamilyMismatch);
        }
        self.udp_table
            .alloc(src_ip, dst, self.mtu, Arc::clone(&self.sink))
    }

    /// Total active TCP timer entries across all shards (for leak verification).
    pub fn active_timer_count(&self) -> usize {
        self.shards.iter().map(|s| s.active_timer_count()).sum()
    }

    /// Gracefully shut down all TCP shard tasks and UDP tables.
    pub async fn shutdown(&self) {
        for shard in &self.shards {
            shard.shutdown().await;
        }
    }
}
