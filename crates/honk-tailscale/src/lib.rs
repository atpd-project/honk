#![forbid(unsafe_code)]

//! Pure-Rust userspace Tailscale client components for `honk`.

pub mod control;
pub mod derp;
pub mod disco;
pub mod engine;
pub mod filter;
pub mod keys;
pub use honk_netstack::sharded as netstack;
pub mod relay;
pub mod ssh;
pub mod taildrop;
mod tls;
pub mod transport;
pub mod wg;

use std::io;
use std::net::SocketAddr;

use async_trait::async_trait;
use honk_adapter::{PacketRejection, PacketTransport};

/// `PacketTransport` adapter backed by a userspace netstack UDP socket.
pub struct TailscalePacketTransport(pub netstack::NetstackUdpSocket);

impl std::fmt::Debug for TailscalePacketTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TailscalePacketTransport")
            .field("remote", &self.0.remote_addr())
            .field("local_port", &self.0.local_port())
            .finish()
    }
}

#[async_trait]
impl PacketTransport for TailscalePacketTransport {
    fn relay_addr(&self) -> SocketAddr {
        self.0.remote_addr()
    }

    async fn send_packet(&self, data: &[u8]) -> io::Result<()> {
        self.0.send(data).await.map_err(|err| match err {
            netstack::NetstackError::InvalidSize { .. } => PacketRejection::InvalidSize.into(),
            other => io::Error::other(other.to_string()),
        })
    }

    async fn recv_packet(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let pkt = self.0.recv().await.ok_or_else(|| {
            io::Error::new(io::ErrorKind::UnexpectedEof, "tailscale UDP socket closed")
        })?;
        let n = pkt.len().min(buf.len());
        buf[..n].copy_from_slice(&pkt[..n]);
        Ok((n, self.0.remote_addr()))
    }
}
