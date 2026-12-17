//! Tailscale UDP Peer Relay listener (`relay_server_port`).
//!
//! Forwards authenticated peer-to-peer UDP packets addressed by 4-byte VNI /
//! session token between registered tailnet peer endpoints.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use parking_lot::RwLock;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tracing::{debug, info};

/// Peer pair registered on a Tailscale Peer Relay VNI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayAllocation {
    pub peer_a: SocketAddr,
    pub peer_b: SocketAddr,
}

/// Active UDP Peer Relay server handle.
pub struct PeerRelayServer {
    local_addr: SocketAddr,
    allocations: Arc<RwLock<HashMap<u32, RelayAllocation>>>,
    task: JoinHandle<()>,
}

impl PeerRelayServer {
    /// Bind a UDP Peer Relay socket on `bind_addr` (e.g. `0.0.0.0:<relay_server_port>`).
    pub async fn bind(bind_addr: SocketAddr) -> std::io::Result<Self> {
        let sock = Arc::new(UdpSocket::bind(bind_addr).await?);
        let local_addr = sock.local_addr()?;
        let allocations: Arc<RwLock<HashMap<u32, RelayAllocation>>> =
            Arc::new(RwLock::new(HashMap::new()));
        info!(%local_addr, "tailscale Peer Relay UDP server listening");

        let table = Arc::clone(&allocations);
        let task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let (n, src) = match sock.recv_from(&mut buf).await {
                    Ok(pair) => pair,
                    Err(err) => {
                        debug!(error = %err, "peer relay recv error");
                        continue;
                    }
                };
                if n < 4 {
                    continue;
                }
                let vni = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
                let dst = {
                    let guard = table.read();
                    guard.get(&vni).and_then(|alloc| {
                        if src == alloc.peer_a {
                            Some(alloc.peer_b)
                        } else if src == alloc.peer_b {
                            Some(alloc.peer_a)
                        } else {
                            None
                        }
                    })
                };
                if let Some(dst) = dst {
                    let _ = sock.send_to(&buf[..n], dst).await;
                }
            }
        });

        Ok(Self {
            local_addr,
            allocations,
            task,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn register_vni(&self, vni: u32, peer_a: SocketAddr, peer_b: SocketAddr) {
        self.allocations
            .write()
            .insert(vni, RelayAllocation { peer_a, peer_b });
    }

    pub fn remove_vni(&self, vni: u32) {
        self.allocations.write().remove(&vni);
    }

    pub fn shutdown(self) {
        self.task.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn peer_relay_forwards_vni_packets_bidirectionally() {
        let relay = PeerRelayServer::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let peer_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let vni = 0x0012_3456u32;
        relay.register_vni(
            vni,
            peer_a.local_addr().unwrap(),
            peer_b.local_addr().unwrap(),
        );

        let mut pkt = Vec::new();
        pkt.extend_from_slice(&vni.to_be_bytes());
        pkt.extend_from_slice(b"wg-payload");
        peer_a.send_to(&pkt, relay.local_addr()).await.unwrap();

        let mut buf = [0u8; 64];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), peer_b.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], pkt.as_slice());
        relay.shutdown();
    }
}
