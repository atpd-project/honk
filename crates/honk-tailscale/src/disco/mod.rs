//! Disco encrypted peer path probing and DERP <-> direct UDP selection.

pub mod stun;

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use blake2::{Blake2s256, Digest as _};
use chacha20poly1305::aead::{Aead as _, KeyInit as _};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ring::rand::{SecureRandom as _, SystemRandom};
use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::transport::TailscaleTransport;

/// Magic header identifying Tailscale Disco control packets inside UDP/DERP.
pub const DISCO_MAGIC: [u8; 6] = [0x54, 0x53, 0xf0, 0x9f, 0x92, 0xac];

/// Check whether `pkt` begins with [`DISCO_MAGIC`].
pub fn is_disco_packet(pkt: &[u8]) -> bool {
    pkt.len() >= DISCO_MAGIC.len() && pkt[..DISCO_MAGIC.len()] == DISCO_MAGIC
}

/// Encrypted Disco payload variants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiscoMessage {
    Ping {
        tx_id: [u8; 12],
        node_key: [u8; 32],
    },
    Pong {
        tx_id: [u8; 12],
        src: SocketAddr,
    },
    CallMeMaybe {
        my_endpoints: Vec<SocketAddr>,
    },
}

fn disco_cipher(local_disco_priv: &[u8; 32], remote_disco_pub: &[u8; 32]) -> XChaCha20Poly1305 {
    let secret = StaticSecret::from(*local_disco_priv);
    let peer = PublicKey::from(*remote_disco_pub);
    let shared = secret.diffie_hellman(&peer);
    let mut hasher = Blake2s256::new();
    hasher.update(b"honk-disco-box");
    hasher.update(shared.as_bytes());
    let key: [u8; 32] = hasher.finalize().into();
    XChaCha20Poly1305::new_from_slice(&key).expect("32-byte key")
}

/// Encrypt and frame a [`DiscoMessage`] for `remote_disco_pub`.
pub fn seal_disco_message(
    local_disco_priv: &[u8; 32],
    local_disco_pub: &[u8; 32],
    remote_disco_pub: &[u8; 32],
    msg: &DiscoMessage,
) -> Option<Vec<u8>> {
    let plain = serde_json::to_vec(msg).ok()?;
    let mut nonce = [0u8; 24];
    SystemRandom::new().fill(&mut nonce).ok()?;
    let ct = disco_cipher(local_disco_priv, remote_disco_pub)
        .encrypt(&XNonce::from(nonce), plain.as_slice())
        .ok()?;
    let mut out = Vec::with_capacity(6 + 32 + 24 + ct.len());
    out.extend_from_slice(&DISCO_MAGIC);
    out.extend_from_slice(local_disco_pub);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Some(out)
}

/// Decrypt an incoming Disco packet, returning `(sender_disco_pub, message)`.
pub fn open_disco_message(
    local_disco_priv: &[u8; 32],
    pkt: &[u8],
) -> Option<([u8; 32], DiscoMessage)> {
    if !is_disco_packet(pkt) || pkt.len() < 6 + 32 + 24 {
        return None;
    }
    let mut sender_pub = [0u8; 32];
    sender_pub.copy_from_slice(&pkt[6..38]);
    let nonce = &pkt[38..62];
    let xnonce = XNonce::try_from(nonce).ok()?;
    let plain = disco_cipher(local_disco_priv, &sender_pub)
        .decrypt(&xnonce, &pkt[62..])
        .ok()?;
    let msg: DiscoMessage = serde_json::from_slice(&plain).ok()?;
    Some((sender_pub, msg))
}

/// Bound IPv4 + optional IPv6 UDP sockets created via [`TailscaleTransport::bind_udp`].
pub struct UdpProbeSockets {
    pub v4: Arc<UdpSocket>,
    pub v6: Option<Arc<UdpSocket>>,
}

impl UdpProbeSockets {
    /// Bind non-blocking bypass-marked UDP sockets for WireGuard/STUN/Disco.
    pub async fn bind(transport: &dyn TailscaleTransport) -> io::Result<Self> {
        let v4 = transport.bind_udp(false).await?;
        let v6 = transport.bind_udp(true).await.ok();
        Ok(Self { v4, v6 })
    }
}

/// Selected delivery route for an outbound packet to a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerRoute {
    Direct(SocketAddr),
    Derp(u16),
}

#[derive(Debug, Clone)]
struct DirectEndpointState {
    addr: SocketAddr,
    last_pong: Instant,
    rtt: Duration,
}

#[derive(Debug, Clone)]
struct PeerPathState {
    home_derp: Option<u16>,
    candidate_endpoints: Vec<SocketAddr>,
    active_direct: Option<DirectEndpointState>,
}

/// Per-peer active path state machine (`DERP` baseline, promoted on Disco `Pong`).
pub struct PathSelector {
    pub direct_ttl: Duration,
    peers: HashMap<[u8; 32], PeerPathState>,
}

impl PathSelector {
    /// Construct a path selector with `direct_ttl` direct-path expiry window.
    pub fn new(direct_ttl: Duration) -> Self {
        Self {
            direct_ttl,
            peers: HashMap::new(),
        }
    }

    /// Register or update a peer's home DERP and candidate direct UDP endpoints.
    pub fn upsert_peer(
        &mut self,
        node_key: [u8; 32],
        home_derp: Option<u16>,
        endpoints: Vec<SocketAddr>,
    ) {
        self.peers
            .entry(node_key)
            .and_modify(|state| {
                state.home_derp = home_derp;
                state.candidate_endpoints = endpoints.clone();
            })
            .or_insert_with(|| PeerPathState {
                home_derp,
                candidate_endpoints: endpoints,
                active_direct: None,
            });
    }

    /// Record a validated Disco `Pong` from `from` to promote direct UDP transport.
    pub fn on_pong(&mut self, node_key: &[u8; 32], from: SocketAddr, rtt: Duration, now: Instant) {
        if let Some(state) = self.peers.get_mut(node_key) {
            state.active_direct = Some(DirectEndpointState {
                addr: from,
                last_pong: now,
                rtt,
            });
        }
    }

    /// Expire stale direct paths and fall back to `home_derp`.
    pub fn sweep_expired(&mut self, now: Instant) {
        for state in self.peers.values_mut() {
            if let Some(direct) = &state.active_direct
                && now.duration_since(direct.last_pong) >= self.direct_ttl
            {
                state.active_direct = None;
            }
        }
    }

    /// Select the current best route for `node_key`.
    pub fn select_route(&self, node_key: &[u8; 32], now: Instant) -> Option<PeerRoute> {
        let state = self.peers.get(node_key)?;
        if let Some(direct) = &state.active_direct
            && now.duration_since(direct.last_pong) < self.direct_ttl
        {
            return Some(PeerRoute::Direct(direct.addr));
        }
        state.home_derp.map(PeerRoute::Derp)
    }

    /// Return candidate UDP endpoints known for `node_key`.
    pub fn candidates(&self, node_key: &[u8; 32]) -> &[SocketAddr] {
        self.peers
            .get(node_key)
            .map(|s| s.candidate_endpoints.as_slice())
            .unwrap_or(&[])
    }

    /// Return last measured direct RTT if active.
    pub fn direct_rtt(&self, node_key: &[u8; 32]) -> Option<Duration> {
        self.peers
            .get(node_key)
            .and_then(|s| s.active_direct.as_ref().map(|d| d.rtt))
    }
}
