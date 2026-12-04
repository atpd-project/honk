//! Disco encrypted peer path probing and DERP <-> direct UDP selection.

pub mod stun;

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crypto_box::aead::Aead as _;
use crypto_box::{Nonce, PublicKey, SalsaBox, SecretKey};
use ring::rand::{SecureRandom as _, SystemRandom};
use tokio::net::UdpSocket;

use crate::transport::TailscaleTransport;

/// Magic header identifying Tailscale Disco control packets inside UDP/DERP.
pub const DISCO_MAGIC: [u8; 6] = [0x54, 0x53, 0xf0, 0x9f, 0x92, 0xac];

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const HEADER_LEN: usize = DISCO_MAGIC.len() + KEY_LEN + NONCE_LEN;
const TYPE_PING: u8 = 0x01;
const TYPE_PONG: u8 = 0x02;
const TYPE_CALL_ME_MAYBE: u8 = 0x03;
const VERSION: u8 = 0;
const TX_ID_LEN: usize = 12;
const ENDPOINT_LEN: usize = 16 + 2;
/// Each endpoint is pinged, so one message cannot fan out without bound.
const MAX_CALL_ME_MAYBE_ENDPOINTS: usize = 64;

/// Check whether `pkt` begins with [`DISCO_MAGIC`].
pub fn is_disco_packet(pkt: &[u8]) -> bool {
    pkt.len() >= DISCO_MAGIC.len() && pkt[..DISCO_MAGIC.len()] == DISCO_MAGIC
}

/// Sender disco key of a framed packet, readable before any decryption work.
pub fn disco_sender(pkt: &[u8]) -> Option<[u8; 32]> {
    if !is_disco_packet(pkt) || pkt.len() < HEADER_LEN {
        return None;
    }
    pkt[DISCO_MAGIC.len()..DISCO_MAGIC.len() + KEY_LEN]
        .try_into()
        .ok()
}

/// Encrypted Disco payload variants (the `disco` package's binary messages).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoMessage {
    Ping { tx_id: [u8; 12], node_key: [u8; 32] },
    Pong { tx_id: [u8; 12], src: SocketAddr },
    CallMeMaybe { my_endpoints: Vec<SocketAddr> },
}

fn push_endpoint(out: &mut Vec<u8>, addr: &SocketAddr) {
    let ip16 = match addr.ip() {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    };
    out.extend_from_slice(&ip16.octets());
    out.extend_from_slice(&addr.port().to_be_bytes());
}

fn parse_endpoint(raw: &[u8]) -> SocketAddr {
    let mut octets = [0u8; 16];
    octets.copy_from_slice(&raw[..16]);
    let ip = Ipv6Addr::from(octets);
    let ip = ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4);
    SocketAddr::new(ip, u16::from_be_bytes([raw[16], raw[17]]))
}

impl DiscoMessage {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        match self {
            DiscoMessage::Ping { tx_id, node_key } => {
                out.extend_from_slice(&[TYPE_PING, VERSION]);
                out.extend_from_slice(tx_id);
                out.extend_from_slice(node_key);
            }
            DiscoMessage::Pong { tx_id, src } => {
                out.extend_from_slice(&[TYPE_PONG, VERSION]);
                out.extend_from_slice(tx_id);
                push_endpoint(&mut out, src);
            }
            DiscoMessage::CallMeMaybe { my_endpoints } => {
                out.extend_from_slice(&[TYPE_CALL_ME_MAYBE, VERSION]);
                for ep in my_endpoints {
                    push_endpoint(&mut out, ep);
                }
            }
        }
        out
    }

    fn decode(raw: &[u8]) -> Option<Self> {
        let (&kind, rest) = raw.split_first()?;
        let (_version, body) = rest.split_first()?;
        match kind {
            TYPE_PING => {
                let tx_id = body.get(..TX_ID_LEN)?.try_into().ok()?;
                // Older peers omit the node key; padding may follow it.
                let node_key = body
                    .get(TX_ID_LEN..TX_ID_LEN + KEY_LEN)
                    .and_then(|k| k.try_into().ok())
                    .unwrap_or([0u8; 32]);
                Some(DiscoMessage::Ping { tx_id, node_key })
            }
            TYPE_PONG => {
                let tx_id = body.get(..TX_ID_LEN)?.try_into().ok()?;
                let src = parse_endpoint(body.get(TX_ID_LEN..TX_ID_LEN + ENDPOINT_LEN)?);
                Some(DiscoMessage::Pong { tx_id, src })
            }
            TYPE_CALL_ME_MAYBE => {
                if body.is_empty() || body.len() % ENDPOINT_LEN != 0 {
                    return None;
                }
                Some(DiscoMessage::CallMeMaybe {
                    my_endpoints: body
                        .as_chunks::<ENDPOINT_LEN>()
                        .0
                        .iter()
                        .take(MAX_CALL_ME_MAYBE_ENDPOINTS)
                        .map(|ep| parse_endpoint(ep))
                        .collect(),
                })
            }
            _ => None,
        }
    }
}

fn disco_box(local_disco_priv: &[u8; 32], remote_disco_pub: &[u8; 32]) -> SalsaBox {
    SalsaBox::new(
        &PublicKey::from(*remote_disco_pub),
        &SecretKey::from(*local_disco_priv),
    )
}

/// Encrypt and frame a [`DiscoMessage`] for `remote_disco_pub` (NaCl box, as in `disco`).
pub fn seal_disco_message(
    local_disco_priv: &[u8; 32],
    local_disco_pub: &[u8; 32],
    remote_disco_pub: &[u8; 32],
    msg: &DiscoMessage,
) -> Option<Vec<u8>> {
    let mut nonce = [0u8; NONCE_LEN];
    SystemRandom::new().fill(&mut nonce).ok()?;
    let nonce = Nonce::from(nonce);
    let ct = disco_box(local_disco_priv, remote_disco_pub)
        .encrypt(&nonce, msg.encode().as_slice())
        .ok()?;
    let mut out = Vec::with_capacity(HEADER_LEN + ct.len());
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
    let sender_pub = disco_sender(pkt)?;
    let nonce = Nonce::from_slice(&pkt[DISCO_MAGIC.len() + KEY_LEN..HEADER_LEN]);
    let plain = disco_box(local_disco_priv, &sender_pub)
        .decrypt(nonce, &pkt[HEADER_LEN..])
        .ok()?;
    Some((sender_pub, DiscoMessage::decode(&plain)?))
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

    /// Return the peer's home DERP region, if known.
    pub fn home_derp(&self, node_key: &[u8; 32]) -> Option<u16> {
        self.peers.get(node_key).and_then(|s| s.home_derp)
    }
}
