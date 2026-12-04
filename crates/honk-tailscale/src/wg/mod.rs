//! WireGuard peer table (`Noise_IKpsk2` + `Noise_IKhfs+psk2_25519+MLKEM768`), AllowedIPs lookup, and anti-spoof guard.

pub mod noise;
pub mod packet;
pub mod rate_limiter;
pub mod session;
pub mod timers;

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use ipnet::IpNet;
use parking_lot::Mutex;
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::control::PeerInfo;
use noise::IndexTable;
pub use packet::is_handshake_retry;
use rate_limiter::RateLimiter;
use timers::{TunnResult, WgPeerTunn};

const DESYNC_KICK_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum WireGuardError {
    #[error("connection expired")]
    ConnectionExpired,
    #[error("no current session")]
    NoCurrentSession,
    #[error("invalid AEAD tag")]
    InvalidAeadTag,
    #[error("invalid replay counter")]
    InvalidCounter,
    #[error("invalid packet")]
    InvalidPacket,
    #[error("wrong peer key")]
    WrongKey,
    #[error("non-monotonic TAI64N timestamp")]
    WrongTai64nTimestamp,
    #[error("unexpected handshake state")]
    UnexpectedPacket,
    #[error("mismatched classical/hybrid handshake variant")]
    WrongProtocolVariant,
}

/// Action produced when processing an incoming WireGuard UDP/DERP packet.
#[derive(Debug, Clone)]
pub enum WgInboundAction {
    ReplyToPeer { peer_key: [u8; 32], packet: Bytes },
    DeliverToNetstack(Bytes),
}

/// Handshake mac1/cookie admission of a datagram from a UDP source.
#[derive(Debug)]
pub enum UdpAdmission {
    Accept,
    /// Cookie reply for the source while it is over the handshake rate.
    Reply(Bytes),
    Drop,
}

struct PeerTunnel {
    info: PeerInfo,
    tunn: WgPeerTunn,
    last_desync_kick: Option<Instant>,
}

struct LocalWgIdentity {
    private: [u8; 32],
    public: PublicKey,
    rate_limiter: Arc<RateLimiter>,
}

/// Manages per-peer WireGuard sessions, `AllowedIPs` routing, and anti-spoof filtering.
pub struct WgRouter {
    local: Mutex<LocalWgIdentity>,
    index_table: IndexTable,
    peers: Mutex<HashMap<[u8; 32], PeerTunnel>>,
    anti_spoof_drops: AtomicU64,
}

impl WgRouter {
    /// Construct a new WireGuard router for local private key `local_node_private`.
    pub fn new(local_node_private: [u8; 32], _mtu: u16) -> Self {
        let secret = StaticSecret::from(local_node_private);
        let public = PublicKey::from(&secret);
        let rate_limiter = Arc::new(RateLimiter::new(public.as_bytes(), 100));
        Self {
            local: Mutex::new(LocalWgIdentity {
                private: secret.to_bytes(),
                public,
                rate_limiter,
            }),
            index_table: IndexTable::from_os_rng(),
            peers: Mutex::new(HashMap::new()),
            anti_spoof_drops: AtomicU64::new(0),
        }
    }

    /// Replace the local WireGuard private key after node-key rotation and rebuild peer tunnels.
    pub fn set_local_key(&self, new_private: [u8; 32]) {
        let secret = StaticSecret::from(new_private);
        let public = PublicKey::from(&secret);
        let rate_limiter = Arc::new(RateLimiter::new(public.as_bytes(), 100));
        let new_bytes = secret.to_bytes();

        // Hold `peers` before `local` so concurrent `sync_peers` stays strictly ordered.
        let mut guard = self.peers.lock();
        {
            let mut local = self.local.lock();
            local.private = new_bytes;
            local.public = public;
            local.rate_limiter = rate_limiter;
        }
        for (&key, entry) in guard.iter_mut() {
            entry.tunn = WgPeerTunn::new(
                StaticSecret::from(new_bytes),
                PublicKey::from(key),
                None,
                None,
                self.index_table.clone(),
                entry.info.hybrid,
            );
            entry.last_desync_kick = None;
        }
    }

    /// Synchronize active peer tunnels with `MapSnapshot.peers`.
    pub fn sync_peers(&self, next_peers: &[PeerInfo]) {
        let mut guard = self.peers.lock();
        let local_private = self.local.lock().private;
        let keep_keys: HashMap<[u8; 32], &PeerInfo> =
            next_peers.iter().map(|p| (p.node_key, p)).collect();

        guard.retain(|k, _| keep_keys.contains_key(k));

        for (&key, &info) in &keep_keys {
            if let Some(existing) = guard.get_mut(&key) {
                existing.tunn.set_hybrid(info.hybrid);
                existing.info = info.clone();
            } else {
                let tunn = WgPeerTunn::new(
                    StaticSecret::from(local_private),
                    PublicKey::from(key),
                    None,
                    None,
                    self.index_table.clone(),
                    info.hybrid,
                );
                guard.insert(
                    key,
                    PeerTunnel {
                        info: info.clone(),
                        tunn,
                        last_desync_kick: None,
                    },
                );
            }
        }
    }

    /// Look up the owning peer node key by longest-prefix match against `AllowedIPs`.
    pub fn peer_for_dst(&self, dst_ip: IpAddr) -> Option<[u8; 32]> {
        self.route_for_dst(dst_ip).map(|(k, _)| k)
    }

    /// Longest-prefix match returning the owning peer and the matched prefix length.
    pub fn route_for_dst(&self, dst_ip: IpAddr) -> Option<([u8; 32], u8)> {
        let guard = self.peers.lock();
        let mut best: Option<([u8; 32], u8)> = None;
        for (&key, entry) in guard.iter() {
            for net in &entry.info.allowed_ips {
                if net.contains(&dst_ip)
                    && best.is_none_or(|(_, best_len)| net.prefix_len() >= best_len)
                {
                    best = Some((key, net.prefix_len()));
                }
            }
        }
        best
    }

    /// Encapsulate outbound L3 packets via each matching peer's WireGuard session.
    pub fn encapsulate_batch(&self, pkts: &[Bytes]) -> Vec<([u8; 32], Bytes)> {
        let mut guard = self.peers.lock();
        let mut out = Vec::with_capacity(pkts.len());
        for raw in pkts {
            let Some((_, dst_ip)) = extract_l3_src_dst(raw) else {
                continue;
            };
            let mut best_key: Option<([u8; 32], u8)> = None;
            for (&key, entry) in guard.iter() {
                for net in &entry.info.allowed_ips {
                    if net.contains(&dst_ip)
                        && best_key.is_none_or(|(_, best_len)| net.prefix_len() >= best_len)
                    {
                        best_key = Some((key, net.prefix_len()));
                    }
                }
            }
            let Some((peer_key, _)) = best_key else {
                continue;
            };
            if let Some(entry) = guard.get_mut(&peer_key)
                && let Some(wire) = entry.tunn.handle_outgoing_packet(raw.clone())
            {
                out.push((peer_key, wire));
            }
        }
        out
    }

    /// Check handshake messages from a UDP source before any peer DH.
    pub fn admit_udp(&self, src: SocketAddr, wg_pkt: &[u8]) -> UdpAdmission {
        let limiter = self.local.lock().rate_limiter.clone();
        match limiter.verify_packet(src, wg_pkt) {
            Ok(()) => UdpAdmission::Accept,
            Err(Some(reply)) => UdpAdmission::Reply(reply),
            Err(None) => UdpAdmission::Drop,
        }
    }

    /// Decapsulate an incoming WireGuard packet from `hint_peer` (DERP) or unknown peer (UDP).
    pub fn decapsulate_incoming(
        &self,
        hint_peer: Option<[u8; 32]>,
        wg_pkt: &[u8],
    ) -> Vec<WgInboundAction> {
        let mut guard = self.peers.lock();
        let mut actions = Vec::new();
        let now = Instant::now();

        let candidate_keys: Vec<[u8; 32]> = if let Some(k) = hint_peer {
            if guard.contains_key(&k) {
                vec![k]
            } else {
                Vec::new()
            }
        } else {
            guard.keys().copied().collect()
        };

        for key in candidate_keys {
            let Some(entry) = guard.get_mut(&key) else {
                continue;
            };
            match entry.tunn.handle_incoming_packet(wg_pkt) {
                TunnResult::Done => {
                    for wire in entry.tunn.drain_queued_packets() {
                        actions.push(WgInboundAction::ReplyToPeer {
                            peer_key: key,
                            packet: wire,
                        });
                    }
                    break;
                }
                TunnResult::WriteToNetwork(wg_out) => {
                    actions.push(WgInboundAction::ReplyToPeer {
                        peer_key: key,
                        packet: wg_out,
                    });
                    for wire in entry.tunn.drain_queued_packets() {
                        actions.push(WgInboundAction::ReplyToPeer {
                            peer_key: key,
                            packet: wire,
                        });
                    }
                    break;
                }
                TunnResult::WriteToTunnel(plain) => {
                    if !plain.is_empty() {
                        if let Some((src_ip, _)) = extract_l3_src_dst(&plain)
                            && entry
                                .info
                                .allowed_ips
                                .iter()
                                .any(|net| net.contains(&src_ip))
                        {
                            actions.push(WgInboundAction::DeliverToNetstack(plain));
                        } else {
                            self.anti_spoof_drops.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    for wire in entry.tunn.drain_queued_packets() {
                        actions.push(WgInboundAction::ReplyToPeer {
                            peer_key: key,
                            packet: wire,
                        });
                    }
                    break;
                }
                TunnResult::Err(WireGuardError::NoCurrentSession)
                    if hint_peer.is_some()
                        && entry.last_desync_kick.is_none_or(|prev| {
                            now.duration_since(prev) >= DESYNC_KICK_INTERVAL
                        }) =>
                {
                    entry.last_desync_kick = Some(now);
                    if let Some(init) = entry.tunn.format_handshake_initiation(false) {
                        actions.push(WgInboundAction::ReplyToPeer {
                            peer_key: key,
                            packet: init,
                        });
                    }
                    break;
                }
                TunnResult::Err(_) => continue,
            }
        }
        actions
    }

    /// Poll WireGuard session timers across all peers and emit keepalive/rekey frames.
    pub fn update_timers(&self) -> Vec<([u8; 32], Bytes)> {
        // Rate limiter resets even with zero peers (GHSA-m2rr-7rr7-vmp7).
        self.local.lock().rate_limiter.try_reset_count();
        let mut guard = self.peers.lock();
        let mut out = Vec::new();
        for (&key, entry) in guard.iter_mut() {
            if let Ok(Some(wg_out)) = entry.tunn.update_timers() {
                out.push((key, wg_out));
            }
        }
        out
    }

    /// Return our derived WireGuard public key.
    pub fn local_public_bytes(&self) -> [u8; 32] {
        self.local.lock().public.to_bytes()
    }

    /// Count packets rejected due to spoofed inner source IP outside `AllowedIPs`.
    pub fn anti_spoof_drops(&self) -> u64 {
        self.anti_spoof_drops.load(Ordering::Relaxed)
    }

    /// Return the configured `AllowedIPs` prefixes for a peer, if present.
    pub fn peer_allowed_ips(&self, peer_key: &[u8; 32]) -> Option<Vec<IpNet>> {
        self.peers
            .lock()
            .get(peer_key)
            .map(|entry| entry.info.allowed_ips.clone())
    }
}

/// Extract source and destination IPs from an IPv4 or IPv6 L3 packet.
pub fn extract_l3_src_dst(pkt: &[u8]) -> Option<(IpAddr, IpAddr)> {
    let ver = pkt.first()? >> 4;
    match ver {
        4 if pkt.len() >= 20 => {
            let src = IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]));
            let dst = IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));
            Some((src, dst))
        }
        6 if pkt.len() >= 40 => {
            let src_octets: [u8; 16] = pkt[8..24].try_into().ok()?;
            let dst_octets: [u8; 16] = pkt[24..40].try_into().ok()?;
            Some((
                IpAddr::V6(Ipv6Addr::from(src_octets)),
                IpAddr::V6(Ipv6Addr::from(dst_octets)),
            ))
        }
        _ => None,
    }
}
