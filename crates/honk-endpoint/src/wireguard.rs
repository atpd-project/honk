//! WireGuard bidirectional multi-peer L3 endpoint (`WgPeerTunn` + `ShardedNetstack`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use honk_adapter::{InboundRouter, PacketTransport};
use honk_config::endpoint::{EndpointType, WireGuardEndpointConfig};
use honk_config::node::{decode_wireguard_key, parse_wireguard_local_ip};
use honk_netstack::sharded::ShardedNetstack;
use honk_outbound::proxy::ProxyStream;
use honk_tailscale::wg::timers::{TunnResult, WgPeerTunn};
use ipnet::IpNet;
use parking_lot::Mutex;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tracing::info;

use crate::bridge::{L3Bridge, NetstackPacketTransport};
use crate::{Endpoint, EndpointStartStage};

const WG_TIMER_TICK: Duration = Duration::from_millis(250);

struct WgPeerState {
    tunn: WgPeerTunn,
    endpoint: Option<SocketAddr>,
    allowed_ips: Vec<IpNet>,
    last_src_ip: Option<IpAddr>,
}

struct RunningState {
    netstack: Arc<ShardedNetstack>,
    task: JoinHandle<()>,
}

pub struct WireGuardEndpoint {
    cfg: WireGuardEndpointConfig,
    local_v4: Option<IpAddr>,
    local_v6: Option<IpAddr>,
    ready: AtomicBool,
    running: Mutex<Option<RunningState>>,
}

impl WireGuardEndpoint {
    pub fn new(cfg: WireGuardEndpointConfig) -> Self {
        let mut local_v4 = None;
        let mut local_v6 = None;
        for raw in &cfg.address {
            if let Some(ip) = parse_wireguard_local_ip(raw) {
                match ip {
                    IpAddr::V4(_) if local_v4.is_none() => local_v4 = Some(ip),
                    IpAddr::V6(_) if local_v6.is_none() => local_v6 = Some(ip),
                    _ => {}
                }
            }
        }
        Self {
            cfg,
            local_v4,
            local_v6,
            ready: AtomicBool::new(false),
            running: Mutex::new(None),
        }
    }

    fn select_local_ip(&self, target: SocketAddr) -> anyhow::Result<IpAddr> {
        match target.ip() {
            IpAddr::V4(_) => self.local_v4.ok_or_else(|| {
                anyhow::anyhow!(
                    "wireguard endpoint '{}' has no IPv4 local_address for {}",
                    self.cfg.tag,
                    target
                )
            }),
            IpAddr::V6(_) => self.local_v6.ok_or_else(|| {
                anyhow::anyhow!(
                    "wireguard endpoint '{}' has no IPv6 local_address for {}",
                    self.cfg.tag,
                    target
                )
            }),
        }
    }

    fn build_peers(&self) -> anyhow::Result<Vec<WgPeerState>> {
        let priv_raw = decode_wireguard_key(self.cfg.private_key.as_deref().unwrap_or_default())
            .ok_or_else(|| anyhow::anyhow!("invalid wireguard private_key"))?;

        let mut peers = Vec::with_capacity(self.cfg.peers.len());
        for peer in &self.cfg.peers {
            let pub_raw = decode_wireguard_key(&peer.public_key)
                .ok_or_else(|| anyhow::anyhow!("invalid wireguard peer public_key"))?;
            let psk = peer.preshared_key.as_deref().and_then(decode_wireguard_key);
            let endpoint = peer
                .endpoint
                .as_deref()
                .and_then(|s| s.parse::<SocketAddr>().ok());
            let allowed_ips = peer
                .allowed_ips
                .iter()
                .filter_map(|raw| raw.parse::<IpNet>().ok())
                .collect();
            peers.push(WgPeerState {
                tunn: WgPeerTunn::from_raw_keys(
                    priv_raw,
                    pub_raw,
                    psk,
                    peer.persistent_keepalive,
                    false,
                ),
                endpoint,
                allowed_ips,
                last_src_ip: None,
            });
        }
        Ok(peers)
    }
}

#[async_trait::async_trait]
impl Endpoint for WireGuardEndpoint {
    fn tag(&self) -> &str {
        &self.cfg.tag
    }

    fn kind(&self) -> EndpointType {
        EndpointType::WireGuard
    }

    fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    async fn start(
        &self,
        stage: EndpointStartStage,
        router: Arc<dyn InboundRouter>,
    ) -> anyhow::Result<()> {
        match stage {
            EndpointStartStage::Initialize => {
                self.cfg.validate().map_err(anyhow::Error::msg)?;
                let _ = self.cfg.listen_addr().map_err(anyhow::Error::msg)?;
                let _ = self.build_peers()?;
                Ok(())
            }
            EndpointStartStage::Start => {
                let listen = self.cfg.listen_addr().map_err(anyhow::Error::msg)?;
                let mut peers = self.build_peers()?;
                let socket = Arc::new(UdpSocket::bind(listen).await?);
                let mtu = self.cfg.effective_mtu();
                let name = self.cfg.tag.clone();
                info!(
                    endpoint = %name,
                    kind = "wireguard",
                    %listen,
                    "Starting bidirectional L3 endpoint"
                );

                let mut bridge = L3Bridge::spawn(mtu, name, "wireguard-endpoint", router);
                let netstack = Arc::clone(&bridge.netstack);

                let task = tokio::spawn(async move {
                    let mut recv_buf = vec![0u8; 65535];
                    let mut timer = tokio::time::interval(WG_TIMER_TICK);

                    loop {
                        tokio::select! {
                            recv_res = socket.recv_from(&mut recv_buf) => {
                                let Ok((n, peer_addr)) = recv_res else { continue };
                                let pkt = &recv_buf[..n];
                                for peer in &mut peers {
                                    match peer.tunn.handle_incoming_packet(pkt) {
                                        TunnResult::WriteToNetwork(reply) => {
                                            peer.endpoint = Some(peer_addr);
                                            let _ = socket.send_to(&reply, peer_addr).await;
                                            for queued in peer.tunn.drain_queued_packets() {
                                                let _ = socket.send_to(&queued, peer_addr).await;
                                            }
                                            break;
                                        }
                                        TunnResult::WriteToTunnel(l3) => {
                                            peer.endpoint = Some(peer_addr);
                                            if let Some(src_ip) = extract_src_ip(&l3) {
                                                peer.last_src_ip = Some(src_ip);
                                            }
                                            bridge.netstack.deliver_inbound(&l3);
                                            break;
                                        }
                                        TunnResult::Done => {
                                            peer.endpoint = Some(peer_addr);
                                            break;
                                        }
                                        TunnResult::Err(_) => {}
                                    }
                                }
                            }
                            maybe_out = bridge.out_rx.recv() => {
                                let Some(l3_out) = maybe_out else { break };
                                let dst_ip = extract_dst_ip(&l3_out);
                                let target_idx = select_peer_for_dst(&peers, dst_ip);
                                if let Some(idx) = target_idx
                                    && let Some(ep) = peers[idx].endpoint
                                    && let Some(enc) = peers[idx].tunn.handle_outgoing_packet(l3_out)
                                {
                                    let _ = socket.send_to(&enc, ep).await;
                                }
                            }
                            _ = timer.tick() => {
                                for peer in &mut peers {
                                    if let Ok(Some(pkt)) = peer.tunn.update_timers()
                                        && let Some(ep) = peer.endpoint
                                    {
                                        let _ = socket.send_to(&pkt, ep).await;
                                    }
                                }
                            }
                        }
                    }
                    bridge.netstack.shutdown().await;
                });

                *self.running.lock() = Some(RunningState { netstack, task });
                self.ready.store(true, Ordering::Release);
                Ok(())
            }
            EndpointStartStage::PostStart | EndpointStartStage::Started => Ok(()),
        }
    }

    async fn close(&self) -> anyhow::Result<()> {
        self.ready.store(false, Ordering::Release);
        let state = self.running.lock().take();
        if let Some(state) = state {
            state.task.abort();
            state.netstack.shutdown().await;
        }
        Ok(())
    }

    async fn dial_tcp(
        &self,
        target: SocketAddr,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        let src_ip = self.select_local_ip(target)?;
        let netstack = self
            .running
            .lock()
            .as_ref()
            .map(|s| Arc::clone(&s.netstack))
            .ok_or_else(|| {
                anyhow::anyhow!("wireguard endpoint '{}' is not started", self.cfg.tag)
            })?;
        let stream = netstack.dial_tcp(src_ip, target, connect_timeout).await?;
        Ok(ProxyStream {
            stream: Box::new(stream),
            target_addr: target,
            target_domain: None,
        })
    }

    async fn dial_udp(&self, target: SocketAddr) -> anyhow::Result<Arc<dyn PacketTransport>> {
        let src_ip = self.select_local_ip(target)?;
        let netstack = self
            .running
            .lock()
            .as_ref()
            .map(|s| Arc::clone(&s.netstack))
            .ok_or_else(|| {
                anyhow::anyhow!("wireguard endpoint '{}' is not started", self.cfg.tag)
            })?;
        let sock = netstack
            .open_udp(src_ip, target)
            .map_err(|e| anyhow::anyhow!("wireguard endpoint open_udp failed: {e}"))?;
        Ok(Arc::new(NetstackPacketTransport::new(sock)))
    }
}

impl Drop for WireGuardEndpoint {
    fn drop(&mut self) {
        self.ready.store(false, Ordering::Release);
        if let Some(state) = self.running.lock().take() {
            state.task.abort();
        }
    }
}

fn select_peer_for_dst(peers: &[WgPeerState], dst_ip: Option<IpAddr>) -> Option<usize> {
    if let Some(ip) = dst_ip {
        if let Some(idx) = peers
            .iter()
            .position(|p| p.last_src_ip == Some(ip) && p.endpoint.is_some())
        {
            return Some(idx);
        }
        // Longest-prefix match across configured peer allowed_ips.
        let best = peers
            .iter()
            .enumerate()
            .filter(|(_, p)| p.endpoint.is_some())
            .filter_map(|(idx, p)| {
                p.allowed_ips
                    .iter()
                    .filter(|net| net.contains(&ip))
                    .map(|net| (net.prefix_len(), idx))
                    .max_by_key(|(prefix, _)| *prefix)
            })
            .max_by_key(|(prefix, _)| *prefix)
            .map(|(_, idx)| idx);
        if best.is_some() {
            return best;
        }
    }
    peers.iter().position(|p| p.endpoint.is_some())
}

fn extract_src_ip(pkt: &[u8]) -> Option<IpAddr> {
    match pkt.first()? >> 4 {
        4 if pkt.len() >= 20 => Some(IpAddr::V4(Ipv4Addr::new(
            pkt[12], pkt[13], pkt[14], pkt[15],
        ))),
        6 if pkt.len() >= 40 => {
            let bytes: [u8; 16] = pkt[8..24].try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

fn extract_dst_ip(pkt: &[u8]) -> Option<IpAddr> {
    match pkt.first()? >> 4 {
        4 if pkt.len() >= 20 => Some(IpAddr::V4(Ipv4Addr::new(
            pkt[16], pkt[17], pkt[18], pkt[19],
        ))),
        6 if pkt.len() >= 40 => {
            let bytes: [u8; 16] = pkt[24..40].try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}
