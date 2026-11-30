//! Data model and TS2021 wire JSON structures + incremental MapResponse accumulator.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use base64::Engine as _;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

/// Tailscale control-plane connection settings.
#[derive(Clone, PartialEq, Eq)]
pub struct ControlConfig {
    /// Control plane base URL (`https://controlplane.tailscale.com` or Headscale URL).
    pub control_url: String,
    /// Node hostname reported in `Hostinfo`.
    pub hostname: String,
    /// Optional pre-auth key; when `None`, interactive `AuthURL` login is required.
    pub auth_key: Option<String>,
    /// Whether this node registers as ephemeral on the tailnet.
    pub ephemeral: bool,
    /// Accept peer-advertised non-exit subnet routes into peer `AllowedIPs`.
    pub accept_routes: bool,
    /// Optional peer selector (IP, FQDN, or short hostname) used as Exit Node.
    pub exit_node: Option<String>,
    /// Advertise default exit routes (`0.0.0.0/0`, `::/0`) to peers and admit exit forwarding.
    pub advertise_exit_node: bool,
    /// Subnet CIDRs advertised to peers (`RoutableIPs`) and admitted for inbound forwarding.
    pub advertise_routes: Vec<IpNet>,
}

impl std::fmt::Debug for ControlConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlConfig")
            .field("control_url", &self.control_url)
            .field("hostname", &self.hostname)
            .field("auth_key", &self.auth_key.as_ref().map(|_| "<redacted>"))
            .field("ephemeral", &self.ephemeral)
            .field("accept_routes", &self.accept_routes)
            .field("exit_node", &self.exit_node)
            .field("advertise_exit_node", &self.advertise_exit_node)
            .field("advertise_routes", &self.advertise_routes)
            .finish()
    }
}

impl ControlConfig {
    /// Effective CIDRs advertised in `Hostinfo.RoutableIPs`.
    pub fn routable_ips(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .advertise_routes
            .iter()
            .map(ToString::to_string)
            .collect();
        if self.advertise_exit_node {
            for default_cidr in ["0.0.0.0/0", "::/0"] {
                if !out.iter().any(|c| c == default_cidr) {
                    out.push(default_cidr.to_owned());
                }
            }
        }
        out
    }
}

/// Authentication lifecycle state reported to the supervisor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthEvent {
    /// Registration/map admission completed cleanly.
    Authenticated,
    /// Interactive browser/OIDC confirmation is pending at `url`.
    NeedsInteractiveAuth { url: String },
    /// Control session lost connectivity or failed admission.
    Disconnected(String),
}

/// Peer descriptor materialized from `MapResponse`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerInfo {
    pub id: u64,
    pub node_key: [u8; 32],
    pub disco_key: Option<[u8; 32]>,
    pub name: String,
    pub addresses: Vec<IpNet>,
    pub allowed_ips: Vec<IpNet>,
    pub endpoints: Vec<SocketAddr>,
    pub home_derp: Option<u16>,
    pub online: bool,
}

/// Single DERP node inside a DERP region.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerpNode {
    #[serde(rename = "Name", default)]
    pub name: String,
    #[serde(rename = "RegionID", default)]
    pub region_id: u16,
    #[serde(rename = "HostName", default)]
    pub host_name: String,
    #[serde(rename = "STUNPort", default)]
    pub stun_port: u16,
    #[serde(rename = "DERPPort", default)]
    pub derp_port: u16,
    #[serde(rename = "IPv4", default)]
    pub ipv4: Option<String>,
    #[serde(rename = "IPv6", default)]
    pub ipv6: Option<String>,
    #[serde(rename = "InsecureForTests", default)]
    pub insecure_for_tests: bool,
}

/// Region within a [`DerpMap`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerpRegion {
    #[serde(rename = "RegionID")]
    pub region_id: u16,
    #[serde(rename = "RegionCode", default)]
    pub region_code: String,
    #[serde(rename = "RegionName", default)]
    pub region_name: String,
    #[serde(rename = "Nodes", default)]
    pub nodes: Vec<DerpNode>,
}

/// Control-delivered DERP relay map.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DerpMap {
    #[serde(rename = "Regions", default)]
    pub regions: BTreeMap<u16, DerpRegion>,
}

/// MagicDNS / SplitDNS parameters extracted from `MapResponse.DNSConfig`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsMapConfig {
    /// Tailnet magic domain suffix (e.g. `tailnet.ts.net`).
    pub magic_dns_suffix: Option<String>,
    /// DNS search domains.
    pub domains: Vec<String>,
    /// Host -> IP addresses table (`short`, `fqdn`, etc.).
    pub hosts: BTreeMap<String, Vec<IpAddr>>,
}

/// Consistent view of self, peers, DERP relays, and MagicDNS emitted by [`crate::control::ControlSession`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MapSnapshot {
    pub self_addresses: Vec<IpNet>,
    pub peers: Vec<PeerInfo>,
    pub derp_map: DerpMap,
    pub dns_config: Option<DnsMapConfig>,
    pub packet_filter: crate::filter::PacketFilter,
}

/// Event emitted by [`crate::control::ControlSession::run`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlEvent {
    Auth(AuthEvent),
    Map(MapSnapshot),
}

pub(crate) fn encode_prefixed_hex_key(prefix: &str, key: &[u8; 32]) -> String {
    let mut out = String::with_capacity(prefix.len() + 64);
    out.push_str(prefix);
    for b in key {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub(crate) fn parse_key32(raw: &str) -> Option<[u8; 32]> {
    let trimmed = raw.trim();
    let hex_part = trimmed
        .split_once(':')
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    if hex_part.len() == 64 && hex_part.as_bytes().iter().all(u8::is_ascii_hexdigit) {
        let mut out = [0u8; 32];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex_part[i * 2..i * 2 + 2], 16).ok()?;
        }
        return Some(out);
    }
    if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(hex_part)
        && decoded.len() == 32
    {
        let mut out = [0u8; 32];
        out.copy_from_slice(&decoded);
        return Some(out);
    }
    None
}

#[derive(Debug, Deserialize)]
pub(crate) struct WireControlPublicKey {
    #[serde(rename = "publicKey")]
    pub public_key: String,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct WireRegisterAuth {
    #[serde(rename = "AuthKey", skip_serializing_if = "Option::is_none")]
    pub auth_key: Option<String>,
}

impl std::fmt::Debug for WireRegisterAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireRegisterAuth")
            .field("auth_key", &self.auth_key.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct WireHostinfo {
    #[serde(rename = "Hostname")]
    pub hostname: String,
    #[serde(rename = "OS", default)]
    pub os: String,
    #[serde(rename = "RoutableIPs", default, skip_serializing_if = "Vec::is_empty")]
    pub routable_ips: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct WireRegisterRequest {
    #[serde(rename = "Version")]
    pub version: u32,
    #[serde(rename = "NodeKey")]
    pub node_key: String,
    #[serde(rename = "Auth", skip_serializing_if = "Option::is_none")]
    pub auth: Option<WireRegisterAuth>,
    #[serde(rename = "Followup", skip_serializing_if = "Option::is_none")]
    pub followup: Option<String>,
    #[serde(rename = "Hostinfo")]
    pub hostinfo: WireHostinfo,
    #[serde(rename = "Ephemeral")]
    pub ephemeral: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub(crate) struct WireRegisterResponse {
    #[serde(rename = "MachineAuthorized", default)]
    pub machine_authorized: bool,
    #[serde(rename = "NodeKeyExpired", default)]
    pub node_key_expired: bool,
    #[serde(rename = "AuthURL", default)]
    pub auth_url: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct WireMapRequest {
    #[serde(rename = "Version")]
    pub version: u32,
    #[serde(rename = "NodeKey")]
    pub node_key: String,
    #[serde(rename = "DiscoKey")]
    pub disco_key: String,
    #[serde(rename = "Endpoints", default)]
    pub endpoints: Vec<String>,
    #[serde(rename = "Stream")]
    pub stream: bool,
    #[serde(rename = "OmitPeers", default)]
    pub omit_peers: bool,
    #[serde(rename = "Hostinfo")]
    pub hostinfo: WireHostinfo,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct WireNode {
    #[serde(rename = "ID")]
    pub id: u64,
    #[serde(rename = "Name", default)]
    pub name: String,
    #[serde(rename = "Key", default)]
    pub key: String,
    #[serde(rename = "DiscoKey", default)]
    pub disco_key: Option<String>,
    #[serde(rename = "Addresses", default)]
    pub addresses: Vec<String>,
    #[serde(rename = "AllowedIPs", default)]
    pub allowed_ips: Vec<String>,
    #[serde(rename = "Endpoints", default)]
    pub endpoints: Vec<String>,
    #[serde(rename = "DERP", default)]
    pub derp: Option<String>,
    #[serde(rename = "Online", default)]
    pub online: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct WireDnsConfig {
    #[serde(rename = "Domains", default)]
    pub domains: Vec<String>,
    #[serde(rename = "MagicDNSSuffix", default)]
    pub magic_dns_suffix: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct WireMapResponse {
    #[serde(rename = "KeepAlive", default)]
    pub keep_alive: bool,
    #[serde(rename = "Node", default)]
    pub node: Option<WireNode>,
    #[serde(rename = "Peers", default)]
    pub peers: Option<Vec<WireNode>>,
    #[serde(rename = "PeersChanged", default)]
    pub peers_changed: Option<Vec<WireNode>>,
    #[serde(rename = "PeersRemoved", default)]
    pub peers_removed: Option<Vec<u64>>,
    #[serde(rename = "DERPMap", default)]
    pub derp_map: Option<DerpMap>,
    #[serde(rename = "DNSConfig", default)]
    pub dns_config: Option<WireDnsConfig>,
    #[serde(rename = "Domain", default)]
    pub domain: Option<String>,
    #[serde(rename = "PacketFilter", default)]
    pub packet_filter: Option<Vec<crate::filter::WireFilterRule>>,
    #[serde(rename = "PacketFilters", default)]
    pub packet_filters: Option<BTreeMap<String, Option<Vec<crate::filter::WireFilterRule>>>>,
    #[serde(rename = "PeersChangedPatch", default)]
    pub peers_changed_patch: Option<Vec<WirePeerChange>>,
    #[serde(rename = "OnlineChange", default)]
    pub online_change: Option<BTreeMap<u64, bool>>,
}

/// tailcfg `PeerChange`: a delta for one existing peer; absent fields are unchanged.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct WirePeerChange {
    #[serde(rename = "NodeID")]
    pub node_id: u64,
    #[serde(rename = "DERPRegion", default)]
    pub derp_region: Option<u16>,
    #[serde(rename = "Endpoints", default)]
    pub endpoints: Option<Vec<String>>,
    #[serde(rename = "Key", default)]
    pub key: Option<String>,
    #[serde(rename = "DiscoKey", default)]
    pub disco_key: Option<String>,
    #[serde(rename = "Online", default)]
    pub online: Option<bool>,
}

/// Accumulates full and incremental TS2021 `MapResponse` messages into [`MapSnapshot`].
#[derive(Debug, Default)]
pub(crate) struct MapAccumulator {
    self_addresses: Vec<IpNet>,
    peers: BTreeMap<u64, PeerInfo>,
    derp_map: DerpMap,
    dns_config: Option<DnsMapConfig>,
    magic_suffix: Option<String>,
    filters: crate::filter::FilterAccumulator,
}

impl MapAccumulator {
    pub(crate) fn apply(&mut self, msg: WireMapResponse) -> Option<MapSnapshot> {
        if msg.keep_alive
            && msg.node.is_none()
            && msg.peers.is_none()
            && msg.peers_changed.is_none()
            && msg.peers_removed.is_none()
            && msg.derp_map.is_none()
            && msg.dns_config.is_none()
            && msg.packet_filter.is_none()
            && msg.packet_filters.is_none()
            && msg.peers_changed_patch.is_none()
            && msg.online_change.is_none()
        {
            return None;
        }
        self.filters
            .apply(msg.packet_filter.as_deref(), msg.packet_filters.as_ref());
        if let Some(self_node) = msg.node {
            self.self_addresses = parse_ip_nets(&self_node.addresses);
        }
        if let Some(domain) = msg.domain.filter(|d| !d.is_empty()) {
            self.magic_suffix = Some(domain);
        }
        if let Some(peers) = msg.peers {
            self.peers.clear();
            for p in peers {
                if let Some(info) = wire_node_to_peer(p) {
                    self.peers.insert(info.id, info);
                }
            }
        }
        if let Some(changed) = msg.peers_changed {
            for p in changed {
                if let Some(info) = wire_node_to_peer(p) {
                    self.peers.insert(info.id, info);
                }
            }
        }
        for patch in msg.peers_changed_patch.into_iter().flatten() {
            let Some(peer) = self.peers.get_mut(&patch.node_id) else {
                continue;
            };
            if let Some(region) = patch.derp_region {
                peer.home_derp = (region != 0).then_some(region);
            }
            if let Some(eps) = patch.endpoints {
                peer.endpoints = eps.iter().filter_map(|ep| ep.parse().ok()).collect();
            }
            if let Some(key) = patch.key.as_deref().and_then(parse_key32) {
                peer.node_key = key;
            }
            if let Some(disco) = patch.disco_key.as_deref().and_then(parse_key32) {
                peer.disco_key = Some(disco);
            }
            if let Some(online) = patch.online {
                peer.online = online;
            }
        }
        for (id, online) in msg.online_change.into_iter().flatten() {
            if let Some(peer) = self.peers.get_mut(&id) {
                peer.online = online;
            }
        }
        if let Some(removed) = msg.peers_removed {
            for id in removed {
                self.peers.remove(&id);
            }
        }
        if let Some(derp_map) = msg.derp_map {
            self.derp_map = derp_map;
        }
        if let Some(dns) = msg.dns_config {
            let suffix = dns
                .magic_dns_suffix
                .filter(|s| !s.is_empty())
                .or_else(|| self.magic_suffix.clone())
                .or_else(|| dns.domains.first().cloned());
            self.dns_config = Some(DnsMapConfig {
                magic_dns_suffix: suffix,
                domains: dns.domains,
                hosts: BTreeMap::new(),
            });
        }

        if let Some(dns_cfg) = self.dns_config.as_mut() {
            dns_cfg.hosts.clear();
            for peer in self.peers.values() {
                if peer.name.is_empty() {
                    continue;
                }
                let ips: Vec<IpAddr> = peer.addresses.iter().map(|n| n.addr()).collect();
                if ips.is_empty() {
                    continue;
                }
                let fqdn = peer.name.trim_end_matches('.').to_ascii_lowercase();
                dns_cfg.hosts.insert(fqdn.clone(), ips.clone());
                if let Some((short, _)) = fqdn.split_once('.') {
                    dns_cfg.hosts.entry(short.to_owned()).or_insert(ips);
                }
            }
        }

        Some(MapSnapshot {
            self_addresses: self.self_addresses.clone(),
            peers: self.peers.values().cloned().collect(),
            derp_map: self.derp_map.clone(),
            dns_config: self.dns_config.clone(),
            packet_filter: self.filters.current(),
        })
    }
}

fn parse_ip_nets(raw: &[String]) -> Vec<IpNet> {
    raw.iter().filter_map(|s| s.parse::<IpNet>().ok()).collect()
}

fn wire_node_to_peer(node: WireNode) -> Option<PeerInfo> {
    let node_key = parse_key32(&node.key)?;
    let disco_key = node.disco_key.as_deref().and_then(parse_key32);
    let addresses = parse_ip_nets(&node.addresses);
    let allowed_ips = if node.allowed_ips.is_empty() {
        addresses.clone()
    } else {
        parse_ip_nets(&node.allowed_ips)
    };
    let endpoints = node
        .endpoints
        .iter()
        .filter_map(|ep| ep.parse::<SocketAddr>().ok())
        .collect();
    let home_derp = node
        .derp
        .as_deref()
        .and_then(|s| s.rsplit(':').next())
        .and_then(|p| p.parse::<u16>().ok());
    Some(PeerInfo {
        id: node.id,
        node_key,
        disco_key,
        name: node.name,
        addresses,
        allowed_ips,
        endpoints,
        home_derp,
        online: node.online.unwrap_or(true),
    })
}
