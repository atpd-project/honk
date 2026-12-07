//! Data model and TS2021 wire JSON structures + incremental MapResponse accumulator.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use base64::Engine as _;
use ipnet::IpNet;
use serde::{Deserialize, Deserializer, Serialize};

/// Minimum peer `Cap` version that enables Tailscale hybrid PQ WireGuard handshakes (`v1.106`).
pub const HYBRID_HANDSHAKES_MIN_CAP: u32 = 152;
/// Upstream Tailscale version family advertised in `Hostinfo.IPNVersion`.
pub const TAILSCALE_COMPAT_VERSION: &str = "1.106.4";
/// Tailscale node capability disabling hybrid handshakes during emergency rollbacks.
pub const NODE_CAP_DISABLE_HYBRID_HANDSHAKES: &str =
    "https://tailscale.com/cap/disable-hybrid-handshakes";

fn null_to_empty_vec<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Option::<Vec<T>>::deserialize(deserializer)?.unwrap_or_default())
}

fn null_to_empty_map<'de, D, V>(deserializer: D) -> Result<BTreeMap<String, V>, D::Error>
where
    D: Deserializer<'de>,
    V: Deserialize<'de>,
{
    Ok(Option::<BTreeMap<String, V>>::deserialize(deserializer)?.unwrap_or_default())
}

/// Tailscale control-plane connection settings.
#[derive(Clone, Default, PartialEq, Eq)]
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
    /// Optional ACL tags requested during registration (`Hostinfo.RequestTags`).
    pub advertise_tags: Vec<String>,
    /// Optional host binary version string included inside `Hostinfo.IPNVersion`.
    pub client_version: Option<String>,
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
            .field("advertise_tags", &self.advertise_tags)
            .field("client_version", &self.client_version)
            .finish()
    }
}

impl ControlConfig {
    /// Format `Hostinfo.IPNVersion` matching Tailscale/sing-box convention:
    /// `1.106.4-0-(honk <client_version>)`.
    pub fn ipn_version(&self) -> String {
        let ver = self
            .client_version
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(env!("CARGO_PKG_VERSION"));
        format!("{TAILSCALE_COMPAT_VERSION}-0-(honk {ver})")
    }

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
    /// Control session lost connectivity; established peer state stays usable.
    Disconnected(String),
    /// Control refused this node's registration; the tailnet is no longer authorized.
    Rejected(String),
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
    /// True when peer supports Tailscale v1.106+ `Noise_IKhfs` ML-KEM-768 hybrid handshakes.
    pub hybrid: bool,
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
    pub key_expiry: Option<String>,
    pub peers: Vec<PeerInfo>,
    pub derp_map: DerpMap,
    pub dns_config: Option<DnsMapConfig>,
    pub packet_filter: crate::filter::PacketFilter,
}

/// Control command sent into a running [`crate::control::ControlSession`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlCommand {
    /// Rotate the node key and force a fresh `/machine/register` pass.
    Reauth,
}

/// Event emitted by [`crate::control::ControlSession::run`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlEvent {
    Auth(AuthEvent),
    Map(MapSnapshot),
    IdentityRotated(crate::keys::NodeIdentity),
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

#[derive(Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct WireHostinfo {
    #[serde(
        rename = "IPNVersion",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub ipn_version: Option<String>,
    #[serde(
        rename = "BackendLogID",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub backend_log_id: String,
    #[serde(rename = "Hostname")]
    pub hostname: String,
    #[serde(rename = "OS", default)]
    pub os: String,
    #[serde(rename = "OSVersion", default, skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    #[serde(rename = "Machine", default, skip_serializing_if = "String::is_empty")]
    pub machine: String,
    #[serde(rename = "GoArch", default, skip_serializing_if = "String::is_empty")]
    pub go_arch: String,
    #[serde(rename = "Userspace", default, skip_serializing_if = "Option::is_none")]
    pub userspace: Option<bool>,
    #[serde(
        rename = "UserspaceRouter",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub userspace_router: Option<bool>,
    #[serde(rename = "RoutableIPs", default, skip_serializing_if = "Vec::is_empty")]
    pub routable_ips: Vec<String>,
    #[serde(rename = "RequestTags", default, skip_serializing_if = "Vec::is_empty")]
    pub request_tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct WireRegisterRequest {
    #[serde(rename = "Version")]
    pub version: u32,
    #[serde(rename = "NodeKey")]
    pub node_key: String,
    #[serde(rename = "OldNodeKey", skip_serializing_if = "Option::is_none")]
    pub old_node_key: Option<String>,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    #[serde(rename = "Addresses", default, deserialize_with = "null_to_empty_vec")]
    pub addresses: Vec<String>,
    #[serde(rename = "AllowedIPs", default, deserialize_with = "null_to_empty_vec")]
    pub allowed_ips: Vec<String>,
    #[serde(rename = "Endpoints", default, deserialize_with = "null_to_empty_vec")]
    pub endpoints: Vec<String>,
    #[serde(rename = "DERP", default)]
    pub derp: Option<String>,
    #[serde(rename = "HomeDERP", default)]
    pub home_derp: Option<u16>,
    #[serde(rename = "Online", default)]
    pub online: Option<bool>,
    #[serde(rename = "KeyExpiry", default)]
    pub key_expiry: Option<String>,
    #[serde(rename = "Expired", default)]
    pub expired: bool,
    #[serde(rename = "Cap", default)]
    pub cap: u32,
    #[serde(rename = "CapMap", default, deserialize_with = "null_to_empty_map")]
    pub cap_map: BTreeMap<String, serde_json::Value>,
    #[serde(
        rename = "Capabilities",
        default,
        deserialize_with = "null_to_empty_vec"
    )]
    pub capabilities: Vec<String>,
}

impl WireNode {
    pub(crate) fn has_cap(&self, cap: &str) -> bool {
        self.cap_map.contains_key(cap) || self.capabilities.iter().any(|c| c == cap)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct WireDnsConfig {
    #[serde(rename = "Domains", default, deserialize_with = "null_to_empty_vec")]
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
    self_name: String,
    self_disable_hybrid: bool,
    key_expiry: Option<String>,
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
            self.self_disable_hybrid = self_node.has_cap(NODE_CAP_DISABLE_HYBRID_HANDSHAKES);
            self.self_addresses = parse_ip_nets(&self_node.addresses);
            self.self_name = self_node.name;
            if let Some(expiry) = self_node.key_expiry.filter(|s| !s.is_empty()) {
                self.key_expiry = Some(expiry);
            }
            if self.self_disable_hybrid {
                for peer in self.peers.values_mut() {
                    peer.hybrid = false;
                }
            }
        }
        if let Some(domain) = msg.domain.filter(|d| !d.is_empty()) {
            self.magic_suffix = Some(domain);
        }
        if let Some(peers) = msg.peers {
            self.peers.clear();
            for p in peers {
                if let Some(info) = wire_node_to_peer(p, self.self_disable_hybrid) {
                    self.peers.insert(info.id, info);
                }
            }
        }
        if let Some(changed) = msg.peers_changed {
            for p in changed {
                let id = p.id;
                match wire_node_to_peer(p, self.self_disable_hybrid) {
                    Some(info) => self.peers.insert(info.id, info),
                    None => self.peers.remove(&id),
                };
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
            let nodes = std::iter::once((&self.self_name, &self.self_addresses)).chain(
                self.peers
                    .values()
                    .map(|peer| (&peer.name, &peer.addresses)),
            );
            for (name, addresses) in nodes {
                if name.is_empty() {
                    continue;
                }
                let ips: Vec<IpAddr> = addresses.iter().map(|n| n.addr()).collect();
                if ips.is_empty() {
                    continue;
                }
                let fqdn = name.trim_end_matches('.').to_ascii_lowercase();
                dns_cfg.hosts.insert(fqdn.clone(), ips.clone());
                if let Some((short, _)) = fqdn.split_once('.') {
                    dns_cfg.hosts.entry(short.to_owned()).or_insert(ips);
                }
            }
        }

        Some(MapSnapshot {
            self_addresses: self.self_addresses.clone(),
            key_expiry: self.key_expiry.clone(),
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

/// Peers whose node key expired are left out, as Go's `flagExpiredPeers` does,
/// so they can no longer complete handshakes.
// shortcut: expiry is checked when control sends the peer, not on a timer; control re-sends expired peers.
fn wire_node_to_peer(node: WireNode, self_disable_hybrid: bool) -> Option<PeerInfo> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64);
    if node.expired
        || node
            .key_expiry
            .as_deref()
            .and_then(parse_rfc3339_unix_secs)
            .is_some_and(|expiry| expiry <= now)
    {
        return None;
    }
    let hybrid = !self_disable_hybrid
        && node.cap >= HYBRID_HANDSHAKES_MIN_CAP
        && !node.has_cap(NODE_CAP_DISABLE_HYBRID_HANDSHAKES);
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
    let home_derp = node.home_derp.filter(|&r| r != 0).or_else(|| {
        node.derp
            .as_deref()
            .and_then(|s| s.rsplit(':').next())
            .and_then(|p| p.parse::<u16>().ok())
    });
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
        hybrid,
    })
}

/// Parse an RFC 3339 timestamp to Unix seconds; Go's zero time (`year < 1970`) means non-expiring (`None`).
pub(crate) fn parse_rfc3339_unix_secs(raw: &str) -> Option<i64> {
    let s = raw.trim();
    let (date_part, time_tz) = s.split_once('T').or_else(|| s.split_once('t'))?;
    let mut d = date_part.split('-');
    let year: i64 = d.next()?.parse().ok()?;
    let month: u32 = d.next()?.parse().ok()?;
    let day: u32 = d.next()?.parse().ok()?;
    if d.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    if year < 1970 {
        return None;
    }

    let (time_part, tz_offset_secs) = if let Some(t) = time_tz.strip_suffix(['Z', 'z']) {
        (t, 0i64)
    } else {
        let idx = time_tz.rfind(['+', '-'])?;
        let (t, off) = time_tz.split_at(idx);
        let sign = if off.starts_with('-') { -1i64 } else { 1i64 };
        let (oh, om) = off[1..].split_once(':')?;
        let hh: i64 = oh.parse().ok()?;
        let mm: i64 = om.parse().ok()?;
        if hh > 23 || mm > 59 {
            return None;
        }
        (t, sign * (hh * 3600 + mm * 60))
    };

    let main_time = time_part.split('.').next()?;
    let mut t = main_time.split(':');
    let hour: i64 = t.next()?.parse().ok()?;
    let min: i64 = t.next()?.parse().ok()?;
    let sec: i64 = t.next()?.parse().ok()?;
    if t.next().is_some() || hour > 23 || min > 59 || sec > 60 {
        return None;
    }

    let days = days_from_civil(year, month as i64, day as i64)?;
    days.checked_mul(86_400)?
        .checked_add(hour * 3600 + min * 60 + sec)?
        .checked_sub(tz_offset_secs)
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i64, month: i64, day: i64) -> Option<i64> {
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
            if leap { 29 } else { 28 }
        }
        _ => return None,
    };
    if day < 1 || day > max_day {
        return None;
    }
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

#[cfg(test)]
mod timestamp_tests {
    use super::{
        MapAccumulator, NODE_CAP_DISABLE_HYBRID_HANDSHAKES, WireMapResponse, WireNode,
        parse_rfc3339_unix_secs, wire_node_to_peer,
    };

    #[test]
    fn expired_peers_are_left_out() {
        let node = |key_expiry: &str, expired: bool| WireNode {
            id: 1,
            key: format!("nodekey:{}", "11".repeat(32)),
            key_expiry: Some(key_expiry.into()),
            expired,
            ..WireNode::default()
        };
        assert!(wire_node_to_peer(node("0001-01-01T00:00:00Z", false), false).is_some());
        assert!(wire_node_to_peer(node("2999-01-01T00:00:00Z", false), false).is_some());
        assert!(wire_node_to_peer(node("2000-01-01T00:00:00Z", false), false).is_none());
        assert!(wire_node_to_peer(node("2999-01-01T00:00:00Z", true), false).is_none());
    }

    #[test]
    fn parses_v152_hybrid_caps_home_derp_and_null_allowed_ips() {
        let key_a = format!("nodekey:{}", "22".repeat(32));
        let key_b = format!("nodekey:{}", "33".repeat(32));
        let raw = serde_json::json!({
            "Node": {
                "ID": 1,
                "Name": "self.ts.net.",
                "Key": format!("nodekey:{}", "11".repeat(32)),
                "Addresses": ["100.64.0.1/32"],
                "AllowedIPs": null
            },
            "Peers": [
                {
                    "ID": 2,
                    "Name": "pqc.ts.net.",
                    "Key": key_a,
                    "Addresses": ["100.64.0.2/32"],
                    "AllowedIPs": null,
                    "Endpoints": null,
                    "HomeDERP": 12,
                    "Cap": 152
                },
                {
                    "ID": 3,
                    "Name": "disabled.ts.net.",
                    "Key": key_b,
                    "Addresses": ["100.64.0.3/32"],
                    "Cap": 152,
                    "CapMap": {
                        "https://tailscale.com/cap/disable-hybrid-handshakes": null
                    }
                }
            ]
        });
        let msg: WireMapResponse = serde_json::from_value(raw).unwrap();
        let snap = MapAccumulator::default().apply(msg).unwrap();
        assert_eq!(snap.peers.len(), 2);
        assert!(snap.peers[0].hybrid);
        assert_eq!(snap.peers[0].home_derp, Some(12));
        assert_eq!(
            snap.peers[0].allowed_ips,
            vec!["100.64.0.2/32".parse().unwrap()]
        );
        assert!(!snap.peers[1].hybrid);

        let mut acc = MapAccumulator::default();
        let disable_self = WireMapResponse {
            node: Some(WireNode {
                id: 1,
                key: format!("nodekey:{}", "11".repeat(32)),
                cap_map: [(
                    NODE_CAP_DISABLE_HYBRID_HANDSHAKES.to_owned(),
                    serde_json::Value::Null,
                )]
                .into_iter()
                .collect(),
                ..WireNode::default()
            }),
            peers: Some(vec![WireNode {
                id: 4,
                key: key_a,
                cap: 152,
                ..WireNode::default()
            }]),
            ..WireMapResponse::default()
        };
        let snap2 = acc.apply(disable_self).unwrap();
        assert!(!snap2.peers[0].hybrid);
    }

    #[test]
    fn parses_rfc3339_and_treats_go_zero_time_as_non_expiring() {
        assert_eq!(parse_rfc3339_unix_secs("0001-01-01T00:00:00Z"), None);
        assert_eq!(parse_rfc3339_unix_secs("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_unix_secs("2026-11-30T08:00:00+08:00"),
            parse_rfc3339_unix_secs("2026-11-30T00:00:00.123456Z")
        );
        assert_eq!(parse_rfc3339_unix_secs("2025-02-29T00:00:00Z"), None);
        assert!(parse_rfc3339_unix_secs("2024-02-29T00:00:00Z").is_some());
    }
}
