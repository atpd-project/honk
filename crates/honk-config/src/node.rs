use std::borrow::Cow;
use std::net::Ipv6Addr;

use serde::{Deserialize, Serialize};

mod ech;
pub(crate) mod headers;
mod protocol;
mod validation;
mod vless;
pub(crate) mod wire;
mod xhttp;

pub use ech::{
    MAX_ECH_CONFIG_BASE64_LEN, decode_and_validate_ech_config_list, validate_ech_config_list,
};
pub use protocol::*;
pub(crate) use validation::bind_node_collection;
pub use validation::{MAX_CHAIN_HOPS, validate_node_collection, validate_partial_node_collection};
pub use vless::*;
pub use wire::NodeSeed;
pub(crate) use wire::RawNodeSeed;
pub use xhttp::{
    DefaultXmux, XhttpDownload, XhttpMode, XhttpOptions, XhttpRange, XhttpResolvedMode, XhttpXmux,
    XrayDownload,
};
pub(crate) use xhttp::{XrayExtra, deserialize_xray_extra, present_option};

/// Deserialize a group-tag list from either an array (`["hk", "jp"]`) or a
/// single delimited string (`"hk|jp"` / `"hk, jp"`). Entries themselves may
/// also contain `,` or `|` separators.
fn deserialize_group_tags<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum GroupTags {
        List(Vec<String>),
        One(String),
    }
    let raw = GroupTags::deserialize(deserializer)?;
    let parts = match raw {
        GroupTags::List(list) => list,
        GroupTags::One(s) => vec![s],
    };
    Ok(parts
        .iter()
        .flat_map(|s| s.split([',', '|']))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect())
}

use crate::types::NodeProtocol;

/// UUID v5 namespace for content-derived node IDs ([`Node::derive_id`]).
/// Fixed arbitrary value; never change it or every persisted node identity
/// breaks.
pub const NODE_ID_NAMESPACE: uuid::Uuid =
    uuid::Uuid::from_u128(0x3d8f2e1a_9b4c_4d57_8f3a_2c6e1d0b9a7f);

/// A proxy node definition. Protocol-specific state lives in [`OutboundConfig`];
/// the outer node carries only identity, endpoint, and provenance shared by all
/// outbounds.
#[derive(Debug, Clone, PartialEq)]
pub struct Node {
    /// Stable identity derived by [`Node::derive_id`]. Chain declarations
    /// receive their canonical ID when assembled with their physical hops.
    pub id: uuid::Uuid,
    pub name: String,
    pub address: String,
    pub host: String,
    pub port: u16,
    pub outbound: OutboundConfig,
    pub dialer: DialerOptions,
    pub mark: Option<u32>,
    pub tags: Vec<String>,
    pub subscription_id: Option<uuid::Uuid>,
    pub group_id: Option<uuid::Uuid>,
    pub created_at: jiff::Timestamp,
    pub updated_at: jiff::Timestamp,
}

impl Default for Node {
    fn default() -> Self {
        Self {
            id: uuid::Uuid::nil(),
            name: String::new(),
            address: String::new(),
            host: String::new(),
            port: 0,
            outbound: OutboundConfig::default(),
            dialer: DialerOptions::default(),
            mark: None,
            tags: Vec::new(),
            subscription_id: None,
            group_id: None,
            created_at: jiff::Timestamp::now(),
            updated_at: jiff::Timestamp::now(),
        }
    }
}

impl Node {
    pub fn protocol(&self) -> NodeProtocol {
        self.outbound.protocol()
    }

    /// Hop names of a proxy chain node, entry first.
    pub fn chain_hops(&self) -> Option<&[String]> {
        self.outbound.chain_hops()
    }

    /// Declare a chain whose hop names will be bound during snapshot assembly.
    pub fn chain(name: &str, hops: Vec<String>) -> Self {
        Self {
            name: name.to_owned(),
            outbound: OutboundConfig::Chain(ChainConfig::new(hops)),
            ..Self::default()
        }
    }

    /// Physical hop IDs of a bound chain, entry first.
    pub fn resolved_chain_hops(&self) -> Option<&[uuid::Uuid]> {
        match &self.outbound {
            OutboundConfig::Chain(config) => config.resolved.as_deref(),
            _ => None,
        }
    }

    fn bind_chain(&mut self, hops: std::sync::Arc<[uuid::Uuid]>) {
        let OutboundConfig::Chain(config) = &mut self.outbound else {
            unreachable!("only a chain can bind hops");
        };
        config.resolved = Some(hops);
        self.id = self.derive_id();
    }

    /// Upstream detour hop IDs bound during snapshot assembly, entry first.
    pub fn resolved_detour_hops(&self) -> Option<&[uuid::Uuid]> {
        self.dialer.resolved_detour.as_deref()
    }

    pub(crate) fn bind_detour(&mut self, hops: std::sync::Arc<[uuid::Uuid]>) {
        self.dialer.resolved_detour = Some(hops);
    }

    /// Whether this node can handshake over an earlier hop's carrier.
    /// Later hops require this capability. Domain-based TLS ECH discovery
    /// needs a local DNS lookup, which the tunneled path refuses.
    pub fn supports_tunneled_dial(&self) -> bool {
        if self.multiplex().is_some_and(|mux| mux.enabled)
            || self
                .transport()
                .is_some_and(|transport| transport.transport == "quic")
        {
            return false;
        }
        if self.uses_tls()
            && self.tls().is_some_and(TlsOptions::uses_ech_discovery)
            && ech_discovery_name(&self.tls_server_name()).is_some()
        {
            return false;
        }
        match &self.outbound {
            OutboundConfig::Socks5(_)
            | OutboundConfig::Http(_)
            | OutboundConfig::Naive(_)
            | OutboundConfig::ShadowTls(_) => true,
            OutboundConfig::Shadowsocks(_) => !self.is_xhttp(),
            OutboundConfig::Trojan(_) | OutboundConfig::Vmess(_) => !self.is_xhttp(),
            OutboundConfig::Vless(config) => {
                !self.is_xhttp()
                    && !config.is_vision()
                    && !config.is_encrypted()
                    && config.tcp_path() == VlessTcpPath::Direct
            }
            OutboundConfig::Hysteria2(_)
            | OutboundConfig::Tuic(_)
            | OutboundConfig::AnyTls(_)
            | OutboundConfig::Snell(_)
            | OutboundConfig::WireGuard(_)
            | OutboundConfig::Masque(_)
            | OutboundConfig::Direct
            | OutboundConfig::Block
            | OutboundConfig::Chain(_)
            | OutboundConfig::Tailscale => false,
        }
    }

    /// Whether this node can frame UDP over a stream tunneled to it.
    /// VLESS Auto uses native framing here because the tunnel owns one
    /// stream and cannot open an XUDP session. Multiplexing is ineligible.
    pub fn supports_tunneled_udp(&self) -> bool {
        let can_frame = match &self.outbound {
            OutboundConfig::Trojan(config) => {
                !config.multiplex.enabled
                    && self.network().is_none_or(|network| {
                        matches!(
                            crate::options::vocab::packet_network(network),
                            Ok(Some(true))
                        )
                    })
            }
            OutboundConfig::Vmess(config) => {
                !config.multiplex.enabled
                    && config.udp_enabled()
                    && config.packet_encoding.as_deref() != Some("xudp")
            }
            OutboundConfig::Vless(config) => {
                config.multiplex == VlessMultiplex::Off
                    && config.udp_enabled()
                    && matches!(
                        config.udp_encoding,
                        VlessUdpEncoding::Auto
                            | VlessUdpEncoding::Native
                            | VlessUdpEncoding::PacketAddr
                    )
            }
            _ => false,
        };
        can_frame && self.supports_tunneled_dial()
    }

    /// Explicit SNI precedes the WebSocket Host authority and the configured endpoint.
    pub fn tls_server_name(&self) -> Cow<'_, str> {
        if let Some(sni) = self.tls().and_then(|tls| tls.sni.as_deref()) {
            return Cow::Borrowed(sni);
        }
        if let Some(host) = self
            .transport()
            .filter(|transport| matches!(transport.transport.as_str(), "ws" | "httpupgrade"))
            .and_then(|transport| transport.ws_host.as_deref())
        {
            if host.parse::<Ipv6Addr>().is_ok() {
                return Cow::Borrowed(host);
            }
            if let Ok(authority) = host.parse::<http::uri::Authority>() {
                return Cow::Owned(authority.host().trim_matches(['[', ']']).to_owned());
            }
        }
        let host = self.host();
        let ipv6 = host
            .strip_prefix('[')
            .and_then(|name| name.strip_suffix(']'))
            .filter(|name| name.parse::<Ipv6Addr>().is_ok());
        Cow::Borrowed(ipv6.unwrap_or(host))
    }

    pub fn is_xhttp(&self) -> bool {
        self.transport()
            .is_some_and(StreamTransportOptions::is_xhttp)
    }

    /// Canonicalize stream transports at every adapter boundary before
    /// deriving identity.
    pub fn normalize_stream_transport(&mut self) -> Result<(), (&'static str, &'static str)> {
        if let Some(tls) = self.tls_mut() {
            tls.normalize_reality();
            tls.normalize_key_exchange_groups();
            tls.normalize_client_options();
        }
        if let Some(transport) = self.transport_mut() {
            transport.normalize()?;
        }
        if let Some(http) = self.http_mut() {
            http.normalize()?;
        }
        if let Some(naive) = self.naive_mut() {
            naive.normalize()?;
        }
        if let Some(masque) = self.masque_mut() {
            masque.normalize()?;
        }
        if self.is_xhttp() {
            let tls = self.tls_mut().expect("stream transports have TLS options");
            XhttpOptions::normalize_alpn(&mut tls.alpn);
            if tls.alpn.is_empty() {
                tls.alpn.push("h2".into());
            }
            tls.check_xhttp_alpn()
                .map_err(|message| ("tls_alpn", message))?;
        }
        Ok(())
    }

    pub fn xhttp_download(&self) -> Option<&XhttpDownload> {
        self.transport()?.xhttp.as_ref()?.download.as_deref()
    }

    /// The XHTTP download peer as its own dial target.
    pub fn xhttp_download_view(&self) -> Option<Node> {
        self.xhttp_download()?;
        let mut view = self.clone();
        let options = view.transport_mut()?.xhttp.as_mut()?;
        let download = options.download.take()?;
        options.path = download.path;
        options.host = download.host;
        options.headers.clear();
        options.x_padding_bytes = download.x_padding_bytes;
        view.address = match download.address.parse::<Ipv6Addr>() {
            Ok(ip) => format!("[{ip}]:{}", download.port),
            Err(_) => format!("{}:{}", download.address, download.port),
        };
        view.host = download.address;
        view.port = download.port;
        let alpn = if download.alpn.is_empty() {
            vec!["h2".into()]
        } else {
            download.alpn
        };
        let security = download.security.as_deref();
        *view.tls_mut()? = match security {
            Some("none") => TlsOptions {
                enabled: false,
                alpn,
                ..TlsOptions::default()
            },
            Some("reality") => TlsOptions {
                enabled: true,
                sni: download.server_name,
                reality_public_key: download.reality_public_key,
                reality_short_id: download.reality_short_id,
                reality_spider_x: download.reality_spider_x,
                reality_mldsa65_verify: download.reality_mldsa65_verify,
                alpn,
                ..TlsOptions::default()
            },
            _ => TlsOptions {
                enabled: true,
                sni: download.server_name,
                alpn,
                ..TlsOptions::default()
            },
        };
        Some(view)
    }

    /// Get the effective host (use host field or parse from address).
    pub fn host(&self) -> &str {
        if self.host.is_empty() {
            self.address.split(':').next().unwrap_or(&self.address)
        } else {
            &self.host
        }
    }

    pub fn shadowsocks(&self) -> Option<&ShadowsocksConfig> {
        match &self.outbound {
            OutboundConfig::Shadowsocks(config) => Some(config),
            _ => None,
        }
    }

    pub fn shadowsocks_mut(&mut self) -> Option<&mut ShadowsocksConfig> {
        match &mut self.outbound {
            OutboundConfig::Shadowsocks(config) => Some(config),
            _ => None,
        }
    }

    pub fn socks5(&self) -> Option<&Socks5Config> {
        match &self.outbound {
            OutboundConfig::Socks5(config) => Some(config),
            _ => None,
        }
    }

    pub fn socks5_mut(&mut self) -> Option<&mut Socks5Config> {
        match &mut self.outbound {
            OutboundConfig::Socks5(config) => Some(config),
            _ => None,
        }
    }

    pub fn trojan(&self) -> Option<&TrojanConfig> {
        match &self.outbound {
            OutboundConfig::Trojan(config) => Some(config),
            _ => None,
        }
    }

    pub fn trojan_mut(&mut self) -> Option<&mut TrojanConfig> {
        match &mut self.outbound {
            OutboundConfig::Trojan(config) => Some(config),
            _ => None,
        }
    }

    pub fn vmess(&self) -> Option<&VmessConfig> {
        match &self.outbound {
            OutboundConfig::Vmess(config) => Some(config),
            _ => None,
        }
    }

    pub fn vmess_mut(&mut self) -> Option<&mut VmessConfig> {
        match &mut self.outbound {
            OutboundConfig::Vmess(config) => Some(config),
            _ => None,
        }
    }

    pub fn vless(&self) -> Option<&VlessConfig> {
        self.outbound.vless()
    }

    pub fn vless_mut(&mut self) -> Option<&mut VlessConfig> {
        self.outbound.vless_mut()
    }

    pub fn hysteria2(&self) -> Option<&Hysteria2Config> {
        match &self.outbound {
            OutboundConfig::Hysteria2(config) => Some(config),
            _ => None,
        }
    }

    pub fn hysteria2_mut(&mut self) -> Option<&mut Hysteria2Config> {
        match &mut self.outbound {
            OutboundConfig::Hysteria2(config) => Some(config),
            _ => None,
        }
    }

    pub fn tuic(&self) -> Option<&TuicConfig> {
        match &self.outbound {
            OutboundConfig::Tuic(config) => Some(config),
            _ => None,
        }
    }

    pub fn tuic_mut(&mut self) -> Option<&mut TuicConfig> {
        match &mut self.outbound {
            OutboundConfig::Tuic(config) => Some(config),
            _ => None,
        }
    }

    pub fn anytls(&self) -> Option<&AnyTlsConfig> {
        match &self.outbound {
            OutboundConfig::AnyTls(config) => Some(config),
            _ => None,
        }
    }

    pub fn anytls_mut(&mut self) -> Option<&mut AnyTlsConfig> {
        match &mut self.outbound {
            OutboundConfig::AnyTls(config) => Some(config),
            _ => None,
        }
    }

    pub fn snell(&self) -> Option<&SnellConfig> {
        self.outbound.snell()
    }

    pub fn snell_mut(&mut self) -> Option<&mut SnellConfig> {
        self.outbound.snell_mut()
    }

    pub fn http(&self) -> Option<&HttpConfig> {
        match &self.outbound {
            OutboundConfig::Http(config) => Some(config),
            _ => None,
        }
    }

    pub fn http_mut(&mut self) -> Option<&mut HttpConfig> {
        match &mut self.outbound {
            OutboundConfig::Http(config) => Some(config),
            _ => None,
        }
    }

    pub fn naive(&self) -> Option<&NaiveConfig> {
        match &self.outbound {
            OutboundConfig::Naive(config) => Some(config),
            _ => None,
        }
    }

    pub fn naive_mut(&mut self) -> Option<&mut NaiveConfig> {
        match &mut self.outbound {
            OutboundConfig::Naive(config) => Some(config),
            _ => None,
        }
    }

    pub fn shadow_tls(&self) -> Option<&ShadowTlsConfig> {
        match &self.outbound {
            OutboundConfig::ShadowTls(config) => Some(config),
            _ => None,
        }
    }

    pub fn shadow_tls_mut(&mut self) -> Option<&mut ShadowTlsConfig> {
        match &mut self.outbound {
            OutboundConfig::ShadowTls(config) => Some(config),
            _ => None,
        }
    }

    pub fn wireguard(&self) -> Option<&WireGuardConfig> {
        match &self.outbound {
            OutboundConfig::WireGuard(config) => Some(config),
            _ => None,
        }
    }

    pub fn wireguard_mut(&mut self) -> Option<&mut WireGuardConfig> {
        match &mut self.outbound {
            OutboundConfig::WireGuard(config) => Some(config),
            _ => None,
        }
    }

    pub fn masque(&self) -> Option<&MasqueConfig> {
        match &self.outbound {
            OutboundConfig::Masque(config) => Some(config),
            _ => None,
        }
    }

    pub fn masque_mut(&mut self) -> Option<&mut MasqueConfig> {
        match &mut self.outbound {
            OutboundConfig::Masque(config) => Some(config),
            _ => None,
        }
    }

    pub fn tls(&self) -> Option<&TlsOptions> {
        self.outbound.tls()
    }

    pub fn tls_mut(&mut self) -> Option<&mut TlsOptions> {
        self.outbound.tls_mut()
    }

    pub fn quic(&self) -> Option<&QuicOptions> {
        self.outbound.quic()
    }

    pub fn quic_mut(&mut self) -> Option<&mut QuicOptions> {
        self.outbound.quic_mut()
    }

    /// Whether this node runs an ordinary (non-REALITY) TLS or QUIC TLS handshake.
    /// QUIC and AnyTLS always dial TLS even when `tls.enabled` is left `false`;
    /// REALITY runs its own handshake and ignores ordinary TLS pins and ECH.
    pub fn uses_quic_transport(&self) -> bool {
        self.quic().is_some()
            || self
                .transport()
                .is_some_and(|transport| transport.transport == "quic")
    }

    pub fn uses_tls(&self) -> bool {
        self.quic().is_some()
            || self.anytls().is_some()
            || self.naive().is_some()
            || self.shadow_tls().is_some()
            || self.tls().is_some_and(|tls| {
                tls.enabled && matches!(tls.effective_reality_public_key(), Ok(None))
            })
    }

    pub fn transport(&self) -> Option<&StreamTransportOptions> {
        self.outbound.transport()
    }

    pub fn transport_mut(&mut self) -> Option<&mut StreamTransportOptions> {
        self.outbound.transport_mut()
    }

    pub fn multiplex(&self) -> Option<&MultiplexOptions> {
        self.outbound.multiplex()
    }

    pub fn multiplex_mut(&mut self) -> Option<&mut MultiplexOptions> {
        self.outbound.multiplex_mut()
    }

    pub fn network(&self) -> Option<&str> {
        self.outbound.network()
    }

    pub(crate) fn identity_material(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}",
            self.protocol().as_str(),
            identity_field(self.host()),
            self.port,
            self.outbound.credential_fingerprint(),
            self.outbound.dial_shape_fingerprint()
        )
    }

    /// Content-derived stable identity: UUID v5 over
    /// `protocol|host|port|credential-fingerprint|dial-shape`.
    /// Explicit ALPN derives a child UUID from the legacy ID and an ordered JSON list.
    /// Chains use their ordered physical hop IDs and have a nil derivation until bound.
    pub fn derive_id(&self) -> uuid::Uuid {
        if let OutboundConfig::Chain(chain) = &self.outbound {
            let Some(hops) = chain.resolved.as_deref() else {
                return uuid::Uuid::nil();
            };
            const PREFIX: &[u8] = b"chain|";
            let mut material = [0; PREFIX.len() + 16 * MAX_CHAIN_HOPS];
            let (prefix, tail) = material.split_at_mut(PREFIX.len());
            prefix.copy_from_slice(PREFIX);
            for (slot, id) in tail.as_chunks_mut::<16>().0.iter_mut().zip(hops) {
                *slot = *id.as_bytes();
            }
            return uuid::Uuid::new_v5(
                &NODE_ID_NAMESPACE,
                &material[..PREFIX.len() + 16 * hops.len()],
            );
        }
        let material = self.identity_material();
        let mut id = uuid::Uuid::new_v5(&NODE_ID_NAMESPACE, material.as_bytes());
        if let Some(tls) = self.tls().filter(|tls| !tls.alpn.is_empty()) {
            let alpn = serde_json::to_vec(&("tls-alpn", &tls.alpn))
                .expect("TLS ALPN strings are JSON serializable");
            id = uuid::Uuid::new_v5(&id, &alpn);
        }
        if let Some(tls) = self.tls().filter(|tls| !tls.key_exchange_groups.is_empty()) {
            let kx = serde_json::to_vec(&("tls-kx", &tls.key_exchange_groups))
                .expect("TLS key exchange group strings are JSON serializable");
            id = uuid::Uuid::new_v5(&id, &kx);
        }
        if let Some(tls) = self.tls().filter(|tls| {
            tls.fragment || tls.record_fragment || tls.fragment_fallback_delay.is_some()
        }) {
            let delay_ms = tls.fragment_fallback_delay.as_deref().and_then(|raw| {
                crate::node::parse_tls_fragment_fallback_delay_ms(raw)
                    .ok()
                    .flatten()
            });
            let frag =
                serde_json::to_vec(&("tls-fragment", tls.fragment, delay_ms, tls.record_fragment))
                    .expect("TLS fragment options are JSON serializable");
            id = uuid::Uuid::new_v5(&id, &frag);
        }
        if let Some(tls) = self.tls().filter(|tls| tls.has_client_options()) {
            let client = serde_json::to_vec(&(
                "tls-client",
                tls.disable_sni,
                &tls.min_version,
                &tls.max_version,
                &tls.cipher_suites,
                &tls.certificate,
                &tls.certificate_path,
                &tls.client_certificate,
                &tls.client_certificate_path,
                &tls.client_key,
                &tls.client_key_path,
                &tls.utls_fingerprint,
            ))
            .expect("TLS client options are JSON serializable");
            id = uuid::Uuid::new_v5(&id, &client);
        }
        if !self.dialer.is_empty() {
            let dialer = serde_json::to_vec(&(
                "dialer",
                &self.dialer.detour,
                &self.dialer.bind_interface,
                self.dialer.inet4_bind_address,
                self.dialer.inet6_bind_address,
                self.dialer.routing_mark,
                self.dialer.connect_timeout_ms(),
                self.dialer.tcp_fast_open,
                self.dialer.tcp_multi_path,
                self.dialer.udp_fragment,
            ))
            .expect("Dialer options are JSON serializable");
            id = uuid::Uuid::new_v5(&id, &dialer);
        }
        id
    }
}

/// Escape raw identity fields without changing ordinary nodes' legacy material.
/// Both `|` and `\` must be escaped so different field splits stay distinct (#193).
fn identity_field(value: &str) -> Cow<'_, str> {
    let escapes = value
        .bytes()
        .filter(|byte| matches!(byte, b'|' | b'\\'))
        .count();
    if escapes == 0 {
        return Cow::Borrowed(value);
    }
    let mut escaped = String::with_capacity(value.len() + escapes);
    for character in value.chars() {
        if matches!(character, '|' | '\\') {
            escaped.push('\\');
        }
        escaped.push(character);
    }
    Cow::Owned(escaped)
}

/// A group of nodes for load balancing / failover.
///
/// Modeled after sing-box's outbound groups, plus the built-in Score policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(remote = "Self")]
pub struct Group {
    pub id: uuid::Uuid,
    pub name: String,
    /// Configured client icon, passed through without fetching or normalization.
    pub icon: Option<String>,
    /// Group selection policy.
    pub policy: GroupPolicy,
    /// Load-balance selection strategy (used when `policy == GroupPolicy::LoadBalance`).
    pub strategy: LoadBalanceStrategy,
    /// Node UUIDs that belong to this group.
    pub nodes: Vec<uuid::Uuid>,
    /// Explicit outbound/node member tags (or UUID strings).
    pub outbounds: Vec<String>,
    /// Optional regex matched against node names to include matching nodes.
    pub filter: Option<String>,
    /// Optional regex matched against node names to exclude matching nodes.
    pub exclude_filter: Option<String>,
    /// Optional subscription/provider tags to include nodes from.
    pub providers: Vec<String>,
    /// Tags of nested sub-groups (sing-box style nested outbounds): each
    /// tag names another group whose current selection becomes a member
    /// candidate of this group. Cycles are broken at GroupManager
    /// construction (the cycle-closing edge is dropped with a warning).
    ///
    /// Accepts either an array (`groups = ["hk", "jp"]`) or a single
    /// delimited string (`groups = "hk|jp"` or `"hk, jp"`).
    pub groups: Vec<String>,
    /// Initial Selector member tag (node or subgroup) when no valid runtime choice exists.
    /// Missing/non-member defaults use the first existing member; health does not replace a choice.
    pub default: Option<String>,
    /// Explicit fallback for the caller when the group's policy has no available selection.
    /// Can be "direct", "block", another group name, or a node name.
    pub final_outbound: Option<String>,
    /// Append this proxy to the selected leaf's TCP hops. A terminal `block` never dials it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit: Option<String>,
    /// URL for health checks (overrides global tcp_check_url).
    pub check_url: Option<String>,
    /// Retained interval metadata; runtime checks use the global interval.
    pub check_interval: Option<u64>,
    /// Minimum latency difference (ms) before switching the URLTest selection.
    /// Default: 50; the runtime applies a minimum of one millisecond.
    /// Serialized only when `own.tolerance` is set.
    #[serde(skip_serializing)]
    pub tolerance: u64,
    /// Inactivity threshold in seconds before member probes pause; `None`
    /// uses 1800 seconds.
    /// Zero makes the group immediately idle between selections.
    pub idle_timeout: Option<u64>,
    /// Close owned connections when the selected member changes.
    /// Serialized only when `own.interrupt_connections` is set.
    #[serde(skip_serializing)]
    pub interrupt_connections: bool,
    /// Source metadata used when resolving group defaults.
    #[serde(skip)]
    pub own: OwnOptions,
    pub created_at: jiff::Timestamp,
}

impl Default for Group {
    fn default() -> Self {
        Self {
            id: uuid::Uuid::new_v4(),
            name: String::new(),
            icon: None,
            policy: GroupPolicy::default(),
            strategy: LoadBalanceStrategy::default(),
            nodes: Vec::new(),
            outbounds: Vec::new(),
            filter: None,
            exclude_filter: None,
            providers: Vec::new(),
            groups: Vec::new(),
            default: None,
            final_outbound: None,
            exit: None,
            check_url: None,
            check_interval: None,
            tolerance: default_tolerance(),
            idle_timeout: None,
            interrupt_connections: false,
            own: OwnOptions::default(),
            created_at: jiff::Timestamp::now(),
        }
    }
}

/// Source metadata for inherited group options and implicit membership.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OwnOptions {
    pub tolerance: bool,
    pub interrupt_connections: bool,
    /// Whether source resolution opted this unfiltered group into all proxy nodes.
    #[doc(hidden)]
    pub implicit_all_nodes: bool,
}

impl Serialize for Group {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Wire<'a> {
            #[serde(skip_serializing_if = "uuid::Uuid::is_nil")]
            id: uuid::Uuid,
            #[serde(rename = "type")]
            policy: GroupPolicy,
            #[serde(skip_serializing_if = "is_default_lb_strategy")]
            strategy: LoadBalanceStrategy,
            tag: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            icon: Option<&'a str>,
            #[serde(skip_serializing_if = "<[uuid::Uuid]>::is_empty")]
            nodes: &'a [uuid::Uuid],
            #[serde(skip_serializing_if = "<[String]>::is_empty")]
            outbounds: &'a [String],
            #[serde(skip_serializing_if = "Option::is_none")]
            filter: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            exclude_filter: Option<&'a str>,
            #[serde(skip_serializing_if = "<[String]>::is_empty")]
            providers: &'a [String],
            #[serde(skip_serializing_if = "<[String]>::is_empty")]
            groups: &'a [String],
            #[serde(skip_serializing_if = "Option::is_none")]
            default: Option<&'a str>,
            #[serde(rename = "final", skip_serializing_if = "Option::is_none")]
            final_outbound: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            exit: Option<&'a str>,
            #[serde(rename = "url", skip_serializing_if = "Option::is_none")]
            check_url: Option<&'a str>,
            #[serde(rename = "interval", skip_serializing_if = "Option::is_none")]
            check_interval: Option<u64>,
            #[serde(skip_serializing_if = "Option::is_none")]
            tolerance: Option<u64>,
            #[serde(skip_serializing_if = "Option::is_none")]
            idle_timeout: Option<u64>,
            #[serde(
                rename = "interrupt_exist_connections",
                skip_serializing_if = "Option::is_none"
            )]
            interrupt_connections: Option<bool>,
            created_at: jiff::Timestamp,
        }
        Wire {
            id: self.id,
            policy: self.policy,
            strategy: self.strategy,
            tag: &self.name,
            icon: self.icon.as_deref(),
            nodes: &self.nodes,
            outbounds: &self.outbounds,
            filter: self.filter.as_deref(),
            exclude_filter: self.exclude_filter.as_deref(),
            providers: &self.providers,
            groups: &self.groups,
            default: self.default.as_deref(),
            final_outbound: self.final_outbound.as_deref(),
            exit: self.exit.as_deref(),
            check_url: self.check_url.as_deref(),
            check_interval: self.check_interval,
            tolerance: self.own.tolerance.then_some(self.tolerance),
            idle_timeout: self.idle_timeout,
            interrupt_connections: self
                .own
                .interrupt_connections
                .then_some(self.interrupt_connections),
            created_at: self.created_at,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Group {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename = "Group")]
        struct Wire {
            #[serde(default = "uuid::Uuid::new_v4")]
            id: uuid::Uuid,
            tag: String,
            #[serde(default)]
            icon: Option<String>,
            #[serde(rename = "type", default)]
            policy: GroupPolicy,
            #[serde(default)]
            strategy: LoadBalanceStrategy,
            #[serde(default)]
            nodes: Vec<uuid::Uuid>,
            #[serde(default)]
            outbounds: Vec<String>,
            #[serde(default)]
            filter: Option<String>,
            #[serde(default)]
            exclude_filter: Option<String>,
            #[serde(default)]
            providers: Vec<String>,
            #[serde(default, deserialize_with = "deserialize_group_tags")]
            groups: Vec<String>,
            #[serde(default)]
            default: Option<String>,
            #[serde(rename = "final", default)]
            final_outbound: Option<String>,
            #[serde(default)]
            exit: Option<String>,
            #[serde(rename = "url", default)]
            check_url: Option<String>,
            #[serde(
                rename = "interval",
                default,
                deserialize_with = "deserialize_opt_duration"
            )]
            check_interval: Option<u64>,
            #[serde(default)]
            tolerance: Option<u64>,
            #[serde(default, deserialize_with = "deserialize_opt_duration")]
            idle_timeout: Option<u64>,
            #[serde(rename = "interrupt_exist_connections", default)]
            interrupt_connections: Option<bool>,
            #[serde(default = "jiff::Timestamp::now")]
            created_at: jiff::Timestamp,
        }
        let wire = Wire::deserialize(deserializer)?;
        Ok(Group {
            id: wire.id,
            name: wire.tag,
            icon: wire.icon,
            policy: wire.policy,
            strategy: wire.strategy,
            nodes: wire.nodes,
            outbounds: wire.outbounds,
            filter: wire.filter,
            exclude_filter: wire.exclude_filter,
            providers: wire.providers,
            groups: wire.groups,
            default: wire.default,
            final_outbound: wire.final_outbound,
            exit: wire.exit,
            check_url: wire.check_url,
            check_interval: wire.check_interval,
            tolerance: wire.tolerance.unwrap_or_else(default_tolerance),
            idle_timeout: wire.idle_timeout,
            interrupt_connections: wire.interrupt_connections.unwrap_or_default(),
            own: OwnOptions {
                tolerance: wire.tolerance.is_some(),
                interrupt_connections: wire.interrupt_connections.is_some(),
                ..Default::default()
            },
            created_at: wire.created_at,
        })
    }
}

fn deserialize_opt_duration<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<u64>, D::Error> {
    use serde::de::Error as _;
    let val = Option::<serde_json::Value>::deserialize(deserializer)?;
    match val {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Number(n)) => n
            .as_u64()
            .map(Some)
            .ok_or_else(|| D::Error::custom("duration must be a non-negative integer")),
        Some(serde_json::Value::String(s)) => crate::types::parse_duration_secs(&s)
            .map(Some)
            .ok_or_else(|| D::Error::custom("invalid duration string")),
        _ => Err(D::Error::custom("duration must be an integer or string")),
    }
}

impl Group {
    pub(crate) const INVALID_ICON: &'static str =
        "icon must be an absolute http(s) URL or data URI of at most 2048 characters";

    pub fn valid_icon(value: &str) -> bool {
        if value.chars().count() > 2048
            || value.chars().any(char::is_whitespace)
            || value.chars().any(char::is_control)
        {
            return false;
        }
        let Ok(url) = url::Url::parse(value) else {
            return false;
        };
        match url.scheme() {
            "http" | "https" => {
                value
                    .split_once(':')
                    .is_some_and(|(_, rest)| rest.starts_with("//"))
                    && url.host_str().is_some()
                    && url.username().is_empty()
                    && url.password().is_none()
            }
            "data" => url.path().contains(','),
            _ => false,
        }
    }
}

fn default_tolerance() -> u64 {
    50
}

fn is_default_lb_strategy(strategy: &LoadBalanceStrategy) -> bool {
    *strategy == LoadBalanceStrategy::default()
}

/// Selection strategy for [`GroupPolicy::LoadBalance`] groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum LoadBalanceStrategy {
    /// Rotate across alive candidates in member order (default).
    #[default]
    #[serde(alias = "round_robin")]
    RoundRobin,
    /// Jump-consistent-hash over the target's registrable domain or IP.
    #[serde(alias = "consistent_hashing")]
    ConsistentHashing,
}

impl LoadBalanceStrategy {
    /// Serde wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RoundRobin => "round-robin",
            Self::ConsistentHashing => "consistent-hashing",
        }
    }
}

/// Group policy for node selection — matches sing-box's outbound group types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum GroupPolicy {
    /// Manual selection — valid runtime choice, then valid `Group.default`, then first existing member.
    /// Health never switches TCP or UDP to another member; missing/non-member tags are resolved again.
    /// Same-name nodes resolve to the first matching member in declaration order.
    /// The caller may apply an explicit final, or retry the same sole TCP leaf within this path.
    #[default]
    Selector,
    /// Auto-select lowest-latency node with tolerance (like sing-box urltest).
    /// Keeps separate selections for TCP and UDP (sing-box semantics).
    URLTest,
    /// Round-robin across alive nodes (dae `roundrobin`). Each group keeps an
    /// independent rotation counter.
    #[serde(alias = "roundrobin")]
    LoadBalance,
    /// First alive node in declaration order, pinned until it dies. A
    /// recovered higher-preference node does not immediately win the pin back.
    Fallback,
    /// Reliability-aware automatic selection trained by real connection outcomes.
    Score,
}

impl GroupPolicy {
    /// Serde wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Selector => "selector",
            Self::URLTest => "urltest",
            Self::LoadBalance => "loadbalance",
            Self::Fallback => "fallback",
            Self::Score => "score",
        }
    }
}

#[cfg(test)]
mod tests;
