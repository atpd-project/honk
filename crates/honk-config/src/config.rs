mod diagnostics;
mod overlong;
mod seed;
mod strict;
pub use seed::ConfigSeed;
use seed::RawConfigSeed;
pub use strict::unknown_sing_box_keys;

use crate::diagnostic::{
    DetailedDiagnostic, DiagnosticSources, SettingPath, SourceRef, finish_attempt,
    report_detailed_diagnostics,
};
use crate::error::{DetailedConfigError, ErrorCategory};
use serde::de::DeserializeSeed;
use serde::{Deserialize, Serialize};
use serde_path_to_error::{Deserializer as PathDeserializer, Segment, Track};

use crate::ConfigDiagnostic;
use crate::dns::DnsConfig;
use crate::experimental::ExperimentalConfig;
use crate::group::Group;
use crate::node::Node;
use crate::routing::RoutingConfig;
use crate::subscription::Subscription;
use crate::tailscale::TailscaleConfig;
use crate::types::{DialMode, DnsProtocol};

/// Stable identity of the built-in `direct` node across reloads and restarts.
pub const DIRECT_NODE_ID: uuid::Uuid =
    uuid::Uuid::from_u128(0x00000000_0000_4000_8000_00000000d1ec);
/// Stable identity of the built-in `block` node across reloads and restarts.
pub const BLOCK_NODE_ID: uuid::Uuid = uuid::Uuid::from_u128(0x00000000_0000_4000_8000_00000000b10c);

/// `preconnect_node_count` sentinel for the dae `'auto'` value: preconnect
/// `min(nodes, 8)` nodes. Kept as a `usize` sentinel so the serde formats
/// stay plain integers; `0` means disabled.
pub const PRECONNECT_NODE_COUNT_AUTO: usize = usize::MAX;

/// Named HTTP client configuration (`http_clients[]` in `sing-box`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HttpClientConfig {
    pub tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detour: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disable_http3: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_timeout_ms: Option<u64>,
}

/// Operational logging and DNS syslog audit configuration (`log` section).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LogConfig {
    #[serde(default, skip_serializing_if = "is_false_bool")]
    pub disabled: bool,
    #[serde(
        default = "default_log_level",
        skip_serializing_if = "String::is_empty"
    )]
    pub level: String,
    /// Optional append-only operational log file. Relative paths resolve below
    /// [`GlobalConfig::data_dir`]; empty keeps file logging disabled.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub output: String,
    #[serde(
        default = "crate::types::default_true",
        skip_serializing_if = "is_true_bool"
    )]
    pub timestamp: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub syslog_addr: String,
    #[serde(default, skip_serializing_if = "is_false_bool")]
    pub syslog_dns_enabled: bool,
    #[serde(default, skip_serializing_if = "is_false_bool")]
    pub syslog_cee_enabled: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub syslog_hostname: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub syslog_app_name: Option<String>,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            disabled: false,
            level: default_log_level(),
            output: String::new(),
            timestamp: true,
            syslog_addr: String::new(),
            syslog_dns_enabled: false,
            syslog_cee_enabled: false,
            syslog_hostname: String::new(),
            syslog_app_name: None,
        }
    }
}

impl LogConfig {
    /// Effective log level, respecting `disabled: true` and `"off"`.
    pub fn effective_level(&self) -> &str {
        if self.disabled || self.level.eq_ignore_ascii_case("off") {
            return "off";
        }
        let trimmed = self.level.trim();
        if trimmed.is_empty() { "info" } else { trimmed }
    }

    /// Effective RFC 5424 APP-NAME for DNS syslog audit (`"honk"` when unset).
    pub fn effective_syslog_app_name(&self) -> &str {
        self.syslog_app_name.as_deref().unwrap_or("honk")
    }
}

/// A unified outbound entry in [`Config::outbounds`] (either a proxy node or a policy group).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(untagged)]
pub enum OutboundItem {
    Node(Box<Node>),
    Group(Box<Group>),
}

impl OutboundItem {
    pub fn as_node(&self) -> Option<&Node> {
        match self {
            Self::Node(n) => Some(n),
            Self::Group(_) => None,
        }
    }

    pub fn as_node_mut(&mut self) -> Option<&mut Node> {
        match self {
            Self::Node(n) => Some(n),
            Self::Group(_) => None,
        }
    }

    pub fn as_group(&self) -> Option<&Group> {
        match self {
            Self::Group(g) => Some(g),
            Self::Node(_) => None,
        }
    }

    pub fn as_group_mut(&mut self) -> Option<&mut Group> {
        match self {
            Self::Group(g) => Some(g),
            Self::Node(_) => None,
        }
    }
}

impl From<Node> for OutboundItem {
    fn from(node: Node) -> Self {
        Self::Node(Box::new(node))
    }
}

impl From<Group> for OutboundItem {
    fn from(group: Group) -> Self {
        Self::Group(Box::new(group))
    }
}

/// Main honk configuration.
#[derive(Debug, Clone, PartialEq, Default, Serialize)]
pub struct Config {
    pub log: LogConfig,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub inbounds: Vec<crate::inbound::InboundConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub outbounds: Vec<OutboundItem>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<crate::endpoint::EndpointConfig>,
    #[serde(rename = "providers", skip_serializing_if = "Vec::is_empty")]
    pub subscriptions: Vec<Subscription>,
    #[serde(rename = "route")]
    pub routing: RoutingConfig,
    pub dns: DnsConfig,
    pub experimental: ExperimentalConfig,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub http_clients: Vec<HttpClientConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<crate::experimental::SystemServiceConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub certificate_providers: Vec<crate::experimental::CertificateProviderConfig>,
}

fn is_false_bool(v: &bool) -> bool {
    !*v
}

fn is_true_bool(v: &bool) -> bool {
    *v
}

/// Global configuration matching dae `global { ... }` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalConfig {
    #[serde(default = "default_tproxy_port")]
    pub tproxy_port: u16,
    #[serde(default = "default_tproxy_mark")]
    pub tproxy_mark: u32,
    #[serde(default = "crate::types::default_true")]
    pub tproxy_port_protect: bool,
    #[serde(default)]
    pub pprof_port: u16,
    #[serde(default)]
    pub so_mark_from_dae: u32,
    /// Reject removed formatting controls in structured configuration.
    #[doc(hidden)]
    #[serde(
        default,
        skip_serializing,
        deserialize_with = "removed_dns_syslog_format"
    )]
    pub syslog_dns_template: (),
    #[doc(hidden)]
    #[serde(
        default,
        skip_serializing,
        deserialize_with = "removed_dns_syslog_format"
    )]
    pub syslog_dns_json: (),
    #[serde(default)]
    pub disable_waiting_network: bool,
    /// Give accepted connections up to five seconds to finish on ordinary shutdown.
    #[serde(default)]
    pub shutdown_wait_connections: bool,
    #[serde(default)]
    pub lan_interface: Vec<String>,
    #[serde(default)]
    pub wan_interface: Vec<String>,
    #[serde(default)]
    pub auto_config_kernel_parameter: bool,
    /// Enable held-first-packet NFQUEUE staging for ambiguous LAN-forwarded UDP.
    /// This process-scoped setting requires the real eBPF backend and a restart.
    #[serde(default = "default_nfqueue_enable")]
    pub nfqueue_enable: bool,
    /// Root for generated state and relative runtime-supplied assets.
    #[serde(default = "default_data_dir")]
    pub data_dir: String,
    /// Persist successfully fetched subscription bodies below the configured
    /// runtime data directory so startup can recover without the network.
    #[serde(default = "default_store_subscribe")]
    pub store_subscribe: bool,
    #[serde(default = "default_tcp_check_urls")]
    pub tcp_check_url: Vec<String>,
    #[serde(default = "default_tcp_check_http_method")]
    pub tcp_check_http_method: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "explicit_udp_check_dns"
    )]
    pub udp_check_dns: Option<Vec<String>>,
    #[serde(default = "default_check_interval_secs")]
    pub check_interval_secs: u64,
    #[serde(default = "default_check_tolerance_ms")]
    pub check_tolerance_ms: u64,
    #[serde(default = "default_dial_mode")]
    pub dial_mode: String,
    #[serde(default)]
    pub allow_insecure: bool,
    #[serde(default = "default_sniffing_timeout_ms")]
    pub sniffing_timeout_ms: u64,
    #[serde(default = "default_tls_impl")]
    pub tls_implementation: String,
    #[serde(default = "default_utls_imitate")]
    pub utls_imitate: String,
    #[serde(default)]
    pub tls_fragment: bool,
    #[serde(default)]
    pub tls_fragment_length: String,
    #[serde(default)]
    pub tls_fragment_interval: String,
    #[serde(default)]
    pub mptcp: bool,
    #[serde(default)]
    pub bootstrap_resolver: String,
    #[serde(default = "default_fallback_resolver")]
    pub fallback_resolver: String,
    #[serde(default)]
    pub bandwidth_max_tx: String,
    #[serde(default)]
    pub bandwidth_max_rx: String,
    #[serde(default = "default_udphop_interval_secs")]
    pub udphop_interval_secs: u64,
    /// Timeout for TCP connect (SYN/SYN-ACK) in milliseconds.
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    /// Timeout for DNS resolution in the control plane in milliseconds
    /// (used when resolving target domains for non-domain-capable proxies).
    #[serde(default = "default_dns_resolve_timeout_ms")]
    pub dns_resolve_timeout_ms: u64,
    /// Relay idle timeout: if no data flows in either direction for this
    /// many seconds, the relay is terminated. 0 disables the timeout.
    #[serde(default = "default_relay_idle_timeout_secs")]
    pub relay_idle_timeout_secs: u64,
    /// Number of proxy nodes to preconnect on startup. `0` disables the
    /// warm-up entirely; [`PRECONNECT_NODE_COUNT_AUTO`] (dae `'auto'`) picks
    /// `min(nodes, 8)`.
    #[serde(default = "default_preconnect_node_count")]
    pub preconnect_node_count: usize,
    /// Number of selected UDP nodes to warm on startup/reload. Zero strictly
    /// disables this independent warm-up path.
    #[serde(default = "default_udp_warm_node_count")]
    pub udp_warm_node_count: usize,
    /// Process-wide cap on physical proxied connects and protocol handshakes.
    /// Ready-pool hits, logical streams on warm generation transports, and
    /// built-in direct/block dials are exempt.
    #[serde(default = "default_max_concurrent_dials")]
    pub max_concurrent_dials: usize,
    #[serde(default, skip_serializing_if = "VpnServerBypassConfig::is_empty")]
    pub vpn_server_bypass: VpnServerBypassConfig,
}

fn deser_listable_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    match serde_json::Value::deserialize(d)? {
        serde_json::Value::Null => Ok(Vec::new()),
        serde_json::Value::String(s) => Ok(vec![s]),
        serde_json::Value::Array(items) => items
            .into_iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| serde::de::Error::custom("expected string"))
            })
            .collect(),
        _ => Err(serde::de::Error::custom(
            "expected string or array of strings",
        )),
    }
}

fn deser_listable_u16<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<u16>, D::Error> {
    match serde_json::Value::deserialize(d)? {
        serde_json::Value::Null => Ok(Vec::new()),
        serde_json::Value::Number(n) => {
            let v = n
                .as_u64()
                .and_then(|v| u16::try_from(v).ok())
                .ok_or_else(|| serde::de::Error::custom("expected u16 port"))?;
            Ok(vec![v])
        }
        serde_json::Value::Array(items) => items
            .into_iter()
            .map(|v| {
                v.as_u64()
                    .and_then(|n| u16::try_from(n).ok())
                    .ok_or_else(|| serde::de::Error::custom("expected u16 port"))
            })
            .collect(),
        _ => Err(serde::de::Error::custom(
            "expected u16 port or array of ports",
        )),
    }
}

/// External VPN server bypass gate configuration (`vpn_server_bypass`),
/// aligned with `sing-box` `EBPFVPNServerBypassOptions`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VpnServerBypassConfig {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enabled: bool,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_string"
    )]
    pub network: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_string"
    )]
    pub ip_cidr: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_u16"
    )]
    pub port: Vec<u16>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_string"
    )]
    pub port_range: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_string"
    )]
    pub vpn_interface_address: Vec<String>,
}

impl VpnServerBypassConfig {
    pub fn is_empty(&self) -> bool {
        !self.enabled
            && self.network.is_empty()
            && self.ip_cidr.is_empty()
            && self.port.is_empty()
            && self.port_range.is_empty()
            && self.vpn_interface_address.is_empty()
    }
}

/// Parsed `vpn_server_*` gate settings shared by validation and the datapath.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VpnServerBypass {
    pub ip: Vec<ipnet::IpNet>,
    /// Inclusive destination port ranges.
    pub ports: Vec<(u16, u16)>,
    /// IP protocol numbers (TCP 6, UDP 17).
    pub protocols: Vec<u8>,
    pub interface_address: Vec<ipnet::IpNet>,
}

/// Mirrors the kernel `VPN_SERVER_PORT` capacity.
const VPN_SERVER_PORT_CAPACITY: usize = 4096;
/// Mirrors the kernel `VPN_SERVER_IP` capacity.
const VPN_SERVER_IP_CAPACITY: usize = 4096;

impl GlobalConfig {
    /// Ordinary node and CLI probes use the default targets when the setting is omitted.
    pub fn effective_udp_check_dns(&self) -> &[String] {
        static DEFAULT: std::sync::LazyLock<Vec<String>> =
            std::sync::LazyLock::new(default_udp_check_dns);
        self.udp_check_dns.as_deref().unwrap_or_else(|| &DEFAULT)
    }

    /// `Ok(None)` when the gate is off; errors name the offending field.
    pub fn vpn_server_bypass(
        &self,
    ) -> Result<Option<VpnServerBypass>, (&'static str, &'static str)> {
        let nets = |field: &'static str, values: &[String]| {
            values
                .iter()
                .map(|value| {
                    crate::dns::decode_ip_or_cidr(value)
                        .map(|decoded| decoded.network)
                        .ok_or((field, "must contain IP addresses or CIDRs"))
                })
                .collect::<Result<Vec<_>, _>>()
        };
        let cfg = &self.vpn_server_bypass;
        if !cfg.enabled {
            return Ok(None);
        }
        if self
            .wan_interface
            .iter()
            .all(|iface| iface.trim().is_empty())
        {
            return Err((
                "wan_interface",
                "is required when vpn_server_bypass.enabled is true",
            ));
        }
        if cfg.ip_cidr.is_empty() {
            return Err((
                "vpn_server_bypass.ip_cidr",
                "is required when vpn_server_bypass.enabled is true",
            ));
        }
        let ip = nets("vpn_server_bypass.ip_cidr", &cfg.ip_cidr)?;
        if ip.iter().any(|net| net.prefix_len() == 0) {
            return Err((
                "vpn_server_bypass.ip_cidr",
                "cannot be a default route (/0)",
            ));
        }
        if ip.len() > VPN_SERVER_IP_CAPACITY {
            return Err(("vpn_server_bypass.ip_cidr", "has more than 4096 entries"));
        }
        if cfg.port.is_empty() && cfg.port_range.is_empty() {
            return Err((
                "vpn_server_bypass.port",
                "at least one port or port_range is required when vpn_server_bypass.enabled is true",
            ));
        }
        let mut ports = Vec::with_capacity(cfg.port.len() + cfg.port_range.len());
        for &p in &cfg.port {
            if p == 0 {
                return Err(("vpn_server_bypass.port", "must be within 1-65535"));
            }
            if p == 53 {
                return Err((
                    "vpn_server_bypass.port",
                    "cannot include port 53 (DNS hijacking takes precedence)",
                ));
            }
            ports.push((p, p));
        }
        for value in &cfg.port_range {
            let value = value.trim();
            let (start_s, end_s) = value
                .split_once(':')
                .or_else(|| value.split_once('-'))
                .ok_or((
                    "vpn_server_bypass.port_range",
                    "must contain start:end or start-end ranges",
                ))?;
            let (Ok(start), Ok(end)) = (start_s.trim().parse::<u16>(), end_s.trim().parse::<u16>())
            else {
                return Err((
                    "vpn_server_bypass.port_range",
                    "must contain valid u16 start:end ranges",
                ));
            };
            if start == 0 || start > end {
                return Err((
                    "vpn_server_bypass.port_range",
                    "must be within 1-65535 with start <= end",
                ));
            }
            if (start..=end).contains(&53) {
                return Err((
                    "vpn_server_bypass.port_range",
                    "cannot include port 53 (DNS hijacking takes precedence)",
                ));
            }
            ports.push((start, end));
        }
        let mut protocols = Vec::new();
        for value in &cfg.network {
            let protocol = match value.trim().to_ascii_lowercase().as_str() {
                "tcp" => 6,
                "udp" => 17,
                _ => {
                    return Err(("vpn_server_bypass.network", "only accepts tcp and udp"));
                }
            };
            if !protocols.contains(&protocol) {
                protocols.push(protocol);
            }
        }
        if protocols.is_empty() {
            protocols = vec![6, 17];
        }
        let distinct_ports = ports
            .iter()
            .flat_map(|&(start, end)| start..=end)
            .collect::<std::collections::BTreeSet<_>>()
            .len();
        if distinct_ports * protocols.len() > VPN_SERVER_PORT_CAPACITY {
            return Err((
                "vpn_server_bypass.port",
                "expands to more than 4096 port/protocol entries",
            ));
        }
        Ok(Some(VpnServerBypass {
            ip,
            ports,
            protocols,
            interface_address: nets(
                "vpn_server_bypass.vpn_interface_address",
                &cfg.vpn_interface_address,
            )?,
        }))
    }

    /// Process socket mark; zero retains the historical bypass mark.
    pub fn effective_so_mark(&self) -> u32 {
        if self.so_mark_from_dae == 0 {
            0x100
        } else {
            self.so_mark_from_dae
        }
    }
}

fn default_tproxy_port() -> u16 {
    12345
}

/// Whether a configured interface entry means "the default-route interface":
/// empty, or `auto` ignoring surrounding whitespace and ASCII case.
pub fn is_auto_interface(name: &str) -> bool {
    let name = name.trim();
    name.is_empty() || name.eq_ignore_ascii_case("auto")
}

/// Host CIDRs (`addr/32`, `addr/128`) for every global-scoped address on
/// `iface`. An auto entry (see [`is_auto_interface`]) is `default_interface`.
/// Missing or unresolved interfaces yield an empty list.
fn interface_host_cidrs(iface: &str, default_interface: Option<&str>) -> Vec<String> {
    let iface = iface.trim();
    let iface = if is_auto_interface(iface) {
        match default_interface {
            Some(name) if !name.is_empty() => name,
            _ => return Vec::new(),
        }
    } else {
        iface
    };
    // getifaddrs(3) — no `ip` subprocess needed. Link-local addresses
    // (v4 169.254/16, v6 fe80::/10) are excluded, matching the old
    // "not scope link" filter.
    #[cfg(not(unix))]
    {
        let _ = iface;
        Vec::new()
    }
    #[cfg(unix)]
    {
        let mut cidrs = Vec::new();
        // SAFETY: getifaddrs allocates a linked list freed by freeifaddrs;
        // all pointers are checked before dereference.
        unsafe {
            let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
            if libc::getifaddrs(&mut head) != 0 {
                return cidrs;
            }
            let mut cur = head;
            while !cur.is_null() {
                let ifa = &*cur;
                let name = std::ffi::CStr::from_ptr(ifa.ifa_name).to_string_lossy();
                if name == iface && !ifa.ifa_addr.is_null() {
                    let family = (*ifa.ifa_addr).sa_family as i32;
                    if family == libc::AF_INET {
                        // s_addr is network byte order in memory — read it in
                        // native order to get the wire bytes as-is.
                        let a = (*(ifa.ifa_addr as *const libc::sockaddr_in))
                            .sin_addr
                            .s_addr
                            .to_ne_bytes();
                        if !(a[0] == 169 && a[1] == 254) {
                            cidrs.push(format!("{}.{}.{}.{}/32", a[0], a[1], a[2], a[3]));
                        }
                    } else if family == libc::AF_INET6 {
                        let a = (*(ifa.ifa_addr as *const libc::sockaddr_in6))
                            .sin6_addr
                            .s6_addr;
                        if !(a[0] == 0xfe && (a[1] & 0xc0) == 0x80) {
                            cidrs.push(format!("{}/128", std::net::Ipv6Addr::from(a)));
                        }
                    }
                }
                cur = ifa.ifa_next;
            }
            libc::freeifaddrs(head);
        }
        cidrs
    }
}

/// Parse `/proc/net/route` and select a real destination/mask-zero route.
pub fn default_route_interface_from(text: &str) -> Option<String> {
    let mut best: Option<(u32, String)> = None;
    for line in text.lines().skip(1) {
        let mut fields = line.split_whitespace();
        let Some(interface) = fields.next() else {
            continue;
        };
        let Some(destination) = fields.next() else {
            continue;
        };
        let Some(metric) = fields.nth(4) else {
            continue;
        };
        let Some(mask) = fields.next() else {
            continue;
        };
        if destination != "00000000" || mask != "00000000" {
            continue;
        }
        let metric = metric.parse::<u32>().unwrap_or(u32::MAX);
        if best.as_ref().is_none_or(|(current, _)| metric < *current) {
            best = Some((metric, interface.to_string()));
        }
    }
    best.map(|(_, interface)| interface)
}

#[cfg(test)]
mod default_route_tests {
    use super::default_route_interface_from;

    #[test]
    fn default_route_parser_waits_for_a_real_default_and_uses_lowest_metric() {
        let header = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n";
        let no_default = format!("{header}campus0 0000A8C0 00000000 0001 0 0 10 00FFFFFF 0 0 0\n");
        assert_eq!(default_route_interface_from(&no_default), None);

        let routes = format!(
            "{header}ethernet0 00000000 00000000 0003 0 0 600 00000000 0 0 0\n\
             wifi0 00000000 00000000 0003 0 0 100 00000000 0 0 0\n"
        );
        assert_eq!(
            default_route_interface_from(&routes).as_deref(),
            Some("wifi0")
        );
    }
}

fn default_tproxy_mark() -> u32 {
    DEFAULT_TPROXY_MARK
}

/// The only valid `global.tproxy_mark`: the eBPF datapath has the mark
/// compiled in, so userspace cannot honor any other value. honk-core pins
/// this against `honk_ebpf_common::TPROXY_MARK` with a unit test.
pub const DEFAULT_TPROXY_MARK: u32 = 0x0800_0000;

fn removed_dns_syslog_format<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<(), D::Error> {
    let _ = serde::de::IgnoredAny::deserialize(deserializer)?;
    Err(serde::de::Error::custom(
        "DNS syslog uses a fixed JSON schema; remove this formatting setting",
    ))
}

fn default_log_level() -> String {
    "info".into()
}
fn default_tcp_check_urls() -> Vec<String> {
    vec!["https://www.gstatic.com/generate_204".into()]
}
fn default_tcp_check_http_method() -> String {
    "HEAD".into()
}
fn explicit_udp_check_dns<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<String>>, D::Error> {
    Vec::deserialize(deserializer).map(Some)
}
fn default_udp_check_dns() -> Vec<String> {
    vec![
        "dns.google:53".into(),
        "8.8.8.8".into(),
        "2001:4860:4860::8888".into(),
    ]
}
fn default_check_interval_secs() -> u64 {
    30
}
fn default_check_tolerance_ms() -> u64 {
    50
}
fn default_dial_mode() -> String {
    "domain".into()
}
fn default_sniffing_timeout_ms() -> u64 {
    30
}
fn default_tls_impl() -> String {
    "tls".into()
}
fn default_utls_imitate() -> String {
    "chrome_auto".into()
}
fn default_fallback_resolver() -> String {
    "8.8.8.8:53".into()
}
fn default_udphop_interval_secs() -> u64 {
    30
}
fn default_connect_timeout_ms() -> u64 {
    3000
}
fn default_dns_resolve_timeout_ms() -> u64 {
    2000
}
fn default_relay_idle_timeout_secs() -> u64 {
    300
}
fn default_preconnect_node_count() -> usize {
    PRECONNECT_NODE_COUNT_AUTO
}
fn default_udp_warm_node_count() -> usize {
    0
}
fn default_data_dir() -> String {
    crate::paths::DEFAULT_DATA_DIR.to_string()
}
fn default_store_subscribe() -> bool {
    true
}
const fn default_nfqueue_enable() -> bool {
    !cfg!(target_os = "android")
}

#[cfg(target_os = "android")]
const _: () = assert!(
    !default_nfqueue_enable(),
    "Android NFQUEUE must default to disabled"
);

fn default_max_concurrent_dials() -> usize {
    64
}

impl Default for GlobalConfig {
    fn default() -> Self {
        Self {
            tproxy_port: default_tproxy_port(),
            tproxy_mark: default_tproxy_mark(),
            tproxy_port_protect: true,
            pprof_port: 0,
            so_mark_from_dae: 0,
            syslog_dns_template: (),
            syslog_dns_json: (),
            disable_waiting_network: false,
            shutdown_wait_connections: false,
            lan_interface: vec![],
            wan_interface: vec![],
            auto_config_kernel_parameter: false,
            nfqueue_enable: default_nfqueue_enable(),
            data_dir: default_data_dir(),
            store_subscribe: default_store_subscribe(),
            tcp_check_url: default_tcp_check_urls(),
            tcp_check_http_method: default_tcp_check_http_method(),
            udp_check_dns: None,
            check_interval_secs: default_check_interval_secs(),
            check_tolerance_ms: default_check_tolerance_ms(),
            dial_mode: default_dial_mode(),
            allow_insecure: false,
            sniffing_timeout_ms: default_sniffing_timeout_ms(),
            tls_implementation: default_tls_impl(),
            utls_imitate: default_utls_imitate(),
            tls_fragment: false,
            tls_fragment_length: String::new(),
            tls_fragment_interval: String::new(),
            mptcp: false,
            bootstrap_resolver: String::new(),
            fallback_resolver: default_fallback_resolver(),
            bandwidth_max_tx: String::new(),
            bandwidth_max_rx: String::new(),
            udphop_interval_secs: default_udphop_interval_secs(),
            connect_timeout_ms: default_connect_timeout_ms(),
            dns_resolve_timeout_ms: default_dns_resolve_timeout_ms(),
            relay_idle_timeout_secs: default_relay_idle_timeout_secs(),
            preconnect_node_count: default_preconnect_node_count(),
            udp_warm_node_count: default_udp_warm_node_count(),
            max_concurrent_dials: default_max_concurrent_dials(),
            vpn_server_bypass: VpnServerBypassConfig::default(),
        }
    }
}

fn config_validation_error(
    source: &SourceRef,
    setting: SettingPath,
    code: &'static str,
    message: &'static str,
) -> DetailedConfigError {
    DetailedConfigError::new(
        ErrorCategory::Validation,
        code,
        source.clone(),
        setting,
        message,
    )
}

fn remap_group_node_ids<'a>(
    groups: impl Iterator<Item = &'a mut Group>,
    node_ids: impl Iterator<Item = (uuid::Uuid, uuid::Uuid, bool)>,
    source: &SourceRef,
) -> Result<(), DetailedConfigError> {
    struct Identity {
        canonical: uuid::Uuid,
        ambiguous: bool,
        includes_chain: bool,
    }

    let mut stored = std::collections::HashMap::<_, Identity>::new();
    let mut changed = false;
    let mut ambiguous_chain = false;
    for (previous, canonical, chain) in node_ids {
        changed |= previous != canonical;
        if previous.is_nil() {
            continue;
        }
        stored
            .entry(previous)
            .and_modify(|identity| {
                identity.ambiguous = true;
                identity.includes_chain |= chain;
                ambiguous_chain |= identity.includes_chain;
            })
            .or_insert(Identity {
                canonical,
                ambiguous: false,
                includes_chain: chain,
            });
    }
    if !changed && !ambiguous_chain {
        return Ok(());
    }

    for (group_index, group) in groups.enumerate() {
        let mut members = Vec::with_capacity(if changed { group.nodes.len() } else { 0 });
        for (member_index, id) in group.nodes.iter().enumerate() {
            let id = match stored.get(id) {
                Some(identity) if !identity.ambiguous => identity.canonical,
                Some(identity) if identity.includes_chain => {
                    let ordinal = group_index + 1;
                    let mut error = config_validation_error(
                        source,
                        SettingPath::new("groups")
                            .index(ordinal)
                            .field("nodes")
                            .index(member_index + 1),
                        "ambiguous-group-node-reference",
                        "group references an ID shared by several node declarations",
                    );
                    error.diagnostic.value = crate::diagnostic::SafeValue::Ordinal(ordinal);
                    error.diagnostic.entry_index = Some(ordinal);
                    return Err(error);
                }
                // Preserve the existing policy for ambiguous physical aliases.
                _ => *id,
            };
            if changed && !members.contains(&id) {
                members.push(id);
            }
        }
        if changed {
            group.nodes = members;
        }
    }
    Ok(())
}

impl Config {
    /// The built-in `direct` node name (usable as a group member without
    /// being declared in the config).
    pub const BUILTIN_DIRECT_NODE: &'static str = "direct";
    /// The built-in `block` node name.
    pub const BUILTIN_BLOCK_NODE: &'static str = "block";

    /// Gateway eBPF configuration from the first `inbounds[type="ebpf"]` entry,
    /// or the default [`GlobalConfig`] when no eBPF inbound is configured.
    pub fn global(&self) -> &GlobalConfig {
        static DEFAULT_GLOBAL: std::sync::LazyLock<GlobalConfig> =
            std::sync::LazyLock::new(GlobalConfig::default);
        self.inbounds
            .iter()
            .find_map(|ib| {
                (ib.kind == crate::inbound::InboundType::Ebpf)
                    .then(|| ib.ebpf.as_deref())
                    .flatten()
            })
            .unwrap_or(&DEFAULT_GLOBAL)
    }

    /// Mutable gateway eBPF configuration, lazily creating an `inbounds[type="ebpf"]`
    /// entry if none is present.
    pub fn global_mut(&mut self) -> &mut GlobalConfig {
        if let Some(pos) = self
            .inbounds
            .iter()
            .position(|ib| ib.kind == crate::inbound::InboundType::Ebpf)
        {
            return self.inbounds[pos]
                .ebpf
                .get_or_insert_with(|| Box::new(GlobalConfig::default()));
        }
        self.inbounds.push(crate::inbound::InboundConfig::from_ebpf(
            "ebpf-in".to_owned(),
            GlobalConfig::default(),
        ));
        self.inbounds
            .last_mut()
            .expect("just pushed ebpf inbound")
            .ebpf
            .as_deref_mut()
            .expect("ebpf inbound carries GlobalConfig")
    }

    /// Whether `inbounds[]` contains an explicit `type: "ebpf"` gateway entry.
    pub fn has_ebpf_inbound(&self) -> bool {
        self.inbounds
            .iter()
            .any(|ib| ib.kind == crate::inbound::InboundType::Ebpf)
    }

    /// Configured MCP service entry inside `services[]`, if present.
    pub fn mcp(&self) -> Option<&crate::experimental::McpServiceConfig> {
        self.services.iter().find_map(|svc| match svc {
            crate::experimental::SystemServiceConfig::Mcp(mcp) => Some(mcp),
            _ => None,
        })
    }

    /// Mutable reference to the configured MCP service entry inside `services[]`, if present.
    pub fn mcp_mut(&mut self) -> Option<&mut crate::experimental::McpServiceConfig> {
        self.services.iter_mut().find_map(|svc| match svc {
            crate::experimental::SystemServiceConfig::Mcp(mcp) => Some(mcp),
            _ => None,
        })
    }

    /// Set or clear the MCP service entry inside `services[]`.
    pub fn set_mcp(&mut self, mcp: Option<crate::experimental::McpServiceConfig>) {
        self.services
            .retain(|svc| !matches!(svc, crate::experimental::SystemServiceConfig::Mcp(_)));
        if let Some(mcp) = mcp {
            self.services
                .push(crate::experimental::SystemServiceConfig::Mcp(mcp));
        }
    }

    /// Iterate over all configured Tailscale endpoints inside `endpoints[]`.
    pub fn tailscales(&self) -> impl Iterator<Item = &TailscaleConfig> {
        self.endpoints
            .iter()
            .filter_map(|ep| ep.tailscale.as_deref())
    }

    /// Mutably iterate over all configured Tailscale endpoints inside `endpoints[]`.
    pub fn tailscales_mut(&mut self) -> impl Iterator<Item = &mut TailscaleConfig> {
        self.endpoints
            .iter_mut()
            .filter_map(|ep| ep.tailscale.as_deref_mut())
    }

    /// Whether at least one Tailscale endpoint is configured.
    pub fn has_tailscales(&self) -> bool {
        self.tailscales().next().is_some()
    }

    /// Append a Tailscale endpoint configuration into `endpoints[]`.
    pub fn push_tailscale(&mut self, ts: TailscaleConfig) {
        self.endpoints
            .push(crate::endpoint::EndpointConfig::from_tailscale(ts));
    }

    /// Iterate over all proxy nodes in `outbounds[]`.
    pub fn nodes(&self) -> impl Iterator<Item = &Node> {
        self.outbounds.iter().filter_map(OutboundItem::as_node)
    }

    /// Mutably iterate over all proxy nodes in `outbounds[]`.
    pub fn nodes_mut(&mut self) -> impl Iterator<Item = &mut Node> {
        self.outbounds
            .iter_mut()
            .filter_map(OutboundItem::as_node_mut)
    }

    /// Iterate over all policy groups in `outbounds[]`.
    pub fn groups(&self) -> impl Iterator<Item = &Group> {
        self.outbounds.iter().filter_map(OutboundItem::as_group)
    }

    /// Mutably iterate over all policy groups in `outbounds[]`.
    pub fn groups_mut(&mut self) -> impl Iterator<Item = &mut Group> {
        self.outbounds
            .iter_mut()
            .filter_map(OutboundItem::as_group_mut)
    }

    /// Clone all proxy nodes into a `Vec<Node>`.
    pub fn nodes_vec(&self) -> Vec<Node> {
        self.nodes().cloned().collect()
    }

    /// Clone all policy groups into a `Vec<Group>`.
    pub fn groups_vec(&self) -> Vec<Group> {
        self.groups().cloned().collect()
    }

    /// Number of proxy nodes in `outbounds[]`.
    pub fn node_count(&self) -> usize {
        self.nodes().count()
    }

    /// Number of policy groups in `outbounds[]`.
    pub fn group_count(&self) -> usize {
        self.groups().count()
    }

    /// Append a proxy node to `outbounds[]`.
    pub fn push_node(&mut self, node: Node) {
        self.outbounds.push(OutboundItem::Node(Box::new(node)));
    }

    /// Append a policy group to `outbounds[]`.
    pub fn push_group(&mut self, group: Group) {
        self.outbounds.push(OutboundItem::Group(Box::new(group)));
    }

    /// Append multiple proxy nodes to `outbounds[]`.
    pub fn extend_nodes(&mut self, nodes: impl IntoIterator<Item = Node>) {
        self.outbounds
            .extend(nodes.into_iter().map(|n| OutboundItem::Node(Box::new(n))));
    }

    /// Append multiple policy groups to `outbounds[]`.
    pub fn extend_groups(&mut self, groups: impl IntoIterator<Item = Group>) {
        self.outbounds
            .extend(groups.into_iter().map(|g| OutboundItem::Group(Box::new(g))));
    }

    /// Retain only proxy nodes matching `f` (groups are preserved untouched).
    pub fn retain_nodes(&mut self, mut f: impl FnMut(&Node) -> bool) {
        self.outbounds.retain(|item| match item {
            OutboundItem::Node(n) => f(n),
            OutboundItem::Group(_) => true,
        });
    }

    /// Retain only policy groups matching `f` (nodes are preserved untouched).
    pub fn retain_groups(&mut self, mut f: impl FnMut(&Group) -> bool) {
        self.outbounds.retain(|item| match item {
            OutboundItem::Group(g) => f(g),
            OutboundItem::Node(_) => true,
        });
    }

    /// Replace all proxy nodes in `outbounds[]` while preserving groups.
    pub fn set_nodes(&mut self, nodes: Vec<Node>) {
        self.retain_nodes(|_| false);
        self.extend_nodes(nodes);
    }

    /// Replace all policy groups in `outbounds[]` while preserving nodes.
    pub fn set_groups(&mut self, groups: Vec<Group>) {
        self.retain_groups(|_| false);
        self.extend_groups(groups);
    }

    /// Resolve programmatic groups against the current nodes and subscriptions in-place.
    pub fn resolve_programmatic_groups(&mut self) {
        let nodes = self.nodes_vec();
        let mut groups = self.groups_vec();
        crate::group_filter::resolve_programmatic_groups(&mut groups, &nodes, &self.subscriptions);
        let mut group_iter = groups.into_iter();
        for item in &mut self.outbounds {
            if let OutboundItem::Group(g) = item
                && let Some(updated) = group_iter.next()
            {
                **g = updated;
            }
        }
    }

    /// Inject the built-in `direct`/`block` nodes and any synthesized `tailscale`
    /// instance outbounds unless already present. Idempotent.
    pub fn ensure_builtin_nodes(&mut self) {
        let builtins: Vec<Node> = std::iter::once(Self::builtin_direct_node())
            .chain(std::iter::once(Self::builtin_block_node()))
            .chain(
                self.endpoints
                    .iter()
                    .filter_map(|ep| ep.tailscale.as_deref())
                    .map(Self::builtin_tailscale_node),
            )
            .collect();
        for builtin in builtins {
            if !self.nodes().any(|n| n.name == builtin.name) {
                self.push_node(builtin);
            }
        }
    }

    /// The built-in node registered under `name`, falling back to a fresh
    /// built-in definition when [`Self::ensure_builtin_nodes`] has not run.
    /// `None` for any non-built-in name.
    pub fn builtin_node(&self, name: &str) -> Option<crate::node::Node> {
        let fresh = match name {
            Self::BUILTIN_DIRECT_NODE => Self::builtin_direct_node(),
            Self::BUILTIN_BLOCK_NODE => Self::builtin_block_node(),
            _ => {
                let ts = self.tailscales().find(|ts| ts.name == name)?;
                Self::builtin_tailscale_node(ts)
            }
        };
        Some(
            self.nodes()
                .find(|n| n.name == name)
                .cloned()
                .unwrap_or(fresh),
        )
    }

    /// Synthesize a built-in node representing a configured `tailscale { ... }` instance.
    pub fn builtin_tailscale_node(ts: &crate::tailscale::TailscaleConfig) -> crate::node::Node {
        crate::node::Node {
            id: ts.id,
            name: ts.name.clone(),
            address: ts.effective_control_url().to_owned(),
            host: ts.name.clone(),
            port: 0,
            outbound: crate::node::OutboundConfig::Tailscale,
            ..Default::default()
        }
    }

    /// A fresh built-in `direct` node definition.
    pub fn builtin_direct_node() -> crate::node::Node {
        crate::node::Node {
            id: DIRECT_NODE_ID,
            name: Self::BUILTIN_DIRECT_NODE.to_string(),
            outbound: crate::node::OutboundConfig::Direct,
            ..Default::default()
        }
    }

    /// A fresh built-in `block` node definition.
    pub fn builtin_block_node() -> crate::node::Node {
        crate::node::Node {
            id: BLOCK_NODE_ID,
            name: Self::BUILTIN_BLOCK_NODE.to_string(),
            outbound: crate::node::OutboundConfig::Block,
            ..Default::default()
        }
    }

    /// Current host CIDRs on configured LAN/WAN interfaces, used to detect
    /// address changes rather than synthesize routing rules. Missing
    /// interfaces and an unresolved `auto` entry are omitted; `auto` entries
    /// use `default_interface`, the caller's resolution.
    pub fn local_direct_cidrs(&self, default_interface: Option<&str>) -> Vec<String> {
        let mut cidrs = Vec::new();
        let global = self.global();
        for iface in &global.lan_interface {
            cidrs.extend(interface_host_cidrs(iface, default_interface));
        }
        for iface in &global.wan_interface {
            cidrs.extend(interface_host_cidrs(iface, default_interface));
        }
        cidrs.sort();
        cidrs.dedup();
        cidrs
    }

    pub fn from_file(path: &str) -> Result<Self, crate::ConfigError> {
        let mut diagnostics = Vec::new();
        let result = Self::from_file_with_detailed_diagnostics(path, &mut diagnostics);
        report_detailed_diagnostics(&diagnostics);
        result.map_err(DetailedConfigError::into_legacy)
    }

    /// Compatibility projection of the detailed data API; never logs.
    pub fn from_file_with_diagnostics(
        path: &str,
        diagnostics: &mut Vec<ConfigDiagnostic>,
    ) -> Result<Self, crate::ConfigError> {
        let mut detailed = Vec::new();
        let result = Self::from_file_with_detailed_diagnostics(path, &mut detailed);
        diagnostics.extend(detailed.iter().map(DetailedDiagnostic::to_legacy));
        result.map_err(DetailedConfigError::into_legacy)
    }

    /// Load with failure-preserving diagnostics. Each format owns a separate source table.
    pub fn from_file_with_detailed_diagnostics(
        path: &str,
        diagnostics: &mut Vec<DetailedDiagnostic>,
    ) -> Result<Self, DetailedConfigError> {
        let result = Self::load_file_attempt(path, diagnostics);
        finish_attempt(result, diagnostics)
    }

    /// Load a bounded JSON candidate, retaining the exact consumed source bytes.
    /// Overlay paths must already be authorized by the caller.
    pub fn from_json_file_with_sources(
        path: &std::path::Path,
        overlay: &std::collections::HashMap<std::path::PathBuf, std::sync::Arc<str>>,
        limits: crate::sources::SourceLimits,
        diagnostics: &mut Vec<DetailedDiagnostic>,
    ) -> Result<crate::sources::LoadedConfig, DetailedConfigError> {
        crate::sources::load_json_sources(path, overlay, limits, diagnostics)
    }

    /// Load a JSON config tree held entirely in memory; see
    /// [`load_json_sources_in_memory`](crate::sources::load_json_sources_in_memory).
    pub fn from_json_sources_in_memory(
        path: &std::path::Path,
        sources: &std::collections::HashMap<std::path::PathBuf, std::sync::Arc<str>>,
        limits: crate::sources::SourceLimits,
        diagnostics: &mut Vec<DetailedDiagnostic>,
    ) -> Result<crate::sources::LoadedConfig, DetailedConfigError> {
        crate::sources::load_json_sources_in_memory(path, sources, limits, diagnostics)
    }

    fn load_file_attempt(
        path: &str,
        diagnostics: &mut Vec<DetailedDiagnostic>,
    ) -> Result<Self, DetailedConfigError> {
        let source = DiagnosticSources::new(Some(path.into())).root();
        let content: std::sync::Arc<str> = std::fs::read_to_string(path)
            .map_err(|error| DetailedConfigError::from_legacy(error.into(), source.clone()))?
            .into();
        let ext = std::path::Path::new(path)
            .extension()
            .and_then(|ext| ext.to_str())
            .map(str::to_ascii_lowercase);
        if ext.as_deref() == Some("dae") {
            return Err(DetailedConfigError::new(
                ErrorCategory::Parse,
                "unsupported-config-format",
                source,
                SettingPath::new("config"),
                "legacy .dae configuration format was removed; use JSON configuration",
            ));
        }
        let mut config = parse_json_str_detailed(&content, diagnostics, source.clone())?;
        config.derive_physical_node_ids(&source)?;
        config.resolve_programmatic_groups();
        Ok(config)
    }

    pub fn to_file(&self, path: &str) -> Result<(), crate::ConfigError> {
        let ext = std::path::Path::new(path)
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);

        if ext.as_deref() == Some("dae") {
            return Err(crate::ConfigError::Serialization(
                "legacy .dae configuration format was removed; use .json".into(),
            ));
        }
        let content = self.to_json_string()?;
        std::fs::write(path, content)?;
        Ok(())
    }

    /// Serialize the configuration to a pretty-printed JSON string.
    pub fn to_json_string(&self) -> Result<String, crate::ConfigError> {
        serde_json::to_string_pretty(self)
            .map_err(|e| crate::ConfigError::Serialization(e.to_string()))
    }

    /// Parse a configuration from a JSON string (canonical honk JSON or sing-box JSON).
    pub fn from_json_str(s: &str) -> Result<Self, crate::ConfigError> {
        let mut diagnostics = Vec::new();
        let result = Self::from_json_str_with_detailed_diagnostics(s, &mut diagnostics);
        report_detailed_diagnostics(&diagnostics);
        result.map_err(DetailedConfigError::into_legacy)
    }

    pub fn from_json_str_with_detailed_diagnostics(
        s: &str,
        diagnostics: &mut Vec<DetailedDiagnostic>,
    ) -> Result<Self, DetailedConfigError> {
        let source = DiagnosticSources::new(None).root();
        let result =
            parse_json_str_detailed(s, diagnostics, source.clone()).and_then(|mut config| {
                config.derive_physical_node_ids(&source)?;
                config.resolve_programmatic_groups();
                Ok(config)
            });
        finish_attempt(result, diagnostics)
    }

    /// Keep structured chain IDs as membership aliases until their hops bind.
    fn derive_physical_node_ids(&mut self, source: &SourceRef) -> Result<(), DetailedConfigError> {
        let check_tolerance_ms = self.global().check_tolerance_ms;
        for group in self.groups_mut() {
            if group.policy == crate::group::GroupPolicy::URLTest && !group.own.tolerance {
                group.tolerance = check_tolerance_ms;
            }
        }
        for ts in self.tailscales_mut() {
            ts.id = ts.derived_id();
        }
        let preserve_aliases = self.groups().any(|group| !group.nodes.is_empty())
            && self
                .nodes()
                .any(|node| !node.id.is_nil() && node.chain_hops().is_some());
        let used_group_node_ids: std::collections::HashSet<uuid::Uuid> = if preserve_aliases {
            self.groups()
                .flat_map(|group| group.nodes.iter())
                .copied()
                .collect()
        } else {
            std::collections::HashSet::new()
        };
        let endpoints = &self.endpoints;
        let mut identities: Vec<_> = self
            .outbounds
            .iter_mut()
            .filter_map(OutboundItem::as_node_mut)
            .filter_map(|node| {
                let previous = node.id;
                let chain = match node.outbound {
                    crate::node::OutboundConfig::Direct | crate::node::OutboundConfig::Block => {
                        return None;
                    }
                    crate::node::OutboundConfig::Chain(_) => true,
                    crate::node::OutboundConfig::Tailscale => {
                        let ts = endpoints
                            .iter()
                            .filter_map(|ep| ep.tailscale.as_deref())
                            .find(|ts| ts.name == node.name)?;
                        node.id = ts.id;
                        false
                    }
                    _ => {
                        node.id = node.derive_id();
                        false
                    }
                };
                Some((node, previous, chain))
            })
            .collect();
        if preserve_aliases {
            let physical_ids: std::collections::HashSet<_> = identities
                .iter()
                .filter_map(|(node, _, chain)| (!*chain).then_some(node.id))
                .collect();
            if identities
                .iter()
                .any(|(node, _, chain)| *chain && physical_ids.contains(&node.id))
            {
                // Keep a chain's stored alias distinct even when normalization
                // gives a formerly different physical node that same ID.
                let used: std::collections::HashSet<_> = identities
                    .iter()
                    .map(|(_, previous, _)| *previous)
                    .chain(used_group_node_ids)
                    .collect();
                let mut aliases = (1..=u128::MAX)
                    .rev()
                    .map(uuid::Uuid::from_u128)
                    .filter(|id| !physical_ids.contains(id) && !used.contains(id));
                for (node, _, chain) in &mut identities {
                    if *chain && physical_ids.contains(&node.id) {
                        node.id = aliases.next().expect("unused stored membership alias");
                    }
                }
            }
        }
        let remaps: Vec<_> = identities
            .into_iter()
            .map(|(node, previous, chain)| (previous, node.id, chain))
            .collect();
        remap_group_node_ids(self.groups_mut(), remaps.into_iter(), source)
    }

    fn validate_globals_detailed(&self, source: &SourceRef) -> Result<(), DetailedConfigError> {
        self.experimental.native_api.validate_detailed(source)?;
        self.validate_clash_modes_detailed(source)?;
        let global = self.global();
        if self.log.syslog_dns_enabled
            && !self
                .log
                .syslog_addr
                .parse::<std::net::SocketAddr>()
                .is_ok_and(|address| {
                    let ip = address.ip().to_canonical();
                    address.port() != 0
                        && !ip.is_unspecified()
                        && !ip.is_multicast()
                        && !matches!(ip, std::net::IpAddr::V4(ip) if ip.is_broadcast())
                })
        {
            return Err(config_validation_error(
                source,
                SettingPath::new("global").field("syslog_addr"),
                "invalid-config-value",
                "DNS syslog requires a unicast IP address and nonzero port",
            ));
        }

        for (value, limit, field, auto) in [
            (
                self.log.syslog_hostname.as_str(),
                255,
                "syslog_hostname",
                true,
            ),
            (
                self.log.effective_syslog_app_name(),
                48,
                "syslog_app_name",
                false,
            ),
        ] {
            if !(auto && value.is_empty()) && !crate::check::valid_syslog_header_field(value, limit)
            {
                return Err(config_validation_error(
                    source,
                    SettingPath::new("global").field(field),
                    "invalid-config-value",
                    "syslog header fields require printable ASCII without spaces and must fit their RFC 5424 byte limits",
                ));
            }
        }

        if let Err(mut error) =
            crate::check::validate_dns_check_targets(global.effective_udp_check_dns())
        {
            error.diagnostic.source = source.clone();
            return Err(error);
        }
        if global.dial_mode.parse::<DialMode>().is_err() {
            return Err(config_validation_error(
                source,
                SettingPath::new("global").field("dial_mode"),
                "invalid-config-value",
                "dial_mode must be ip, domain, domain+, or domain++",
            ));
        }
        if global.data_dir.is_empty() || !std::path::Path::new(&global.data_dir).is_absolute() {
            return Err(config_validation_error(
                source,
                SettingPath::new("global").field("data_dir"),
                "invalid-config-value",
                "data_dir must be a non-empty absolute path",
            ));
        }
        if self.dns.bind_endpoint().is_err() {
            return Err(config_validation_error(
                source,
                SettingPath::new("dns").field("bind"),
                "invalid-config-value",
                "dns.bind must be a supported endpoint",
            ));
        }
        if self.dns.client_subnet_mode().is_err() {
            return Err(config_validation_error(
                source,
                SettingPath::new("dns").field("client_subnet"),
                "invalid-config-value",
                "client_subnet must be empty, auto, auto(IPv4), IPv4, or IPv4/prefix",
            ));
        }
        self.dns.validate_upstream_options_detailed(source)?;
        self.dns.validate_upstream_references_detailed(source)?;
        self.dns.validate_node_host_rules_detailed(source)?;
        if global.check_interval_secs == 0 {
            return Err(config_validation_error(
                source,
                SettingPath::new("global").field("check_interval"),
                "invalid-config-value",
                "check_interval must be a positive duration",
            ));
        }
        if let Err(msg) = crate::node::parse_tls_fragment_length(&global.tls_fragment_length) {
            return Err(config_validation_error(
                source,
                SettingPath::new("global").field("tls_fragment_length"),
                "invalid-config-value",
                msg,
            ));
        }
        if let Err(msg) = crate::node::parse_tls_fragment_interval_ms(&global.tls_fragment_interval)
        {
            return Err(config_validation_error(
                source,
                SettingPath::new("global").field("tls_fragment_interval"),
                "invalid-config-value",
                msg,
            ));
        }
        if global.tproxy_mark != default_tproxy_mark() {
            return Err(config_validation_error(
                source,
                SettingPath::new("global").field("tproxy_mark"),
                "invalid-config-value",
                "tproxy_mark does not match the compiled datapath mark",
            ));
        }
        let reserved = crate::routing::DATAPATH_RESERVED_MARK_MASK;
        // Transparent listeners carry the global mark; daens routes the TPROXY bit to local delivery.
        if global.so_mark_from_dae & (reserved | DEFAULT_TPROXY_MARK) != 0 {
            return Err(config_validation_error(
                source,
                SettingPath::new("global").field("so_mark_from_dae"),
                "invalid-config-value",
                "so_mark_from_dae overlaps datapath-reserved or TPROXY mark bits",
            ));
        }
        for (index, rule) in self.routing.rules.iter().enumerate() {
            if rule.mark & reserved != 0 {
                return Err(config_validation_error(
                    source,
                    SettingPath::new("routing")
                        .field("rules")
                        .index(index + 1)
                        .field("mark"),
                    "invalid-config-value",
                    "routing mark overlaps datapath-reserved mark bits",
                ));
            }
        }
        if self.routing.default_mark & reserved != 0 {
            return Err(config_validation_error(
                source,
                SettingPath::new("routing").field("fallback"),
                "invalid-config-value",
                "routing mark overlaps datapath-reserved mark bits",
            ));
        }

        if let Err((field, message)) = global.vpn_server_bypass() {
            return Err(config_validation_error(
                source,
                SettingPath::new("global").field(field),
                "invalid-config-value",
                message,
            ));
        }

        Ok(())
    }

    fn validate_reserved_names_detailed(
        &self,
        source: &SourceRef,
    ) -> Result<(), DetailedConfigError> {
        for (index, node) in self.nodes().enumerate() {
            if matches!(node.protocol(), crate::types::NodeProtocol::Tailscale) {
                let matches_declared = self
                    .tailscales()
                    .any(|ts| ts.name == node.name && ts.id == node.id);
                if !matches_declared {
                    return Err(config_validation_error(
                        source,
                        SettingPath::new("nodes").index(index + 1).field("protocol"),
                        "reserved-node-protocol",
                        "node protocol tailscale is reserved for tailscale instances",
                    ));
                }
                continue;
            }
            if matches!(
                node.protocol(),
                crate::types::NodeProtocol::Direct | crate::types::NodeProtocol::Block
            ) {
                continue;
            }
            if matches!(
                node.name.as_str(),
                Self::BUILTIN_DIRECT_NODE | Self::BUILTIN_BLOCK_NODE
            ) {
                return Err(config_validation_error(
                    source,
                    SettingPath::new("nodes").index(index + 1).field("name"),
                    "invalid-config-value",
                    "node name is reserved for a builtin direct/block node",
                ));
            }
        }
        for (index, ts) in self.tailscales().enumerate() {
            if ts.id.is_nil() {
                return Err(config_validation_error(
                    source,
                    SettingPath::new("tailscale").index(index + 1).field("id"),
                    "invalid-config-value",
                    "tailscale instance has no derived ID",
                ));
            }
            if matches!(
                ts.name.as_str(),
                Self::BUILTIN_DIRECT_NODE | Self::BUILTIN_BLOCK_NODE
            ) {
                return Err(config_validation_error(
                    source,
                    SettingPath::new("tailscale").index(index + 1).field("name"),
                    "invalid-config-value",
                    "tailscale name is reserved for a builtin direct/block node",
                ));
            }
        }
        Ok(())
    }

    /// A download detour: empty or `routing` for the routing rules, `direct`,
    /// or a group name.
    fn valid_download_detour(&self, detour: &str) -> bool {
        matches!(detour, "" | Self::BUILTIN_DIRECT_NODE | "routing")
            || self.groups().any(|group| group.name == detour)
    }

    /// Custom Clash mode declarations, `default_mode`, and every mode a
    /// `clash_mode(...)` traffic or DNS request condition names.
    fn validate_clash_modes_detailed(&self, source: &SourceRef) -> Result<(), DetailedConfigError> {
        use crate::experimental::{
            BUILTIN_CLASH_MODES, MAX_CLASH_MODE_NAME_LEN, MAX_CLASH_MODES, clash_mode_id,
        };
        let api = &self.experimental.clash_api;
        let mode_list = || {
            SettingPath::new("experimental")
                .field("clash_api")
                .field("mode_list")
        };
        let mut custom: Vec<&str> = Vec::new();
        for (index, name) in api.mode_list.iter().enumerate() {
            let name = name.trim();
            if name.is_empty()
                || name.len() > MAX_CLASH_MODE_NAME_LEN
                || name.chars().any(char::is_control)
            {
                return Err(config_validation_error(
                    source,
                    mode_list().index(index + 1),
                    "invalid-clash-mode",
                    "a Clash mode name must be non-empty, at most 64 bytes and free of control characters",
                ));
            }
            if BUILTIN_CLASH_MODES
                .iter()
                .any(|builtin| builtin.eq_ignore_ascii_case(name))
            {
                continue;
            }
            if custom.iter().any(|seen| seen.eq_ignore_ascii_case(name)) {
                return Err(config_validation_error(
                    source,
                    mode_list().index(index + 1),
                    "duplicate-clash-mode",
                    "Clash mode names must be unique, ignoring ASCII case",
                ));
            }
            custom.push(name);
        }
        if BUILTIN_CLASH_MODES.len() + custom.len() > MAX_CLASH_MODES {
            return Err(config_validation_error(
                source,
                mode_list(),
                "too-many-clash-modes",
                "at most 61 custom Clash modes may be declared",
            ));
        }
        let modes = api.effective_modes();
        if clash_mode_id(&modes, &api.default_mode).is_none() {
            return Err(config_validation_error(
                source,
                SettingPath::new("experimental")
                    .field("clash_api")
                    .field("default_mode"),
                "unknown-clash-mode",
                "default_mode must be Rule, Global, Direct or a mode_list entry",
            ));
        }
        let unknown = |names: &[String]| {
            names
                .iter()
                .any(|name| clash_mode_id(&modes, name).is_none())
        };
        for (index, rule) in self.routing.rules.iter().enumerate() {
            if unknown(&rule.condition.clash_mode) || unknown(&rule.condition.not.clash_mode) {
                return Err(config_validation_error(
                    source,
                    SettingPath::new("routing").field("rules").index(index + 1),
                    "unknown-clash-mode",
                    "clash_mode() names a mode that is neither built in nor in mode_list",
                ));
            }
        }
        for (index, rule) in self.dns.routing.request.rules.iter().enumerate() {
            let names_unknown = rule.conditions.iter().any(|condition| {
                matches!(condition, crate::dns::DnsCond::ClashMode { names, .. } if unknown(names))
            });
            if names_unknown {
                return Err(config_validation_error(
                    source,
                    SettingPath::new("dns")
                        .field("routing")
                        .field("request")
                        .field("rules")
                        .index(index + 1),
                    "unknown-clash-mode",
                    "clash_mode() names a mode that is neither built in nor in mode_list",
                ));
            }
        }
        // dae input omits such rules at parse time; structured input reaches here.
        for (index, rule) in self.dns.routing.response.rules.iter().enumerate() {
            if rule
                .conditions
                .iter()
                .any(|condition| matches!(condition, crate::dns::DnsCond::ClashMode { .. }))
            {
                return Err(config_validation_error(
                    source,
                    SettingPath::new("dns")
                        .field("routing")
                        .field("response")
                        .field("rules")
                        .index(index + 1),
                    "request-only-dns-condition",
                    "clash_mode() is valid only in DNS request rules",
                ));
            }
        }
        Ok(())
    }

    fn validate_references_detailed(&self, source: &SourceRef) -> Result<(), DetailedConfigError> {
        const MAX_USER_GROUPS: usize = 0xFC - 2;
        if !self.valid_download_detour(&self.experimental.assets.route) {
            return Err(config_validation_error(
                source,
                SettingPath::new("assets").field("route"),
                "invalid-assets-route",
                "assets route must be direct, routing or a group",
            ));
        }
        if !self.valid_download_detour(&self.experimental.native_api.geodata_download_detour) {
            return Err(config_validation_error(
                source,
                SettingPath::new("experimental")
                    .field("native_api")
                    .field("geodata_download_detour"),
                "invalid-geodata-detour-target",
                "geodata download detour must be direct, routing or a group",
            ));
        }
        if self.group_count() > MAX_USER_GROUPS {
            return Err(config_validation_error(
                source,
                SettingPath::new("groups"),
                "invalid-config-value",
                "too many outbound groups",
            ));
        }
        for (index, group) in self.groups().enumerate() {
            if group
                .icon
                .as_deref()
                .is_some_and(|icon| !crate::node::Group::valid_icon(icon))
            {
                return Err(config_validation_error(
                    source,
                    SettingPath::new("groups").index(index + 1).field("icon"),
                    "invalid-config-value",
                    crate::node::Group::INVALID_ICON,
                ));
            }
            if group.name.is_empty() {
                return Err(config_validation_error(
                    source,
                    SettingPath::new("groups").index(index + 1).field("name"),
                    "invalid-config-value",
                    "group name must not be empty",
                ));
            }
            if self.nodes().any(|node| {
                !matches!(
                    node.protocol(),
                    crate::types::NodeProtocol::Direct
                        | crate::types::NodeProtocol::Block
                        | crate::types::NodeProtocol::Tailscale
                ) && node.name == group.name
            }) {
                return Err(config_validation_error(
                    source,
                    SettingPath::new("groups").index(index + 1).field("name"),
                    "invalid-config-value",
                    "group name must not duplicate a node name",
                ));
            }
        }
        let is_config_node = |name: &str| {
            self.nodes().any(|node| {
                !matches!(
                    node.protocol(),
                    crate::types::NodeProtocol::Direct
                        | crate::types::NodeProtocol::Block
                        | crate::types::NodeProtocol::Tailscale
                ) && node.name == name
            })
        };
        let check_outbound = |target: &str, index: Option<usize>| {
            if matches!(target, Self::BUILTIN_DIRECT_NODE | Self::BUILTIN_BLOCK_NODE)
                || self.groups().any(|group| group.name == target)
                || self.tailscales().any(|ts| ts.name == target)
            {
                return Ok(());
            }
            let message = if is_config_node(target) {
                "routing target names a node; use a group"
            } else {
                "routing target is not a declared group or builtin"
            };
            let setting = match index {
                Some(index) => SettingPath::new("routing")
                    .field("rules")
                    .index(index + 1)
                    .field("outbound"),
                None => SettingPath::new("routing").field("fallback"),
            };
            Err(config_validation_error(
                source,
                setting,
                "unknown-routing-target",
                message,
            ))
        };
        for (index, rule) in self.routing.rules.iter().enumerate() {
            check_outbound(rule.outbound.as_str(), Some(index))?;
        }
        check_outbound(&self.routing.default_outbound, None)?;
        for (index, subscription) in self.subscriptions.iter().enumerate() {
            if subscription.name.is_empty() {
                return Err(config_validation_error(
                    source,
                    SettingPath::new("subscriptions")
                        .index(index + 1)
                        .field("name"),
                    "invalid-config-value",
                    "subscription name must not be empty",
                ));
            }
            if subscription.url.is_empty() {
                return Err(config_validation_error(
                    source,
                    SettingPath::new("subscriptions")
                        .index(index + 1)
                        .field("url"),
                    "invalid-config-value",
                    "subscription URL must not be empty",
                ));
            }
            if !subscription.url.starts_with("http://") && !subscription.url.starts_with("https://")
            {
                return Err(config_validation_error(
                    source,
                    SettingPath::new("subscriptions")
                        .index(index + 1)
                        .field("url"),
                    "invalid-config-value",
                    "subscription URL must use http:// or https://",
                ));
            }
            if !self.valid_download_detour(&subscription.download_detour) {
                return Err(config_validation_error(
                    source,
                    SettingPath::new("subscriptions")
                        .index(index + 1)
                        .field("download_detour"),
                    "invalid-subscription-detour-target",
                    "subscription download detour must be direct, routing or a group",
                ));
            }
        }
        let mut seen_tailscales = std::collections::HashSet::new();
        for (index, ts) in self.tailscales().enumerate() {
            if let Err((field, message)) = ts.validate() {
                return Err(config_validation_error(
                    source,
                    SettingPath::new("tailscale").index(index + 1).field(field),
                    "invalid-config-value",
                    message,
                ));
            }
            if !seen_tailscales.insert(ts.name.as_str()) {
                return Err(config_validation_error(
                    source,
                    SettingPath::new("tailscale").index(index + 1).field("name"),
                    "duplicate-tailscale-name",
                    "duplicate tailscale instance name",
                ));
            }
            if matches!(
                ts.name.as_str(),
                Self::BUILTIN_DIRECT_NODE | Self::BUILTIN_BLOCK_NODE
            ) || is_config_node(&ts.name)
                || self.groups().any(|group| group.name == ts.name)
            {
                return Err(config_validation_error(
                    source,
                    SettingPath::new("tailscale").index(index + 1).field("name"),
                    "tailscale-name-collision",
                    "tailscale instance name collides with a node, group, or builtin",
                ));
            }
            if let Some(detour) = ts.detour.as_deref()
                && !detour.is_empty()
            {
                let valid_detour = detour == Self::BUILTIN_DIRECT_NODE
                    || (detour != ts.name
                        && (is_config_node(detour) || self.groups().any(|g| g.name == detour)));
                if !valid_detour {
                    return Err(config_validation_error(
                        source,
                        SettingPath::new("tailscale")
                            .index(index + 1)
                            .field("detour"),
                        "invalid-tailscale-detour",
                        "tailscale detour must reference direct, a node, or a group without cycles",
                    ));
                }
            }
        }
        for (index, upstream) in self.dns.upstream.iter().enumerate() {
            if upstream.protocol == DnsProtocol::Tailscale
                && !self.tailscales().any(|ts| ts.name == upstream.address)
            {
                return Err(config_validation_error(
                    source,
                    SettingPath::new("dns").field("upstream").index(index + 1),
                    "unknown-tailscale-upstream",
                    "DNS tailscale:// upstream references an undeclared tailscale instance",
                ));
            }
        }
        let mut seen_inbounds = std::collections::HashSet::new();
        for (index, inbound) in self.inbounds.iter().enumerate() {
            if inbound.validate().is_err() {
                return Err(config_validation_error(
                    source,
                    SettingPath::new("inbounds").index(index + 1),
                    "invalid-inbound",
                    "invalid inbound configuration",
                ));
            }
            if !seen_inbounds.insert(inbound.name.as_str()) {
                return Err(config_validation_error(
                    source,
                    SettingPath::new("inbounds").index(index + 1).field("tag"),
                    "duplicate-inbound-tag",
                    "duplicate inbound tag",
                ));
            }
        }
        let mut seen_endpoints = std::collections::HashSet::new();
        for (index, ep) in self.endpoints.iter().enumerate() {
            if ep.validate().is_err() {
                return Err(config_validation_error(
                    source,
                    SettingPath::new("endpoints").index(index + 1),
                    "invalid-endpoint",
                    "invalid endpoint configuration",
                ));
            }
            if !seen_endpoints.insert(ep.name.as_str()) {
                return Err(config_validation_error(
                    source,
                    SettingPath::new("endpoints").index(index + 1).field("tag"),
                    "duplicate-endpoint-tag",
                    "duplicate endpoint tag",
                ));
            }
        }
        let mut seen_http_clients = std::collections::HashSet::new();
        for (index, client) in self.http_clients.iter().enumerate() {
            if client.tag.trim().is_empty() {
                return Err(config_validation_error(
                    source,
                    SettingPath::new("http_clients")
                        .index(index + 1)
                        .field("tag"),
                    "invalid-config-value",
                    "http_client tag must not be empty",
                ));
            }
            if !seen_http_clients.insert(client.tag.as_str()) {
                return Err(config_validation_error(
                    source,
                    SettingPath::new("http_clients")
                        .index(index + 1)
                        .field("tag"),
                    "duplicate-http-client-tag",
                    "duplicate http_client tag",
                ));
            }
            if let Some(detour) = client.detour.as_deref()
                && !detour.is_empty()
                && detour != Self::BUILTIN_DIRECT_NODE
                && !is_config_node(detour)
                && !self.groups().any(|g| g.name == detour)
                && !seen_endpoints.contains(detour)
            {
                return Err(config_validation_error(
                    source,
                    SettingPath::new("http_clients")
                        .index(index + 1)
                        .field("detour"),
                    "unknown-http-client-detour",
                    "http_client detour references an undeclared outbound, group, or endpoint",
                ));
            }
        }
        if let Some(default_client) = self.routing.default_http_client.as_deref()
            && !default_client.trim().is_empty()
            && !seen_http_clients.contains(default_client)
        {
            return Err(config_validation_error(
                source,
                SettingPath::new("route").field("default_http_client"),
                "unknown-default-http-client",
                "route.default_http_client references an undeclared http_clients tag",
            ));
        }
        if let Some(resolver) = self.routing.default_domain_resolver.as_ref() {
            let server = resolver.server().trim();
            let exists = !server.is_empty()
                && (self.dns.upstream.iter().any(|u| u.name == server)
                    || self.dns.fakeip.as_ref().is_some_and(|f| f.tag == server));
            if !exists {
                return Err(config_validation_error(
                    source,
                    SettingPath::new("route").field("default_domain_resolver"),
                    "unknown-default-domain-resolver",
                    "route.default_domain_resolver references an undeclared dns server tag",
                ));
            }
        }
        if let Some(strategy) = self.routing.default_domain_match_strategy.as_deref()
            && !strategy.is_empty()
            && !matches!(strategy, "as_is" | "prefer_fqdn" | "prefer_sniffhost")
        {
            return Err(config_validation_error(
                source,
                SettingPath::new("route").field("default_domain_match_strategy"),
                "invalid-config-value",
                "route.default_domain_match_strategy must be one of as_is, prefer_fqdn, or prefer_sniffhost",
            ));
        }
        let mut seen_rule_sets = std::collections::HashSet::new();
        for (index, rs) in self.routing.rule_set.iter().enumerate() {
            if rs.tag.trim().is_empty() {
                return Err(config_validation_error(
                    source,
                    SettingPath::new("route")
                        .field("rule_set")
                        .index(index + 1)
                        .field("tag"),
                    "invalid-config-value",
                    "rule_set tag must not be empty",
                ));
            }
            if !seen_rule_sets.insert(rs.tag.as_str()) {
                return Err(config_validation_error(
                    source,
                    SettingPath::new("route")
                        .field("rule_set")
                        .index(index + 1)
                        .field("tag"),
                    "duplicate-rule-set-tag",
                    "duplicate rule_set tag",
                ));
            }
        }
        for (index, rule) in self.routing.rules.iter().enumerate() {
            for tag in rule
                .condition
                .rule_set
                .iter()
                .chain(rule.condition.not.rule_set.iter())
            {
                if !seen_rule_sets.contains(tag.as_str()) {
                    return Err(config_validation_error(
                        source,
                        SettingPath::new("route")
                            .field("rules")
                            .index(index + 1)
                            .field("rule_set"),
                        "unknown-rule-set",
                        "route rule references an undeclared rule_set tag",
                    ));
                }
            }
        }
        for (index, rule) in self.dns.routing.request.rules.iter().enumerate() {
            for cond in &rule.conditions {
                if let crate::dns::DnsCond::RuleSet { tags, .. } = cond {
                    for tag in tags {
                        if !seen_rule_sets.contains(tag.as_str()) {
                            return Err(config_validation_error(
                                source,
                                SettingPath::new("dns")
                                    .field("request")
                                    .field("rules")
                                    .index(index + 1)
                                    .field("rule_set"),
                                "unknown-rule-set",
                                "DNS rule references an undeclared rule_set tag",
                            ));
                        }
                    }
                }
            }
        }
        for (index, rule) in self.dns.routing.response.rules.iter().enumerate() {
            for cond in &rule.conditions {
                if let crate::dns::DnsCond::RuleSet { tags, .. } = cond {
                    for tag in tags {
                        if !seen_rule_sets.contains(tag.as_str()) {
                            return Err(config_validation_error(
                                source,
                                SettingPath::new("dns")
                                    .field("response")
                                    .field("rules")
                                    .index(index + 1)
                                    .field("rule_set"),
                                "unknown-rule-set",
                                "DNS rule references an undeclared rule_set tag",
                            ));
                        }
                    }
                }
            }
        }
        let mut seen_services = std::collections::HashSet::new();
        for (index, svc) in self.services.iter().enumerate() {
            let tag = svc.tag().trim();
            if tag.is_empty() {
                return Err(config_validation_error(
                    source,
                    SettingPath::new("services").index(index + 1).field("tag"),
                    "invalid-config-value",
                    "service tag must not be empty",
                ));
            }
            if !seen_services.insert(tag) {
                return Err(config_validation_error(
                    source,
                    SettingPath::new("services").index(index + 1).field("tag"),
                    "duplicate-tag",
                    "duplicate service tag",
                ));
            }
            match svc {
                crate::experimental::SystemServiceConfig::Mcp(mcp) => {
                    mcp.validate_detailed(source)?;
                    if mcp.enabled && mcp.listen.is_empty() && !self.experimental.native_api.enabled
                    {
                        return Err(config_validation_error(
                            source,
                            SettingPath::new("services").field("mcp").field("listen"),
                            "invalid-config-value",
                            "MCP service without listen requires services[type=api] / native_api to be enabled",
                        ));
                    }
                }
                crate::experimental::SystemServiceConfig::SsmApi { listen, .. } => {
                    if listen.parse::<std::net::SocketAddr>().is_err() {
                        return Err(config_validation_error(
                            source,
                            SettingPath::new("services")
                                .index(index + 1)
                                .field("listen"),
                            "invalid-config-value",
                            "service listen must be a valid ip:port socket address",
                        ));
                    }
                }
                crate::experimental::SystemServiceConfig::Resolved { listen, .. } => {
                    if let Some(addr) = listen.as_deref()
                        && !addr.trim().is_empty()
                        && addr.parse::<std::net::SocketAddr>().is_err()
                    {
                        return Err(config_validation_error(
                            source,
                            SettingPath::new("services")
                                .index(index + 1)
                                .field("listen"),
                            "invalid-config-value",
                            "resolved service listen must be a valid ip:port socket address",
                        ));
                    }
                }
                crate::experimental::SystemServiceConfig::Derp {
                    listen,
                    verify_client_url,
                    ..
                } => {
                    if listen.parse::<std::net::SocketAddr>().is_err() {
                        return Err(config_validation_error(
                            source,
                            SettingPath::new("services")
                                .index(index + 1)
                                .field("listen"),
                            "invalid-config-value",
                            "derp service listen must be a valid ip:port socket address",
                        ));
                    }
                    if let Some(raw_url) = verify_client_url.as_deref()
                        && !raw_url.trim().is_empty()
                    {
                        let valid = url::Url::parse(raw_url)
                            .is_ok_and(|u| matches!(u.scheme(), "http" | "https"));
                        if !valid {
                            return Err(config_validation_error(
                                source,
                                SettingPath::new("services")
                                    .index(index + 1)
                                    .field("verify_client_url"),
                                "invalid-config-value",
                                "derp service verify_client_url must be a valid http/https URL",
                            ));
                        }
                    }
                }
                crate::experimental::SystemServiceConfig::OomKiller { .. } => {}
            }
        }
        let mut seen_cert_providers = std::collections::HashSet::new();
        for (index, cp) in self.certificate_providers.iter().enumerate() {
            let tag = cp.tag().trim();
            if tag.is_empty() {
                return Err(config_validation_error(
                    source,
                    SettingPath::new("certificate_providers")
                        .index(index + 1)
                        .field("tag"),
                    "invalid-config-value",
                    "certificate_provider tag must not be empty",
                ));
            }
            if !seen_cert_providers.insert(tag) {
                return Err(config_validation_error(
                    source,
                    SettingPath::new("certificate_providers")
                        .index(index + 1)
                        .field("tag"),
                    "duplicate-tag",
                    "duplicate certificate_provider tag",
                ));
            }
            match cp {
                crate::experimental::CertificateProviderConfig::OriginCa {
                    certificate,
                    certificate_path,
                    key,
                    key_path,
                    ..
                } => {
                    let has_cert = !certificate.is_empty()
                        || certificate_path
                            .as_deref()
                            .is_some_and(|p| !p.trim().is_empty());
                    let has_key = !key.is_empty()
                        || key_path.as_deref().is_some_and(|p| !p.trim().is_empty());
                    if has_cert && !has_key {
                        return Err(config_validation_error(
                            source,
                            SettingPath::new("certificate_providers")
                                .index(index + 1)
                                .field("key"),
                            "invalid-config-value",
                            "certificate_provider requires key or key_path when certificate is set",
                        ));
                    }
                }
                crate::experimental::CertificateProviderConfig::Acme {
                    domain,
                    certificate_path,
                    key_path,
                    ..
                } => {
                    let has_files = certificate_path
                        .as_deref()
                        .is_some_and(|p| !p.trim().is_empty())
                        && key_path.as_deref().is_some_and(|p| !p.trim().is_empty());
                    if domain.is_empty() && !has_files {
                        return Err(config_validation_error(
                            source,
                            SettingPath::new("certificate_providers")
                                .index(index + 1)
                                .field("domain"),
                            "invalid-config-value",
                            "acme certificate_provider requires domain or certificate_path+key_path",
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// Validate operator configuration through the legacy error API.
    pub fn validate(&self) -> Result<(), crate::ConfigError> {
        self.validate_detailed()
            .map_err(DetailedConfigError::into_legacy)
    }

    /// Validate operator configuration while retaining typed diagnostics.
    pub fn validate_detailed(&self) -> Result<(), DetailedConfigError> {
        let source = DiagnosticSources::new(None).root();
        self.validate_globals_detailed(&source)?;
        crate::node::validate_partial_node_collection(&self.nodes_vec())?;
        self.validate_reserved_names_detailed(&source)?;
        self.validate_references_detailed(&source)
    }

    /// Index of the first group from which some leaf's route through group
    /// exits is longer than `MAX_CHAIN_HOPS`. Each leaf is composed with the
    /// exits on its path by [`group_graph::compose`], as selection dials it.
    /// The walk reaches as far as selection does: the same depth limit, each
    /// group once per path, only the first node a `final` names. It also counts
    /// a zero-hop leaf in every group, so an exit stack alone counts.
    ///
    /// [`group_graph::compose`]: crate::group_graph::compose
    fn overlong_group_route(&self) -> Option<usize> {
        if self.groups().all(|group| group.exit.is_none()) {
            return None;
        }
        let groups = self.groups_vec();
        let nodes = self.nodes_vec();
        let graph = crate::group_graph::GroupGraph::new(&groups, &nodes);
        let mut walk = overlong::Overlong::new(&graph);
        (0..graph.len()).find(|root| walk.overlong(*root))
    }

    /// Assemble an owned candidate with all provider nodes present. Membership
    /// is rebuilt only after identities and stored member aliases are final.
    /// Group exits and route lengths are checked against the rebuilt snapshot.
    pub fn assemble(
        mut self,
        rebuild_membership: impl FnOnce(&mut [Group], &[Node], &[Subscription]),
    ) -> Result<Self, DetailedConfigError> {
        let source = DiagnosticSources::new(None).root();
        self.validate_globals_detailed(&source)?;
        let mut nodes = self.nodes_vec();
        let mut changed = crate::node::bind_node_collection(&mut nodes)?
            .into_iter()
            .peekable();
        let remaps: Option<Vec<_>> = if changed.peek().is_some() {
            Some(
                nodes
                    .iter()
                    .enumerate()
                    .map(|(index, node)| {
                        let previous = changed
                            .next_if(|(changed_index, _)| *changed_index == index)
                            .map_or(node.id, |(_, id)| id);
                        (previous, node.id, node.chain_hops().is_some())
                    })
                    .collect(),
            )
        } else {
            None
        };
        let mut groups = self.groups_vec();
        if let Some(remaps) = remaps {
            remap_group_node_ids(groups.iter_mut(), remaps.into_iter(), &source)?;
        }
        rebuild_membership(&mut groups, &nodes, &self.subscriptions);
        let mut node_iter = nodes.into_iter();
        let mut group_iter = groups.into_iter();
        for item in &mut self.outbounds {
            match item {
                OutboundItem::Node(n) => {
                    if let Some(updated) = node_iter.next() {
                        **n = updated;
                    }
                }
                OutboundItem::Group(g) => {
                    if let Some(updated) = group_iter.next() {
                        **g = updated;
                    }
                }
            }
        }
        self.validate_assembled_references(&source)?;
        Ok(self)
    }

    /// Verify a fully assembled snapshot before admitting it to a runtime.
    /// This checks the stored chain bindings before validating group exits and
    /// the other references in the rebuilt membership.
    pub fn validate_assembled(&self) -> Result<(), DetailedConfigError> {
        let source = DiagnosticSources::new(None).root();
        self.validate_globals_detailed(&source)?;
        crate::node::validate_node_collection(&self.nodes_vec())?;
        self.validate_assembled_references(&source)
    }

    fn validate_assembled_references(&self, source: &SourceRef) -> Result<(), DetailedConfigError> {
        // Provider display names are not operator declarations of reserved builtins.
        self.validate_references_detailed(source)?;

        let node_ids: std::collections::HashSet<_> = self.nodes().map(|node| node.id).collect();
        let group_names: std::collections::HashSet<_> =
            self.groups().map(|group| group.name.as_str()).collect();
        let target_exists = |target: &str| {
            matches!(target, Self::BUILTIN_DIRECT_NODE | Self::BUILTIN_BLOCK_NODE)
                || self.nodes().any(|node| node.name == target)
                || group_names.contains(target)
                || self.tailscales().any(|ts| ts.name == target)
        };
        let error = |setting, code, message, ordinal| {
            let mut error = DetailedConfigError::new(
                ErrorCategory::Validation,
                code,
                source.clone(),
                setting,
                message,
            );
            error.diagnostic.value = crate::diagnostic::SafeValue::Ordinal(ordinal);
            error.diagnostic.entry_index = Some(ordinal);
            error
        };

        for (group_index, group) in self.groups().enumerate() {
            for (member_index, node_id) in group.nodes.iter().enumerate() {
                if !node_ids.contains(node_id) {
                    return Err(error(
                        SettingPath::new("groups")
                            .index(group_index + 1)
                            .field("nodes")
                            .index(member_index + 1),
                        "invalid-group-node-reference",
                        "group references a node outside the assembled collection",
                        group_index + 1,
                    ));
                }
            }
            for (nested_index, nested_name) in group.groups.iter().enumerate() {
                if !group_names.contains(nested_name.as_str()) {
                    return Err(error(
                        SettingPath::new("groups")
                            .index(group_index + 1)
                            .field("groups")
                            .index(nested_index + 1),
                        "invalid-nested-group-reference",
                        "group references an unknown nested group",
                        group_index + 1,
                    ));
                }
            }
            if let Some(final_outbound) = group.final_outbound.as_deref()
                && !target_exists(final_outbound)
            {
                return Err(error(
                    SettingPath::new("groups")
                        .index(group_index + 1)
                        .field("final"),
                    "invalid-group-final-target",
                    "group final target is not an assembled node, group, or builtin",
                    group_index + 1,
                ));
            }
            if let Some(exit) = group.exit.as_deref() {
                let reject = |code, message| {
                    error(
                        SettingPath::new("groups")
                            .index(group_index + 1)
                            .field("exit"),
                        code,
                        message,
                        group_index + 1,
                    )
                };
                if group_names.contains(exit)
                    || matches!(exit, Self::BUILTIN_DIRECT_NODE | Self::BUILTIN_BLOCK_NODE)
                {
                    return Err(reject(
                        "unsupported-group-exit-target",
                        "group exit must be a proxy node, not a group or builtin",
                    ));
                }
                let mut matches = self.nodes().filter(|node| node.name == exit);
                match (matches.next(), matches.next()) {
                    (None, _) => {
                        return Err(reject(
                            "invalid-group-exit-target",
                            "group exit is not an assembled node",
                        ));
                    }
                    (Some(_), Some(_)) => {
                        return Err(reject(
                            "ambiguous-group-exit-target",
                            "group exit name matches several assembled nodes",
                        ));
                    }
                    (Some(node), None) if node.chain_hops().is_some() => {
                        return Err(reject(
                            "unsupported-group-exit-target",
                            "group exit must not be a proxy chain",
                        ));
                    }
                    (Some(node), None) if !node.supports_tunneled_dial() => {
                        return Err(reject(
                            "unsupported-group-exit-target",
                            "group exit must support tunneled dial",
                        ));
                    }
                    (Some(_), None) => {}
                }
            }
        }
        if let Some(group_index) = self.overlong_group_route() {
            return Err(error(
                SettingPath::new("groups")
                    .index(group_index + 1)
                    .field("exit"),
                "group-exit-route-too-long",
                "group exit makes a member's route longer than four hops",
                group_index + 1,
            ));
        }
        for (upstream_index, upstream) in self.dns.upstream.iter().enumerate() {
            if let Some(outbound) = upstream.outbound.as_deref()
                && !target_exists(outbound)
            {
                return Err(error(
                    SettingPath::new("dns")
                        .field("upstream")
                        .index(upstream_index + 1)
                        .field("outbound"),
                    "invalid-dns-detour-target",
                    "DNS detour target is not an assembled node, group, or builtin",
                    upstream_index + 1,
                ));
            }
        }
        Ok(())
    }
}
#[derive(Default)]
struct DecodeLocation {
    line: Option<usize>,
    byte_column: Option<usize>,
    reason: Option<&'static str>,
}

fn parse_json_str_direct(
    content: &str,
    diagnostics: &mut Vec<DetailedDiagnostic>,
    source: SourceRef,
) -> Result<Config, DetailedConfigError> {
    let diagnostic_start = diagnostics.len();
    let mut track = Track::new();
    let seed = RawConfigSeed {
        diagnostics,
        source: source.clone(),
    };
    let cleaned = crate::jsonc::strip_jsonc(content);
    let mut decoder = serde_json::Deserializer::from_str(&cleaned);
    let result = seed
        .deserialize(PathDeserializer::new(&mut decoder, &mut track))
        .and_then(|config| decoder.end().map(|_| config))
        .map_err(|error| DecodeLocation {
            line: (error.line() != 0).then_some(error.line()),
            byte_column: (error.column() != 0).then_some(error.column()),
            reason: Some(safe_json_reason(&error)),
        });
    let config = match result {
        Ok(config) => config,
        Err(location) => {
            if let Some(index) = diagnostics[diagnostic_start..]
                .iter()
                .position(|diagnostic| {
                    diagnostic.terminal && diagnostic.severity == crate::diagnostic::Severity::Error
                })
            {
                let mut diagnostic = diagnostics.remove(diagnostic_start + index);
                diagnostic.line = location.line;
                diagnostic.byte_column = location.byte_column;
                return Err(DetailedConfigError {
                    category: ErrorCategory::Validation,
                    diagnostic: Box::new(diagnostic),
                });
            }
            return Err(structured_decode_error(source, track.path(), location));
        }
    };
    Ok(config)
}

pub(crate) fn parse_json_str_detailed(
    content: &str,
    diagnostics: &mut Vec<DetailedDiagnostic>,
    source: SourceRef,
) -> Result<Config, DetailedConfigError> {
    parse_json_str_direct(content, diagnostics, source)
}

pub(crate) fn parse_json_value_detailed(
    value: serde_json::Value,
    diagnostics: &mut Vec<DetailedDiagnostic>,
    source: SourceRef,
) -> Result<Config, DetailedConfigError> {
    let diagnostic_start = diagnostics.len();
    let mut track = Track::new();
    let seed = RawConfigSeed {
        diagnostics,
        source: source.clone(),
    };
    let mut config = seed
        .deserialize(PathDeserializer::new(&value, &mut track))
        .map_err(|error| {
            if let Some(index) = diagnostics[diagnostic_start..]
                .iter()
                .position(|diagnostic| {
                    diagnostic.terminal && diagnostic.severity == crate::diagnostic::Severity::Error
                })
            {
                return DetailedConfigError {
                    category: ErrorCategory::Validation,
                    diagnostic: Box::new(diagnostics.remove(diagnostic_start + index)),
                };
            }
            let location = DecodeLocation {
                line: None,
                byte_column: None,
                reason: Some(safe_json_reason(&error)),
            };
            structured_decode_error(source.clone(), track.path(), location)
        })?;
    config.derive_physical_node_ids(&source)?;
    config.resolve_programmatic_groups();
    Ok(config)
}

pub(crate) fn safe_json_reason_pub(error: &serde_json::Error) -> &'static str {
    safe_json_reason(error)
}

fn safe_json_reason(error: &serde_json::Error) -> &'static str {
    // Decoder prose is transient. Only these schema-defined reasons may escape.
    let text = error.to_string();
    let reason = text
        .rsplit_once(" at line ")
        .map_or(text.as_str(), |(reason, _)| reason);
    if reason == "expected value" {
        "expected a JSON value"
    } else if reason == "expected ident" {
        "invalid JSON literal"
    } else if reason.starts_with("unknown field `") && reason.ends_with("expected `enabled`") {
        "unknown field; expected enabled"
    } else if reason.starts_with("invalid type:") {
        if reason.ends_with("expected struct Group") {
            "expected a group object"
        } else if reason.ends_with("expected a sequence") {
            "expected a sequence"
        } else {
            "incorrect value type for configuration field"
        }
    } else {
        match error.classify() {
            serde_json::error::Category::Io => "configuration IO failed",
            serde_json::error::Category::Syntax => "invalid JSON syntax",
            serde_json::error::Category::Eof => "incomplete JSON input",
            serde_json::error::Category::Data => "invalid configuration fields",
        }
    }
}

fn structured_decode_error(
    source: SourceRef,
    path: serde_path_to_error::Path,
    location: DecodeLocation,
) -> DetailedConfigError {
    let (setting, entry_index) = setting_from_decode_path(&path);
    let mut error = DetailedConfigError::new(
        ErrorCategory::Parse,
        "invalid-structured-config",
        source,
        setting,
        location.reason.unwrap_or("invalid configuration fields"),
    );
    error.diagnostic.entry_index = entry_index;
    error.diagnostic.line = location.line;
    error.diagnostic.byte_column = location.byte_column;
    error
}

fn setting_from_decode_path(path: &serde_path_to_error::Path) -> (SettingPath, Option<usize>) {
    let mut segments = path.iter();
    let root = match segments.next() {
        Some(Segment::Map { key }) => seed::CONFIG_FIELDS
            .iter()
            .copied()
            .find(|&field| field == key),
        Some(Segment::Seq { index }) => seed::CONFIG_FIELDS.get(*index).copied(),
        _ => None,
    };
    let Some(root) = root else {
        return (SettingPath::new("config"), None);
    };
    let mut setting = SettingPath::new(root);
    let mut entry_index = None;
    let mut field_seen = false;
    for segment in segments {
        match segment {
            Segment::Seq { index }
                if matches!(
                    root,
                    "outbounds" | "inbounds" | "endpoints" | "subscriptions"
                ) =>
            {
                let index = index + 1;
                setting = setting.index(index);
                entry_index.get_or_insert(index);
            }
            Segment::Map { key } if !field_seen => {
                let field = match root {
                    "outbounds" if entry_index.is_some() => outbound_schema_field(key),
                    "subscriptions" if entry_index.is_some() => [
                        "id",
                        "name",
                        "url",
                        "sub_type",
                        "update_interval",
                        "user_agent",
                        "headers",
                        "enabled",
                        "cache",
                        "download_detour",
                        "last_updated",
                        "node_count",
                        "created_at",
                    ]
                    .into_iter()
                    .find(|field| field == key),
                    "log" => ["level", "output", "disabled", "timestamp"]
                        .into_iter()
                        .find(|field| field == key),
                    "global" => [
                        "tproxy_port",
                        "tproxy_mark",
                        "tproxy_port_protect",
                        "pprof_port",
                        "so_mark_from_dae",
                        "log_level",
                        "log_file",
                        "syslog_addr",
                        "syslog_dns_enabled",
                        "syslog_cee_enabled",
                        "syslog_hostname",
                        "syslog_app_name",
                        "disable_waiting_network",
                        "shutdown_wait_connections",
                        "lan_interface",
                        "wan_interface",
                        "auto_config_kernel_parameter",
                        "nfqueue_enable",
                        "data_dir",
                        "store_subscribe",
                        "tcp_check_url",
                        "tcp_check_http_method",
                        "udp_check_dns",
                        "check_interval_secs",
                        "check_tolerance_ms",
                        "dial_mode",
                        "allow_insecure",
                        "sniffing_timeout_ms",
                        "tls_implementation",
                        "utls_imitate",
                        "tls_fragment",
                        "tls_fragment_length",
                        "tls_fragment_interval",
                        "mptcp",
                        "bootstrap_resolver",
                        "fallback_resolver",
                        "bandwidth_max_tx",
                        "bandwidth_max_rx",
                        "udphop_interval_secs",
                        "connect_timeout_ms",
                        "dns_resolve_timeout_ms",
                        "relay_idle_timeout_secs",
                        "preconnect_node_count",
                        "udp_warm_node_count",
                        "max_concurrent_dials",
                        "vpn_server_bypass",
                    ]
                    .into_iter()
                    .find(|field| field == key),
                    _ => None,
                };
                let Some(field) = field else {
                    break;
                };
                setting = setting.field(field);
                field_seen = true;
            }
            _ => break,
        }
    }
    (setting, entry_index)
}

fn outbound_schema_field(field: &str) -> Option<&'static str> {
    Some(match field {
        "id" => "id",
        "type" => "type",
        "tag" => "tag",
        "server" => "server",
        "server_port" => "server_port",
        "method" => "method",
        "password" => "password",
        "username" => "username",
        "version" => "version",
        "plugin" => "plugin",
        "plugin_opts" => "plugin_opts",
        "uuid" => "uuid",
        "security" => "security",
        "encryption" => "encryption",
        "flow" => "flow",
        "vless_mode" => "vless_mode",
        "packet_encoding" => "packet_encoding",
        "udp_over_tcp" => "udp_over_tcp",
        "multiplex" => "multiplex",
        "network" => "network",
        "ss_opts" => "ss_opts",
        "transport" => "transport",
        "tls" => "tls",
        "obfs" => "obfs",
        "up_mbps" => "up_mbps",
        "down_mbps" => "down_mbps",
        "server_ports" => "server_ports",
        "hop_interval" => "hop_interval",
        "hop_interval_max" => "hop_interval_max",
        "congestion_control" => "congestion_control",
        "udp_relay_mode" => "udp_relay_mode",
        "udp_over_stream" => "udp_over_stream",
        "zero_rtt_handshake" => "zero_rtt_handshake",
        "heartbeat" => "heartbeat",
        "initial_stream_receive_window" => "initial_stream_receive_window",
        "initial_connection_receive_window" => "initial_connection_receive_window",
        "initial_packet_size" => "initial_packet_size",
        "disable_mtu_discovery" => "disable_mtu_discovery",
        "min_idle_session" => "min_idle_session",
        "idle_session_check_interval" => "idle_session_check_interval",
        "idle_session_timeout" => "idle_session_timeout",
        "padding_scheme" => "padding_scheme",
        "disable_reuse" => "disable_reuse",
        "psk" => "psk",
        "cipher" => "cipher",
        "userkey" => "userkey",
        "mode" => "mode",
        "reuse" => "reuse",
        "obfs_opts" => "obfs_opts",
        "quic_proxy" => "quic_proxy",
        "headers" => "headers",
        "extra_headers" => "extra_headers",
        "http_version" => "http_version",
        "resolve_hostname" => "resolve_hostname",
        "insecure_concurrency" => "insecure_concurrency",
        "padding" => "padding",
        "strict_mode" => "strict_mode",
        "private_key" => "private_key",
        "public_key" => "public_key",
        "peer_public_key" => "peer_public_key",
        "pre_shared_key" => "pre_shared_key",
        "local_address" => "local_address",
        "address" => "address",
        "reserved" => "reserved",
        "persistent_keepalive_interval" => "persistent_keepalive_interval",
        "peers" => "peers",
        "uri" => "uri",
        "path" => "path",
        "disable_version_fallback" => "disable_version_fallback",
        "warp" => "warp",
        "hops" => "hops",
        "mark" => "mark",
        "tags" => "tags",
        "subscription_id" => "subscription_id",
        "group_id" => "group_id",
        "created_at" => "created_at",
        "updated_at" => "updated_at",
        "outbounds" => "outbounds",
        "filters" => "filters",
        "groups" => "groups",
        "default" => "default",
        "final" => "final",
        "exit" => "exit",
        "url" => "url",
        "interval" => "interval",
        "tolerance" => "tolerance",
        "idle_timeout" => "idle_timeout",
        "interrupt_exist_connections" => "interrupt_exist_connections",
        "icon" => "icon",
        _ => return None,
    })
}

#[cfg(test)]
mod builtin_nodes_tests {
    use super::*;

    #[test]
    fn test_is_auto_interface_trims_and_ignores_ascii_case() {
        for auto in ["auto", "AUTO", "Auto", " auto ", "\tAuTo\n", "", "  "] {
            assert!(is_auto_interface(auto), "{auto:?}");
        }
        for named in ["eth0", "auto0", "au to", "autó", "lo"] {
            assert!(!is_auto_interface(named), "{named:?}");
        }
    }

    #[test]
    fn test_validate_accepts_supported_dns_bind() {
        let mut config = Config::default();
        config.dns.bind = "tcp+udp://localhost:0".into();
        config.validate().unwrap();
    }

    #[test]
    fn test_validate_rejects_invalid_subscriptions() {
        let valid = crate::subscription::Subscription {
            name: "sub".into(),
            url: "https://example.test/feed".into(),
            ..Default::default()
        };
        let mut config = Config::default();
        config.subscriptions.push(valid.clone());
        config.validate().unwrap();

        for (name, url) in [
            ("", "https://example.test/feed"),
            ("sub", ""),
            ("sub", "ftp://example.test/feed"),
        ] {
            let mut config = Config::default();
            let mut sub = valid.clone();
            sub.name = name.into();
            sub.url = url.into();
            config.subscriptions.push(sub);
            assert!(
                config.validate().is_err(),
                "name={name:?} url={url:?} must fail validation"
            );
        }
    }

    #[test]
    fn test_validate_rejects_zero_check_interval() {
        let mut config = Config::default();
        config.global_mut().check_interval_secs = 0;
        let error = config.validate().unwrap_err();
        assert!(
            error.to_string().contains("global.check_interval"),
            "validation error must identify global.check_interval: {error}"
        );
    }

    #[test]
    fn test_validate_rejects_unknown_dial_mode() {
        let mut config = Config::default();
        config.global_mut().dial_mode = "domain???".into();
        let error = config.validate().unwrap_err();
        assert!(error.to_string().contains("global.dial_mode"));
    }

    #[test]
    fn test_validate_tls_fragment_globals() {
        let mut ok = Config::default();
        ok.global_mut().tls_fragment = true;
        ok.global_mut().tls_fragment_length = "50-100".into();
        ok.global_mut().tls_fragment_interval = "10ms-20ms".into();
        ok.validate().unwrap();

        let mut bad_len = Config::default();
        bad_len.global_mut().tls_fragment_length = "100-50".into();
        let err = bad_len.validate().unwrap_err();
        assert!(err.to_string().contains("global.tls_fragment_length"));

        let mut bad_interval = Config::default();
        bad_interval.global_mut().tls_fragment_interval = "bogus".into();
        let err = bad_interval.validate().unwrap_err();
        assert!(err.to_string().contains("global.tls_fragment_interval"));
    }

    #[test]
    fn test_validate_rejects_invalid_structured_dns_bind_clearly() {
        let config = Config::from_json_str(r#"{"dns":{"bind":"udp://localhost"}}"#).unwrap();
        let error = config.validate().unwrap_err();
        assert!(matches!(error, crate::ConfigError::Validation(_)));
        assert!(
            error.to_string().contains("dns.bind"),
            "validation error must identify dns.bind: {error}"
        );
    }

    #[test]
    fn test_from_json_accepts_legacy_null_dns_routing_fields() {
        let config =
            Config::from_json_str(r#"{"dns":{"routing":{"request":null,"response":null}}}"#)
                .unwrap();

        assert!(config.dns.routing.request.rules.is_empty());
        assert!(config.dns.routing.response.rules.is_empty());
    }

    #[test]
    fn test_from_file_rejects_removed_honk_policy_in_json() {
        let file = tempfile::Builder::new().suffix(".json").tempfile().unwrap();
        std::fs::write(
            file.path(),
            r#"{"outbounds":[{"type":"honk","tag":"proxy"}]}"#,
        )
        .unwrap();
        let error = Config::from_file(file.path().to_str().unwrap()).unwrap_err();
        assert!(matches!(error, crate::ConfigError::Parse(_)));
        assert!(error.to_string().contains("outbounds"), "{error}");
    }

    #[test]
    fn test_validate_rejects_invalid_structured_dns_client_subnet() {
        let config =
            Config::from_json_str(r#"{"dns":{"client_subnet":"auto(dns.google)"}}"#).unwrap();
        let error = config.validate().unwrap_err();
        assert!(matches!(error, crate::ConfigError::Validation(_)));
        assert!(error.to_string().contains("dns.client_subnet"));
    }

    #[test]
    fn test_validate_requires_absolute_data_dir() {
        let mut config = Config::default();
        assert_eq!(config.global().data_dir, crate::paths::DEFAULT_DATA_DIR);
        config.validate().unwrap();

        for invalid in ["", "relative/data"] {
            config.global_mut().data_dir = invalid.into();
            let error = config.validate().unwrap_err();
            assert!(error.to_string().contains("global.data_dir"));
        }
    }

    #[test]
    fn test_validate_rejects_datapath_reserved_routing_marks() {
        let mut config = Config::default();
        config.routing.rules.push(crate::routing::RoutingRule {
            name: "reserved-mark".into(),
            condition: crate::routing::RoutingCondition::default(),
            outbound: crate::routing::RoutingOutbound::Simple("direct".into()),
            priority: 0,
            must: false,
            mark: 0,
        });

        for reserved_bit in [0x4000_0000, 0x8000_0000] {
            config.routing.rules[0].mark = reserved_bit;
            let error = config
                .validate_detailed()
                .expect_err("reserved routing mark must fail");
            assert_eq!(error.diagnostic.code, "invalid-config-value");
            assert_eq!(
                error.diagnostic.setting.to_string(),
                "routing.rules[1].mark"
            );
        }

        // Direct rule marks may use the TPROXY bit; the global listener mark may not.
        config.routing.rules[0].mark = 0x3fff_ffff;
        for global in [
            0x8000_0000,
            DEFAULT_TPROXY_MARK,
            DEFAULT_TPROXY_MARK | 0x100,
        ] {
            config.global_mut().so_mark_from_dae = global;
            let error = config.validate_detailed().unwrap_err();
            assert_eq!(
                error.diagnostic.setting.to_string(),
                "global.so_mark_from_dae"
            );
        }
        config.global_mut().so_mark_from_dae = 0x37ff_ffff;
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_validate_rejects_reserved_group_ordinal_overflow() {
        let mut config = Config::default();
        for index in 0..=250 {
            config.push_group(crate::group::Group {
                name: format!("group-{index}"),
                ..Default::default()
            });
        }
        let error = config
            .validate()
            .expect_err("reserved user-group ordinal must fail validation");
        assert!(error.to_string().contains("too many outbound groups"));

        config.outbounds.pop();
        assert!(
            config.validate().is_ok(),
            "the last valid group ordinal must pass"
        );
    }

    #[test]
    fn test_validate_rejects_unknown_transport() {
        let mut config = Config::default();
        config.push_node(
            crate::node::Node::from_share_link("trojan://secret@1.2.3.4:443#bad").unwrap(),
        );
        {
            let node = config.nodes_mut().next().unwrap();
            node.transport_mut().unwrap().transport = "kcp".into();
            node.id = node.derive_id();
        }
        assert!(config.validate().is_err());
        for ok in ["", "tcp", "ws", "grpc"] {
            {
                let node = config.nodes_mut().next().unwrap();
                node.transport_mut().unwrap().transport = ok.into();
                node.id = node.derive_id();
            }
            assert!(config.validate().is_ok(), "transport '{ok}' must pass");
        }
    }

    #[test]
    fn test_validate_rejects_incompatible_vless_selected_paths() {
        use crate::node::{Udp443Policy, VlessMultiplex, VlessUdpEncoding};

        let base = crate::node::Node::from_share_link(
            "vless://00000000-0000-0000-0000-000000000001@example.com:443#vless",
        )
        .unwrap();
        let mut config = Config::default();
        config.push_node(base.clone());

        for configure in [
            |vless: &mut crate::node::VlessConfig| {
                vless.udp_encoding = VlessUdpEncoding::UotV2;
            },
            |vless: &mut crate::node::VlessConfig| {
                vless.multiplex = VlessMultiplex::H2 { padding: false };
            },
            |vless: &mut crate::node::VlessConfig| {
                vless.multiplex = VlessMultiplex::xray(8, 0, Udp443Policy::Allow);
            },
        ] {
            {
                let node = config.nodes_mut().next().unwrap();
                *node = base.clone();
                let vless = node.vless_mut().unwrap();
                vless.flow = Some("xtls-rprx-vision".into());
                configure(vless);
                node.id = node.derive_id();
            }
            assert!(config.validate().is_err());
        }

        {
            let node = config.nodes_mut().next().unwrap();
            *node = base;
            let vless = node.vless_mut().unwrap();
            vless.flow = Some("xtls-rprx-vision".into());
            vless.multiplex = VlessMultiplex::xray(-1, 8, Udp443Policy::Allow);
            node.id = node.derive_id();
        }
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_validate_rejects_reserved_builtin_names_and_protocols() {
        for (name, protocol) in [
            ("direct", crate::types::NodeProtocol::Socks5),
            ("block", crate::types::NodeProtocol::Socks5),
            ("web-proxy", crate::types::NodeProtocol::Direct),
            ("web-proxy", crate::types::NodeProtocol::Block),
        ] {
            let outbound = match protocol {
                crate::types::NodeProtocol::Socks5 => {
                    crate::node::OutboundConfig::Socks5(Default::default())
                }
                crate::types::NodeProtocol::Direct => crate::node::OutboundConfig::Direct,
                crate::types::NodeProtocol::Block => crate::node::OutboundConfig::Block,
                _ => unreachable!(),
            };
            let mut config = Config::default();
            let mut node =
                crate::node::Node::from_share_link("socks5://1.2.3.4:8080#web-proxy").unwrap();
            node.name = name.into();
            node.outbound = outbound;
            config.push_node(node);
            assert!(config.validate().is_err(), "{name}/{protocol:?}");
        }
    }

    #[test]
    fn test_ensure_builtin_nodes_injects_direct_and_block_once() {
        let mut config = Config::default();
        assert!(!config.nodes().any(|n| n.name == "direct"));
        config.ensure_builtin_nodes();
        let nodes = config.nodes_vec();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].name, "direct");
        assert_eq!(nodes[0].id, DIRECT_NODE_ID);
        assert_eq!(nodes[0].protocol(), crate::types::NodeProtocol::Direct);
        assert_eq!(nodes[1].name, "block");
        assert_eq!(nodes[1].id, BLOCK_NODE_ID);
        assert_eq!(nodes[1].protocol(), crate::types::NodeProtocol::Block);
        config.ensure_builtin_nodes();
        assert_eq!(config.node_count(), 2);
        assert!(config.validate().is_ok(), "built-ins stay valid");
    }

    #[test]
    fn test_builtin_node_resolves_registered_or_fresh() {
        let mut config = Config::default();
        let fresh = config.builtin_node("direct").unwrap();
        assert_eq!(fresh.id, DIRECT_NODE_ID);
        assert!(config.builtin_node("proxy").is_none());
        let mut registered = Config::builtin_block_node();
        registered.subscription_id = Some(uuid::Uuid::new_v4());
        config.push_node(registered.clone());
        assert_eq!(
            config.builtin_node("block").unwrap().subscription_id,
            registered.subscription_id,
            "a registered built-in wins over the fresh definition"
        );
    }

    fn test_node(name: &str) -> crate::node::Node {
        let mut node =
            crate::node::Node::from_share_link("trojan://secret@example.com:443").unwrap();
        node.name = name.into();
        node
    }

    fn rule_to(outbound: &str) -> crate::routing::RoutingRule {
        crate::routing::RoutingRule {
            name: String::new(),
            condition: crate::routing::RoutingCondition::default(),
            outbound: crate::routing::RoutingOutbound::Simple(outbound.into()),
            priority: 0,
            must: false,
            mark: 0,
        }
    }

    #[test]
    fn test_validate_rejects_bare_node_outbounds() {
        let mut config = Config::default();
        config.push_node(test_node("vn"));

        config.routing.rules.push(rule_to("vn"));
        let error = config.validate_detailed().unwrap_err();
        assert_eq!(error.diagnostic.code, "unknown-routing-target");
        assert_eq!(
            error.diagnostic.setting.to_string(),
            "routing.rules[1].outbound"
        );

        config.routing.rules.clear();
        config.routing.default_outbound = "vn".into();
        let error = config.validate_detailed().unwrap_err();
        assert_eq!(error.diagnostic.code, "unknown-routing-target");
        assert_eq!(error.diagnostic.setting.to_string(), "routing.fallback");
    }

    #[test]
    fn test_validate_accepts_group_and_builtin_outbounds() {
        let mut config = Config::default();
        config.push_node(test_node("vn"));
        config.push_group(crate::group::Group {
            name: "proxy".into(),
            ..Default::default()
        });
        for outbound in ["proxy", "direct", "block"] {
            config.routing.rules = vec![rule_to(outbound)];
            config.routing.default_outbound = outbound.into();
            assert!(config.validate().is_ok(), "outbound '{outbound}' must pass");
        }
    }

    #[test]
    fn test_validate_rejects_unknown_outbounds() {
        let mut config = Config::default();
        config.routing.rules.push(rule_to("missing"));
        let error = config.validate_detailed().unwrap_err();
        assert_eq!(error.diagnostic.code, "unknown-routing-target");
        assert_eq!(
            error.diagnostic.setting.to_string(),
            "routing.rules[1].outbound"
        );

        config.routing.rules.clear();
        config.routing.default_outbound = "missing".into();
        let error = config.validate_detailed().unwrap_err();
        assert_eq!(error.diagnostic.code, "unknown-routing-target");
        assert_eq!(error.diagnostic.setting.to_string(), "routing.fallback");
    }

    #[test]
    fn test_validate_rejects_node_group_name_collision() {
        let mut config = Config::default();
        config.push_node(test_node("dup"));
        config.push_group(crate::group::Group {
            name: "dup".into(),
            ..Default::default()
        });
        let error = config.validate_detailed().unwrap_err();
        assert_eq!(error.diagnostic.code, "invalid-config-value");
        assert_eq!(error.diagnostic.setting.to_string(), "groups[1].name");
    }

    #[test]
    fn test_vpn_bypass_validation() {
        let mut config = Config::default();
        config.global_mut().wan_interface = vec!["eth0".into()];
        config.global_mut().vpn_server_bypass = VpnServerBypassConfig {
            enabled: true,
            network: vec!["udp".into(), "tcp".into()],
            ip_cidr: vec!["198.51.100.1".into(), "2001:db8::/32".into()],
            port: vec![4500],
            port_range: vec!["5000:5010".into()],
            vpn_interface_address: vec!["10.0.0.1/32".into()],
        };
        assert!(config.validate_detailed().is_ok());

        // JSON parsing via inbounds[type=ebpf] with Listable scalars/arrays
        let parsed = Config::from_json_str(
            r#"{
                "inbounds": [{
                    "type": "ebpf",
                    "tag": "ebpf-in",
                    "wan_interface": ["eth0"],
                    "vpn_server_bypass": {
                        "enabled": true,
                        "network": "udp",
                        "ip_cidr": "198.51.100.1/32",
                        "port": 4500,
                        "port_range": "5000:5010",
                        "vpn_interface_address": "10.0.0.1/32"
                    }
                }]
            }"#,
        )
        .expect("vpn_server_bypass parses");
        assert!(parsed.global().vpn_server_bypass.enabled);
        assert!(parsed.validate_detailed().is_ok());

        // Removed flat keys must be strictly rejected
        assert!(
            Config::from_json_str(
                r#"{"inbounds":[{"type":"ebpf","wan_interface":["eth0"],"vpn_server_ip":["198.51.100.1"]}]}"#
            )
            .is_err()
        );
        assert!(
            Config::from_json_str(
                r#"{"inbounds":[{"type":"ebpf","wan_interface":["eth0"],"vpn_server_l4proto":["udp"]}]}"#
            )
            .is_err()
        );

        // Disabled gate returns Ok(None) even with fields present
        let mut disabled = config.clone();
        disabled.global_mut().vpn_server_bypass.enabled = false;
        assert!(disabled.global().vpn_server_bypass().unwrap().is_none());

        // Default route rejected
        let mut bad_ip = config.clone();
        bad_ip.global_mut().vpn_server_bypass.ip_cidr = vec!["0.0.0.0/0".into()];
        assert!(bad_ip.validate_detailed().is_err());
        bad_ip.global_mut().vpn_server_bypass.ip_cidr = vec!["::/0".into()];
        assert!(bad_ip.validate_detailed().is_err());

        // Invalid IP rejected
        let mut bad_ip2 = config.clone();
        bad_ip2.global_mut().vpn_server_bypass.ip_cidr = vec!["not_an_ip".into()];
        assert!(bad_ip2.validate_detailed().is_err());

        // Port 53 rejected
        let mut bad_port = config.clone();
        bad_port.global_mut().vpn_server_bypass.port = vec![53];
        bad_port.global_mut().vpn_server_bypass.port_range.clear();
        assert!(bad_port.validate_detailed().is_err());
        bad_port.global_mut().vpn_server_bypass.port.clear();
        bad_port.global_mut().vpn_server_bypass.port_range = vec!["50:60".into()];
        assert!(bad_port.validate_detailed().is_err());

        // Port 0 rejected
        bad_port.global_mut().vpn_server_bypass.port = vec![0];
        bad_port.global_mut().vpn_server_bypass.port_range.clear();
        assert!(bad_port.validate_detailed().is_err());

        // Port range start > end rejected
        bad_port.global_mut().vpn_server_bypass.port.clear();
        bad_port.global_mut().vpn_server_bypass.port_range = vec!["100:50".into()];
        assert!(bad_port.validate_detailed().is_err());

        // Missing wan_interface rejected
        let mut bad_wan = config.clone();
        bad_wan.global_mut().wan_interface.clear();
        assert!(bad_wan.validate_detailed().is_err());

        // Missing port & port_range rejected
        let mut no_port = config.clone();
        no_port.global_mut().vpn_server_bypass.port.clear();
        no_port.global_mut().vpn_server_bypass.port_range.clear();
        assert!(no_port.validate_detailed().is_err());

        // Invalid network rejected
        let mut bad_proto = config.clone();
        bad_proto.global_mut().vpn_server_bypass.network = vec!["icmp".into()];
        assert!(bad_proto.validate_detailed().is_err());

        // Over 4096 entries rejected
        let mut big = config.clone();
        big.global_mut().vpn_server_bypass.network.clear(); // default: both tcp and udp = 2
        big.global_mut().vpn_server_bypass.port.clear();
        big.global_mut().vpn_server_bypass.port_range = vec!["1:2049".into()]; // 2049 * 2 = 4098 > 4096
        assert!(big.validate_detailed().is_err());

        let mut many_ips = config.clone();
        many_ips.global_mut().vpn_server_bypass.ip_cidr = (0..4097u32)
            .map(|i| std::net::Ipv4Addr::from(0x0a00_0000 + i).to_string())
            .collect();
        assert!(many_ips.validate_detailed().is_err());
        many_ips.global_mut().vpn_server_bypass.ip_cidr.pop();
        assert!(many_ips.validate_detailed().is_ok());
    }

    #[test]
    fn nfqueue_defaults_follow_the_platform_and_preserve_explicit_intent() {
        let default_cfg = Config::from_json_str("{}").expect("empty config parses");
        assert_eq!(
            default_cfg.global().nfqueue_enable,
            !cfg!(target_os = "android")
        );

        let explicit_on = Config::from_json_str(r#"{"global":{"nfqueue_enable":true}}"#)
            .expect("explicit true parses");
        assert!(explicit_on.global().nfqueue_enable);

        let explicit_off = Config::from_json_str(r#"{"global":{"nfqueue_enable":false}}"#)
            .expect("explicit false parses");
        assert!(!explicit_off.global().nfqueue_enable);

        assert!(
            Config::from_json_str(r#"{"experimental":{"udp_nfqueue":{"enabled":true}}}"#).is_err(),
            "removed legacy experimental.udp_nfqueue must be rejected"
        );
    }

    #[test]
    fn validates_duplicate_tags_and_rule_set_cross_references() {
        // Duplicate inbound tag rejected
        let dup_in = Config::from_json_str(
            r#"{
                "inbounds": [
                    { "type": "mixed", "tag": "m1", "listen": "127.0.0.1", "listen_port": 1080 },
                    { "type": "mixed", "tag": "m1", "listen": "127.0.0.1", "listen_port": 1081 }
                ]
            }"#,
        )
        .unwrap();
        assert!(dup_in.validate_detailed().is_err());

        // Unknown route.rules[].rule_set rejected
        let bad_route_rs = Config::from_json_str(
            r#"{
                "route": {
                    "rules": [{ "rule_set": ["missing-rs"], "outbound": "direct" }],
                    "final": "direct"
                }
            }"#,
        )
        .unwrap();
        assert!(bad_route_rs.validate_detailed().is_err());

        // Unknown dns.rules[].rule_set rejected
        let bad_dns_rs = Config::from_json_str(
            r#"{
                "dns": {
                    "servers": [{ "tag": "cf", "type": "udp", "server": "1.1.1.1" }],
                    "rules": [{ "rule_set": ["missing-rs"], "server": "cf" }],
                    "final": "cf"
                }
            }"#,
        )
        .unwrap();
        assert!(bad_dns_rs.validate_detailed().is_err());

        // Unknown http_clients[].detour rejected
        let bad_http = Config::from_json_str(
            r#"{
                "http_clients": [{ "tag": "h1", "detour": "no-such-node" }]
            }"#,
        )
        .unwrap();
        assert!(bad_http.validate_detailed().is_err());

        // Standalone services[type=mcp] parsing and fail-closed validation
        let mcp_ok = Config::from_json_str(
            r#"{
                "services": [{
                    "type": "mcp",
                    "tag": "mcp-ro",
                    "listen": "127.0.0.1:9092",
                    "path": "/mcp",
                    "read_only": true
                }]
            }"#,
        )
        .unwrap();
        let mcp = mcp_ok.mcp().expect("mcp parsed");
        assert!(mcp.enabled);
        assert!(mcp.read_only);
        assert!(mcp.deny_public);
        assert!(mcp_ok.validate_detailed().is_ok());

        // Non-loopback MCP without secret rejected (fail-closed)
        let mcp_no_secret = Config::from_json_str(
            r#"{
                "services": [{
                    "type": "mcp",
                    "listen": "0.0.0.0:9092"
                }]
            }"#,
        )
        .unwrap();
        assert!(mcp_no_secret.validate_detailed().is_err());

        // MCP without listen requires native_api enabled
        let mcp_no_api = Config::from_json_str(
            r#"{
                "services": [{
                    "type": "mcp",
                    "path": "/mcp"
                }]
            }"#,
        )
        .unwrap();
        assert!(mcp_no_api.validate_detailed().is_err());
    }

    #[test]
    fn services_cert_providers_and_http_clients_round_trip_and_validate() {
        let raw = r#"{
            "http_clients": [{ "tag": "hc-main", "detour": "direct" }],
            "services": [
                { "type": "oomkiller", "tag": "oom", "memory_limit": 268435456 },
                { "type": "derp", "tag": "derp1", "listen": "127.0.0.1:3340", "verify_client_url": "https://verify.example/check" },
                { "type": "resolved", "tag": "res1", "listen": "127.0.0.1:5353" }
            ],
            "certificate_providers": [
                { "type": "acme", "tag": "le", "domain": ["example.com"] },
                { "type": "origin_ca", "tag": "cf", "certificate": ["CERT"], "key": ["KEY"] }
            ]
        }"#;
        let cfg = Config::from_json_str(raw).unwrap();
        assert!(cfg.validate_detailed().is_ok());
        let serialized = cfg.to_json_string().unwrap();
        let reparsed = Config::from_json_str(&serialized).unwrap();
        assert_eq!(reparsed.http_clients.len(), 1);
        assert_eq!(reparsed.services.len(), 3);
        assert_eq!(reparsed.certificate_providers.len(), 2);

        // Duplicate service tag rejected
        let dup_svc = Config::from_json_str(
            r#"{
                "services": [
                    { "type": "oomkiller", "tag": "s1" },
                    { "type": "resolved", "tag": "s1", "listen": "127.0.0.1:5353" }
                ]
            }"#,
        )
        .unwrap();
        assert!(dup_svc.validate_detailed().is_err());

        // Unknown service type produces a visible structured warning (sing-box compat)
        let mut bogus_diags = Vec::new();
        let _ = Config::from_json_str_with_detailed_diagnostics(
            r#"{ "services": [{ "type": "bogus_svc" }] }"#,
            &mut bogus_diags,
        )
        .unwrap();
        assert!(
            bogus_diags.iter().any(|d| d.code == "unknown-service-type"),
            "expected unknown-service-type warning, got {bogus_diags:?}"
        );

        // OriginCa with cert but no key rejected fail-closed
        let missing_key = Config::from_json_str(
            r#"{
                "certificate_providers": [
                    { "type": "origin_ca", "tag": "cf", "certificate": ["CERT"] }
                ]
            }"#,
        )
        .unwrap();
        assert!(missing_key.validate_detailed().is_err());
    }
}
