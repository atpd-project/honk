//! Transparent, TUN, Direct, Cloudflared, and eBPF gateway inbound configurations.

use std::fmt;
use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

use super::{
    default_ebpf_tag, deser_listable_strings, is_false, is_zero_u32, resolve_listen_addr,
    validate_inbound_network, validate_tag,
};

/// Decoded Cloudflare Tunnel token payload (`{"a": account_tag, "t": tunnel_id, "s": tunnel_secret}`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CloudflaredToken {
    #[serde(rename = "a")]
    pub account_tag: String,
    #[serde(rename = "t")]
    pub tunnel_id: String,
    #[serde(rename = "s")]
    pub tunnel_secret: String,
}

/// Decode and validate a base64-encoded Cloudflare Tunnel token (fail-closed).
pub fn parse_cloudflared_token(raw: &str) -> Result<CloudflaredToken, String> {
    use base64::Engine as _;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("cloudflared tunnel_token must not be empty".into());
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed))
        .map_err(|e| format!("invalid cloudflared tunnel_token base64: {e}"))?;
    let token: CloudflaredToken = serde_json::from_slice(&decoded)
        .map_err(|e| format!("invalid cloudflared tunnel_token JSON: {e}"))?;
    if token.account_tag.trim().is_empty()
        || token.tunnel_id.trim().is_empty()
        || token.tunnel_secret.trim().is_empty()
    {
        return Err("cloudflared tunnel_token missing required 'a'/'t'/'s' fields".into());
    }
    Ok(token)
}

/// Unified L3 TUN inbound options (aligned with sing-box `TunInboundOptions`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TunInboundConfig {
    #[serde(default)]
    pub tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface_name: Option<String>,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub mtu: u32,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_strings"
    )]
    pub address: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_mode: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_strings"
    )]
    pub dns_address: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub auto_route: bool,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub iproute2_table_index: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub iproute2_rule_index: u32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub strict_route: bool,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_strings"
    )]
    pub route_address: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_strings"
    )]
    pub route_exclude_address: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_strings"
    )]
    pub include_interface: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_strings"
    )]
    pub exclude_interface: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include_uid: Vec<u32>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_strings"
    )]
    pub include_uid_range: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_uid: Vec<u32>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_strings"
    )]
    pub exclude_uid_range: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include_android_user: Vec<i32>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_strings"
    )]
    pub include_package: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_strings"
    )]
    pub exclude_package: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub multi_queue: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_timeout: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub congestion: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_strings"
    )]
    pub dns_hijack: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub disable_icmp_forwarding: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tcp_flows: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fd: Option<i32>,
    /// Legacy sing-box `inet4_address` (normalized into `address`).
    #[serde(default, skip_serializing, deserialize_with = "deser_listable_strings")]
    pub inet4_address: Vec<String>,
    /// Legacy sing-box `inet6_address` (normalized into `address`).
    #[serde(default, skip_serializing, deserialize_with = "deser_listable_strings")]
    pub inet6_address: Vec<String>,
    /// Legacy sing-box `inet4_route_address` (normalized into `route_address`).
    #[serde(default, skip_serializing, deserialize_with = "deser_listable_strings")]
    pub inet4_route_address: Vec<String>,
    /// Legacy sing-box `inet6_route_address` (normalized into `route_address`).
    #[serde(default, skip_serializing, deserialize_with = "deser_listable_strings")]
    pub inet6_route_address: Vec<String>,
    /// Legacy sing-box `inet4_route_exclude_address` (normalized into `route_exclude_address`).
    #[serde(default, skip_serializing, deserialize_with = "deser_listable_strings")]
    pub inet4_route_exclude_address: Vec<String>,
    /// Legacy sing-box `inet6_route_exclude_address` (normalized into `route_exclude_address`).
    #[serde(default, skip_serializing, deserialize_with = "deser_listable_strings")]
    pub inet6_route_exclude_address: Vec<String>,
}

impl TunInboundConfig {
    /// Fold legacy sing-box `inet4_*`/`inet6_*` fields into `address` / `route_address` / `route_exclude_address`.
    pub fn normalize_legacy_fields(&mut self) {
        if self.address.is_empty() {
            self.address.append(&mut self.inet4_address);
            self.address.append(&mut self.inet6_address);
        } else {
            self.inet4_address.clear();
            self.inet6_address.clear();
        }
        if self.route_address.is_empty() {
            self.route_address.append(&mut self.inet4_route_address);
            self.route_address.append(&mut self.inet6_route_address);
        } else {
            self.inet4_route_address.clear();
            self.inet6_route_address.clear();
        }
        if self.route_exclude_address.is_empty() {
            self.route_exclude_address
                .append(&mut self.inet4_route_exclude_address);
            self.route_exclude_address
                .append(&mut self.inet6_route_exclude_address);
        } else {
            self.inet4_route_exclude_address.clear();
            self.inet6_route_exclude_address.clear();
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_tag(&self.tag)?;
        if let Some(ifname) = &self.interface_name {
            let trimmed = ifname.trim();
            if trimmed.is_empty()
                || trimmed.len() > 15
                || !trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                return Err(format!(
                    "inbound '{}': invalid tun.interface_name '{ifname}'",
                    self.tag
                ));
            }
        }
        if self.mtu != 0 && !(68..=65535).contains(&self.mtu) {
            return Err(format!(
                "inbound '{}': tun.mtu {} out of range 68..=65535",
                self.tag, self.mtu
            ));
        }
        let has_addr = !self.address.is_empty()
            || !self.inet4_address.is_empty()
            || !self.inet6_address.is_empty();
        if !has_addr && self.fd.is_none() {
            return Err(format!(
                "inbound '{}': tun requires at least one address or pre-opened fd",
                self.tag
            ));
        }
        if let Some(dns_mode) = &self.dns_mode
            && !matches!(
                dns_mode.trim().to_ascii_lowercase().as_str(),
                "disabled" | "native" | "hijack"
            )
        {
            return Err(format!(
                "inbound '{}': invalid tun.dns_mode '{dns_mode}' (expected disabled|native|hijack)",
                self.tag
            ));
        }
        if let Some(congestion) = &self.congestion
            && !matches!(
                congestion.trim().to_ascii_lowercase().as_str(),
                "cubic" | "reno" | "bbr"
            )
        {
            return Err(format!(
                "inbound '{}': invalid tun.congestion '{congestion}' (expected cubic|reno|bbr)",
                self.tag
            ));
        }
        if let Some(fd) = self.fd
            && fd < 0
        {
            return Err(format!(
                "inbound '{}': tun.fd must be non-negative",
                self.tag
            ));
        }
        for cidr in self
            .address
            .iter()
            .chain(self.inet4_address.iter())
            .chain(self.inet6_address.iter())
        {
            cidr.parse::<ipnet::IpNet>().map_err(|err| {
                format!(
                    "inbound '{}': invalid tun.address '{cidr}': {err}",
                    self.tag
                )
            })?;
        }
        for cidr in self
            .route_address
            .iter()
            .chain(self.inet4_route_address.iter())
            .chain(self.inet6_route_address.iter())
            .chain(self.route_exclude_address.iter())
            .chain(self.inet4_route_exclude_address.iter())
            .chain(self.inet6_route_exclude_address.iter())
        {
            cidr.parse::<ipnet::IpNet>().map_err(|err| {
                format!(
                    "inbound '{}': invalid tun route CIDR '{cidr}': {err}",
                    self.tag
                )
            })?;
        }
        for dns in &self.dns_address {
            dns.parse::<std::net::IpAddr>().map_err(|err| {
                format!(
                    "inbound '{}': invalid tun.dns_address '{dns}': {err}",
                    self.tag
                )
            })?;
        }
        if let Some(raw) = &self.udp_timeout
            && crate::types::parse_duration_secs(raw)
                .filter(|&v| v > 0)
                .is_none()
        {
            return Err(format!(
                "inbound '{}': tun.udp_timeout must be a positive duration",
                self.tag
            ));
        }
        if let Some(stack) = &self.stack
            && !matches!(
                stack.trim().to_ascii_lowercase().as_str(),
                "system" | "gvisor" | "mixed"
            )
        {
            return Err(format!(
                "inbound '{}': unsupported tun.stack '{stack}'",
                self.tag
            ));
        }
        Ok(())
    }
}

/// Linux iptables/nftables REDIRECT transparent TCP inbound (`redirect`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedirectInboundConfig {
    #[serde(default)]
    pub tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
}

impl RedirectInboundConfig {
    pub fn listen_addr(&self) -> Result<SocketAddr, String> {
        resolve_listen_addr(&self.tag, self.listen.as_deref(), self.listen_port)
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_tag(&self.tag)?;
        self.listen_addr()?;
        Ok(())
    }
}

/// Linux TPROXY transparent TCP/UDP inbound (`tproxy`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TProxyInboundConfig {
    #[serde(default)]
    pub tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_strings"
    )]
    pub network: Vec<String>,
}

impl TProxyInboundConfig {
    pub fn listen_addr(&self) -> Result<SocketAddr, String> {
        resolve_listen_addr(&self.tag, self.listen.as_deref(), self.listen_port)
    }

    pub fn allows_tcp(&self) -> bool {
        self.network.is_empty() || self.network.iter().any(|n| n.eq_ignore_ascii_case("tcp"))
    }

    pub fn allows_udp(&self) -> bool {
        self.network.is_empty() || self.network.iter().any(|n| n.eq_ignore_ascii_case("udp"))
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_tag(&self.tag)?;
        self.listen_addr()?;
        validate_inbound_network(&self.tag, &self.network)
    }
}

/// Fixed-port direct TCP/UDP forwarder inbound (`direct`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectInboundConfig {
    #[serde(default)]
    pub tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_strings"
    )]
    pub network: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub override_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub override_port: Option<u16>,
}

impl DirectInboundConfig {
    pub fn listen_addr(&self) -> Result<SocketAddr, String> {
        resolve_listen_addr(&self.tag, self.listen.as_deref(), self.listen_port)
    }

    pub fn allows_tcp(&self) -> bool {
        self.network.is_empty() || self.network.iter().any(|n| n.eq_ignore_ascii_case("tcp"))
    }

    pub fn allows_udp(&self) -> bool {
        self.network.is_empty() || self.network.iter().any(|n| n.eq_ignore_ascii_case("udp"))
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_tag(&self.tag)?;
        self.listen_addr()?;
        validate_inbound_network(&self.tag, &self.network)?;
        if self.override_address.is_none() && self.override_port.is_none() {
            return Err(format!(
                "inbound '{}': direct inbound requires override_address or override_port",
                self.tag
            ));
        }
        if self.override_port == Some(0) {
            return Err(format!(
                "inbound '{}': direct override_port must be 1..=65535",
                self.tag
            ));
        }
        if let Some(addr) = &self.override_address {
            let trimmed = addr.trim();
            if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
                return Err(format!(
                    "inbound '{}': invalid direct override_address '{addr}'",
                    self.tag
                ));
            }
        }
        Ok(())
    }
}

/// Cloudflare Tunnel (`cloudflared`) ingress inbound.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudflaredInboundConfig {
    #[serde(default)]
    pub tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub override_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub override_port: Option<u16>,
}

impl fmt::Debug for CloudflaredInboundConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloudflaredInboundConfig")
            .field("tag", &self.tag)
            .field("listen", &self.listen)
            .field("listen_port", &self.listen_port)
            .field(
                "tunnel_token",
                &self.tunnel_token.as_ref().map(|_| "<redacted>"),
            )
            .field("override_address", &self.override_address)
            .field("override_port", &self.override_port)
            .finish()
    }
}

impl CloudflaredInboundConfig {
    pub fn listen_addr(&self) -> Result<SocketAddr, String> {
        resolve_listen_addr(&self.tag, self.listen.as_deref(), self.listen_port)
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_tag(&self.tag)?;
        self.listen_addr()?;
        let token = self
            .tunnel_token
            .as_deref()
            .ok_or_else(|| format!("inbound '{}': cloudflared requires tunnel_token", self.tag))?;
        parse_cloudflared_token(token).map_err(|e| format!("inbound '{}': {e}", self.tag))?;
        if self.override_port == Some(0) {
            return Err(format!(
                "inbound '{}': cloudflared override_port must be 1..=65535",
                self.tag
            ));
        }
        Ok(())
    }
}

/// The only valid `tproxy_mark`: the eBPF datapath has the mark
/// compiled in, so userspace cannot honor any other value. honk-core pins
/// this against `honk_ebpf_common::TPROXY_MARK` with a unit test.
pub const DEFAULT_TPROXY_MARK: u32 = 0x0800_0000;

fn default_tproxy_port() -> u16 {
    12345
}

fn default_tproxy_mark() -> u32 {
    DEFAULT_TPROXY_MARK
}

fn default_dial_mode() -> String {
    "domain".into()
}

const fn default_nfqueue_enable() -> bool {
    !cfg!(target_os = "android")
}

#[cfg(target_os = "android")]
const _: () = assert!(
    !default_nfqueue_enable(),
    "Android NFQUEUE must default to disabled"
);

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
        deserialize_with = "deser_listable_strings"
    )]
    pub network: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_strings"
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
        deserialize_with = "deser_listable_strings"
    )]
    pub port_range: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_strings"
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

/// Linux kernel eBPF transparent proxy gateway inbound (`inbounds[type="ebpf"]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EbpfInboundConfig {
    #[serde(default = "default_ebpf_tag", skip_serializing_if = "String::is_empty")]
    pub tag: String,
    #[serde(default = "default_tproxy_port")]
    pub tproxy_port: u16,
    #[serde(default = "default_tproxy_mark")]
    pub tproxy_mark: u32,
    #[serde(default)]
    pub routing_mark: u32,
    #[serde(default)]
    pub disable_waiting_network: bool,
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
    #[serde(default = "default_dial_mode")]
    pub dial_mode: String,
    #[serde(default, skip_serializing_if = "VpnServerBypassConfig::is_empty")]
    pub vpn_server_bypass: VpnServerBypassConfig,
}

impl Default for EbpfInboundConfig {
    fn default() -> Self {
        Self {
            tag: default_ebpf_tag(),
            tproxy_port: default_tproxy_port(),
            tproxy_mark: default_tproxy_mark(),
            routing_mark: 0,
            disable_waiting_network: false,
            lan_interface: Vec::new(),
            wan_interface: Vec::new(),
            auto_config_kernel_parameter: false,
            nfqueue_enable: default_nfqueue_enable(),
            dial_mode: default_dial_mode(),
            vpn_server_bypass: VpnServerBypassConfig::default(),
        }
    }
}

impl EbpfInboundConfig {
    pub fn effective_tag(&self) -> &str {
        if self.tag.trim().is_empty() {
            "ebpf-in"
        } else {
            &self.tag
        }
    }

    /// Process socket mark; zero retains the historical bypass mark
    /// (`0x1000_0000` on Android to clear netd's low-16-bit rule 31000 mask).
    pub fn effective_so_mark(&self) -> u32 {
        if self.routing_mark == 0 {
            #[cfg(target_os = "android")]
            {
                0x1000_0000
            }
            #[cfg(not(target_os = "android"))]
            {
                0x100
            }
        } else {
            self.routing_mark
        }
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
}
