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

/// Linux kernel eBPF transparent proxy gateway inbound (`ebpf`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct EbpfInboundConfig {
    #[serde(default = "default_ebpf_tag", skip_serializing_if = "String::is_empty")]
    pub tag: String,
    #[serde(flatten)]
    pub global: crate::config::GlobalConfig,
}

impl EbpfInboundConfig {
    pub fn effective_tag(&self) -> &str {
        if self.tag.trim().is_empty() {
            "ebpf-in"
        } else {
            &self.tag
        }
    }
}
