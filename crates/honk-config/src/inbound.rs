//! Server inbound listener configuration (`inbound { ... }` section).

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

/// Supported server inbound protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InboundType {
    /// Combined SOCKS5 + HTTP proxy listener.
    Mixed,
    /// Shadowsocks AEAD TCP/UDP server.
    SS,
    /// Hysteria2 QUIC/HTTP3 server.
    Hysteria2,
    /// VLESS TCP/UDP (optional TLS / REALITY) server.
    VLess,
    /// VMess AEAD (`alterId=0`) TCP/UDP server.
    Vmess,
    /// Trojan TLS TCP/UDP server.
    Trojan,
    /// AnyTLS v2 multiplexed TLS server.
    AnyTls,
    /// TUIC v5 QUIC TCP/UDP server.
    Tuic,
    /// NaiveProxy HTTP/2 CONNECT + Variant 1 padding server.
    Naive,
    /// Snell v4 / v6 TCP server.
    Snell,
    /// ShadowTLS v3 handshake-relay wrapper server.
    ShadowTls,
    /// Cross-platform L3 TUN device inbound.
    Tun,
    /// Linux iptables/nftables REDIRECT transparent TCP inbound.
    Redirect,
    /// Linux TPROXY transparent TCP/UDP inbound.
    TProxy,
    /// Fixed-port direct TCP/UDP forwarder inbound.
    Direct,
    /// Cloudflare Tunnel (`cloudflared`) ingress inbound.
    Cloudflared,
    /// Linux kernel eBPF transparent proxy gateway inbound.
    Ebpf,
}

impl InboundType {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "mixed" | "socks" | "socks5" | "http" => Some(Self::Mixed),
            "ss" | "shadowsocks" => Some(Self::SS),
            "hysteria2" | "hy2" => Some(Self::Hysteria2),
            "vless" => Some(Self::VLess),
            "vmess" => Some(Self::Vmess),
            "trojan" => Some(Self::Trojan),
            "anytls" => Some(Self::AnyTls),
            "tuic" => Some(Self::Tuic),
            "naive" => Some(Self::Naive),
            "snell" => Some(Self::Snell),
            "shadowtls" | "shadow-tls" => Some(Self::ShadowTls),
            "tun" => Some(Self::Tun),
            "redirect" => Some(Self::Redirect),
            "tproxy" => Some(Self::TProxy),
            "direct" => Some(Self::Direct),
            "cloudflared" => Some(Self::Cloudflared),
            "ebpf" => Some(Self::Ebpf),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mixed => "mixed",
            Self::SS => "ss",
            Self::Hysteria2 => "hysteria2",
            Self::VLess => "vless",
            Self::Vmess => "vmess",
            Self::Trojan => "trojan",
            Self::AnyTls => "anytls",
            Self::Tuic => "tuic",
            Self::Naive => "naive",
            Self::Snell => "snell",
            Self::ShadowTls => "shadowtls",
            Self::Tun => "tun",
            Self::Redirect => "redirect",
            Self::TProxy => "tproxy",
            Self::Direct => "direct",
            Self::Cloudflared => "cloudflared",
            Self::Ebpf => "ebpf",
        }
    }
}

/// A named user credential entry for multi-user inbounds (modeled after sing-box `users`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundUser {
    #[serde(alias = "username")]
    pub name: String,
    #[serde(alias = "password", alias = "uuid")]
    pub credential: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
}

impl fmt::Debug for InboundUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboundUser")
            .field("name", &self.name)
            .field("credential", &"<redacted>")
            .field("flow", &self.flow)
            .finish()
    }
}

/// A TUIC v5 user entry carrying both UUID and password (matches sing-box `tuic` `users`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TuicUser {
    #[serde(default)]
    pub name: String,
    pub uuid: String,
    #[serde(default)]
    pub password: String,
}

impl fmt::Debug for TuicUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TuicUser")
            .field("name", &self.name)
            .field("uuid", &"<redacted>")
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Client TLS certificate verification policy (matches sing-box `client_authentication`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClientAuthType {
    #[default]
    No,
    Request,
    RequireAny,
    VerifyIfGiven,
    RequireAndVerify,
}

impl ClientAuthType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::No => "no",
            Self::Request => "request",
            Self::RequireAny => "require-any",
            Self::VerifyIfGiven => "verify-if-given",
            Self::RequireAndVerify => "require-and-verify",
        }
    }
}

/// Server ECH configuration (`tls.ech`).
#[derive(Clone, PartialEq, Eq, Default)]
pub struct InboundEchConfig {
    pub enabled: bool,
    pub key: Vec<String>,
    pub key_path: Option<String>,
}

impl fmt::Debug for InboundEchConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboundEchConfig")
            .field("enabled", &self.enabled)
            .field("key_count", &self.key.len())
            .field("key_path", &self.key_path)
            .finish()
    }
}

/// Server REALITY configuration (`tls.reality`).
#[derive(Clone, PartialEq, Eq, Default)]
pub struct InboundRealityConfig {
    pub enabled: bool,
    pub handshake_server: Option<String>,
    pub handshake_server_port: Option<u16>,
    pub private_key: Option<String>,
    pub short_ids: Vec<String>,
    pub max_time_difference: Option<String>,
}

impl InboundRealityConfig {
    pub fn is_active(&self) -> bool {
        self.enabled || self.private_key.is_some() || self.handshake_server.is_some()
    }

    pub fn dest(&self) -> Option<String> {
        let server = self.handshake_server.as_deref()?;
        let port = self.handshake_server_port.unwrap_or(443);
        Some(if server.contains(':') && !server.starts_with('[') {
            format!("[{server}]:{port}")
        } else {
            format!("{server}:{port}")
        })
    }
}

impl fmt::Debug for InboundRealityConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboundRealityConfig")
            .field("enabled", &self.enabled)
            .field("handshake_server", &self.handshake_server)
            .field("handshake_server_port", &self.handshake_server_port)
            .field(
                "private_key",
                &self.private_key.as_ref().map(|_| "<redacted>"),
            )
            .field("short_ids", &self.short_ids)
            .field("max_time_difference", &self.max_time_difference)
            .finish()
    }
}

/// Unified inbound TLS configuration (matches sing-box `InboundTLSOptions`).
#[derive(Clone, PartialEq, Eq, Default)]
pub struct InboundTlsConfig {
    pub enabled: bool,
    pub server_names: Vec<String>,
    pub alpn: Vec<String>,
    pub min_version: Option<String>,
    pub max_version: Option<String>,
    pub certificate: Vec<String>,
    pub certificate_path: Option<String>,
    pub key: Vec<String>,
    pub key_path: Option<String>,
    pub client_authentication: ClientAuthType,
    pub client_certificate: Vec<String>,
    pub client_certificate_path: Vec<String>,
    pub ech: Option<InboundEchConfig>,
    pub reality: Option<InboundRealityConfig>,
}

impl InboundTlsConfig {
    pub fn has_certificate(&self) -> bool {
        !self.certificate.is_empty() || self.certificate_path.is_some()
    }

    pub fn has_key(&self) -> bool {
        !self.key.is_empty() || self.key_path.is_some()
    }

    pub fn is_reality(&self) -> bool {
        self.reality
            .as_ref()
            .is_some_and(InboundRealityConfig::is_active)
    }

    pub fn is_active(&self) -> bool {
        self.enabled || self.has_certificate() || self.has_key() || self.is_reality()
    }

    pub fn validate(&self, inbound_name: &str, require_cert: bool) -> Result<(), String> {
        if self.has_certificate() != self.has_key() {
            return Err(format!(
                "inbound '{}': tls certificate/certificate_path and key/key_path must both be set or both omitted",
                inbound_name
            ));
        }
        if !self.certificate.is_empty() && self.certificate_path.is_some() {
            return Err(format!(
                "inbound '{}': tls certificate and certificate_path cannot both be set",
                inbound_name
            ));
        }
        if !self.key.is_empty() && self.key_path.is_some() {
            return Err(format!(
                "inbound '{}': tls key and key_path cannot both be set",
                inbound_name
            ));
        }
        if !self.client_certificate.is_empty() && !self.client_certificate_path.is_empty() {
            return Err(format!(
                "inbound '{}': tls client_certificate and client_certificate_path cannot both be set",
                inbound_name
            ));
        }
        if matches!(
            self.client_authentication,
            ClientAuthType::VerifyIfGiven | ClientAuthType::RequireAndVerify
        ) && self.client_certificate.is_empty()
            && self.client_certificate_path.is_empty()
        {
            return Err(format!(
                "inbound '{}': tls client_authentication '{}' requires client_certificate or client_certificate_path",
                inbound_name,
                self.client_authentication.as_str()
            ));
        }
        let min_v =
            parse_tls_version_opt(self.min_version.as_deref(), inbound_name, "min_version")?;
        let max_v =
            parse_tls_version_opt(self.max_version.as_deref(), inbound_name, "max_version")?;
        if let (Some(min_v), Some(max_v)) = (min_v, max_v)
            && min_v > max_v
        {
            return Err(format!(
                "inbound '{}': tls min_version cannot exceed max_version",
                inbound_name
            ));
        }
        if let Some(ech) = &self.ech
            && ech.enabled
            && ech.key.is_empty()
            && ech.key_path.is_none()
        {
            return Err(format!(
                "inbound '{}': tls.ech requires key or key_path when enabled",
                inbound_name
            ));
        }
        if let Some(reality) = &self.reality
            && reality.is_active()
        {
            if reality
                .handshake_server
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
                || reality
                    .private_key
                    .as_deref()
                    .is_none_or(|s| s.trim().is_empty())
            {
                return Err(format!(
                    "inbound '{}': REALITY requires both handshake.server and private_key",
                    inbound_name
                ));
            }
            if self.has_certificate() || self.has_key() {
                return Err(format!(
                    "inbound '{}': cannot combine REALITY with static tls certificate/key",
                    inbound_name
                ));
            }
            if let Some(raw) = &reality.max_time_difference
                && crate::types::parse_duration_ms(raw)
                    .filter(|&v| v > 0)
                    .is_none()
            {
                return Err(format!(
                    "inbound '{}': reality.max_time_difference must be a positive duration",
                    inbound_name
                ));
            }
        }
        if self.enabled && !self.has_certificate() && !self.is_reality() {
            return Err(format!(
                "inbound '{}': tls enabled without certificate or reality",
                inbound_name
            ));
        }
        if require_cert && (!self.has_certificate() || !self.has_key()) {
            return Err(format!(
                "inbound '{}': requires TLS certificate and key",
                inbound_name
            ));
        }
        Ok(())
    }
}

fn parse_tls_version_opt(
    raw: Option<&str>,
    inbound_name: &str,
    field: &str,
) -> Result<Option<u8>, String> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    match raw {
        "1.0" => Ok(Some(0)),
        "1.1" => Ok(Some(1)),
        "1.2" => Ok(Some(2)),
        "1.3" => Ok(Some(3)),
        _ => Err(format!(
            "inbound '{}': unsupported tls {field} '{}'",
            inbound_name, raw
        )),
    }
}

impl fmt::Debug for InboundTlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboundTlsConfig")
            .field("enabled", &self.enabled)
            .field("server_names", &self.server_names)
            .field("alpn", &self.alpn)
            .field("min_version", &self.min_version)
            .field("max_version", &self.max_version)
            .field("certificate_count", &self.certificate.len())
            .field("certificate_path", &self.certificate_path)
            .field("has_inline_key", &(!self.key.is_empty()))
            .field("key_path", &self.key_path)
            .field("client_authentication", &self.client_authentication)
            .field("client_certificate_count", &self.client_certificate.len())
            .field("client_certificate_path", &self.client_certificate_path)
            .field("ech", &self.ech)
            .field("reality", &self.reality)
            .finish()
    }
}

/// Inbound stream multiplex settings (matches sing-box `InboundMultiplexOptions`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InboundMultiplexConfig {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub padding: bool,
}

fn is_false(v: &bool) -> bool {
    !*v
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

/// Unified L3 TUN inbound options (aligned with sing-box `TunInboundOptions`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TunInboundConfig {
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
}

/// Configuration for one server inbound listener in `"inbounds"`.
#[derive(Clone, PartialEq)]
pub struct InboundConfig {
    pub name: String,
    pub kind: InboundType,
    pub listen: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub method: Option<String>,
    pub managed: bool,
    pub uuid: Option<String>,
    pub flow: Option<String>,
    pub udp: bool,
    pub tls: InboundTlsConfig,
    pub transport: Option<crate::node::StreamTransportOptions>,
    pub multiplex: Option<InboundMultiplexConfig>,
    pub version: Option<u8>,
    pub snell_mode: Option<String>,
    pub handshake_dest: Option<String>,
    pub inner_dest: Option<String>,
    /// Multi-user credentials (`users`).
    pub users: Vec<InboundUser>,
    /// Enabled L4 networks (`"tcp"`, `"udp"`), empty = default for the inbound type.
    pub network: Vec<String>,
    /// Destination host/IP override (`direct` inbound).
    pub override_address: Option<String>,
    /// Destination port override (`direct` inbound).
    pub override_port: Option<u16>,
    /// TUN device options (`tun` inbound).
    pub tun: Option<TunInboundConfig>,
    /// Hysteria2 bandwidth caps (Mbps) & client bandwidth policy.
    pub up_mbps: Option<u32>,
    pub down_mbps: Option<u32>,
    pub ignore_client_bandwidth: bool,
    /// Hysteria2 UDP obfuscation (`salamander`).
    pub obfs: Option<Hysteria2ObfsConfig>,
    /// Hysteria2 HTTP/3 masquerade response behavior.
    pub masquerade: Option<Hysteria2MasqueradeConfig>,
    /// ShadowTLS per-SNI handshake targets.
    pub handshake_for_server_name: BTreeMap<String, ShadowTlsHandshakeConfig>,
    /// ShadowTLS strict TLS 1.3 handshake mode.
    pub strict_mode: bool,
    /// ShadowTLS wildcard SNI forwarding mode.
    pub wildcard_sni: WildcardSni,
    /// Snell v5/v6 raw QUIC UDP proxy listener enablement.
    pub quic_proxy: bool,
    /// AnyTLS server padding scheme lines (`padding_scheme`).
    pub padding_scheme: Vec<String>,
    /// TUIC v5 multi-user credentials (`uuid` + `password`).
    pub tuic_users: Vec<TuicUser>,
    /// TUIC congestion control algorithm (`bbr`, `cubic`, `new_reno`).
    pub congestion_control: Option<String>,
    /// TUIC 0-RTT handshake enablement.
    pub zero_rtt_handshake: bool,
    /// TUIC heartbeat interval string (e.g. `"10s"`).
    pub heartbeat: Option<String>,
    /// Cloudflare Tunnel base64 token (`cloudflared` inbound).
    pub tunnel_token: Option<String>,
    /// Linux kernel eBPF gateway options (`ebpf` inbound).
    pub ebpf: Option<Box<crate::config::GlobalConfig>>,
}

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

/// Hysteria2 QUIC UDP obfuscation settings.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hysteria2ObfsConfig {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_packet_size: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_packet_size: Option<u16>,
}

impl Hysteria2ObfsConfig {
    pub const GECKO_DEFAULT_MIN_PACKET_SIZE: u16 = 512;
    pub const GECKO_DEFAULT_MAX_PACKET_SIZE: u16 = 1200;
    pub const GECKO_MAX_ON_WIRE_SIZE: u16 = 2048;

    pub fn gecko_bounds(&self) -> (u16, u16) {
        (
            self.min_packet_size
                .unwrap_or(Self::GECKO_DEFAULT_MIN_PACKET_SIZE),
            self.max_packet_size
                .unwrap_or(Self::GECKO_DEFAULT_MAX_PACKET_SIZE),
        )
    }
}

impl fmt::Debug for Hysteria2ObfsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hysteria2ObfsConfig")
            .field("kind", &self.kind)
            .field("has_password", &self.password.is_some())
            .finish()
    }
}

/// Hysteria2 HTTP/3 masquerade response configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Hysteria2MasqueradeConfig {
    File {
        directory: String,
    },
    Proxy {
        url: String,
        #[serde(default, skip_serializing_if = "is_false")]
        rewrite_host: bool,
    },
    String {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status_code: Option<u16>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        headers: BTreeMap<String, String>,
        content: String,
    },
}

impl<'de> Deserialize<'de> for Hysteria2MasqueradeConfig {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
        enum Helper {
            File {
                directory: String,
            },
            Proxy {
                url: String,
                #[serde(default)]
                rewrite_host: bool,
            },
            String {
                #[serde(default)]
                status_code: Option<u16>,
                #[serde(default)]
                headers: BTreeMap<String, String>,
                content: String,
            },
        }

        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Input {
            Url(String),
            Object(Helper),
        }

        match Input::deserialize(deserializer)? {
            Input::Url(raw) => {
                let parsed = url::Url::parse(raw.trim()).map_err(|e| {
                    serde::de::Error::custom(format!("invalid masquerade URL '{raw}': {e}"))
                })?;
                match parsed.scheme() {
                    "file" => Ok(Self::File {
                        directory: parsed.path().to_owned(),
                    }),
                    "http" | "https" => Ok(Self::Proxy {
                        url: raw.trim().to_owned(),
                        rewrite_host: false,
                    }),
                    other => Err(serde::de::Error::custom(format!(
                        "unsupported masquerade URL scheme '{other}' (expected file/http/https)"
                    ))),
                }
            }
            Input::Object(Helper::File { directory }) => Ok(Self::File { directory }),
            Input::Object(Helper::Proxy { url, rewrite_host }) => {
                Ok(Self::Proxy { url, rewrite_host })
            }
            Input::Object(Helper::String {
                status_code,
                headers,
                content,
            }) => Ok(Self::String {
                status_code,
                headers,
                content,
            }),
        }
    }
}

/// ShadowTLS upstream TLS handshake target (`handshake` / `handshake_for_server_name`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ShadowTlsHandshakeConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_port: Option<u16>,
}

impl ShadowTlsHandshakeConfig {
    /// Formats `server` and `server_port` (default 443) as `host:port`.
    pub fn to_host_port(&self) -> Option<String> {
        let host = self
            .server
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        let port = self.server_port.unwrap_or(443);
        Some(if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        })
    }
}

/// ShadowTLS wildcard SNI matching mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WildcardSni {
    #[default]
    Off,
    Authed,
    All,
}

impl WildcardSni {
    fn is_off(&self) -> bool {
        *self == Self::Off
    }
}

impl Default for InboundConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            kind: InboundType::Mixed,
            listen: String::new(),
            username: None,
            password: None,
            method: None,
            managed: false,
            uuid: None,
            flow: None,
            udp: default_udp(),
            tls: InboundTlsConfig::default(),
            transport: None,
            multiplex: None,
            version: None,
            snell_mode: None,
            handshake_dest: None,
            inner_dest: None,
            users: Vec::new(),
            network: Vec::new(),
            override_address: None,
            override_port: None,
            tun: None,
            up_mbps: None,
            down_mbps: None,
            ignore_client_bandwidth: false,
            obfs: None,
            masquerade: None,
            handshake_for_server_name: BTreeMap::new(),
            strict_mode: false,
            wildcard_sni: WildcardSni::Off,
            quic_proxy: false,
            padding_scheme: Vec::new(),
            tuic_users: Vec::new(),
            congestion_control: None,
            zero_rtt_handshake: false,
            heartbeat: None,
            tunnel_token: None,
            ebpf: None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct WireInboundRealityHandshake {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    server_port: Option<u16>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct WireInboundReality {
    #[serde(default)]
    enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    handshake: Option<WireInboundRealityHandshake>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    private_key: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_strings"
    )]
    short_id: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_time_difference: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct WireInboundEch {
    #[serde(default)]
    enabled: bool,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_strings"
    )]
    key: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key_path: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct WireInboundTls {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    enabled: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_strings"
    )]
    server_name: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_strings"
    )]
    alpn: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    min_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_version: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_strings"
    )]
    certificate: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    certificate_path: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_strings"
    )]
    key: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    client_authentication: Option<ClientAuthType>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_strings"
    )]
    client_certificate: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_strings"
    )]
    client_certificate_path: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ech: Option<WireInboundEch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reality: Option<WireInboundReality>,
}

fn deser_listable_strings<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    let val = Option::<serde_json::Value>::deserialize(d)?;
    match val {
        None | Some(serde_json::Value::Null) => Ok(Vec::new()),
        Some(serde_json::Value::String(s)) => Ok(vec![s]),
        Some(serde_json::Value::Array(items)) => items
            .into_iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| serde::de::Error::custom("string list items must be strings"))
            })
            .collect(),
        _ => Err(serde::de::Error::custom("expected string or array")),
    }
}

macro_rules! define_inbound_wire {
    (
        struct $name:ident {
            $(
                $(#[$field_meta:meta])*
                $field:ident : $ty:ty
            ),* $(,)?
        }
    ) => {
        #[derive(Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        struct $name {
            tag: String,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            listen: Option<String>,
            #[serde(default, skip_serializing)]
            listen_port: Option<u16>,
            $(
                $(#[$field_meta])*
                $field: $ty,
            )*
        }
    };
}

define_inbound_wire! {
    struct MixedInboundWire {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        users: Vec<InboundUser>,
        #[serde(default = "default_udp", skip_serializing_if = "is_true")]
        udp: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tls: Option<WireInboundTls>,
    }
}

define_inbound_wire! {
    struct SsInboundWire {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        method: Option<String>,
        #[serde(default, skip_serializing_if = "is_false")]
        managed: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        users: Vec<InboundUser>,
        #[serde(default = "default_udp", skip_serializing_if = "is_true")]
        udp: bool,
        /// `sing-box` `network` (`tcp`/`udp`, string or list); empty = both.
        #[serde(
            default,
            skip_serializing_if = "Vec::is_empty",
            deserialize_with = "deser_listable_strings"
        )]
        network: Vec<String>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "crate::node::wire::deser_transport_wire_opt",
            serialize_with = "crate::node::wire::ser_transport_wire_opt"
        )]
        transport: Option<crate::node::StreamTransportOptions>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        multiplex: Option<InboundMultiplexConfig>,
    }
}

define_inbound_wire! {
    struct Hysteria2InboundWire {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        users: Vec<InboundUser>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tls: Option<WireInboundTls>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        up_mbps: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        down_mbps: Option<u32>,
        #[serde(default, skip_serializing_if = "is_false")]
        ignore_client_bandwidth: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        obfs: Option<Hysteria2ObfsConfig>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        masquerade: Option<Hysteria2MasqueradeConfig>,
    }
}

define_inbound_wire! {
    struct VlessInboundWire {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        uuid: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        flow: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        users: Vec<InboundUser>,
        #[serde(default = "default_udp", skip_serializing_if = "is_true")]
        udp: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tls: Option<WireInboundTls>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "crate::node::wire::deser_transport_wire_opt",
            serialize_with = "crate::node::wire::ser_transport_wire_opt"
        )]
        transport: Option<crate::node::StreamTransportOptions>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        multiplex: Option<InboundMultiplexConfig>,
    }
}

define_inbound_wire! {
    struct VmessInboundWire {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        uuid: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        users: Vec<InboundUser>,
        #[serde(default = "default_udp", skip_serializing_if = "is_true")]
        udp: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tls: Option<WireInboundTls>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "crate::node::wire::deser_transport_wire_opt",
            serialize_with = "crate::node::wire::ser_transport_wire_opt"
        )]
        transport: Option<crate::node::StreamTransportOptions>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        multiplex: Option<InboundMultiplexConfig>,
    }
}

define_inbound_wire! {
    struct TrojanInboundWire {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        users: Vec<InboundUser>,
        #[serde(default = "default_udp", skip_serializing_if = "is_true")]
        udp: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tls: Option<WireInboundTls>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "crate::node::wire::deser_transport_wire_opt",
            serialize_with = "crate::node::wire::ser_transport_wire_opt"
        )]
        transport: Option<crate::node::StreamTransportOptions>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        multiplex: Option<InboundMultiplexConfig>,
    }
}

define_inbound_wire! {
    struct AnyTlsInboundWire {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        users: Vec<InboundUser>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        padding_scheme: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tls: Option<WireInboundTls>,
    }
}

define_inbound_wire! {
    struct TuicInboundWire {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        uuid: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        users: Vec<TuicUser>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        congestion_control: Option<String>,
        #[serde(default, skip_serializing_if = "is_false")]
        zero_rtt_handshake: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        heartbeat: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tls: Option<WireInboundTls>,
    }
}

define_inbound_wire! {
    struct NaiveInboundWire {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        users: Vec<InboundUser>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tls: Option<WireInboundTls>,
    }
}

define_inbound_wire! {
    struct SnellInboundWire {
        #[serde(default, alias = "psk", skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        users: Vec<InboundUser>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        version: Option<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        snell_mode: Option<String>,
        #[serde(default = "default_udp", skip_serializing_if = "is_true")]
        udp: bool,
        #[serde(default, skip_serializing_if = "is_false")]
        quic_proxy: bool,
    }
}

define_inbound_wire! {
    struct ShadowTlsInboundWire {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        users: Vec<InboundUser>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        handshake: Option<ShadowTlsHandshakeConfig>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        handshake_dest: Option<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        handshake_for_server_name: BTreeMap<String, ShadowTlsHandshakeConfig>,
        #[serde(default, skip_serializing_if = "is_false")]
        strict_mode: bool,
        #[serde(default, skip_serializing_if = "WildcardSni::is_off")]
        wildcard_sni: WildcardSni,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        inner_dest: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        version: Option<u8>,
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TunInboundWire {
    tag: String,
    #[serde(flatten)]
    tun: TunInboundConfig,
    #[serde(default, skip_serializing, deserialize_with = "deser_listable_strings")]
    inet4_address: Vec<String>,
    #[serde(default, skip_serializing, deserialize_with = "deser_listable_strings")]
    inet6_address: Vec<String>,
    #[serde(default, skip_serializing, deserialize_with = "deser_listable_strings")]
    inet4_route_address: Vec<String>,
    #[serde(default, skip_serializing, deserialize_with = "deser_listable_strings")]
    inet6_route_address: Vec<String>,
    #[serde(default, skip_serializing, deserialize_with = "deser_listable_strings")]
    inet4_route_exclude_address: Vec<String>,
    #[serde(default, skip_serializing, deserialize_with = "deser_listable_strings")]
    inet6_route_exclude_address: Vec<String>,
}

define_inbound_wire! {
    struct RedirectInboundWire {}
}

define_inbound_wire! {
    struct TProxyInboundWire {
        #[serde(
            default,
            skip_serializing_if = "Vec::is_empty",
            deserialize_with = "deser_listable_strings"
        )]
        network: Vec<String>,
    }
}

define_inbound_wire! {
    struct DirectInboundWire {
        #[serde(
            default,
            skip_serializing_if = "Vec::is_empty",
            deserialize_with = "deser_listable_strings"
        )]
        network: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        override_address: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        override_port: Option<u16>,
    }
}

define_inbound_wire! {
    struct CloudflaredInboundWire {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tunnel_token: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        override_address: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        override_port: Option<u16>,
    }
}

#[derive(Serialize, Deserialize)]
struct EbpfInboundWire {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    tag: String,
    #[serde(flatten)]
    global: Box<crate::config::GlobalConfig>,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type")]
enum InboundWire {
    #[serde(rename = "mixed", alias = "socks", alias = "socks5", alias = "http")]
    Mixed(MixedInboundWire),
    #[serde(rename = "ss", alias = "shadowsocks")]
    Ss(SsInboundWire),
    #[serde(rename = "hysteria2", alias = "hy2")]
    Hysteria2(Hysteria2InboundWire),
    #[serde(rename = "vless")]
    Vless(VlessInboundWire),
    #[serde(rename = "vmess")]
    Vmess(VmessInboundWire),
    #[serde(rename = "trojan")]
    Trojan(TrojanInboundWire),
    #[serde(rename = "anytls")]
    AnyTls(AnyTlsInboundWire),
    #[serde(rename = "tuic")]
    Tuic(TuicInboundWire),
    #[serde(rename = "naive")]
    Naive(NaiveInboundWire),
    #[serde(rename = "snell")]
    Snell(SnellInboundWire),
    #[serde(rename = "shadowtls", alias = "shadow-tls")]
    ShadowTls(ShadowTlsInboundWire),
    #[serde(rename = "tun")]
    Tun(Box<TunInboundWire>),
    #[serde(rename = "redirect")]
    Redirect(RedirectInboundWire),
    #[serde(rename = "tproxy")]
    TProxy(TProxyInboundWire),
    #[serde(rename = "direct")]
    Direct(DirectInboundWire),
    #[serde(rename = "cloudflared")]
    Cloudflared(CloudflaredInboundWire),
    #[serde(rename = "ebpf")]
    Ebpf(EbpfInboundWire),
}

fn is_true(v: &bool) -> bool {
    *v
}

fn resolve_listen<E: serde::de::Error>(
    listen: Option<String>,
    listen_port: Option<u16>,
) -> Result<String, E> {
    match (listen, listen_port) {
        (Some(addr), Some(port)) if addr.parse::<SocketAddr>().is_err() => {
            if addr.contains(':') && !addr.starts_with('[') {
                Ok(format!("[{addr}]:{port}"))
            } else {
                Ok(format!("{addr}:{port}"))
            }
        }
        (Some(addr), _) => Ok(addr),
        (None, Some(port)) => Ok(format!("0.0.0.0:{port}")),
        (None, None) => Err(E::missing_field("listen")),
    }
}

fn unpack_inbound_tls(tls: Option<WireInboundTls>) -> InboundTlsConfig {
    let Some(tls) = tls else {
        return InboundTlsConfig::default();
    };
    if tls.enabled == Some(false) {
        return InboundTlsConfig::default();
    }
    let reality = tls.reality.map(|r| InboundRealityConfig {
        enabled: r.enabled,
        handshake_server: r.handshake.as_ref().and_then(|h| h.server.clone()),
        handshake_server_port: r.handshake.and_then(|h| h.server_port),
        private_key: r.private_key,
        short_ids: r.short_id,
        max_time_difference: r.max_time_difference,
    });
    let ech = tls.ech.map(|e| InboundEchConfig {
        enabled: e.enabled,
        key: e.key,
        key_path: e.key_path,
    });
    let mut out = InboundTlsConfig {
        enabled: tls.enabled.unwrap_or(false),
        server_names: tls.server_name,
        alpn: tls.alpn,
        min_version: tls.min_version,
        max_version: tls.max_version,
        certificate: tls.certificate,
        certificate_path: tls.certificate_path,
        key: tls.key,
        key_path: tls.key_path,
        client_authentication: tls.client_authentication.unwrap_or_default(),
        client_certificate: tls.client_certificate,
        client_certificate_path: tls.client_certificate_path,
        ech,
        reality,
    };
    if out.has_certificate() || out.has_key() || out.is_reality() {
        out.enabled = true;
    }
    out
}

fn pack_inbound_tls(tls: &InboundTlsConfig) -> Option<WireInboundTls> {
    let active = tls.is_active()
        || !tls.server_names.is_empty()
        || !tls.alpn.is_empty()
        || tls.min_version.is_some()
        || tls.max_version.is_some()
        || tls.client_authentication != ClientAuthType::No
        || !tls.client_certificate.is_empty()
        || !tls.client_certificate_path.is_empty()
        || tls.ech.is_some()
        || tls.reality.is_some();
    active.then(|| WireInboundTls {
        enabled: Some(tls.is_active()),
        server_name: tls.server_names.clone(),
        alpn: tls.alpn.clone(),
        min_version: tls.min_version.clone(),
        max_version: tls.max_version.clone(),
        certificate: tls.certificate.clone(),
        certificate_path: tls.certificate_path.clone(),
        key: tls.key.clone(),
        key_path: tls.key_path.clone(),
        client_authentication: (tls.client_authentication != ClientAuthType::No)
            .then_some(tls.client_authentication),
        client_certificate: tls.client_certificate.clone(),
        client_certificate_path: tls.client_certificate_path.clone(),
        ech: tls.ech.as_ref().map(|e| WireInboundEch {
            enabled: e.enabled,
            key: e.key.clone(),
            key_path: e.key_path.clone(),
        }),
        reality: tls.reality.as_ref().map(|r| WireInboundReality {
            enabled: r.enabled,
            handshake: r
                .handshake_server
                .as_ref()
                .map(|server| WireInboundRealityHandshake {
                    server: Some(server.clone()),
                    server_port: r.handshake_server_port,
                }),
            private_key: r.private_key.clone(),
            short_id: r.short_ids.clone(),
            max_time_difference: r.max_time_difference.clone(),
        }),
    })
}

impl Serialize for InboundConfig {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let tls = pack_inbound_tls(&self.tls);
        let wire = match self.kind {
            InboundType::Mixed => InboundWire::Mixed(MixedInboundWire {
                tag: self.name.clone(),
                listen: Some(self.listen.clone()),
                listen_port: None,
                username: self.username.clone(),
                password: self.password.clone(),
                users: self.users.clone(),
                udp: self.udp,
                tls,
            }),
            InboundType::SS => InboundWire::Ss(SsInboundWire {
                tag: self.name.clone(),
                listen: Some(self.listen.clone()),
                listen_port: None,
                method: self.method.clone(),
                managed: self.managed,
                password: self.password.clone(),
                users: self.users.clone(),
                udp: self.udp,
                network: Vec::new(),
                transport: self.transport.clone(),
                multiplex: self.multiplex.clone(),
            }),
            InboundType::Hysteria2 => InboundWire::Hysteria2(Hysteria2InboundWire {
                tag: self.name.clone(),
                listen: Some(self.listen.clone()),
                listen_port: None,
                password: self.password.clone(),
                users: self.users.clone(),
                tls,
                up_mbps: self.up_mbps,
                down_mbps: self.down_mbps,
                ignore_client_bandwidth: self.ignore_client_bandwidth,
                obfs: self.obfs.clone(),
                masquerade: self.masquerade.clone(),
            }),
            InboundType::VLess => InboundWire::Vless(VlessInboundWire {
                tag: self.name.clone(),
                listen: Some(self.listen.clone()),
                listen_port: None,
                uuid: self.uuid.clone(),
                flow: self.flow.clone(),
                users: self.users.clone(),
                udp: self.udp,
                tls,
                transport: self.transport.clone(),
                multiplex: self.multiplex.clone(),
            }),
            InboundType::Trojan => InboundWire::Trojan(TrojanInboundWire {
                tag: self.name.clone(),
                listen: Some(self.listen.clone()),
                listen_port: None,
                password: self.password.clone(),
                users: self.users.clone(),
                udp: self.udp,
                tls,
                transport: self.transport.clone(),
                multiplex: self.multiplex.clone(),
            }),
            InboundType::Vmess => InboundWire::Vmess(VmessInboundWire {
                tag: self.name.clone(),
                listen: Some(self.listen.clone()),
                listen_port: None,
                uuid: self.uuid.clone(),
                users: self.users.clone(),
                udp: self.udp,
                tls,
                transport: self.transport.clone(),
                multiplex: self.multiplex.clone(),
            }),
            InboundType::AnyTls => InboundWire::AnyTls(AnyTlsInboundWire {
                tag: self.name.clone(),
                listen: Some(self.listen.clone()),
                listen_port: None,
                password: self.password.clone(),
                users: self.users.clone(),
                padding_scheme: self.padding_scheme.clone(),
                tls,
            }),
            InboundType::Tuic => InboundWire::Tuic(TuicInboundWire {
                tag: self.name.clone(),
                listen: Some(self.listen.clone()),
                listen_port: None,
                uuid: self.uuid.clone(),
                password: self.password.clone(),
                users: self.tuic_users.clone(),
                congestion_control: self.congestion_control.clone(),
                zero_rtt_handshake: self.zero_rtt_handshake,
                heartbeat: self.heartbeat.clone(),
                tls,
            }),
            InboundType::Naive => InboundWire::Naive(NaiveInboundWire {
                tag: self.name.clone(),
                listen: Some(self.listen.clone()),
                listen_port: None,
                users: self.users.clone(),
                tls,
            }),
            InboundType::Snell => InboundWire::Snell(SnellInboundWire {
                tag: self.name.clone(),
                listen: Some(self.listen.clone()),
                listen_port: None,
                password: self.password.clone(),
                users: self.users.clone(),
                version: self.version,
                snell_mode: self.snell_mode.clone(),
                udp: self.udp,
                quic_proxy: self.quic_proxy,
            }),
            InboundType::ShadowTls => InboundWire::ShadowTls(ShadowTlsInboundWire {
                tag: self.name.clone(),
                listen: Some(self.listen.clone()),
                listen_port: None,
                password: self.password.clone(),
                users: self.users.clone(),
                handshake: None,
                handshake_dest: self.handshake_dest.clone(),
                handshake_for_server_name: self.handshake_for_server_name.clone(),
                strict_mode: self.strict_mode,
                wildcard_sni: self.wildcard_sni,
                inner_dest: self.inner_dest.clone(),
                version: self.version,
            }),
            InboundType::Tun => InboundWire::Tun(Box::new(TunInboundWire {
                tag: self.name.clone(),
                tun: self.tun.clone().unwrap_or_default(),
                inet4_address: Vec::new(),
                inet6_address: Vec::new(),
                inet4_route_address: Vec::new(),
                inet6_route_address: Vec::new(),
                inet4_route_exclude_address: Vec::new(),
                inet6_route_exclude_address: Vec::new(),
            })),
            InboundType::Redirect => InboundWire::Redirect(RedirectInboundWire {
                tag: self.name.clone(),
                listen: Some(self.listen.clone()),
                listen_port: None,
            }),
            InboundType::TProxy => InboundWire::TProxy(TProxyInboundWire {
                tag: self.name.clone(),
                listen: Some(self.listen.clone()),
                listen_port: None,
                network: self.network.clone(),
            }),
            InboundType::Direct => InboundWire::Direct(DirectInboundWire {
                tag: self.name.clone(),
                listen: Some(self.listen.clone()),
                listen_port: None,
                network: self.network.clone(),
                override_address: self.override_address.clone(),
                override_port: self.override_port,
            }),
            InboundType::Cloudflared => InboundWire::Cloudflared(CloudflaredInboundWire {
                tag: self.name.clone(),
                listen: (!self.listen.is_empty()).then(|| self.listen.clone()),
                listen_port: None,
                tunnel_token: self.tunnel_token.clone(),
                override_address: self.override_address.clone(),
                override_port: self.override_port,
            }),
            InboundType::Ebpf => InboundWire::Ebpf(EbpfInboundWire {
                tag: self.name.clone(),
                global: self.ebpf.clone().unwrap_or_default(),
            }),
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for InboundConfig {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut cfg = Self::default();
        let tls = match InboundWire::deserialize(deserializer)? {
            InboundWire::Mixed(w) => {
                cfg.name = w.tag;
                cfg.kind = InboundType::Mixed;
                cfg.listen = resolve_listen(w.listen, w.listen_port)?;
                cfg.username = w.username;
                cfg.password = w.password;
                cfg.users = w.users;
                cfg.udp = w.udp;
                w.tls
            }
            InboundWire::Ss(w) => {
                cfg.name = w.tag;
                cfg.kind = InboundType::SS;
                cfg.listen = resolve_listen(w.listen, w.listen_port)?;
                cfg.method = w.method;
                cfg.managed = w.managed;
                cfg.password = w.password;
                cfg.users = w.users;
                cfg.udp = w.udp
                    && (w.network.is_empty()
                        || w.network
                            .iter()
                            .any(|n| n.trim().eq_ignore_ascii_case("udp")));
                cfg.transport = w.transport;
                cfg.multiplex = w.multiplex;
                None
            }
            InboundWire::Hysteria2(w) => {
                cfg.name = w.tag;
                cfg.kind = InboundType::Hysteria2;
                cfg.listen = resolve_listen(w.listen, w.listen_port)?;
                cfg.password = w.password;
                cfg.users = w.users;
                cfg.up_mbps = w.up_mbps;
                cfg.down_mbps = w.down_mbps;
                cfg.ignore_client_bandwidth = w.ignore_client_bandwidth;
                cfg.obfs = w.obfs;
                cfg.masquerade = w.masquerade;
                w.tls
            }
            InboundWire::Vless(w) => {
                cfg.name = w.tag;
                cfg.kind = InboundType::VLess;
                cfg.listen = resolve_listen(w.listen, w.listen_port)?;
                cfg.uuid = w.uuid;
                cfg.flow = w.flow;
                cfg.users = w.users;
                cfg.udp = w.udp;
                cfg.transport = w.transport;
                cfg.multiplex = w.multiplex;
                w.tls
            }
            InboundWire::Trojan(w) => {
                cfg.name = w.tag;
                cfg.kind = InboundType::Trojan;
                cfg.listen = resolve_listen(w.listen, w.listen_port)?;
                cfg.password = w.password;
                cfg.users = w.users;
                cfg.udp = w.udp;
                cfg.transport = w.transport;
                cfg.multiplex = w.multiplex;
                w.tls
            }
            InboundWire::Vmess(w) => {
                cfg.name = w.tag;
                cfg.kind = InboundType::Vmess;
                cfg.listen = resolve_listen(w.listen, w.listen_port)?;
                cfg.uuid = w.uuid;
                cfg.users = w.users;
                cfg.udp = w.udp;
                cfg.transport = w.transport;
                cfg.multiplex = w.multiplex;
                w.tls
            }
            InboundWire::AnyTls(w) => {
                cfg.name = w.tag;
                cfg.kind = InboundType::AnyTls;
                cfg.listen = resolve_listen(w.listen, w.listen_port)?;
                cfg.password = w.password;
                cfg.users = w.users;
                cfg.padding_scheme = w.padding_scheme;
                w.tls
            }
            InboundWire::Tuic(w) => {
                cfg.name = w.tag;
                cfg.kind = InboundType::Tuic;
                cfg.listen = resolve_listen(w.listen, w.listen_port)?;
                cfg.uuid = w.uuid;
                cfg.password = w.password;
                cfg.tuic_users = w.users;
                cfg.congestion_control = w.congestion_control;
                cfg.zero_rtt_handshake = w.zero_rtt_handshake;
                cfg.heartbeat = w.heartbeat;
                w.tls
            }
            InboundWire::Naive(w) => {
                cfg.name = w.tag;
                cfg.kind = InboundType::Naive;
                cfg.listen = resolve_listen(w.listen, w.listen_port)?;
                cfg.users = w.users;
                w.tls
            }
            InboundWire::Snell(w) => {
                cfg.name = w.tag;
                cfg.kind = InboundType::Snell;
                cfg.listen = resolve_listen(w.listen, w.listen_port)?;
                cfg.password = w.password;
                cfg.users = w.users;
                cfg.version = w.version;
                cfg.snell_mode = w.snell_mode;
                cfg.udp = w.udp;
                cfg.quic_proxy = w.quic_proxy;
                None
            }
            InboundWire::ShadowTls(w) => {
                cfg.name = w.tag;
                cfg.kind = InboundType::ShadowTls;
                cfg.listen = resolve_listen(w.listen, w.listen_port)?;
                cfg.password = w.password;
                cfg.users = w.users;
                cfg.handshake_dest = w
                    .handshake_dest
                    .or_else(|| w.handshake.and_then(|h| h.to_host_port()));
                cfg.handshake_for_server_name = w.handshake_for_server_name;
                cfg.strict_mode = w.strict_mode;
                cfg.wildcard_sni = w.wildcard_sni;
                cfg.inner_dest = w.inner_dest;
                cfg.version = w.version;
                None
            }
            InboundWire::Tun(mut w) => {
                cfg.name = w.tag;
                cfg.kind = InboundType::Tun;
                if w.tun.address.is_empty() {
                    w.tun.address.extend(w.inet4_address);
                    w.tun.address.extend(w.inet6_address);
                }
                if w.tun.route_address.is_empty() {
                    w.tun.route_address.extend(w.inet4_route_address);
                    w.tun.route_address.extend(w.inet6_route_address);
                }
                if w.tun.route_exclude_address.is_empty() {
                    w.tun
                        .route_exclude_address
                        .extend(w.inet4_route_exclude_address);
                    w.tun
                        .route_exclude_address
                        .extend(w.inet6_route_exclude_address);
                }
                cfg.tun = Some(w.tun);
                None
            }
            InboundWire::Redirect(w) => {
                cfg.name = w.tag;
                cfg.kind = InboundType::Redirect;
                cfg.listen = resolve_listen(w.listen, w.listen_port)?;
                None
            }
            InboundWire::TProxy(w) => {
                cfg.name = w.tag;
                cfg.kind = InboundType::TProxy;
                cfg.listen = resolve_listen(w.listen, w.listen_port)?;
                cfg.network = w.network;
                None
            }
            InboundWire::Direct(w) => {
                cfg.name = w.tag;
                cfg.kind = InboundType::Direct;
                cfg.listen = resolve_listen(w.listen, w.listen_port)?;
                cfg.network = w.network;
                cfg.override_address = w.override_address;
                cfg.override_port = w.override_port;
                None
            }
            InboundWire::Cloudflared(w) => {
                cfg.name = w.tag;
                cfg.kind = InboundType::Cloudflared;
                cfg.listen = resolve_listen(w.listen, w.listen_port)?;
                cfg.tunnel_token = w.tunnel_token;
                cfg.override_address = w.override_address;
                cfg.override_port = w.override_port;
                None
            }
            InboundWire::Ebpf(w) => {
                cfg.name = if w.tag.trim().is_empty() {
                    "ebpf-in".to_owned()
                } else {
                    w.tag
                };
                cfg.kind = InboundType::Ebpf;
                cfg.ebpf = Some(w.global);
                None
            }
        };
        cfg.tls = unpack_inbound_tls(tls);
        Ok(cfg)
    }
}

fn default_udp() -> bool {
    true
}

impl fmt::Debug for InboundConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboundConfig")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("listen", &self.listen)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("method", &self.method)
            .field("uuid", &self.uuid.as_ref().map(|_| "<redacted>"))
            .field("flow", &self.flow)
            .field("udp", &self.udp)
            .field("tls", &self.tls)
            .field("transport", &self.transport)
            .field("multiplex", &self.multiplex)
            .field("version", &self.version)
            .field("snell_mode", &self.snell_mode)
            .field("handshake_dest", &self.handshake_dest)
            .field("inner_dest", &self.inner_dest)
            .field("users", &self.users)
            .field("network", &self.network)
            .field("override_address", &self.override_address)
            .field("override_port", &self.override_port)
            .field("tun", &self.tun)
            .field("up_mbps", &self.up_mbps)
            .field("down_mbps", &self.down_mbps)
            .field("ignore_client_bandwidth", &self.ignore_client_bandwidth)
            .field("obfs", &self.obfs)
            .field("masquerade", &self.masquerade)
            .field("handshake_for_server_name", &self.handshake_for_server_name)
            .field("strict_mode", &self.strict_mode)
            .field("wildcard_sni", &self.wildcard_sni)
            .field("quic_proxy", &self.quic_proxy)
            .field("ebpf", &self.ebpf)
            .finish()
    }
}

impl InboundConfig {
    /// Construct a native `ebpf` inbound carrying gateway [`crate::config::GlobalConfig`].
    pub fn from_ebpf(tag: String, global: crate::config::GlobalConfig) -> Self {
        let name = if tag.trim().is_empty() {
            "ebpf-in".to_owned()
        } else {
            tag
        };
        Self {
            name,
            kind: InboundType::Ebpf,
            ebpf: Some(Box::new(global)),
            ..Self::default()
        }
    }

    pub fn listen_addr(&self) -> Result<SocketAddr, String> {
        self.listen
            .trim()
            .parse::<SocketAddr>()
            .map_err(|_| format!("invalid listen address '{}'", self.listen))
    }

    pub fn allows_tcp(&self) -> bool {
        self.network.is_empty() || self.network.iter().any(|n| n.eq_ignore_ascii_case("tcp"))
    }

    pub fn allows_udp(&self) -> bool {
        self.network.is_empty() || self.network.iter().any(|n| n.eq_ignore_ascii_case("udp"))
    }

    /// Returns the effective user list: `self.users` if non-empty, otherwise a
    /// single synthetic user derived from `uuid` / `password` / `username`.
    pub fn effective_users(&self) -> Vec<InboundUser> {
        if !self.users.is_empty() {
            return self.users.clone();
        }
        let cred = match self.kind {
            InboundType::VLess | InboundType::Vmess => self.uuid.as_deref(),
            _ => self.password.as_deref(),
        };
        if let Some(c) = cred.map(str::trim).filter(|s| !s.is_empty()) {
            vec![InboundUser {
                name: self
                    .username
                    .clone()
                    .unwrap_or_else(|| "default".to_owned()),
                credential: c.to_owned(),
                flow: self.flow.clone(),
            }]
        } else {
            Vec::new()
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("inbound name must not be empty".to_owned());
        }
        if !matches!(self.kind, InboundType::Tun | InboundType::Ebpf) {
            self.listen_addr()?;
        }

        if let Some(transport) = &self.transport {
            if !matches!(
                self.kind,
                InboundType::VLess | InboundType::Vmess | InboundType::Trojan | InboundType::SS
            ) {
                return Err(format!(
                    "inbound '{}': transport is only supported on vless/trojan/ss",
                    self.name
                ));
            }
            transport
                .validate()
                .map_err(|(_, msg)| format!("inbound '{}': {msg}", self.name))?;
        }
        if self.multiplex.is_some()
            && !matches!(
                self.kind,
                InboundType::VLess | InboundType::Trojan | InboundType::SS
            )
        {
            return Err(format!(
                "inbound '{}': multiplex is only supported on vless/trojan/ss",
                self.name
            ));
        }

        self.tls.validate(
            &self.name,
            self.kind == InboundType::Hysteria2
                || (self.kind == InboundType::Trojan && self.transport.is_none()),
        )?;

        match self.kind {
            InboundType::Mixed => Ok(()),
            InboundType::SS => {
                let method = self
                    .method
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| format!("inbound '{}': ss requires method", self.name))?;
                match method.to_ascii_lowercase().as_str() {
                    "aes-128-gcm"
                    | "aes-256-gcm"
                    | "chacha20-ietf-poly1305"
                    | "chacha20-poly1305"
                    | "2022-blake3-aes-128-gcm"
                    | "2022-blake3-aes-256-gcm"
                    | "2022-blake3-chacha20-poly1305" => {}
                    _ => {
                        return Err(format!(
                            "inbound '{}': unsupported ss method '{}'",
                            self.name, method
                        ));
                    }
                }
                if !self.managed
                    && self.password.as_deref().is_none_or(|p| p.trim().is_empty())
                    && self.users.is_empty()
                {
                    return Err(format!(
                        "inbound '{}': ss requires password or users",
                        self.name
                    ));
                }
                Ok(())
            }
            InboundType::Hysteria2 => {
                if self.effective_users().is_empty() {
                    return Err(format!(
                        "inbound '{}': hysteria2 requires password or users",
                        self.name
                    ));
                }
                if let Some(obfs) = &self.obfs {
                    let is_salamander = obfs.kind.eq_ignore_ascii_case("salamander");
                    let is_gecko = obfs.kind.eq_ignore_ascii_case("gecko");
                    if !is_salamander && !is_gecko {
                        return Err(format!(
                            "inbound '{}': hysteria2 obfs.type '{}' is unsupported (expected salamander or gecko)",
                            self.name, obfs.kind
                        ));
                    }
                    if obfs
                        .password
                        .as_deref()
                        .map(str::len)
                        .is_none_or(|len| len < 4)
                    {
                        return Err(format!(
                            "inbound '{}': hysteria2 obfs password must be at least 4 bytes",
                            self.name
                        ));
                    }
                    if is_salamander
                        && (obfs.min_packet_size.is_some() || obfs.max_packet_size.is_some())
                    {
                        return Err(format!(
                            "inbound '{}': hysteria2 salamander does not accept packet size bounds",
                            self.name
                        ));
                    }
                    if is_gecko {
                        let (min_sz, max_sz) = obfs.gecko_bounds();
                        if min_sz == 0
                            || min_sz > max_sz
                            || max_sz > Hysteria2ObfsConfig::GECKO_MAX_ON_WIRE_SIZE
                        {
                            return Err(format!(
                                "inbound '{}': hysteria2 gecko packet size range {}..={} is invalid",
                                self.name, min_sz, max_sz
                            ));
                        }
                    }
                }
                match &self.masquerade {
                    Some(Hysteria2MasqueradeConfig::File { directory }) => {
                        if directory.trim().is_empty() {
                            return Err(format!(
                                "inbound '{}': hysteria2 masquerade file directory must not be empty",
                                self.name
                            ));
                        }
                    }
                    Some(Hysteria2MasqueradeConfig::Proxy { url, .. }) => {
                        let parsed = url::Url::parse(url.trim()).map_err(|e| {
                            format!(
                                "inbound '{}': invalid hysteria2 masquerade proxy url '{}': {e}",
                                self.name, url
                            )
                        })?;
                        if !matches!(parsed.scheme(), "http" | "https")
                            || parsed.host_str().is_none()
                        {
                            return Err(format!(
                                "inbound '{}': hysteria2 masquerade proxy url must be http(s) with host",
                                self.name
                            ));
                        }
                    }
                    Some(Hysteria2MasqueradeConfig::String {
                        status_code: Some(code),
                        ..
                    }) if !(100..=599).contains(code) => {
                        return Err(format!(
                            "inbound '{}': invalid hysteria2 masquerade status_code {code}",
                            self.name
                        ));
                    }
                    _ => {}
                }
                Ok(())
            }
            InboundType::VLess => {
                let users = self.effective_users();
                if users.is_empty() {
                    return Err(format!(
                        "inbound '{}': vless requires uuid or users",
                        self.name
                    ));
                }
                for u in &users {
                    if !is_valid_uuid_str(&u.credential) {
                        return Err(format!(
                            "inbound '{}': invalid vless uuid for user '{}'",
                            self.name, u.name
                        ));
                    }
                    if let Some(flow) = u.flow.as_deref().map(str::trim).filter(|s| !s.is_empty())
                        && flow != "xtls-rprx-vision"
                    {
                        return Err(format!(
                            "inbound '{}': unsupported vless flow '{}'",
                            self.name, flow
                        ));
                    }
                }
                Ok(())
            }
            InboundType::Trojan => {
                if self.effective_users().is_empty() {
                    return Err(format!(
                        "inbound '{}': trojan requires password or users",
                        self.name
                    ));
                }
                Ok(())
            }
            InboundType::Vmess => {
                if self.effective_users().is_empty() {
                    return Err(format!(
                        "inbound '{}': vmess requires uuid or users",
                        self.name
                    ));
                }
                Ok(())
            }
            InboundType::AnyTls => {
                if self.effective_users().is_empty() {
                    return Err(format!(
                        "inbound '{}': anytls requires password or users",
                        self.name
                    ));
                }
                Ok(())
            }
            InboundType::Tuic => {
                let has_single = self.uuid.as_deref().is_some_and(|u| !u.trim().is_empty());
                if !has_single && self.tuic_users.is_empty() {
                    return Err(format!(
                        "inbound '{}': tuic requires uuid or users",
                        self.name
                    ));
                }
                Ok(())
            }
            InboundType::Naive => {
                if self.effective_users().is_empty() {
                    return Err(format!("inbound '{}': naive requires users", self.name));
                }
                Ok(())
            }
            InboundType::Snell => {
                if self.password.as_deref().is_none_or(|p| p.trim().is_empty()) {
                    return Err(format!(
                        "inbound '{}': snell requires password (psk)",
                        self.name
                    ));
                }
                let ver = self.version.unwrap_or(4);
                if !matches!(ver, 4..=6) {
                    return Err(format!(
                        "inbound '{}': snell version must be 4, 5, or 6",
                        self.name
                    ));
                }
                if let Some(mode) = self
                    .snell_mode
                    .as_deref()
                    .map(str::trim)
                    .filter(|m| !m.is_empty())
                {
                    if ver != 6 {
                        return Err(format!(
                            "inbound '{}': snell_mode is only supported with version 6",
                            self.name
                        ));
                    }
                    if !matches!(mode, "default" | "unshaped" | "unsafe-raw") {
                        return Err(format!(
                            "inbound '{}': unsupported snell_mode '{}'",
                            self.name, mode
                        ));
                    }
                }
                if self.quic_proxy && ver < 5 {
                    return Err(format!(
                        "inbound '{}': quic_proxy requires snell version 5 or 6",
                        self.name
                    ));
                }
                Ok(())
            }
            InboundType::ShadowTls => {
                if self.effective_users().is_empty() {
                    return Err(format!(
                        "inbound '{}': shadowtls requires password or users",
                        self.name
                    ));
                }
                if let Some(ver) = self.version
                    && ver != 3
                {
                    return Err(format!(
                        "inbound '{}': shadowtls only supports version 3",
                        self.name
                    ));
                }
                if self.wildcard_sni != WildcardSni::All
                    && self
                        .handshake_dest
                        .as_deref()
                        .is_none_or(|d| d.trim().is_empty())
                {
                    return Err(format!(
                        "inbound '{}': shadowtls requires handshake/handshake_dest unless wildcard_sni is 'all'",
                        self.name
                    ));
                }
                for (sni, hs) in &self.handshake_for_server_name {
                    if sni.trim().is_empty()
                        || hs.to_host_port().is_none()
                        || hs.server_port == Some(0)
                    {
                        return Err(format!(
                            "inbound '{}': shadowtls handshake_for_server_name entry '{}' requires server and nonzero server_port",
                            self.name, sni
                        ));
                    }
                }
                if self
                    .inner_dest
                    .as_deref()
                    .is_none_or(|d| d.trim().is_empty())
                {
                    return Err(format!(
                        "inbound '{}': shadowtls requires inner_dest",
                        self.name
                    ));
                }
                Ok(())
            }
            InboundType::Tun => {
                let tun = self
                    .tun
                    .as_ref()
                    .ok_or_else(|| format!("inbound '{}': tun requires tun options", self.name))?;
                if let Some(ifname) = &tun.interface_name {
                    let trimmed = ifname.trim();
                    if trimmed.is_empty()
                        || trimmed.len() > 15
                        || !trimmed
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                    {
                        return Err(format!(
                            "inbound '{}': invalid tun.interface_name '{}'",
                            self.name, ifname
                        ));
                    }
                }
                if tun.mtu != 0 && !(68..=65535).contains(&tun.mtu) {
                    return Err(format!(
                        "inbound '{}': tun.mtu {} out of range 68..=65535",
                        self.name, tun.mtu
                    ));
                }
                if tun.address.is_empty() && tun.fd.is_none() {
                    return Err(format!(
                        "inbound '{}': tun requires at least one address or pre-opened fd",
                        self.name
                    ));
                }
                if let Some(dns_mode) = &tun.dns_mode
                    && !matches!(
                        dns_mode.trim().to_ascii_lowercase().as_str(),
                        "disabled" | "native" | "hijack"
                    )
                {
                    return Err(format!(
                        "inbound '{}': invalid tun.dns_mode '{}' (expected disabled|native|hijack)",
                        self.name, dns_mode
                    ));
                }
                if let Some(congestion) = &tun.congestion
                    && !matches!(
                        congestion.trim().to_ascii_lowercase().as_str(),
                        "cubic" | "reno" | "bbr"
                    )
                {
                    return Err(format!(
                        "inbound '{}': invalid tun.congestion '{}' (expected cubic|reno|bbr)",
                        self.name, congestion
                    ));
                }
                if let Some(fd) = tun.fd
                    && fd < 0
                {
                    return Err(format!(
                        "inbound '{}': tun.fd must be non-negative",
                        self.name
                    ));
                }
                for cidr in &tun.address {
                    cidr.parse::<ipnet::IpNet>().map_err(|err| {
                        format!(
                            "inbound '{}': invalid tun.address '{}': {err}",
                            self.name, cidr
                        )
                    })?;
                }
                for cidr in tun
                    .route_address
                    .iter()
                    .chain(tun.route_exclude_address.iter())
                {
                    cidr.parse::<ipnet::IpNet>().map_err(|err| {
                        format!(
                            "inbound '{}': invalid tun route CIDR '{}': {err}",
                            self.name, cidr
                        )
                    })?;
                }
                for dns in &tun.dns_address {
                    dns.parse::<std::net::IpAddr>().map_err(|err| {
                        format!(
                            "inbound '{}': invalid tun.dns_address '{}': {err}",
                            self.name, dns
                        )
                    })?;
                }
                if let Some(raw) = &tun.udp_timeout
                    && crate::types::parse_duration_secs(raw)
                        .filter(|&v| v > 0)
                        .is_none()
                {
                    return Err(format!(
                        "inbound '{}': tun.udp_timeout must be a positive duration",
                        self.name
                    ));
                }
                if let Some(stack) = &tun.stack
                    && !matches!(
                        stack.trim().to_ascii_lowercase().as_str(),
                        "system" | "gvisor" | "mixed"
                    )
                {
                    return Err(format!(
                        "inbound '{}': unsupported tun.stack '{}'",
                        self.name, stack
                    ));
                }
                Ok(())
            }
            InboundType::Redirect => Ok(()),
            InboundType::TProxy => validate_inbound_network(&self.name, &self.network),
            InboundType::Direct => {
                validate_inbound_network(&self.name, &self.network)?;
                if self.override_port == Some(0) {
                    return Err(format!(
                        "inbound '{}': direct override_port must be 1..=65535",
                        self.name
                    ));
                }
                if let Some(addr) = &self.override_address {
                    let trimmed = addr.trim();
                    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
                        return Err(format!(
                            "inbound '{}': invalid direct override_address '{}'",
                            self.name, addr
                        ));
                    }
                }
                Ok(())
            }
            InboundType::Cloudflared => {
                let token = self.tunnel_token.as_deref().ok_or_else(|| {
                    format!("inbound '{}': cloudflared requires tunnel_token", self.name)
                })?;
                parse_cloudflared_token(token)
                    .map_err(|e| format!("inbound '{}': {e}", self.name))?;
                if self.override_port == Some(0) {
                    return Err(format!(
                        "inbound '{}': cloudflared override_port must be 1..=65535",
                        self.name
                    ));
                }
                Ok(())
            }
            InboundType::Ebpf => Ok(()),
        }
    }
}

fn validate_inbound_network(inbound_name: &str, network: &[String]) -> Result<(), String> {
    for item in network {
        if !matches!(item.trim().to_ascii_lowercase().as_str(), "tcp" | "udp") {
            return Err(format!(
                "inbound '{}': invalid network '{}'",
                inbound_name, item
            ));
        }
    }
    Ok(())
}

fn is_valid_uuid_str(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_inbound_section_mixed_ss_hy2_vless() {
        let json = r#"{
            "inbounds": [
                {
                    "tag": "local_mixed",
                    "type": "mixed",
                    "listen": "127.0.0.1:7890"
                },
                {
                    "tag": "ss_in",
                    "type": "ss",
                    "listen": "0.0.0.0:18388",
                    "method": "aes-128-gcm",
                    "password": "secret",
                    "udp": true
                },
                {
                    "tag": "hy2_in",
                    "type": "hysteria2",
                    "listen": "0.0.0.0:18443",
                    "password": "hy2-password",
                    "tls": {
                        "certificate_path": "/tmp/cert.pem",
                        "key_path": "/tmp/key.pem"
                    }
                },
                {
                    "tag": "vless_in",
                    "type": "vless",
                    "listen": "0.0.0.0:1443",
                    "uuid": "11111111-2222-3333-4444-555555555555",
                    "flow": "xtls-rprx-vision",
                    "tls": {
                        "certificate_path": "/tmp/cert.pem",
                        "key_path": "/tmp/key.pem"
                    }
                }
            ]
        }"#;
        let cfg = crate::Config::from_json_str(json).expect("parse inbound section");
        assert_eq!(cfg.inbounds.len(), 4);
        assert_eq!(cfg.inbounds[0].kind, InboundType::Mixed);
        assert_eq!(cfg.inbounds[1].kind, InboundType::SS);
        assert_eq!(cfg.inbounds[2].kind, InboundType::Hysteria2);
        assert_eq!(cfg.inbounds[3].kind, InboundType::VLess);
        for ib in &cfg.inbounds {
            ib.validate().expect("valid inbound");
        }
        let dbg = format!("{:?}", cfg.inbounds[1]);
        assert!(!dbg.contains("secret"));
    }

    #[test]
    fn inbound_wire_rejects_cross_protocol_and_unknown_fields() {
        let bad_cases = [
            r#"{"tag":"m","type":"mixed","listen":"127.0.0.1:7890","method":"aes-128-gcm"}"#,
            r#"{"tag":"s","type":"ss","listen":"0.0.0.0:8388","method":"aes-128-gcm","password":"p","tls":{"enabled":true}}"#,
            r#"{"tag":"v","type":"vless","listen":"0.0.0.0:443","uuid":"11111111-2222-3333-4444-555555555555","tls":{"unknown":1}}"#,
        ];
        for raw in bad_cases {
            assert!(
                serde_json::from_str::<InboundConfig>(raw).is_err(),
                "expected rejection for {raw}"
            );
        }
    }

    #[test]
    fn nested_tls_transport_multiplex_roundtrip_and_validation() {
        let json = r#"{
            "inbounds": [
                {
                    "tag": "vless_ws_tls",
                    "type": "vless",
                    "listen": "0.0.0.0:8443",
                    "uuid": "11111111-2222-3333-4444-555555555555",
                    "tls": {
                        "enabled": true,
                        "alpn": ["h2", "http/1.1"],
                        "min_version": "1.2",
                        "max_version": "1.3",
                        "certificate": ["-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----"],
                        "key": ["-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----"],
                        "client_authentication": "require-and-verify",
                        "client_certificate": ["-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----"]
                    },
                    "transport": {
                        "type": "ws",
                        "path": "/ws",
                        "headers": {"Host": "cdn.example"}
                    },
                    "multiplex": {
                        "enabled": true,
                        "padding": true
                    }
                },
                {
                    "tag": "vless_reality",
                    "type": "vless",
                    "listen": "0.0.0.0:443",
                    "uuid": "11111111-2222-3333-4444-555555555555",
                    "tls": {
                        "enabled": true,
                        "server_name": "www.example.com",
                        "reality": {
                            "enabled": true,
                            "handshake": {"server": "www.example.com", "server_port": 443},
                            "private_key": "priv-b64",
                            "short_id": "0123abcd",
                            "max_time_difference": "60s"
                        }
                    }
                }
            ]
        }"#;
        let cfg = crate::Config::from_json_str(json).expect("parse nested inbound");
        for ib in &cfg.inbounds {
            ib.validate().expect("valid nested inbound");
        }
        assert_eq!(cfg.inbounds[0].tls.alpn, vec!["h2", "http/1.1"]);
        assert_eq!(
            cfg.inbounds[0].tls.client_authentication,
            ClientAuthType::RequireAndVerify
        );
        assert_eq!(
            cfg.inbounds[0]
                .transport
                .as_ref()
                .map(|t| t.transport.as_str()),
            Some("ws")
        );
        assert!(
            cfg.inbounds[0]
                .multiplex
                .as_ref()
                .is_some_and(|m| m.padding)
        );
        assert!(!format!("{:?}", cfg.inbounds[0]).contains("SECRET"));
        assert!(!format!("{:?}", cfg.inbounds[1]).contains("priv-b64"));

        let roundtrip: InboundConfig =
            serde_json::from_value(serde_json::to_value(&cfg.inbounds[0]).expect("serialize"))
                .expect("re-parse");
        assert_eq!(roundtrip, cfg.inbounds[0]);

        let mut bad = cfg.inbounds[0].clone();
        bad.tls.client_certificate.clear();
        assert!(bad.validate().is_err());

        let mut bad_ver = cfg.inbounds[0].clone();
        bad_ver.tls.min_version = Some("1.3".into());
        bad_ver.tls.max_version = Some("1.2".into());
        assert!(bad_ver.validate().is_err());
    }

    #[test]
    fn tun_redirect_tproxy_direct_roundtrip_and_validation() {
        let json = r#"{
            "inbounds": [
                {
                    "tag": "tun-in",
                    "type": "tun",
                    "interface_name": "honk0",
                    "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
                    "mtu": 1500,
                    "dns_mode": "hijack",
                    "auto_route": true,
                    "iproute2_table_index": 2022,
                    "iproute2_rule_index": 9000,
                    "multi_queue": true,
                    "congestion": "bbr",
                    "dns_hijack": ["any:53"],
                    "disable_icmp_forwarding": true,
                    "max_tcp_flows": 4096,
                    "udp_timeout": "5m"
                },
                {
                    "tag": "redir-in",
                    "type": "redirect",
                    "listen": "127.0.0.1",
                    "listen_port": 7892
                },
                {
                    "tag": "tproxy-in",
                    "type": "tproxy",
                    "listen": "::",
                    "listen_port": 7893,
                    "network": "udp"
                },
                {
                    "tag": "direct-in",
                    "type": "direct",
                    "listen": "127.0.0.1:5353",
                    "network": ["tcp", "udp"],
                    "override_address": "1.1.1.1",
                    "override_port": 53
                }
            ]
        }"#;
        let cfg = crate::Config::from_json_str(json).expect("parse tun/transparent inbounds");
        assert_eq!(cfg.inbounds.len(), 4);
        assert_eq!(cfg.inbounds[0].kind, InboundType::Tun);
        assert_eq!(cfg.inbounds[1].kind, InboundType::Redirect);
        assert_eq!(cfg.inbounds[2].kind, InboundType::TProxy);
        assert!(!cfg.inbounds[2].allows_tcp());
        assert!(cfg.inbounds[2].allows_udp());
        assert_eq!(cfg.inbounds[3].kind, InboundType::Direct);
        assert_eq!(cfg.inbounds[3].override_address.as_deref(), Some("1.1.1.1"));
        assert_eq!(cfg.inbounds[3].override_port, Some(53));
        for ib in &cfg.inbounds {
            ib.validate().expect("valid inbound");
            let reparsed: InboundConfig =
                serde_json::from_value(serde_json::to_value(ib).expect("serialize"))
                    .expect("deserialize");
            assert_eq!(&reparsed, ib);
        }

        // Reject invalid TUN CIDR & port-0 direct override.
        let mut bad_tun = cfg.inbounds[0].clone();
        bad_tun.tun.as_mut().unwrap().address = vec!["not-a-cidr".into()];
        assert!(bad_tun.validate().is_err());

        let mut bad_direct = cfg.inbounds[3].clone();
        bad_direct.override_port = Some(0);
        assert!(bad_direct.validate().is_err());

        // Reject invalid dns_mode and congestion values.
        let mut bad_dns_mode = cfg.inbounds[0].clone();
        bad_dns_mode.tun.as_mut().unwrap().dns_mode = Some("bogus".into());
        assert!(bad_dns_mode.validate().is_err());

        let mut bad_cc = cfg.inbounds[0].clone();
        bad_cc.tun.as_mut().unwrap().congestion = Some("vegas".into());
        assert!(bad_cc.validate().is_err());

        // Legacy sing-box inet4/6_route_* fields normalize into route_address / route_exclude_address.
        let legacy_json = r#"{
            "inbounds": [
                {
                    "tag": "tun-legacy",
                    "type": "tun",
                    "inet4_address": "172.19.0.1/30",
                    "inet6_address": "fdfe:dcba:9876::1/126",
                    "inet4_route_address": ["0.0.0.0/1", "128.0.0.0/1"],
                    "inet6_route_address": "::/1",
                    "inet4_route_exclude_address": "192.168.0.0/16",
                    "inet6_route_exclude_address": ["fc00::/7"]
                }
            ]
        }"#;
        let legacy = crate::Config::from_json_str(legacy_json).expect("parse legacy tun");
        let tun = legacy.inbounds[0].tun.as_ref().expect("tun options");
        assert_eq!(tun.address, vec!["172.19.0.1/30", "fdfe:dcba:9876::1/126"]);
        assert_eq!(tun.route_address, vec!["0.0.0.0/1", "128.0.0.0/1", "::/1"]);
        assert_eq!(
            tun.route_exclude_address,
            vec!["192.168.0.0/16", "fc00::/7"]
        );
        legacy.inbounds[0].validate().expect("valid legacy tun");
    }

    #[test]
    fn phase_2_1b_hysteria2_shadowtls_and_snell_roundtrip_and_validation() {
        let json = r#"{
            "inbounds": [
                {
                    "tag": "hy2-in",
                    "type": "hysteria2",
                    "listen": "0.0.0.0:443",
                    "up_mbps": 50,
                    "down_mbps": 100,
                    "ignore_client_bandwidth": false,
                    "obfs": { "type": "salamander", "password": "secret-salt-pw" },
                    "masquerade": {
                        "type": "string",
                        "status_code": 418,
                        "headers": { "X-Tea": "pot" },
                        "content": "teapot"
                    },
                    "users": [{ "name": "alice", "password": "pw1" }],
                    "tls": { "enabled": true, "certificate": ["CERT"], "key": ["KEY"] }
                },
                {
                    "tag": "hy2-url-masq",
                    "type": "hysteria2",
                    "listen": "0.0.0.0:8443",
                    "password": "pw",
                    "masquerade": "https://www.example.com",
                    "tls": { "enabled": true, "certificate": ["CERT"], "key": ["KEY"] }
                },
                {
                    "tag": "st-in",
                    "type": "shadowtls",
                    "listen": "0.0.0.0:8444",
                    "version": 3,
                    "users": [{ "name": "bob", "password": "st-pw" }],
                    "handshake": { "server": "cloudflare.com", "server_port": 443 },
                    "handshake_for_server_name": {
                        "example.org": { "server": "93.184.216.34", "server_port": 8443 }
                    },
                    "strict_mode": true,
                    "wildcard_sni": "authed",
                    "inner_dest": "127.0.0.1:8388"
                },
                {
                    "tag": "snell-v5",
                    "type": "snell",
                    "listen": "0.0.0.0:9000",
                    "version": 5,
                    "psk": "snell-psk",
                    "users": [{ "name": "u1", "password": "key1" }],
                    "quic_proxy": true
                }
            ]
        }"#;
        let cfg = crate::Config::from_json_str(json).expect("parse phase 2.1b inbounds");
        assert_eq!(cfg.inbounds[0].up_mbps, Some(50));
        assert_eq!(cfg.inbounds[0].down_mbps, Some(100));
        assert!(!format!("{:?}", cfg.inbounds[0]).contains("secret-salt-pw"));
        assert_eq!(
            cfg.inbounds[1].masquerade,
            Some(Hysteria2MasqueradeConfig::Proxy {
                url: "https://www.example.com".into(),
                rewrite_host: false
            })
        );
        assert_eq!(
            cfg.inbounds[2].handshake_dest.as_deref(),
            Some("cloudflare.com:443")
        );
        assert!(cfg.inbounds[2].strict_mode);
        assert_eq!(cfg.inbounds[2].wildcard_sni, WildcardSni::Authed);
        assert_eq!(cfg.inbounds[3].version, Some(5));
        assert!(cfg.inbounds[3].quic_proxy);

        for ib in &cfg.inbounds {
            ib.validate().expect("valid phase 2.1b inbound");
            let reparsed: InboundConfig =
                serde_json::from_value(serde_json::to_value(ib).expect("serialize"))
                    .expect("reparse");
            assert_eq!(&reparsed, ib);
        }

        let mut bad_obfs = cfg.inbounds[0].clone();
        bad_obfs.obfs = Some(Hysteria2ObfsConfig {
            kind: "unknown-obfs".into(),
            password: Some("abcd".into()),
            min_packet_size: None,
            max_packet_size: None,
        });
        assert!(bad_obfs.validate().is_err());

        let mut gecko_obfs = cfg.inbounds[0].clone();
        gecko_obfs.obfs = Some(Hysteria2ObfsConfig {
            kind: "gecko".into(),
            password: Some("abcd".into()),
            min_packet_size: Some(600),
            max_packet_size: Some(1100),
        });
        assert!(gecko_obfs.validate().is_ok());

        let mut bad_qp = cfg.inbounds[3].clone();
        bad_qp.version = Some(4);
        assert!(bad_qp.validate().is_err());

        let mut wild_all = cfg.inbounds[2].clone();
        wild_all.handshake_dest = None;
        wild_all.wildcard_sni = WildcardSni::All;
        assert!(wild_all.validate().is_ok());
    }
}
