use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use ipnet::{Ipv4Net, Ipv6Net};
use serde::de::{IgnoredAny, MapAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Host;

use crate::types::DnsProtocol;

mod validation;

/// A canonical network plus the information needed for an admission warning.
pub struct DecodedNetwork {
    pub network: ipnet::IpNet,
    pub truncated: bool,
}

/// Decode a CIDR or bare IPv4/IPv6 host without allocating or resolving names.
pub fn decode_ip_or_cidr(value: &str) -> Option<DecodedNetwork> {
    let value = value.trim();
    let network: ipnet::IpNet = if value.contains('/') {
        value.parse().ok()?
    } else {
        value.parse::<IpAddr>().ok()?.into()
    };
    let canonical = network.trunc();
    Some(DecodedNetwork {
        network: canonical,
        truncated: canonical != network,
    })
}

/// Transports served by a standalone DNS bind endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsBindTransport {
    Udp,
    Tcp,
    TcpUdp,
}

/// A validated standalone DNS bind endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsBindEndpoint {
    transport: DnsBindTransport,
    host: String,
    port: u16,
}

/// Error returned when `dns.bind` is not a supported bind endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("invalid dns.bind {value:?}: {reason}")]
pub struct DnsBindError {
    value: String,
    reason: &'static str,
}

impl DnsBindError {
    fn new(value: &str, reason: &'static str) -> Self {
        Self {
            value: value.to_string(),
            reason,
        }
    }
}

impl DnsBindEndpoint {
    /// Parse one non-empty `dns.bind` value.
    pub fn parse(value: &str) -> Result<Self, DnsBindError> {
        if value.is_empty() {
            return Err(DnsBindError::new(value, "an endpoint value is required"));
        }

        let Some((scheme, authority)) = value.split_once("://") else {
            let address = value.parse::<SocketAddr>().map_err(|_| {
                DnsBindError::new(value, "a bare endpoint must be a numeric IP socket address")
            })?;
            return Ok(Self {
                transport: DnsBindTransport::Udp,
                host: address.ip().to_string(),
                port: address.port(),
            });
        };

        let transport = if scheme.eq_ignore_ascii_case("udp") {
            DnsBindTransport::Udp
        } else if scheme.eq_ignore_ascii_case("tcp") {
            DnsBindTransport::Tcp
        } else if scheme.eq_ignore_ascii_case("tcp+udp") {
            DnsBindTransport::TcpUdp
        } else {
            return Err(DnsBindError::new(
                value,
                "unsupported scheme (expected udp://, tcp://, or tcp+udp://)",
            ));
        };

        if authority
            .chars()
            .any(|character| matches!(character, '/' | '?' | '#' | '@' | '\\' | '%'))
        {
            return Err(DnsBindError::new(
                value,
                "the endpoint must contain only a host and port",
            ));
        }

        let (host, port) = parse_bind_authority(value, authority)?;
        Ok(Self {
            transport,
            host,
            port,
        })
    }

    pub fn tcp_enabled(&self) -> bool {
        matches!(
            self.transport,
            DnsBindTransport::Tcp | DnsBindTransport::TcpUdp
        )
    }

    pub fn udp_enabled(&self) -> bool {
        matches!(
            self.transport,
            DnsBindTransport::Udp | DnsBindTransport::TcpUdp
        )
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }
}

fn parse_bind_authority(value: &str, authority: &str) -> Result<(String, u16), DnsBindError> {
    let (host, port, bracketed) = if let Some(bracketed) = authority.strip_prefix('[') {
        let close = bracketed
            .find(']')
            .ok_or_else(|| DnsBindError::new(value, "malformed bracketed IPv6 host"))?;
        let host = &bracketed[..close];
        let suffix = &bracketed[close + 1..];
        let port = suffix
            .strip_prefix(':')
            .ok_or_else(|| DnsBindError::new(value, "an explicit port is required"))?;
        (host, port, true)
    } else {
        let (host, port) = authority
            .rsplit_once(':')
            .ok_or_else(|| DnsBindError::new(value, "an explicit port is required"))?;
        if host.contains(':') || host.contains('[') || host.contains(']') {
            return Err(DnsBindError::new(value, "IPv6 hosts must use brackets"));
        }
        (host, port, false)
    };

    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(DnsBindError::new(
            value,
            "the port must be an explicit decimal u16",
        ));
    }
    let port = port
        .parse::<u16>()
        .map_err(|_| DnsBindError::new(value, "the port must be an explicit decimal u16"))?;

    let host = if bracketed {
        host.parse::<Ipv6Addr>()
            .map(|address| address.to_string())
            .map_err(|_| DnsBindError::new(value, "malformed bracketed IPv6 host"))?
    } else if host.is_empty() {
        String::new()
    } else if let Ok(address) = host.parse::<IpAddr>() {
        address.to_string()
    } else {
        match Host::parse(host) {
            Ok(Host::Domain(domain)) => domain,
            _ => return Err(DnsBindError::new(value, "invalid host")),
        }
    };

    Ok((host, port))
}

pub const DEFAULT_CLIENT_SUBNET_PROBE_TARGET: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

/// Configured EDNS Client Subnet behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsClientSubnet {
    Preset(Ipv4Net),
    Auto { target: Ipv4Addr },
}

impl DnsClientSubnet {
    pub const fn is_auto(self) -> bool {
        matches!(self, Self::Auto { .. })
    }
}

/// Error returned when `dns.client_subnet` is not supported.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error(
    "invalid dns.client_subnet {value:?}: expected empty, auto, auto(IPv4), IPv4, or IPv4/prefix"
)]
pub struct DnsClientSubnetError {
    value: String,
}

impl DnsClientSubnetError {
    fn new(value: &str) -> Self {
        Self {
            value: value.to_string(),
        }
    }
}

/// Default source selected by `dns.use_host: true`.
pub const SYSTEM_HOSTS_PATH: &str = "/etc/hosts";

pub(crate) fn push_host_source(sources: &mut Vec<String>, value: &str) {
    let value = value.trim();
    let path = if ["true", "yes", "1", "on"]
        .iter()
        .any(|candidate| value.eq_ignore_ascii_case(candidate))
    {
        SYSTEM_HOSTS_PATH
    } else if value.is_empty()
        || ["false", "no", "0", "off"]
            .iter()
            .any(|candidate| value.eq_ignore_ascii_case(candidate))
    {
        return;
    } else {
        value
    };
    if !sources.iter().any(|source| source == path) {
        sources.push(path.to_owned());
    }
}

fn deserialize_host_sources<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum HostSources {
        Enabled(bool),
        One(String),
        Many(Vec<String>),
    }

    let mut sources = Vec::new();
    match HostSources::deserialize(deserializer)? {
        HostSources::Enabled(enabled) => {
            push_host_source(&mut sources, if enabled { "true" } else { "false" });
        }
        HostSources::One(source) => push_host_source(&mut sources, &source),
        HostSources::Many(values) => {
            for source in values {
                push_host_source(&mut sources, &source);
            }
        }
    }
    Ok(sources)
}

fn default_fakeip_tag() -> String {
    "fakeip".to_owned()
}

fn deser_fakeip_tag<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let raw = Option::<String>::deserialize(d)?;
    Ok(match raw {
        Some(tag) if !tag.trim().is_empty() => tag,
        _ => default_fakeip_tag(),
    })
}

fn ser_opt_ipv4_net<S: serde::Serializer>(
    val: &Option<Ipv4Net>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match val {
        Some(net) => serializer.serialize_some(&net.to_string()),
        None => serializer.serialize_none(),
    }
}

fn deser_opt_fakeip_ipv4_net<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Ipv4Net>, D::Error> {
    match Option::<String>::deserialize(d)? {
        Some(raw) => {
            let net = raw
                .trim()
                .parse::<Ipv4Net>()
                .map_err(|_| serde::de::Error::custom("invalid fakeip inet4_range CIDR"))?
                .trunc();
            if net.prefix_len() > 30 {
                return Err(serde::de::Error::custom(
                    "fakeip inet4_range prefix length must be at most /30",
                ));
            }
            Ok(Some(net))
        }
        None => Ok(None),
    }
}

fn ser_opt_ipv6_net<S: serde::Serializer>(
    val: &Option<Ipv6Net>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match val {
        Some(net) => serializer.serialize_some(&net.to_string()),
        None => serializer.serialize_none(),
    }
}

fn deser_opt_fakeip_ipv6_net<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Ipv6Net>, D::Error> {
    match Option::<String>::deserialize(d)? {
        Some(raw) => {
            let net = raw
                .trim()
                .parse::<Ipv6Net>()
                .map_err(|_| serde::de::Error::custom("invalid fakeip inet6_range CIDR"))?
                .trunc();
            if net.prefix_len() > 126 {
                return Err(serde::de::Error::custom(
                    "fakeip inet6_range prefix length must be at most /126",
                ));
            }
            Ok(Some(net))
        }
        None => Ok(None),
    }
}

/// FakeIP virtual DNS server settings (`servers[]` entry with `"type": "fakeip"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsFakeIpConfig {
    #[serde(
        default = "default_fakeip_tag",
        deserialize_with = "deser_fakeip_tag",
        skip_serializing_if = "String::is_empty"
    )]
    pub tag: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "ser_opt_ipv4_net",
        deserialize_with = "deser_opt_fakeip_ipv4_net"
    )]
    pub inet4_range: Option<Ipv4Net>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "ser_opt_ipv6_net",
        deserialize_with = "deser_opt_fakeip_ipv6_net"
    )]
    pub inet6_range: Option<Ipv6Net>,
}

/// DNS configuration (`"dns"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsConfig {
    /// Standalone DNS listener endpoint. Empty disables the listener.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub bind: String,
    /// Ordered hosts sources loaded into one generation-pinned snapshot.
    #[serde(
        rename = "use_host",
        alias = "hosts",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_host_sources"
    )]
    pub hosts: Vec<String>,
    /// EDNS Client Subnet preset or automatic first-public-hop inference.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub client_subnet: String,
    /// Generation-pinned result of automatic inference; never serialized.
    #[serde(skip)]
    pub resolved_client_subnet: Option<Ipv4Net>,
    /// Typed DNS servers (`sing-box` 1.12+ `dns.servers[]`), including optional `fakeip`.
    #[serde(
        default = "default_dns_servers",
        deserialize_with = "deserialize_dns_servers"
    )]
    pub servers: Vec<DnsServer>,
    #[serde(flatten)]
    pub routing: DnsRouting,
    /// DNS request strategy
    pub strategy: DnsStrategy,
    /// Cache settings
    pub cache: DnsCacheConfig,
    /// Per-domain fixed TTL overrides. Key = domain, value = TTL seconds.
    /// A value of 0 means "never cache".
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    pub fixed_domain_ttl: HashMap<String, u32>,
    /// Keep an independent DNS cache per upstream server (`sing-box` `dns.independent_cache`).
    #[serde(skip_serializing_if = "is_false")]
    pub independent_cache: bool,
    /// Store reverse IP→domain mappings for answered records (`sing-box` `dns.reverse_mapping`).
    #[serde(skip_serializing_if = "is_false")]
    pub reverse_mapping: bool,
    /// Disable DNS caching (`sing-box` `dns.disable_cache`).
    #[serde(skip_serializing_if = "is_false")]
    pub disable_cache: bool,
    /// Disable DNS cache TTL expiration (`sing-box` `dns.disable_expire`).
    #[serde(skip_serializing_if = "is_false")]
    pub disable_expire: bool,
    /// Optional DNS cache capacity (`sing-box` `dns.cache_capacity`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_capacity: Option<u32>,
    /// Optional default DNS query timeout duration string (`sing-box` `dns.timeout`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout: Option<String>,
}

/// TLS settings for a DNS server (`dns.servers[].tls`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DnsServerTlsConfig {
    #[serde(default, skip_serializing_if = "is_false")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
}

macro_rules! define_dns_server {
    (
        $(#[$struct_meta:meta])*
        pub struct $name:ident {
            $(
                $(#[$field_meta:meta])*
                pub $field:ident : $ty:ty
            ),* $(,)?
        }
    ) => {
        $(#[$struct_meta])*
        #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        pub struct $name {
            #[serde(default, skip_serializing_if = "String::is_empty")]
            pub tag: String,
            $(
                $(#[$field_meta])*
                pub $field: $ty,
            )*
        }
    };
}

define_dns_server! {
    /// Plain UDP or TCP DNS server (`"type": "udp"` or `"tcp"`).
    pub struct PlainDnsServer {
        pub server: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub server_port: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub detour: Option<String>,
        #[serde(skip)]
        pub tls_server_name: Option<String>,
        #[serde(default, skip_serializing)]
        pub method: DohMethod,
        #[serde(
            default,
            deserialize_with = "deserialize_dns_server_headers",
            skip_serializing
        )]
        pub headers: BTreeMap<String, String>,
    }
}

define_dns_server! {
    /// TLS or QUIC DNS server (`"type": "tls"` or `"quic"`).
    pub struct TlsDnsServer {
        pub server: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub server_port: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub detour: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub tls: Option<DnsServerTlsConfig>,
        #[serde(default, skip_serializing)]
        pub method: DohMethod,
        #[serde(
            default,
            deserialize_with = "deserialize_dns_server_headers",
            skip_serializing
        )]
        pub headers: BTreeMap<String, String>,
    }
}

define_dns_server! {
    /// DoH or DoH3 DNS server (`"type": "https"` or `"h3"`).
    pub struct DohDnsServer {
        pub server: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub server_port: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub detour: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub tls: Option<DnsServerTlsConfig>,
        #[serde(default, skip_serializing_if = "DohMethod::is_post")]
        pub method: DohMethod,
        #[serde(
            default,
            deserialize_with = "deserialize_dns_server_headers",
            skip_serializing_if = "BTreeMap::is_empty"
        )]
        pub headers: BTreeMap<String, String>,
    }
}

define_dns_server! {
    /// Tailscale MagicDNS server (`"type": "tailscale"`).
    pub struct TailscaleDnsServer {
        pub server: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub detour: Option<String>,
    }
}

define_dns_server! {
    /// System local DNS resolver (`"type": "local"`).
    pub struct LocalDnsServer {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub detour: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub prefer_go: Option<bool>,
    }
}

define_dns_server! {
    /// systemd-resolved DNS server (`"type": "resolved"`).
    pub struct ResolvedDnsServer {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub service: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub detour: Option<String>,
    }
}

define_dns_server! {
    /// DHCP-discovered DNS server (`"type": "dhcp"`).
    pub struct DhcpDnsServer {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub interface: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub detour: Option<String>,
    }
}

define_dns_server! {
    /// Multicast DNS server (`"type": "mdns"`).
    pub struct MdnsDnsServer {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub detour: Option<String>,
    }
}

define_dns_server! {
    /// Composite DNS server group (`"type": "group"`).
    pub struct GroupDnsServer {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub servers: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub strategy: Option<String>,
    }
}

define_dns_server! {
    /// Synthetic RCODE DNS server (`"type": "rcode"`).
    pub struct RcodeDnsServer {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub code: Option<String>,
    }
}

/// Typed `sing-box` 1.12+ DNS server entry (`dns.servers[]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum DnsServer {
    Udp(PlainDnsServer),
    Tcp(PlainDnsServer),
    Tls(TlsDnsServer),
    Https(DohDnsServer),
    H3(DohDnsServer),
    Quic(TlsDnsServer),
    Tailscale(TailscaleDnsServer),
    Local(LocalDnsServer),
    Resolved(ResolvedDnsServer),
    Dhcp(DhcpDnsServer),
    Mdns(MdnsDnsServer),
    Group(GroupDnsServer),
    Rcode(RcodeDnsServer),
    FakeIp(DnsFakeIpConfig),
}

fn deserialize_dns_server_headers<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<BTreeMap<String, String>, D::Error> {
    let raw = Option::<BTreeMap<String, serde_json::Value>>::deserialize(d)?.unwrap_or_default();
    let mut headers = BTreeMap::new();
    for (k, v) in raw {
        let s = match v {
            serde_json::Value::String(s) => s,
            serde_json::Value::Array(arr) if arr.len() == 1 => arr[0]
                .as_str()
                .ok_or_else(|| serde::de::Error::custom("header array value must be string"))?
                .to_owned(),
            _ => {
                return Err(serde::de::Error::custom(
                    "DNS header value must be a string",
                ));
            }
        };
        headers.insert(k, s);
    }
    crate::node::headers::normalize(&mut headers).map_err(serde::de::Error::custom)?;
    Ok(headers)
}

fn deserialize_dns_servers<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Vec<DnsServer>, D::Error> {
    let servers = Vec::<DnsServer>::deserialize(d)?;
    let mut saw_fakeip = false;
    for server in &servers {
        if let DnsServer::FakeIp(fp) = server {
            if saw_fakeip {
                return Err(serde::de::Error::custom(
                    "multiple fakeip DNS servers are not supported",
                ));
            }
            if fp.inet4_range.is_none() && fp.inet6_range.is_none() {
                return Err(serde::de::Error::custom(
                    "fakeip requires at least one of inet4_range or inet6_range",
                ));
            }
            saw_fakeip = true;
        }
    }
    Ok(servers)
}

fn format_dns_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

impl From<&DnsUpstream> for DnsServer {
    fn from(u: &DnsUpstream) -> Self {
        Self::from_upstream(u)
    }
}

impl From<DnsUpstream> for DnsServer {
    fn from(u: DnsUpstream) -> Self {
        Self::from_upstream(&u)
    }
}

impl From<DnsFakeIpConfig> for DnsServer {
    fn from(f: DnsFakeIpConfig) -> Self {
        Self::FakeIp(f)
    }
}

impl DnsServer {
    pub fn from_upstream(u: &DnsUpstream) -> Self {
        let tls = u.tls_server_name.as_ref().map(|sni| DnsServerTlsConfig {
            enabled: false,
            server_name: Some(sni.clone()),
        });
        let (server, server_port, path) = if u.protocol == DnsProtocol::Tailscale {
            (
                u.address
                    .strip_prefix("tailscale://")
                    .unwrap_or(&u.address)
                    .to_owned(),
                None,
                None,
            )
        } else if matches!(u.protocol, DnsProtocol::Https | DnsProtocol::H3)
            && let Ok(parsed) = url::Url::parse(&u.address)
        {
            let host = parsed.host_str().unwrap_or_default().to_owned();
            let port = parsed.port();
            let p = match parsed.query() {
                Some(q) => format!("{}?{q}", parsed.path()),
                None => parsed.path().to_owned(),
            };
            (
                host,
                port,
                (!p.is_empty() && p != "/dns-query").then_some(p),
            )
        } else if let Ok(sa) = u.address.parse::<SocketAddr>() {
            (sa.ip().to_string(), Some(sa.port()), None)
        } else if let Some((h, p)) = u.address.rsplit_once(':')
            && let Ok(port) = p.parse::<u16>()
        {
            (
                h.trim_matches(|c| c == '[' || c == ']').to_owned(),
                Some(port),
                None,
            )
        } else {
            (u.address.clone(), None, None)
        };
        match u.protocol {
            DnsProtocol::Udp => DnsServer::Udp(PlainDnsServer {
                tag: u.name.clone(),
                server,
                server_port,
                detour: u.outbound.clone(),
                tls_server_name: u.tls_server_name.clone(),
                method: u.method,
                headers: u.headers.clone(),
            }),
            DnsProtocol::Tcp => DnsServer::Tcp(PlainDnsServer {
                tag: u.name.clone(),
                server,
                server_port,
                detour: u.outbound.clone(),
                tls_server_name: u.tls_server_name.clone(),
                method: u.method,
                headers: u.headers.clone(),
            }),
            DnsProtocol::Tls => DnsServer::Tls(TlsDnsServer {
                tag: u.name.clone(),
                server,
                server_port,
                detour: u.outbound.clone(),
                tls,
                method: u.method,
                headers: u.headers.clone(),
            }),
            DnsProtocol::Quic => DnsServer::Quic(TlsDnsServer {
                tag: u.name.clone(),
                server,
                server_port,
                detour: u.outbound.clone(),
                tls,
                method: u.method,
                headers: u.headers.clone(),
            }),
            DnsProtocol::Https => DnsServer::Https(DohDnsServer {
                tag: u.name.clone(),
                server,
                server_port,
                path,
                detour: u.outbound.clone(),
                tls,
                method: u.method,
                headers: u.headers.clone(),
            }),
            DnsProtocol::H3 => DnsServer::H3(DohDnsServer {
                tag: u.name.clone(),
                server,
                server_port,
                path,
                detour: u.outbound.clone(),
                tls,
                method: u.method,
                headers: u.headers.clone(),
            }),
            DnsProtocol::Tailscale => DnsServer::Tailscale(TailscaleDnsServer {
                tag: u.name.clone(),
                server,
                detour: u.outbound.clone(),
            }),
            DnsProtocol::Local => DnsServer::Local(LocalDnsServer {
                tag: u.name.clone(),
                detour: u.outbound.clone(),
                prefer_go: None,
            }),
            DnsProtocol::Resolved => DnsServer::Resolved(ResolvedDnsServer {
                tag: u.name.clone(),
                service: (!u.address.trim().is_empty() && u.address != "systemd-resolved")
                    .then(|| u.address.clone()),
                detour: u.outbound.clone(),
            }),
            DnsProtocol::Dhcp => DnsServer::Dhcp(DhcpDnsServer {
                tag: u.name.clone(),
                interface: (!u.address.trim().is_empty() && u.address != "auto")
                    .then(|| u.address.clone()),
                detour: u.outbound.clone(),
            }),
            DnsProtocol::Mdns => DnsServer::Mdns(MdnsDnsServer {
                tag: u.name.clone(),
                detour: u.outbound.clone(),
            }),
            DnsProtocol::Group => {
                let (strategy, members) = u.group_spec();
                DnsServer::Group(GroupDnsServer {
                    tag: u.name.clone(),
                    servers: members.into_iter().map(str::to_owned).collect(),
                    strategy: (strategy != "fallback").then(|| strategy.to_owned()),
                })
            }
        }
    }

    pub fn as_fakeip(&self) -> Option<&DnsFakeIpConfig> {
        match self {
            DnsServer::FakeIp(fp) => Some(fp),
            _ => None,
        }
    }

    pub fn to_upstream(&self) -> Option<DnsUpstream> {
        match self {
            DnsServer::Rcode(_) | DnsServer::FakeIp(_) => None,
            DnsServer::Local(w) => Some(DnsUpstream {
                name: if w.tag.trim().is_empty() {
                    "local".to_owned()
                } else {
                    w.tag.clone()
                },
                address: "local".to_owned(),
                protocol: DnsProtocol::Local,
                tls_server_name: None,
                outbound: w.detour.clone().filter(|d| !d.trim().is_empty()),
                method: DohMethod::default(),
                headers: BTreeMap::new(),
            }),
            DnsServer::Resolved(w) => Some(DnsUpstream {
                name: if w.tag.trim().is_empty() {
                    "resolved".to_owned()
                } else {
                    w.tag.clone()
                },
                address: w
                    .service
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "systemd-resolved".to_owned()),
                protocol: DnsProtocol::Resolved,
                tls_server_name: None,
                outbound: w.detour.clone().filter(|d| !d.trim().is_empty()),
                method: DohMethod::default(),
                headers: BTreeMap::new(),
            }),
            DnsServer::Dhcp(w) => Some(DnsUpstream {
                name: if w.tag.trim().is_empty() {
                    "dhcp".to_owned()
                } else {
                    w.tag.clone()
                },
                address: w
                    .interface
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "auto".to_owned()),
                protocol: DnsProtocol::Dhcp,
                tls_server_name: None,
                outbound: w.detour.clone().filter(|d| !d.trim().is_empty()),
                method: DohMethod::default(),
                headers: BTreeMap::new(),
            }),
            DnsServer::Mdns(w) => Some(DnsUpstream {
                name: if w.tag.trim().is_empty() {
                    "mdns".to_owned()
                } else {
                    w.tag.clone()
                },
                address: "224.0.0.251:5353".to_owned(),
                protocol: DnsProtocol::Mdns,
                tls_server_name: None,
                outbound: w.detour.clone().filter(|d| !d.trim().is_empty()),
                method: DohMethod::default(),
                headers: BTreeMap::new(),
            }),
            DnsServer::Group(w) => {
                let strategy = w
                    .strategy
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("fallback");
                let members = w
                    .servers
                    .iter()
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(",");
                Some(DnsUpstream {
                    name: w.tag.clone(),
                    address: format!("{strategy}:{members}"),
                    protocol: DnsProtocol::Group,
                    tls_server_name: None,
                    outbound: None,
                    method: DohMethod::default(),
                    headers: BTreeMap::new(),
                })
            }
            DnsServer::Udp(w) => Some(DnsUpstream {
                name: w.tag.clone(),
                address: format_dns_host_port(&w.server, w.server_port.unwrap_or(53)),
                protocol: DnsProtocol::Udp,
                tls_server_name: w.tls_server_name.clone(),
                outbound: w.detour.clone().filter(|d| !d.trim().is_empty()),
                method: w.method,
                headers: w.headers.clone(),
            }),
            DnsServer::Tcp(w) => Some(DnsUpstream {
                name: w.tag.clone(),
                address: format_dns_host_port(&w.server, w.server_port.unwrap_or(53)),
                protocol: DnsProtocol::Tcp,
                tls_server_name: w.tls_server_name.clone(),
                outbound: w.detour.clone().filter(|d| !d.trim().is_empty()),
                method: w.method,
                headers: w.headers.clone(),
            }),
            DnsServer::Tls(w) => Some(DnsUpstream {
                name: w.tag.clone(),
                address: format_dns_host_port(&w.server, w.server_port.unwrap_or(853)),
                protocol: DnsProtocol::Tls,
                tls_server_name: w.tls.as_ref().and_then(|t| t.server_name.clone()),
                outbound: w.detour.clone().filter(|d| !d.trim().is_empty()),
                method: w.method,
                headers: w.headers.clone(),
            }),
            DnsServer::Quic(w) => Some(DnsUpstream {
                name: w.tag.clone(),
                address: format_dns_host_port(&w.server, w.server_port.unwrap_or(853)),
                protocol: DnsProtocol::Quic,
                tls_server_name: w.tls.as_ref().and_then(|t| t.server_name.clone()),
                outbound: w.detour.clone().filter(|d| !d.trim().is_empty()),
                method: w.method,
                headers: w.headers.clone(),
            }),
            DnsServer::Https(w) => {
                let path = w.path.as_deref().unwrap_or("/dns-query");
                Some(DnsUpstream {
                    name: w.tag.clone(),
                    address: format!(
                        "https://{}{path}",
                        format_dns_host_port(&w.server, w.server_port.unwrap_or(443))
                    ),
                    protocol: DnsProtocol::Https,
                    tls_server_name: w.tls.as_ref().and_then(|t| t.server_name.clone()),
                    outbound: w.detour.clone().filter(|d| !d.trim().is_empty()),
                    method: w.method,
                    headers: w.headers.clone(),
                })
            }
            DnsServer::H3(w) => {
                let path = w.path.as_deref().unwrap_or("/dns-query");
                Some(DnsUpstream {
                    name: w.tag.clone(),
                    address: format!(
                        "https://{}{path}",
                        format_dns_host_port(&w.server, w.server_port.unwrap_or(443))
                    ),
                    protocol: DnsProtocol::H3,
                    tls_server_name: w.tls.as_ref().and_then(|t| t.server_name.clone()),
                    outbound: w.detour.clone().filter(|d| !d.trim().is_empty()),
                    method: w.method,
                    headers: w.headers.clone(),
                })
            }
            DnsServer::Tailscale(w) => Some(DnsUpstream {
                name: w.tag.clone(),
                address: w
                    .server
                    .strip_prefix("tailscale://")
                    .unwrap_or(&w.server)
                    .to_owned(),
                protocol: DnsProtocol::Tailscale,
                tls_server_name: None,
                outbound: w.detour.clone().filter(|d| !d.trim().is_empty()),
                method: DohMethod::default(),
                headers: BTreeMap::new(),
            }),
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StringOrVec {
    One(String),
    Many(Vec<String>),
}

impl StringOrVec {
    fn into_vec(self) -> Vec<String> {
        match self {
            Self::One(s) => vec![s],
            Self::Many(v) => v,
        }
    }
}

fn parse_qtype_value<E: serde::de::Error>(v: serde_json::Value) -> Result<u16, E> {
    match v {
        serde_json::Value::Number(n) => n
            .as_u64()
            .and_then(|x| u16::try_from(x).ok())
            .ok_or_else(|| E::custom("invalid qtype number")),
        serde_json::Value::String(s) => {
            parse_qtype_token(&s).ok_or_else(|| E::custom("invalid qtype token"))
        }
        _ => Err(E::custom("qtype must be integer or string")),
    }
}

struct QtypeList(Vec<u16>);

impl<'de> Deserialize<'de> for QtypeList {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let list = match serde_json::Value::deserialize(d)? {
            serde_json::Value::Array(raw) => raw
                .into_iter()
                .map(parse_qtype_value)
                .collect::<Result<Vec<_>, _>>()?,
            single => vec![parse_qtype_value(single)?],
        };
        Ok(Self(list))
    }
}

fn is_false(v: &bool) -> bool {
    !*v
}

fn bind_fakeip_action(action: &mut DnsRequestAction, fakeip_tag: Option<&str>) {
    if let DnsRequestAction::Upstream(name) = action
        && fakeip_tag.is_some_and(|tag| tag == name)
    {
        *action = DnsRequestAction::FakeIp;
    }
}

impl DnsConfig {
    /// Normalize cross-field `sing-box` DNS semantics after deserialization:
    /// - Bind rule/final references to the configured `fakeip` server tag into `DnsRequestAction::FakeIp`.
    /// - Default an omitted `final` action to the first declared upstream (or `FakeIp`, or `"default"`).
    /// - Mirror `disable_cache` and `cache_capacity` onto `self.cache`.
    pub fn normalize(&mut self) {
        let fakeip_tag = self.fakeip().map(|f| f.tag.clone());
        for rule in &mut self.routing.request.rules {
            bind_fakeip_action(&mut rule.action, fakeip_tag.as_deref());
        }
        if matches!(
            &self.routing.request.fallback,
            DnsRequestAction::Upstream(name) if name.is_empty()
        ) {
            self.routing.request.fallback = self
                .servers
                .iter()
                .find_map(DnsServer::to_upstream)
                .map(|u| DnsRequestAction::Upstream(u.name))
                .unwrap_or_else(|| {
                    if fakeip_tag.is_some() {
                        DnsRequestAction::FakeIp
                    } else {
                        default_dns_request_fallback()
                    }
                });
        }
        bind_fakeip_action(&mut self.routing.request.fallback, fakeip_tag.as_deref());
        if self.disable_cache {
            self.cache.enabled = false;
        }
        if let Some(cap) = self.cache_capacity
            && cap > 0
            && self.cache.max_size == default_cache_size()
        {
            self.cache.max_size = cap as usize;
        }
    }

    /// Return all non-synthetic DNS upstream servers in declaration order.
    pub fn upstreams(&self) -> Vec<DnsUpstream> {
        self.servers
            .iter()
            .filter_map(DnsServer::to_upstream)
            .collect()
    }

    /// Return whether any non-synthetic DNS upstream server is configured.
    pub fn has_upstreams(&self) -> bool {
        self.servers
            .iter()
            .any(|s| !matches!(s, DnsServer::Rcode(_) | DnsServer::FakeIp(_)))
    }

    /// Return the configured FakeIP server, if any.
    pub fn fakeip(&self) -> Option<&DnsFakeIpConfig> {
        self.servers.iter().find_map(DnsServer::as_fakeip)
    }

    /// Replace all non-FakeIP DNS servers with the given upstreams while preserving any FakeIP server.
    pub fn set_upstreams(&mut self, upstreams: impl IntoIterator<Item = DnsUpstream>) {
        let fakeip = self.fakeip().cloned();
        self.servers = upstreams.into_iter().map(DnsServer::from).collect();
        if let Some(fp) = fakeip {
            self.servers.push(DnsServer::FakeIp(fp));
        }
    }

    /// Append a DNS upstream server.
    pub fn push_upstream(&mut self, upstream: DnsUpstream) {
        self.servers.push(DnsServer::from(upstream));
    }

    /// Set or clear the FakeIP server configuration.
    pub fn set_fakeip(&mut self, fakeip: Option<DnsFakeIpConfig>) {
        self.servers.retain(|s| !matches!(s, DnsServer::FakeIp(_)));
        if let Some(fp) = fakeip {
            self.servers.push(DnsServer::FakeIp(fp));
        }
    }

    /// Return the configured standalone endpoint, or `None` when disabled.
    pub fn bind_endpoint(&self) -> Result<Option<DnsBindEndpoint>, DnsBindError> {
        if self.bind.is_empty() {
            Ok(None)
        } else {
            DnsBindEndpoint::parse(&self.bind).map(Some)
        }
    }

    pub fn client_subnet_mode(&self) -> Result<Option<DnsClientSubnet>, DnsClientSubnetError> {
        let value = self.client_subnet.trim();
        if value.is_empty() {
            return Ok(None);
        }
        if value.eq_ignore_ascii_case("auto") {
            return Ok(Some(DnsClientSubnet::Auto {
                target: DEFAULT_CLIENT_SUBNET_PROBE_TARGET,
            }));
        }
        let lowercase = value.to_ascii_lowercase();
        if lowercase.starts_with("auto(") && lowercase.ends_with(')') {
            let target = value[5..value.len() - 1]
                .trim()
                .parse::<Ipv4Addr>()
                .map_err(|_| DnsClientSubnetError::new(value))?;
            return Ok(Some(DnsClientSubnet::Auto { target }));
        }
        if let Ok(network) = value.parse::<Ipv4Net>() {
            return Ok(Some(DnsClientSubnet::Preset(network.trunc())));
        }
        let address = value
            .parse::<Ipv4Addr>()
            .map_err(|_| DnsClientSubnetError::new(value))?;
        Ok(Some(DnsClientSubnet::Preset(
            Ipv4Net::new(address, 32).expect("IPv4 /32 is valid"),
        )))
    }

    pub fn effective_client_subnet(&self) -> Result<Option<Ipv4Net>, DnsClientSubnetError> {
        Ok(match self.client_subnet_mode()? {
            Some(DnsClientSubnet::Preset(network)) => Some(network),
            Some(DnsClientSubnet::Auto { .. }) => self.resolved_client_subnet,
            None => None,
        })
    }
}

/// HTTP request method for DoH / DoH3 upstreams (RFC 8484).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum DohMethod {
    #[default]
    #[serde(alias = "post", alias = "Post")]
    Post,
    #[serde(alias = "get", alias = "Get")]
    Get,
}

impl DohMethod {
    pub fn is_post(&self) -> bool {
        *self == Self::Post
    }
}

pub(crate) const MANAGED_DOH_HEADERS: &[&str] = &[
    "host",
    "content-type",
    "content-length",
    "accept",
    "connection",
    "transfer-encoding",
    "keep-alive",
    "te",
    "trailer",
    "upgrade",
];

fn deserialize_doh_headers<'de, D>(deserializer: D) -> Result<BTreeMap<String, String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let mut headers =
        Option::<BTreeMap<String, String>>::deserialize(deserializer)?.unwrap_or_default();
    crate::node::headers::normalize(&mut headers).map_err(serde::de::Error::custom)?;
    Ok(headers)
}

/// A DNS upstream server.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DnsUpstream {
    pub name: String,
    pub address: String,
    #[serde(default)]
    pub protocol: DnsProtocol,
    #[serde(default)]
    pub tls_server_name: Option<String>,
    /// Outbound node/group to route this upstream through (e.g. `proxy`).
    ///
    /// dae syntax: `name: 'https://dns.google/dns-query' -> proxy`
    /// (legacy alias: `... outbound: proxy`). When set, queries go via the
    /// node/group instead of a direct connection.
    #[serde(default)]
    pub outbound: Option<String>,
    /// HTTP method (`POST` or `GET`) for DoH and DoH3 upstreams.
    #[serde(default, skip_serializing_if = "DohMethod::is_post")]
    pub method: DohMethod,
    /// Custom HTTP request headers for DoH and DoH3 upstreams (normalized lowercase keys).
    #[serde(
        default,
        deserialize_with = "deserialize_doh_headers",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub headers: BTreeMap<String, String>,
}

impl DnsUpstream {
    /// Parse `(strategy, member_tags)` for a [`DnsProtocol::Group`] upstream.
    pub fn group_spec(&self) -> (&str, Vec<&str>) {
        let (strategy, raw_members) = match self.address.split_once(':') {
            Some((s, m)) => (s.trim(), m),
            None => ("fallback", self.address.as_str()),
        };
        let strategy = if strategy.is_empty() {
            "fallback"
        } else {
            strategy
        };
        let members = raw_members
            .split(',')
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .collect();
        (strategy, members)
    }
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + serde::Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// DNS routing configuration.
///
/// Supports request/response rules and the legacy flat `rules` + `fallback`
/// format. [`Self::effective_request`] applies their shared compatibility
/// precedence for routing and policy identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRouting {
    /// New-style request routing rules (`dns.rules` and `dns.final` on the wire).
    #[serde(flatten)]
    pub request: DnsRequestRouting,
    /// New-style response routing rules (`dns.response` on the wire).
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "DnsResponseRouting::is_default"
    )]
    pub response: DnsResponseRouting,
    /// Legacy flat rules; [`Self::effective_request`] selects them only when
    /// new-style request rules are absent.
    #[serde(skip)]
    pub rules: Vec<DnsRule>,
    /// Legacy fallback upstream name.
    #[serde(skip, default = "default_fallback")]
    pub fallback: String,
}

fn default_fallback() -> String {
    "upstream".to_string()
}

impl Default for DnsRouting {
    fn default() -> Self {
        Self {
            request: DnsRequestRouting::default(),
            response: DnsResponseRouting::default(),
            rules: vec![],
            fallback: default_fallback(),
        }
    }
}

/// A legacy DNS routing rule (domain → upstream).
///
/// Kept as a type alias for backward compatibility. New code should
/// use [`DnsRequestRouting`] instead.
pub type DnsRule = DnsLegacyRule;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsLegacyRule {
    /// Domain pattern ("suffix:.cn" | "full:x" | "keyword:" | "regex:" | bare full)
    pub domain: String,
    /// Upstream name to route to
    pub upstream: String,
}

/// Request action: what to do with the DNS query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsRequestAction {
    /// Drop the query — return empty success answer.
    Reject,
    /// Bypass routing, send directly to the connection's original destination.
    AsIs,
    /// Answer locally with a persistent FakeIP from the configured pool.
    #[serde(rename = "fakeip", alias = "fake_ip")]
    FakeIp,
    /// Send to the named upstream.
    Upstream(String),
}

impl DnsRequestAction {
    /// Parse from a config token.
    pub fn parse(s: &str) -> Self {
        let trimmed = s.trim();
        if trimmed.eq_ignore_ascii_case("reject") {
            DnsRequestAction::Reject
        } else if trimmed.eq_ignore_ascii_case("asis") || trimmed.eq_ignore_ascii_case("as_is") {
            DnsRequestAction::AsIs
        } else if trimmed.eq_ignore_ascii_case("fakeip") {
            DnsRequestAction::FakeIp
        } else {
            DnsRequestAction::Upstream(trimmed.to_owned())
        }
    }
}

/// Response action: what to do with the DNS response.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsResponseAction {
    /// Accept the response as-is.
    #[default]
    Accept,
    /// Drop the response — return empty success answer (NODATA).
    Reject,
    /// Re-query the specified upstream.
    Upstream(String),
}

impl DnsResponseAction {
    /// Parse from a config token.
    pub fn parse(s: &str) -> Self {
        let trimmed = s.trim();
        if trimmed.eq_ignore_ascii_case("accept") {
            DnsResponseAction::Accept
        } else if trimmed.eq_ignore_ascii_case("reject") {
            DnsResponseAction::Reject
        } else {
            DnsResponseAction::Upstream(trimmed.to_owned())
        }
    }
}

/// How to match a domain name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsDomainMatcher {
    /// Exact full-domain match.
    Full(String),
    /// Dot-boundary suffix match (e.g. `.cn` matches `baidu.cn` but not `notcn`).
    Suffix(String),
    /// Case-sensitive substring match.
    Keyword(String),
    /// Regex match against the domain.
    Regex(String),
    /// geosite code — expanded at router build time.
    Geosite(String),
}

/// How to match a subscription tag, with group `subtag(...)` semantics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsTagMatcher {
    /// Case-sensitive whole-tag match.
    Exact(String),
    /// Case-sensitive substring match.
    Keyword(String),
    /// Regex match against the tag.
    Regex(String),
}

/// One AND-ed condition. Matchers within the condition are OR-ed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DnsCond {
    /// Match the query name.
    Qname {
        /// Negate this condition.
        #[serde(default)]
        not: bool,
        /// Domain matchers (OR-ed within).
        matchers: Vec<DnsDomainMatcher>,
    },
    /// Match the query type.
    Qtype {
        /// Negate this condition.
        #[serde(default)]
        not: bool,
        /// QTYPE values (OR-ed within).
        types: Vec<u16>,
    },
    /// Request only: match the client source address.
    Sip {
        /// Negate this condition.
        #[serde(default)]
        not: bool,
        /// IP hosts or CIDRs (OR-ed within).
        cidrs: Vec<String>,
    },
    /// Request only: match the subscription tags of the node whose server
    /// host is being resolved. Ordinary queries never match a rule holding it.
    Subtag {
        /// Negate this condition.
        #[serde(default)]
        not: bool,
        /// Tag matchers (OR-ed within).
        tags: Vec<DnsTagMatcher>,
    },
    /// Request only: match the active Clash mode name (case-insensitive).
    ClashMode {
        /// Negate this condition.
        #[serde(default)]
        not: bool,
        /// Mode names (OR-ed within).
        names: Vec<String>,
    },
    /// Response only: match the upstream that produced the answer.
    Upstream {
        /// Negate this condition.
        #[serde(default)]
        not: bool,
        /// Upstream names (OR-ed within).
        names: Vec<String>,
    },
    /// Response only: match answer IPs.
    Ip {
        /// Negate this condition.
        #[serde(default)]
        not: bool,
        /// CIDRs to match against.
        #[serde(default)]
        cidrs: Vec<String>,
        /// GeoIP codes to expand.
        #[serde(default)]
        geoip: Vec<String>,
    },
    /// Match against one or more `route.rule_set` tags (OR-ed within).
    RuleSet {
        /// Negate this condition.
        #[serde(default)]
        not: bool,
        /// Rule-set tags (OR-ed within).
        tags: Vec<String>,
        /// Accept empty answer IP lists when evaluating `ip_cidr` in response rules.
        #[serde(default)]
        ip_cidr_accept_empty: bool,
    },
}

/// A single request routing rule.
///
/// All conditions are AND-ed; first matching rule wins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRequestRule {
    /// Conditions that must all be true.
    pub conditions: Vec<DnsCond>,
    /// Action to take when all conditions match.
    pub action: DnsRequestAction,
}

impl Serialize for DnsRequestRule {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        let simple = self.conditions.len() == 1
            && matches!(
                &self.conditions[0],
                DnsCond::Qname { .. }
                    | DnsCond::Sip { .. }
                    | DnsCond::ClashMode { .. }
                    | DnsCond::Qtype { .. }
                    | DnsCond::RuleSet { .. }
            );
        if simple {
            match &self.conditions[0] {
                DnsCond::Qname { not, matchers } => {
                    let mut domain = Vec::new();
                    let mut domain_suffix = Vec::new();
                    let mut domain_keyword = Vec::new();
                    let mut domain_regex = Vec::new();
                    let mut geosite = Vec::new();
                    for m in matchers {
                        match m {
                            DnsDomainMatcher::Full(v) => domain.push(v.as_str()),
                            DnsDomainMatcher::Suffix(v) => domain_suffix.push(v.as_str()),
                            DnsDomainMatcher::Keyword(v) => domain_keyword.push(v.as_str()),
                            DnsDomainMatcher::Regex(v) => domain_regex.push(v.as_str()),
                            DnsDomainMatcher::Geosite(v) => geosite.push(v.as_str()),
                        }
                    }
                    if !domain.is_empty() {
                        map.serialize_entry("domain", &domain)?;
                    }
                    if !domain_suffix.is_empty() {
                        map.serialize_entry("domain_suffix", &domain_suffix)?;
                    }
                    if !domain_keyword.is_empty() {
                        map.serialize_entry("domain_keyword", &domain_keyword)?;
                    }
                    if !domain_regex.is_empty() {
                        map.serialize_entry("domain_regex", &domain_regex)?;
                    }
                    if !geosite.is_empty() {
                        map.serialize_entry("geosite", &geosite)?;
                    }
                    if *not {
                        map.serialize_entry("invert", not)?;
                    }
                }
                DnsCond::Sip { not, cidrs } => {
                    if !cidrs.is_empty() {
                        map.serialize_entry("source_ip_cidr", cidrs)?;
                    }
                    if *not {
                        map.serialize_entry("invert", not)?;
                    }
                }
                DnsCond::ClashMode { not, names } => {
                    if !names.is_empty() {
                        map.serialize_entry("clash_mode", names)?;
                    }
                    if *not {
                        map.serialize_entry("invert", not)?;
                    }
                }
                DnsCond::Qtype { not, types } => {
                    if !types.is_empty() {
                        map.serialize_entry("query_type", types)?;
                    }
                    if *not {
                        map.serialize_entry("invert", not)?;
                    }
                }
                DnsCond::RuleSet {
                    not,
                    tags,
                    ip_cidr_accept_empty,
                } => {
                    if !tags.is_empty() {
                        map.serialize_entry("rule_set", tags)?;
                    }
                    if *ip_cidr_accept_empty {
                        map.serialize_entry("rule_set_ip_cidr_accept_empty", ip_cidr_accept_empty)?;
                    }
                    if *not {
                        map.serialize_entry("invert", not)?;
                    }
                }
                _ => {}
            }
            match &self.action {
                DnsRequestAction::Reject => map.serialize_entry("action", "reject")?,
                DnsRequestAction::AsIs => map.serialize_entry("action", "as_is")?,
                DnsRequestAction::FakeIp => map.serialize_entry("action", "fakeip")?,
                DnsRequestAction::Upstream(s) => map.serialize_entry("server", s)?,
            }
        } else {
            if !self.conditions.is_empty() {
                map.serialize_entry("conditions", &self.conditions)?;
            }
            map.serialize_entry("action", &self.action)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for DnsRequestRule {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct DnsRequestRuleVisitor;

        impl<'de> Visitor<'de> for DnsRequestRuleVisitor {
            type Value = DnsRequestRule;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a DNS request routing rule object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut domain = Vec::new();
                let mut domain_suffix = Vec::new();
                let mut domain_keyword = Vec::new();
                let mut domain_regex = Vec::new();
                let mut geosite = Vec::new();
                let mut source_ip_cidr = Vec::new();
                let mut clash_mode = Vec::new();
                let mut rule_set = Vec::new();
                let mut rule_set_ip_cidr_accept_empty = false;
                let mut query_type = Vec::new();
                let mut invert = false;
                let mut server: Option<String> = None;
                let mut action_val: Option<serde_json::Value> = None;
                let mut conditions: Vec<DnsCond> = Vec::new();

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "domain" => domain = map.next_value::<StringOrVec>()?.into_vec(),
                        "domain_suffix" => {
                            domain_suffix = map.next_value::<StringOrVec>()?.into_vec();
                        }
                        "domain_keyword" => {
                            domain_keyword = map.next_value::<StringOrVec>()?.into_vec();
                        }
                        "domain_regex" => {
                            domain_regex = map.next_value::<StringOrVec>()?.into_vec();
                        }
                        "geosite" => geosite = map.next_value::<StringOrVec>()?.into_vec(),
                        "source_ip_cidr" => {
                            source_ip_cidr = map.next_value::<StringOrVec>()?.into_vec();
                        }
                        "clash_mode" => clash_mode = map.next_value::<StringOrVec>()?.into_vec(),
                        "rule_set" => rule_set = map.next_value::<StringOrVec>()?.into_vec(),
                        "rule_set_ip_cidr_accept_empty" | "rule_set_ipcidr_accept_empty" => {
                            rule_set_ip_cidr_accept_empty = map.next_value()?;
                        }
                        "query_type" => query_type = map.next_value::<QtypeList>()?.0,
                        "invert" => invert = map.next_value()?,
                        "server" => server = map.next_value()?,
                        "action" => action_val = map.next_value()?,
                        "conditions" => conditions = map.next_value()?,
                        _ => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }

                let action = if let Some(server) = server {
                    DnsRequestAction::Upstream(server)
                } else if let Some(action) = action_val {
                    match action {
                        serde_json::Value::String(s) if s == "reject" || s == "predefined" => {
                            DnsRequestAction::Reject
                        }
                        serde_json::Value::String(s) if s == "as_is" || s == "asis" => {
                            DnsRequestAction::AsIs
                        }
                        serde_json::Value::String(s) if s == "fakeip" => DnsRequestAction::FakeIp,
                        other => serde_json::from_value::<DnsRequestAction>(other)
                            .map_err(|_| serde::de::Error::custom("unsupported DNS rule action"))?,
                    }
                } else {
                    return Err(serde::de::Error::custom(
                        "DNS rule requires server or action",
                    ));
                };

                let conditions = if !conditions.is_empty() {
                    conditions
                } else {
                    let mut out = Vec::new();
                    let mut matchers = Vec::new();
                    for v in domain {
                        matchers.push(DnsDomainMatcher::Full(v));
                    }
                    for v in domain_suffix {
                        matchers.push(DnsDomainMatcher::Suffix(v));
                    }
                    for v in domain_keyword {
                        matchers.push(DnsDomainMatcher::Keyword(v));
                    }
                    for v in domain_regex {
                        matchers.push(DnsDomainMatcher::Regex(v));
                    }
                    for v in geosite {
                        matchers.push(DnsDomainMatcher::Geosite(v));
                    }
                    if !matchers.is_empty() {
                        out.push(DnsCond::Qname {
                            not: invert,
                            matchers,
                        });
                    }
                    if !source_ip_cidr.is_empty() {
                        out.push(DnsCond::Sip {
                            not: invert,
                            cidrs: source_ip_cidr,
                        });
                    }
                    if !clash_mode.is_empty() {
                        out.push(DnsCond::ClashMode {
                            not: invert,
                            names: clash_mode,
                        });
                    }
                    if !query_type.is_empty() {
                        out.push(DnsCond::Qtype {
                            not: invert,
                            types: query_type,
                        });
                    }
                    if !rule_set.is_empty() {
                        out.push(DnsCond::RuleSet {
                            not: invert,
                            tags: rule_set,
                            ip_cidr_accept_empty: rule_set_ip_cidr_accept_empty,
                        });
                    }
                    out
                };

                Ok(DnsRequestRule { conditions, action })
            }
        }

        deserializer.deserialize_map(DnsRequestRuleVisitor)
    }
}

/// A single response routing rule.
///
/// All conditions are AND-ed; first matching rule wins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsResponseRule {
    /// Conditions that must all be true.
    pub conditions: Vec<DnsCond>,
    /// Action to take when all conditions match.
    pub action: DnsResponseAction,
}

fn default_dns_request_fallback() -> DnsRequestAction {
    DnsRequestAction::Upstream("default".to_string())
}

fn unset_dns_request_fallback() -> DnsRequestAction {
    DnsRequestAction::Upstream(String::new())
}

fn serialize_dns_final_action<S: serde::Serializer>(
    action: &DnsRequestAction,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match action {
        DnsRequestAction::Reject => serializer.serialize_str("reject"),
        DnsRequestAction::AsIs => serializer.serialize_str("as_is"),
        DnsRequestAction::FakeIp => serializer.serialize_str("fakeip"),
        DnsRequestAction::Upstream(s) => serializer.serialize_str(s),
    }
}

fn deserialize_dns_final_action<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<DnsRequestAction, D::Error> {
    match serde_json::Value::deserialize(deserializer)? {
        serde_json::Value::String(s) => Ok(DnsRequestAction::parse(&s)),
        other => serde_json::from_value::<DnsRequestAction>(other)
            .map_err(|_| serde::de::Error::custom("invalid dns.final action")),
    }
}

/// Request routing: rules + fallback action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRequestRouting {
    /// Ordered list of rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<DnsRequestRule>,
    /// Fallback action when no rule matches. Default: `Upstream("default")`.
    #[serde(
        rename = "final",
        alias = "fallback",
        default = "unset_dns_request_fallback",
        serialize_with = "serialize_dns_final_action",
        deserialize_with = "deserialize_dns_final_action"
    )]
    pub fallback: DnsRequestAction,
}

impl Default for DnsRequestRouting {
    fn default() -> Self {
        Self {
            rules: vec![],
            fallback: default_dns_request_fallback(),
        }
    }
}

/// Response routing: rules + fallback action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsResponseRouting {
    /// Ordered list of rules.
    #[serde(default)]
    pub rules: Vec<DnsResponseRule>,
    /// Fallback action when no rule matches. Default: `Accept`.
    #[serde(default)]
    pub fallback: DnsResponseAction,
}

impl Default for DnsResponseRouting {
    fn default() -> Self {
        Self {
            rules: vec![],
            fallback: DnsResponseAction::Accept,
        }
    }
}

impl DnsResponseRouting {
    fn is_default(&self) -> bool {
        self.rules.is_empty() && self.fallback == DnsResponseAction::Accept
    }
}

enum RequestSource {
    Current,
    Legacy,
}

impl DnsRouting {
    /// Select request routing with legacy compatibility precedence.
    pub fn effective_request(&self) -> Cow<'_, DnsRequestRouting> {
        match self.request_source() {
            RequestSource::Current => Cow::Borrowed(&self.request),
            RequestSource::Legacy => Cow::Owned(self.convert_legacy_rules()),
        }
    }

    fn request_source(&self) -> RequestSource {
        if !self.request.rules.is_empty() {
            return RequestSource::Current;
        }
        if !self.rules.is_empty()
            || (matches!(&self.request.fallback, DnsRequestAction::Upstream(name) if name == "default")
                && !matches!(self.fallback.as_str(), "" | "upstream" | "default"))
        {
            RequestSource::Legacy
        } else {
            RequestSource::Current
        }
    }

    /// Convert legacy rules into request rules.
    pub fn convert_legacy_rules(&self) -> DnsRequestRouting {
        let mut rules = Vec::with_capacity(self.rules.len());
        for legacy in &self.rules {
            let (matcher, _) = parse_legacy_pattern(&legacy.domain);
            rules.push(DnsRequestRule {
                conditions: vec![DnsCond::Qname {
                    not: false,
                    matchers: vec![matcher],
                }],
                action: DnsRequestAction::Upstream(legacy.upstream.clone()),
            });
        }
        DnsRequestRouting {
            rules,
            fallback: DnsRequestAction::Upstream(self.fallback.clone()),
        }
    }
}

/// Parse a legacy rule pattern into a DnsDomainMatcher.
fn parse_legacy_pattern(pattern: &str) -> (DnsDomainMatcher, String) {
    if let Some(suffix) = pattern.strip_prefix("suffix:") {
        (
            DnsDomainMatcher::Suffix(suffix.to_string()),
            pattern.to_string(),
        )
    } else if let Some(keyword) = pattern.strip_prefix("keyword:") {
        (
            DnsDomainMatcher::Keyword(keyword.to_string()),
            pattern.to_string(),
        )
    } else if let Some(full) = pattern.strip_prefix("full:") {
        (
            DnsDomainMatcher::Full(full.to_string()),
            pattern.to_string(),
        )
    } else if let Some(regex_str) = pattern.strip_prefix("regex:") {
        (
            DnsDomainMatcher::Regex(regex_str.to_string()),
            pattern.to_string(),
        )
    } else {
        (
            DnsDomainMatcher::Full(pattern.to_string()),
            pattern.to_string(),
        )
    }
}

/// Parse a QTYPE token (e.g. "a", "AAAA", "https", "65") into a `u16`.
///
/// Returns `None` for unrecognised names.
pub fn parse_qtype_token(s: &str) -> Option<u16> {
    let s = s.trim();
    if let Ok(n) = s.parse::<u16>() {
        return Some(n);
    }

    match s.to_ascii_uppercase().as_str() {
        "A" => Some(1),
        "AAAA" => Some(28),
        "CNAME" => Some(5),
        "MX" => Some(15),
        "TXT" => Some(16),
        "NS" => Some(2),
        "PTR" => Some(12),
        "SOA" => Some(6),
        "SRV" => Some(33),
        "HTTPS" => Some(65),
        "SVCB" => Some(64),
        "ANY" | "*" => Some(255),
        _ => None,
    }
}

/// DNS resolution strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DnsStrategy {
    /// Prefer IPv4
    #[serde(alias = "preferipv4")]
    PreferIpv4,
    /// Prefer IPv6
    #[serde(alias = "preferipv6")]
    PreferIpv6,
    /// IPv4 only
    #[serde(alias = "ipv4only")]
    Ipv4Only,
    /// IPv6 only
    #[serde(alias = "ipv6only")]
    Ipv6Only,
    /// Both IPv4 and IPv6
    #[default]
    Both,
}

/// DNS cache configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsCacheConfig {
    /// Enable DNS cache
    #[serde(default = "crate::types::default_true")]
    pub enabled: bool,
    /// Cache TTL in seconds
    #[serde(default = "default_cache_ttl")]
    pub ttl: u64,
    /// Served-stale reply TTL in seconds; zero preserves cached wire TTLs.
    #[serde(default = "default_stale_reply_ttl")]
    pub stale_reply_ttl: u32,
    /// Maximum cache entries
    #[serde(default = "default_cache_size")]
    pub max_size: usize,
}

fn default_cache_ttl() -> u64 {
    600
}

fn default_stale_reply_ttl() -> u32 {
    30
}

fn default_cache_size() -> usize {
    10000
}

impl Default for DnsCacheConfig {
    fn default() -> Self {
        Self {
            enabled: crate::types::default_true(),
            ttl: default_cache_ttl(),
            stale_reply_ttl: default_stale_reply_ttl(),
            max_size: default_cache_size(),
        }
    }
}

fn default_dns_servers() -> Vec<DnsServer> {
    vec![DnsServer::Udp(PlainDnsServer {
        tag: "default".to_string(),
        server: "223.5.5.5".to_string(),
        server_port: Some(53),
        ..Default::default()
    })]
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            bind: String::new(),
            hosts: Vec::new(),
            client_subnet: String::new(),
            resolved_client_subnet: None,
            servers: default_dns_servers(),
            routing: DnsRouting::default(),
            strategy: DnsStrategy::Both,
            cache: DnsCacheConfig {
                enabled: true,
                ttl: 600,
                stale_reply_ttl: 30,
                max_size: 10000,
            },
            fixed_domain_ttl: HashMap::new(),
            independent_cache: false,
            reverse_mapping: false,
            disable_cache: false,
            disable_expire: false,
            cache_capacity: None,
            timeout: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_bind_endpoint(value: &str, tcp: bool, udp: bool, host: &str, port: u16) {
        let endpoint = DnsBindEndpoint::parse(value).unwrap();
        assert_eq!(endpoint.tcp_enabled(), tcp, "tcp flag for {value}");
        assert_eq!(endpoint.udp_enabled(), udp, "udp flag for {value}");
        assert_eq!(endpoint.host(), host, "host for {value}");
        assert_eq!(endpoint.port(), port, "port for {value}");
    }

    #[test]
    fn dns_bind_supported_forms_select_exact_transports() {
        assert_bind_endpoint("127.0.0.1:53", false, true, "127.0.0.1", 53);
        assert_bind_endpoint("[2001:db8::1]:0", false, true, "2001:db8::1", 0);
        assert_bind_endpoint("uDp://DNS.Example:0053", false, true, "dns.example", 53);
        assert_bind_endpoint("TCP://127.0.0.1:853", true, false, "127.0.0.1", 853);
        assert_bind_endpoint(
            "TcP+UdP://[2001:0DB8:0:0::1]:53",
            true,
            true,
            "2001:db8::1",
            53,
        );
        assert_bind_endpoint("udp://:0", false, true, "", 0);
    }

    #[test]
    fn dns_bind_bare_numeric_is_udp_and_semantically_canonical() {
        let bare_v4 = DnsBindEndpoint::parse("127.0.0.1:53").unwrap();
        let udp_v4 = DnsBindEndpoint::parse("UDP://127.0.0.1:0053").unwrap();
        assert_eq!(bare_v4, udp_v4);
        assert!(bare_v4.udp_enabled());
        assert!(!bare_v4.tcp_enabled());

        let bare_v6 = DnsBindEndpoint::parse("[2001:db8::1]:53").unwrap();
        let udp_v6 = DnsBindEndpoint::parse("udp://[2001:0db8:0:0::1]:53").unwrap();
        assert_eq!(bare_v6, udp_v6);
    }

    #[test]
    fn dns_bind_rejects_undocumented_or_malformed_forms() {
        for value in [
            "",
            "localhost:53",
            "udp://localhost",
            "udp://user@localhost:53",
            "udp://localhost:53/path",
            "udp://localhost:53?option=true",
            "udp://localhost:53#fragment",
            "tls://localhost:853",
            "udp+tcp://localhost:53",
            "tcp+udp+tcp://localhost:53",
            "udp://tcp://localhost:53",
            "udp://[::1:53",
            "udp://::1:53",
            "udp://[::1]53",
            "udp://[::1]:",
            "udp://localhost:http",
            "udp://localhost:+53",
            "udp://localhost:65536",
            "udp://[fe80::1%25lo]:53",
            " udp://localhost:53",
        ] {
            let error = DnsBindEndpoint::parse(value).unwrap_err();
            assert!(
                error.to_string().contains("dns.bind"),
                "error must identify dns.bind for {value:?}: {error}"
            );
        }
    }

    #[test]
    fn dns_bind_is_serde_defaulted_and_empty_disables_it() {
        let default = DnsConfig::default();
        assert!(default.bind.is_empty());
        assert_eq!(default.bind_endpoint().unwrap(), None);

        let missing: DnsConfig = serde_json::from_str("{}").unwrap();
        assert!(missing.bind.is_empty());
        assert_eq!(missing.bind_endpoint().unwrap(), None);

        let configured: DnsConfig =
            serde_json::from_str(r#"{"bind":"tcp+udp://localhost:53"}"#).unwrap();
        let endpoint = configured.bind_endpoint().unwrap().unwrap();
        assert!(endpoint.tcp_enabled());
        assert!(endpoint.udp_enabled());
        assert_eq!(endpoint.host(), "localhost");
        assert_eq!(endpoint.port(), 53);
    }

    #[test]
    fn dns_client_subnet_parses_fixed_and_auto_modes() {
        let mut config = DnsConfig::default();
        assert_eq!(config.client_subnet_mode().unwrap(), None);

        config.client_subnet = "203.0.113.9".into();
        assert_eq!(
            config.client_subnet_mode().unwrap(),
            Some(DnsClientSubnet::Preset("203.0.113.9/32".parse().unwrap()))
        );
        config.client_subnet = "198.51.100.9/24".into();
        assert_eq!(
            config.client_subnet_mode().unwrap(),
            Some(DnsClientSubnet::Preset("198.51.100.0/24".parse().unwrap()))
        );
        config.client_subnet = "auto".into();
        assert_eq!(
            config.client_subnet_mode().unwrap(),
            Some(DnsClientSubnet::Auto {
                target: DEFAULT_CLIENT_SUBNET_PROBE_TARGET
            })
        );
        config.client_subnet = "auto(9.9.9.9)".into();
        assert_eq!(
            config.client_subnet_mode().unwrap(),
            Some(DnsClientSubnet::Auto {
                target: Ipv4Addr::new(9, 9, 9, 9)
            })
        );
    }

    #[test]
    fn dns_client_subnet_rejects_ambiguous_values() {
        let mut config = DnsConfig::default();
        for value in ["auto()", "auto(dns.google)", "2001:db8::1", "192.0.2.1/33"] {
            config.client_subnet = value.into();
            assert!(config.client_subnet_mode().is_err(), "accepted {value}");
        }
    }

    #[test]
    fn resolved_client_subnet_is_runtime_only() {
        let config = DnsConfig {
            client_subnet: "auto".into(),
            resolved_client_subnet: Some("198.51.100.0/24".parse().unwrap()),
            ..Default::default()
        };

        let serialized = serde_json::to_value(&config).unwrap();
        assert!(serialized.get("resolved_client_subnet").is_none());
        let restored: DnsConfig = serde_json::from_value(serialized).unwrap();
        assert_eq!(restored.resolved_client_subnet, None);
        assert_eq!(restored.client_subnet, "auto");
    }

    #[test]
    fn hosts_sources_are_serde_defaulted_and_accept_legacy_true() {
        assert!(DnsConfig::default().hosts.is_empty());

        let enabled = serde_json::from_str::<DnsConfig>(r#"{"use_host":true}"#).unwrap();
        assert_eq!(enabled.hosts, [SYSTEM_HOSTS_PATH]);

        let sources = serde_json::from_str::<DnsConfig>(
            r#"{"use_host":["/etc/hosts","rules.txt","rules.txt"]}"#,
        )
        .unwrap();
        assert_eq!(sources.hosts, ["/etc/hosts", "rules.txt"]);
    }

    /// Regression: a `[dns]` section without `cache` must still get the
    /// documented defaults (max_size=10000). The derived `Default` used to
    /// produce max_size=0 which broke cache construction at runtime.
    #[test]
    fn missing_cache_section_uses_nonzero_defaults() {
        let cfg: DnsConfig = serde_json::from_str(
            r#"{"upstream":[{"name":"a","address":"223.5.5.5:53","protocol":"udp"}]}"#,
        )
        .unwrap();
        assert_eq!(cfg.cache.max_size, 10000);
        assert_eq!(cfg.cache.ttl, 600);
        assert!(cfg.cache.enabled);
    }

    #[test]
    fn test_default_dns_config_works() {
        let cfg = DnsConfig::default();
        assert_eq!(cfg.upstreams().len(), 1);
        assert_eq!(cfg.routing.fallback, "upstream");
        assert!(cfg.routing.request.rules.is_empty());
        assert!(cfg.routing.response.rules.is_empty());
        assert!(matches!(cfg.strategy, DnsStrategy::Both));
    }

    #[test]
    fn missing_strategy_uses_both_for_serde_configs() {
        let cfg: DnsConfig = serde_json::from_str(
            r#"{"upstream":[{"name":"a","address":"223.5.5.5:53","protocol":"udp"}]}"#,
        )
        .unwrap();
        assert!(matches!(cfg.strategy, DnsStrategy::Both));
    }

    #[test]
    fn test_parse_qtype_token() {
        assert_eq!(parse_qtype_token("A"), Some(1));
        assert_eq!(parse_qtype_token("aaaa"), Some(28));
        assert_eq!(parse_qtype_token("HTTPS"), Some(65));
        assert_eq!(parse_qtype_token("svcb"), Some(64));
        assert_eq!(parse_qtype_token("65"), Some(65));
        assert_eq!(parse_qtype_token("999"), Some(999));
        assert_eq!(parse_qtype_token("unknown"), None);
    }

    #[test]
    fn test_dns_request_action_parse() {
        assert_eq!(DnsRequestAction::parse("reject"), DnsRequestAction::Reject);
        assert_eq!(DnsRequestAction::parse("asis"), DnsRequestAction::AsIs);
        assert_eq!(
            DnsRequestAction::parse("alidns"),
            DnsRequestAction::Upstream("alidns".to_string())
        );
    }

    #[test]
    fn test_dns_response_action_parse() {
        assert_eq!(
            DnsResponseAction::parse("accept"),
            DnsResponseAction::Accept
        );
        assert_eq!(
            DnsResponseAction::parse("reject"),
            DnsResponseAction::Reject
        );
        assert_eq!(
            DnsResponseAction::parse("alidns"),
            DnsResponseAction::Upstream("alidns".to_string())
        );
    }

    #[test]
    fn test_legacy_rules_serde_backcompat() {
        let json = r#"{"domain":"suffix:.cn","upstream":"alidns"}"#;
        let rule: DnsLegacyRule = serde_json::from_str(json).unwrap();
        assert_eq!(rule.domain, "suffix:.cn");
        assert_eq!(rule.upstream, "alidns");
    }

    #[test]
    fn test_legacy_conversion() {
        let routing = DnsRouting {
            rules: vec![
                DnsLegacyRule {
                    domain: "suffix:.cn".into(),
                    upstream: "alidns".into(),
                },
                DnsLegacyRule {
                    domain: "full:google.com".into(),
                    upstream: "googledns".into(),
                },
            ],
            fallback: "default".into(),
            ..Default::default()
        };
        let converted = routing.convert_legacy_rules();
        assert_eq!(converted.rules.len(), 2);
        assert_eq!(
            converted.fallback,
            DnsRequestAction::Upstream("default".to_string())
        );
    }

    #[test]
    fn legacy_conversion_preserves_rule_order_and_matcher_kind() {
        let routing = DnsRouting {
            rules: vec![
                DnsLegacyRule {
                    domain: "suffix:.cn".into(),
                    upstream: "cn".into(),
                },
                DnsLegacyRule {
                    domain: "keyword:ads".into(),
                    upstream: "block".into(),
                },
                DnsLegacyRule {
                    domain: "full:example.com".into(),
                    upstream: "exact".into(),
                },
                DnsLegacyRule {
                    domain: "regex:^api\\\\.".into(),
                    upstream: "regex".into(),
                },
                DnsLegacyRule {
                    domain: "bare.example".into(),
                    upstream: "bare".into(),
                },
            ],
            ..Default::default()
        };

        let converted = routing.convert_legacy_rules();
        let actions = converted
            .rules
            .iter()
            .map(|rule| &rule.action)
            .collect::<Vec<_>>();
        assert_eq!(
            actions,
            vec![
                &DnsRequestAction::Upstream("cn".into()),
                &DnsRequestAction::Upstream("block".into()),
                &DnsRequestAction::Upstream("exact".into()),
                &DnsRequestAction::Upstream("regex".into()),
                &DnsRequestAction::Upstream("bare".into()),
            ]
        );

        fn matcher_kind(rule: &DnsRequestRule) -> &DnsDomainMatcher {
            match &rule.conditions[0] {
                DnsCond::Qname { matchers, .. } => &matchers[0],
                _ => panic!("legacy conversion must produce qname conditions"),
            }
        }
        assert!(matches!(
            matcher_kind(&converted.rules[0]),
            DnsDomainMatcher::Suffix(value) if value == ".cn"
        ));
        assert!(matches!(
            matcher_kind(&converted.rules[1]),
            DnsDomainMatcher::Keyword(value) if value == "ads"
        ));
        assert!(matches!(
            matcher_kind(&converted.rules[2]),
            DnsDomainMatcher::Full(value) if value == "example.com"
        ));
        assert!(matches!(
            matcher_kind(&converted.rules[3]),
            DnsDomainMatcher::Regex(value) if value == "^api\\\\."
        ));
        assert!(matches!(
            matcher_kind(&converted.rules[4]),
            DnsDomainMatcher::Full(value) if value == "bare.example"
        ));
    }

    #[test]
    fn zero_cache_size_remains_accepted_for_runtime_clamping() {
        let cfg: DnsConfig =
            serde_json::from_str(r#"{"cache":{"enabled":true,"ttl":0,"max_size":0}}"#).unwrap();
        assert_eq!(cfg.cache.max_size, 0);
        assert_eq!(cfg.cache.ttl, 0);
    }

    #[test]
    fn test_fixed_domain_ttl_serde() {
        let json = r#"{"upstream":[{"name":"a","address":"223.5.5.5:53","protocol":"udp"}],"fixed_domain_ttl":{"a.test":0,"b.test":300}}"#;
        let cfg: DnsConfig = serde_json::from_str(json).unwrap();
        assert_eq!(cfg.fixed_domain_ttl.get("a.test"), Some(&0u32));
        assert_eq!(cfg.fixed_domain_ttl.get("b.test"), Some(&300u32));
    }

    #[test]
    fn dns_server_typed_and_reject_unknown_fields() {
        let typed: DnsConfig = serde_json::from_str(
            r#"{"servers":[{"tag":"cf","type":"https","server":"1.1.1.1","detour":"direct"},{"tag":"loc","type":"local"},{"tag":"rc","type":"rcode","code":"NOERROR"}]}"#,
        )
        .unwrap();
        let typed_upstreams = typed.upstreams();
        assert_eq!(typed_upstreams.len(), 2);
        assert_eq!(typed_upstreams[0].protocol, DnsProtocol::Https);
        assert_eq!(typed_upstreams[1].protocol, DnsProtocol::Local);

        let cfg = crate::Config::from_json_str(
            r#"{"dns":{"servers":[
                {"tag":"sys","type":"local"},
                {"tag":"sd","type":"resolved","service":"systemd-resolved"},
                {"tag":"lan","type":"dhcp","interface":"eth0"},
                {"tag":"bonjour","type":"mdns"},
                {"tag":"grp","type":"group","servers":["sys","lan"],"strategy":"parallel"}
            ]}}"#,
        )
        .unwrap();
        let cfg_upstreams = cfg.dns.upstreams();
        assert_eq!(cfg_upstreams.len(), 5);
        assert_eq!(cfg_upstreams[0].protocol, DnsProtocol::Local);
        assert_eq!(cfg_upstreams[1].protocol, DnsProtocol::Resolved);
        assert_eq!(cfg_upstreams[2].protocol, DnsProtocol::Dhcp);
        assert_eq!(cfg_upstreams[2].address, "eth0");
        assert_eq!(cfg_upstreams[3].protocol, DnsProtocol::Mdns);
        assert_eq!(cfg_upstreams[4].protocol, DnsProtocol::Group);
        assert_eq!(
            cfg_upstreams[4].group_spec(),
            ("parallel", vec!["sys", "lan"])
        );
        assert_eq!(typed_upstreams[0].outbound.as_deref(), Some("direct"));

        for bad in [
            r#"{"servers":[{"tag":"cf","address":"https://1.1.1.1/dns-query","detour":"direct"}]}"#,
            r#"{"servers":[{"tag":"u","type":"udp","server":"1.1.1.1","tls":{"server_name":"a"}}]}"#,
            r#"{"servers":[{"tag":"t","type":"tls","server":"1.1.1.1","path":"/dns-query"}]}"#,
            r#"{"servers":[{"tag":"ts","type":"tailscale","server":"ts0","server_port":53}]}"#,
        ] {
            assert!(
                serde_json::from_str::<DnsConfig>(bad).is_err(),
                "expected rejection for {bad}"
            );
        }
    }

    #[test]
    fn fakeip_server_and_rule_roundtrip_and_validation() {
        let json = r#"{
            "servers": [
                {"tag": "cf", "type": "udp", "server": "1.1.1.1"},
                {"tag": "fp", "type": "fakeip", "inet4_range": "198.18.0.0/15", "inet6_range": "fc00::/18"}
            ],
            "rules": [
                {"domain_suffix": [".example"], "server": "fp"}
            ],
            "final": "cf"
        }"#;
        let mut cfg: DnsConfig = serde_json::from_str(json).expect("parse fakeip dns config");
        cfg.normalize();
        let fp = cfg.fakeip().expect("fakeip config present");
        assert_eq!(fp.tag, "fp");
        assert_eq!(
            fp.inet4_range,
            Some("198.18.0.0/15".parse::<Ipv4Net>().unwrap())
        );
        assert_eq!(
            fp.inet6_range,
            Some("fc00::/18".parse::<Ipv6Net>().unwrap())
        );
        assert_eq!(
            cfg.routing.request.rules[0].action,
            DnsRequestAction::FakeIp
        );

        let mut rt: DnsConfig =
            serde_json::from_value(serde_json::to_value(&cfg).unwrap()).unwrap();
        rt.normalize();
        assert_eq!(rt, cfg);

        for bad in [
            r#"{"servers":[{"tag":"fp","type":"fakeip"}]}"#,
            r#"{"servers":[{"tag":"fp","type":"fakeip","inet4_range":"198.18.0.1/32"}]}"#,
            r#"{"servers":[{"tag":"a","type":"fakeip","inet4_range":"198.18.0.0/15"},{"tag":"b","type":"fakeip","inet6_range":"fc00::/18"}]}"#,
        ] {
            assert!(
                serde_json::from_str::<DnsConfig>(bad).is_err(),
                "expected rejection for {bad}"
            );
        }
    }
}
