use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use ipnet::{Ipv4Net, Ipv6Net};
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

/// FakeIP virtual DNS server settings (`servers[]` entry with `"type": "fakeip"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsFakeIpConfig {
    pub tag: String,
    pub inet4_range: Option<Ipv4Net>,
    pub inet6_range: Option<Ipv6Net>,
}

/// DNS configuration (`"dns"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsConfig {
    /// Standalone DNS listener endpoint. Empty disables the listener.
    pub bind: String,
    /// Ordered hosts sources loaded into one generation-pinned snapshot.
    pub hosts: Vec<String>,
    /// EDNS Client Subnet preset or automatic first-public-hop inference.
    pub client_subnet: String,
    /// Generation-pinned result of automatic inference; never serialized.
    pub resolved_client_subnet: Option<Ipv4Net>,
    pub upstream: Vec<DnsUpstream>,
    /// Optional FakeIP server configuration.
    pub fakeip: Option<DnsFakeIpConfig>,
    pub routing: DnsRouting,
    /// DNS request strategy
    pub strategy: DnsStrategy,
    /// Cache settings
    pub cache: DnsCacheConfig,
    /// Per-domain fixed TTL overrides. Key = domain, value = TTL seconds.
    /// A value of 0 means "never cache".
    pub fixed_domain_ttl: HashMap<String, u32>,
    /// Keep an independent DNS cache per upstream server (`sing-box` `dns.independent_cache`).
    pub independent_cache: bool,
    /// Store reverse IP→domain mappings for answered records (`sing-box` `dns.reverse_mapping`).
    pub reverse_mapping: bool,
    /// Disable DNS caching (`sing-box` `dns.disable_cache`).
    pub disable_cache: bool,
    /// Disable DNS cache TTL expiration (`sing-box` `dns.disable_expire`).
    pub disable_expire: bool,
    /// Optional DNS cache capacity (`sing-box` `dns.cache_capacity`).
    pub cache_capacity: Option<u32>,
    /// Optional default DNS query timeout duration string (`sing-box` `dns.timeout`).
    pub timeout: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct WireDnsServerTls {
    #[serde(rename = "enabled", default, skip_serializing)]
    _enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    server_name: Option<String>,
}

macro_rules! define_dns_server_wire {
    (
        struct $name:ident {
            $(
                $(#[$field_meta:meta])*
                $field:ident : $ty:ty
            ),* $(,)?
        }
    ) => {
        #[derive(Debug, Clone, Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        struct $name {
            #[serde(default, skip_serializing_if = "String::is_empty")]
            tag: String,
            $(
                $(#[$field_meta])*
                $field: $ty,
            )*
        }
    };
}

define_dns_server_wire! {
    struct PlainDnsServerWire {
        server: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        server_port: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detour: Option<String>,
        #[serde(default, skip_serializing)]
        method: DohMethod,
        #[serde(
            default,
            deserialize_with = "deserialize_wire_dns_headers",
            skip_serializing
        )]
        headers: BTreeMap<String, String>,
    }
}

define_dns_server_wire! {
    struct TlsDnsServerWire {
        server: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        server_port: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detour: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tls: Option<WireDnsServerTls>,
        #[serde(default, skip_serializing)]
        method: DohMethod,
        #[serde(
            default,
            deserialize_with = "deserialize_wire_dns_headers",
            skip_serializing
        )]
        headers: BTreeMap<String, String>,
    }
}

define_dns_server_wire! {
    struct DohDnsServerWire {
        server: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        server_port: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detour: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tls: Option<WireDnsServerTls>,
        #[serde(default, skip_serializing_if = "DohMethod::is_post")]
        method: DohMethod,
        #[serde(
            default,
            deserialize_with = "deserialize_wire_dns_headers",
            skip_serializing_if = "BTreeMap::is_empty"
        )]
        headers: BTreeMap<String, String>,
    }
}

define_dns_server_wire! {
    struct TailscaleDnsServerWire {
        server: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detour: Option<String>,
    }
}

define_dns_server_wire! {
    struct LocalDnsServerWire {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detour: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefer_go: Option<bool>,
    }
}

define_dns_server_wire! {
    struct ResolvedDnsServerWire {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        service: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detour: Option<String>,
    }
}

define_dns_server_wire! {
    struct DhcpDnsServerWire {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        interface: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detour: Option<String>,
    }
}

define_dns_server_wire! {
    struct MdnsDnsServerWire {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detour: Option<String>,
    }
}

define_dns_server_wire! {
    struct GroupDnsServerWire {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        servers: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        strategy: Option<String>,
    }
}

define_dns_server_wire! {
    struct RcodeDnsServerWire {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
    }
}

define_dns_server_wire! {
    struct FakeIpDnsServerWire {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        inet4_range: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        inet6_range: Option<String>,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum DnsServerWire {
    Udp(PlainDnsServerWire),
    Tcp(PlainDnsServerWire),
    Tls(TlsDnsServerWire),
    Https(DohDnsServerWire),
    H3(DohDnsServerWire),
    Quic(TlsDnsServerWire),
    Tailscale(TailscaleDnsServerWire),
    Local(LocalDnsServerWire),
    Resolved(ResolvedDnsServerWire),
    Dhcp(DhcpDnsServerWire),
    Mdns(MdnsDnsServerWire),
    Group(GroupDnsServerWire),
    Rcode(RcodeDnsServerWire),
    FakeIp(FakeIpDnsServerWire),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyDnsServerWire {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    tag: String,
    address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    detour: Option<String>,
    #[serde(default, skip_serializing_if = "DohMethod::is_post")]
    method: DohMethod,
    #[serde(
        default,
        deserialize_with = "deserialize_wire_dns_headers",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tls: Option<WireDnsServerTls>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
enum WireDnsServer {
    Typed(DnsServerWire),
    Legacy(LegacyDnsServerWire),
}

fn deserialize_wire_dns_headers<'de, D: serde::Deserializer<'de>>(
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

fn format_dns_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

impl WireDnsServer {
    fn from_upstream(u: &DnsUpstream) -> Self {
        let tls = u.tls_server_name.as_ref().map(|sni| WireDnsServerTls {
            _enabled: false,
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
        let typed = match u.protocol {
            DnsProtocol::Udp => DnsServerWire::Udp(PlainDnsServerWire {
                tag: u.name.clone(),
                server,
                server_port,
                detour: u.outbound.clone(),
                method: u.method,
                headers: u.headers.clone(),
            }),
            DnsProtocol::Tcp => DnsServerWire::Tcp(PlainDnsServerWire {
                tag: u.name.clone(),
                server,
                server_port,
                detour: u.outbound.clone(),
                method: u.method,
                headers: u.headers.clone(),
            }),
            DnsProtocol::Tls => DnsServerWire::Tls(TlsDnsServerWire {
                tag: u.name.clone(),
                server,
                server_port,
                detour: u.outbound.clone(),
                tls,
                method: u.method,
                headers: u.headers.clone(),
            }),
            DnsProtocol::Quic => DnsServerWire::Quic(TlsDnsServerWire {
                tag: u.name.clone(),
                server,
                server_port,
                detour: u.outbound.clone(),
                tls,
                method: u.method,
                headers: u.headers.clone(),
            }),
            DnsProtocol::Https => DnsServerWire::Https(DohDnsServerWire {
                tag: u.name.clone(),
                server,
                server_port,
                path,
                detour: u.outbound.clone(),
                tls,
                method: u.method,
                headers: u.headers.clone(),
            }),
            DnsProtocol::H3 => DnsServerWire::H3(DohDnsServerWire {
                tag: u.name.clone(),
                server,
                server_port,
                path,
                detour: u.outbound.clone(),
                tls,
                method: u.method,
                headers: u.headers.clone(),
            }),
            DnsProtocol::Tailscale => DnsServerWire::Tailscale(TailscaleDnsServerWire {
                tag: u.name.clone(),
                server,
                detour: u.outbound.clone(),
            }),
            DnsProtocol::Local => DnsServerWire::Local(LocalDnsServerWire {
                tag: u.name.clone(),
                detour: u.outbound.clone(),
                prefer_go: None,
            }),
            DnsProtocol::Resolved => DnsServerWire::Resolved(ResolvedDnsServerWire {
                tag: u.name.clone(),
                service: (!u.address.trim().is_empty() && u.address != "systemd-resolved")
                    .then(|| u.address.clone()),
                detour: u.outbound.clone(),
            }),
            DnsProtocol::Dhcp => DnsServerWire::Dhcp(DhcpDnsServerWire {
                tag: u.name.clone(),
                interface: (!u.address.trim().is_empty() && u.address != "auto")
                    .then(|| u.address.clone()),
                detour: u.outbound.clone(),
            }),
            DnsProtocol::Mdns => DnsServerWire::Mdns(MdnsDnsServerWire {
                tag: u.name.clone(),
                detour: u.outbound.clone(),
            }),
            DnsProtocol::Group => {
                let (strategy, members) = u.group_spec();
                DnsServerWire::Group(GroupDnsServerWire {
                    tag: u.name.clone(),
                    servers: members.into_iter().map(str::to_owned).collect(),
                    strategy: (strategy != "fallback").then(|| strategy.to_owned()),
                })
            }
        };
        Self::Typed(typed)
    }

    fn from_fakeip(f: &DnsFakeIpConfig) -> Self {
        Self::Typed(DnsServerWire::FakeIp(FakeIpDnsServerWire {
            tag: f.tag.clone(),
            inet4_range: f.inet4_range.map(|p| p.to_string()),
            inet6_range: f.inet6_range.map(|p| p.to_string()),
        }))
    }

    fn parse_fakeip_wire(w: FakeIpDnsServerWire) -> Result<DnsFakeIpConfig, &'static str> {
        let tag = if w.tag.trim().is_empty() {
            "fakeip".to_owned()
        } else {
            w.tag
        };
        let inet4_range = match w.inet4_range {
            Some(raw) => {
                let net = raw
                    .trim()
                    .parse::<Ipv4Net>()
                    .map_err(|_| "invalid fakeip inet4_range CIDR")?
                    .trunc();
                if net.prefix_len() > 30 {
                    return Err("fakeip inet4_range prefix length must be at most /30");
                }
                Some(net)
            }
            None => None,
        };
        let inet6_range = match w.inet6_range {
            Some(raw) => {
                let net = raw
                    .trim()
                    .parse::<Ipv6Net>()
                    .map_err(|_| "invalid fakeip inet6_range CIDR")?
                    .trunc();
                if net.prefix_len() > 126 {
                    return Err("fakeip inet6_range prefix length must be at most /126");
                }
                Some(net)
            }
            None => None,
        };
        if inet4_range.is_none() && inet6_range.is_none() {
            return Err("fakeip requires at least one of inet4_range or inet6_range");
        }
        Ok(DnsFakeIpConfig {
            tag,
            inet4_range,
            inet6_range,
        })
    }

    fn into_upstream(self) -> Result<Option<DnsUpstream>, &'static str> {
        match self {
            Self::Typed(typed) => match typed {
                DnsServerWire::Rcode(_) | DnsServerWire::FakeIp(_) => Ok(None),
                DnsServerWire::Local(w) => Ok(Some(DnsUpstream {
                    name: if w.tag.trim().is_empty() {
                        "local".to_owned()
                    } else {
                        w.tag
                    },
                    address: "local".to_owned(),
                    protocol: DnsProtocol::Local,
                    tls_server_name: None,
                    outbound: w.detour.filter(|d| !d.trim().is_empty()),
                    method: DohMethod::default(),
                    headers: BTreeMap::new(),
                })),
                DnsServerWire::Resolved(w) => Ok(Some(DnsUpstream {
                    name: if w.tag.trim().is_empty() {
                        "resolved".to_owned()
                    } else {
                        w.tag
                    },
                    address: w
                        .service
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| "systemd-resolved".to_owned()),
                    protocol: DnsProtocol::Resolved,
                    tls_server_name: None,
                    outbound: w.detour.filter(|d| !d.trim().is_empty()),
                    method: DohMethod::default(),
                    headers: BTreeMap::new(),
                })),
                DnsServerWire::Dhcp(w) => Ok(Some(DnsUpstream {
                    name: if w.tag.trim().is_empty() {
                        "dhcp".to_owned()
                    } else {
                        w.tag
                    },
                    address: w
                        .interface
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| "auto".to_owned()),
                    protocol: DnsProtocol::Dhcp,
                    tls_server_name: None,
                    outbound: w.detour.filter(|d| !d.trim().is_empty()),
                    method: DohMethod::default(),
                    headers: BTreeMap::new(),
                })),
                DnsServerWire::Mdns(w) => Ok(Some(DnsUpstream {
                    name: if w.tag.trim().is_empty() {
                        "mdns".to_owned()
                    } else {
                        w.tag
                    },
                    address: "224.0.0.251:5353".to_owned(),
                    protocol: DnsProtocol::Mdns,
                    tls_server_name: None,
                    outbound: w.detour.filter(|d| !d.trim().is_empty()),
                    method: DohMethod::default(),
                    headers: BTreeMap::new(),
                })),
                DnsServerWire::Group(w) => {
                    let strategy = w
                        .strategy
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("fallback");
                    let members = w
                        .servers
                        .into_iter()
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>()
                        .join(",");
                    Ok(Some(DnsUpstream {
                        name: w.tag,
                        address: format!("{strategy}:{members}"),
                        protocol: DnsProtocol::Group,
                        tls_server_name: None,
                        outbound: None,
                        method: DohMethod::default(),
                        headers: BTreeMap::new(),
                    }))
                }
                DnsServerWire::Udp(w) => Ok(Some(DnsUpstream {
                    name: w.tag,
                    address: format_dns_host_port(&w.server, w.server_port.unwrap_or(53)),
                    protocol: DnsProtocol::Udp,
                    tls_server_name: None,
                    outbound: w.detour.filter(|d| !d.trim().is_empty()),
                    method: w.method,
                    headers: w.headers,
                })),
                DnsServerWire::Tcp(w) => Ok(Some(DnsUpstream {
                    name: w.tag,
                    address: format_dns_host_port(&w.server, w.server_port.unwrap_or(53)),
                    protocol: DnsProtocol::Tcp,
                    tls_server_name: None,
                    outbound: w.detour.filter(|d| !d.trim().is_empty()),
                    method: w.method,
                    headers: w.headers,
                })),
                DnsServerWire::Tls(w) => Ok(Some(DnsUpstream {
                    name: w.tag,
                    address: format_dns_host_port(&w.server, w.server_port.unwrap_or(853)),
                    protocol: DnsProtocol::Tls,
                    tls_server_name: w.tls.and_then(|t| t.server_name),
                    outbound: w.detour.filter(|d| !d.trim().is_empty()),
                    method: w.method,
                    headers: w.headers,
                })),
                DnsServerWire::Quic(w) => Ok(Some(DnsUpstream {
                    name: w.tag,
                    address: format_dns_host_port(&w.server, w.server_port.unwrap_or(853)),
                    protocol: DnsProtocol::Quic,
                    tls_server_name: w.tls.and_then(|t| t.server_name),
                    outbound: w.detour.filter(|d| !d.trim().is_empty()),
                    method: w.method,
                    headers: w.headers,
                })),
                DnsServerWire::Https(w) => {
                    let path = w.path.as_deref().unwrap_or("/dns-query");
                    Ok(Some(DnsUpstream {
                        name: w.tag,
                        address: format!(
                            "https://{}{path}",
                            format_dns_host_port(&w.server, w.server_port.unwrap_or(443))
                        ),
                        protocol: DnsProtocol::Https,
                        tls_server_name: w.tls.and_then(|t| t.server_name),
                        outbound: w.detour.filter(|d| !d.trim().is_empty()),
                        method: w.method,
                        headers: w.headers,
                    }))
                }
                DnsServerWire::H3(w) => {
                    let path = w.path.as_deref().unwrap_or("/dns-query");
                    Ok(Some(DnsUpstream {
                        name: w.tag,
                        address: format!(
                            "https://{}{path}",
                            format_dns_host_port(&w.server, w.server_port.unwrap_or(443))
                        ),
                        protocol: DnsProtocol::H3,
                        tls_server_name: w.tls.and_then(|t| t.server_name),
                        outbound: w.detour.filter(|d| !d.trim().is_empty()),
                        method: w.method,
                        headers: w.headers,
                    }))
                }
                DnsServerWire::Tailscale(w) => Ok(Some(DnsUpstream {
                    name: w.tag,
                    address: w
                        .server
                        .strip_prefix("tailscale://")
                        .unwrap_or(&w.server)
                        .to_owned(),
                    protocol: DnsProtocol::Tailscale,
                    tls_server_name: None,
                    outbound: w.detour.filter(|d| !d.trim().is_empty()),
                    method: DohMethod::default(),
                    headers: BTreeMap::new(),
                })),
            },
            Self::Legacy(w) => {
                let trimmed = w.address.trim();
                if trimmed.is_empty() || trimmed == "rcode://success" {
                    return Ok(None);
                }
                let (address, protocol) = if trimmed == "local" || trimmed == "local://" {
                    ("local".to_owned(), DnsProtocol::Local)
                } else if let Some(rest) = trimmed.strip_prefix("resolved://") {
                    let svc = rest.trim();
                    (
                        if svc.is_empty() {
                            "systemd-resolved".to_owned()
                        } else {
                            svc.to_owned()
                        },
                        DnsProtocol::Resolved,
                    )
                } else if let Some(rest) = trimmed.strip_prefix("dhcp://") {
                    let iface = rest.trim();
                    (
                        if iface.is_empty() {
                            "auto".to_owned()
                        } else {
                            iface.to_owned()
                        },
                        DnsProtocol::Dhcp,
                    )
                } else if trimmed == "mdns" || trimmed.starts_with("mdns://") {
                    ("224.0.0.251:5353".to_owned(), DnsProtocol::Mdns)
                } else if let Some(rest) = trimmed.strip_prefix("group://") {
                    let spec = if rest.contains(':') {
                        rest.to_owned()
                    } else {
                        format!("fallback:{rest}")
                    };
                    (spec, DnsProtocol::Group)
                } else if let Some(rest) = trimmed.strip_prefix("udp://") {
                    (rest.to_owned(), DnsProtocol::Udp)
                } else if let Some(rest) = trimmed.strip_prefix("tcp://") {
                    (rest.to_owned(), DnsProtocol::Tcp)
                } else if let Some(rest) = trimmed.strip_prefix("tls://") {
                    (rest.to_owned(), DnsProtocol::Tls)
                } else if trimmed.starts_with("https://") {
                    (trimmed.to_owned(), DnsProtocol::Https)
                } else if let Some(rest) = trimmed.strip_prefix("h3://") {
                    (format!("https://{rest}"), DnsProtocol::H3)
                } else if let Some(rest) = trimmed.strip_prefix("quic://") {
                    (rest.to_owned(), DnsProtocol::Quic)
                } else if let Some(rest) = trimmed.strip_prefix("tailscale://") {
                    (rest.to_owned(), DnsProtocol::Tailscale)
                } else {
                    (trimmed.to_owned(), DnsProtocol::Udp)
                };
                Ok(Some(DnsUpstream {
                    name: w.tag,
                    address,
                    protocol,
                    tls_server_name: w.tls.and_then(|t| t.server_name),
                    outbound: w.detour.filter(|d| !d.trim().is_empty()),
                    method: w.method,
                    headers: w.headers,
                }))
            }
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct WireDnsRule {
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_string_or_vec"
    )]
    domain: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_string_or_vec"
    )]
    domain_suffix: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_string_or_vec"
    )]
    domain_keyword: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_string_or_vec"
    )]
    domain_regex: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_string_or_vec"
    )]
    geosite: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_string_or_vec"
    )]
    source_ip_cidr: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_string_or_vec"
    )]
    clash_mode: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_string_or_vec"
    )]
    rule_set: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "is_false",
        alias = "rule_set_ipcidr_accept_empty"
    )]
    rule_set_ip_cidr_accept_empty: bool,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_qtype_list"
    )]
    query_type: Vec<u16>,
    #[serde(default, skip_serializing_if = "is_false")]
    invert: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    action: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    conditions: Vec<DnsCond>,
}

fn deser_string_or_vec<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    match OneOrMany::deserialize(d)? {
        OneOrMany::One(s) => Ok(vec![s]),
        OneOrMany::Many(v) => Ok(v),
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

fn deser_qtype_list<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<u16>, D::Error> {
    match serde_json::Value::deserialize(d)? {
        serde_json::Value::Array(raw) => raw.into_iter().map(parse_qtype_value).collect(),
        single => Ok(vec![parse_qtype_value(single)?]),
    }
}

fn is_false(v: &bool) -> bool {
    !*v
}

impl WireDnsRule {
    fn from_request_rule(rule: &DnsRequestRule) -> Self {
        let mut out = Self::default();
        match &rule.action {
            DnsRequestAction::Reject => out.action = Some(serde_json::json!("reject")),
            DnsRequestAction::AsIs => out.action = Some(serde_json::json!("as_is")),
            DnsRequestAction::FakeIp => out.action = Some(serde_json::json!("fakeip")),
            DnsRequestAction::Upstream(s) => out.server = Some(s.clone()),
        }
        let simple_qname =
            rule.conditions.len() == 1 && matches!(&rule.conditions[0], DnsCond::Qname { .. });
        let simple_sip =
            rule.conditions.len() == 1 && matches!(&rule.conditions[0], DnsCond::Sip { .. });
        let simple_mode =
            rule.conditions.len() == 1 && matches!(&rule.conditions[0], DnsCond::ClashMode { .. });
        let simple_qtype =
            rule.conditions.len() == 1 && matches!(&rule.conditions[0], DnsCond::Qtype { .. });
        let simple_rule_set =
            rule.conditions.len() == 1 && matches!(&rule.conditions[0], DnsCond::RuleSet { .. });
        if simple_qname {
            if let DnsCond::Qname { not, matchers } = &rule.conditions[0] {
                out.invert = *not;
                for m in matchers {
                    match m {
                        DnsDomainMatcher::Full(v) => out.domain.push(v.clone()),
                        DnsDomainMatcher::Suffix(v) => out.domain_suffix.push(v.clone()),
                        DnsDomainMatcher::Keyword(v) => out.domain_keyword.push(v.clone()),
                        DnsDomainMatcher::Regex(v) => out.domain_regex.push(v.clone()),
                        DnsDomainMatcher::Geosite(v) => out.geosite.push(v.clone()),
                    }
                }
            }
        } else if simple_sip {
            if let DnsCond::Sip { not, cidrs } = &rule.conditions[0] {
                out.invert = *not;
                out.source_ip_cidr = cidrs.clone();
            }
        } else if simple_mode {
            if let DnsCond::ClashMode { not, names } = &rule.conditions[0] {
                out.invert = *not;
                out.clash_mode = names.clone();
            }
        } else if simple_qtype {
            if let DnsCond::Qtype { not, types } = &rule.conditions[0] {
                out.invert = *not;
                out.query_type = types.clone();
            }
        } else if simple_rule_set {
            if let DnsCond::RuleSet {
                not,
                tags,
                ip_cidr_accept_empty,
            } = &rule.conditions[0]
            {
                out.invert = *not;
                out.rule_set = tags.clone();
                out.rule_set_ip_cidr_accept_empty = *ip_cidr_accept_empty;
            }
        } else {
            out.conditions = rule.conditions.clone();
            out.server = None;
            out.action = serde_json::to_value(&rule.action).ok();
        }
        out
    }

    fn into_request_rule(self) -> Result<DnsRequestRule, &'static str> {
        let action = if let Some(server) = self.server {
            DnsRequestAction::Upstream(server)
        } else if let Some(action) = self.action {
            match action {
                serde_json::Value::String(s) if s == "reject" || s == "predefined" => {
                    DnsRequestAction::Reject
                }
                serde_json::Value::String(s) if s == "as_is" || s == "asis" => {
                    DnsRequestAction::AsIs
                }
                serde_json::Value::String(s) if s == "fakeip" => DnsRequestAction::FakeIp,
                other => serde_json::from_value::<DnsRequestAction>(other)
                    .map_err(|_| "unsupported DNS rule action")?,
            }
        } else {
            return Err("DNS rule requires server or action");
        };

        let conditions = if !self.conditions.is_empty() {
            self.conditions
        } else {
            let mut out = Vec::new();
            let mut matchers = Vec::new();
            for v in self.domain {
                matchers.push(DnsDomainMatcher::Full(v));
            }
            for v in self.domain_suffix {
                matchers.push(DnsDomainMatcher::Suffix(v));
            }
            for v in self.domain_keyword {
                matchers.push(DnsDomainMatcher::Keyword(v));
            }
            for v in self.domain_regex {
                matchers.push(DnsDomainMatcher::Regex(v));
            }
            for v in self.geosite {
                matchers.push(DnsDomainMatcher::Geosite(v));
            }
            if !matchers.is_empty() {
                out.push(DnsCond::Qname {
                    not: self.invert,
                    matchers,
                });
            }
            if !self.source_ip_cidr.is_empty() {
                out.push(DnsCond::Sip {
                    not: self.invert,
                    cidrs: self.source_ip_cidr,
                });
            }
            if !self.clash_mode.is_empty() {
                out.push(DnsCond::ClashMode {
                    not: self.invert,
                    names: self.clash_mode,
                });
            }
            if !self.query_type.is_empty() {
                out.push(DnsCond::Qtype {
                    not: self.invert,
                    types: self.query_type,
                });
            }
            if !self.rule_set.is_empty() {
                out.push(DnsCond::RuleSet {
                    not: self.invert,
                    tags: self.rule_set,
                    ip_cidr_accept_empty: self.rule_set_ip_cidr_accept_empty,
                });
            }
            out
        };
        Ok(DnsRequestRule { conditions, action })
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct WireDns {
    #[serde(skip_serializing_if = "String::is_empty")]
    bind: String,
    #[serde(
        alias = "hosts",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_host_sources"
    )]
    use_host: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    client_subnet: String,
    #[serde(default)]
    servers: Option<Vec<WireDnsServer>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    rules: Vec<WireDnsRule>,
    #[serde(rename = "final", default)]
    final_action: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "DnsResponseRouting::is_default")]
    response: DnsResponseRouting,
    #[serde(default)]
    strategy: DnsStrategy,
    #[serde(default)]
    cache: DnsCacheConfig,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    fixed_domain_ttl: HashMap<String, u32>,
    #[serde(default, skip_serializing_if = "is_false")]
    independent_cache: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    reverse_mapping: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    disable_cache: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    disable_expire: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cache_capacity: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    timeout: Option<String>,
}

impl Serialize for DnsConfig {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let fakeip_tag = self
            .fakeip
            .as_ref()
            .map(|f| f.tag.as_str())
            .unwrap_or("fakeip");
        let final_val = match &self.routing.request.fallback {
            DnsRequestAction::Reject => serde_json::Value::String("reject".into()),
            DnsRequestAction::AsIs => serde_json::Value::String("as_is".into()),
            DnsRequestAction::FakeIp => serde_json::Value::String(fakeip_tag.into()),
            DnsRequestAction::Upstream(s) => serde_json::Value::String(s.clone()),
        };
        let eff_req = self.routing.effective_request();
        let mut servers: Vec<WireDnsServer> = self
            .upstream
            .iter()
            .map(WireDnsServer::from_upstream)
            .collect();
        if let Some(fakeip) = &self.fakeip {
            servers.push(WireDnsServer::from_fakeip(fakeip));
        }
        let mut rules: Vec<WireDnsRule> = eff_req
            .rules
            .iter()
            .map(WireDnsRule::from_request_rule)
            .collect();
        for (idx, rule) in eff_req.rules.iter().enumerate() {
            if rule.action == DnsRequestAction::FakeIp
                && let Some(wire_rule) = rules.get_mut(idx)
            {
                wire_rule.action = None;
                wire_rule.server = Some(fakeip_tag.to_owned());
            }
        }
        WireDns {
            bind: self.bind.clone(),
            use_host: self.hosts.clone(),
            client_subnet: self.client_subnet.clone(),
            servers: Some(servers),
            rules,
            final_action: Some(final_val),
            response: self.routing.response.clone(),
            strategy: self.strategy,
            cache: self.cache.clone(),
            fixed_domain_ttl: self.fixed_domain_ttl.clone(),
            independent_cache: self.independent_cache,
            reverse_mapping: self.reverse_mapping,
            disable_cache: self.disable_cache,
            disable_expire: self.disable_expire,
            cache_capacity: self.cache_capacity,
            timeout: self.timeout.clone(),
        }
        .serialize(serializer)
    }
}

fn bind_fakeip_action(action: &mut DnsRequestAction, fakeip_tag: Option<&str>) {
    if let DnsRequestAction::Upstream(name) = action
        && fakeip_tag.is_some_and(|tag| tag == name)
    {
        *action = DnsRequestAction::FakeIp;
    }
}

impl<'de> Deserialize<'de> for DnsConfig {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = WireDns::deserialize(deserializer)?;
        let has_servers = wire.servers.is_some();
        let mut fakeip: Option<DnsFakeIpConfig> = None;
        let upstream = match wire.servers {
            Some(servers) => {
                let mut out = Vec::with_capacity(servers.len());
                for s in servers {
                    if let WireDnsServer::Typed(DnsServerWire::FakeIp(fp)) = s {
                        if fakeip.is_some() {
                            return Err(serde::de::Error::custom(
                                "multiple fakeip DNS servers are not supported",
                            ));
                        }
                        fakeip = Some(
                            WireDnsServer::parse_fakeip_wire(fp)
                                .map_err(serde::de::Error::custom)?,
                        );
                        continue;
                    }
                    if let Some(u) = s.into_upstream().map_err(serde::de::Error::custom)? {
                        out.push(u);
                    }
                }
                out
            }
            None => default_dns_upstreams(),
        };
        let fakeip_tag = fakeip.as_ref().map(|f| f.tag.as_str());
        let mut req_rules = Vec::with_capacity(wire.rules.len());
        for r in wire.rules {
            let mut rule = r.into_request_rule().map_err(serde::de::Error::custom)?;
            bind_fakeip_action(&mut rule.action, fakeip_tag);
            req_rules.push(rule);
        }
        let mut fallback = match wire.final_action {
            Some(serde_json::Value::String(s)) => DnsRequestAction::parse(&s),
            Some(other) => serde_json::from_value::<DnsRequestAction>(other)
                .map_err(|_| serde::de::Error::custom("invalid dns.final action"))?,
            None => {
                if has_servers {
                    upstream
                        .first()
                        .map(|u| DnsRequestAction::Upstream(u.name.clone()))
                        .unwrap_or_else(|| {
                            if fakeip.is_some() {
                                DnsRequestAction::FakeIp
                            } else {
                                default_dns_request_fallback()
                            }
                        })
                } else {
                    default_dns_request_fallback()
                }
            }
        };
        bind_fakeip_action(&mut fallback, fakeip_tag);
        let mut cache = wire.cache;
        if wire.disable_cache {
            cache.enabled = false;
        }
        if let Some(cap) = wire.cache_capacity
            && cap > 0
            && cache.max_size == default_cache_size()
        {
            cache.max_size = cap as usize;
        }
        Ok(Self {
            bind: wire.bind,
            hosts: wire.use_host,
            client_subnet: wire.client_subnet,
            resolved_client_subnet: None,
            upstream,
            fakeip,
            routing: DnsRouting {
                request: DnsRequestRouting {
                    rules: req_rules,
                    fallback,
                },
                response: wire.response,
                rules: Vec::new(),
                fallback: default_fallback(),
            },
            strategy: wire.strategy,
            cache,
            fixed_domain_ttl: wire.fixed_domain_ttl,
            independent_cache: wire.independent_cache,
            reverse_mapping: wire.reverse_mapping,
            disable_cache: wire.disable_cache,
            disable_expire: wire.disable_expire,
            cache_capacity: wire.cache_capacity,
            timeout: wire.timeout,
        })
    }
}

impl DnsConfig {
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
    /// New-style request routing rules.
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "DnsRequestRouting::is_default"
    )]
    pub request: DnsRequestRouting,
    /// New-style response routing rules.
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "DnsResponseRouting::is_default"
    )]
    pub response: DnsResponseRouting,
    /// Legacy flat rules; [`Self::effective_request`] selects them only when
    /// new-style request rules are absent.
    #[serde(default)]
    pub rules: Vec<DnsRule>,
    /// Legacy fallback upstream name.
    #[serde(default = "default_fallback")]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRequestRule {
    /// Conditions that must all be true.
    pub conditions: Vec<DnsCond>,
    /// Action to take when all conditions match.
    pub action: DnsRequestAction,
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

/// Request routing: rules + fallback action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRequestRouting {
    /// Ordered list of rules.
    #[serde(default)]
    pub rules: Vec<DnsRequestRule>,
    /// Fallback action when no rule matches. Default: `Upstream("default")`.
    #[serde(default = "default_dns_request_fallback")]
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

impl DnsRequestRouting {
    fn is_default(&self) -> bool {
        self.rules.is_empty()
            && matches!(&self.fallback, DnsRequestAction::Upstream(name) if name == "default")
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

fn default_dns_upstreams() -> Vec<DnsUpstream> {
    DnsConfig::default().upstream
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            bind: String::new(),
            hosts: Vec::new(),
            client_subnet: String::new(),
            resolved_client_subnet: None,
            upstream: vec![DnsUpstream {
                name: "default".to_string(),
                address: "223.5.5.5:53".to_string(),
                protocol: DnsProtocol::Udp,
                tls_server_name: None,
                outbound: None,
                ..Default::default()
            }],
            fakeip: None,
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
        assert_eq!(cfg.upstream.len(), 1);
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
        let json =
            r#"{"rules":[{"domain":"suffix:.cn","upstream":"alidns"}],"fallback":"default"}"#;
        let routing: DnsRouting = serde_json::from_str(json).unwrap();
        assert_eq!(routing.rules.len(), 1);
        assert_eq!(routing.rules[0].domain, "suffix:.cn");
        assert_eq!(routing.rules[0].upstream, "alidns");
        assert_eq!(routing.fallback, "default");
        // New request rules should be empty (legacy only)
        assert!(routing.request.rules.is_empty());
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
    fn dns_server_wire_typed_legacy_and_reject_unknown_fields() {
        let legacy: DnsConfig = serde_json::from_str(
            r#"{"servers":[{"tag":"cf","address":"https://1.1.1.1/dns-query","detour":"direct"},{"tag":"loc","type":"local"},{"tag":"rc","type":"rcode","code":"NOERROR"}]}"#,
        )
        .unwrap();
        assert_eq!(legacy.upstream.len(), 2);
        assert_eq!(legacy.upstream[0].protocol, DnsProtocol::Https);
        assert_eq!(legacy.upstream[1].protocol, DnsProtocol::Local);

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
        assert_eq!(cfg.dns.upstream.len(), 5);
        assert_eq!(cfg.dns.upstream[0].protocol, DnsProtocol::Local);
        assert_eq!(cfg.dns.upstream[1].protocol, DnsProtocol::Resolved);
        assert_eq!(cfg.dns.upstream[2].protocol, DnsProtocol::Dhcp);
        assert_eq!(cfg.dns.upstream[2].address, "eth0");
        assert_eq!(cfg.dns.upstream[3].protocol, DnsProtocol::Mdns);
        assert_eq!(cfg.dns.upstream[4].protocol, DnsProtocol::Group);
        assert_eq!(
            cfg.dns.upstream[4].group_spec(),
            ("parallel", vec!["sys", "lan"])
        );
        assert_eq!(legacy.upstream[0].outbound.as_deref(), Some("direct"));

        for bad in [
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
        let cfg: DnsConfig = serde_json::from_str(json).expect("parse fakeip dns config");
        let fp = cfg.fakeip.as_ref().expect("fakeip config present");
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

        let rt: DnsConfig = serde_json::from_value(serde_json::to_value(&cfg).unwrap()).unwrap();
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
