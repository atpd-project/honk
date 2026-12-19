use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};

use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use thiserror::Error;

mod bind;
mod routing;
mod server;
#[cfg(test)]
mod tests;
mod upstream;
mod validation;

pub use bind::{DnsBindEndpoint, DnsBindError, DnsBindTransport};
pub use routing::{
    DnsCond, DnsDomainMatcher, DnsRequestAction, DnsRequestRouting, DnsRequestRule,
    DnsResponseAction, DnsResponseRouting, DnsResponseRule, DnsRouting, DnsTagMatcher,
    parse_qtype_token,
};
pub use server::{
    DhcpDnsServer, DnsFakeIpConfig, DnsServer, DnsServerTlsConfig, DohDnsServer, GroupDnsServer,
    HostsDnsPredefinedValue, HostsDnsServer, LocalDnsServer, MdnsDnsServer, PlainDnsServer,
    RcodeDnsServer, ResolvedDnsServer, TailscaleDnsServer, TlsDnsServer,
};
pub(crate) use upstream::MANAGED_DOH_HEADERS;
pub use upstream::{DnsUpstream, DohMethod};

use routing::default_dns_request_fallback;
use server::deserialize_dns_servers;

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

pub(super) fn is_false(v: &bool) -> bool {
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
        self.servers.iter().any(|s| {
            !matches!(
                s,
                DnsServer::Rcode(_) | DnsServer::FakeIp(_) | DnsServer::Hosts(_)
            )
        })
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
