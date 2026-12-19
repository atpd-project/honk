use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::types::DnsProtocol;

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
