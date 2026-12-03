//! Tailnet ACL packet filter compiled from the control `MapResponse.PacketFilter(s)`.
//!
//! Tailscale enforces ACLs on the receiving node, so every new inbound flow must match a rule
//! here before the netstack accepts it. Until control sends a filter, everything is denied.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

pub const PROTO_ICMPV4: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;
pub const PROTO_ICMPV6: u8 = 58;

/// tailcfg's implicit `IPProto` when a rule lists none.
const DEFAULT_PROTOS: [u8; 4] = [PROTO_TCP, PROTO_UDP, PROTO_ICMPV4, PROTO_ICMPV6];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct WireFilterRule {
    #[serde(rename = "SrcIPs", default)]
    pub src_ips: Vec<String>,
    #[serde(rename = "DstPorts", default)]
    pub dst_ports: Vec<WireNetPortRange>,
    #[serde(rename = "IPProto", default)]
    pub ip_proto: Vec<i32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct WireNetPortRange {
    #[serde(rename = "IP", default)]
    pub ip: String,
    #[serde(rename = "Ports", default)]
    pub ports: WirePortRange,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub(crate) struct WirePortRange {
    #[serde(rename = "First", default)]
    pub first: u16,
    #[serde(rename = "Last", default)]
    pub last: u16,
}

/// Inclusive address range within one family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AddrRange {
    lo: IpAddr,
    hi: IpAddr,
}

impl AddrRange {
    fn contains(&self, ip: IpAddr) -> bool {
        match (self.lo, self.hi, ip) {
            (IpAddr::V4(lo), IpAddr::V4(hi), IpAddr::V4(ip)) => lo <= ip && ip <= hi,
            (IpAddr::V6(lo), IpAddr::V6(hi), IpAddr::V6(ip)) => lo <= ip && ip <= hi,
            _ => false,
        }
    }
}

/// Parse a tailcfg address selector: IP, CIDR, `a-b` range or `*`. `cap:` selectors and
/// unparsable entries match nothing.
fn parse_selector(raw: &str) -> Vec<AddrRange> {
    let raw = raw.trim();
    if raw == "*" {
        return vec![
            AddrRange {
                lo: Ipv4Addr::UNSPECIFIED.into(),
                hi: Ipv4Addr::BROADCAST.into(),
            },
            AddrRange {
                lo: Ipv6Addr::UNSPECIFIED.into(),
                hi: Ipv6Addr::from(u128::MAX).into(),
            },
        ];
    }
    if let Some((lo, hi)) = raw.split_once('-')
        && let (Ok(lo), Ok(hi)) = (lo.trim().parse::<IpAddr>(), hi.trim().parse::<IpAddr>())
        && lo.is_ipv4() == hi.is_ipv4()
    {
        return vec![AddrRange { lo, hi }];
    }
    if let Ok(net) = raw.parse::<IpNet>() {
        return vec![AddrRange {
            lo: net.network(),
            hi: net.broadcast(),
        }];
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return vec![AddrRange { lo: ip, hi: ip }];
    }
    Vec::new()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Rule {
    srcs: Vec<AddrRange>,
    dsts: Vec<(AddrRange, u16, u16)>,
    protos: Vec<u8>,
}

impl Rule {
    fn compile(wire: &WireFilterRule) -> Self {
        let protos = if wire.ip_proto.is_empty() {
            DEFAULT_PROTOS.to_vec()
        } else {
            wire.ip_proto
                .iter()
                .filter_map(|p| u8::try_from(*p).ok())
                .collect()
        };
        Self {
            srcs: wire
                .src_ips
                .iter()
                .flat_map(|s| parse_selector(s))
                .collect(),
            dsts: wire
                .dst_ports
                .iter()
                .flat_map(|d| {
                    parse_selector(&d.ip)
                        .into_iter()
                        .map(move |r| (r, d.ports.first, d.ports.last))
                })
                .collect(),
            protos,
        }
    }

    fn allows(&self, src: IpAddr, dst: IpAddr, proto: u8, dst_port: u16) -> bool {
        self.protos.contains(&proto)
            && self.srcs.iter().any(|r| r.contains(src))
            && self.dsts.iter().any(|(r, first, last)| {
                r.contains(dst)
                    && (!matches!(proto, PROTO_TCP | PROTO_UDP)
                        || (*first <= dst_port && dst_port <= *last))
            })
    }
}

/// Compiled tailnet packet filter. The default value denies everything.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PacketFilter {
    rules: Vec<Rule>,
}

impl PacketFilter {
    /// Whether a new inbound flow from `src` to `dst:dst_port` over IP protocol `proto` is allowed.
    pub fn allows(&self, src: IpAddr, dst: IpAddr, proto: u8, dst_port: u16) -> bool {
        self.rules
            .iter()
            .any(|r| r.allows(src, dst, proto, dst_port))
    }

    /// Build a filter from rules in tailcfg JSON form (used by tests and loopback fixtures).
    pub fn from_json(rules: &str) -> serde_json::Result<Self> {
        let wire: Vec<WireFilterRule> = serde_json::from_str(rules)?;
        Ok(Self {
            rules: wire.iter().map(Rule::compile).collect(),
        })
    }
}

/// Named filter state following tailcfg `PacketFilter` / `PacketFilters` update semantics.
#[derive(Debug, Default)]
pub(crate) struct FilterAccumulator {
    named: BTreeMap<String, Vec<Rule>>,
}

impl FilterAccumulator {
    /// Apply one `MapResponse`; returns whether the effective filter changed.
    pub(crate) fn apply(
        &mut self,
        base: Option<&[WireFilterRule]>,
        named: Option<&BTreeMap<String, Option<Vec<WireFilterRule>>>>,
    ) -> bool {
        let before = self.named.clone();
        if let Some(base) = base {
            self.named
                .insert("base".to_owned(), base.iter().map(Rule::compile).collect());
        }
        if let Some(named) = named {
            if matches!(named.get("*"), Some(None)) {
                self.named.clear();
            }
            for (key, rules) in named {
                match rules {
                    Some(rules) => {
                        self.named
                            .insert(key.clone(), rules.iter().map(Rule::compile).collect());
                    }
                    None => {
                        self.named.remove(key);
                    }
                }
            }
        }
        before != self.named
    }

    pub(crate) fn current(&self) -> PacketFilter {
        PacketFilter {
            rules: self.named.values().flatten().cloned().collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn default_filter_denies_everything() {
        assert!(!PacketFilter::default().allows(ip("100.64.0.2"), ip("100.64.0.1"), PROTO_TCP, 22));
    }

    #[test]
    fn rule_matches_source_destination_port_and_protocol() {
        let f = PacketFilter::from_json(
            r#"[{"SrcIPs":["100.64.0.2","100.64.1.0-100.64.1.9"],
                 "DstPorts":[{"IP":"10.0.0.0/24","Ports":{"First":80,"Last":443}}]},
                {"SrcIPs":["*"],"DstPorts":[{"IP":"*","Ports":{"First":53,"Last":53}}],"IPProto":[17]},
                {"SrcIPs":["cap:foo"],"DstPorts":[{"IP":"*","Ports":{"First":0,"Last":65535}}]}]"#,
        )
        .unwrap();
        assert!(f.allows(ip("100.64.0.2"), ip("10.0.0.5"), PROTO_TCP, 443));
        assert!(f.allows(ip("100.64.1.9"), ip("10.0.0.5"), PROTO_UDP, 80));
        assert!(!f.allows(ip("100.64.1.10"), ip("10.0.0.5"), PROTO_TCP, 80));
        assert!(!f.allows(ip("100.64.0.2"), ip("10.0.1.5"), PROTO_TCP, 80));
        assert!(!f.allows(ip("100.64.0.2"), ip("10.0.0.5"), PROTO_TCP, 22));
        assert!(f.allows(ip("fd7a::9"), ip("fd7a::1"), PROTO_UDP, 53));
        assert!(!f.allows(ip("fd7a::9"), ip("fd7a::1"), PROTO_TCP, 53));
    }

    #[test]
    fn named_filters_merge_and_clear() {
        let rule = |port: u16| WireFilterRule {
            src_ips: vec!["*".into()],
            dst_ports: vec![WireNetPortRange {
                ip: "*".into(),
                ports: WirePortRange {
                    first: port,
                    last: port,
                },
            }],
            ip_proto: Vec::new(),
        };
        let mut acc = FilterAccumulator::default();
        assert!(acc.apply(Some(&[rule(22)]), None));
        let mut named = BTreeMap::new();
        named.insert("extra".to_owned(), Some(vec![rule(80)]));
        assert!(acc.apply(None, Some(&named)));
        let f = acc.current();
        assert!(f.allows(ip("1.1.1.1"), ip("2.2.2.2"), PROTO_TCP, 22));
        assert!(f.allows(ip("1.1.1.1"), ip("2.2.2.2"), PROTO_TCP, 80));

        let mut clear = BTreeMap::new();
        clear.insert("*".to_owned(), None);
        assert!(acc.apply(None, Some(&clear)));
        assert_eq!(acc.current(), PacketFilter::default());
        acc.apply(Some(&[rule(22)]), None);
        acc.apply(Some(&[]), None);
        assert_eq!(
            acc.current(),
            PacketFilter::default(),
            "empty base filter blocks everything"
        );
    }
}
