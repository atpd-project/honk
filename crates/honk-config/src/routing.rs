use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// skb mark bits reserved for datapath classification and pending decisions.
pub const DATAPATH_RESERVED_MARK_MASK: u32 = 0xc000_0000;

/// A routing rule that matches traffic and sends it to an outbound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutingRule {
    pub name: String,
    /// Match conditions
    pub condition: RoutingCondition,
    /// Outbound target
    pub outbound: RoutingOutbound,
    /// Priority (lower = higher priority)
    pub priority: u32,
    /// If true, this is a terminal "must" rule: matching it selects the
    /// outbound and tells the control plane to skip TLS/HTTP sniffing.
    pub must: bool,
    /// fwmark to set on matched connections (0 = no mark).
    pub mark: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct WireCondition {
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_string_or_list"
    )]
    domain: Vec<String>,
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_string_or_list"
    )]
    domain_suffix: Vec<String>,
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_string_or_list"
    )]
    domain_keyword: Vec<String>,
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_string_or_list"
    )]
    domain_regex: Vec<String>,
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_string_or_list"
    )]
    ip_cidr: Vec<String>,
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_string_or_list"
    )]
    source_ip_cidr: Vec<String>,
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_scalar_list"
    )]
    port: Vec<String>,
    #[serde(default, skip_serializing, deserialize_with = "deser_string_or_list")]
    port_range: Vec<String>,
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_scalar_list"
    )]
    source_port: Vec<String>,
    #[serde(default, skip_serializing, deserialize_with = "deser_string_or_list")]
    source_port_range: Vec<String>,
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_string_or_list"
    )]
    protocol: Vec<String>,
    #[serde(default, skip_serializing, deserialize_with = "deser_string_or_list")]
    network: Vec<String>,
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_string_or_list"
    )]
    process_name: Vec<String>,
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_string_or_list"
    )]
    mac: Vec<String>,
    #[serde(default, skip_serializing, deserialize_with = "deser_string_or_list")]
    source_mac_address: Vec<String>,
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_string_or_list"
    )]
    geoip: Vec<String>,
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_string_or_list"
    )]
    geosite: Vec<String>,
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_scalar_list"
    )]
    ip_version: Vec<String>,
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_scalar_list"
    )]
    dscp: Vec<String>,
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_string_or_list"
    )]
    clash_mode: Vec<String>,
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_string_or_list"
    )]
    inbound: Vec<String>,
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_string_or_list"
    )]
    inbound_type: Vec<String>,
    #[serde(
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_string_or_list"
    )]
    auth_user: Vec<String>,
    #[serde(
        default,
        alias = "uid",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_scalar_list"
    )]
    user_id: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_scalar_list"
    )]
    android_user: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_string_or_list"
    )]
    package_name: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_string_or_list"
    )]
    rule_set: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "is_false",
        alias = "rule_set_ipcidr_match_source"
    )]
    rule_set_ip_cidr_match_source: bool,
    #[serde(default, skip_serializing)]
    ip_is_private: bool,
    #[serde(default, skip_serializing)]
    source_ip_is_private: bool,
}

const PRIVATE_IP_CIDRS: &[&str] = &[
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
];

fn normalize_port_range(raw: String) -> String {
    raw.trim().replace(':', "-")
}

fn deser_string_or_list<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    match serde_json::Value::deserialize(d)? {
        serde_json::Value::String(s) => Ok(vec![s]),
        serde_json::Value::Array(items) => items
            .into_iter()
            .map(|v| match v {
                serde_json::Value::String(s) => Ok(s),
                _ => Err(serde::de::Error::custom(
                    "rule condition entries must be strings",
                )),
            })
            .collect(),
        _ => Err(serde::de::Error::custom(
            "rule condition must be a string or array of strings",
        )),
    }
}

fn deser_scalar_list<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    match serde_json::Value::deserialize(d)? {
        serde_json::Value::String(s) => Ok(vec![s]),
        serde_json::Value::Number(n) => Ok(vec![n.to_string()]),
        serde_json::Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    serde_json::Value::String(s) => out.push(s),
                    serde_json::Value::Number(n) => out.push(n.to_string()),
                    _ => {
                        return Err(serde::de::Error::custom(
                            "rule condition entries must be strings or integers",
                        ));
                    }
                }
            }
            Ok(out)
        }
        _ => Err(serde::de::Error::custom(
            "rule condition must be a string, integer, or array",
        )),
    }
}

impl WireCondition {
    fn from_positive(c: &RoutingCondition) -> Self {
        Self {
            domain: c.domain.clone(),
            domain_suffix: c.domain_suffix.clone(),
            domain_keyword: c.domain_keyword.clone(),
            domain_regex: c.domain_regex.clone(),
            ip_cidr: c.ip.clone(),
            source_ip_cidr: c.source_ip.clone(),
            port: c.port.clone(),
            port_range: Vec::new(),
            source_port: c.source_port.clone(),
            source_port_range: Vec::new(),
            protocol: c.protocol.clone(),
            network: Vec::new(),
            process_name: c.process_name.clone(),
            mac: c.mac.clone(),
            source_mac_address: Vec::new(),
            geoip: c.geo_ip.clone(),
            geosite: c.geosite.clone(),
            ip_version: c.ip_version.clone(),
            dscp: c.dscp.clone(),
            clash_mode: c.clash_mode.clone(),
            inbound: c.inbound.clone(),
            inbound_type: c.inbound_type.clone(),
            auth_user: c.auth_user.clone(),
            user_id: c.user_id.clone(),
            android_user: c.android_user.clone(),
            package_name: c.package_name.clone(),
            rule_set: c.rule_set.clone(),
            rule_set_ip_cidr_match_source: c.rule_set_ip_cidr_match_source,
            ip_is_private: false,
            source_ip_is_private: false,
        }
    }

    fn from_not(c: &RoutingNotCondition) -> Self {
        Self {
            domain: c.domain.clone(),
            domain_suffix: c.domain_suffix.clone(),
            domain_keyword: c.domain_keyword.clone(),
            domain_regex: c.domain_regex.clone(),
            ip_cidr: c.ip.clone(),
            source_ip_cidr: c.source_ip.clone(),
            port: c.port.clone(),
            port_range: Vec::new(),
            source_port: c.source_port.clone(),
            source_port_range: Vec::new(),
            protocol: c.protocol.clone(),
            network: Vec::new(),
            process_name: c.process_name.clone(),
            mac: c.mac.clone(),
            source_mac_address: Vec::new(),
            geoip: c.geo_ip.clone(),
            geosite: c.geosite.clone(),
            ip_version: c.ip_version.clone(),
            dscp: c.dscp.clone(),
            clash_mode: c.clash_mode.clone(),
            inbound: c.inbound.clone(),
            inbound_type: c.inbound_type.clone(),
            auth_user: c.auth_user.clone(),
            user_id: c.user_id.clone(),
            android_user: c.android_user.clone(),
            package_name: c.package_name.clone(),
            rule_set: c.rule_set.clone(),
            rule_set_ip_cidr_match_source: c.rule_set_ip_cidr_match_source,
            ip_is_private: false,
            source_ip_is_private: false,
        }
    }

    fn is_empty(&self) -> bool {
        self.domain.is_empty()
            && self.domain_suffix.is_empty()
            && self.domain_keyword.is_empty()
            && self.domain_regex.is_empty()
            && self.ip_cidr.is_empty()
            && self.source_ip_cidr.is_empty()
            && self.port.is_empty()
            && self.port_range.is_empty()
            && self.source_port.is_empty()
            && self.source_port_range.is_empty()
            && self.protocol.is_empty()
            && self.network.is_empty()
            && self.process_name.is_empty()
            && self.mac.is_empty()
            && self.source_mac_address.is_empty()
            && self.geoip.is_empty()
            && self.geosite.is_empty()
            && self.ip_version.is_empty()
            && self.dscp.is_empty()
            && self.clash_mode.is_empty()
            && self.inbound.is_empty()
            && self.inbound_type.is_empty()
            && self.auth_user.is_empty()
            && self.user_id.is_empty()
            && self.android_user.is_empty()
            && self.package_name.is_empty()
            && self.rule_set.is_empty()
            && !self.ip_is_private
            && !self.source_ip_is_private
    }

    fn normalize_sing_box_fields(&mut self) {
        self.protocol.append(&mut self.network);
        self.port
            .extend(self.port_range.drain(..).map(normalize_port_range));
        self.source_port
            .extend(self.source_port_range.drain(..).map(normalize_port_range));
        self.mac.append(&mut self.source_mac_address);
        if self.ip_is_private && !self.geoip.iter().any(|g| g == "private") {
            self.geoip.push("private".to_owned());
        }
        if self.source_ip_is_private {
            for cidr in PRIVATE_IP_CIDRS {
                if !self.source_ip_cidr.iter().any(|c| c == cidr) {
                    self.source_ip_cidr.push((*cidr).to_owned());
                }
            }
        }
    }

    fn into_positive(mut self) -> RoutingCondition {
        self.normalize_sing_box_fields();
        RoutingCondition {
            domain: self.domain,
            domain_suffix: self.domain_suffix,
            domain_keyword: self.domain_keyword,
            domain_regex: self.domain_regex,
            ip: self.ip_cidr,
            source_ip: self.source_ip_cidr,
            port: self.port,
            source_port: self.source_port,
            protocol: self.protocol,
            process_name: self.process_name,
            mac: self.mac,
            geo_ip: self.geoip,
            geosite: self.geosite,
            ip_version: self.ip_version,
            dscp: self.dscp,
            clash_mode: self.clash_mode,
            inbound: self.inbound,
            inbound_type: self.inbound_type,
            auth_user: self.auth_user,
            user_id: self.user_id,
            android_user: self.android_user,
            package_name: self.package_name,
            rule_set: self.rule_set,
            rule_set_ip_cidr_match_source: self.rule_set_ip_cidr_match_source,
            not: RoutingNotCondition::default(),
        }
    }

    fn into_not(mut self) -> RoutingNotCondition {
        self.normalize_sing_box_fields();
        RoutingNotCondition {
            domain: self.domain,
            domain_suffix: self.domain_suffix,
            domain_keyword: self.domain_keyword,
            domain_regex: self.domain_regex,
            ip: self.ip_cidr,
            source_ip: self.source_ip_cidr,
            port: self.port,
            source_port: self.source_port,
            protocol: self.protocol,
            process_name: self.process_name,
            mac: self.mac,
            geo_ip: self.geoip,
            geosite: self.geosite,
            ip_version: self.ip_version,
            dscp: self.dscp,
            clash_mode: self.clash_mode,
            inbound: self.inbound,
            inbound_type: self.inbound_type,
            auth_user: self.auth_user,
            user_id: self.user_id,
            android_user: self.android_user,
            package_name: self.package_name,
            rule_set: self.rule_set,
            rule_set_ip_cidr_match_source: self.rule_set_ip_cidr_match_source,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct WireRule {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    name: String,
    #[serde(flatten)]
    cond: WireCondition,
    #[serde(default, skip_serializing_if = "WireCondition::is_empty")]
    not: WireCondition,
    #[serde(default, skip_serializing_if = "is_false")]
    invert: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    outbound: Option<RoutingOutbound>,
    #[serde(default, skip_serializing)]
    action: Option<String>,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    priority: u32,
    #[serde(default, skip_serializing_if = "is_false")]
    must: bool,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    mark: u32,
}

fn is_false(v: &bool) -> bool {
    !*v
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

enum ParsedWireRule {
    Rule(Box<RoutingRule>),
    /// sing-box action with no honk-box routing equivalent; carries the
    /// action name so the drop can be reported instead of silent.
    ActionOnly(&'static str),
}

impl WireRule {
    fn from_rule(rule: &RoutingRule) -> Self {
        let pos = WireCondition::from_positive(&rule.condition);
        let neg = WireCondition::from_not(&rule.condition.not);
        if pos.is_empty() && !neg.is_empty() {
            Self {
                name: rule.name.clone(),
                cond: neg,
                not: WireCondition::default(),
                invert: true,
                outbound: Some(rule.outbound.clone()),
                action: None,
                priority: rule.priority,
                must: rule.must,
                mark: rule.mark,
            }
        } else {
            Self {
                name: rule.name.clone(),
                cond: pos,
                not: neg,
                invert: false,
                outbound: Some(rule.outbound.clone()),
                action: None,
                priority: rule.priority,
                must: rule.must,
                mark: rule.mark,
            }
        }
    }

    fn into_parsed(self) -> Result<ParsedWireRule, &'static str> {
        let outbound = match (self.outbound, self.action.as_deref()) {
            (Some(out), _) => out,
            (None, Some("reject")) => RoutingOutbound::Simple("block".to_owned()),
            (None, Some("direct")) => RoutingOutbound::Simple("direct".to_owned()),
            (None, Some("sniff")) => return Ok(ParsedWireRule::ActionOnly("sniff")),
            (None, Some("resolve")) => return Ok(ParsedWireRule::ActionOnly("resolve")),
            (None, Some("hijack-dns")) => {
                return Ok(ParsedWireRule::ActionOnly("hijack-dns"));
            }
            (None, Some("route-options")) => {
                return Ok(ParsedWireRule::ActionOnly("route-options"));
            }
            (None, Some(_)) => return Err("unsupported route rule action"),
            (None, None) => return Err("route rule requires outbound or action"),
        };
        let mut condition = if self.invert {
            RoutingCondition {
                not: self.cond.into_not(),
                ..Default::default()
            }
        } else {
            self.cond.into_positive()
        };
        if !self.not.is_empty() {
            condition.not = self.not.into_not();
        }
        Ok(ParsedWireRule::Rule(Box::new(RoutingRule {
            name: self.name,
            condition,
            outbound,
            priority: self.priority,
            must: self.must,
            mark: self.mark,
        })))
    }
}

impl Serialize for RoutingRule {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        WireRule::from_rule(self).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for RoutingRule {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = WireRule::deserialize(deserializer)?;
        match wire.into_parsed().map_err(serde::de::Error::custom)? {
            ParsedWireRule::Rule(rule) => Ok(*rule),
            ParsedWireRule::ActionOnly(_) => Err(serde::de::Error::custom(
                "action-only rule cannot be deserialized as standalone RoutingRule",
            )),
        }
    }
}

/// Conditions for matching traffic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct RoutingCondition {
    #[serde(default)]
    pub domain: Vec<String>,
    #[serde(default)]
    pub domain_suffix: Vec<String>,
    #[serde(default)]
    pub domain_keyword: Vec<String>,
    #[serde(default)]
    pub domain_regex: Vec<String>,
    #[serde(default)]
    pub ip: Vec<String>,
    #[serde(default)]
    pub source_ip: Vec<String>,
    #[serde(default)]
    pub port: Vec<String>,
    #[serde(default)]
    pub source_port: Vec<String>,
    #[serde(default)]
    pub protocol: Vec<String>,
    #[serde(default)]
    pub process_name: Vec<String>,
    #[serde(default)]
    pub mac: Vec<String>,
    #[serde(default)]
    pub geo_ip: Vec<String>,
    #[serde(default)]
    pub geosite: Vec<String>,
    #[serde(default)]
    pub ip_version: Vec<String>,
    #[serde(default)]
    pub dscp: Vec<String>,
    /// Active Clash mode names (`clash_mode(...)`), matched case-insensitively.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clash_mode: Vec<String>,
    /// Inbound listener tags (`inbound(...)`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inbound: Vec<String>,
    /// Inbound listener types (`inbound_type(...)`), matched case-insensitively.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inbound_type: Vec<String>,
    /// Authenticated inbound user names (`auth_user(...)`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auth_user: Vec<String>,
    /// Process numeric user IDs (`user_id` / `uid`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub user_id: Vec<String>,
    /// Android multi-user profile IDs (`android_user`, derived as `uid / 100000`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub android_user: Vec<String>,
    /// Android application package names (`package_name`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_name: Vec<String>,
    /// `sing-box` rule-set tags (`rule_set: ["geosite-cn", ...]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_set: Vec<String>,
    /// Match `ip_cidr` inside referenced `rule_set`s against source IP instead of destination IP.
    #[serde(default, skip_serializing_if = "is_false")]
    pub rule_set_ip_cidr_match_source: bool,
    /// Negated matchers (dae `!matcher(...)`): a rule matches iff every
    /// positive matcher matches and none of these do.
    #[serde(default)]
    pub not: RoutingNotCondition,
}

/// Negated matcher set of a routing rule, mirroring [`RoutingCondition`]
/// field for field. Kept as a separate struct so existing serde configs
/// without a `not` key keep parsing unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct RoutingNotCondition {
    #[serde(default)]
    pub domain: Vec<String>,
    #[serde(default)]
    pub domain_suffix: Vec<String>,
    #[serde(default)]
    pub domain_keyword: Vec<String>,
    #[serde(default)]
    pub domain_regex: Vec<String>,
    #[serde(default)]
    pub ip: Vec<String>,
    #[serde(default)]
    pub source_ip: Vec<String>,
    #[serde(default)]
    pub port: Vec<String>,
    #[serde(default)]
    pub source_port: Vec<String>,
    #[serde(default)]
    pub protocol: Vec<String>,
    #[serde(default)]
    pub process_name: Vec<String>,
    #[serde(default)]
    pub mac: Vec<String>,
    #[serde(default)]
    pub geo_ip: Vec<String>,
    #[serde(default)]
    pub geosite: Vec<String>,
    #[serde(default)]
    pub ip_version: Vec<String>,
    #[serde(default)]
    pub dscp: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clash_mode: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inbound: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inbound_type: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auth_user: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub user_id: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub android_user: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_name: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_set: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub rule_set_ip_cidr_match_source: bool,
}

impl RoutingCondition {
    fn matchers(&self) -> impl Iterator<Item = (&'static str, &[String])> {
        [
            ("domain", self.domain.as_slice()),
            ("suffix", self.domain_suffix.as_slice()),
            ("keyword", self.domain_keyword.as_slice()),
            ("regex", self.domain_regex.as_slice()),
            ("geosite", self.geosite.as_slice()),
            ("dip", self.ip.as_slice()),
            ("geoip", self.geo_ip.as_slice()),
            ("src_ip", self.source_ip.as_slice()),
            ("dport", self.port.as_slice()),
            ("sport", self.source_port.as_slice()),
            ("protocol", self.protocol.as_slice()),
            ("process", self.process_name.as_slice()),
            ("smac", self.mac.as_slice()),
            ("ip_version", self.ip_version.as_slice()),
            ("dscp", self.dscp.as_slice()),
            ("clash_mode", self.clash_mode.as_slice()),
            ("inbound", self.inbound.as_slice()),
            ("inbound_type", self.inbound_type.as_slice()),
            ("auth_user", self.auth_user.as_slice()),
            ("user_id", self.user_id.as_slice()),
            ("android_user", self.android_user.as_slice()),
            ("package_name", self.package_name.as_slice()),
            ("rule_set", self.rule_set.as_slice()),
        ]
        .into_iter()
        .filter(|(_, values)| !values.is_empty())
    }

    /// Clash-style `(rule, rulePayload)` pair for connection metadata.
    pub fn clash_rule_parts(&self) -> Option<(&'static str, String)> {
        self.matchers()
            .next()
            .map(|(kind, values)| (kind, values.join(",")))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ClashRuleDisplay<'a> {
    Simple {
        rule_type: &'static str,
        payload: String,
    },
    Complex {
        payload: &'a str,
    },
    Match,
}

impl ClashRuleDisplay<'_> {
    pub fn rule_type(&self) -> &'static str {
        match self {
            Self::Simple { rule_type, .. } => rule_type,
            Self::Complex { .. } => "complex",
            Self::Match => "match",
        }
    }

    pub fn payload(&self) -> &str {
        match self {
            Self::Simple { payload, .. } => payload,
            Self::Complex { payload } => payload,
            Self::Match => "",
        }
    }
}

fn clash_api_rule_type(kind: &'static str) -> &'static str {
    match kind {
        "suffix" => "domain-suffix",
        "keyword" => "domain-keyword",
        "regex" => "domain-regex",
        "dip" => "ip-cidr",
        "src_ip" => "src-ip-cidr",
        "dport" => "dst-port",
        "sport" => "src-port",
        "process" => "process-name",
        "smac" => "src-mac",
        "ip_version" => "ip-version",
        "clash_mode" => "clash-mode",
        "inbound_type" => "inbound-type",
        "auth_user" => "auth-user",
        "user_id" => "user-id",
        "android_user" => "android-user",
        "package_name" => "package-name",
        "rule_set" => "rule-set",
        other => other,
    }
}

/// A routing target: one group tag or the built-in `direct`/`block`.
/// `Config::validate` rejects bare node names (they have no eBPF outbound id);
/// partially wired chain/balancer variants were removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RoutingOutbound {
    Simple(String),
}

impl RoutingOutbound {
    pub fn as_str(&self) -> &str {
        let Self::Simple(name) = self;
        name
    }
}

/// `sing-box`-compatible rule-set entry under `route.rule_set`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct RuleSetConfig {
    pub tag: String,
    #[serde(rename = "type", default = "default_rule_set_type")]
    pub kind: String,
    #[serde(default = "default_rule_set_format")]
    pub format: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    /// Optional local seed file used when `type == "remote"` and no cached copy exists yet.
    /// Mutually exclusive with `path` (matches `sing-box` `RemoteRuleSet.InitialPath`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub initial_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub download_detour: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub update_interval: String,
    /// Inline headless rules when `type == "inline"`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<serde_json::Value>,
}

fn default_rule_set_type() -> String {
    "local".to_string()
}

fn default_rule_set_format() -> String {
    "binary".to_string()
}

/// `sing-box` `route.default_domain_resolver` value (either a DNS server tag
/// string or an options object).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum DomainResolverConfig {
    Server(String),
    Options(DomainResolverOptions),
}

impl DomainResolverConfig {
    pub fn server(&self) -> &str {
        match self {
            Self::Server(tag) => tag.as_str(),
            Self::Options(opts) => opts.server.as_str(),
        }
    }
}

impl RoutingConfig {
    pub fn default_domain_resolver_server(&self) -> &str {
        self.default_domain_resolver
            .as_ref()
            .map(DomainResolverConfig::server)
            .unwrap_or("")
    }
}

/// Structured form of `sing-box` `route.default_domain_resolver`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DomainResolverOptions {
    pub server: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strategy: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub disable_cache: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rewrite_ttl: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_subnet: Option<String>,
}

/// Routing configuration (`"route"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutingConfig {
    /// Routing rules
    pub rules: Vec<RoutingRule>,
    /// Declared `sing-box` rule-sets (`.srs` binary or source) referenced by `rule_set` matchers.
    pub rule_set: Vec<RuleSetConfig>,
    /// Default outbound when no rules match
    pub default_outbound: String,
    /// Makes the fallback action terminal, like a matched `must` rule.
    pub default_must: bool,
    /// Fallback direct mark (0 = no mark).
    pub default_mark: u32,
    /// Enable process discovery for `process_name` / `process_path` rules (`sing-box` `route.find_process`).
    pub find_process: bool,
    /// Automatically bind to the default outbound interface (`sing-box` `route.auto_detect_interface`).
    pub auto_detect_interface: bool,
    /// Accept Android VPN traffic (`sing-box` `route.override_android_vpn`).
    pub override_android_vpn: bool,
    /// Explicit default outbound interface (`sing-box` `route.default_interface`).
    pub default_interface: Option<String>,
    /// Default DNS server used to resolve domain names in outbound dialers (`sing-box` `route.default_domain_resolver`).
    pub default_domain_resolver: Option<DomainResolverConfig>,
    /// Default network strategy (`sing-box` `route.default_network_strategy`).
    pub default_network_strategy: Option<String>,
    /// Preferred outbound interface types (`sing-box` `route.default_network_type`).
    pub default_network_type: Vec<String>,
    /// Fallback outbound interface types (`sing-box` `route.default_fallback_network_type`).
    pub default_fallback_network_type: Vec<String>,
    /// Delay before falling back to secondary network types (`sing-box` `route.default_fallback_delay`).
    pub default_fallback_delay: Option<String>,
    /// Default named HTTP client tag (`sing-box` `route.default_http_client`).
    pub default_http_client: Option<String>,
    /// Default domain matching strategy (`sing-box` `route.default_domain_match_strategy`).
    pub default_domain_match_strategy: Option<String>,
    complex_rule_sources: HashMap<String, String>,
    /// Action-only rules dropped while parsing, as (one-based rule
    /// ordinal, action name); the config loader turns these into
    /// warnings so the drop is not silent. Never serialized.
    pub(crate) dropped_action_only_rules: Vec<(usize, &'static str)>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct WireRouting {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    rules: Vec<WireRule>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    rule_set: Vec<RuleSetConfig>,
    #[serde(rename = "final", default = "default_outbound")]
    final_outbound: String,
    #[serde(skip_serializing_if = "is_false")]
    default_must: bool,
    #[serde(skip_serializing_if = "is_zero_u32")]
    default_mark: u32,
    #[serde(skip_serializing_if = "is_false")]
    find_process: bool,
    #[serde(skip_serializing_if = "is_false")]
    auto_detect_interface: bool,
    #[serde(skip_serializing_if = "is_false")]
    override_android_vpn: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    default_interface: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    default_domain_resolver: Option<DomainResolverConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    default_network_strategy: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_string_or_list"
    )]
    default_network_type: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_string_or_list"
    )]
    default_fallback_network_type: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    default_fallback_delay: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    default_http_client: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    default_domain_match_strategy: Option<String>,
}

impl Serialize for RoutingConfig {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        WireRouting {
            rules: self.rules.iter().map(WireRule::from_rule).collect(),
            rule_set: self.rule_set.clone(),
            final_outbound: self.default_outbound.clone(),
            default_must: self.default_must,
            default_mark: self.default_mark,
            find_process: self.find_process,
            auto_detect_interface: self.auto_detect_interface,
            override_android_vpn: self.override_android_vpn,
            default_interface: self.default_interface.clone(),
            default_domain_resolver: self.default_domain_resolver.clone(),
            default_network_strategy: self.default_network_strategy.clone(),
            default_network_type: self.default_network_type.clone(),
            default_fallback_network_type: self.default_fallback_network_type.clone(),
            default_fallback_delay: self.default_fallback_delay.clone(),
            default_http_client: self.default_http_client.clone(),
            default_domain_match_strategy: self.default_domain_match_strategy.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for RoutingConfig {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = WireRouting::deserialize(deserializer)?;
        let mut rules = Vec::with_capacity(wire.rules.len());
        let mut dropped_action_only_rules = Vec::new();
        for (index, raw) in wire.rules.into_iter().enumerate() {
            match raw.into_parsed().map_err(serde::de::Error::custom)? {
                ParsedWireRule::Rule(rule) => rules.push(*rule),
                ParsedWireRule::ActionOnly(action) => {
                    dropped_action_only_rules.push((index + 1, action));
                }
            }
        }
        Ok(Self {
            rules,
            rule_set: wire.rule_set,
            default_outbound: wire.final_outbound,
            default_must: wire.default_must,
            default_mark: wire.default_mark,
            find_process: wire.find_process,
            auto_detect_interface: wire.auto_detect_interface,
            override_android_vpn: wire.override_android_vpn,
            default_interface: wire.default_interface,
            default_domain_resolver: wire.default_domain_resolver,
            default_network_strategy: wire.default_network_strategy,
            default_network_type: wire.default_network_type,
            default_fallback_network_type: wire.default_fallback_network_type,
            default_fallback_delay: wire.default_fallback_delay,
            default_http_client: wire.default_http_client,
            default_domain_match_strategy: wire.default_domain_match_strategy,
            complex_rule_sources: HashMap::new(),
            dropped_action_only_rules,
        })
    }
}

fn default_outbound() -> String {
    "direct".to_string()
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            rules: vec![],
            rule_set: vec![],
            default_outbound: "direct".to_string(),
            default_must: false,
            default_mark: 0,
            find_process: false,
            auto_detect_interface: false,
            override_android_vpn: false,
            default_interface: None,
            default_domain_resolver: None,
            default_network_strategy: None,
            default_network_type: vec![],
            default_fallback_network_type: vec![],
            default_fallback_delay: None,
            default_http_client: None,
            default_domain_match_strategy: None,
            complex_rule_sources: HashMap::new(),
            dropped_action_only_rules: Vec::new(),
        }
    }
}

impl RoutingConfig {
    pub fn clash_rule_display<'a>(&'a self, rule: &'a RoutingRule) -> ClashRuleDisplay<'a> {
        self.complex_rule_sources
            .get(&rule.name)
            .map(|source| ClashRuleDisplay::Complex {
                payload: source.as_str(),
            })
            .or_else(|| {
                rule.condition
                    .clash_rule_parts()
                    .map(|(kind, payload)| ClashRuleDisplay::Simple {
                        rule_type: clash_api_rule_type(kind),
                        payload,
                    })
            })
            .unwrap_or(ClashRuleDisplay::Match)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clash_rule_parts_picks_first_condition_kind() {
        let cond = RoutingCondition {
            geosite: vec!["category-dev".into()],
            ..Default::default()
        };
        assert_eq!(
            cond.clash_rule_parts(),
            Some(("geosite", "category-dev".to_string()))
        );

        let cond = RoutingCondition {
            ip: vec!["1.0.0.0/8".into()],
            geo_ip: vec!["telegram".into()],
            ..Default::default()
        };
        assert_eq!(
            cond.clash_rule_parts(),
            Some(("dip", "1.0.0.0/8".to_string()))
        );

        let cond = RoutingCondition {
            port: vec!["22".into(), "80".into(), "443".into()],
            ..Default::default()
        };
        assert_eq!(
            cond.clash_rule_parts(),
            Some(("dport", "22,80,443".to_string()))
        );

        assert_eq!(RoutingCondition::default().clash_rule_parts(), None);
    }

    #[test]
    fn structured_complex_outbound_is_rejected() {
        let encoded = r#"{"type":"or","outbounds":["direct","proxy"]}"#;
        assert!(serde_json::from_str::<RoutingOutbound>(encoded).is_err());
    }

    #[test]
    fn inbound_and_auth_user_conditions_round_trip() {
        let raw = r#"{
            "inbound": ["mixed-in"],
            "inbound_type": ["mixed"],
            "auth_user": ["alice"],
            "not": { "auth_user": ["guest"] },
            "outbound": "proxy"
        }"#;
        let rule: RoutingRule = serde_json::from_str(raw).unwrap();
        assert_eq!(rule.condition.inbound, ["mixed-in"]);
        assert_eq!(rule.condition.inbound_type, ["mixed"]);
        assert_eq!(rule.condition.auth_user, ["alice"]);
        assert_eq!(rule.condition.not.auth_user, ["guest"]);
        let round: RoutingRule =
            serde_json::from_str(&serde_json::to_string(&rule).unwrap()).unwrap();
        assert_eq!(round, rule);
    }

    #[test]
    fn singbox_rule_set_route_round_trips() {
        let raw = r#"{
            "rule_set": [
                {
                    "tag": "geosite-cn",
                    "type": "local",
                    "format": "binary",
                    "path": "/etc/honk-box/geosite-cn.srs"
                }
            ],
            "rules": [
                {
                    "rule_set": "geosite-cn",
                    "outbound": "direct"
                }
            ],
            "final": "proxy"
        }"#;
        let routing: RoutingConfig = serde_json::from_str(raw).unwrap();
        assert_eq!(routing.rule_set.len(), 1);
        assert_eq!(routing.rule_set[0].tag, "geosite-cn");
        assert_eq!(routing.rule_set[0].format, "binary");
        assert_eq!(routing.rules[0].condition.rule_set, ["geosite-cn"]);
        let round: RoutingConfig =
            serde_json::from_str(&serde_json::to_string(&routing).unwrap()).unwrap();
        assert_eq!(round, routing);
    }
}
