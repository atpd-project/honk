//! Full JSON routing rule engine for `honk-wintun` (Windows / standalone).
//!
//! Supports:
//! - Domain exact / suffix / keyword / regex matchers
//! - Destination & source IP / CIDR (`ipnet`)
//! - Destination & source port ranges (`80`, `8000-9000`)
//! - Protocol (`tcp` / `udp`) and IP version (`ipv4` / `ipv6`)
//! - Process name (`pname(...)`, case-insensitive with optional `.exe` stripping)
//! - V2Ray `geosite.dat` and `geoip.dat` category matching
//! - Negated (`not`) conditions and group-to-node outbound resolution

use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use honk_config::Config;
use honk_config::node::Node;
use honk_config::routing::{RoutingCondition, RoutingNotCondition, RoutingOutbound, RoutingRule};
use honk_router::srs::{SrsMatchInput, SrsRuleSet};
use ipnet::IpNet;
use regex::Regex;

/// Traffic metadata fed into [`StandaloneRuleEngine::decide`].
#[derive(Debug, Clone)]
pub struct FlowMeta<'a> {
    pub domain: Option<&'a str>,
    pub dst_ip: Option<IpAddr>,
    pub dst_port: u16,
    pub src_addr: SocketAddr,
    pub protocol: &'a str,
    pub process_name: Option<&'a str>,
}

/// Resolved outbound decision.
#[derive(Debug, Clone)]
pub enum RouteDecision {
    Direct,
    Block,
    Node(Box<Node>),
}

#[derive(Debug, Clone)]
enum GeoSiteRule {
    Plain(String),
    Regex(Regex),
    Domain(String),
    Full(String),
}

struct GeoData {
    geosite: HashMap<String, Vec<GeoSiteRule>>,
    geoip: HashMap<String, Vec<IpNet>>,
}

impl GeoData {
    fn load(required_sites: &[String], required_ips: &[String]) -> Self {
        let mut geosite = HashMap::new();
        let mut geoip = HashMap::new();
        if required_sites.is_empty() && required_ips.is_empty() {
            return Self { geosite, geoip };
        }
        let search_dirs = geo_search_dirs();
        if !required_sites.is_empty()
            && let Some(bytes) = find_asset(&search_dirs, "geosite.dat")
        {
            parse_geosite_dat(&bytes, required_sites, &mut geosite);
        }
        if !required_ips.is_empty()
            && let Some(bytes) = find_asset(&search_dirs, "geoip.dat")
        {
            parse_geoip_dat(&bytes, required_ips, &mut geoip);
        }
        Self { geosite, geoip }
    }

    fn matches_geosite(&self, tag: &str, domain: &str) -> bool {
        let key = tag.to_ascii_lowercase();
        let Some(rules) = self.geosite.get(&key) else {
            return false;
        };
        let host = domain.trim_end_matches('.').to_ascii_lowercase();
        rules.iter().any(|r| match r {
            GeoSiteRule::Plain(kw) => host.contains(kw),
            GeoSiteRule::Regex(re) => re.is_match(&host),
            GeoSiteRule::Domain(suf) => host == *suf || host.ends_with(&format!(".{suf}")),
            GeoSiteRule::Full(exact) => host == *exact,
        })
    }

    fn matches_geoip(&self, tag: &str, ip: IpAddr) -> bool {
        let key = tag.to_ascii_lowercase();
        self.geoip
            .get(&key)
            .is_some_and(|nets| nets.iter().any(|net| net.contains(&ip)))
    }
}

pub struct StandaloneRuleEngine {
    rules: Vec<CompiledRule>,
    default_outbound: String,
    nodes: HashMap<String, Node>,
    group_first_node: HashMap<String, String>,
    geodata: GeoData,
    rule_sets: HashMap<String, Arc<SrsRuleSet>>,
    needs_process_lookup: bool,
}

struct CompiledRule {
    raw: RoutingRule,
    pos_regex: Vec<Regex>,
    neg_regex: Vec<Regex>,
    pos_dip: Vec<IpNet>,
    neg_dip: Vec<IpNet>,
    pos_sip: Vec<IpNet>,
    neg_sip: Vec<IpNet>,
}

impl StandaloneRuleEngine {
    pub fn from_config(cfg: &Config, outbound_override: Option<&str>) -> Self {
        let mut nodes = HashMap::new();
        for node in &cfg.nodes {
            nodes.insert(node.name.clone(), node.clone());
        }
        let mut group_first_node = HashMap::new();
        for group in &cfg.groups {
            if let Some(first_id) = group.nodes.first()
                && let Some(node) = cfg.nodes.iter().find(|n| n.id == *first_id)
            {
                group_first_node.insert(group.name.clone(), node.name.clone());
            } else if let Some(first_node) = cfg.nodes.first() {
                group_first_node.insert(group.name.clone(), first_node.name.clone());
            }
        }

        let mut required_sites = Vec::new();
        let mut required_ips = Vec::new();
        let mut sorted_rules = cfg.routing.rules.clone();
        sorted_rules.sort_by_key(|r| r.priority);

        let rules: Vec<CompiledRule> = sorted_rules
            .into_iter()
            .map(|raw| {
                for s in raw
                    .condition
                    .geosite
                    .iter()
                    .chain(&raw.condition.not.geosite)
                {
                    required_sites.push(s.to_ascii_lowercase());
                }
                for g in raw.condition.geo_ip.iter().chain(&raw.condition.not.geo_ip) {
                    required_ips.push(g.to_ascii_lowercase());
                }
                let pos_regex = compile_regexes(&raw.condition.domain_regex);
                let neg_regex = compile_regexes(&raw.condition.not.domain_regex);
                let pos_dip = parse_ip_nets(&raw.condition.ip);
                let neg_dip = parse_ip_nets(&raw.condition.not.ip);
                let pos_sip = parse_ip_nets(&raw.condition.source_ip);
                let neg_sip = parse_ip_nets(&raw.condition.not.source_ip);
                CompiledRule {
                    raw,
                    pos_regex,
                    neg_regex,
                    pos_dip,
                    neg_dip,
                    pos_sip,
                    neg_sip,
                }
            })
            .collect();

        let rule_sets = match honk_router::load_srs_rule_sets(&cfg.routing.rule_set) {
            Ok(sets) => sets,
            Err(err) => {
                tracing::warn!(error = %err, "failed to load route.rule_set entries for standalone engine");
                HashMap::new()
            }
        };
        let needs_process_lookup = rules.iter().any(|r| {
            !r.raw.condition.process_name.is_empty()
                || !r.raw.condition.not.process_name.is_empty()
                || !r.raw.condition.rule_set.is_empty()
                || !r.raw.condition.not.rule_set.is_empty()
        });
        let geodata = GeoData::load(&required_sites, &required_ips);
        let default_outbound = outbound_override
            .map(str::to_owned)
            .unwrap_or_else(|| cfg.routing.default_outbound.clone());

        Self {
            rules,
            default_outbound,
            nodes,
            group_first_node,
            geodata,
            rule_sets,
            needs_process_lookup,
        }
    }

    pub fn needs_process_lookup(&self) -> bool {
        self.needs_process_lookup
    }

    pub fn decide(&self, flow: &FlowMeta<'_>) -> RouteDecision {
        for rule in &self.rules {
            if self.matches_rule(rule, flow) {
                return self.resolve_outbound(&rule.raw.outbound);
            }
        }
        self.resolve_outbound_name(&self.default_outbound)
    }

    fn resolve_outbound(&self, outbound: &RoutingOutbound) -> RouteDecision {
        self.resolve_outbound_name(outbound.as_str())
    }

    fn resolve_outbound_name(&self, name: &str) -> RouteDecision {
        let trimmed = name.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("direct")
            || trimmed.eq_ignore_ascii_case("must_direct")
        {
            return RouteDecision::Direct;
        }
        if trimmed.eq_ignore_ascii_case("block") {
            return RouteDecision::Block;
        }
        if let Some(node) = self.nodes.get(trimmed) {
            return RouteDecision::Node(Box::new(node.clone()));
        }
        if let Some(member) = self.group_first_node.get(trimmed)
            && let Some(node) = self.nodes.get(member)
        {
            return RouteDecision::Node(Box::new(node.clone()));
        }
        RouteDecision::Direct
    }

    fn matches_rule(&self, rule: &CompiledRule, flow: &FlowMeta<'_>) -> bool {
        let c: &RoutingCondition = &rule.raw.condition;
        if !matches_positive(
            c,
            &rule.pos_regex,
            &rule.pos_dip,
            &rule.pos_sip,
            flow,
            &self.geodata,
            &self.rule_sets,
        ) {
            return false;
        }
        let n: &RoutingNotCondition = &c.not;
        !matches_any_negated(
            n,
            &rule.neg_regex,
            &rule.neg_dip,
            &rule.neg_sip,
            flow,
            &self.geodata,
            &self.rule_sets,
        )
    }
}

fn flow_to_srs_input<'a>(flow: &'a FlowMeta<'a>) -> SrsMatchInput<'a> {
    SrsMatchInput {
        network: Some(flow.protocol),
        domain: flow.domain,
        src_ip: Some(flow.src_addr.ip()),
        dst_ip: flow.dst_ip,
        src_port: Some(flow.src_addr.port()),
        dst_port: Some(flow.dst_port),
        process_name: flow.process_name,
        ..Default::default()
    }
}

fn matches_positive(
    c: &RoutingCondition,
    regexes: &[Regex],
    dips: &[IpNet],
    sips: &[IpNet],
    flow: &FlowMeta<'_>,
    geo: &GeoData,
    rule_sets: &HashMap<String, Arc<SrsRuleSet>>,
) -> bool {
    if !c.protocol.is_empty()
        && !c
            .protocol
            .iter()
            .any(|p| p.eq_ignore_ascii_case(flow.protocol))
    {
        return false;
    }
    if !c.ip_version.is_empty() {
        let ver = match flow.dst_ip.unwrap_or_else(|| flow.src_addr.ip()) {
            IpAddr::V4(_) => "ipv4",
            IpAddr::V6(_) => "ipv6",
        };
        if !c.ip_version.iter().any(|v| v.eq_ignore_ascii_case(ver)) {
            return false;
        }
    }
    if !c.port.is_empty() && !c.port.iter().any(|spec| port_matches(spec, flow.dst_port)) {
        return false;
    }
    if !c.source_port.is_empty()
        && !c
            .source_port
            .iter()
            .any(|spec| port_matches(spec, flow.src_addr.port()))
    {
        return false;
    }
    if !c.process_name.is_empty() {
        let Some(pname) = flow.process_name else {
            return false;
        };
        if !c.process_name.iter().any(|p| pname_matches(p, pname)) {
            return false;
        }
    }
    if !dips.is_empty() {
        let Some(ip) = flow.dst_ip else { return false };
        if !dips.iter().any(|net| net.contains(&ip)) {
            return false;
        }
    }
    if !sips.is_empty() && !sips.iter().any(|net| net.contains(&flow.src_addr.ip())) {
        return false;
    }
    if !c.geo_ip.is_empty() {
        let Some(ip) = flow.dst_ip else { return false };
        if !c.geo_ip.iter().any(|tag| geo.matches_geoip(tag, ip)) {
            return false;
        }
    }
    if !c.domain.is_empty()
        || !c.domain_suffix.is_empty()
        || !c.domain_keyword.is_empty()
        || !regexes.is_empty()
        || !c.geosite.is_empty()
    {
        let Some(domain) = flow.domain else {
            return false;
        };
        let host = domain.trim_end_matches('.').to_ascii_lowercase();
        let matched = c.domain.iter().any(|d| host == d.to_ascii_lowercase())
            || c.domain_suffix.iter().any(|s| {
                let s = s.to_ascii_lowercase();
                host == s || host.ends_with(&format!(".{s}"))
            })
            || c.domain_keyword
                .iter()
                .any(|k| host.contains(&k.to_ascii_lowercase()))
            || regexes.iter().any(|re| re.is_match(&host))
            || c.geosite.iter().any(|tag| geo.matches_geosite(tag, &host));
        if !matched {
            return false;
        }
    }
    if !c.rule_set.is_empty() {
        let input = flow_to_srs_input(flow);
        if !c
            .rule_set
            .iter()
            .any(|tag| rule_sets.get(tag).is_some_and(|rs| rs.matches(&input)))
        {
            return false;
        }
    }
    true
}

fn matches_any_negated(
    n: &RoutingNotCondition,
    regexes: &[Regex],
    dips: &[IpNet],
    sips: &[IpNet],
    flow: &FlowMeta<'_>,
    geo: &GeoData,
    rule_sets: &HashMap<String, Arc<SrsRuleSet>>,
) -> bool {
    if n.protocol
        .iter()
        .any(|p| p.eq_ignore_ascii_case(flow.protocol))
    {
        return true;
    }
    if n.port.iter().any(|spec| port_matches(spec, flow.dst_port)) {
        return true;
    }
    if n.source_port
        .iter()
        .any(|spec| port_matches(spec, flow.src_addr.port()))
    {
        return true;
    }
    if let Some(pname) = flow.process_name
        && n.process_name.iter().any(|p| pname_matches(p, pname))
    {
        return true;
    }
    if let Some(ip) = flow.dst_ip {
        if dips.iter().any(|net| net.contains(&ip)) {
            return true;
        }
        if n.geo_ip.iter().any(|tag| geo.matches_geoip(tag, ip)) {
            return true;
        }
    }
    if sips.iter().any(|net| net.contains(&flow.src_addr.ip())) {
        return true;
    }
    if let Some(domain) = flow.domain {
        let host = domain.trim_end_matches('.').to_ascii_lowercase();
        if n.domain.iter().any(|d| host == d.to_ascii_lowercase())
            || n.domain_suffix.iter().any(|s| {
                let s = s.to_ascii_lowercase();
                host == s || host.ends_with(&format!(".{s}"))
            })
            || n.domain_keyword
                .iter()
                .any(|k| host.contains(&k.to_ascii_lowercase()))
            || regexes.iter().any(|re| re.is_match(&host))
            || n.geosite.iter().any(|tag| geo.matches_geosite(tag, &host))
        {
            return true;
        }
    }
    if !n.rule_set.is_empty() {
        let input = flow_to_srs_input(flow);
        if n.rule_set
            .iter()
            .any(|tag| rule_sets.get(tag).is_some_and(|rs| rs.matches(&input)))
        {
            return true;
        }
    }
    false
}

fn pname_matches(pattern: &str, actual: &str) -> bool {
    let p = pattern.trim().to_ascii_lowercase();
    let a = actual.trim().to_ascii_lowercase();
    a == p || a.strip_suffix(".exe").is_some_and(|stem| stem == p)
}

fn port_matches(spec: &str, port: u16) -> bool {
    let s = spec.trim();
    if let Some((start, end)) = s.split_once('-').or_else(|| s.split_once(':')) {
        let Ok(lo) = start.trim().parse::<u16>() else {
            return false;
        };
        let Ok(hi) = end.trim().parse::<u16>() else {
            return false;
        };
        return (lo..=hi).contains(&port);
    }
    s.parse::<u16>().is_ok_and(|p| p == port)
}

fn compile_regexes(patterns: &[String]) -> Vec<Regex> {
    patterns.iter().filter_map(|p| Regex::new(p).ok()).collect()
}

fn parse_ip_nets(raw: &[String]) -> Vec<IpNet> {
    raw.iter()
        .filter_map(|s| {
            let trimmed = s.trim();
            trimmed.parse::<IpNet>().ok().or_else(|| {
                trimmed.parse::<IpAddr>().ok().map(|ip| match ip {
                    IpAddr::V4(v4) => IpNet::V4(ipnet::Ipv4Net::new(v4, 32).expect("valid v4")),
                    IpAddr::V6(v6) => IpNet::V6(ipnet::Ipv6Net::new(v6, 128).expect("valid v6")),
                })
            })
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Minimal V2Ray geosite.dat / geoip.dat protobuf wire reader
// ---------------------------------------------------------------------------

fn geo_search_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(env_dir) = std::env::var("DAE_LOCATION_ASSET")
        && !env_dir.trim().is_empty()
    {
        dirs.push(PathBuf::from(env_dir));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        dirs.push(dir.to_path_buf());
    }
    dirs.push(PathBuf::from("."));
    dirs
}

fn find_asset(dirs: &[PathBuf], name: &str) -> Option<Vec<u8>> {
    for dir in dirs {
        let p = dir.join(name);
        if let Ok(bytes) = fs::read(&p) {
            return Some(bytes);
        }
    }
    None
}

fn read_pb_varint(buf: &mut &[u8]) -> Option<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    loop {
        let &b = buf.first()?;
        *buf = &buf[1..];
        val |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Some(val);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
}

fn read_pb_field<'a>(buf: &mut &'a [u8]) -> Option<(u32, u8, &'a [u8], u64)> {
    let key = read_pb_varint(buf)?;
    let field_num = (key >> 3) as u32;
    let wire_type = (key & 0x07) as u8;
    match wire_type {
        0 => Some((field_num, 0, &[], read_pb_varint(buf)?)),
        2 => {
            let len = read_pb_varint(buf)? as usize;
            if buf.len() < len {
                return None;
            }
            let (slice, rest) = buf.split_at(len);
            *buf = rest;
            Some((field_num, 2, slice, 0))
        }
        1 if buf.len() >= 8 => {
            let (_, rest) = buf.split_at(8);
            *buf = rest;
            Some((field_num, 1, &[], 0))
        }
        5 if buf.len() >= 4 => {
            let (_, rest) = buf.split_at(4);
            *buf = rest;
            Some((field_num, 5, &[], 0))
        }
        _ => None,
    }
}

fn parse_geosite_dat(
    mut buf: &[u8],
    wanted: &[String],
    out: &mut HashMap<String, Vec<GeoSiteRule>>,
) {
    while !buf.is_empty() {
        let Some((field, wt, data, _)) = read_pb_field(&mut buf) else {
            break;
        };
        if field == 1 && wt == 2 {
            let mut cur = data;
            let mut code = String::new();
            let mut raw_domains = Vec::new();
            while !cur.is_empty() {
                let Some((f, w, d, _)) = read_pb_field(&mut cur) else {
                    break;
                };
                if f == 1 && w == 2 {
                    code = String::from_utf8_lossy(d).to_ascii_lowercase();
                } else if f == 2 && w == 2 {
                    raw_domains.push(d);
                }
            }
            if !code.is_empty() && wanted.iter().any(|w| w == &code) {
                let mut parsed = Vec::with_capacity(raw_domains.len());
                for mut dcur in raw_domains {
                    let mut kind = 0u64;
                    let mut value = String::new();
                    while !dcur.is_empty() {
                        let Some((f, w, d, v)) = read_pb_field(&mut dcur) else {
                            break;
                        };
                        if f == 1 && w == 0 {
                            kind = v;
                        } else if f == 2 && w == 2 {
                            value = String::from_utf8_lossy(d).to_ascii_lowercase();
                        }
                    }
                    if value.is_empty() {
                        continue;
                    }
                    match kind {
                        0 => parsed.push(GeoSiteRule::Plain(value)),
                        1 => {
                            if let Ok(re) = Regex::new(&value) {
                                parsed.push(GeoSiteRule::Regex(re));
                            }
                        }
                        2 => parsed.push(GeoSiteRule::Domain(value)),
                        3 => parsed.push(GeoSiteRule::Full(value)),
                        _ => {}
                    }
                }
                out.insert(code, parsed);
            }
        }
    }
}

fn parse_geoip_dat(mut buf: &[u8], wanted: &[String], out: &mut HashMap<String, Vec<IpNet>>) {
    while !buf.is_empty() {
        let Some((field, wt, data, _)) = read_pb_field(&mut buf) else {
            break;
        };
        if field == 1 && wt == 2 {
            let mut cur = data;
            let mut code = String::new();
            let mut raw_cidrs = Vec::new();
            while !cur.is_empty() {
                let Some((f, w, d, _)) = read_pb_field(&mut cur) else {
                    break;
                };
                if f == 1 && w == 2 {
                    code = String::from_utf8_lossy(d).to_ascii_lowercase();
                } else if f == 2 && w == 2 {
                    raw_cidrs.push(d);
                }
            }
            if !code.is_empty() && wanted.iter().any(|w| w == &code) {
                let mut nets = Vec::with_capacity(raw_cidrs.len());
                for mut ccur in raw_cidrs {
                    let mut ip_bytes: &[u8] = &[];
                    let mut prefix = 0u8;
                    while !ccur.is_empty() {
                        let Some((f, w, d, v)) = read_pb_field(&mut ccur) else {
                            break;
                        };
                        if f == 1 && w == 2 {
                            ip_bytes = d;
                        } else if f == 2 && w == 0 {
                            prefix = v as u8;
                        }
                    }
                    if ip_bytes.len() == 4 {
                        let v4 = Ipv4Addr::new(ip_bytes[0], ip_bytes[1], ip_bytes[2], ip_bytes[3]);
                        if let Ok(net) = ipnet::Ipv4Net::new(v4, prefix) {
                            nets.push(IpNet::V4(net));
                        }
                    } else if ip_bytes.len() == 16
                        && let Ok(arr) = <[u8; 16]>::try_from(ip_bytes)
                    {
                        let v6 = Ipv6Addr::from(arr);
                        if let Ok(net) = ipnet::Ipv6Net::new(v6, prefix) {
                            nets.push(IpNet::V6(net));
                        }
                    }
                }
                out.insert(code, nets);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use honk_config::Config;

    #[test]
    fn routes_by_pname_domain_and_cidr() {
        let json = r#"{
            "outbounds": [
                { "tag": "proxy_a", "type": "socks", "server": "127.0.0.1", "server_port": 1080 }
            ],
            "route": {
                "rules": [
                    { "name": "r1", "process_name": ["curl"], "outbound": "block" },
                    { "name": "r2", "domain_suffix": ["openai.com"], "outbound": "proxy_a" },
                    { "name": "r3", "ip_cidr": ["10.0.0.0/8"], "outbound": "direct" }
                ],
                "final": "direct"
            }
        }"#;
        let cfg = Config::from_json_str(json).expect("parse json");
        let engine = StandaloneRuleEngine::from_config(&cfg, None);
        let src: SocketAddr = "127.0.0.1:50000".parse().unwrap();

        let d1 = engine.decide(&FlowMeta {
            domain: Some("example.com"),
            dst_ip: None,
            dst_port: 443,
            src_addr: src,
            protocol: "tcp",
            process_name: Some("curl.exe"),
        });
        assert!(matches!(d1, RouteDecision::Block));

        let d2 = engine.decide(&FlowMeta {
            domain: Some("api.openai.com"),
            dst_ip: None,
            dst_port: 443,
            src_addr: src,
            protocol: "tcp",
            process_name: Some("chrome.exe"),
        });
        assert!(matches!(d2, RouteDecision::Node(n) if n.name == "proxy_a"));

        let d3 = engine.decide(&FlowMeta {
            domain: None,
            dst_ip: Some("10.1.2.3".parse().unwrap()),
            dst_port: 80,
            src_addr: src,
            protocol: "tcp",
            process_name: None,
        });
        assert!(matches!(d3, RouteDecision::Direct));
    }

    #[test]
    fn routes_by_inline_and_binary_srs_rule_sets() {
        let srs_bytes = honk_router::srs::SrsRuleSet::from_source_json(
            r#"{ "version": 3, "rules": [{ "domain_suffix": ["anthropic.com"] }, { "ip_cidr": ["198.51.100.0/24"] }] }"#,
        )
        .expect("build srs")
        .to_bytes()
        .expect("encode srs");
        let tmp = std::env::temp_dir().join(format!(
            "honk-box-standalone-srs-{}.srs",
            std::process::id()
        ));
        std::fs::write(&tmp, &srs_bytes).expect("write srs");

        let json = format!(
            r#"{{
                "outbounds": [
                    {{ "tag": "proxy_a", "type": "socks", "server": "127.0.0.1", "server_port": 1080 }}
                ],
                "route": {{
                    "rule_set": [
                        {{ "tag": "ai-bin", "type": "local", "format": "binary", "path": "{}" }},
                        {{ "tag": "ads-inline", "type": "inline", "rules": [{{ "domain_keyword": ["doubleclick"] }}] }}
                    ],
                    "rules": [
                        {{ "rule_set": "ads-inline", "outbound": "block" }},
                        {{ "rule_set": ["ai-bin"], "outbound": "proxy_a" }}
                    ],
                    "final": "direct"
                }}
            }}"#,
            tmp.display().to_string().replace('\\', "\\\\")
        );
        let cfg = Config::from_json_str(&json).expect("parse json");
        let engine = StandaloneRuleEngine::from_config(&cfg, None);
        let src: SocketAddr = "127.0.0.1:50000".parse().unwrap();

        let d_block = engine.decide(&FlowMeta {
            domain: Some("ad.doubleclick.net"),
            dst_ip: None,
            dst_port: 443,
            src_addr: src,
            protocol: "tcp",
            process_name: None,
        });
        assert!(matches!(d_block, RouteDecision::Block));

        let d_ai = engine.decide(&FlowMeta {
            domain: Some("api.anthropic.com"),
            dst_ip: None,
            dst_port: 443,
            src_addr: src,
            protocol: "tcp",
            process_name: None,
        });
        assert!(matches!(d_ai, RouteDecision::Node(n) if n.name == "proxy_a"));

        let d_direct = engine.decide(&FlowMeta {
            domain: Some("example.org"),
            dst_ip: Some("203.0.113.5".parse().unwrap()),
            dst_port: 443,
            src_addr: src,
            protocol: "tcp",
            process_name: None,
        });
        assert!(matches!(d_direct, RouteDecision::Direct));

        let _ = std::fs::remove_file(&tmp);
    }
}
