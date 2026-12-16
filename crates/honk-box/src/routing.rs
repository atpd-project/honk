//! Unified cross-platform routing adapter for `honk-box` (Windows Wintun and
//! standalone server), backed directly by `honk_router::Router` so Windows and
//! Linux share the exact same `.srs`, LPM trie, GeoSite/GeoIP, and rule engine.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use honk_config::Config;
use honk_config::node::Node;
use honk_router::{ConnectionInfo, Router};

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

/// Thin adapter wrapping the unified `honk_router::Router` for Windows Wintun
/// and standalone userspace server runners.
pub struct StandaloneRuleEngine {
    router: Router,
    outbound_override: Option<String>,
    nodes: HashMap<String, Node>,
    group_first_node: HashMap<String, String>,
    needs_process_lookup: bool,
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

        let needs_process_lookup = cfg.routing.rules.iter().any(|r| {
            !r.condition.process_name.is_empty()
                || !r.condition.not.process_name.is_empty()
                || !r.condition.rule_set.is_empty()
                || !r.condition.not.rule_set.is_empty()
        });

        let router = match Router::from_config(&cfg.routing) {
            Ok(r) => r,
            Err(err) => {
                tracing::warn!(error = %err, "failed to compile unified honk_router::Router; falling back to default outbound");
                Router::new(&[], &cfg.routing.default_outbound).expect("empty router")
            }
        };

        Self {
            router,
            outbound_override: outbound_override.map(str::to_owned),
            nodes,
            group_first_node,
            needs_process_lookup,
        }
    }

    pub fn needs_process_lookup(&self) -> bool {
        self.needs_process_lookup
    }

    pub fn decide(&self, flow: &FlowMeta<'_>) -> RouteDecision {
        let protocol: &'static str = if flow.protocol.eq_ignore_ascii_case("udp") {
            "udp"
        } else {
            "tcp"
        };
        // Strip `.exe` suffix on Windows so rules written for `curl` match `curl.exe`.
        let process_name = flow.process_name.map(|p| {
            let trimmed = p.trim();
            if trimmed.len() > 4 && trimmed[trimmed.len() - 4..].eq_ignore_ascii_case(".exe") {
                trimmed[..trimmed.len() - 4].to_owned()
            } else {
                trimmed.to_owned()
            }
        });
        let info = ConnectionInfo {
            domain: flow.domain.map(str::to_owned),
            dst_ip: flow.dst_ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            dst_port: flow.dst_port,
            src_ip: flow.src_addr.ip(),
            src_port: flow.src_addr.port(),
            protocol,
            process_name,
            ..Default::default()
        };
        let (action, matched) = self.router.route_action(&info);
        let target = if matched.is_none()
            && let Some(ref over) = self.outbound_override
        {
            over.as_str()
        } else {
            action.outbound.as_str()
        };
        self.resolve_outbound_name(target)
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
