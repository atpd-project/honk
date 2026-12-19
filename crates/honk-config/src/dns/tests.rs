use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use ipnet::{Ipv4Net, Ipv6Net};

use super::*;
use crate::types::DnsProtocol;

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

    let sources =
        serde_json::from_str::<DnsConfig>(r#"{"use_host":["/etc/hosts","rules.txt","rules.txt"]}"#)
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

    let mut rt: DnsConfig = serde_json::from_value(serde_json::to_value(&cfg).unwrap()).unwrap();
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

#[test]
fn hosts_server_roundtrip_and_deserialization() {
    let json = r#"{
        "servers": [
            {
                "tag": "hosts",
                "type": "hosts",
                "path": ["/etc/hosts", "/etc/hosts.local"],
                "predefined": {
                    "single.example": "127.0.0.1",
                    "multi.example": ["127.0.0.1", "::1"],
                    "alias.example": "target.example"
                }
            }
        ]
    }"#;
    let cfg: DnsConfig = serde_json::from_str(json).expect("parse hosts dns config");
    assert!(!cfg.has_upstreams());
    let rt: DnsConfig = serde_json::from_value(serde_json::to_value(&cfg).unwrap()).unwrap();
    assert_eq!(rt, cfg);

    let single_path: DnsServer =
        serde_json::from_str(r#"{"tag":"h","type":"hosts","path":"/etc/hosts"}"#)
            .expect("parse single path");
    assert_eq!(
        single_path,
        DnsServer::Hosts(HostsDnsServer {
            tag: "h".to_owned(),
            path: vec!["/etc/hosts".to_owned()],
            predefined: BTreeMap::new(),
        })
    );

    assert!(
        serde_json::from_str::<DnsServer>(r#"{"tag":"h","type":"hosts","unknown":true}"#).is_err()
    );
}
