use std::sync::Arc;

use honk_config::routing::{RoutingCondition, RoutingOutbound, RoutingRule};

use crate::dns::routing::{DnsRequestDecision, DnsResponseDecision, DnsRouter};
use crate::routing::{
    CompiledPredicate, ConnectionInfo, GeoRequirements, GeoSourceSet, Router, SharedMatchers,
    builtin_clash_modes,
};

#[allow(clippy::let_unit_value)]
pub(super) fn use_repo_geo_assets() {
    let _ = unsafe {
        std::env::set_var(
            "DAE_LOCATION_ASSET",
            concat!(env!("CARGO_MANIFEST_DIR"), "/../.."),
        )
    };
}

fn make_conn(process_name: Option<&str>, mac: Option<&str>) -> ConnectionInfo {
    ConnectionInfo {
        domain: None,
        dst_ip: "1.1.1.1".parse().unwrap(),
        dst_port: 443,
        src_ip: "192.168.1.100".parse().unwrap(),
        src_port: 54321,
        protocol: "tcp",
        process_name: process_name.map(String::from),
        mac: mac.map(String::from),
        dscp: None,
        clash_mode: 0,
        ..Default::default()
    }
}

fn geosite_payload(entries: &[(&str, &str)]) -> Vec<u8> {
    fn varint(mut value: usize, out: &mut Vec<u8>) {
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if value == 0 {
                break;
            }
        }
    }
    fn field_bytes(field: u8, bytes: &[u8], out: &mut Vec<u8>) {
        out.push((field << 3) | 2);
        varint(bytes.len(), out);
        out.extend_from_slice(bytes);
    }

    let mut dat = Vec::new();
    for (code, domain) in entries {
        let mut domain_msg = vec![0x08, 0x03]; // type = Full (3)
        field_bytes(2, domain.as_bytes(), &mut domain_msg);

        let mut site = Vec::new();
        field_bytes(1, code.as_bytes(), &mut site);
        field_bytes(2, &domain_msg, &mut site);
        field_bytes(1, &site, &mut dat);
    }
    dat
}

fn geoip_payload(entries: &[(&str, &[u8], u32)]) -> Vec<u8> {
    fn varint(mut value: usize, out: &mut Vec<u8>) {
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if value == 0 {
                break;
            }
        }
    }
    fn field_bytes(field: u8, bytes: &[u8], out: &mut Vec<u8>) {
        out.push((field << 3) | 2);
        varint(bytes.len(), out);
        out.extend_from_slice(bytes);
    }

    let mut dat = Vec::new();
    for (code, ip, prefix) in entries {
        let mut cidr = Vec::new();
        field_bytes(1, ip, &mut cidr);
        cidr.push(2 << 3);
        varint(*prefix as usize, &mut cidr);

        let mut entry = Vec::new();
        field_bytes(1, code.as_bytes(), &mut entry);
        field_bytes(2, &cidr, &mut entry);
        field_bytes(1, &entry, &mut dat);
    }
    dat
}

#[test]
fn equal_ip_networks_share_one_matcher_across_routing_and_dns() {
    use_repo_geo_assets();
    let config = honk_config::Config::from_json_str(
        r#"{
            "dns": {
                "servers": [{ "tag": "u", "type": "udp", "server": "127.0.0.1", "server_port": 53 }],
                "response": {
                    "rules": [
                        { "conditions": [{ "type": "ip", "geoip": ["private"] }], "action": "accept" },
                        { "conditions": [{ "type": "ip", "not": true, "cidrs": ["198.18.0.0/15"], "geoip": ["private"] }], "action": "reject" }
                    ],
                    "fallback": { "upstream": "u" }
                }
            },
            "route": {
                "rules": [
                    { "name": "r1", "geoip": ["private"], "port": ["443"], "outbound": "block" },
                    { "name": "r2", "geoip": ["private"], "outbound": "direct" },
                    { "name": "r3", "ip_cidr": ["198.18.0.0/15"], "geoip": ["private"], "outbound": "proxy" },
                    { "name": "r4", "port": ["53"], "not": { "geoip": ["private"] }, "outbound": "alt" }
                ],
                "final": "fb"
            }
        }"#,
    )
    .unwrap();
    let requirements = GeoRequirements::for_traffic(&config.routing.rules)
        .union(&DnsRouter::geo_requirements(&config.dns));
    let sources = GeoSourceSet::load(&requirements);
    let mut shared = SharedMatchers::default();
    let router = Router::from_config_sharing(
        &config.routing,
        &builtin_clash_modes(),
        &sources,
        &mut shared,
    )
    .unwrap();
    let dns =
        DnsRouter::new_sharing(&config.dns, &builtin_clash_modes(), &sources, &mut shared).unwrap();
    drop(shared);
    let unshared_router = Router::from_config_with_geo_sources(&config.routing, &sources).unwrap();
    let unshared_dns =
        DnsRouter::new_with_geo_sources(&config.dns, &builtin_clash_modes(), &sources).unwrap();

    let routed: Vec<_> = router
        .compiled_routes()
        .iter()
        .flat_map(|route| &route.conditions)
        .filter_map(|condition| match &condition.predicate {
            CompiledPredicate::DestinationIp(matcher) => Some(matcher),
            _ => None,
        })
        .collect();
    let answered = dns.answer_ip_tries();
    let [geo, geo_again, literal, negated] = routed[..] else {
        panic!("expected four destination IP conditions");
    };
    assert!(Arc::ptr_eq(geo, geo_again) && Arc::ptr_eq(geo, negated));
    assert!(Arc::ptr_eq(geo.trie(), answered[0]) && Arc::ptr_eq(literal.trie(), answered[1]));
    assert!(!Arc::ptr_eq(geo, literal));
    assert_eq!(
        router.policy_fingerprint(),
        unshared_router.policy_fingerprint()
    );

    let mut conn = make_conn(None, None);
    for ip in [
        "10.0.0.1",
        "8.8.8.8",
        "198.18.0.1",
        "fd00::1",
        "2001:4860::1",
    ] {
        conn.dst_ip = ip.parse().unwrap();
        for port in [53, 80, 443] {
            conn.dst_port = port;
            assert_eq!(router.route(&conn), unshared_router.route(&conn), "{ip}");
        }
        let response = |dns: &DnsRouter| dns.select_response("a.test", 1, &[conn.dst_ip], "u");
        assert_eq!(response(&dns), response(&unshared_dns), "{ip}");
    }

    let (matcher, trie) = (Arc::downgrade(geo), Arc::downgrade(geo.trie()));
    drop(router);
    assert!(
        matcher.upgrade().is_none(),
        "DNS must keep only the trie, not the network list"
    );
    drop(dns);
    assert!(
        trie.upgrade().is_none(),
        "the build must not outlive its routers"
    );
}

#[test]
fn geosite_selectors_share_one_matcher_across_routing_and_dns() {
    use_repo_geo_assets();
    let config = honk_config::Config::from_json_str(
        r#"{
            "dns": {
                "servers": [{ "tag": "u", "type": "udp", "server": "127.0.0.1", "server_port": 53 }],
                "rules": [
                    { "geosite": ["category-games@CN"], "action": "reject" },
                    { "geosite": ["CN"], "server": "u" }
                ],
                "final": "as_is",
                "response": {
                    "rules": [
                        { "conditions": [{ "type": "qname", "matchers": [{ "geosite": "category-games" }] }], "action": "reject" }
                    ],
                    "fallback": "accept"
                }
            },
            "route": {
                "rules": [
                    { "name": "r1", "geosite": ["cn", "category-games@cn"], "outbound": "direct" },
                    { "name": "r2", "geosite": ["category-games"], "outbound": "games" },
                    { "name": "r3", "port": ["53"], "not": { "geosite": ["private"] }, "outbound": "alt" }
                ],
                "final": "fb"
            }
        }"#,
    )
    .unwrap();
    let requirements = GeoRequirements::for_traffic(&config.routing.rules)
        .union(&DnsRouter::geo_requirements(&config.dns));
    let sources = GeoSourceSet::load(&requirements);
    let mut shared = SharedMatchers::default();
    let router = Router::from_config_sharing(
        &config.routing,
        &builtin_clash_modes(),
        &sources,
        &mut shared,
    )
    .unwrap();
    let dns =
        DnsRouter::new_sharing(&config.dns, &builtin_clash_modes(), &sources, &mut shared).unwrap();
    drop(shared);
    let unshared_router = Router::from_config_with_geo_sources(&config.routing, &sources).unwrap();
    let unshared_dns =
        DnsRouter::new_with_geo_sources(&config.dns, &builtin_clash_modes(), &sources).unwrap();

    let [cn, games_cn, games, private] = router.geosite_matchers()[..] else {
        panic!("expected four routing geosite selectors");
    };
    let [dns_games_cn, dns_cn, dns_games] = dns.geosite_matchers()[..] else {
        panic!("expected three DNS geosite selectors");
    };
    assert!(Arc::ptr_eq(cn, dns_cn) && Arc::ptr_eq(games_cn, dns_games_cn));
    assert!(Arc::ptr_eq(games, dns_games));
    assert!(!Arc::ptr_eq(games, games_cn) && !Arc::ptr_eq(cn, private));
    assert_eq!(
        router.policy_fingerprint(),
        unshared_router.policy_fingerprint()
    );

    let mut conn = make_conn(None, None);
    for domain in [
        "www.baidu.com",
        "WWW.QQ.com",
        "store.steampowered.com",
        "www.steamchina.com",
        "localhost",
        "example.org",
    ] {
        conn.domain = Some(domain.into());
        for port in [53, 443] {
            conn.dst_port = port;
            let route = router.route(&conn);
            assert_eq!(route, unshared_router.route(&conn), "{domain}");
        }
        let lower = domain.to_ascii_lowercase();
        assert_eq!(
            dns.select_request(&lower, 1),
            unshared_dns.select_request(&lower, 1)
        );
        assert_eq!(
            dns.select_response(&lower, 1, &[], "u"),
            unshared_dns.select_response(&lower, 1, &[], "u")
        );
    }

    let old = Arc::downgrade(cn);
    drop((router, dns));
    assert!(
        old.upgrade().is_none(),
        "the build must not outlive its routers"
    );
}

#[test]
fn dns_router_sharing_skips_cached_geosite_selectors_without_changing_identity() {
    let config = honk_config::Config::from_json_str(
        r#"{
            "dns": {
                "servers": [{ "tag": "u", "type": "udp", "server": "127.0.0.1", "server_port": 53 }],
                "rules": [{ "geosite": ["LAB"], "server": "u" }],
                "final": "as_is"
            },
            "route": {
                "rules": [{ "name": "r1", "geosite": ["lab"], "outbound": "direct" }],
                "final": "fb"
            }
        }"#,
    )
    .unwrap();
    let sources = GeoSourceSet::from_bytes(geosite_payload(&[("lab", "one.test")]), Vec::new());
    let mut shared = SharedMatchers::default();
    let _router = Router::from_config_sharing(
        &config.routing,
        &builtin_clash_modes(),
        &sources,
        &mut shared,
    )
    .unwrap();

    assert!(shared.has_geosite("LAB"));
    assert!(!shared.has_geosite("lab@ads"));

    let mut mixed = GeoRequirements::default();
    mixed.add_geosite("lab");
    mixed.add_geosite("lab@ads");
    let mut expected_remaining = GeoRequirements::default();
    expected_remaining.add_geosite("lab@ads");
    assert_eq!(
        mixed.without_geosite(|code| shared.has_geosite(code)),
        expected_remaining
    );

    let shared_dns =
        DnsRouter::new_sharing(&config.dns, &builtin_clash_modes(), &sources, &mut shared).unwrap();
    let fresh_dns = DnsRouter::new_sharing(
        &config.dns,
        &builtin_clash_modes(),
        &sources,
        &mut SharedMatchers::default(),
    )
    .unwrap();

    assert_eq!(shared_dns.geo_fingerprint(), fresh_dns.geo_fingerprint());
    assert_eq!(
        shared_dns.geo_requirements_snapshot(),
        fresh_dns.geo_requirements_snapshot()
    );
    assert_eq!(shared_dns.select_upstream("one.test"), "u");
    assert_eq!(
        shared_dns.select_upstream("one.test"),
        fresh_dns.select_upstream("one.test")
    );
    assert_eq!(
        shared_dns.select_upstream("other.test"),
        fresh_dns.select_upstream("other.test")
    );
}

#[test]
fn terminal_direct_mark_capacity_counts_distinct_terminal_marks_only() {
    let mut rules: Vec<_> = (0..256)
        .map(|index| RoutingRule {
            name: format!("marked-{index}"),
            condition: RoutingCondition {
                port: vec!["53".into()],
                ..Default::default()
            },
            outbound: RoutingOutbound::Simple("direct".into()),
            priority: index,
            must: true,
            mark: 0x3fff_ff00 + index,
        })
        .collect();
    let duplicate = rules[0].clone();
    rules.push(duplicate);
    for index in 1..=257 {
        let mut ordinary = rules[0].clone();
        ordinary.must = false;
        ordinary.mark = index;
        rules.push(ordinary);
        let mut proxy = rules[0].clone();
        proxy.outbound = RoutingOutbound::Simple("proxy".into());
        proxy.mark = index;
        rules.push(proxy);
    }
    let router = Router::new(&rules, "direct").unwrap();
    let ids = std::collections::HashMap::from([("direct".into(), 0), ("proxy".into(), 2)]);
    let plan = crate::control::routing_matcher::RoutingPushPlan::compile(
        &router,
        &ids,
        honk_config::types::DialMode::Ip,
    )
    .unwrap();
    assert_eq!(
        plan.rules
            .iter()
            .find(|rule| rule.action.mark == 0x3fff_ffff)
            .unwrap()
            .action
            .direct_mark_index,
        Some(255)
    );
    assert_eq!(router.direct_mark(0), Some(0x3fff_ff00));
    assert_eq!(router.direct_mark(255), Some(0x3fff_ffff));
    let mut excess = rules[0].clone();
    excess.mark = 1;
    rules.push(excess);
    assert!(Router::new(&rules, "direct").is_err());
}

#[test]
fn negated_geo_sources_compile_for_dns_router() {
    let geosite = geosite_payload(&[("BLOCKED", "blocked.example")]);
    let geoip = geoip_payload(&[("TEST", &[1, 2, 3, 0], 24)]);
    let sources = GeoSourceSet::from_bytes(geosite, geoip);
    let mut dns = honk_config::dns::DnsConfig::default();
    dns.routing.request.rules = vec![honk_config::dns::DnsRequestRule {
        conditions: vec![honk_config::dns::DnsCond::Qname {
            not: false,
            matchers: vec![honk_config::dns::DnsDomainMatcher::Geosite(
                "blocked".into(),
            )],
        }],
        action: honk_config::dns::DnsRequestAction::Reject,
    }];
    dns.routing.response.rules = vec![honk_config::dns::DnsResponseRule {
        conditions: vec![honk_config::dns::DnsCond::Ip {
            not: false,
            cidrs: Vec::new(),
            geoip: vec!["test".into()],
        }],
        action: honk_config::dns::DnsResponseAction::Reject,
    }];
    let dns_router =
        DnsRouter::new_with_geo_sources(&dns, &builtin_clash_modes(), &sources).unwrap();
    assert_eq!(
        dns_router.select_request("blocked.example", 1),
        DnsRequestDecision::Reject
    );
    assert_eq!(
        dns_router.select_response(
            "allowed.example",
            1,
            &["1.2.3.4".parse().unwrap()],
            "default"
        ),
        DnsResponseDecision::Reject
    );
}
