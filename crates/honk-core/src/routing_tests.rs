use std::sync::Arc;

use honk_config::routing::{RoutingCondition, RoutingOutbound, RoutingRule};

use crate::dns::routing::DnsRouter;
use crate::routing::{
    CompiledPredicate, ConnectionInfo, Router, SharedMatchers, builtin_clash_modes,
};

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

#[test]
fn equal_ip_networks_share_one_matcher_across_routing_and_dns() {
    let config = honk_config::Config::from_json_str(
        r#"{
            "dns": {
                "servers": [{ "tag": "u", "type": "udp", "server": "127.0.0.1", "server_port": 53 }],
                "response": {
                    "rules": [
                        { "conditions": [{ "type": "ip", "cidrs": ["10.0.0.0/8", "fd00::/8"] }], "action": "accept" },
                        { "conditions": [{ "type": "ip", "not": true, "cidrs": ["198.18.0.0/15", "10.0.0.0/8", "fd00::/8"] }], "action": "reject" }
                    ],
                    "fallback": { "upstream": "u" }
                }
            },
            "route": {
                "rules": [
                    { "name": "r1", "ip_cidr": ["10.0.0.0/8", "fd00::/8"], "port": ["443"], "outbound": "block" },
                    { "name": "r2", "ip_cidr": ["10.0.0.0/8", "fd00::/8"], "outbound": "direct" },
                    { "name": "r3", "ip_cidr": ["198.18.0.0/15", "10.0.0.0/8", "fd00::/8"], "outbound": "proxy" },
                    { "name": "r4", "port": ["53"], "not": { "ip_cidr": ["10.0.0.0/8", "fd00::/8"] }, "outbound": "alt" }
                ],
                "final": "fb"
            }
        }"#,
    )
    .unwrap();
    let mut shared = SharedMatchers::default();
    let router =
        Router::from_config_sharing(&config.routing, &builtin_clash_modes(), &mut shared).unwrap();
    let dns = DnsRouter::new_sharing(&config.dns, &builtin_clash_modes(), &mut shared).unwrap();
    drop(shared);
    let unshared_router = Router::from_config(&config.routing).unwrap();
    let unshared_dns = DnsRouter::new_with_modes(&config.dns, &builtin_clash_modes()).unwrap();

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
