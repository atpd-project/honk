use super::*;

#[test]
fn roundtrip_srs_v3_domains_cidrs_ports_and_logical_rules() {
    let domain_matcher = SuccinctDomainMatcher::new(
        &["exact.example.com".into(), "api.test.org".into()],
        &["google.com".into(), ".internal.lan".into()],
        false,
    );
    let ip_set = SrsIpSet::from_cidrs(&[
        "10.0.0.0/8".parse().unwrap(),
        "192.168.1.0/24".parse().unwrap(),
        "2001:db8::/32".parse().unwrap(),
    ]);

    let rule_set = SrsRuleSet {
        version: 3,
        rules: vec![
            SrsHeadlessRule::Default(Box::new(SrsDefaultRule {
                network: vec!["tcp".into()],
                domain: Some(domain_matcher),
                domain_keyword: vec!["analytics".into()],
                ip_set: Some(ip_set),
                port: vec![443],
                port_range_raw: vec!["8000:8080".into()],
                port_range: vec![PortRange {
                    start: 8000,
                    end: 8080,
                }],
                process_name: vec!["curl".into()],
                ..Default::default()
            })),
            SrsHeadlessRule::Logical(SrsLogicalRule {
                mode: SrsLogicalMode::And,
                rules: vec![
                    SrsHeadlessRule::Default(Box::new(SrsDefaultRule {
                        domain: Some(SuccinctDomainMatcher::new(
                            &[],
                            &["blocked.invalid".into()],
                            false,
                        )),
                        ..Default::default()
                    })),
                    SrsHeadlessRule::Default(Box::new(SrsDefaultRule {
                        port: vec![80, 443],
                        ..Default::default()
                    })),
                ],
                invert: false,
            }),
        ],
    };

    let bytes = rule_set.to_bytes().unwrap();
    assert_eq!(&bytes[..3], b"SRS");
    assert_eq!(bytes[3], 3);

    let decoded = SrsRuleSet::from_bytes(&bytes).unwrap();
    assert_eq!(decoded.version, 3);
    assert_eq!(decoded.rules.len(), 2);

    // First rule requires all items (network + domain + ip + port + process_name).
    assert!(decoded.matches(&SrsMatchInput {
        network: Some("tcp"),
        domain: Some("www.google.com"),
        dst_ip: Some("10.1.2.3".parse().unwrap()),
        dst_port: Some(443),
        process_name: Some("curl"),
        ..Default::default()
    }));
    assert!(decoded.matches(&SrsMatchInput {
        network: Some("tcp"),
        domain: Some("sub.internal.lan"),
        dst_ip: Some("2001:db8::1".parse().unwrap()),
        dst_port: Some(8050),
        process_name: Some("curl"),
        ..Default::default()
    }));
    assert!(!decoded.matches(&SrsMatchInput {
        network: Some("udp"),
        domain: Some("www.google.com"),
        dst_ip: Some("10.1.2.3".parse().unwrap()),
        dst_port: Some(443),
        process_name: Some("curl"),
        ..Default::default()
    }));

    // Second rule (logical AND): blocked.invalid + port 80/443.
    assert!(decoded.matches(&SrsMatchInput {
        domain: Some("a.blocked.invalid"),
        dst_port: Some(443),
        ..Default::default()
    }));
    assert!(!decoded.matches(&SrsMatchInput {
        domain: Some("a.blocked.invalid"),
        dst_port: Some(53),
        ..Default::default()
    }));

    // Check succinct dump recovery.
    let SrsHeadlessRule::Default(first) = &decoded.rules[0] else {
        panic!("expected default rule");
    };
    let (exact, suffix) = first.domain.as_ref().unwrap().dump();
    assert_eq!(exact, vec!["api.test.org", "exact.example.com"]);
    assert_eq!(suffix, vec![".internal.lan", "google.com"]);
}

#[test]
fn succinct_domain_matcher_v1_legacy_and_v2_semantics() {
    for legacy in [true, false] {
        let m = SuccinctDomainMatcher::new(
            &["only.exact.com".into()],
            &["example.org".into(), ".dotonly.net".into()],
            legacy,
        );
        assert!(m.matches("only.exact.com"));
        assert!(!m.matches("sub.only.exact.com"));
        assert!(m.matches("example.org"));
        assert!(m.matches("a.b.example.org"));
        assert!(!m.matches("notexample.org"));
        assert!(m.matches("sub.dotonly.net"));
        assert!(!m.matches("dotonly.net"));
    }
}

#[test]
fn ipset_range_to_cidr_decomposition_is_exact() {
    let cidrs: Vec<IpNet> = vec![
        "192.168.0.0/24".parse().unwrap(),
        "192.168.1.0/24".parse().unwrap(),
        "2001:db8:0:1::/64".parse().unwrap(),
    ];
    let set = SrsIpSet::from_cidrs(&cidrs);
    let recovered = set.to_cidrs();
    assert_eq!(
        recovered,
        vec![
            "192.168.0.0/23".parse::<IpNet>().unwrap(),
            "2001:db8:0:1::/64".parse::<IpNet>().unwrap(),
        ]
    );
    assert!(set.contains("192.168.1.254".parse().unwrap()));
    assert!(!set.contains("192.168.2.1".parse().unwrap()));
}

#[test]
fn rejects_malformed_srs_inputs() {
    assert!(SrsRuleSet::from_bytes(b"BAD\x03").is_err());
    assert!(SrsRuleSet::from_bytes(b"SRS\x00").is_err());
    assert!(SrsRuleSet::from_bytes(b"SRS\x63").is_err());
    assert!(SrsRuleSet::from_bytes(b"SRS\x03not-zlib").is_err());
}

#[test]
fn router_evaluates_local_binary_srs_rule_set_from_json_config() {
    let dir = tempfile::tempdir().unwrap();
    let srs_path = dir.path().join("cn.srs");
    let rule_set = SrsRuleSet {
        version: 3,
        rules: vec![
            SrsHeadlessRule::Default(Box::new(SrsDefaultRule {
                domain: Some(SuccinctDomainMatcher::new(
                    &["exact.cn".into()],
                    &["baidu.com".into()],
                    false,
                )),
                ..Default::default()
            })),
            SrsHeadlessRule::Default(Box::new(SrsDefaultRule {
                ip_set: Some(SrsIpSet::from_cidrs(&["114.114.114.0/24".parse().unwrap()])),
                ..Default::default()
            })),
        ],
    };
    std::fs::write(&srs_path, rule_set.to_bytes().unwrap()).unwrap();

    let routing_json = serde_json::json!({
        "rule_set": [
            {
                "tag": "cn",
                "type": "local",
                "format": "binary",
                "path": srs_path.to_str().unwrap()
            }
        ],
        "rules": [
            {
                "rule_set": ["cn"],
                "outbound": "direct"
            }
        ],
        "final": "proxy"
    });
    let routing: honk_config::routing::RoutingConfig =
        serde_json::from_value(routing_json).unwrap();
    let router = crate::Router::from_config(&routing).unwrap();

    assert_eq!(
        router.route(&crate::ConnectionInfo {
            domain: Some("www.baidu.com".into()),
            dst_ip: "1.1.1.1".parse().unwrap(),
            dst_port: 443,
            ..Default::default()
        }),
        "direct"
    );
    assert_eq!(
        router.route(&crate::ConnectionInfo {
            domain: Some("example.com".into()),
            dst_ip: "114.114.114.114".parse().unwrap(),
            dst_port: 53,
            ..Default::default()
        }),
        "direct"
    );
    assert_eq!(
        router.route(&crate::ConnectionInfo {
            domain: Some("github.com".into()),
            dst_ip: "140.82.121.4".parse().unwrap(),
            dst_port: 443,
            ..Default::default()
        }),
        "proxy"
    );

    // Undeclared rule_set must fail closed at router compile time.
    let bad_routing: honk_config::routing::RoutingConfig =
        serde_json::from_value(serde_json::json!({
            "rules": [{ "rule_set": ["missing"], "outbound": "direct" }],
            "final": "proxy"
        }))
        .unwrap();
    assert!(crate::Router::from_config(&bad_routing).is_err());
}

#[test]
fn inline_source_and_pure_ip_ebpf_lpm_lowering() {
    let dir = tempfile::tempdir().unwrap();
    let src_path = dir.path().join("custom.json");
    std::fs::write(
        &src_path,
        serde_json::json!({
            "version": 3,
            "rules": [{ "domain_suffix": ["corp.internal"] }]
        })
        .to_string(),
    )
    .unwrap();
    let geoip_path = dir.path().join("geoip-cn.srs");
    let geoip_srs = SrsRuleSet {
        version: 3,
        rules: vec![SrsHeadlessRule::Default(Box::new(SrsDefaultRule {
            ip_set: Some(SrsIpSet::from_cidrs(&["223.5.5.0/24".parse().unwrap()])),
            ..Default::default()
        }))],
    };
    assert!(geoip_srs.pure_dst_ip_cidrs().is_some());
    std::fs::write(&geoip_path, geoip_srs.to_bytes().unwrap()).unwrap();

    let routing: honk_config::routing::RoutingConfig =
        serde_json::from_value(serde_json::json!({
            "rule_set": [
                { "tag": "inline-ads", "type": "inline", "rules": [{ "domain_keyword": ["adserver"] }] },
                { "tag": "corp-src", "type": "local", "format": "source", "path": src_path.to_str().unwrap() },
                { "tag": "geoip-cn", "type": "local", "format": "binary", "path": geoip_path.to_str().unwrap() }
            ],
            "rules": [
                { "rule_set": "inline-ads", "outbound": "block" },
                { "rule_set": "corp-src", "outbound": "direct" },
                { "rule_set": "geoip-cn", "outbound": "direct" }
            ],
            "final": "proxy"
        }))
        .unwrap();
    let router = crate::Router::from_config(&routing).unwrap();

    // Verify pure-IP `.srs` lowered directly to `CompiledPredicate::DestinationIp` (eBPF LPM).
    assert!(matches!(
        router.compiled_routes()[2].conditions[0].predicate,
        crate::ir::CompiledPredicate::DestinationIp(_)
    ));
    assert_eq!(
        router.route(&crate::ConnectionInfo {
            domain: Some("track.adserver.net".into()),
            ..Default::default()
        }),
        "block"
    );
    assert_eq!(
        router.route(&crate::ConnectionInfo {
            domain: Some("git.corp.internal".into()),
            ..Default::default()
        }),
        "direct"
    );
    assert_eq!(
        router.route(&crate::ConnectionInfo {
            dst_ip: "223.5.5.5".parse().unwrap(),
            ..Default::default()
        }),
        "direct"
    );
}

#[test]
fn decodes_official_sing_box_compiled_srs_fixtures_and_match_source() {
    // Generated directly by `/usr/bin/sing-box rule-set compile`.
    const OFFICIAL_PURE_IP_SRS: &[u8] = &[
        83, 82, 83, 2, 120, 218, 98, 100, 96, 99, 100, 128, 0, 102, 22, 46, 6, 6, 6, 22, 174, 255,
        255, 255, 179, 28, 51, 78, 97, 0, 17, 255, 5, 20, 24, 121, 119, 48, 32, 1, 176, 192, 127,
        100, 192, 0, 8, 0, 0, 255, 255, 198, 135, 21, 197,
    ];
    const OFFICIAL_MIXED_SRS: &[u8] = &[
        83, 82, 83, 2, 120, 218, 98, 98, 96, 98, 96, 100, 96, 96, 96, 113, 98, 96, 96, 96, 218, 26,
        181, 106, 213, 170, 85, 43, 86, 49, 64, 128, 148, 82, 110, 126, 178, 94, 114, 106, 102,
        102, 78, 98, 65, 65, 94, 126, 110, 106, 81, 98, 65, 70, 69, 126, 73, 42, 87, 158, 94, 98,
        9, 87, 114, 98, 69, 234, 127, 6, 70, 6, 38, 6, 102, 70, 150, 228, 252, 162, 130, 255, 12,
        12, 156, 76, 140, 187, 21, 126, 255, 103, 96, 0, 4, 0, 0, 255, 255, 10, 211, 25, 37,
    ];

    let ip_rs = SrsRuleSet::from_bytes(OFFICIAL_PURE_IP_SRS).expect("decode official pure IP");
    assert!(ip_rs.pure_dst_ip_cidrs().is_some_and(|v| v.len() == 3));
    assert!(ip_rs.matches(&SrsMatchInput {
        dst_ip: Some("198.51.100.42".parse().unwrap()),
        ..Default::default()
    }));
    assert!(ip_rs.matches(&SrsMatchInput {
        dst_ip: Some("2001:db8::1".parse().unwrap()),
        ..Default::default()
    }));
    assert!(!ip_rs.matches(&SrsMatchInput {
        dst_ip: Some("8.8.8.8".parse().unwrap()),
        ..Default::default()
    }));

    let mix_rs = SrsRuleSet::from_bytes(OFFICIAL_MIXED_SRS).expect("decode official mixed");
    assert!(mix_rs.matches(&SrsMatchInput {
        domain: Some("exact.example.com"),
        ..Default::default()
    }));
    assert!(mix_rs.matches(&SrsMatchInput {
        domain: Some("api.anthropic.com"),
        ..Default::default()
    }));
    assert!(mix_rs.matches(&SrsMatchInput {
        domain: Some("git.corp.local"),
        dst_port: Some(8443),
        ..Default::default()
    }));
    assert!(!mix_rs.matches(&SrsMatchInput {
        domain: Some("git.corp.local"),
        dst_port: Some(80),
        ..Default::default()
    }));

    // Verify `rule_set_ip_cidr_match_source: true` lowers pure-IP `.srs` to `SourceIp` LPM.
    let dir = tempfile::tempdir().unwrap();
    let ip_path = dir.path().join("official-ip.srs");
    std::fs::write(&ip_path, OFFICIAL_PURE_IP_SRS).unwrap();
    let routing: honk_config::routing::RoutingConfig = serde_json::from_value(serde_json::json!({
        "rule_set": [
            { "tag": "src-nets", "type": "local", "format": "binary", "path": ip_path.to_str().unwrap() }
        ],
        "rules": [
            { "rule_set": "src-nets", "rule_set_ip_cidr_match_source": true, "outbound": "direct" }
        ],
        "final": "proxy"
    }))
    .unwrap();
    let router = crate::Router::from_config(&routing).unwrap();
    assert!(matches!(
        router.compiled_routes()[0].conditions[0].predicate,
        crate::ir::CompiledPredicate::SourceIp(_)
    ));
    assert_eq!(
        router.route(&crate::ConnectionInfo {
            src_ip: "198.51.100.7".parse().unwrap(),
            dst_ip: "1.1.1.1".parse().unwrap(),
            ..Default::default()
        }),
        "direct"
    );
}
