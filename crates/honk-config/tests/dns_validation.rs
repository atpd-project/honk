use honk_config::Config;

fn dns_validation_fixture(name: &str) -> Config {
    let json = match name {
        "request-rule-missing.dae" => serde_json::json!({
            "dns": {
                "upstream": [{ "name": "default", "address": "1.1.1.1:53", "protocol": "udp" }],
                "routing": {
                    "request": {
                        "rules": [{
                            "conditions": [{ "type": "qname", "matchers": [{ "full": "example.com" }] }],
                            "action": { "upstream": "missing" }
                        }],
                        "fallback": { "upstream": "default" }
                    }
                }
            }
        })
        .to_string(),
        "request-fallback-missing.dae" => serde_json::json!({
            "dns": {
                "upstream": [{ "name": "default", "address": "1.1.1.1:53", "protocol": "udp" }],
                "routing": {
                    "request": {
                        "rules": [{
                            "conditions": [{ "type": "qname", "matchers": [{ "full": "example.com" }] }],
                            "action": { "upstream": "default" }
                        }],
                        "fallback": { "upstream": "missing" }
                    }
                }
            }
        })
        .to_string(),
        "explicit-only-alidns-catchall.dae" => serde_json::json!({
            "dns": {
                "upstream": [{ "name": "alidns", "address": "1.1.1.1:53", "protocol": "udp" }],
                "routing": {
                    "request": {
                        "rules": [{
                            "conditions": [{ "type": "qname", "matchers": [{ "suffix": "." }] }],
                            "action": { "upstream": "alidns" }
                        }],
                        "fallback": { "upstream": "default" }
                    }
                }
            }
        })
        .to_string(),
        "explicit-only-alidns.dae" => serde_json::json!({
            "dns": {
                "upstream": [{ "name": "alidns", "address": "1.1.1.1:53", "protocol": "udp" }],
                "routing": {
                    "request": {
                        "rules": [],
                        "fallback": { "upstream": "default" }
                    }
                }
            }
        })
        .to_string(),
        "response-rule-missing.dae" => serde_json::json!({
            "dns": {
                "upstream": [{ "name": "default", "address": "1.1.1.1:53", "protocol": "udp" }],
                "routing": {
                    "request": { "rules": [], "fallback": { "upstream": "default" } },
                    "response": {
                        "rules": [{
                            "conditions": [{ "type": "ip", "cidrs": ["192.0.2.0/24"] }],
                            "action": { "upstream": "missing" }
                        }],
                        "fallback": "accept"
                    }
                }
            }
        })
        .to_string(),
        "response-fallback-missing.dae" => serde_json::json!({
            "dns": {
                "upstream": [{ "name": "default", "address": "1.1.1.1:53", "protocol": "udp" }],
                "routing": {
                    "request": { "rules": [], "fallback": { "upstream": "default" } },
                    "response": { "rules": [], "fallback": { "upstream": "missing" } }
                }
            }
        })
        .to_string(),
        "dae-uppercase-request-mismatch.dae" => serde_json::json!({
            "dns": {
                "upstream": [{ "name": "AliDNS", "address": "1.1.1.1:53", "protocol": "udp" }],
                "routing": {
                    "request": {
                        "rules": [{
                            "conditions": [{ "type": "qname", "matchers": [{ "full": "example.com" }] }],
                            "action": { "upstream": "alidns" }
                        }],
                        "fallback": { "upstream": "AliDNS" }
                    }
                }
            }
        })
        .to_string(),
        "dae-uppercase-response-mismatch.dae" => serde_json::json!({
            "dns": {
                "upstream": [{ "name": "AliDNS", "address": "1.1.1.1:53", "protocol": "udp" }],
                "routing": {
                    "request": { "rules": [], "fallback": { "upstream": "AliDNS" } },
                    "response": {
                        "rules": [{
                            "conditions": [{ "type": "ip", "cidrs": ["192.0.2.0/24"] }],
                            "action": { "upstream": "alidns" }
                        }],
                        "fallback": "accept"
                    }
                }
            }
        })
        .to_string(),
        "dae-lowercase-declaration.dae" => serde_json::json!({
            "dns": {
                "upstream": [{ "name": "alidns", "address": "1.1.1.1:53", "protocol": "udp" }],
                "routing": {
                    "request": {
                        "rules": [{
                            "conditions": [{ "type": "qname", "matchers": [{ "full": "example.com" }] }],
                            "action": { "upstream": "alidns" }
                        }],
                        "fallback": { "upstream": "alidns" }
                    }
                }
            }
        })
        .to_string(),
        "empty-terminal-fallback.dae" => serde_json::json!({
            "dns": {
                "upstream": [],
                "routing": { "request": { "rules": [], "fallback": "reject" } }
            }
        })
        .to_string(),
        "empty-asis-fallback.dae" => serde_json::json!({
            "dns": {
                "upstream": [],
                "routing": { "request": { "rules": [], "fallback": "as_is" } }
            }
        })
        .to_string(),
        "response-named-fallback.dae" => serde_json::json!({
            "dns": {
                "upstream": [{ "name": "default", "address": "1.1.1.1:53", "protocol": "udp" }],
                "routing": {
                    "request": { "rules": [], "fallback": { "upstream": "default" } },
                    "response": { "rules": [], "fallback": { "upstream": "default" } }
                }
            }
        })
        .to_string(),
        _ => {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/dns-validation")
                .join(name);
            let source = std::fs::read_to_string(&path).unwrap();
            return Config::from_json_str(&source).unwrap();
        }
    };
    Config::from_json_str(&json).unwrap()
}

fn assert_missing_dns_upstream(config: &Config, location: &str, target: &str) {
    let error = config
        .validate_detailed()
        .expect_err("undeclared DNS target must fail");
    assert_eq!(
        error.category,
        honk_config::error::ErrorCategory::Validation
    );
    assert_eq!(error.diagnostic.code, "unknown-dns-upstream");
    assert_eq!(error.diagnostic.setting.to_string(), location);
    let mut corrected = config.clone();
    let mut declaration = corrected.dns.upstream[0].clone();
    declaration.name = target.into();
    corrected.dns.upstream.push(declaration);
    corrected.validate().unwrap();
}

fn assert_missing_legacy_fallback(config: &Config, expected_code: &str) {
    let error = config
        .validate_detailed()
        .expect_err("legacy fallback without a declaration must fail");
    assert_eq!(
        error.category,
        honk_config::error::ErrorCategory::Validation
    );
    assert_eq!(error.diagnostic.code, expected_code);
    assert_eq!(error.diagnostic.setting.to_string(), "dns.routing.fallback");
    let mut corrected = config.clone();
    corrected.dns.routing.fallback = "default".into();
    corrected.validate().unwrap();
}

#[test]
fn test_validate_rejects_dns_request_rule_target() {
    let config = dns_validation_fixture("request-rule-missing.dae");
    assert_missing_dns_upstream(&config, "dns.routing.request.rules[1].action", "missing");
}

#[test]
fn test_validate_rejects_dns_request_fallback_target() {
    let config = dns_validation_fixture("request-fallback-missing.dae");
    assert_missing_dns_upstream(&config, "dns.routing.request.fallback", "missing");
}

#[test]
fn test_validate_rejects_dns_implicit_fallback_after_catch_all() {
    let config = dns_validation_fixture("explicit-only-alidns-catchall.dae");
    assert_missing_dns_upstream(&config, "dns.routing.request.fallback", "default");
}

#[test]
fn test_validate_rejects_dns_implicit_fallback_without_request_routing() {
    let config = dns_validation_fixture("explicit-only-alidns.dae");
    assert_missing_dns_upstream(&config, "dns.routing.request.fallback", "default");
}

#[test]
fn test_validate_rejects_dns_response_rule_target() {
    let config = dns_validation_fixture("response-rule-missing.dae");
    assert_missing_dns_upstream(&config, "dns.routing.response.rules[1].action", "missing");
}

#[test]
fn test_validate_rejects_dns_response_fallback_target() {
    let config = dns_validation_fixture("response-fallback-missing.dae");
    assert_missing_dns_upstream(&config, "dns.routing.response.fallback", "missing");
}

#[test]
fn test_validate_rejects_dae_uppercase_declaration_mismatch() {
    let config = dns_validation_fixture("dae-uppercase-request-mismatch.dae");
    assert_missing_dns_upstream(&config, "dns.routing.request.rules[1].action", "alidns");

    let config = dns_validation_fixture("dae-uppercase-response-mismatch.dae");
    assert_missing_dns_upstream(&config, "dns.routing.response.rules[1].action", "alidns");
    dns_validation_fixture("dae-lowercase-declaration.dae")
        .validate()
        .unwrap();
}

#[test]
fn test_validate_accepts_dns_empty_upstreams_with_terminal_fallback() {
    dns_validation_fixture("empty-terminal-fallback.dae")
        .validate()
        .unwrap();
    let config = dns_validation_fixture("empty-asis-fallback.dae");
    config.validate().unwrap();
}

#[test]
fn test_validate_accepts_named_dns_response_fallback() {
    let config = dns_validation_fixture("response-named-fallback.dae");
    config.validate().unwrap();
}

#[test]
fn test_validate_rejects_effective_legacy_dns_rule_target() {
    let config = dns_validation_fixture("legacy-rule-missing.json");
    assert_missing_dns_upstream(&config, "dns.routing.rules[1].upstream", "missing");
}

#[test]
fn test_validate_rejects_omitted_legacy_dns_fallback() {
    let config = dns_validation_fixture("legacy-fallback-omitted.json");
    assert_missing_legacy_fallback(&config, "missing-dns-fallback");
}

#[test]
fn test_validate_rejects_empty_legacy_dns_fallback() {
    let config = dns_validation_fixture("legacy-fallback-empty.json");
    assert_missing_legacy_fallback(&config, "empty-dns-fallback");
    let mut declared_empty = config.clone();
    let mut upstream = declared_empty.dns.upstream[0].clone();
    upstream.name.clear();
    declared_empty.dns.upstream.push(upstream);
    declared_empty.validate().unwrap();
}

#[test]
fn test_validate_rejects_effective_legacy_dns_fallback_target() {
    let config = dns_validation_fixture("legacy-fallback-missing.json");
    assert_missing_legacy_fallback(&config, "unknown-dns-upstream");
}

#[test]
fn test_validate_rejects_promoted_legacy_dns_fallback_target() {
    let config = dns_validation_fixture("legacy-promotion-missing.json");
    assert_missing_legacy_fallback(&config, "unknown-dns-upstream");
}

#[test]
fn test_validate_accepts_legacy_dns_exact_case() {
    let config = dns_validation_fixture("legacy-exact-case.json");
    config.validate().unwrap();
}

#[test]
fn test_validate_rejects_last_legacy_dns_rule_target() {
    let mut config = dns_validation_fixture("legacy-exact-case.json");
    let mut last_rule = config.dns.routing.rules[0].clone();
    last_rule.domain = "last.example".into();
    last_rule.upstream = "missing".into();
    config.dns.routing.rules.push(last_rule);
    assert_missing_dns_upstream(&config, "dns.routing.rules[2].upstream", "missing");
}

#[test]
fn test_validate_accepts_legacy_dns_upstream_sentinel_without_rules() {
    let config = dns_validation_fixture("legacy-sentinel-upstream.json");
    config.validate().unwrap();
    let mut config = dns_validation_fixture("legacy-sentinel-upstream.json");
    config.dns.routing.fallback.clear();
    config.validate().unwrap();

    let config = dns_validation_fixture("legacy-sentinel-rules.json");
    assert_missing_legacy_fallback(&config, "missing-dns-fallback");
    let mut declared_sentinel = config.clone();
    let mut upstream = declared_sentinel.dns.upstream[0].clone();
    upstream.name = "upstream".into();
    declared_sentinel.dns.upstream.push(upstream);
    declared_sentinel.validate().unwrap();
}

#[test]
fn test_validate_typed_api_new_request_rules_ignore_legacy_fields() {
    let mut config = dns_validation_fixture("dae-lowercase-declaration.dae");
    config.dns.routing.rules.push(honk_config::dns::DnsRule {
        domain: "ignored.example".into(),
        upstream: "missing".into(),
    });
    config.dns.routing.fallback = "missing".into();
    config.validate().unwrap();
    assert_eq!(
        config.dns.routing.effective_request().as_ref(),
        &config.dns.routing.request,
    );
}

#[test]
fn test_validate_typed_api_legacy_rules_precede_new_request_fallback() {
    let mut config = dns_validation_fixture("dae-lowercase-declaration.dae");
    config.dns.routing.request.rules.clear();
    let legacy = dns_validation_fixture("legacy-exact-case.json");
    config.dns.upstream = legacy.dns.upstream;
    config.dns.routing.rules = legacy.dns.routing.rules;
    config.dns.routing.fallback = legacy.dns.routing.fallback;
    config.dns.routing.response = legacy.dns.routing.response;
    config.dns.routing.request.fallback =
        honk_config::dns::DnsRequestAction::Upstream("missing".into());
    config.validate().unwrap();
    assert_eq!(
        config.dns.routing.effective_request().as_ref(),
        &config.dns.routing.convert_legacy_rules(),
    );
}

fn quoted_upstream_config(declared: &str, target: &str) -> Config {
    let raw = serde_json::json!({
        "dns": {
            "upstream": [{
                "name": declared,
                "address": "192.0.2.1:53",
                "protocol": "udp"
            }],
            "routing": {
                "fallback": target,
                "request": {
                    "rules": [{
                        "conditions": [{ "type": "qname", "matchers": [{ "full": "quoted.example" }] }],
                        "action": { "upstream": target }
                    }],
                    "fallback": { "upstream": target }
                },
                "response": {
                    "rules": [{
                        "conditions": [
                            { "type": "upstream", "names": [target] },
                            { "type": "ip", "cidrs": ["192.0.2.0/24"] }
                        ],
                        "action": { "upstream": target }
                    }],
                    "fallback": { "upstream": target }
                }
            }
        }
    })
    .to_string();
    Config::from_json_str(&raw).unwrap()
}

#[test]
fn test_validate_resolves_dns_upstream_names_across_values() {
    use honk_config::dns::{DnsCond, DnsRequestAction, DnsResponseAction};
    for name in ["my dns", "alidns"] {
        let config = quoted_upstream_config(name, name);
        config
            .validate()
            .unwrap_or_else(|error| panic!("{name}: {error:?}"));
        let dns = &config.dns;
        assert_eq!(dns.upstream[0].name, name);
        let upstream = DnsRequestAction::Upstream(name.into());
        assert_eq!(dns.routing.request.rules[0].action, upstream);
        assert_eq!(dns.routing.request.fallback, upstream);
        assert_eq!(dns.routing.fallback, name);
        let requery = DnsResponseAction::Upstream(name.into());
        assert_eq!(dns.routing.response.rules[0].action, requery);
        assert_eq!(dns.routing.response.fallback, requery);
        assert_eq!(
            dns.routing.response.rules[0].conditions[0],
            DnsCond::Upstream {
                not: false,
                names: vec![name.into()],
            },
        );
    }
}

#[test]
fn test_validate_rejects_unknown_quoted_dns_upstream_name() {
    let mut config = quoted_upstream_config("my dns", "my dns");
    config.dns.routing.request.rules[0].action =
        honk_config::dns::DnsRequestAction::Upstream("'my dns'".into());
    assert_missing_dns_upstream(&config, "dns.routing.request.rules[1].action", "'my dns'");

    let config = quoted_upstream_config("my dns", "other dns");
    assert_missing_dns_upstream(&config, "dns.routing.request.rules[1].action", "other dns");
}

#[test]
fn subtag_rules_need_a_direct_upstream_and_only_qname() {
    let mk = |upstreams: serde_json::Value, rules: serde_json::Value| {
        Config::from_json_str(
            &serde_json::json!({
                "dns": {
                    "upstream": upstreams,
                    "routing": {
                        "request": {
                            "rules": rules,
                            "fallback": { "upstream": "providerdoh" }
                        }
                    }
                }
            })
            .to_string(),
        )
        .unwrap()
    };
    let subtag_qname = serde_json::json!([{
        "conditions": [
            { "type": "subtag", "tags": [{ "exact": "MyAirport" }] },
            { "type": "qname", "matchers": [{ "suffix": "private.example" }] }
        ],
        "action": { "upstream": "providerdoh" }
    }]);
    mk(
        serde_json::json!([{
            "name": "providerdoh",
            "address": "https://203.0.113.1/dns-query",
            "protocol": "https",
            "outbound": "direct"
        }]),
        subtag_qname.clone(),
    )
    .validate()
    .unwrap();

    for (upstreams, rules, code, setting) in [
        (
            serde_json::json!([{ "name": "providerdoh", "address": "https://203.0.113.1/dns-query", "protocol": "https" }]),
            subtag_qname.clone(),
            "subtag-dns-upstream-route",
            "dns.routing.request.rules[1].action",
        ),
        (
            serde_json::json!([{ "name": "providerdoh", "address": "https://203.0.113.1/dns-query", "protocol": "https", "outbound": "proxy" }]),
            subtag_qname.clone(),
            "subtag-dns-upstream-route",
            "dns.routing.request.rules[1].action",
        ),
        (
            serde_json::json!([
                { "name": "providerdoh", "address": "https://203.0.113.1/dns-query", "protocol": "https", "outbound": "direct" },
                { "name": "providerdoh", "address": "https://203.0.113.2/dns-query", "protocol": "https", "outbound": "proxy" }
            ]),
            subtag_qname.clone(),
            "subtag-dns-upstream-route",
            "dns.routing.request.rules[1].action",
        ),
        (
            serde_json::json!([
                { "name": "providerdoh", "address": "https://203.0.113.1/dns-query", "protocol": "https", "outbound": "proxy" },
                { "name": "providerdoh", "address": "https://203.0.113.2/dns-query", "protocol": "https", "outbound": "direct" }
            ]),
            subtag_qname,
            "subtag-dns-upstream-route",
            "dns.routing.request.rules[1].action",
        ),
        (
            serde_json::json!([{ "name": "providerdoh", "address": "https://203.0.113.1/dns-query", "protocol": "https", "outbound": "direct" }]),
            serde_json::json!([{
                "conditions": [{ "type": "subtag", "tags": [{ "exact": "MyAirport" }] }],
                "action": "as_is"
            }]),
            "subtag-dns-action",
            "dns.routing.request.rules[1].action",
        ),
        (
            serde_json::json!([{ "name": "providerdoh", "address": "https://203.0.113.1/dns-query", "protocol": "https", "outbound": "direct" }]),
            serde_json::json!([{
                "conditions": [
                    { "type": "subtag", "tags": [{ "exact": "MyAirport" }] },
                    { "type": "qtype", "types": [28] }
                ],
                "action": { "upstream": "providerdoh" }
            }]),
            "subtag-dns-condition",
            "dns.routing.request.rules[1].conditions",
        ),
    ] {
        let error = mk(upstreams, rules)
            .validate_detailed()
            .expect_err("unsafe subtag rule must fail");
        assert_eq!(error.diagnostic.code, code);
        assert_eq!(error.diagnostic.setting.to_string(), setting);
    }
}

#[test]
fn doh_method_and_headers_validate_and_translate_from_sing_box() {
    use honk_config::dns::DohMethod;

    let valid = Config::from_json_str(
        &serde_json::json!({
            "dns": {
                "upstream": [{
                    "name": "cf",
                    "address": "https://1.1.1.1/dns-query",
                    "protocol": "https",
                    "method": "get",
                    "headers": { "User-Agent": "honk-test", "user-agent": "honk-test" }
                }],
                "routing": { "request": { "fallback": { "upstream": "cf" } } }
            }
        })
        .to_string(),
    )
    .unwrap();
    valid.validate_detailed().unwrap();
    assert_eq!(valid.dns.upstream[0].method, DohMethod::Get);
    assert_eq!(
        valid.dns.upstream[0]
            .headers
            .get("user-agent")
            .map(String::as_str),
        Some("honk-test")
    );

    let sb = Config::from_json_str(
        &serde_json::json!({
            "dns": {
                "servers": [{
                    "tag": "cf-h3",
                    "type": "h3",
                    "server": "1.1.1.1",
                    "method": "GET",
                    "headers": { "X-Custom": ["one"] }
                }],
                "final": "cf-h3"
            }
        })
        .to_string(),
    )
    .unwrap();
    sb.validate_detailed().unwrap();
    assert_eq!(sb.dns.upstream[0].method, DohMethod::Get);
    assert_eq!(
        sb.dns.upstream[0]
            .headers
            .get("x-custom")
            .map(String::as_str),
        Some("one")
    );

    for bad_json in [
        serde_json::json!({
            "dns": { "upstream": [{ "name": "u", "address": "8.8.8.8:53", "protocol": "udp", "method": "GET" }], "routing": { "request": { "fallback": { "upstream": "u" } } } }
        }),
        serde_json::json!({
            "dns": { "upstream": [{ "name": "u", "address": "1.1.1.1:853", "protocol": "tls", "headers": { "x-a": "1" } }], "routing": { "request": { "fallback": { "upstream": "u" } } } }
        }),
        serde_json::json!({
            "dns": { "upstream": [{ "name": "u", "address": "https://1.1.1.1/dns-query", "protocol": "https", "headers": { "Content-Type": "text/plain" } }], "routing": { "request": { "fallback": { "upstream": "u" } } } }
        }),
    ] {
        let cfg = Config::from_json_str(&bad_json.to_string()).unwrap();
        assert!(cfg.validate_detailed().is_err(), "{bad_json}");
    }
}
