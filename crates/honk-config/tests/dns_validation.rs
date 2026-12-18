use honk_config::Config;

fn dns_validation_fixture(name: &str) -> Config {
    let json = match name {
        "request-rule-missing.dae" => serde_json::json!({
            "dns": {
                "servers": [{ "tag": "default", "type": "udp", "server": "1.1.1.1", "server_port": 53 }],
                "rules": [{ "domain": ["example.com"], "server": "missing" }],
                "final": "default"
            }
        })
        .to_string(),
        "request-fallback-missing.dae" => serde_json::json!({
            "dns": {
                "servers": [{ "tag": "default", "type": "udp", "server": "1.1.1.1", "server_port": 53 }],
                "rules": [{ "domain": ["example.com"], "server": "default" }],
                "final": "missing"
            }
        })
        .to_string(),
        "explicit-only-alidns-catchall.dae" => serde_json::json!({
            "dns": {
                "servers": [{ "tag": "alidns", "type": "udp", "server": "1.1.1.1", "server_port": 53 }],
                "rules": [{ "domain_suffix": ["."], "server": "alidns" }],
                "final": "default"
            }
        })
        .to_string(),
        "explicit-only-alidns.dae" => serde_json::json!({
            "dns": {
                "servers": [{ "tag": "alidns", "type": "udp", "server": "1.1.1.1", "server_port": 53 }],
                "rules": [],
                "final": "default"
            }
        })
        .to_string(),
        "response-rule-missing.dae" => serde_json::json!({
            "dns": {
                "servers": [{ "tag": "default", "type": "udp", "server": "1.1.1.1", "server_port": 53 }],
                "rules": [],
                "final": "default",
                "response": {
                    "rules": [{
                        "conditions": [{ "type": "ip", "cidrs": ["192.0.2.0/24"] }],
                        "action": { "upstream": "missing" }
                    }],
                    "fallback": "accept"
                }
            }
        })
        .to_string(),
        "response-fallback-missing.dae" => serde_json::json!({
            "dns": {
                "servers": [{ "tag": "default", "type": "udp", "server": "1.1.1.1", "server_port": 53 }],
                "rules": [],
                "final": "default",
                "response": { "rules": [], "fallback": { "upstream": "missing" } }
            }
        })
        .to_string(),
        "dae-uppercase-request-mismatch.dae" => serde_json::json!({
            "dns": {
                "servers": [{ "tag": "AliDNS", "type": "udp", "server": "1.1.1.1", "server_port": 53 }],
                "rules": [{ "domain": ["example.com"], "server": "alidns" }],
                "final": "AliDNS"
            }
        })
        .to_string(),
        "dae-uppercase-response-mismatch.dae" => serde_json::json!({
            "dns": {
                "servers": [{ "tag": "AliDNS", "type": "udp", "server": "1.1.1.1", "server_port": 53 }],
                "rules": [],
                "final": "AliDNS",
                "response": {
                    "rules": [{
                        "conditions": [{ "type": "ip", "cidrs": ["192.0.2.0/24"] }],
                        "action": { "upstream": "alidns" }
                    }],
                    "fallback": "accept"
                }
            }
        })
        .to_string(),
        "dae-lowercase-declaration.dae" => serde_json::json!({
            "dns": {
                "servers": [{ "tag": "alidns", "type": "udp", "server": "1.1.1.1", "server_port": 53 }],
                "rules": [{ "domain": ["example.com"], "server": "alidns" }],
                "final": "alidns"
            }
        })
        .to_string(),
        "empty-terminal-fallback.dae" => serde_json::json!({
            "dns": {
                "servers": [],
                "rules": [],
                "final": "reject"
            }
        })
        .to_string(),
        "empty-asis-fallback.dae" => serde_json::json!({
            "dns": {
                "servers": [],
                "rules": [],
                "final": "as_is"
            }
        })
        .to_string(),
        "response-named-fallback.dae" => serde_json::json!({
            "dns": {
                "servers": [{ "tag": "default", "type": "udp", "server": "1.1.1.1", "server_port": 53 }],
                "rules": [],
                "final": "default",
                "response": { "rules": [], "fallback": { "upstream": "default" } }
            }
        })
        .to_string(),
        other => panic!("unknown dns validation fixture: {other}"),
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
    let mut declaration = corrected.dns.upstreams()[0].clone();
    declaration.name = target.into();
    corrected.dns.push_upstream(declaration);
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

fn quoted_upstream_config(declared: &str, target: &str) -> Config {
    let raw = serde_json::json!({
        "dns": {
            "servers": [{
                "tag": declared,
                "type": "udp",
                "server": "192.0.2.1",
                "server_port": 53
            }],
            "rules": [{
                "domain": ["quoted.example"],
                "server": target
            }],
            "final": target,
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
        assert_eq!(dns.upstreams()[0].name, name);
        let upstream = DnsRequestAction::Upstream(name.into());
        assert_eq!(dns.routing.request.rules[0].action, upstream);
        assert_eq!(dns.routing.request.fallback, upstream);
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
    let mk = |servers: serde_json::Value, rules: serde_json::Value| {
        Config::from_json_str(
            &serde_json::json!({
                "dns": {
                    "servers": servers,
                    "rules": rules,
                    "final": "providerdoh"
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
        "server": "providerdoh"
    }]);
    mk(
        serde_json::json!([{
            "tag": "providerdoh",
            "type": "https",
            "server": "203.0.113.1",
            "detour": "direct"
        }]),
        subtag_qname.clone(),
    )
    .validate()
    .unwrap();

    for (servers, rules, code, setting) in [
        (
            serde_json::json!([{ "tag": "providerdoh", "type": "https", "server": "203.0.113.1" }]),
            subtag_qname.clone(),
            "subtag-dns-upstream-route",
            "dns.routing.request.rules[1].action",
        ),
        (
            serde_json::json!([{ "tag": "providerdoh", "type": "https", "server": "203.0.113.1", "detour": "proxy" }]),
            subtag_qname.clone(),
            "subtag-dns-upstream-route",
            "dns.routing.request.rules[1].action",
        ),
        (
            serde_json::json!([
                { "tag": "providerdoh", "type": "https", "server": "203.0.113.1", "detour": "direct" },
                { "tag": "providerdoh", "type": "https", "server": "203.0.113.2", "detour": "proxy" }
            ]),
            subtag_qname.clone(),
            "subtag-dns-upstream-route",
            "dns.routing.request.rules[1].action",
        ),
        (
            serde_json::json!([
                { "tag": "providerdoh", "type": "https", "server": "203.0.113.1", "detour": "proxy" },
                { "tag": "providerdoh", "type": "https", "server": "203.0.113.2", "detour": "direct" }
            ]),
            subtag_qname,
            "subtag-dns-upstream-route",
            "dns.routing.request.rules[1].action",
        ),
        (
            serde_json::json!([{ "tag": "providerdoh", "type": "https", "server": "203.0.113.1", "detour": "direct" }]),
            serde_json::json!([{
                "conditions": [{ "type": "subtag", "tags": [{ "exact": "MyAirport" }] }],
                "action": "as_is"
            }]),
            "subtag-dns-action",
            "dns.routing.request.rules[1].action",
        ),
        (
            serde_json::json!([{ "tag": "providerdoh", "type": "https", "server": "203.0.113.1", "detour": "direct" }]),
            serde_json::json!([{
                "conditions": [
                    { "type": "subtag", "tags": [{ "exact": "MyAirport" }] },
                    { "type": "qtype", "types": [28] }
                ],
                "server": "providerdoh"
            }]),
            "subtag-dns-condition",
            "dns.routing.request.rules[1].conditions",
        ),
    ] {
        let error = mk(servers, rules)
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
                "servers": [{
                    "tag": "cf",
                    "type": "https",
                    "server": "1.1.1.1",
                    "method": "get",
                    "headers": { "User-Agent": "honk-test", "user-agent": "honk-test" }
                }],
                "final": "cf"
            }
        })
        .to_string(),
    )
    .unwrap();
    valid.validate_detailed().unwrap();
    let valid_upstreams = valid.dns.upstreams();
    assert_eq!(valid_upstreams[0].method, DohMethod::Get);
    assert_eq!(
        valid_upstreams[0]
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
    let sb_upstreams = sb.dns.upstreams();
    assert_eq!(sb_upstreams[0].method, DohMethod::Get);
    assert_eq!(
        sb_upstreams[0].headers.get("x-custom").map(String::as_str),
        Some("one")
    );

    for bad_json in [
        serde_json::json!({
            "dns": { "servers": [{ "tag": "u", "type": "udp", "server": "8.8.8.8", "server_port": 53, "method": "GET" }], "final": "u" }
        }),
        serde_json::json!({
            "dns": { "servers": [{ "tag": "u", "type": "tls", "server": "1.1.1.1", "server_port": 853, "headers": { "x-a": "1" } }], "final": "u" }
        }),
        serde_json::json!({
            "dns": { "servers": [{ "tag": "u", "type": "https", "server": "1.1.1.1", "headers": { "Content-Type": "text/plain" } }], "final": "u" }
        }),
    ] {
        let cfg = Config::from_json_str(&bad_json.to_string()).unwrap();
        assert!(cfg.validate_detailed().is_err(), "{bad_json}");
    }
}
