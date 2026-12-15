use honk_config::Config;
use honk_config::dns::DnsCond;

const BASE: &str = r#"{
    "experimental": {
        "clash_api": {
            "default_mode": "google vpn",
            "mode_list": ["Rule", "Google VPN", "AllowAds"]
        }
    },
    "dns": {
        "upstream": [
            { "name": "ads", "address": "1.1.1.1:53", "protocol": "udp" }
        ],
        "routing": {
            "request": {
                "rules": [
                    {
                        "conditions": [
                            { "type": "clash_mode", "not": true, "names": ["AllowAds"] },
                            { "type": "qname", "matchers": [{ "suffix": "ads.example" }] }
                        ],
                        "action": "reject"
                    },
                    {
                        "conditions": [
                            { "type": "clash_mode", "names": ["Rule", "Google VPN"] }
                        ],
                        "action": { "upstream": "ads" }
                    }
                ],
                "fallback": "as_is"
            },
            "response": {
                "rules": [],
                "fallback": "accept"
            }
        }
    },
    "routing": {
        "rules": [
            { "name": "r1", "port": ["5228"], "clash_mode": ["Rule"], "outbound": "direct" },
            { "name": "r2", "clash_mode": ["GOOGLE VPN"], "not": { "clash_mode": ["AllowAds"] }, "outbound": "block" }
        ],
        "default_outbound": "direct"
    }
}"#;

fn parse(source: &str) -> (Config, Vec<honk_config::diagnostic::DetailedDiagnostic>) {
    let mut diagnostics = Vec::new();
    let config = Config::from_json_str_with_detailed_diagnostics(source, &mut diagnostics).unwrap();
    (config, diagnostics)
}

#[test]
fn custom_modes_follow_the_builtins_and_rules_reference_them() {
    let (config, _diagnostics) = parse(BASE);
    config.validate_detailed().unwrap();
    let api = &config.experimental.clash_api;
    assert_eq!(
        api.effective_modes(),
        ["Rule", "Global", "Direct", "Google VPN", "AllowAds"]
    );
    let modes = api.effective_modes();
    assert_eq!(
        honk_config::experimental::clash_mode_id(&modes, " allowads "),
        Some(4)
    );
    assert_eq!(
        honk_config::experimental::clash_mode_id(&modes, "Other"),
        None
    );

    let rules = &config.routing.rules;
    assert_eq!(rules[0].condition.clash_mode, ["Rule"]);
    assert_eq!(rules[1].condition.clash_mode, ["GOOGLE VPN"]);
    assert_eq!(rules[1].condition.not.clash_mode, ["AllowAds"]);

    let request = &config.dns.routing.request.rules;
    assert!(matches!(
        &request[0].conditions[0],
        DnsCond::ClashMode { not: true, names } if names == &["AllowAds"]
    ));
    assert!(matches!(
        &request[1].conditions[0],
        DnsCond::ClashMode { not: false, names } if names == &["Rule", "Google VPN"]
    ));
}

#[test]
fn clash_mode_references_and_declarations_are_validated() {
    for (from, to, code, setting) in [
        (
            r#""clash_mode": ["GOOGLE VPN"]"#,
            r#""clash_mode": ["Work"]"#,
            "unknown-clash-mode",
            "routing.rules[2]",
        ),
        (
            r#""not": { "clash_mode": ["AllowAds"] }"#,
            r#""not": { "clash_mode": ["Work"] }"#,
            "unknown-clash-mode",
            "routing.rules[2]",
        ),
        (
            r#""names": ["Rule", "Google VPN"]"#,
            r#""names": ["Rule", "Work"]"#,
            "unknown-clash-mode",
            "dns.routing.request.rules[2]",
        ),
        (
            r#""default_mode": "google vpn""#,
            r#""default_mode": "Work""#,
            "unknown-clash-mode",
            "experimental.clash_api.default_mode",
        ),
        (
            r#"["Rule", "Google VPN", "AllowAds"]"#,
            r#"["Rule", "Google VPN", "AllowAds", "allowads"]"#,
            "duplicate-clash-mode",
            "experimental.clash_api.mode_list[4]",
        ),
        (
            r#"["Rule", "Google VPN", "AllowAds"]"#,
            r#"["Rule", "Google VPN", "AllowAds", ""]"#,
            "invalid-clash-mode",
            "experimental.clash_api.mode_list[4]",
        ),
    ] {
        assert_eq!(BASE.matches(from).count(), 1, "{from}");
        let (config, _) = parse(&BASE.replace(from, to));
        let error = config.validate_detailed().unwrap_err();
        assert_eq!(error.diagnostic.code, code, "{to}");
        assert_eq!(error.diagnostic.setting.to_string(), setting, "{to}");
    }

    let names: Vec<_> = (0..61).map(|index| format!("m{index}")).collect();
    let ok_list = serde_json::to_string(
        &["Rule", "Google VPN", "AllowAds"]
            .into_iter()
            .chain(names[..59].iter().map(String::as_str))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let (config, _) = parse(&BASE.replace(r#"["Rule", "Google VPN", "AllowAds"]"#, &ok_list));
    config.validate_detailed().unwrap();
    let too_many_list = serde_json::to_string(
        &["Rule", "Google VPN", "AllowAds"]
            .into_iter()
            .chain(names[..60].iter().map(String::as_str))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let (config, _) = parse(&BASE.replace(r#"["Rule", "Google VPN", "AllowAds"]"#, &too_many_list));
    let error = config.validate_detailed().unwrap_err();
    assert_eq!(error.diagnostic.code, "too-many-clash-modes");
}

#[test]
fn mode_list_and_clash_mode_survive_structured_roundtrips() {
    let (config, _) = parse(BASE);
    let api: honk_config::experimental::ClashApiConfig =
        serde_json::from_value(serde_json::to_value(&config.experimental.clash_api).unwrap())
            .unwrap();
    assert_eq!(api, config.experimental.clash_api);
    let routing: honk_config::routing::RoutingConfig =
        serde_json::from_value(serde_json::to_value(&config.routing).unwrap()).unwrap();
    assert_eq!(routing.rules, config.routing.rules);
    let routing: honk_config::routing::RoutingConfig =
        serde_yaml::from_str(&serde_yaml::to_string(&config.routing).unwrap()).unwrap();
    assert_eq!(routing.rules, config.routing.rules);
    let api: honk_config::experimental::ClashApiConfig =
        toml::from_str(&toml::to_string(&config.experimental.clash_api).unwrap()).unwrap();
    assert_eq!(api, config.experimental.clash_api);

    // Structured input keeps a response clash_mode() rule for validation to refuse.
    let mut structured = config.clone();
    structured.dns.routing.response.rules = vec![honk_config::dns::DnsResponseRule {
        conditions: vec![DnsCond::ClashMode {
            not: false,
            names: vec!["Rule".into()],
        }],
        action: honk_config::dns::DnsResponseAction::Reject,
    }];
    let error = structured.validate_detailed().unwrap_err();
    assert_eq!(error.diagnostic.code, "request-only-dns-condition");
    assert_eq!(
        error.diagnostic.setting.to_string(),
        "dns.routing.response.rules[1]"
    );

    // A config without custom modes or clash_mode() serializes neither key.
    let plain = serde_json::to_value(Config::default()).unwrap();
    assert!(
        plain["experimental"]["clash_api"]
            .get("mode_list")
            .is_none()
    );
}
