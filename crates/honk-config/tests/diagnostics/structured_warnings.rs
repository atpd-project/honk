use honk_config::{
    Config,
    config::ConfigSeed,
    diagnostic::{DiagnosticSources, SafeValue},
};
use serde::de::DeserializeSeed;

#[test]
fn api_exposure_warning_covers_custom_binds_without_values() {
    for (bind, secret, expected) in [
        ("", "", false),
        ("127.0.0.1:9090", "", false),
        ("[::1]:9090", "", false),
        (":9090", "", true),
        ("192.0.2.221:9090", "", true),
        ("[2001:db8::221]:9090", "", true),
        ("0.0.0.0:9090", "PRIVATE_SECRET", false),
    ] {
        let body = serde_json::json!({"experimental": {"clash_api": {"external_controller": bind, "secret": secret}}}).to_string();
        let mut diagnostics = Vec::new();
        ConfigSeed {
            diagnostics: &mut diagnostics,
            source: DiagnosticSources::new(None).root(),
        }
        .deserialize(&mut serde_json::Deserializer::from_str(&body))
        .unwrap();
        assert_eq!(
            diagnostics
                .iter()
                .filter(|d| d.code == "unsafe-api-bind")
                .count(),
            usize::from(expected)
        );
        if expected {
            assert_eq!(
                diagnostics[0].setting.to_string(),
                "experimental.clash_api.external_controller"
            );
        }
        let text = format!("{diagnostics:?}");
        assert!(
            !text.contains("PRIVATE_SECRET")
                && !text.contains("9090")
                && !text.contains("192.0.2")
                && !text.contains("2001:db8")
        );
    }
}

#[test]
fn included_api_warning_keeps_diagnostics() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root.json");
    let child = dir.path().join("api.json");
    std::fs::write(
        &root,
        r#"{"include":["api.json"],"experimental":{"cache_file":{"enabled":false}}}"#,
    )
    .unwrap();
    std::fs::write(
        &child,
        r#"{"experimental":{"clash_api":{"external_controller":"192.0.2.221:9090"}}}"#,
    )
    .unwrap();
    let mut diagnostics = Vec::new();
    let loaded = Config::from_json_file_with_sources(
        &root,
        &std::collections::HashMap::new(),
        honk_config::sources::SourceLimits::DEFAULT,
        &mut diagnostics,
    )
    .unwrap();
    assert_eq!(loaded.sources.len(), 2);
    let warning = diagnostics
        .iter()
        .find(|d| d.code == "unsafe-api-bind")
        .unwrap();
    assert_eq!(
        warning.setting.to_string(),
        "experimental.clash_api.external_controller"
    );
}

fn assert_warning_precedes_terminal(
    diagnostics: &[honk_config::diagnostic::DetailedDiagnostic],
    code: &str,
) {
    assert_eq!(diagnostics.len(), 2);
    assert_eq!(
        diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.terminal)
            .count(),
        1
    );
    assert_eq!(diagnostics[0].code, code);
    assert!(!diagnostics[0].terminal);
    assert!(matches!(&diagnostics[0].value, SafeValue::Redacted));
    assert!(diagnostics[1].terminal);
}

#[test]
fn api_warning_survives_later_structured_node_failure() {
    let input = r#"{
    "experimental": {
        "clash_api": {
            "external_controller": "0.0.0.0:9090"
        }
    },
    "outbounds": [{}]
}"#;
    let mut diagnostics = Vec::new();
    assert!(Config::from_json_str_with_detailed_diagnostics(input, &mut diagnostics).is_err());
    assert_warning_precedes_terminal(&diagnostics, "unsafe-api-bind");
    assert_eq!(
        diagnostics[0].setting.to_string(),
        "experimental.clash_api.external_controller"
    );
    let rendered = format!("{diagnostics:?}");
    assert!(!rendered.contains("0.0.0.0:9090"));
}

#[test]
fn ignored_sing_box_settings_warn_instead_of_dropping_silently() {
    let input = r#"{
        "ntp": { "enabled": true, "server": "time.apple.com" },
        "certificate": { "store": "system" },
        "network_namespaces": [{ "type": "default", "tag": "ns" }],
        "totally_unknown_key": { "nested": true },
        "inbounds": [
            { "type": "ebpf", "tag": "ebpf-in",
              "local": { "enabled": true, "cgroup_path": "/sys/fs/cgroup" },
              "shared": { "enabled": false } }
        ],
        "services": [{ "type": "some-future-service", "tag": "svc" }],
        "route": {
            "rules": [
                { "action": "sniff" },
                { "port": 53, "action": "hijack-dns" },
                { "domain_suffix": "example.com", "outbound": "direct" }
            ],
            "final": "direct"
        }
    }"#;
    let mut diagnostics = Vec::new();
    let config = Config::from_json_str_with_detailed_diagnostics(input, &mut diagnostics)
        .expect("ignored settings still parse");
    assert_eq!(config.routing.rules.len(), 1);

    let by_code = |code: &str| {
        diagnostics
            .iter()
            .filter(|d| d.code == code)
            .map(|d| d.setting.to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        by_code("ignored-config-section"),
        ["ntp", "certificate", "network_namespaces"]
    );
    assert_eq!(by_code("unknown-config-field").len(), 1);
    assert_eq!(by_code("ignored-ebpf-inbound-field"), ["inbounds[1].local"]);
    assert_eq!(by_code("unknown-service-type"), ["services[1]"]);
    assert_eq!(
        by_code("ignored-action-only-rule"),
        ["route.rules[1]", "route.rules[2]"]
    );
    assert!(diagnostics.iter().all(|d| !d.terminal));
    // Operator-supplied names and values stay out of diagnostics.
    let rendered = format!("{diagnostics:?}");
    assert!(!rendered.contains("totally_unknown_key"));
    assert!(!rendered.contains("time.apple.com"));
    assert!(!rendered.contains("some-future-service"));
}

#[test]
fn ebpf_entry_and_api_service_shadowed_by_explicit_sections_warn() {
    let input = r#"{
        "inbounds": [
            { "type": "ebpf", "tag": "ebpf-1", "wan_interface": ["eth0"] },
            { "type": "ebpf", "tag": "ebpf-2", "wan_interface": ["eth1"] }
        ],
        "services": [{ "type": "api", "listen": "127.0.0.1", "listen_port": 9091 }],
        "experimental": {
            "native_api": { "enabled": true, "listen": "127.0.0.1:9080" }
        }
    }"#;
    let mut diagnostics = Vec::new();
    let config = Config::from_json_str_with_detailed_diagnostics(input, &mut diagnostics)
        .expect("shadowed entries still parse");
    assert_eq!(config.ebpf_inbound().wan_interface, ["eth1"]);
    assert_eq!(config.experimental.native_api.listen, "127.0.0.1:9080");
    let codes = diagnostics.iter().map(|d| d.code).collect::<Vec<_>>();
    assert!(codes.contains(&"ignored-ebpf-inbound"), "{codes:?}");
    assert!(codes.contains(&"ignored-api-service"), "{codes:?}");
}

#[test]
fn include_key_is_not_an_unknown_field() {
    // `include` is expanded by the source loader; a seed that still sees
    // it (candidate validation, export reload) must not warn.
    let mut diagnostics = Vec::new();
    Config::from_json_str_with_detailed_diagnostics(
        r#"{"include":["extra.json"],"route":{"final":"direct"}}"#,
        &mut diagnostics,
    )
    .expect("include key parses");
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
}
