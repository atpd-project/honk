use honk_config::diagnostic::{
    DetailedDiagnostic, DiagnosticSources, SafeValue, SettingPath, finish_attempt,
};
use honk_config::error::{DetailedConfigError, ErrorCategory};

#[test]
fn failure_preserves_prefix_and_has_one_safe_terminal() {
    let first = DiagnosticSources::new(None);
    let second = DiagnosticSources::new(None);
    let prefix = DetailedDiagnostic::warning(
        "invalid-scalar",
        first.root(),
        SettingPath::new("global").field("check_tolerance"),
        SafeValue::Redacted,
        "invalid duration; keeping the default",
    );
    let mut diagnostics = vec![prefix.clone()];
    let error = DetailedConfigError::new(
        ErrorCategory::Parse,
        "invalid-value",
        second.root(),
        SettingPath::new("dns").field("client_subnet"),
        "invalid value",
    );
    let result: Result<(), _> = finish_attempt(Err(error), &mut diagnostics);
    let error = result.unwrap_err();
    assert_eq!(diagnostics[0], prefix);
    assert_eq!(diagnostics.iter().filter(|d| d.terminal).count(), 1);
    assert!(!diagnostics[0].source.same_source(&diagnostics[1].source));
    assert!(matches!(
        error.into_legacy(),
        honk_config::ConfigError::Parse(_)
    ));
    assert_eq!(diagnostics[0].to_legacy().value, "<redacted>");
}

#[test]
fn legacy_fallbacks_name_the_field_and_expected_form_but_not_the_value() {
    let sources = DiagnosticSources::new(None);
    let validation = |text: &str| honk_config::ConfigError::Validation(text.into());
    for (original, setting, message) in [
        (
            validation("global.dial_mode PRIVATE"),
            "global.dial_mode",
            "expected ip, domain, domain+, or domain++",
        ),
        (
            validation("global.data_dir PRIVATE"),
            "global.data_dir",
            "expected a non-empty absolute path",
        ),
        (
            validation("global.check_interval PRIVATE"),
            "global.check_interval",
            "expected a positive duration",
        ),
        (
            validation("global.tproxy_mark PRIVATE"),
            "global.tproxy_mark",
            "expected the compiled datapath mark",
        ),
        (
            validation("global.so_mark_from_dae PRIVATE"),
            "global.so_mark_from_dae",
            "expected a mark clear of datapath-reserved and TPROXY bits",
        ),
        (
            validation("invalid dns.bind \"PRIVATE\": invalid host"),
            "dns.bind",
            "expected IP:port or a udp://, tcp:// or tcp+udp:// host:port",
        ),
        (
            honk_config::ConfigError::UnknownProtocol("PRIVATE".into()),
            "nodes.protocol",
            "unknown node protocol; expected ss, trojan, vmess, vless, socks5, hysteria2, tuic, anytls, direct or block",
        ),
        (
            honk_config::ConfigError::UnsupportedPolicy("PRIVATE".into()),
            "groups.policy",
            "unsupported group policy; expected selector, urltest, loadbalance, fallback or score",
        ),
        (
            honk_config::ConfigError::Parse("PRIVATE".into()),
            "config",
            "invalid configuration",
        ),
    ] {
        let error = DetailedConfigError::from_legacy(original, sources.root());
        assert_eq!(
            (
                error.diagnostic.setting.to_string().as_str(),
                error.diagnostic.message
            ),
            (setting, message)
        );
        assert!(!format!("{error:?} {error}").contains("PRIVATE"));
    }
}

#[test]
fn parser_errors_name_the_entry_being_read() {
    for (input, code, setting) in [
        (
            r#"{"outbounds":[{"tag":"PRIVATE_GROUP","type":"honk"}]}"#,
            "invalid-structured-config",
            "outbounds",
        ),
        (
            r#"{"outbounds":[{"tag":"first","type":"selector"},{"tag":"PRIVATE_GROUP","type":"selector","icon":123}]}"#,
            "invalid-structured-config",
            "outbounds",
        ),
        (
            r#"{"outbounds":[{"tag":"first","type":"socks","server":"192.0.2.1","server_port":1080},{"tag":"PRIVATE","type":"ssr","server":"192.0.2.2","server_port":1}]}"#,
            "invalid-structured-config",
            "outbounds",
        ),
        ("{ invalid json", "invalid-structured-config", "config"),
    ] {
        let error =
            honk_config::Config::from_json_str_with_detailed_diagnostics(input, &mut Vec::new())
                .unwrap_err();
        assert_eq!(
            (error.diagnostic.code, error.diagnostic.setting.to_string()),
            (code, setting.to_owned()),
            "{input}"
        );
        assert!(!format!("{error:?}").contains("PRIVATE"));
    }
}

#[test]
fn source_metadata_retains_include_ancestry_without_input() {
    let sources = DiagnosticSources::new(Some("entry.json".into()));
    let child = sources.add(Some("child.json".into()), Some(0));
    let decoded = sources.add(None, Some(child.index()));
    assert_eq!(decoded.index(), 2);
    assert_eq!(sources.metadata()[2].parent, Some(1));
    assert_eq!(
        sources.metadata()[1].path.as_deref(),
        Some(std::path::Path::new("child.json"))
    );
    assert!(sources.root().same_table(&decoded));
}

#[test]
fn legacy_error_projection_preserves_every_category_without_payload() {
    let sources = DiagnosticSources::new(None);
    let errors = [
        honk_config::ConfigError::Io(std::io::Error::other("secret")),
        honk_config::ConfigError::Parse("secret".into()),
        honk_config::ConfigError::Parse("unsupported VLESS share-link parameter 'secret'".into()),
        honk_config::ConfigError::Parse("duplicate VLESS share-link parameter 'secret'".into()),
        honk_config::ConfigError::Parse("VLESS parameter 'secret' is inactive with mux=off".into()),
        honk_config::ConfigError::Parse("VLESS parameter 'secret' requires mux=xray".into()),
        honk_config::ConfigError::Parse("duplicate VLESS share-link parameter 'mux' secret".into()),
        honk_config::ConfigError::Include("secret".into()),
        honk_config::ConfigError::Validation("secret".into()),
        honk_config::ConfigError::Serialization("secret".into()),
        honk_config::ConfigError::UnknownProtocol("secret".into()),
        honk_config::ConfigError::UnsupportedPolicy("secret".into()),
    ];
    for original in errors {
        let category = ErrorCategory::of(&original);
        let detailed = DetailedConfigError::from_legacy(original, sources.root());
        if category == ErrorCategory::Parse {
            assert_eq!(detailed.diagnostic.code, "config-parse");
            assert_eq!(detailed.diagnostic.setting.to_string(), "config");
        }
        assert!(!format!("{detailed:?} {detailed}").contains("secret"));
        let legacy = detailed.into_legacy();
        assert_eq!(ErrorCategory::of(&legacy), category);
        assert!(!format!("{legacy:?} {legacy}").contains("secret"));
    }
}

#[test]
fn collection_admission_preserves_the_intrinsic_field_and_cause() {
    let mut node = honk_config::node::Node::from_share_link(
    "vless://00000000-0000-0000-0000-000000000001@example.invalid:443?security=tls&flow=xtls-rprx-vision",
)
.unwrap();
    node.vless_mut().unwrap().tls.enabled = false;
    node.id = node.derive_id();
    let config = honk_config::Config {
        nodes: vec![node],
        ..Default::default()
    };
    let error = config.validate_detailed().unwrap_err();
    assert_eq!(error.diagnostic.setting.to_string(), "nodes[1].flow");
    assert_eq!(error.diagnostic.code, "invalid-config-value");
    assert_eq!(error.diagnostic.entry_index, Some(1));
}

#[test]
fn routing_admission_identifies_the_invalid_target_without_echoing_it() {
    let mut config = honk_config::Config::default();
    config.routing.default_outbound = "PRIVATE_TARGET".into();
    let error = config.validate_detailed().unwrap_err();
    assert_eq!(error.diagnostic.setting.to_string(), "routing.fallback");
    assert_eq!(error.diagnostic.code, "unknown-routing-target");
    assert!(!format!("{error:?}{error}").contains("PRIVATE_TARGET"));
}

#[test]
fn included_semantic_error_redacts_payload_and_reports_setting() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root.json");
    let child = dir.path().join("child.json");
    std::fs::write(
        &root,
        r#"{"global":{"tproxy_port":12345},"include":["child.json"]}"#,
    )
    .unwrap();
    std::fs::write(&child, r#"{"global":{"nfqueue_enable":"PRIVATE_INVALID"}}"#).unwrap();
    let mut diagnostics = Vec::new();
    let error = honk_config::Config::from_json_file_with_sources(
        &root,
        &std::collections::HashMap::new(),
        honk_config::sources::SourceLimits::DEFAULT,
        &mut diagnostics,
    )
    .unwrap_err();
    assert_eq!(
        error.diagnostic.setting.to_string(),
        "global.nfqueue_enable"
    );
    assert_eq!(diagnostics.iter().filter(|d| d.terminal).count(), 1);
    assert!(!format!("{diagnostics:?}{error}").contains("PRIVATE_INVALID"));
}

#[test]
fn structured_node_failure_retains_its_semantic_field() {
    let node = honk_config::node::Node::from_share_link(
        "vless://00000000-0000-0000-0000-000000000001@example.invalid:443?security=tls",
    )
    .unwrap();
    let mut value = serde_json::to_value(node).unwrap();
    let mut invalid_transport = value.clone();
    invalid_transport["transport"] = serde_json::json!({"type": "PRIVATE_INVALID"});
    let mut invalid_headers = value.clone();
    invalid_headers["transport"] =
        serde_json::json!({"type": "ws", "headers": {"Connection": "PRIVATE_INVALID"}});
    let mut conflicting_headers = value.clone();
    conflicting_headers["transport"] = serde_json::json!({
        "type": "ws",
        "headers": {"X-Test": "PRIVATE_INVALID", "x-test": "different"}
    });
    let mut xhttp_headers = value.clone();
    xhttp_headers["transport"] =
        serde_json::json!({"type": "xhttp", "headers": {"Host": "PRIVATE_INVALID"}});
    let mut null_headers = value.clone();
    null_headers["transport"] = serde_json::json!({"type": "ws", "headers": null});
    let mut typed_headers = value.clone();
    typed_headers["transport"] =
        serde_json::json!({"type": "ws", "headers": {"PRIVATE_INVALID": false}});
    let mut invalid_uot = value.clone();
    invalid_uot["type"] = "vmess".into();
    invalid_uot["udp_over_tcp"] = "PRIVATE_INVALID".into();
    value["flow"] = serde_json::json!("PRIVATE_INVALID");
    let alias_conflict = serde_json::json!({
        "tag": "vless-conflict",
        "type": "vless",
        "server": "example.invalid",
        "server_port": 443,
        "uuid": "00000000-0000-0000-0000-000000000001",
        "password": "PRIVATE_INVALID",
    });
    for (node, setting, entry_index) in [
        (value, "outbounds[1].flow", Some(1)),
        (alias_conflict, "outbounds[1].uuid", Some(1)),
        (invalid_transport, "outbounds", None),
        (invalid_headers, "outbounds[1].ws_headers", Some(1)),
        (conflicting_headers, "outbounds[1].ws_headers", Some(1)),
        (xhttp_headers, "outbounds[1].xhttp", Some(1)),
        (null_headers, "outbounds", None),
        (typed_headers, "outbounds[1].transport.headers", Some(1)),
        (invalid_uot, "outbounds[1].udp_over_tcp", Some(1)),
    ] {
        let body = serde_json::json!({"outbounds": [node]}).to_string();
        let mut diagnostics = Vec::new();
        let error =
            honk_config::Config::from_json_str_with_detailed_diagnostics(&body, &mut diagnostics)
                .unwrap_err();
        assert_eq!(error.diagnostic.setting.to_string(), setting);
        assert_eq!(error.diagnostic.entry_index, entry_index);
        assert!(error.diagnostic.line.is_some());
        assert!(!format!("{diagnostics:?}{error}").contains("PRIVATE_INVALID"));
    }
}

#[test]
fn quic_mtu_discovery_errors_name_the_shared_field() {
    use serde_json::json;
    for body in [
        json!({"outbounds": [{
            "tag": "hy2", "type": "hysteria2", "server": "example.invalid",
            "server_port": 443, "password": "PRIVATE_SECRET",
            "disable_path_mtu_discovery": true,
            "disable_mtu_discovery": false,
        }]}),
        json!({"outbounds": [{
            "tag": "hy2", "type": "hysteria2", "server": "example.invalid",
            "server_port": 443, "password": "PRIVATE_SECRET",
            "disable_mtu_discovery": "PRIVATE_INVALID",
        }]}),
    ] {
        let mut diagnostics = Vec::new();
        let error = honk_config::Config::from_json_str_with_detailed_diagnostics(
            &body.to_string(),
            &mut diagnostics,
        )
        .unwrap_err();
        assert_eq!(error.diagnostic.code, "invalid-structured-config");
        assert_eq!(error.diagnostic.setting.to_string(), "outbounds");
        assert_eq!(error.diagnostic.value, SafeValue::Redacted);
        assert!(!format!("{diagnostics:?}{error}").contains("PRIVATE"));
    }
}

#[test]
fn node_entry_diagnostics_keep_coordinates_across_json_sources() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root.json");
    let child = dir.path().join("child.json");
    std::fs::write(
        &root,
        serde_json::json!({
            "outbounds": [{
                "tag": "ok", "type": "socks", "server": "127.0.0.1", "server_port": 1080
            }],
            "include": ["child.json"]
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        &child,
        serde_json::json!({
            "outbounds": [{
                "tag": "bad",
                "type": "vless",
                "server": "example.invalid",
                "server_port": 443,
                "uuid": "00000000-0000-0000-0000-000000000001",
                "flow": "PRIVATE"
            }]
        })
        .to_string(),
    )
    .unwrap();

    let mut diagnostics = Vec::new();
    let error = honk_config::Config::from_json_file_with_sources(
        &root,
        &std::collections::HashMap::new(),
        honk_config::sources::SourceLimits::DEFAULT,
        &mut diagnostics,
    )
    .unwrap_err();
    assert_eq!(error.diagnostic.setting.to_string(), "outbounds[2].flow");
    assert_eq!(error.diagnostic.entry_index, Some(2));
    assert_eq!(diagnostics.iter().filter(|d| d.terminal).count(), 1);
    assert!(!format!("{diagnostics:?}{error}").contains("PRIVATE"));
}
