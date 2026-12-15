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
