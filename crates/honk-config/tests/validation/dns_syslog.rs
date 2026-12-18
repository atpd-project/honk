use honk_config::Config;

#[test]
fn defaults_and_both_address_families_survive_serialization() {
    let defaults = Config::default();
    assert!(!defaults.log.syslog_dns_enabled);
    assert!(!defaults.log.syslog_cee_enabled);
    assert!(defaults.log.syslog_addr.is_empty());
    assert!(defaults.log.syslog_hostname.is_empty());
    assert_eq!(defaults.log.effective_syslog_app_name(), "honk");
    for address in ["192.0.2.1:514", "[2001:db8::1]:514"] {
        let config = Config::from_json_str(&format!(
            r#"{{"log":{{"syslog_dns_enabled":true,"syslog_addr":"{address}"}}}}"#
        ))
        .unwrap();
        config.validate().unwrap();
        assert!(config.log.syslog_dns_enabled);
        assert_eq!(config.log.syslog_addr, address);
        let value = serde_json::to_value(&config).unwrap();
        let restored: Config = serde_json::from_value(value).unwrap();
        assert_eq!(restored.log, config.log);
        assert_eq!(restored.ebpf_inbound(), config.ebpf_inbound());
        assert_eq!(restored.runtime(), config.runtime());
    }
}

#[test]
fn enabled_requires_a_numeric_unicast_address_and_boolean() {
    for address in [
        "",
        "dns.example:514",
        "192.0.2.1",
        "192.0.2.1:0",
        "[::]:514",
        "224.0.0.1:514",
        "255.255.255.255:514",
        "[::ffff:224.0.0.1]:514",
    ] {
        let mut config = Config::default();
        config.log.syslog_dns_enabled = true;
        config.log.syslog_addr = address.into();
        assert!(config.validate().is_err(), "{address}");
    }
    assert!(Config::from_json_str(r#"{"log":{"syslog_dns_enabled":"perhaps"}}"#).is_err());
}

#[test]
fn identity_fields_parse_and_validate_without_header_injection() {
    let config = Config::from_json_str(
        r#"{"log":{"syslog_hostname":"router.example","syslog_app_name":"dns-audit"}}"#,
    )
    .unwrap();
    config.validate().unwrap();
    assert_eq!(config.log.syslog_hostname, "router.example");
    assert_eq!(config.log.effective_syslog_app_name(), "dns-audit");
    let decoded: Config = serde_json::from_value(serde_json::to_value(&config).unwrap()).unwrap();
    assert_eq!(decoded.log, config.log);
    for (host, app) in [
        ("h".repeat(255), "a".repeat(48)),
        (String::new(), "honk".into()),
    ] {
        let mut config = Config::default();
        config.log.syslog_hostname = host;
        config.log.syslog_app_name = Some(app);
        config.validate().unwrap();
    }
    for invalid in [
        "with space",
        " leading",
        "trailing ",
        "a\nb",
        "a\rb",
        "a\tb",
        "a\0b",
        "\u{7f}",
        "路由器",
    ] {
        for host_field in [true, false] {
            let mut config = Config::default();
            if host_field {
                config.log.syslog_hostname = invalid.into();
            } else {
                config.log.syslog_app_name = Some(invalid.into());
            }
            assert!(config.validate().is_err(), "{invalid:?}");
        }
    }
    for (host, app) in [
        ("h".repeat(256), "honk".into()),
        (String::new(), "a".repeat(49)),
        (String::new(), String::new()),
    ] {
        let mut config = Config::default();
        config.log.syslog_hostname = host;
        config.log.syslog_app_name = Some(app);
        assert!(config.validate().is_err());
    }
    assert!(
        Config::from_json_str(r#"{"log":{"syslog_app_name":"two apps"}}"#)
            .unwrap()
            .validate()
            .is_err()
    );
}

#[test]
fn cee_setting_is_a_boolean_and_defaults_to_plain_json() {
    let defaults = serde_json::to_value(Config::default()).unwrap();
    assert!(defaults.get("global").is_none());
    assert!(defaults["log"].get("syslog_cee_enabled").is_none());
    for expected in [false, true] {
        let config =
            Config::from_json_str(&format!(r#"{{"log":{{"syslog_cee_enabled":{expected}}}}}"#))
                .unwrap();
        config.validate().unwrap();
        let encoded = serde_json::to_value(&config).unwrap();
        assert_eq!(
            encoded["log"]
                .get("syslog_cee_enabled")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false),
            expected
        );
        let restored: Config = serde_json::from_value(encoded).unwrap();
        assert_eq!(restored.log, config.log);
    }
    for value in [
        serde_json::json!("false"),
        serde_json::json!(0),
        serde_json::Value::Null,
    ] {
        assert!(
            serde_json::from_value::<Config>(
                serde_json::json!({"log":{"syslog_cee_enabled":value}})
            )
            .is_err()
        );
    }
}

#[test]
fn removed_dns_syslog_format_settings_are_rejected_by_presence() {
    let keys = ["syslog_dns_template", "syslog_dns_json"];
    let temp = tempfile::tempdir().unwrap();
    let file = temp.path().join("removed-syslog.json");
    let encoded = serde_json::to_value(Config::default()).unwrap();
    for key in keys {
        assert!(encoded["log"].get(key).is_none());
        for value in [
            serde_json::json!("private-template-value"),
            serde_json::json!(""),
            serde_json::json!(false),
            serde_json::Value::Null,
        ] {
            let mut ebpf = serde_json::json!({});
            ebpf[key] = value;
            let error =
                serde_json::from_value::<honk_config::inbound::EbpfInboundConfig>(ebpf.clone())
                    .unwrap_err()
                    .to_string();
            assert!(error.contains("unknown field"), "{key}: {error}");
            assert!(!error.contains("private-template-value"));
            let mut inbound = ebpf;
            inbound["type"] = serde_json::json!("ebpf");
            inbound["tag"] = serde_json::json!("ebpf-in");
            let input = serde_json::json!({"inbounds": [inbound]});
            assert!(serde_json::from_value::<Config>(input.clone()).is_err());
            let input = input.to_string();
            assert!(Config::from_json_str(&input).is_err());
            std::fs::write(&file, input).unwrap();
            assert!(Config::from_file(file.to_str().unwrap()).is_err());
        }
    }
}
