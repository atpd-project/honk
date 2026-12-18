use honk_config::Config;

#[test]
fn dae_extension_is_rejected_with_single_terminal_diagnostic() {
    let file = tempfile::Builder::new().suffix(".dae").tempfile().unwrap();
    std::fs::write(file.path(), "global {\n nfqueue_enable: false\n}\n").unwrap();
    let mut diagnostics = Vec::new();
    let error = Config::from_file_with_detailed_diagnostics(
        file.path().to_str().unwrap(),
        &mut diagnostics,
    )
    .unwrap_err();
    assert_eq!(error.diagnostic.code, "unsupported-config-format");
    assert_eq!(diagnostics.iter().filter(|d| d.terminal).count(), 1);
}

#[test]
fn extensionless_config_defaults_to_json() {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
        file.path(),
        r#"{"inbounds":[{"type":"ebpf","tag":"ebpf-in","tproxy_port":12345,"nfqueue_enable":false}]}"#,
    )
    .unwrap();
    let mut diagnostics = Vec::new();
    let config = Config::from_file_with_detailed_diagnostics(
        file.path().to_str().unwrap(),
        &mut diagnostics,
    )
    .unwrap();
    assert_eq!(config.ebpf_inbound().tproxy_port, 12345);
    assert!(!config.ebpf_inbound().nfqueue_enable);
    assert!(diagnostics.is_empty());
}
