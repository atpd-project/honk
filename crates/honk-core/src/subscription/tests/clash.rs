use super::*;

mod vless;

#[test]
fn test_parse_clash_subscription() {
    let yaml = r#"
proxies:
  - name: "My SOCKS5"
    type: socks5
    server: 192.168.1.1
    port: 1080
  - name: "My SS"
    type: ss
    server: 10.0.0.1
    port: 8388
    cipher: aes-256-gcm
    password: secret
"#;
    let nodes = parse_clash_subscription(yaml, None).unwrap();
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].name, "My SOCKS5");
    assert_eq!(nodes[0].protocol(), NodeProtocol::Socks5);
    assert_eq!(nodes[0].host, "192.168.1.1");
    assert_eq!(nodes[0].port, 1080);
    assert_eq!(nodes[1].name, "My SS");
    assert_eq!(nodes[1].protocol(), NodeProtocol::SS);
    assert_eq!(
        nodes[1].shadowsocks().unwrap().encryption,
        Some("aes-256-gcm".to_string())
    );
}

#[test]
fn clash_vmess_udp_claim_imports_the_tcp_node() {
    let yaml = r#"proxies:
  - {name: udp-claim, type: vmess, server: vmess.example, port: 443, uuid: 11111111-1111-4111-8111-111111111111, cipher: auto, network: ws, ws-opts: {path: /}, udp: true}
  - {name: tcp-only, type: vmess, server: vmess.example, port: 443, uuid: 22222222-2222-4222-8222-222222222222, cipher: auto, udp: false}
"#;
    let nodes = parse_clash_subscription(yaml, None).unwrap();
    assert_eq!(
        nodes
            .iter()
            .map(|node| node.name.as_str())
            .collect::<Vec<_>>(),
        ["udp-claim", "tcp-only"]
    );
    assert_eq!(nodes[0].vmess().unwrap().network, None);
    assert!(!nodes[0].vmess().unwrap().udp_over_tcp);
    assert_eq!(nodes[1].vmess().unwrap().network.as_deref(), Some("tcp"));
    assert!(!honk_outbound::descriptor::carries_udp(
        honk_outbound::descriptor::UdpPath::Own(&nodes[0])
    ));
}

#[test]
fn clash_vmess_uot_only_imports_supported_wrappers() {
    let parse = |options: &str| {
        let body = format!(
            "proxies:\n  - {{type: vmess, name: n, server: example.com, port: 443, uuid: 11111111-1111-4111-8111-111111111111, {options}}}"
        );
        parse_clash_subscription(&body, None)
    };
    for (options, uot, udp) in [
        ("udp: true", false, false),
        ("alterId: 64", false, false),
        ("udp-over-tcp: false", false, false),
        ("udp-over-tcp: true", true, true),
        ("udp_over_tcp: {enabled: true, version: 0}", true, true),
        ("udp-over-tcp: {enabled: true, version: 2}", true, true),
        (
            "udp-over-tcp: {enabled: true, verison: 0}, alter-id: 0",
            true,
            true,
        ),
        ("udp-over-tcp: true, udp: false", true, false),
    ] {
        let nodes = parse(options).unwrap();
        let config = nodes[0].vmess().unwrap();
        assert_eq!(
            (config.udp_over_tcp, config.udp_enabled()),
            (uot, udp),
            "{options}"
        );
    }
    for value in ["{enabled: 'true'}", "'true'", "0", "[]"] {
        assert!(parse(&format!("udp-over-tcp: {value}")).is_err(), "{value}");
    }
    for wrapper in [
        "packet-encoding: xudp",
        "packet-addr: true",
        "xudp: true",
        "mux: true",
        "smux: {enabled: true}",
        "multiplex: {enabled: true}",
        "udp_over_tcp: false",
    ] {
        assert!(
            parse(&format!("udp-over-tcp: true, {wrapper}")).is_err(),
            "{wrapper}"
        );
    }
}

#[test]
fn tuic_alpn_defaults_follow_the_subscription_dialect() {
    for (alpn, clash_expected, other_expected) in [
        (None, Some("h3"), None),
        (Some("null"), Some("h3"), None),
        (Some("[]"), Some(""), Some("")),
        (Some(r#""""#), Some(""), Some("")),
        (Some(r#""  ""#), Some("  "), Some("  ")),
        (Some(r#"["tuic"]"#), Some("tuic"), Some("tuic")),
        (Some(r#"["h3","tuic"]"#), Some("h3,tuic"), Some("h3,tuic")),
    ] {
        let field = alpn.map_or_else(String::new, |value| format!(r#", "alpn": {value}"#));
        let clash = format!(
            r#"{{"proxies":[{{"name":"tuic","type":"tuic","server":"127.0.0.1","port":443,
                "uuid":"11111111-1111-4111-8111-111111111111","password":"secret"{field}}}]}}"#
        );
        let sing_box = format!(
            r#"{{"outbounds":[{{"tag":"tuic","type":"tuic","server":"127.0.0.1","server_port":443,
                "uuid":"11111111-1111-4111-8111-111111111111","password":"secret",
                "tls":{{"enabled":true{field}}}}}]}}"#
        );
        for (content, expected) in [(clash, clash_expected), (sing_box, other_expected)] {
            let nodes = parse_subscription_content(&Subscription::default(), &content).unwrap();
            assert_eq!(
                nodes[0].tuic().unwrap().alpn.as_deref(),
                expected,
                "{content}"
            );
        }
    }
}

#[test]
fn clash_imports_tuic_mtu_discovery() {
    let yaml = r#"proxies:
  - name: tuic
    type: tuic
    server: edge.example
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    password: secret
    disable-mtu-discovery: true
    udp-relay-mode: native
    reduce-rtt: false
    alpn: [h3]
    congestion-controller: bbr
    udp: true
"#;
    let json: serde_json::Value = serde_yaml::from_str(yaml).unwrap();
    for body in [yaml, &json.to_string()] {
        let nodes = parse_subscription_content(&Subscription::default(), body).unwrap();
        let tuic = nodes[0].tuic().unwrap();
        assert!(tuic.quic.disable_mtu_discovery);
    }
}

#[test]
fn clash_mtu_discovery_checks_protocol_and_boolean_aliases() {
    let parse = |protocol, fields: &str| {
        let body = format!(
            "proxies:\n  - {{type: {protocol}, server: edge.example, port: 443, uuid: 11111111-1111-4111-8111-111111111111, password: p, {fields}}}\n  - {{type: socks5, name: neighbor, server: other.example, port: 1080}}"
        );
        let mut diagnostics = Vec::new();
        let mut nodes = parse_subscription_content_with_diagnostics(
            &Subscription::default(),
            &body,
            &mut diagnostics,
        )
        .unwrap();
        assert_eq!(nodes.pop().unwrap().name, "neighbor");
        match (nodes.as_slice(), diagnostics.as_slice()) {
            ([node], []) => Ok(node.quic().map(|quic| quic.disable_mtu_discovery)),
            ([], [error]) => {
                assert_eq!(error.entry_index, Some(1));
                Err((error.code, error.message))
            }
            _ => panic!("{body}: {diagnostics:?}"),
        }
    };
    for protocol in ["tuic", "juicity", "hysteria2", "vless", "socks5"] {
        let quic = matches!(protocol, "tuic" | "juicity" | "hysteria2");
        for key in [
            "disable-mtu-discovery",
            "disable_mtu_discovery",
            "disable-path-mtu-discovery",
            "disable_path_mtu_discovery",
            "disablePathMTUDiscovery",
        ] {
            let result = parse(protocol, &format!("{key}: true"));
            if quic {
                assert_eq!(result, Ok(Some(true)), "{protocol}: {key}");
            } else {
                assert_eq!(
                    result,
                    Err((
                        "unsupported-subscription-entry",
                        "QUIC MTU discovery options are unsupported for this protocol"
                    ))
                );
            }
        }
        for value in ["false", "null"] {
            assert_eq!(
                parse(protocol, &format!("disable-mtu-discovery: {value}")),
                Ok(quic.then_some(false))
            );
        }
        if quic {
            assert_eq!(
                parse(
                    protocol,
                    "disable_mtu_discovery: true, disablePathMTUDiscovery: true"
                ),
                Ok(Some(true))
            );
            for fields in [
                "disable_mtu_discovery: false, disable-mtu-discovery: true",
                "disable_mtu_discovery: 'true'",
                "disable_mtu_discovery: 1",
                "disable_mtu_discovery: ''",
            ] {
                assert_eq!(
                    parse(protocol, fields).unwrap_err().0,
                    "malformed-subscription-entry",
                    "{fields}"
                );
            }
        } else {
            for value in ["''", "0"] {
                assert_eq!(
                    parse(protocol, &format!("disable_mtu_discovery: {value}")),
                    Ok(None)
                );
            }
        }
    }
}

#[test]
fn tuic_runtime_reuse_compares_effective_alpn_and_mtu_discovery() {
    use honk_outbound::runtime::OutboundRuntimeRegistry;
    use std::sync::Arc;

    let parse = |field| {
        parse_clash_subscription(
            &format!(
                "proxies:\n  - name: tuic\n    type: tuic\n    server: 127.0.0.1\n    port: 443\n    uuid: 11111111-1111-4111-8111-111111111111\n    password: secret\n    {field}\n"
            ),
            None,
        )
        .unwrap()
        .remove(0)
    };
    let off = "disable-mtu-discovery: false";
    let on = "disable-mtu-discovery: true";
    for (before, after, should_reuse) in [
        ("alpn: [h3]", "", true),
        ("alpn: [h3]", "alpn: null", true),
        ("alpn: [h3]", "alpn: [tuic]", false),
        ("", off, true),
        (off, "", true),
        (off, on, false),
        (on, off, false),
        (on, "disable_path_mtu_discovery: true", true),
    ] {
        let initial = parse(before);
        let first = OutboundRuntimeRegistry::build(std::slice::from_ref(&initial)).unwrap();
        let original = first.get(&initial.id).unwrap();
        let imported = parse(after);
        assert_eq!(imported.id, initial.id);
        let (next, reused) = OutboundRuntimeRegistry::build_reusing(
            std::slice::from_ref(&imported),
            64,
            Some(&first),
        )
        .unwrap();
        assert_eq!(reused.contains(&imported.id), should_reuse);
        assert_eq!(
            Arc::ptr_eq(&original, &next.get(&imported.id).unwrap()),
            should_reuse
        );
    }
}

#[test]
fn imported_tls_required_protocols_and_quic_options_are_preserved() {
    let implicit = r#"proxies:
  - name: implicit-trojan
    type: trojan
    server: trojan.example
    port: 443
    password: trojan-secret
"#;
    let node = parse_clash_subscription(implicit, None).unwrap().remove(0);
    assert!(node.trojan().unwrap().tls.enabled);
    assert!(
        parse_clash_subscription(
            &implicit.replace(
                "password: trojan-secret",
                "password: trojan-secret\n    tls: false"
            ),
            None
        )
        .is_err()
    );

    let yaml = r#"proxies:
  - name: hy2
    type: hysteria2
    server: hy2.example
    port: 443
    password: hy2-secret
    obfs: salamander
    obfs-password: obfs-secret
    up: 100 Mbps
    down-speed: 50 Mbps
    ports: ["4000:5000", 6000]
    hop-interval: 7s
    initial-stream-receive-window: 1234
    initial-conn-receive-window: 5678
    disable-mtu-discovery: true
    mtu: 1400
  - name: tuic
    type: tuic
    server: tuic.example
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    password: tuic-secret
    congestion-controller: bbr
    alpn: [h3, hq-29]
    initial-stream-receive-window: 2345
    initial-conn-receive-window: 6789
    mtu: 1450
  - name: anytls
    type: anytls
    server: anytls.example
    port: 443
    password: anytls-secret
    min-idle-session: 4
    idle-session-check-interval: 30s
    idle-session-timeout: 1m
"#;
    let nodes = parse_clash_subscription(yaml, None).unwrap();
    let hy2 = nodes[0].hysteria2().unwrap();
    assert_eq!(hy2.obfs.as_deref(), Some("obfs-secret"));
    assert_eq!(hy2.up_mbps, Some(100));
    assert_eq!(hy2.down_mbps, Some(50));
    assert_eq!(hy2.port_hopping.as_deref(), Some("4000-5000,6000"));
    assert_eq!(hy2.hop_interval, Some(7));
    assert_eq!(hy2.init_stream_recv_window, Some(1234));
    assert_eq!(hy2.init_conn_recv_window, Some(5678));
    assert_eq!(hy2.quic.mtu, Some(1400));
    assert!(hy2.quic.tls.enabled);
    let tuic = nodes[1].tuic().unwrap();
    assert_eq!(tuic.congestion.as_deref(), Some("bbr"));
    assert_eq!(tuic.alpn.as_deref(), Some("h3,hq-29"));
    assert_eq!(tuic.init_stream_recv_window, Some(2345));
    assert_eq!(tuic.init_conn_recv_window, Some(6789));
    assert_eq!(tuic.quic.mtu, Some(1450));
    assert!(tuic.quic.tls.enabled);
    let anytls = nodes[2].anytls().unwrap();
    assert_eq!(anytls.min_idle_session, Some(4));
    assert_eq!(anytls.idle_session_check_interval, Some(30));
    assert_eq!(anytls.idle_session_timeout, Some(60));
    assert!(anytls.tls.enabled);
}

#[test]
fn anytls_alpn_import_preserves_distinct_endpoints() {
    let subscription = Subscription::default();
    let nodes = parse_subscription_content(
        &subscription,
        r#"proxies:
  - {name: issue-173, server: anytls.example, port: 123, type: anytls, client-fingerprint: chrome, idle-session-check-interval: 30, idle-session-timeout: 30, min-idle-session: 0, alpn: [h2], password: secret, sni: tls.example, skip-cert-verify: true, udp: true, tfo: false}
  - {name: other-alpn, server: anytls.example, port: 123, type: anytls, password: secret, sni: tls.example, alpn: [http/1.1]}
  - {name: duplicate, server: anytls.example, port: 123, type: anytls, password: secret, sni: tls.example, alpn: [h2]}
"#,
    )
    .unwrap();

    assert_eq!(
        nodes
            .iter()
            .map(|node| node.name.as_str())
            .collect::<Vec<_>>(),
        ["issue-173", "other-alpn"]
    );
    let anytls = nodes[0].anytls().unwrap();
    assert_eq!(anytls.tls.alpn, ["h2"]);
    assert_eq!(nodes[1].tls().unwrap().alpn, ["http/1.1"]);
    assert!(anytls.tls.enabled);
    assert!(anytls.tls.skip_cert_verify);
    assert_eq!(anytls.network.as_deref(), Some("tcp,udp"));
    assert_eq!(anytls.min_idle_session, Some(0));
    assert_eq!(anytls.idle_session_check_interval, Some(30));
    assert_eq!(anytls.idle_session_timeout, Some(30));
}

#[test]
fn clash_alpn_keeps_opaque_members_and_rejects_non_strings() {
    let nodes = parse_clash_subscription(
        r#"proxies:
  - {name: opaque, type: anytls, server: anytls.example, port: 443, password: secret, alpn: ["h2,http/1.1"]}
  - {name: separate, type: anytls, server: anytls.example, port: 443, password: secret, alpn: [h2, http/1.1]}
  - {name: malformed, type: anytls, server: anytls.example, port: 443, password: secret, alpn: [h2, 123]}
"#,
        None,
    )
    .unwrap();
    assert_eq!(
        nodes
            .iter()
            .map(|node| node.name.as_str())
            .collect::<Vec<_>>(),
        ["opaque", "separate"]
    );
    assert_eq!(nodes[0].tls().unwrap().alpn, ["h2,http/1.1"]);
    assert_eq!(nodes[1].tls().unwrap().alpn, ["h2", "http/1.1"]);
    assert_ne!(nodes[0].id, nodes[1].id);
}
#[test]
fn test_parse_clash_vless_nested_fields() {
    let subscription_id = uuid::Uuid::new_v4();
    let yaml = r#"
proxies:
  - name: reality-vision
    type: vless
    server: reality.example
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    password: legacy-password
    servername: mask.example
    sni: mask.example
    flow: xtls-rprx-vision
    network: tcp
    client-fingerprint: chrome
    reality-opts:
      public-key: jHkr1EmJCyQxjU0HXJlNblVdXB4Z7yODHJhgJ5lqmzc
      short-id: a1b2c3d4
  - name: nested-ws
    type: vless
    server: ws.example
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    tls: true
    encryption: mlkem768x25519plus.native.1rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
    servername: tls.example
    network: ws
    ws-path: /flat
    ws-host: flat.example
    ws-opts:
      path: /nested
      headers:
        hOsT: websocket.example
  - name: nested-grpc
    type: vless
    server: grpc.example
    port: 443
    uuid: 22222222-2222-4222-8222-222222222222
    tls: true
    network: grpc
    grpc-service: flat-service
    grpc-opts:
      grpc-service-name: nested-service
  - name: missing-uuid
    type: vless
    server: plain.example
    port: 80
  - name: incomplete-reality
    type: vless
    server: invalid.example
    port: 443
    uuid: 33333333-3333-4333-8333-333333333333
    reality-opts:
      short-id: abcd
"#;

    let nodes = parse_clash_subscription(yaml, Some(subscription_id)).unwrap();
    assert_eq!(nodes.len(), 3);

    let reality = &nodes[0];
    assert_eq!(reality.protocol(), NodeProtocol::VLess);
    let reality_config = reality.vless().unwrap();
    assert_eq!(
        reality_config.uuid.as_deref(),
        Some("b831381d-6324-4d53-ad4f-8cda48b30811")
    );
    assert_eq!(reality_config.tls.sni.as_deref(), Some("mask.example"));
    assert_eq!(reality_config.flow.as_deref(), Some("xtls-rprx-vision"));
    assert_eq!(reality_config.transport.transport, "tcp");
    assert!(reality_config.tls.enabled);
    assert_eq!(
        reality_config.tls.reality_public_key.as_deref(),
        Some("jHkr1EmJCyQxjU0HXJlNblVdXB4Z7yODHJhgJ5lqmzc")
    );
    assert_eq!(
        reality_config.tls.reality_short_id.as_deref(),
        Some("a1b2c3d4")
    );
    assert_eq!(reality_config.tls.reality_spider_x.as_deref(), Some("/"));

    let ws = nodes[1].vless().unwrap();
    assert_eq!(ws.tls.sni.as_deref(), Some("tls.example"));
    assert_eq!(
        ws.encryption.as_deref(),
        Some("mlkem768x25519plus.native.1rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
    );
    assert_eq!(ws.transport.transport, "ws");
    assert_eq!(ws.transport.ws_path.as_deref(), Some("/nested"));
    assert_eq!(ws.transport.ws_host.as_deref(), Some("websocket.example"));

    let grpc = nodes[2].vless().unwrap();
    assert_eq!(grpc.transport.transport, "grpc");
    assert_eq!(
        grpc.transport.grpc_service.as_deref(),
        Some("nested-service")
    );

    for node in &nodes {
        assert_eq!(node.subscription_id, Some(subscription_id));
    }
}

#[test]
fn test_parse_clash_skips_removed_protocols() {
    // ssr/brook/trojan-go support is absent: subscription entries are
    // skipped with a warning instead of failing the whole fetch.
    let yaml = r#"
proxies:
  - name: "SSR node"
    type: ssr
    server: 10.0.0.2
    port: 8388
  - name: "Brook node"
    type: brook
    server: 10.0.0.3
    port: 8080
  - name: "Trojan-Go node"
    type: trojan-go
    server: 10.0.0.4
    port: 443
  - name: "OK"
    type: socks5
    server: 10.0.0.1
    port: 1080
"#;
    let nodes = parse_clash_subscription(yaml, None).unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].name, "OK");
}

#[test]
fn test_parse_clash_no_proxies() {
    let yaml = r#"
port: 7890
not-proxies: []
"#;
    let result = parse_clash_subscription(yaml, None);
    assert!(result.is_err());
}

#[test]
fn clash_imports_intrinsic_udp_nodes_but_rejects_false_restrictions() {
    let yaml = r#"proxies:
  - name: ss-udp
    type: ss
    server: ss.example
    port: 8388
    cipher: aes-128-gcm
    password: secret
    udp: true
  - name: socks-udp
    type: socks5
    server: socks.example
    port: 1080
    udp: true
  - name: hy2-udp
    type: hysteria2
    server: hy2.example
    port: 443
    udp: true
  - name: tuic-udp
    type: tuic
    server: tuic.example
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    udp: true
  - name: juicity-udp
    type: juicity
    server: juicity.example
    port: 443
    uuid: 22222222-2222-4222-8222-222222222222
    password: secret
    udp: true
  - name: false-restriction
    type: socks5
    server: false.example
    port: 1080
    udp: false
"#;
    let nodes = parse_clash_subscription(yaml, None).unwrap();
    assert_eq!(
        nodes
            .iter()
            .map(|node| node.name.as_str())
            .collect::<Vec<_>>(),
        ["ss-udp", "socks-udp", "hy2-udp", "tuic-udp", "juicity-udp"]
    );
}

#[test]
fn clash_ignores_disabled_features_but_not_malformed_tls_pins() {
    let yaml = r#"proxies:
  - name: conflicting-aliases
    type: trojan
    server: conflict.example
    port: 443
    password: secret
    skip-cert-verify: true
    skip_cert_verify: false
  - name: tls-disabled
    type: socks5
    server: socks.example
    port: 1080
    tls: false
    flow: 0
    network: null
    encryption: ""
    plugin: null
    plugin-opts: {}
    ws-opts:
      enabled: false
  - name: mux-disabled
    type: trojan
    server: trojan.example
    port: 443
    password: secret
    tls: true
    skip-cert-verify: true
    skip_cert_verify: true
    smux:
      enabled: false
  - name: malformed-pin
    type: socks5
    server: pin.example
    port: 1080
    pin-sha256:
      enabled: false
"#;
    let nodes = parse_clash_subscription(yaml, None).unwrap();
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].name, "tls-disabled");
    assert_eq!(nodes[1].name, "mux-disabled");
    assert!(nodes[1].trojan().unwrap().tls.skip_cert_verify);
}

#[test]
fn clash_imports_fingerprint_as_certificate_pin() {
    const PIN: &str = "84c855b4a09bba0ff518c778c0540da87acb9871dd3ae6dc5e8f78423e7ede05";
    let yaml = format!(
        r#"proxies:
  - {{name: tuic, type: tuic, server: tuic.example, port: 443, uuid: 11111111-1111-4111-8111-111111111111, password: secret, fingerprint: {PIN}}}
  - {{name: trojan, type: trojan, server: trojan.example, port: 443, password: secret, fingerprint: {PIN}}}
  - {{name: conflict, type: hysteria2, server: hy2.example, port: 443, password: secret, pin-sha256: 0000000000000000000000000000000000000000000000000000000000000000, fingerprint: {PIN}}}
  - {{name: socks, type: socks5, server: socks.example, port: 1080, fingerprint: {{enabled: false}}}}
"#
    );
    let nodes = parse_clash_subscription(&yaml, None).unwrap();
    assert_eq!(
        nodes
            .iter()
            .map(|node| node.name.as_str())
            .collect::<Vec<_>>(),
        ["tuic", "trojan"]
    );
    assert_eq!(
        nodes[0].tuic().unwrap().quic.tls.pin_sha256.as_deref(),
        Some(PIN)
    );
    assert_eq!(
        nodes[1].trojan().unwrap().tls.pin_sha256.as_deref(),
        Some(PIN)
    );
}

#[test]
fn clash_accepts_fixed_h3_alpn_and_tuic_empty_password() {
    let yaml = r#"proxies:
  - name: hy2-h3
    type: hysteria2
    server: hy2.example
    port: 443
    password: secret
    alpn: [h3]
  - name: juicity-h3
    type: juicity
    server: juicity.example
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    password: secret
    alpn: h3
  - name: tuic-absent-password
    type: tuic
    server: tuic.example
    port: 443
    uuid: 22222222-2222-4222-8222-222222222222
  - name: tuic-empty-password
    type: tuic
    server: tuic-empty.example
    port: 443
    uuid: 33333333-3333-4333-8333-333333333333
    password: ""
  - name: bad-alpn
    type: hysteria2
    server: bad.example
    port: 443
    alpn: [h3, hq-29]
"#;
    let nodes = parse_clash_subscription(yaml, None).unwrap();
    assert_eq!(
        nodes
            .iter()
            .map(|node| node.name.as_str())
            .collect::<Vec<_>>(),
        [
            "hy2-h3",
            "juicity-h3",
            "tuic-absent-password",
            "tuic-empty-password"
        ]
    );
    assert_eq!(nodes[2].tuic().unwrap().password, None);
    assert_eq!(nodes[3].tuic().unwrap().password.as_deref(), Some(""));
}

#[test]
fn clash_restores_fallback_names_and_lazy_ws_host_precedence() {
    let yaml = r#"proxies:
  - type: socks5
    server: first.example
    port: 1080
  - name: ""
    type: socks5
    server: second.example
    port: 1081
  - name: nested-host
    type: vless
    server: ws.example
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    network: ws
    ws-opts:
      headers:
        Host: nested.example
    ws-headers: [ignored-lower-priority-value]
    ws-host:
      ignored: malformed
  - name: ordered-fallback
    type: vless
    server: fallback.example
    port: 443
    uuid: 22222222-2222-4222-8222-222222222222
    network: ws
    ws-headers: headers.example
    ws-host: host.example
"#;
    let nodes = parse_clash_subscription(yaml, None).unwrap();
    assert_eq!(nodes[0].name, "socks5-first.example:1080");
    assert_eq!(nodes[1].name, "socks5-second.example:1081");
    assert_eq!(
        nodes[2].vless().unwrap().transport.ws_host.as_deref(),
        Some("nested.example")
    );
    assert_eq!(
        nodes[3].vless().unwrap().transport.ws_host.as_deref(),
        Some("headers.example")
    );
    for protocol in ["vless", "vmess", "trojan"] {
        let credential = if protocol == "trojan" {
            "password: secret"
        } else {
            "uuid: 11111111-1111-4111-8111-111111111111"
        };
        for (headers, expected) in [
            ("{Host: false}", Some("fallback.example")),
            ("{Host: [ignored]}", Some("fallback.example")),
            ("{Host: {ignored: true}}", Some("fallback.example")),
            ("{Host: .nan}", Some("fallback.example")),
            ("{Host: null, host: '  '}", Some("fallback.example")),
            ("{Host: false, host: front.example}", Some("front.example")),
            ("{Host: front.example, host: false}", Some("front.example")),
            (
                "{Host: first.example, host: second.example}",
                Some("first.example"),
            ),
            ("{Host: 5}", Some("5")),
            ("{Host: front.example, X-Bad: false}", None),
        ] {
            let input = format!(
                "proxies: [{{name: host-case, type: {protocol}, server: ws.example, port: 443, {credential}, tls: true, network: ws, ws-opts: {{headers: {headers}}}, ws-headers: fallback.example, ws-host: {{ignored: true}}}}]"
            );
            let result = parse_clash_subscription(&input, None);
            if let Some(expected) = expected {
                let nodes = result.unwrap();
                assert_eq!(nodes[0].name, "host-case");
                assert_eq!(
                    nodes[0].transport().unwrap().ws_host.as_deref(),
                    Some(expected)
                );
            } else {
                assert!(
                    result.is_err(),
                    "{protocol}: invalid non-Host header admitted"
                );
            }
        }
        let invalid_fallback = format!(
            "proxies: [{{type: {protocol}, server: ws.example, port: 443, {credential}, tls: true, network: ws, ws-opts: {{headers: {{Host: false}}}}, ws-headers: false, ws-host: fallback.example}}]"
        );
        assert!(parse_clash_subscription(&invalid_fallback, None).is_err());
    }
}

#[test]
fn clash_accepts_explicit_native_vless_udp_and_rejects_nondefault_juicity_windows() {
    let yaml = r#"proxies:
  - name: native-from-xudp-false
    type: vless
    server: legacy.example
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    udp: true
    xudp: false
  - name: native-from-none
    type: vless
    server: packet.example
    port: 443
    uuid: 22222222-2222-4222-8222-222222222222
    udp: true
    packet-encoding: none
  - name: disabled-mux
    type: vless
    server: mux.example
    port: 443
    uuid: 33333333-3333-4333-8333-333333333333
    udp: true
    smux:
      enabled: false
  - name: default-window
    type: juicity
    server: juic-good.example
    port: 443
    uuid: 44444444-4444-4444-8444-444444444444
    password: secret
    initial-stream-receive-window: 8388608
    initial-conn-receive-window: "8388608"
    mtu: 1400
  - name: custom-window
    type: juicity
    server: juic-bad.example
    port: 443
    uuid: 55555555-5555-4555-8555-555555555555
    password: secret
    initial-stream-receive-window: 1234
"#;
    let nodes = parse_clash_subscription(yaml, None).unwrap();
    assert_eq!(nodes.len(), 4);
    assert_eq!(nodes[0].name, "native-from-xudp-false");
    assert_eq!(
        nodes[0].vless().unwrap().udp_encoding,
        honk_config::node::VlessUdpEncoding::Native
    );
    assert_eq!(
        nodes[1].vless().unwrap().udp_encoding,
        honk_config::node::VlessUdpEncoding::Native
    );
    assert_eq!(
        nodes[2].vless().unwrap().udp_encoding,
        honk_config::node::VlessUdpEncoding::Xudp
    );
    assert_eq!(nodes[3].name, "default-window");
    assert_eq!(nodes[3].juicity().unwrap().quic.mtu, Some(1400));
}

const C07_CLASH_SERVERNAME_ALIASES: &str = r#"proxies:
  - name: empty
    type: trojan
    server: empty.example
    port: 443
    password: fixture-password
    servername: ""
    server-name: " \t"
    sni: null
  - name: equal
    type: trojan
    server: equal.example
    port: 443
    password: fixture-password
    servername: tls.example
    server-name: tls.example
    sni: tls.example
  - name: baseline
    type: trojan
    server: equal.example
    port: 443
    password: fixture-password
    sni: tls.example
  - name: conflict
    type: trojan
    server: conflict.example
    port: 443
    password: fixture-password
    servername: first.example
    server-name: second.example
"#;

#[test]
fn c07_clash_tls_name_aliases_normalize_empty_equal_and_conflict() {
    let nodes = parse_clash_subscription(C07_CLASH_SERVERNAME_ALIASES, None).unwrap();
    assert_eq!(
        nodes
            .iter()
            .map(|node| node.name.as_str())
            .collect::<Vec<_>>(),
        ["empty", "equal", "baseline"]
    );
    assert_eq!(nodes[0].tls().unwrap().sni, None);
    assert_eq!(nodes[1].tls().unwrap().sni.as_deref(), Some("tls.example"));
    assert_eq!(nodes[1].id, nodes[2].id);
}

const C09_CLASH_NONFINITE_CREDENTIAL: &str = r#"proxies:
  - name: nonfinite-password
    type: hysteria2
    server: nonfinite.example
    port: 443
    auth: usable-auth
    password: .nan
  - name: finite-password
    type: hysteria2
    server: finite.example
    port: 443
    auth: usable-auth
    password: 12345
"#;

#[test]
fn c09_clash_rejects_nonfinite_credential_even_with_valid_alias() {
    let nodes = parse_clash_subscription(C09_CLASH_NONFINITE_CREDENTIAL, None).unwrap();
    assert_eq!(
        nodes
            .iter()
            .map(|node| node.name.as_str())
            .collect::<Vec<_>>(),
        ["finite-password"]
    );
    assert_eq!(
        nodes[0].hysteria2().unwrap().auth.as_deref(),
        Some("usable-auth")
    );
}

const C11_CLASH_ANYTLS_NETWORK: &str = r#"proxies:
  - name: anytls-udp-first
    type: anytls
    server: udp-first.example
    port: 443
    password: password
    anytls-network: udp
    network: tcp,udp
    udp: true
  - name: anytls-list-first
    type: anytls
    server: list-first.example
    port: 443
    password: password
    anytls-network: tcp,udp
    network: udp
    udp: true
  - name: anytls-boolean-only
    type: anytls
    server: boolean-only.example
    port: 443
    password: password
    udp: true
  - name: anytls-tcp
    type: anytls
    server: tcp.example
    port: 443
    password: password
    anytls-network: tcp
    udp: false
  - name: anytls-empty
    type: anytls
    server: empty.example
    port: 443
    password: password
    anytls-network: ""
    network: null
  - name: anytls-conflict
    type: anytls
    server: conflict.example
    port: 443
    password: password
    anytls-network: tcp
    udp: true
  - name: anytls-unsupported
    type: anytls
    server: unsupported.example
    port: 443
    password: password
    network: quic
"#;

#[test]
fn c11_clash_anytls_network_aliases_resolve_before_udp() {
    let nodes = parse_clash_subscription(C11_CLASH_ANYTLS_NETWORK, None).unwrap();
    assert_eq!(
        nodes
            .iter()
            .map(|node| node.name.as_str())
            .collect::<Vec<_>>(),
        [
            "anytls-udp-first",
            "anytls-list-first",
            "anytls-boolean-only",
            "anytls-tcp",
            "anytls-empty"
        ]
    );
    assert_eq!(nodes[0].anytls().unwrap().network.as_deref(), Some("udp"));
    assert_eq!(
        nodes[1].anytls().unwrap().network.as_deref(),
        Some("tcp,udp")
    );
    assert_eq!(
        nodes[2].anytls().unwrap().network.as_deref(),
        Some("tcp,udp")
    );
    assert_eq!(nodes[3].anytls().unwrap().network.as_deref(), Some("tcp"));
    assert_eq!(nodes[4].anytls().unwrap().network, None);
    assert_eq!(
        nodes
            .iter()
            .map(|node| {
                honk_outbound::descriptor::carries_udp(honk_outbound::descriptor::UdpPath::Own(
                    node,
                ))
            })
            .collect::<Vec<_>>(),
        [true, true, true, false, true]
    );
}

#[test]
fn c14_feed_duration_aliases_compare_after_ceiling() {
    const FEED: &str = r#"proxies:
      - {name: hy2, type: hysteria2, server: example.com, port: 443, password: password, hop-interval: 500ms, mhop: 1s}
      - {name: anytls, type: anytls, server: example.com, port: 443, password: password, idle-session-timeout: 1000ms, idle-session-check-interval: 0ms}
    "#;
    let nodes = parse_clash_subscription(FEED, None).unwrap();
    assert_eq!(
        nodes.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(),
        ["hy2", "anytls"]
    );
    assert_eq!(nodes[0].hysteria2().unwrap().hop_interval, Some(1));
    assert_eq!(nodes[1].anytls().unwrap().idle_session_timeout, Some(1));
    assert_eq!(
        nodes[1].anytls().unwrap().idle_session_check_interval,
        Some(0)
    );
}

#[test]
fn clash_imports_websocket_upgrade_headers() {
    let yaml = r#"proxies:
  - name: ws
    type: vless
    server: ws.example
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    tls: true
    servername: tls.example
    network: ws
    ws-opts:
      path: /path
      headers:
        Host: front.example
        User-Agent: 'Mozilla/5.0 (X11; Linux x86_64)'
        X-CDN-Token: abc
        Ignored: null
  - name: other-ua
    type: vless
    server: ws.example
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    tls: true
    servername: tls.example
    network: ws
    ws-opts:
      path: /path
      headers:
        Host: front.example
        User-Agent: curl/8
  - {name: nested, type: vless, server: nested.example, port: 443, uuid: 22222222-2222-4222-8222-222222222222, network: ws, ws-opts: {headers: {X-Nested: {a: b}}}}
  - {name: managed, type: vless, server: managed.example, port: 443, uuid: 33333333-3333-4333-8333-333333333333, network: ws, ws-opts: {headers: {Connection: Upgrade}}}
"#;
    let nodes = parse_clash_subscription(yaml, None).unwrap();
    assert_eq!(nodes.len(), 2);
    let transport = &nodes[0].vless().unwrap().transport;
    assert_eq!(transport.ws_host.as_deref(), Some("front.example"));
    assert_eq!(
        transport.ws_headers["user-agent"],
        "Mozilla/5.0 (X11; Linux x86_64)"
    );
    assert_eq!(transport.ws_headers["x-cdn-token"], "abc");
    assert_eq!(transport.ws_headers.len(), 2);
    assert_eq!(nodes[0].id, nodes[0].derive_id());
    // The header joins the dial shape, so it changes node identity.
    assert_eq!(
        nodes[1].vless().unwrap().transport.ws_headers["user-agent"],
        "curl/8"
    );
    assert_ne!(nodes[0].id, nodes[1].id);
}

#[test]
fn clash_hysteria2_coalesces_equivalent_port_hopping_aliases() {
    let fixture = r#"proxies:
  - name: hy2-range-both
    type: hysteria2
    server: hy2-1.example
    port: 443
    password: secret
    ports: "35000-39000"
    mport: "35000-39000"
  - name: hy2-mixed-both
    type: hysteria2
    server: hy2-2.example
    port: 443
    password: secret
    ports: "443,5000-5010"
    mport: "443,5000-5010"
  - name: hy2-single-port
    type: hysteria2
    server: hy2-3.example
    port: 443
    password: secret
  - name: vless-control
    type: vless
    server: vless.example
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    tls: true
"#;
    let mut diagnostics = Vec::new();
    let nodes = parse_subscription_content_with_diagnostics(
        &Subscription {
            sub_type: SubscriptionType::Clash,
            ..Default::default()
        },
        fixture,
        &mut diagnostics,
    )
    .unwrap();
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    assert_eq!(
        nodes
            .iter()
            .map(|node| node.name.as_str())
            .collect::<Vec<_>>(),
        [
            "hy2-range-both",
            "hy2-mixed-both",
            "hy2-single-port",
            "vless-control"
        ]
    );
    assert_eq!(
        nodes[0].hysteria2().unwrap().port_hopping.as_deref(),
        Some("35000-39000")
    );
    assert_eq!(
        nodes[1].hysteria2().unwrap().port_hopping.as_deref(),
        Some("443,5000-5010")
    );
    assert_eq!(nodes[2].hysteria2().unwrap().port_hopping, None);
    assert_eq!(nodes[3].protocol(), NodeProtocol::VLess);

    let equivalent = r#"proxies:
  - name: seq-and-reordered
    type: hysteria2
    server: eq-1.example
    port: 443
    password: secret
    ports: ["4000:5000", 6000]
    mport: "6000, 4000-5000"
  - name: adjacent-merged
    type: hysteria2
    server: eq-2.example
    port: 443
    password: secret
    ports: "5000-5005,5006-5010"
    mport: "5000-5010"
  - name: colon-and-hyphen
    type: hysteria2
    server: eq-3.example
    port: 443
    password: secret
    mport: "4000:5000"
    port-hopping: "4000-5000"
    port_hopping: "4000:5000"
"#;
    let nodes = parse_clash_subscription(equivalent, None).unwrap();
    assert_eq!(
        nodes
            .iter()
            .map(|node| (
                node.name.as_str(),
                node.hysteria2().unwrap().port_hopping.as_deref()
            ))
            .collect::<Vec<_>>(),
        [
            ("seq-and-reordered", Some("4000-5000,6000")),
            ("adjacent-merged", Some("5000-5005,5006-5010")),
            ("colon-and-hyphen", Some("4000-5000")),
        ]
    );
}

#[test]
fn clash_hysteria2_port_hopping_handles_blank_null_conflict_and_invalid_aliases() {
    let valid_absent = r#"proxies:
  - name: blank-mport
    type: hysteria2
    server: absent-1.example
    port: 443
    password: secret
    ports: "35000-39000"
    mport: ""
  - name: null-mport
    type: hysteria2
    server: absent-2.example
    port: 443
    password: secret
    ports: "35000-39000"
    mport: null
    port-hopping: "  "
    port_hopping: []
  - name: standalone-empty-string
    type: hysteria2
    server: absent-3.example
    port: 443
    password: secret
    ports: ""
  - name: standalone-empty-seq
    type: hysteria2
    server: absent-4.example
    port: 443
    password: secret
    ports: []
"#;
    let nodes = parse_clash_subscription(valid_absent, None).unwrap();
    assert_eq!(
        nodes
            .iter()
            .map(|node| (
                node.name.as_str(),
                node.hysteria2().unwrap().port_hopping.as_deref()
            ))
            .collect::<Vec<_>>(),
        [
            ("blank-mport", Some("35000-39000")),
            ("null-mport", Some("35000-39000")),
            ("standalone-empty-string", None),
            ("standalone-empty-seq", None),
        ]
    );

    let rejected = r#"proxies:
  - name: genuine-conflict
    type: hysteria2
    server: conflict.example
    port: 443
    password: secret
    ports: "35000-39000"
    mport: "20000-25000"
  - name: invalid-beside-valid
    type: hysteria2
    server: invalid-1.example
    port: 443
    password: secret
    ports: "35000-39000"
    mport: "bad"
  - name: duplicate-port-beside-valid
    type: hysteria2
    server: invalid-2.example
    port: 443
    password: secret
    ports: "35000-39000"
    mport: "35000-39000,35000"
  - name: comma-only
    type: hysteria2
    server: invalid-3.example
    port: 443
    password: secret
    ports: ","
  - name: spaced-comma-only
    type: hysteria2
    server: invalid-4.example
    port: 443
    password: secret
    ports: " , "
  - name: seq-empty-string
    type: hysteria2
    server: invalid-5.example
    port: 443
    password: secret
    ports: [""]
  - name: seq-null-entry
    type: hysteria2
    server: invalid-6.example
    port: 443
    password: secret
    ports: [null]
  - name: survivor
    type: hysteria2
    server: survivor.example
    port: 443
    password: secret
"#;
    let mut diagnostics = Vec::new();
    let nodes = parse_subscription_content_with_diagnostics(
        &Subscription {
            sub_type: SubscriptionType::Clash,
            ..Default::default()
        },
        rejected,
        &mut diagnostics,
    )
    .unwrap();
    assert_eq!(
        nodes
            .iter()
            .map(|node| node.name.as_str())
            .collect::<Vec<_>>(),
        ["survivor"]
    );
    assert_eq!(diagnostics.len(), 7);
    for (index, diagnostic) in diagnostics.iter().enumerate() {
        assert_eq!(diagnostic.code, "malformed-subscription-entry");
        assert_eq!(diagnostic.entry_index, Some(index + 1));
    }
    assert_eq!(
        diagnostics[0].message,
        "Hysteria2 port hopping aliases conflict"
    );
}

#[test]
fn clash_hysteria2_ports_only_and_ports_with_mport_preserve_identity_and_reuse() {
    use honk_outbound::runtime::OutboundRuntimeRegistry;
    use std::sync::Arc;

    let ports_only = parse_clash_subscription(
        r#"proxies:
  - name: hy2
    type: hysteria2
    server: 127.0.0.1
    port: 443
    password: secret
    ports: ["4000:5000", 6000]
"#,
        None,
    )
    .unwrap()
    .remove(0);
    let with_mport = parse_clash_subscription(
        r#"proxies:
  - name: hy2
    type: hysteria2
    server: 127.0.0.1
    port: 443
    password: secret
    ports: ["4000:5000", 6000]
    mport: "6000,4000-5000"
"#,
        None,
    )
    .unwrap()
    .remove(0);

    assert_eq!(ports_only.id, with_mport.id);
    assert_eq!(
        ports_only.hysteria2().unwrap().port_hopping,
        with_mport.hysteria2().unwrap().port_hopping
    );
    assert_eq!(
        with_mport.hysteria2().unwrap().port_hopping.as_deref(),
        Some("4000-5000,6000")
    );
    assert_eq!(ports_only.outbound, with_mport.outbound);

    let first = OutboundRuntimeRegistry::build(std::slice::from_ref(&ports_only)).unwrap();
    let original = first.get(&ports_only.id).unwrap();
    let (next, reused) =
        OutboundRuntimeRegistry::build_reusing(std::slice::from_ref(&with_mport), 64, Some(&first))
            .unwrap();
    assert!(reused.contains(&with_mport.id));
    assert!(Arc::ptr_eq(&original, &next.get(&with_mport.id).unwrap()));
}

#[test]
fn clash_imports_shadowsocks_simple_obfs_and_udp_restriction() {
    let yaml = r#"proxies:
  - name: flowercloud-obfs
    type: ss
    server: 6ed68gz8-2ad3.aws-agent.com
    port: 10014
    cipher: aes-128-gcm
    password: secret
    plugin: obfs
    plugin-opts:
      mode: http
      host: 61ba37b21e.m.ctrip.com
    udp: false
  - name: bad-obfs-mode
    type: ss
    server: ss.example
    port: 8388
    cipher: aes-128-gcm
    password: secret
    plugin: obfs
    plugin-opts:
      mode: quic
  - name: unsupported-plugin
    type: ss
    server: ss.example
    port: 8388
    cipher: aes-128-gcm
    password: secret
    plugin: v2ray-plugin
    plugin-opts:
      mode: websocket
"#;
    let nodes = parse_clash_subscription(yaml, None).unwrap();
    assert_eq!(nodes.len(), 1);
    let node = &nodes[0];
    assert_eq!(node.name, "flowercloud-obfs");
    assert_eq!(node.network(), Some("tcp"));
    assert_eq!(
        node.shadowsocks().unwrap().simple_obfs().unwrap(),
        Some(honk_config::node::SimpleObfsConfig {
            mode: honk_config::node::SimpleObfsMode::Http,
            host: Some("61ba37b21e.m.ctrip.com".into()),
        })
    );
}

#[test]
fn clash_imports_hysteria2_hop_interval_range() {
    let yaml = r#"proxies:
  - name: hy2-range
    type: hysteria2
    server: hy2.example
    port: 443
    ports: 20000-20010
    password: secret
    hop-interval: 10s-30s
  - name: hy2-explicit
    type: hysteria2
    server: hy2.example
    port: 443
    ports: 20000-20010
    password: secret
    hop-interval: 12s
    hop-interval-max: 24s
"#;
    let nodes = parse_clash_subscription(yaml, None).unwrap();
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].hysteria2().unwrap().hop_interval, Some(10));
    assert_eq!(nodes[0].hysteria2().unwrap().hop_interval_max, Some(30));
    assert_eq!(nodes[1].hysteria2().unwrap().hop_interval, Some(12));
    assert_eq!(nodes[1].hysteria2().unwrap().hop_interval_max, Some(24));
}

#[test]
fn clash_imports_tuic_and_anytls_extended_options() {
    let yaml = r#"proxies:
  - name: tuic-ext
    type: tuic
    server: tuic.example
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    password: secret
    udp-relay-mode: quic
    reduce-rtt: true
    heartbeat: 25s
  - name: anytls-ext
    type: anytls
    server: anytls.example
    port: 443
    password: secret
    disable-reuse: true
    padding-scheme:
      - stop=2
      - 0=20-40
"#;
    let nodes = parse_clash_subscription(yaml, None).unwrap();
    assert_eq!(nodes.len(), 2);
    let tuic = nodes[0].tuic().unwrap();
    assert_eq!(tuic.udp_relay_mode.as_deref(), Some("quic"));
    assert!(tuic.zero_rtt);
    assert_eq!(tuic.heartbeat_interval, Some(25));
    let anytls = nodes[1].anytls().unwrap();
    assert!(anytls.disable_reuse);
    assert_eq!(anytls.padding_scheme.as_deref(), Some("stop=2\n0=20-40"));
}

#[test]
fn clash_imports_http_and_https_proxies_with_headers_and_tls() {
    let yaml = r#"proxies:
  - name: http-proxy
    type: http
    server: http.example
    port: 8080
    username: u1
    password: p1
    resolve-hostname: true
    http-version: h2
    headers:
      X-Custom: val1
  - name: https-proxy
    type: https
    server: https.example
    port: 8443
    sni: cdn.example
    skip-cert-verify: true
"#;
    let nodes = parse_clash_subscription(yaml, None).unwrap();
    assert_eq!(nodes.len(), 2);
    let h1 = nodes[0].http().unwrap();
    assert!(!h1.tls.enabled);
    assert_eq!(h1.username.as_deref(), Some("u1"));
    assert_eq!(h1.password.as_deref(), Some("p1"));
    assert!(h1.resolve_hostname);
    assert_eq!(h1.http_version.as_deref(), Some("h2"));
    assert_eq!(h1.headers.get("x-custom").map(String::as_str), Some("val1"));

    let h2 = nodes[1].http().unwrap();
    assert!(h2.tls.enabled);
    assert_eq!(h2.tls.sni.as_deref(), Some("cdn.example"));
    assert!(h2.tls.skip_cert_verify);
}

#[test]
fn clash_imports_naive_proxy_with_padding_concurrency_and_extra_headers() {
    let yaml = r#"proxies:
  - name: naive-node
    type: naive
    server: naive.example
    port: 443
    username: bob
    password: secret
    sni: naive-sni.example
    padding: true
    insecure-concurrency: 3
    extra-headers:
      X-Extra: naive
"#;
    let nodes = parse_clash_subscription(yaml, None).unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].protocol(), NodeProtocol::Naive);
    let naive = nodes[0].naive().unwrap();
    assert!(naive.tls.enabled);
    assert_eq!(naive.tls.sni.as_deref(), Some("naive-sni.example"));
    assert_eq!(naive.username.as_deref(), Some("bob"));
    assert_eq!(naive.password.as_deref(), Some("secret"));
    assert_eq!(naive.padding, Some(true));
    assert_eq!(naive.insecure_concurrency, Some(3));
    assert_eq!(
        naive.headers.get("x-extra").map(String::as_str),
        Some("naive")
    );
    assert!(!naive.udp_over_tcp);

    let yaml_uot = r#"proxies:
  - name: naive-uot
    type: naive
    server: naive.example
    port: 443
    udp-over-tcp: true
"#;
    let uot_nodes = parse_clash_subscription(yaml_uot, None).unwrap();
    assert!(uot_nodes[0].naive().unwrap().udp_over_tcp);
}

#[test]
fn clash_imports_shadowtls_node_and_shadowsocks_shadowtls_plugin() {
    let yaml = r#"proxies:
  - name: st-standalone
    type: shadowtls
    server: st.example
    port: 443
    password: secret
    version: 3
    strict-mode: true
    sni: decoy.example
  - name: ss-shadowtls
    type: ss
    server: ss.example
    port: 443
    cipher: aes-128-gcm
    password: ss-pw
    plugin: shadow-tls
    plugin-opts:
      version: 3
      password: plugin-pw
      host: decoy-ss.example
"#;
    let nodes = parse_clash_subscription(yaml, None).unwrap();
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].protocol(), NodeProtocol::ShadowTls);
    let st = nodes[0].shadow_tls().unwrap();
    assert_eq!(st.version, Some(3));
    assert_eq!(st.password.as_deref(), Some("secret"));
    assert!(st.strict_mode);
    assert!(st.tls.enabled);
    assert_eq!(st.tls.sni.as_deref(), Some("decoy.example"));

    assert_eq!(nodes[1].protocol(), NodeProtocol::SS);
    let ss = nodes[1].shadowsocks().unwrap();
    assert_eq!(ss.plugin.as_deref(), Some("shadow-tls"));
    let plugin = ss.shadow_tls().unwrap().unwrap();
    assert_eq!(plugin.version, 3);
    assert_eq!(plugin.password, "plugin-pw");
    assert_eq!(plugin.host.as_deref(), Some("decoy-ss.example"));
}

#[test]
fn clash_imports_snell_quic_proxy_and_quic_transport() {
    let yaml = r#"proxies:
  - name: snell-qp
    type: snell
    server: snell.example
    port: 443
    psk: secret
    version: 5
    quic-proxy: true
  - name: trojan-quic
    type: trojan
    server: quic.example
    port: 443
    password: pw
    network: quic
    sni: sni.example
"#;
    let nodes = parse_clash_subscription(yaml, None).unwrap();
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].protocol(), NodeProtocol::Snell);
    let snell = nodes[0].snell().unwrap();
    assert_eq!(snell.version, Some(5));
    assert!(snell.quic_proxy);

    assert_eq!(nodes[1].protocol(), NodeProtocol::Trojan);
    assert_eq!(nodes[1].transport().unwrap().transport, "quic");
}

#[test]
fn clash_imports_wireguard() {
    let yaml = r#"proxies:
  - name: wg-warp
    type: wireguard
    server: engage.cloudflareclient.com
    port: 2408
    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    public-key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
    pre-shared-key: AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=
    ip: 172.16.0.2/32
    ipv6: fd01:5ca1:ab1e::2/128
    mtu: 1280
    reserved: [12, 34, 56]
    keepalive: 25
"#;
    let nodes = parse_clash_subscription(yaml, None).unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].protocol(), NodeProtocol::WireGuard);
    let wg = nodes[0].wireguard().unwrap();
    assert_eq!(wg.mtu, Some(1280));
    assert_eq!(wg.reserved, Some([12, 34, 56]));
    assert_eq!(wg.persistent_keepalive, Some(25));
    assert_eq!(
        wg.local_address,
        vec![
            "172.16.0.2/32".to_string(),
            "fd01:5ca1:ab1e::2/128".to_string()
        ]
    );
}

#[test]
fn clash_wireguard_udp_false_and_shadow_tls_password_validation() {
    let yaml = r#"proxies:
  - name: wg-tcp-only
    type: wireguard
    server: 198.51.100.1
    port: 51820
    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    public-key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
    ip: 10.0.0.2/32
    udp: false
"#;
    let nodes = parse_clash_subscription(yaml, None).unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(
        nodes[0].wireguard().unwrap().network.as_deref(),
        Some("tcp")
    );

    let bad_st = r#"proxies:
  - name: ss-bad-st
    type: ss
    server: example.com
    port: 443
    cipher: aes-128-gcm
    password: secret
    plugin: shadow-tls
    plugin-opts:
      version: 3
      password: "bad;password"
"#;
    assert!(parse_clash_subscription(bad_st, None).is_err());
}
