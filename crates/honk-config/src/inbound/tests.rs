use super::*;

#[test]
fn parse_inbound_section_mixed_ss_hy2_vless() {
    let json = r#"{
        "inbounds": [
            {
                "tag": "local_mixed",
                "type": "mixed",
                "listen": "127.0.0.1:7890"
            },
            {
                "tag": "ss_in",
                "type": "ss",
                "listen": "0.0.0.0:18388",
                "method": "aes-128-gcm",
                "password": "secret",
                "udp": true
            },
            {
                "tag": "hy2_in",
                "type": "hysteria2",
                "listen": "0.0.0.0:18443",
                "password": "hy2-password",
                "tls": {
                    "certificate_path": "/tmp/cert.pem",
                    "key_path": "/tmp/key.pem"
                }
            },
            {
                "tag": "vless_in",
                "type": "vless",
                "listen": "0.0.0.0:1443",
                "uuid": "11111111-2222-3333-4444-555555555555",
                "flow": "xtls-rprx-vision",
                "tls": {
                    "certificate_path": "/tmp/cert.pem",
                    "key_path": "/tmp/key.pem"
                }
            }
        ]
    }"#;
    let cfg = crate::Config::from_json_str(json).expect("parse inbound section");
    assert_eq!(cfg.inbounds.len(), 4);
    assert_eq!(cfg.inbounds[0].kind(), InboundType::Mixed);
    assert_eq!(cfg.inbounds[1].kind(), InboundType::SS);
    assert_eq!(cfg.inbounds[2].kind(), InboundType::Hysteria2);
    assert_eq!(cfg.inbounds[3].kind(), InboundType::VLess);
    for ib in &cfg.inbounds {
        ib.validate().expect("valid inbound");
    }
    let dbg = format!("{:?}", cfg.inbounds[1]);
    assert!(!dbg.contains("secret"));
}

#[test]
fn inbound_rejects_cross_protocol_and_unknown_fields() {
    let bad_cases = [
        r#"{"tag":"m","type":"mixed","listen":"127.0.0.1:7890","method":"aes-128-gcm"}"#,
        r#"{"tag":"s","type":"ss","listen":"0.0.0.0:8388","method":"aes-128-gcm","password":"p","tls":{"enabled":true}}"#,
        r#"{"tag":"v","type":"vless","listen":"0.0.0.0:443","uuid":"11111111-2222-3333-4444-555555555555","tls":{"unknown":1}}"#,
    ];
    for raw in bad_cases {
        assert!(
            serde_json::from_str::<InboundConfig>(raw).is_err(),
            "expected rejection for {raw}"
        );
    }
}

#[test]
fn nested_tls_transport_multiplex_roundtrip_and_validation() {
    let json = r#"{
        "inbounds": [
            {
                "tag": "vless_ws_tls",
                "type": "vless",
                "listen": "0.0.0.0:8443",
                "uuid": "11111111-2222-3333-4444-555555555555",
                "tls": {
                    "enabled": true,
                    "alpn": ["h2", "http/1.1"],
                    "min_version": "1.2",
                    "max_version": "1.3",
                    "certificate": ["-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----"],
                    "key": ["-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----"],
                    "client_authentication": "require-and-verify",
                    "client_certificate": ["-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----"]
                },
                "transport": {
                    "type": "ws",
                    "path": "/ws",
                    "headers": {"Host": "cdn.example"}
                },
                "multiplex": {
                    "enabled": true,
                    "padding": true
                }
            },
            {
                "tag": "vless_reality",
                "type": "vless",
                "listen": "0.0.0.0:443",
                "uuid": "11111111-2222-3333-4444-555555555555",
                "tls": {
                    "enabled": true,
                    "server_name": "www.example.com",
                    "reality": {
                        "enabled": true,
                        "handshake": {"server": "www.example.com", "server_port": 443},
                        "private_key": "priv-b64",
                        "short_id": "0123abcd",
                        "max_time_difference": "60s"
                    }
                }
            }
        ]
    }"#;
    let cfg = crate::Config::from_json_str(json).expect("parse nested inbound");
    for ib in &cfg.inbounds {
        ib.validate().expect("valid nested inbound");
    }
    let InboundConfig::Vless(v0) = &cfg.inbounds[0] else {
        panic!("expected Vless");
    };
    let tls0 = v0.tls.as_ref().expect("tls");
    assert_eq!(tls0.alpn, vec!["h2", "http/1.1"]);
    assert_eq!(tls0.client_authentication, ClientAuthType::RequireAndVerify);
    assert_eq!(
        v0.transport.as_ref().map(|t| t.transport.as_str()),
        Some("ws")
    );
    assert!(v0.multiplex.as_ref().is_some_and(|m| m.padding));
    assert!(!format!("{:?}", cfg.inbounds[0]).contains("SECRET"));
    assert!(!format!("{:?}", cfg.inbounds[1]).contains("priv-b64"));

    let roundtrip: InboundConfig =
        serde_json::from_value(serde_json::to_value(&cfg.inbounds[0]).expect("serialize"))
            .expect("re-parse");
    assert_eq!(roundtrip, cfg.inbounds[0]);

    let mut bad = v0.as_ref().clone();
    bad.tls.as_mut().unwrap().client_certificate.clear();
    assert!(bad.validate().is_err());

    let mut bad_ver = v0.as_ref().clone();
    bad_ver.tls.as_mut().unwrap().min_version = Some("1.3".into());
    bad_ver.tls.as_mut().unwrap().max_version = Some("1.2".into());
    assert!(bad_ver.validate().is_err());
}

#[test]
fn tun_redirect_tproxy_direct_roundtrip_and_validation() {
    let json = r#"{
        "inbounds": [
            {
                "tag": "tun-in",
                "type": "tun",
                "interface_name": "honk0",
                "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
                "mtu": 1500,
                "dns_mode": "hijack",
                "auto_route": true,
                "iproute2_table_index": 2022,
                "iproute2_rule_index": 9000,
                "multi_queue": true,
                "congestion": "bbr",
                "dns_hijack": ["any:53"],
                "disable_icmp_forwarding": true,
                "max_tcp_flows": 4096,
                "udp_timeout": "5m"
            },
            {
                "tag": "redir-in",
                "type": "redirect",
                "listen": "127.0.0.1",
                "listen_port": 7892
            },
            {
                "tag": "tproxy-in",
                "type": "tproxy",
                "listen": "::",
                "listen_port": 7893,
                "network": "udp"
            },
            {
                "tag": "direct-in",
                "type": "direct",
                "listen": "127.0.0.1:5353",
                "network": ["tcp", "udp"],
                "override_address": "1.1.1.1",
                "override_port": 53
            }
        ]
    }"#;
    let cfg = crate::Config::from_json_str(json).expect("parse tun/transparent inbounds");
    assert_eq!(cfg.inbounds.len(), 4);
    assert_eq!(cfg.inbounds[0].kind(), InboundType::Tun);
    assert_eq!(cfg.inbounds[1].kind(), InboundType::Redirect);
    assert_eq!(cfg.inbounds[2].kind(), InboundType::TProxy);
    assert!(!cfg.inbounds[2].allows_tcp());
    assert!(cfg.inbounds[2].allows_udp());
    assert_eq!(cfg.inbounds[3].kind(), InboundType::Direct);
    let InboundConfig::Direct(dir) = &cfg.inbounds[3] else {
        panic!("expected Direct");
    };
    assert_eq!(dir.override_address.as_deref(), Some("1.1.1.1"));
    assert_eq!(dir.override_port, Some(53));
    for ib in &cfg.inbounds {
        ib.validate().expect("valid inbound");
        let reparsed: InboundConfig =
            serde_json::from_value(serde_json::to_value(ib).expect("serialize"))
                .expect("deserialize");
        assert_eq!(&reparsed, ib);
    }

    // Reject invalid TUN CIDR & port-0 direct override.
    let mut bad_tun = cfg.inbounds[0].clone();
    bad_tun.as_tun_mut().unwrap().address = vec!["not-a-cidr".into()];
    assert!(bad_tun.validate().is_err());

    let mut bad_direct = dir.clone();
    bad_direct.override_port = Some(0);
    assert!(bad_direct.validate().is_err());

    // Reject direct inbound with neither override_address nor override_port.
    let mut no_override_direct = dir.clone();
    no_override_direct.override_address = None;
    no_override_direct.override_port = None;
    assert!(no_override_direct.validate().is_err());

    // Allow direct inbound with only override_address or only override_port.
    let mut addr_only_direct = dir.clone();
    addr_only_direct.override_port = None;
    assert!(addr_only_direct.validate().is_ok());

    let mut port_only_direct = dir.clone();
    port_only_direct.override_address = None;
    assert!(port_only_direct.validate().is_ok());

    // Reject invalid dns_mode and congestion values.
    let mut bad_dns_mode = cfg.inbounds[0].clone();
    bad_dns_mode.as_tun_mut().unwrap().dns_mode = Some("bogus".into());
    assert!(bad_dns_mode.validate().is_err());

    let mut bad_cc = cfg.inbounds[0].clone();
    bad_cc.as_tun_mut().unwrap().congestion = Some("vegas".into());
    assert!(bad_cc.validate().is_err());

    // Legacy sing-box inet4/6_route_* fields normalize into route_address / route_exclude_address.
    let legacy_json = r#"{
        "inbounds": [
            {
                "tag": "tun-legacy",
                "type": "tun",
                "inet4_address": "172.19.0.1/30",
                "inet6_address": "fdfe:dcba:9876::1/126",
                "inet4_route_address": ["0.0.0.0/1", "128.0.0.0/1"],
                "inet6_route_address": "::/1",
                "inet4_route_exclude_address": "192.168.0.0/16",
                "inet6_route_exclude_address": ["fc00::/7"]
            }
        ]
    }"#;
    let legacy = crate::Config::from_json_str(legacy_json).expect("parse legacy tun");
    let tun = legacy.inbounds[0].as_tun().expect("tun options");
    assert_eq!(tun.address, vec!["172.19.0.1/30", "fdfe:dcba:9876::1/126"]);
    assert_eq!(tun.route_address, vec!["0.0.0.0/1", "128.0.0.0/1", "::/1"]);
    assert_eq!(
        tun.route_exclude_address,
        vec!["192.168.0.0/16", "fc00::/7"]
    );
    legacy.inbounds[0].validate().expect("valid legacy tun");
}

#[test]
fn phase_2_1b_hysteria2_shadowtls_and_snell_roundtrip_and_validation() {
    let json = r#"{
        "inbounds": [
            {
                "tag": "hy2-in",
                "type": "hysteria2",
                "listen": "0.0.0.0:443",
                "up_mbps": 50,
                "down_mbps": 100,
                "ignore_client_bandwidth": false,
                "obfs": { "type": "salamander", "password": "secret-salt-pw" },
                "masquerade": {
                    "type": "string",
                    "status_code": 418,
                    "headers": { "X-Tea": "pot" },
                    "content": "teapot"
                },
                "users": [{ "name": "alice", "password": "pw1" }],
                "tls": { "enabled": true, "certificate": ["CERT"], "key": ["KEY"] }
            },
            {
                "tag": "hy2-url-masq",
                "type": "hysteria2",
                "listen": "0.0.0.0:8443",
                "password": "pw",
                "masquerade": "https://www.example.com",
                "tls": { "enabled": true, "certificate": ["CERT"], "key": ["KEY"] }
            },
            {
                "tag": "st-in",
                "type": "shadowtls",
                "listen": "0.0.0.0:8444",
                "version": 3,
                "users": [{ "name": "bob", "password": "st-pw" }],
                "handshake": { "server": "cloudflare.com", "server_port": 443 },
                "handshake_for_server_name": {
                    "example.org": { "server": "93.184.216.34", "server_port": 8443 }
                },
                "strict_mode": true,
                "wildcard_sni": "authed",
                "inner_dest": "127.0.0.1:8388"
            },
            {
                "tag": "snell-v5",
                "type": "snell",
                "listen": "0.0.0.0:9000",
                "version": 5,
                "psk": "snell-psk",
                "users": [{ "name": "u1", "password": "key1" }],
                "quic_proxy": true
            }
        ]
    }"#;
    let cfg = crate::Config::from_json_str(json).expect("parse phase 2.1b inbounds");
    let InboundConfig::Hysteria2(hy0) = &cfg.inbounds[0] else {
        panic!("expected Hysteria2");
    };
    let InboundConfig::Hysteria2(hy1) = &cfg.inbounds[1] else {
        panic!("expected Hysteria2");
    };
    let InboundConfig::ShadowTls(st) = &cfg.inbounds[2] else {
        panic!("expected ShadowTls");
    };
    let InboundConfig::Snell(sn) = &cfg.inbounds[3] else {
        panic!("expected Snell");
    };
    assert_eq!(hy0.up_mbps, Some(50));
    assert_eq!(hy0.down_mbps, Some(100));
    assert!(!format!("{:?}", cfg.inbounds[0]).contains("secret-salt-pw"));
    assert_eq!(
        hy1.masquerade,
        Some(Hysteria2MasqueradeConfig::Proxy {
            url: "https://www.example.com".into(),
            rewrite_host: false
        })
    );
    assert_eq!(
        st.effective_handshake_dest().as_deref(),
        Some("cloudflare.com:443")
    );
    assert!(st.strict_mode);
    assert_eq!(st.wildcard_sni, WildcardSni::Authed);
    assert_eq!(sn.version, Some(5));
    assert!(sn.quic_proxy);

    for ib in &cfg.inbounds {
        ib.validate().expect("valid phase 2.1b inbound");
        let reparsed: InboundConfig =
            serde_json::from_value(serde_json::to_value(ib).expect("serialize")).expect("reparse");
        assert_eq!(&reparsed, ib);
    }

    let mut bad_obfs = hy0.as_ref().clone();
    bad_obfs.obfs = Some(Hysteria2ObfsConfig {
        kind: "unknown-obfs".into(),
        password: Some("abcd".into()),
        min_packet_size: None,
        max_packet_size: None,
    });
    assert!(bad_obfs.validate().is_err());

    let mut gecko_obfs = hy0.as_ref().clone();
    gecko_obfs.obfs = Some(Hysteria2ObfsConfig {
        kind: "gecko".into(),
        password: Some("abcd".into()),
        min_packet_size: Some(600),
        max_packet_size: Some(1100),
    });
    assert!(gecko_obfs.validate().is_ok());

    let mut bad_qp = sn.as_ref().clone();
    bad_qp.version = Some(4);
    assert!(bad_qp.validate().is_err());

    let mut wild_all = st.as_ref().clone();
    wild_all.handshake = None;
    wild_all.handshake_dest = None;
    wild_all.wildcard_sni = WildcardSni::All;
    assert!(wild_all.validate().is_ok());
}

#[test]
fn mixed_half_credentials_and_users_validation() {
    let valid_single = MixedInboundConfig {
        tag: "m1".into(),
        listen: Some("127.0.0.1:7890".into()),
        username: Some("alice".into()),
        password: Some("secret".into()),
        ..Default::default()
    };
    assert!(valid_single.validate().is_ok());
    assert_eq!(valid_single.effective_users().len(), 1);
    assert_eq!(valid_single.effective_users()[0].name, "alice");

    let valid_multi = MixedInboundConfig {
        tag: "m2".into(),
        listen: Some("127.0.0.1:7890".into()),
        users: vec![
            InboundUser {
                name: "alice".into(),
                credential: "pw1".into(),
                flow: None,
            },
            InboundUser {
                name: "bob".into(),
                credential: "pw2".into(),
                flow: None,
            },
        ],
        ..Default::default()
    };
    assert!(valid_multi.validate().is_ok());
    assert_eq!(valid_multi.effective_users().len(), 2);

    // Half-credentials and whitespace credentials must fail closed.
    let only_user = MixedInboundConfig {
        tag: "m-half-u".into(),
        listen: Some("127.0.0.1:7890".into()),
        username: Some("alice".into()),
        ..Default::default()
    };
    assert!(only_user.validate().is_err());

    let only_pass = MixedInboundConfig {
        tag: "m-half-p".into(),
        listen: Some("127.0.0.1:7890".into()),
        password: Some("secret".into()),
        ..Default::default()
    };
    assert!(only_pass.validate().is_err());

    let blank_pass = MixedInboundConfig {
        tag: "m-blank-p".into(),
        listen: Some("127.0.0.1:7890".into()),
        username: Some("alice".into()),
        password: Some("   ".into()),
        ..Default::default()
    };
    assert!(blank_pass.validate().is_err());

    let empty_user_cred = MixedInboundConfig {
        tag: "m-empty-cred".into(),
        listen: Some("127.0.0.1:7890".into()),
        users: vec![InboundUser {
            name: "alice".into(),
            credential: "  ".into(),
            flow: None,
        }],
        ..Default::default()
    };
    assert!(empty_user_cred.validate().is_err());

    let empty_user_name = MixedInboundConfig {
        tag: "m-empty-name".into(),
        listen: Some("127.0.0.1:7890".into()),
        users: vec![InboundUser {
            name: " ".into(),
            credential: "pw1".into(),
            flow: None,
        }],
        ..Default::default()
    };
    assert!(empty_user_name.validate().is_err());
}

#[test]
fn users_empty_and_duplicate_credentials_rejected() {
    let valid_tls = || {
        Some(InboundTlsConfig {
            enabled: Some(true),
            certificate: vec!["CERT".into()],
            key: vec!["KEY".into()],
            ..Default::default()
        })
    };
    let empty_user = vec![InboundUser {
        name: "u1".into(),
        credential: "   ".into(),
        flow: None,
    }];
    let dup_users = vec![
        InboundUser {
            name: "u1".into(),
            credential: "same-secret".into(),
            flow: None,
        },
        InboundUser {
            name: "u2".into(),
            credential: "same-secret".into(),
            flow: None,
        },
    ];

    // Trojan
    let trojan_empty = TrojanInboundConfig {
        tag: "t1".into(),
        listen: Some("0.0.0.0:443".into()),
        users: empty_user.clone(),
        tls: valid_tls(),
        ..Default::default()
    };
    assert!(trojan_empty.validate().is_err());
    let trojan_dup = TrojanInboundConfig {
        users: dup_users.clone(),
        ..trojan_empty.clone()
    };
    assert!(trojan_dup.validate().is_err());

    // Hysteria2
    let hy2_empty = Hysteria2InboundConfig {
        tag: "h1".into(),
        listen: Some("0.0.0.0:443".into()),
        users: empty_user.clone(),
        tls: valid_tls(),
        ..Default::default()
    };
    assert!(hy2_empty.validate().is_err());

    // AnyTLS
    let anytls_empty = AnyTlsInboundConfig {
        tag: "a1".into(),
        listen: Some("0.0.0.0:443".into()),
        users: empty_user.clone(),
        tls: valid_tls(),
        ..Default::default()
    };
    assert!(anytls_empty.validate().is_err());

    // ShadowTLS
    let st_empty = ShadowTlsInboundConfig {
        tag: "s1".into(),
        listen: Some("0.0.0.0:443".into()),
        version: Some(3),
        users: empty_user.clone(),
        handshake_dest: Some("cloudflare.com:443".into()),
        inner_dest: Some("127.0.0.1:8388".into()),
        ..Default::default()
    };
    assert!(st_empty.validate().is_err());

    // Naive
    let naive_empty = NaiveInboundConfig {
        tag: "n1".into(),
        listen: Some("0.0.0.0:443".into()),
        listen_port: None,
        users: empty_user.clone(),
        tls: valid_tls(),
    };
    assert!(naive_empty.validate().is_err());

    // VLESS & VMess
    let vless_empty = VlessInboundConfig {
        tag: "vl1".into(),
        listen: Some("0.0.0.0:443".into()),
        users: empty_user.clone(),
        ..Default::default()
    };
    assert!(vless_empty.validate().is_err());
    let vmess_empty = VmessInboundConfig {
        tag: "vm1".into(),
        listen: Some("0.0.0.0:443".into()),
        users: empty_user.clone(),
        ..Default::default()
    };
    assert!(vmess_empty.validate().is_err());

    // Snell
    let snell_empty = SnellInboundConfig {
        tag: "sn1".into(),
        listen: Some("0.0.0.0:9000".into()),
        password: Some("psk".into()),
        users: empty_user,
        ..Default::default()
    };
    assert!(snell_empty.validate().is_err());
}

#[test]
fn anytls_naive_and_trojan_require_tls_fail_closed() {
    let cert_tls = Some(InboundTlsConfig {
        enabled: Some(true),
        certificate: vec!["CERT".into()],
        key: vec!["KEY".into()],
        ..Default::default()
    });
    let disabled_tls = Some(InboundTlsConfig {
        enabled: Some(false),
        certificate: vec!["CERT".into()],
        key: vec!["KEY".into()],
        ..Default::default()
    });
    let reality_tls = Some(InboundTlsConfig {
        enabled: Some(true),
        reality: Some(InboundRealityConfig {
            enabled: true,
            handshake: Some(InboundRealityHandshakeConfig {
                server: Some("www.example.com".into()),
                server_port: Some(443),
            }),
            private_key: Some("priv-key".into()),
            ..Default::default()
        }),
        ..Default::default()
    });

    // AnyTLS: missing or disabled TLS rejected; cert or REALITY accepted.
    let mut anytls = AnyTlsInboundConfig {
        tag: "anytls-in".into(),
        listen: Some("0.0.0.0:443".into()),
        password: Some("pw".into()),
        tls: None,
        ..Default::default()
    };
    assert!(anytls.validate().is_err());
    anytls.tls = disabled_tls.clone();
    assert!(anytls.validate().is_err());
    anytls.tls = cert_tls.clone();
    assert!(anytls.validate().is_ok());
    anytls.tls = reality_tls.clone();
    assert!(anytls.validate().is_ok());

    // Naive: missing or disabled TLS rejected; cert TLS accepted.
    let mut naive = NaiveInboundConfig {
        tag: "naive-in".into(),
        listen: Some("0.0.0.0:443".into()),
        listen_port: None,
        users: vec![InboundUser {
            name: "alice".into(),
            credential: "pw".into(),
            flow: None,
        }],
        tls: None,
    };
    assert!(naive.validate().is_err());
    naive.tls = disabled_tls.clone();
    assert!(naive.validate().is_err());
    naive.tls = cert_tls.clone();
    assert!(naive.validate().is_ok());

    // Trojan: plain TCP without TLS rejected; cert or REALITY accepted.
    let mut trojan = TrojanInboundConfig {
        tag: "trojan-in".into(),
        listen: Some("0.0.0.0:443".into()),
        password: Some("pw".into()),
        tls: None,
        ..Default::default()
    };
    assert!(trojan.validate().is_err());
    trojan.tls = disabled_tls;
    assert!(trojan.validate().is_err());
    trojan.tls = cert_tls;
    assert!(trojan.validate().is_ok());
    trojan.tls = reality_tls;
    assert!(trojan.validate().is_ok());
}
