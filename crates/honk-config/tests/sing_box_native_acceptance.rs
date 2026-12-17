//! Acceptance tests verifying standard `sing-box` 1.11+/1.12+/1.15+ JSON & JSONC
//! configurations parse and validate natively in `honk-config`.

use honk_config::Config;
use honk_config::routing::DomainResolverConfig;

#[test]
fn sing_box_release_default_config_parses_and_validates() {
    let raw = r#"{
      "log": {
        "level": "info"
      },
      "dns": {
        "servers": [
          {
            "type": "tls",
            "tag": "google",
            "server": "8.8.8.8"
          }
        ]
      },
      "inbounds": [
        {
          "type": "shadowsocks",
          "listen": "::",
          "listen_port": 8080,
          "network": "tcp",
          "method": "2022-blake3-aes-128-gcm",
          "password": "Gn1JUS14bLUHgv1cWDDp4A==",
          "multiplex": {
            "enabled": true,
            "padding": true
          }
        }
      ],
      "outbounds": [
        {
          "type": "direct"
        }
      ],
      "route": {
        "rules": [
          {
            "port": 53,
            "action": "hijack-dns"
          }
        ]
      }
    }"#;

    let config = Config::from_json_str(raw).expect("sing-box release config must parse");
    config
        .validate()
        .expect("sing-box release config must validate");
    let upstreams = config.dns.upstreams();
    assert_eq!(upstreams.len(), 1);
    assert_eq!(upstreams[0].name, "google");
    assert_eq!(config.inbounds.len(), 1);
}

#[test]
fn sing_box_ebpf_inbound_local_vpn_server_bypass_and_shared_interface() {
    let raw = r#"{
      "log": {
        "level": "info"
      },
      "inbounds": [
        {
          "type": "ebpf",
          "tag": "ebpf-in",
          "local": {
            "enabled": true,
            "vpn_server_bypass": {
              "enabled": true,
              "network": ["tcp", "udp"],
              "ip_cidr": ["203.0.113.0/24"],
              "port": [500, 4500],
              "port_range": ["51820:51825"],
              "vpn_interface_address": ["10.8.0.0/16"]
            }
          },
          "shared": {
            "enabled": true,
            "interface": ["br-lan"]
          }
        }
      ],
      "route": {
        "auto_detect_interface": true,
        "final": "direct"
      }
    }"#;

    let config =
        Config::from_json_str(raw).expect("ebpf inbound with local.vpn_server_bypass must parse");
    config
        .validate()
        .expect("ebpf inbound with local.vpn_server_bypass must validate");

    assert!(config.global().vpn_server_bypass.enabled);
    assert_eq!(
        config.global().vpn_server_bypass.ip_cidr,
        vec!["203.0.113.0/24"]
    );
    assert_eq!(config.global().vpn_server_bypass.port, vec![500, 4500]);
    assert_eq!(
        config.global().vpn_server_bypass.port_range,
        vec!["51820:51825"]
    );
    assert_eq!(
        config.global().vpn_server_bypass.vpn_interface_address,
        vec!["10.8.0.0/16"]
    );
    let parsed_gate = config
        .global()
        .vpn_server_bypass()
        .expect("vpn_server_bypass gate must validate")
        .expect("vpn_server_bypass gate must be enabled");
    assert_eq!(parsed_gate.ip.len(), 1);
    assert_eq!(parsed_gate.ports.len(), 3);
    assert_eq!(parsed_gate.protocols, vec![6, 17]);
    assert_eq!(config.global().lan_interface, vec!["br-lan"]);
    assert_eq!(config.global().wan_interface, vec!["auto"]);
}

#[test]
fn sing_box_ebpf_inbound_rejects_duplicate_or_default_route_vpn_server_bypass() {
    let duplicate = r#"{
      "inbounds": [
        {
          "type": "ebpf",
          "vpn_server_bypass": {
            "enabled": true,
            "ip_cidr": ["203.0.113.1/32"],
            "port": [51820]
          },
          "local": {
            "vpn_server_bypass": {
              "enabled": true,
              "ip_cidr": ["203.0.113.2/32"],
              "port": [51820]
            }
          }
        }
      ]
    }"#;
    assert!(
        Config::from_json_str(duplicate).is_err(),
        "specifying both top-level and local.vpn_server_bypass must fail"
    );

    let default_route = r#"{
      "inbounds": [
        {
          "type": "ebpf",
          "local": {
            "vpn_server_bypass": {
              "enabled": true,
              "ip_cidr": ["0.0.0.0/0"],
              "port": [51820]
            }
          }
        }
      ]
    }"#;
    let parsed =
        Config::from_json_str(default_route).expect("deserializes before semantic validation");
    assert!(
        parsed.validate().is_err(),
        "0.0.0.0/0 in local.vpn_server_bypass must fail validation"
    );
}

#[test]
fn sing_box_dns_and_route_1_12_fields_and_jsonc_round_trip() {
    let raw = r#"{
      // JSONC line comment
      "log": {
        "disabled": true,
        "level": "warning",
        "timestamp": true,
      },
      "dns": {
        "servers": [
          {
            "type": "udp",
            "tag": "local",
            "server": "223.5.5.5",
          },
        ],
        "independent_cache": true,
        "reverse_mapping": true,
        "disable_cache": true,
        "disable_expire": true,
        "cache_capacity": 4096,
        "timeout": "3s",
        "final": "local",
      },
      /* JSONC block comment */
      "route": {
        "auto_detect_interface": true,
        "find_process": true,
        "override_android_vpn": true,
        "default_domain_resolver": {
          "server": "local",
          "strategy": "prefer_ipv4",
          "disable_cache": false,
          "rewrite_ttl": 60,
        },
        "default_network_strategy": "hybrid",
        "default_network_type": ["wifi", "cellular"],
        "default_fallback_network_type": "ethernet",
        "default_fallback_delay": "300ms",
        "final": "direct",
      },
      "experimental": {
        "cache_file": {
          "enabled": true,
          "store_fakeip": true,
          "store_rdrc": true,
          "rdrc_timeout": "7d",
        },
      },
    }"#;

    let config = Config::from_json_str(raw).expect("JSONC sing-box 1.12+ config must parse");
    config
        .validate()
        .expect("JSONC sing-box 1.12+ config must validate");

    assert!(config.log.disabled);
    assert_eq!(config.log.effective_level(), "off");
    assert!(config.dns.independent_cache);
    assert!(config.dns.reverse_mapping);
    assert!(config.dns.disable_cache);
    assert!(config.dns.disable_expire);
    assert!(!config.dns.cache.enabled);
    assert_eq!(config.dns.cache_capacity, Some(4096));
    assert_eq!(config.dns.cache.max_size, 4096);
    assert_eq!(config.dns.timeout.as_deref(), Some("3s"));

    assert!(config.routing.auto_detect_interface);
    assert!(config.routing.find_process);
    assert!(config.routing.override_android_vpn);
    assert_eq!(
        config.routing.default_network_strategy.as_deref(),
        Some("hybrid")
    );
    assert_eq!(
        config.routing.default_network_type,
        vec!["wifi", "cellular"]
    );
    assert_eq!(
        config.routing.default_fallback_network_type,
        vec!["ethernet"]
    );
    assert_eq!(
        config.routing.default_fallback_delay.as_deref(),
        Some("300ms")
    );
    match config.routing.default_domain_resolver.as_ref() {
        Some(DomainResolverConfig::Options(opts)) => {
            assert_eq!(opts.server, "local");
            assert_eq!(opts.strategy.as_deref(), Some("prefer_ipv4"));
            assert_eq!(opts.rewrite_ttl, Some(60));
        }
        other => panic!("unexpected default_domain_resolver: {other:?}"),
    }
    assert!(config.experimental.cache_file.store_fakeip);
    assert!(config.experimental.cache_file.store_rdrc);
    assert_eq!(
        config.experimental.cache_file.rdrc_timeout.as_deref(),
        Some("7d")
    );
}

#[test]
fn sing_box_cross_block_route_references_validate_and_fail_closed() {
    let valid = r#"{
      "http_clients": [
        { "tag": "hc-direct", "detour": "direct" }
      ],
      "dns": {
        "servers": [
          { "type": "udp", "tag": "dns-local", "server": "223.5.5.5" }
        ]
      },
      "route": {
        "default_domain_resolver": "dns-local",
        "default_http_client": "hc-direct",
        "default_domain_match_strategy": "prefer_fqdn",
        "final": "direct"
      }
    }"#;
    let parsed = Config::from_json_str(valid).expect("valid cross-block config must parse");
    parsed
        .validate()
        .expect("valid cross-block references must validate");

    let bad_resolver = r#"{
      "dns": {
        "servers": [
          { "type": "udp", "tag": "dns-local", "server": "223.5.5.5" }
        ]
      },
      "route": {
        "default_domain_resolver": "missing-dns"
      }
    }"#;
    let parsed_bad_resolver =
        Config::from_json_str(bad_resolver).expect("parses before validation");
    assert!(
        parsed_bad_resolver.validate().is_err(),
        "unknown route.default_domain_resolver must fail validation"
    );

    let bad_http_client = r#"{
      "route": {
        "default_http_client": "missing-client"
      }
    }"#;
    let parsed_bad_client =
        Config::from_json_str(bad_http_client).expect("parses before validation");
    assert!(
        parsed_bad_client.validate().is_err(),
        "unknown route.default_http_client must fail validation"
    );

    let bad_strategy = r#"{
      "route": {
        "default_domain_match_strategy": "bogus"
      }
    }"#;
    let parsed_bad_strategy =
        Config::from_json_str(bad_strategy).expect("parses before validation");
    assert!(
        parsed_bad_strategy.validate().is_err(),
        "invalid route.default_domain_match_strategy must fail validation"
    );
}

#[test]
fn sing_box_native_serialize_omits_dae_sections_and_strict_check_rejects_them() {
    let raw = r#"{
      "log": {
        "level": "info"
      },
      "inbounds": [
        {
          "type": "ebpf",
          "local": {
            "enabled": true,
            "vpn_server_bypass": {
              "enabled": true,
              "network": ["udp"],
              "ip_cidr": ["203.0.113.10/32"],
              "port": [51820]
            }
          },
          "shared": {
            "enabled": true,
            "interface": ["br-lan"]
          }
        }
      ],
      "providers": [
        {
          "tag": "sub-main",
          "type": "remote",
          "url": "https://example.com/sub.txt"
        }
      ],
      "route": {
        "auto_detect_interface": true,
        "final": "direct"
      }
    }"#;

    let parsed =
        Config::check_sing_box_strict(raw).expect("native sing-box config must pass strict check");
    let serialized = serde_json::to_value(&parsed).expect("serialize native sing-box config");
    assert!(
        serialized.get("global").is_none(),
        "serialized JSON must not emit legacy dae 'global' section"
    );
    assert!(
        serialized.get("subscriptions").is_none(),
        "serialized JSON must not emit legacy dae 'subscriptions' section"
    );
    assert!(
        serialized.get("assets").is_none(),
        "serialized JSON must not emit default 'assets' section"
    );
    assert!(serialized.get("providers").is_some());
    assert!(
        serialized["inbounds"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|item| item["type"] == "ebpf"))
    );

    let reparsed = Config::check_sing_box_strict(&serialized.to_string())
        .expect("serialized native sing-box config must pass strict round-trip");
    assert_eq!(
        reparsed.global().vpn_server_bypass,
        parsed.global().vpn_server_bypass
    );
    assert_eq!(
        reparsed.global().lan_interface,
        parsed.global().lan_interface
    );
    assert_eq!(reparsed.subscriptions.len(), 1);

    for rejected in [
        r#"{"global":{"tproxy_port":12345}}"#,
        r#"{"subscriptions":[]}"#,
        r#"{"assets":{}}"#,
        r#"{"unknown_top_level_key":true}"#,
    ] {
        assert!(
            Config::check_sing_box_strict(rejected).is_err(),
            "strict check must reject {rejected}"
        );
    }
}

#[test]
fn log_and_route_hints_alone_do_not_emit_ebpf_inbound() {
    let raw = r#"{
      "log": { "level": "debug", "output": "honk.log" },
      "route": { "auto_detect_interface": true, "final": "direct" }
    }"#;
    let parsed = Config::check_sing_box_strict(raw).expect("client config must pass strict check");
    let serialized = serde_json::to_value(&parsed).expect("serialize client config");
    assert!(
        serialized.get("inbounds").is_none(),
        "log/route hints must not synthesize an ebpf inbound: {serialized}"
    );
    let reparsed = Config::check_sing_box_strict(&serialized.to_string())
        .expect("serialized client config must pass strict round-trip");
    assert_eq!(reparsed.global(), parsed.global());
    assert_eq!(reparsed.log, parsed.log);
}

#[test]
fn untagged_shadowsocks_network_tcp_disables_udp() {
    let raw = r#"{
      "inbounds": [
        {
          "type": "shadowsocks",
          "listen": "::",
          "listen_port": 8080,
          "network": "tcp",
          "method": "2022-blake3-aes-128-gcm",
          "password": "Gn1JUS14bLUHgv1cWDDp4A=="
        }
      ]
    }"#;
    let config = Config::from_json_str(raw).expect("untagged sing-box inbound must parse");
    assert_eq!(config.inbounds.len(), 1);
    assert!(!config.inbounds[0].tag().is_empty());
    assert!(!config.inbounds[0].allows_udp());
}

#[test]
fn providers_use_sing_box_names_and_assets_live_under_experimental() {
    let raw = r#"{
      "providers": [
        { "tag": "sub-main", "type": "remote", "url": "https://example.com/sub.txt" }
      ],
      "experimental": { "assets": { "route": "direct" } }
    }"#;
    let parsed = Config::check_sing_box_strict(raw).expect("native providers/assets must pass");
    assert_eq!(parsed.experimental.assets.route, "direct");
    let serialized = serde_json::to_value(&parsed).expect("serialize");
    let provider = &serialized["providers"][0];
    assert_eq!(provider["tag"], "sub-main");
    assert_eq!(provider["type"], "remote");
    assert!(provider.get("name").is_none());
    assert!(serialized.get("assets").is_none());
    assert_eq!(serialized["experimental"]["assets"]["route"], "direct");

    let reparsed = Config::check_sing_box_strict(&serialized.to_string())
        .expect("serialized providers/assets must pass strict round-trip");
    assert_eq!(reparsed.experimental.assets, parsed.experimental.assets);
    assert_eq!(reparsed.subscriptions.len(), 1);
    assert_eq!(reparsed.subscriptions[0].name, "sub-main");

    let mut diagnostics = Vec::new();
    let ignored_top_level = Config::from_json_str_with_detailed_diagnostics(
        r#"{"assets":{"route":"direct"},"experimental":{"assets":{"route":"routing"}}}"#,
        &mut diagnostics,
    )
    .expect("unknown top-level assets is ignored in lenient mode");
    assert_eq!(ignored_top_level.experimental.assets.route, "routing");
    assert!(
        diagnostics.iter().any(|d| d.code == "unknown-config-field"),
        "{diagnostics:?}"
    );
    assert!(
        Config::check_sing_box_strict(
            r#"{"assets":{"route":"direct"},"experimental":{"assets":{"route":"direct"}}}"#
        )
        .is_err(),
        "top-level assets must be rejected in strict mode"
    );
}
