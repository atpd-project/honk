//! Parse the repository-root example `.json` configuration files to keep them
//! in sync with the `Config` schema.

use honk_config::Config;

fn repo_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn load(name: &str) -> Config {
    let path = repo_root().join(name);
    Config::from_file(path.to_str().unwrap())
        .unwrap_or_else(|e| panic!("{name} failed to parse: {e}"))
}

#[test]
fn test_config_json_parses() {
    let config = load("config.json");
    config.validate().expect("config.json invalid");

    assert_eq!(
        config.ebpf_inbound().lan_interface,
        vec!["podman0".to_string()]
    );
    assert!(config.ebpf_inbound().auto_config_kernel_parameter);

    // One socks5 node plus at least one group. (config.json is a live example:
    // assert shape, not exact rule counts.)
    assert_eq!(config.node_count(), 1);
    assert_eq!(config.nodes().next().unwrap().name, "iris-1");
    assert!(config.group_count() > 0);
    assert_eq!(config.groups().next().unwrap().name, "iris");

    // Routing ends in a direct fallback.
    assert!(!config.routing.rules.is_empty());
    assert_eq!(config.routing.default_outbound, "direct");

    // DNS section with local and remote upstreams.
    assert_eq!(config.dns.upstreams().len(), 2);

    let controller = config
        .experimental
        .clash_api
        .external_controller
        .parse::<std::net::SocketAddr>()
        .expect("config.json controller must be a numeric socket address");
    assert!(controller.ip().is_loopback());
    assert_eq!(config.experimental.cache_file.enabled, Some(true));
}

#[test]
fn test_config_min_json_parses() {
    let config = load("config.min.json");
    config.validate().expect("config.min.json invalid");

    assert_eq!(
        config.ebpf_inbound().lan_interface,
        vec!["veth0".to_string()]
    );
    assert_eq!(config.node_count(), 1);
    assert_eq!(config.nodes().next().unwrap().name, "iris-1");
    assert_eq!(config.group_count(), 1);
    assert_eq!(config.groups().next().unwrap().name, "iris");
    assert_eq!(config.routing.rules.len(), 1);
    assert_eq!(config.routing.default_outbound, "direct");
    assert!(config.experimental.cache_file.stores_selections());
    assert!(!config.experimental.cache_file.stores_mode());
}

#[test]
fn test_pure_sing_box_schema_a_without_global_or_subscriptions() {
    let json = r#"{
        "$schema": "https://honk-box.dev/schema.json",
        "log": {
            "level": "info",
            "output": "honk-box.log",
            "syslog_app_name": "honk-box"
        },
        "inbounds": [
            {
                "type": "ebpf",
                "tag": "ebpf-in",
                "wan_interface": ["eth0"],
                "lan_interface": ["br0"],
                "dial_mode": "domain++",
                "auto_config_kernel_parameter": true,
                "nfqueue_enable": true
            }
        ],
        "providers": [
            {
                "tag": "main-sub",
                "type": "remote",
                "url": "https://example.com/sub",
                "user_agent": "honk-box/1.0",
                "update_interval": "12h",
                "download_detour": "direct"
            }
        ],
        "outbounds": [
            { "type": "socks", "tag": "node-1", "server": "127.0.0.1", "server_port": 1080 },
            { "type": "selector", "tag": "proxy", "outbounds": ["node-1"] },
            { "type": "direct", "tag": "direct" }
        ],
        "services": [
            {
                "type": "api",
                "tag": "native-api",
                "listen": "127.0.0.1:9091"
            }
        ],
        "route": {
            "rule_set": [
                {
                    "tag": "ads",
                    "type": "inline",
                    "rules": [{ "domain_keyword": ["doubleclick"] }]
                }
            ],
            "rules": [
                { "rule_set": "ads", "outbound": "block" }
            ],
            "final": "proxy"
        }
    }"#;
    let config = Config::from_json_str(json).expect("parse pure sing-box Schema A config");
    assert_eq!(
        config.ebpf_inbound().wan_interface,
        vec!["eth0".to_string()]
    );
    assert_eq!(config.ebpf_inbound().lan_interface, vec!["br0".to_string()]);
    assert!(config.ebpf_inbound().auto_config_kernel_parameter);
    assert!(config.ebpf_inbound().nfqueue_enable);
    assert_eq!(config.log.output, "honk-box.log");
    assert_eq!(config.log.effective_syslog_app_name(), "honk-box");
    assert_eq!(config.subscriptions.len(), 1);
    assert_eq!(config.subscriptions[0].name, "main-sub");
    assert_eq!(config.subscriptions[0].update_interval, 43_200);
    assert!(config.experimental.native_api.enabled);
    assert_eq!(config.experimental.native_api.listen, "127.0.0.1:9091");
    assert_eq!(config.routing.rule_set.len(), 1);
    assert_eq!(config.routing.rule_set[0].tag, "ads");
}

#[test]
fn test_sing_box_listable_scalar_and_rule_semantics() {
    let json = r#"{
        "dns": {
            "servers": [
                { "tag": "local", "type": "udp", "server": "223.5.5.5" },
                { "tag": "remote", "type": "udp", "server": "1.1.1.1" }
            ],
            "rules": [
                { "query_type": "HTTPS", "action": "reject" },
                { "domain_suffix": "cn", "clash_mode": "Rule", "action": "route", "server": "local" }
            ],
            "final": "remote"
        },
        "outbounds": [
            { "type": "socks", "tag": "proxy", "server": "127.0.0.1", "server_port": 1080 },
            { "type": "direct", "tag": "direct" }
        ],
        "route": {
            "rules": [
                { "action": "sniff" },
                { "action": "route-options" },
                { "port": 53, "network": "udp", "action": "hijack-dns" },
                { "port": 443, "port_range": "8000:9000", "ip_version": 4, "clash_mode": "Direct", "outbound": "direct" },
                { "domain_suffix": "google.com", "source_ip_is_private": true, "outbound": "proxy" },
                { "domain": "ads.example.com", "action": "reject" }
            ],
            "final": "direct"
        }
    }"#;
    let config = Config::from_json_str(json).expect("parse sing-box scalar/listable rules");
    assert_eq!(config.routing.rules.len(), 3);
    assert_eq!(
        config.routing.rules[0].condition.port,
        vec!["443", "8000-9000"]
    );
    assert_eq!(config.routing.rules[0].condition.ip_version, vec!["4"]);
    assert_eq!(config.routing.rules[0].condition.clash_mode, vec!["Direct"]);
    assert_eq!(
        config.routing.rules[1].condition.domain_suffix,
        vec!["google.com"]
    );
    assert!(
        config.routing.rules[1]
            .condition
            .source_ip
            .contains(&"192.168.0.0/16".to_string())
    );
    assert_eq!(config.routing.rules[2].outbound.as_str(), "block");
    assert_eq!(config.dns.routing.request.rules.len(), 2);
}

#[test]
fn services_api_accepts_sing_box_listen_split_form() {
    for (entry, expected) in [
        (
            r#"{ "type": "api", "tag": "api", "listen": "127.0.0.1", "listen_port": 9091 }"#,
            "127.0.0.1:9091",
        ),
        (
            r#"{ "type": "api", "listen": "::1", "listen_port": 9091 }"#,
            "[::1]:9091",
        ),
        (
            r#"{ "type": "api", "listen_port": 9091 }"#,
            "127.0.0.1:9091",
        ),
        (
            r#"{ "type": "api", "listen": "127.0.0.1:9091", "listen_port": 9091 }"#,
            "127.0.0.1:9091",
        ),
    ] {
        let json = format!(r#"{{ "services": [{entry}] }}"#);
        let config = Config::from_json_str(&json).expect("parse services api entry");
        assert!(config.experimental.native_api.enabled);
        assert_eq!(config.experimental.native_api.listen, expected);
    }
}

#[test]
fn services_api_rejects_conflicting_or_invalid_listen_port() {
    for entry in [
        r#"{ "type": "api", "listen": "127.0.0.1:9090", "listen_port": 9091 }"#,
        r#"{ "type": "api", "listen": "127.0.0.1", "listen_port": 0 }"#,
        r#"{ "type": "api", "listen": "127.0.0.1", "listen_port": 65536 }"#,
        r#"{ "type": "api", "listen": "127.0.0.1", "listen_port": "9091" }"#,
    ] {
        let json = format!(r#"{{ "services": [{entry}] }}"#);
        assert!(
            Config::from_json_str(&json).is_err(),
            "entry should be rejected: {entry}"
        );
    }
}
