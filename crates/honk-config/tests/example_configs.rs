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

    assert_eq!(config.global.lan_interface, vec!["podman0".to_string()]);
    assert!(config.global.auto_config_kernel_parameter);

    // One socks5 node plus at least one group. (config.json is a live example:
    // assert shape, not exact rule counts.)
    assert_eq!(config.nodes.len(), 1);
    assert_eq!(config.nodes[0].name, "iris-1");
    assert!(!config.groups.is_empty());
    assert_eq!(config.groups[0].name, "iris");

    // Routing ends in a direct fallback.
    assert!(!config.routing.rules.is_empty());
    assert_eq!(config.routing.default_outbound, "direct");

    // DNS section with local and remote upstreams.
    assert_eq!(config.dns.upstream.len(), 2);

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

    assert_eq!(config.global.lan_interface, vec!["veth0".to_string()]);
    assert_eq!(config.nodes.len(), 1);
    assert_eq!(config.nodes[0].name, "iris-1");
    assert_eq!(config.groups.len(), 1);
    assert_eq!(config.groups[0].name, "iris");
    assert_eq!(config.routing.rules.len(), 1);
    assert_eq!(config.routing.default_outbound, "direct");
    assert!(config.experimental.cache_file.stores_selections());
    assert!(!config.experimental.cache_file.stores_mode());
}
