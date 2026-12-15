//! Group `exit`: every connection through the group leaves from one node.

use honk_config::Config;
use honk_config::diagnostic::DetailedDiagnostic;
use honk_config::error::DetailedConfigError;
use honk_config::group::Group;
use honk_config::resolve_group_filters;

const SOCKS: &str = "socks5://127.0.0.1:1080";
const SS: &str = "ss://YWVzLTEyOC1nY206cGFzcw@ss.example:8388";
const TROJAN: &str = "trojan://secret@trojan.example:443";
const HY2: &str = "hysteria2://auth@hy2.example:443";

fn node_from_link(name: &str, link: &str) -> serde_json::Value {
    let mut node = honk_config::Node::from_share_link(link).unwrap();
    node.name = name.to_owned();
    node.id = node.derive_id();
    serde_json::to_value(node).unwrap()
}

fn chain_node(name: &str, hops: &[&str]) -> serde_json::Value {
    serde_json::json!({
        "name": name,
        "protocol": "chain",
        "address": "",
        "port": 0,
        "hops": hops
    })
}

fn config(nodes: Vec<serde_json::Value>, exit: &str) -> Config {
    let raw = serde_json::json!({
        "nodes": nodes,
        "groups": [
            { "name": "other", "filters": ["name(front)"], "policy": "selector" },
            { "name": "proxy", "filters": ["name(front)"], "policy": "selector", "exit": exit }
        ],
        "routing": { "default_outbound": "proxy" }
    })
    .to_string();
    let mut cfg = Config::from_json_str(&raw).unwrap();
    resolve_group_filters(&mut cfg.groups, &cfg.nodes, &cfg.subscriptions);
    cfg
}

fn group<'a>(config: &'a Config, name: &str) -> &'a Group {
    config
        .groups
        .iter()
        .find(|group| group.name == name)
        .unwrap()
}

fn admit(mut partial: Config) -> Result<(), DetailedConfigError> {
    match partial.clone().assemble(resolve_group_filters) {
        Ok(config) => config.validate_assembled(),
        Err(error) => {
            // Bind and rebuild with the exits temporarily removed, then
            // verify the same exit refusal when checking an immutable snapshot.
            let exits: Vec<_> = partial
                .groups
                .iter_mut()
                .map(|group| group.exit.take())
                .collect();
            let mut assembled = partial.assemble(resolve_group_filters).unwrap();
            for (group, exit) in assembled.groups.iter_mut().zip(exits) {
                group.exit = exit;
            }
            let immutable = assembled.validate_assembled().unwrap_err();
            assert_eq!(immutable.diagnostic.code, error.diagnostic.code);
            assert_eq!(immutable.diagnostic.setting, error.diagnostic.setting);
            assert_eq!(
                immutable.diagnostic.entry_index,
                error.diagnostic.entry_index
            );
            Err(error)
        }
    }
}

fn rejection(nodes: Vec<serde_json::Value>, exit: &str) -> DetailedDiagnostic {
    *admit(config(nodes, exit)).unwrap_err().diagnostic
}

#[test]
fn exit_parses_and_validates() {
    let config = config(
        vec![
            node_from_link("front", SOCKS),
            node_from_link("land", TROJAN),
        ],
        "land",
    );
    assert_eq!(group(&config, "proxy").exit.as_deref(), Some("land"));
    assert_eq!(group(&config, "other").exit, None);
    admit(config).unwrap();
}

#[test]
fn structured_formats_carry_exit_only_when_set() {
    let config = config(
        vec![node_from_link("front", SOCKS), node_from_link("land", SS)],
        "land",
    );
    let proxy = serde_json::to_value(group(&config, "proxy")).unwrap();
    assert_eq!(proxy["exit"], "land");
    let other = serde_json::to_value(group(&config, "other")).unwrap();
    assert!(other.get("exit").is_none());
    let decoded: Group = serde_json::from_value(proxy).unwrap();
    assert_eq!(decoded.exit.as_deref(), Some("land"));
    let decoded: Group = serde_json::from_str(r#"{"name":"proxy","exit":"land"}"#).unwrap();
    assert_eq!(decoded.exit.as_deref(), Some("land"));
}

#[test]
fn unknown_and_ambiguous_exits_are_rejected() {
    let error = rejection(vec![node_from_link("front", SOCKS)], "land");
    assert_eq!(error.code, "invalid-group-exit-target");
    assert_eq!(error.setting.to_string(), "groups[2].exit");
    let error = rejection(
        vec![
            node_from_link("front", SOCKS),
            node_from_link("land", TROJAN),
            node_from_link("land", SS),
        ],
        "land",
    );
    assert_eq!(error.code, "ambiguous-group-exit-target");
}

#[test]
fn groups_chains_and_builtins_cannot_be_exits() {
    for exit in ["other", "direct", "block", "via"] {
        let error = rejection(
            vec![
                node_from_link("front", SOCKS),
                node_from_link("land", TROJAN),
                chain_node("via", &["front", "land"]),
            ],
            exit,
        );
        assert_eq!(error.code, "unsupported-group-exit-target", "{exit}");
    }
}

#[test]
fn exit_must_support_tunneled_dial() {
    let error = rejection(
        vec![node_from_link("front", SOCKS), node_from_link("land", HY2)],
        "land",
    );
    assert_eq!(error.code, "unsupported-group-exit-target");
}

#[test]
fn chain_member_plus_exit_is_capped_at_four_hops() {
    let nodes = |front_hops: &[&str]| {
        vec![
            node_from_link("a", SOCKS),
            node_from_link("b", SS),
            node_from_link("c", "socks5://127.0.0.1:1081"),
            node_from_link("d", "socks5://127.0.0.1:1082"),
            node_from_link("land", TROJAN),
            chain_node("front", front_hops),
        ]
    };
    admit(config(nodes(&["a", "b", "c"]), "land")).unwrap();
    let error = rejection(nodes(&["a", "b", "c", "d"]), "land");
    assert_eq!(error.code, "group-exit-route-too-long");
    assert_eq!(error.setting.to_string(), "groups[2].exit");
}

#[test]
fn a_final_behind_an_exit_counts_toward_the_four_hops() {
    let check = |long_hops: &[&str]| {
        let raw = serde_json::json!({
            "nodes": [
                node_from_link("a", SOCKS),
                node_from_link("b", SS),
                node_from_link("c", "socks5://127.0.0.1:1081"),
                node_from_link("d", "socks5://127.0.0.1:1082"),
                node_from_link("land", TROJAN),
                chain_node("long", long_hops),
            ],
            "groups": [{
                "name": "proxy",
                "filters": ["name(a)"],
                "policy": "selector",
                "final_outbound": "long",
                "exit": "land"
            }],
            "routing": { "default_outbound": "proxy" }
        })
        .to_string();
        let partial = Config::from_json_str(&raw).unwrap();
        admit(partial)
    };
    check(&["a", "b", "c"]).unwrap();
    let error = *check(&["a", "b", "c", "d"]).unwrap_err().diagnostic;
    assert_eq!(error.code, "group-exit-route-too-long");
}

#[test]
fn a_hop_the_next_exit_repeats_counts_once() {
    let nodes = vec![
        node_from_link("a", SOCKS),
        node_from_link("b", SS),
        node_from_link("c", "socks5://127.0.0.1:1081"),
        node_from_link("land", TROJAN),
        chain_node("front", &["a", "b", "c", "land"]),
    ];
    admit(config(nodes.clone(), "land")).unwrap();
    let error = rejection(nodes, "a");
    assert_eq!(error.code, "group-exit-route-too-long");

    let nested = |inner_exit: &str| {
        let raw = serde_json::json!({
            "nodes": [
                node_from_link("a", SOCKS),
                node_from_link("b", SS),
                node_from_link("c", "socks5://127.0.0.1:1081"),
                node_from_link("land", TROJAN),
                chain_node("front", &["a", "b", "c"]),
            ],
            "groups": [
                {
                    "name": "inner",
                    "filters": ["name(front)"],
                    "policy": "selector",
                    "exit": inner_exit
                },
                {
                    "name": "proxy",
                    "groups": ["inner"],
                    "policy": "selector",
                    "exit": "land"
                }
            ],
            "routing": { "default_outbound": "proxy" }
        })
        .to_string();
        let partial = Config::from_json_str(&raw).unwrap();
        admit(partial)
    };
    nested("land").unwrap();
    let error = *nested("b").unwrap_err().diagnostic;
    assert_eq!(error.code, "group-exit-route-too-long");
}
