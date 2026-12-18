use uuid::Uuid;

use crate::Config;
use crate::group::resolve_group_filters;
use crate::node::Node;

// Build the same canonical nodes and members as runtime admission. Restore
// the exits afterward so the length checker can see invalid routes too.
fn bind_members(mut config: Config) -> Config {
    let exits: Vec<_> = config.groups_mut().map(|group| group.exit.take()).collect();
    let mut bound = config.assemble(resolve_group_filters).unwrap();
    for (group, exit) in bound.groups_mut().zip(exits) {
        group.exit = exit;
    }
    bound
}

/// The validator's route-length walk before the group graph, narrowed to
/// selection's reach: eight groups on a path, no group twice on one path,
/// and the first node a `final` names.
fn oracle(config: &Config) -> Option<usize> {
    use std::collections::HashMap;

    struct Walk<'a> {
        by_id: HashMap<Uuid, &'a Node>,
        by_name: HashMap<&'a str, Vec<&'a Node>>,
        groups: HashMap<&'a str, &'a crate::group::Group>,
    }
    impl<'a> Walk<'a> {
        fn leaf(node: &Node, next: Option<Uuid>) -> usize {
            let hops = match node.protocol() {
                crate::types::NodeProtocol::Block
                | crate::types::NodeProtocol::Direct
                | crate::types::NodeProtocol::Tailscale => {
                    return 0;
                }
                crate::types::NodeProtocol::Chain => node.resolved_chain_hops().unwrap(),
                _ => std::slice::from_ref(&node.id),
            };
            hops.len() - usize::from(hops.last().copied() == next)
        }

        fn longest(
            &self,
            group: &'a crate::group::Group,
            path: &[&'a str],
            next: Option<Uuid>,
        ) -> usize {
            let depth = path.len();
            let path = [path, &[group.name.as_str()]].concat();
            let enter = |name: &str| {
                (depth + 1 < crate::group::MAX_GROUP_DEPTH && !path.contains(&name))
                    .then(|| self.groups.get(name))
                    .flatten()
            };
            let exit = group.exit.as_deref().map(|name| self.by_name[name][0].id);
            let inner_next = exit.or(next);
            let leaves = group
                .nodes
                .iter()
                .filter_map(|id| self.by_id.get(id))
                .map(|node| Self::leaf(node, inner_next));
            let nested = group.groups.iter().filter_map(|name| {
                enter(name.as_str()).map(|nested| self.longest(nested, &path, inner_next))
            });
            let fallback =
                group
                    .final_outbound
                    .as_deref()
                    .and_then(|name| match self.by_name.get(name) {
                        Some(namesakes) => {
                            namesakes.first().map(|node| Self::leaf(node, inner_next))
                        }
                        None => enter(name).map(|nested| self.longest(nested, &path, inner_next)),
                    });
            let inner = leaves.chain(nested).chain(fallback).max().unwrap_or(0);
            inner + usize::from(exit.is_some() && exit != next)
        }
    }
    if config.groups().all(|group| group.exit.is_none()) {
        return None;
    }
    let mut by_name: HashMap<&str, Vec<&Node>> = HashMap::new();
    for node in config.nodes() {
        by_name.entry(node.name.as_str()).or_default().push(node);
    }
    let walk = Walk {
        by_id: config.nodes().map(|node| (node.id, node)).collect(),
        by_name,
        groups: config
            .groups()
            .map(|group| (group.name.as_str(), group))
            .collect(),
    };
    config
        .groups()
        .position(|group| walk.longest(group, &[], None) > crate::node::MAX_CHAIN_HOPS)
}

/// A small deterministic generator, so a failure names its seed.
struct Rng(u64);

impl Rng {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % bound as u64) as usize
    }

    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
}

const PLAIN: [&str; 6] = ["a", "b", "c", "d", "twin", "twin"];
const UNIQUE: [&str; 4] = ["a", "b", "c", "d"];

fn random_config(rng: &mut Rng) -> String {
    let mut outbounds = Vec::new();
    for (index, name) in PLAIN.iter().enumerate() {
        outbounds.push(serde_json::json!({
            "tag": name,
            "type": "socks",
            "server": "127.0.0.1",
            "server_port": 1000 + index,
        }));
    }
    let mut chains = Vec::new();
    for _ in 0..rng.below(4) {
        let hops: Vec<&str> = (0..2 + rng.below(3))
            .map(|_| UNIQUE[rng.below(UNIQUE.len())])
            .collect();
        if !chains.contains(&hops) {
            chains.push(hops);
        }
    }
    let leaves: Vec<String> = PLAIN[..5]
        .iter()
        .map(|name| name.to_string())
        .chain(chains.into_iter().enumerate().map(|(index, hops)| {
            let name = format!("chain{index}");
            outbounds.push(serde_json::json!({
                "tag": name,
                "type": "chain",
                "hops": hops,
            }));
            name
        }))
        .collect();
    let groups_count = 1 + rng.below(6);
    for group in 0..groups_count {
        let mut group_outbounds = Vec::new();
        let mut subgroups = Vec::new();
        for _ in 0..rng.below(3) {
            group_outbounds.push(leaves[rng.below(leaves.len())].clone());
        }
        for _ in 0..rng.below(3) {
            subgroups.push(format!("g{}", rng.below(groups_count)));
        }
        if group_outbounds.is_empty() && subgroups.is_empty() {
            group_outbounds.push("nothing".to_string());
        }
        let mut entry = serde_json::json!({
            "tag": format!("g{group}"),
            "type": "selector",
            "outbounds": group_outbounds,
            "groups": subgroups,
        });
        let obj = entry.as_object_mut().unwrap();
        match rng.below(6) {
            0 => {
                obj.insert("final".into(), "direct".into());
            }
            1 => {
                obj.insert("final".into(), "block".into());
            }
            2 => {
                obj.insert(
                    "final".into(),
                    leaves[rng.below(leaves.len())].clone().into(),
                );
            }
            3 => {
                obj.insert(
                    "final".into(),
                    format!("g{}", rng.below(groups_count)).into(),
                );
            }
            _ => {}
        }
        if rng.chance(60) {
            obj.insert(
                "exit".into(),
                UNIQUE[rng.below(UNIQUE.len())].to_string().into(),
            );
        }
        outbounds.push(entry);
    }
    serde_json::json!({
        "outbounds": outbounds,
        "route": { "final": "direct" },
    })
    .to_string()
}

#[test]
fn route_length_validation_matches_the_walk_at_selection_reach() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let (mut overlong, mut within) = (0, 0);
    for case in 0..4000 {
        let text = random_config(&mut rng);
        let partial =
            Config::from_json_str(&text).unwrap_or_else(|error| panic!("{error}\n{text}"));
        let config = bind_members(partial);
        let expected = oracle(&config);
        assert_eq!(
            config.overlong_group_route(),
            expected,
            "case {case}:\n{text}"
        );
        match expected {
            Some(_) => overlong += 1,
            None => within += 1,
        }
    }
    assert!(
        overlong > 200 && within > 200,
        "{overlong} overlong, {within} within"
    );
}

fn two_level(exits: [&str; 9], leaf_group: usize) -> Config {
    let mut outbounds = vec![
        serde_json::json!({"tag":"m","type":"socks","server":"127.0.0.1","server_port":1000}),
        serde_json::json!({"tag":"x","type":"socks","server":"127.0.0.1","server_port":1001}),
        serde_json::json!({"tag":"y","type":"socks","server":"127.0.0.1","server_port":1002}),
    ];
    for (level, exit) in exits.iter().enumerate() {
        let mut subgroups = Vec::new();
        let mut group_outbounds = Vec::new();
        if level < 8 {
            subgroups.push(format!("g{}", level + 1));
        }
        if level == leaf_group {
            group_outbounds.push("m".to_string());
        }
        if subgroups.is_empty() && group_outbounds.is_empty() {
            group_outbounds.push("nothing".to_string());
        }
        let mut obj = serde_json::json!({
            "tag": format!("g{level}"),
            "type": "selector",
            "outbounds": group_outbounds,
            "groups": subgroups,
        });
        if !exit.is_empty() {
            obj.as_object_mut()
                .unwrap()
                .insert("exit".into(), (*exit).into());
        }
        outbounds.push(obj);
    }
    let text = serde_json::json!({
        "outbounds": outbounds,
        "route": {"final": "direct"}
    })
    .to_string();
    let mut cfg = Config::from_json_str(&text).unwrap();
    let nodes = cfg.nodes_vec();
    let mut groups = cfg.groups_vec();
    resolve_group_filters(&mut groups, &nodes, &cfg.subscriptions);
    cfg.set_groups(groups);
    cfg
}

#[test]
fn validation_and_selection_cut_at_the_same_depth() {
    // From g0 the route through the ninth group, m-x-y-x-y, is five hops,
    // but selection never reaches that group from g0; from g1, which does,
    // it is four. One group up, g0 reaches it and the route counts.
    let config = two_level(["y", "x", "y", "", "", "", "", "", "x"], 8);
    assert_eq!(config.overlong_group_route(), None);
    let config = two_level(["y", "x", "y", "", "", "", "", "x", ""], 7);
    assert_eq!(config.overlong_group_route(), Some(0));
}

#[test]
fn a_final_names_the_first_declared_namesake_everywhere() {
    let config = |long_first: bool| {
        let chain = serde_json::json!({
            "tag": "twin", "type": "chain", "hops": ["a", "b", "c", "d"]
        });
        let single = serde_json::json!({
            "tag": "twin", "type": "socks", "server": "127.0.0.1", "server_port": 1005
        });
        let (first, second) = if long_first {
            (chain, single)
        } else {
            (single, chain)
        };
        let text = serde_json::json!({
            "outbounds": [
                {"tag":"a","type":"socks","server":"127.0.0.1","server_port":1000},
                {"tag":"b","type":"socks","server":"127.0.0.1","server_port":1001},
                {"tag":"c","type":"socks","server":"127.0.0.1","server_port":1002},
                {"tag":"d","type":"socks","server":"127.0.0.1","server_port":1003},
                {"tag":"x","type":"socks","server":"127.0.0.1","server_port":1004},
                first,
                second,
                {
                    "tag": "g",
                    "type": "selector",
                    "outbounds": ["a"],
                    "final": "twin",
                    "exit": "x"
                }
            ],
            "route": {"final": "direct"}
        })
        .to_string();
        Config::from_json_str(&text).unwrap()
    };
    assert_eq!(bind_members(config(true)).overlong_group_route(), Some(0));
    // Selection dials the first namesake, so the later one no longer counts.
    assert_eq!(bind_members(config(false)).overlong_group_route(), None);
}

#[test]
fn a_cycle_through_exit_groups_counts_each_group_once() {
    // Followed to the depth limit, g0 -> g1 -> g0 -> ... would put m behind
    // x-y-x-y-x; selection enters each group once per path, so the longest
    // route is m-x-y, from g1.
    let text = serde_json::json!({
        "outbounds": [
            {"tag":"m","type":"socks","server":"127.0.0.1","server_port":1000},
            {"tag":"x","type":"socks","server":"127.0.0.1","server_port":1001},
            {"tag":"y","type":"socks","server":"127.0.0.1","server_port":1002},
            {"tag": "g0", "type": "selector", "outbounds": ["m"], "groups": ["g1"], "exit": "x"},
            {"tag": "g1", "type": "selector", "groups": ["g0"], "exit": "y"}
        ],
        "route": {"final": "direct"}
    })
    .to_string();
    let mut config = Config::from_json_str(&text).unwrap();
    let nodes = config.nodes_vec();
    let mut groups = config.groups_vec();
    resolve_group_filters(&mut groups, &nodes, &config.subscriptions);
    config.set_groups(groups);
    assert_eq!(config.overlong_group_route(), None);
}
