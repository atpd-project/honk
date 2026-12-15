use uuid::Uuid;

use crate::Config;
use crate::group_filter::resolve_group_filters;
use crate::node::Node;

// Build the same canonical nodes and members as runtime admission. Restore
// the exits afterward so the length checker can see invalid routes too.
fn bind_members(mut config: Config) -> Config {
    let exits: Vec<_> = config
        .groups
        .iter_mut()
        .map(|group| group.exit.take())
        .collect();
    let mut bound = config.assemble(resolve_group_filters).unwrap();
    for (group, exit) in bound.groups.iter_mut().zip(exits) {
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
    if config.groups.iter().all(|group| group.exit.is_none()) {
        return None;
    }
    let mut by_name: HashMap<&str, Vec<&Node>> = HashMap::new();
    for node in &config.nodes {
        by_name.entry(node.name.as_str()).or_default().push(node);
    }
    let walk = Walk {
        by_id: config.nodes.iter().map(|node| (node.id, node)).collect(),
        by_name,
        groups: config
            .groups
            .iter()
            .map(|group| (group.name.as_str(), group))
            .collect(),
    };
    config
        .groups
        .iter()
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
    let mut nodes = Vec::new();
    for (index, name) in PLAIN.iter().enumerate() {
        nodes.push(serde_json::json!({
            "name": name,
            "protocol": "socks5",
            "address": "127.0.0.1",
            "port": 1000 + index,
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
            nodes.push(serde_json::json!({
                "name": name,
                "protocol": "chain",
                "address": "",
                "port": 0,
                "hops": hops,
            }));
            name
        }))
        .collect();
    let groups_count = 1 + rng.below(6);
    let mut groups = Vec::new();
    for group in 0..groups_count {
        let mut filters = Vec::new();
        let mut subgroups = Vec::new();
        for _ in 0..rng.below(3) {
            filters.push(format!("name({})", leaves[rng.below(leaves.len())]));
        }
        for _ in 0..rng.below(3) {
            subgroups.push(format!("g{}", rng.below(groups_count)));
        }
        if filters.is_empty() && subgroups.is_empty() {
            filters.push("name(nothing)".to_string());
        }
        let mut entry = serde_json::json!({
            "name": format!("g{group}"),
            "filters": filters,
            "groups": subgroups,
        });
        let obj = entry.as_object_mut().unwrap();
        match rng.below(6) {
            0 => {
                obj.insert("final_outbound".into(), "direct".into());
            }
            1 => {
                obj.insert("final_outbound".into(), "block".into());
            }
            2 => {
                obj.insert(
                    "final_outbound".into(),
                    leaves[rng.below(leaves.len())].clone().into(),
                );
            }
            3 => {
                obj.insert(
                    "final_outbound".into(),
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
        groups.push(entry);
    }
    serde_json::json!({
        "nodes": nodes,
        "groups": groups,
        "routing": { "default_outbound": "direct" },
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
    let groups: Vec<_> = (0..9)
        .map(|level| {
            let mut subgroups = Vec::new();
            let mut filters = Vec::new();
            if level < 8 {
                subgroups.push(format!("g{}", level + 1));
            }
            if level == leaf_group {
                filters.push("name(m)".to_string());
            }
            if subgroups.is_empty() && filters.is_empty() {
                filters.push("name(nothing)".to_string());
            }
            let mut obj = serde_json::json!({
                "name": format!("g{level}"),
                "filters": filters,
                "groups": subgroups,
            });
            if !exits[level].is_empty() {
                obj.as_object_mut()
                    .unwrap()
                    .insert("exit".into(), exits[level].into());
            }
            obj
        })
        .collect();
    let text = serde_json::json!({
        "nodes": [
            {"name":"m","protocol":"socks5","address":"127.0.0.1","port":1000},
            {"name":"x","protocol":"socks5","address":"127.0.0.1","port":1001},
            {"name":"y","protocol":"socks5","address":"127.0.0.1","port":1002}
        ],
        "groups": groups,
        "routing": {"default_outbound": "direct"}
    })
    .to_string();
    let mut cfg = Config::from_json_str(&text).unwrap();
    resolve_group_filters(&mut cfg.groups, &cfg.nodes, &cfg.subscriptions);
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
            "name": "twin", "protocol": "chain", "address": "", "port": 0, "hops": ["a", "b", "c", "d"]
        });
        let single = serde_json::json!({
            "name": "twin", "protocol": "socks5", "address": "127.0.0.1", "port": 1005
        });
        let (first, second) = if long_first {
            (chain, single)
        } else {
            (single, chain)
        };
        let text = serde_json::json!({
            "nodes": [
                {"name":"a","protocol":"socks5","address":"127.0.0.1","port":1000},
                {"name":"b","protocol":"socks5","address":"127.0.0.1","port":1001},
                {"name":"c","protocol":"socks5","address":"127.0.0.1","port":1002},
                {"name":"d","protocol":"socks5","address":"127.0.0.1","port":1003},
                {"name":"x","protocol":"socks5","address":"127.0.0.1","port":1004},
                first,
                second
            ],
            "groups": [{
                "name": "g",
                "filters": ["name(a)"],
                "final_outbound": "twin",
                "exit": "x"
            }],
            "routing": {"default_outbound": "direct"}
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
        "nodes": [
            {"name":"m","protocol":"socks5","address":"127.0.0.1","port":1000},
            {"name":"x","protocol":"socks5","address":"127.0.0.1","port":1001},
            {"name":"y","protocol":"socks5","address":"127.0.0.1","port":1002}
        ],
        "groups": [
            {"name": "g0", "filters": ["name(m)"], "groups": ["g1"], "exit": "x"},
            {"name": "g1", "groups": ["g0"], "exit": "y"}
        ],
        "routing": {"default_outbound": "direct"}
    })
    .to_string();
    let mut config = Config::from_json_str(&text).unwrap();
    resolve_group_filters(&mut config.groups, &config.nodes, &config.subscriptions);
    assert_eq!(config.overlong_group_route(), None);
}
