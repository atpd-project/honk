use super::*;

fn ids<const N: usize>() -> [Uuid; N] {
    std::array::from_fn(|index| Uuid::from_u128(index as u128 + 1))
}

fn routed(composed: Composed) -> (Vec<Uuid>, usize) {
    match composed {
        Composed::Routed(route) => (route.hops().to_vec(), route.leaf_hops()),
        other => panic!("expected a route, got {other:?}"),
    }
}

#[test]
fn compose_dedups_only_adjacent_hops() {
    let [m, x, y, a, e] = ids();
    assert_eq!(routed(compose(m, &[m], [x])), (vec![m, x], 1));
    assert_eq!(routed(compose(m, &[m], [x, x])), (vec![m, x], 1));
    assert_eq!(routed(compose(m, &[m], [x, y, x])), (vec![m, x, y, x], 1));
    // A configured chain dials its own hops as configured.
    assert_eq!(routed(compose(m, &[a, a], [e])), (vec![a, a, e], 2));
    assert_eq!(routed(compose(m, &[a, e], [e])), (vec![a, e], 2));
}

#[test]
fn compose_tells_direct_collapsed_routed_and_too_long_apart() {
    let [m, a, b, c, d, e] = ids();
    let direct = crate::config::DIRECT_NODE_ID;
    assert_eq!(compose(m, &[m], []), Composed::Direct);
    assert_eq!(compose(m, &[a, b], []), Composed::Direct);
    assert_eq!(compose(e, &[e], [e]), Composed::Collapsed(e));
    assert_eq!(compose(direct, &[], [e]), Composed::Collapsed(e));
    assert_eq!(routed(compose(direct, &[], [a, e])), (vec![a, e], 0));
    assert_eq!(routed(compose(m, &[a, b, c], [e])), (vec![a, b, c, e], 3));
    assert_eq!(compose(m, &[a, b, c, d], [e]), Composed::TooLong);
    assert_eq!(compose(m, &[m], [a, b, c, d]), Composed::TooLong);
    let Composed::Routed(route) = compose(m, &[a, b], [e]) else {
        panic!("expected a route");
    };
    assert_eq!((route.leaf(), route.exit()), (m, e));
}

fn config(groups_json: &str) -> Config {
    let mut outbounds = vec![
        serde_json::json!({"tag":"m","type":"socks","server":"127.0.0.1","server_port":1081}),
        serde_json::json!({"tag":"m","type":"socks","server":"127.0.0.1","server_port":1082}),
        serde_json::json!({"tag":"e1","type":"socks","server":"127.0.0.1","server_port":1083}),
        serde_json::json!({"tag":"e2","type":"socks","server":"127.0.0.1","server_port":1084}),
    ];
    let groups: Vec<serde_json::Value> = serde_json::from_str(groups_json).unwrap();
    outbounds.extend(groups);
    let raw = serde_json::json!({
        "outbounds": outbounds,
        "route": {"final": "direct"},
    })
    .to_string();
    let mut cfg = Config::from_json_str(&raw).unwrap();
    let nodes = cfg.nodes_vec();
    let mut groups = cfg.groups_vec();
    crate::resolve_group_filters(&mut groups, &nodes, &cfg.subscriptions);
    cfg.set_groups(groups);
    cfg
}

fn set_exit(config: &mut Config, group: &str, exit: &str) {
    config
        .groups_mut()
        .find(|candidate| candidate.name == group)
        .unwrap()
        .exit = Some(exit.to_owned());
}

fn node_id(config: &Config, name: &str) -> Uuid {
    config.nodes().find(|node| node.name == name).unwrap().id
}

#[derive(Default)]
struct Leaves(Vec<(Leaf, Vec<Uuid>)>);

impl Visitor for Leaves {
    fn leaf(&mut self, leaf: Leaf, exits: &[Uuid]) -> ControlFlow<()> {
        self.0.push((leaf, exits.to_vec()));
        ControlFlow::Continue(())
    }
}

fn leaves(graph: &GroupGraph<'_>, root: &str) -> Vec<(Leaf, Vec<Uuid>)> {
    let mut leaves = Leaves::default();
    let _ = graph.visit(graph.group(root).unwrap(), &mut leaves);
    leaves.0
}

#[test]
fn reparsing_the_same_config_preserves_the_route_key() {
    let text = r#"[
        {"tag":"outer","type":"selector","groups":["inner"]},
        {"tag":"inner","type":"selector","filters":["name(e1)"]}
    ]"#;
    let route = || {
        let mut config = config(text);
        set_exit(&mut config, "outer", "e2");
        let groups = config.groups_vec();
        let nodes = config.nodes_vec();
        let graph = GroupGraph::new(&groups, &nodes);
        let leaves = leaves(&graph, "outer");
        let [(Leaf::Node(leaf), exits)] = leaves.as_slice() else {
            panic!("expected one node leaf");
        };
        compose(
            *leaf,
            std::slice::from_ref(leaf),
            exits.iter().rev().copied(),
        )
    };
    let first = route();
    assert!(matches!(first, Composed::Routed(_)));
    assert_eq!(first, route());
}

#[test]
fn exits_reach_the_visitor_outermost_first() {
    let mut config = config(
        r#"[
            {"tag":"outer","type":"selector","groups":["inner"]},
            {"tag":"inner","type":"selector","filters":["name(e1)"],"final":"direct"}
        ]"#,
    );
    set_exit(&mut config, "outer", "e2");
    set_exit(&mut config, "inner", "e1");
    let groups = config.groups_vec();
    let nodes = config.nodes_vec();
    let graph = GroupGraph::new(&groups, &nodes);
    let [e1, e2] = [node_id(&config, "e1"), node_id(&config, "e2")];
    assert_eq!(
        leaves(&graph, "outer"),
        [(Leaf::Node(e1), vec![e2, e1]), (Leaf::Direct, vec![e2, e1]),]
    );
}

#[test]
fn an_exit_that_does_not_name_one_tunnel_node_is_unresolved() {
    let mut config = config(r#"[{"tag":"g","type":"selector","filters":["name(e1)"]}]"#);
    for exit in ["m", "nowhere", "direct"] {
        set_exit(&mut config, "g", exit);
        let groups = config.groups_vec();
        let nodes = config.nodes_vec();
        let graph = GroupGraph::new(&groups, &nodes);
        assert_eq!(graph.exit(0), Some(ExitEdge::Unresolved), "{exit}");
    }
    set_exit(&mut config, "g", "e1");
    let groups = config.groups_vec();
    let nodes = config.nodes_vec();
    let graph = GroupGraph::new(&groups, &nodes);
    assert_eq!(graph.exit(0), Some(ExitEdge::Node(node_id(&config, "e1"))));
}

#[test]
fn a_final_reaches_its_first_namesake() {
    let config = config(
        r#"[
            {"tag":"g","type":"selector","filters":["name(e1)"],"final":"m"},
            {"tag":"m","type":"selector","filters":["name(e2)"]}
        ]"#,
    );
    let groups = config.groups_vec();
    let nodes = config.nodes_vec();
    let graph = GroupGraph::new(&groups, &nodes);
    let namesakes: Vec<Uuid> = config
        .nodes()
        .filter(|node| node.name == "m")
        .map(|node| node.id)
        .collect();
    assert_eq!(namesakes.len(), 2);
    // A node of the final's name wins over a group of that name.
    assert_eq!(
        leaves(&graph, "g")
            .into_iter()
            .skip(1)
            .map(|(leaf, _)| leaf)
            .collect::<Vec<_>>(),
        [Leaf::Node(namesakes[0])]
    );
}

fn nested(levels: usize) -> Config {
    let groups: Vec<serde_json::Value> = (0..levels)
        .map(|level| {
            if level + 1 < levels {
                serde_json::json!({
                    "tag": format!("g{level}"),
                    "type": "selector",
                    "filters": ["name(e1)"],
                    "groups": [format!("g{}", level + 1)]
                })
            } else {
                serde_json::json!({
                    "tag": format!("g{level}"),
                    "type": "selector",
                    "filters": ["name(e1)"]
                })
            }
        })
        .collect();
    config(&serde_json::to_string(&groups).unwrap())
}

#[test]
fn the_depth_limit_counts_groups_from_the_root() {
    let config = nested(10);
    let groups = config.groups_vec();
    let nodes = config.nodes_vec();
    let graph = GroupGraph::new(&groups, &nodes);
    assert_eq!(leaves(&graph, "g0").len(), MAX_GROUP_DEPTH);
}

#[derive(Default)]
struct Completeness(Vec<(usize, bool)>);

impl Visitor for Completeness {
    fn leaf(&mut self, _: Leaf, _: &[Uuid]) -> ControlFlow<()> {
        ControlFlow::Continue(())
    }

    fn leave(&mut self, group: usize, _: usize, _: &[Uuid], complete: bool) {
        self.0.push((group, complete));
    }
}

#[test]
fn a_cycle_stops_at_the_path_guard() {
    let config = config(
        r#"[
            {"tag":"a","type":"selector","filters":["name(e1)"],"groups":["b"]},
            {"tag":"b","type":"selector","filters":["name(e2)"],"groups":["a"]}
        ]"#,
    );
    let groups = config.groups_vec();
    let nodes = config.nodes_vec();
    let graph = GroupGraph::new(&groups, &nodes);
    assert_eq!(leaves(&graph, "a").len(), 2);
    let mut completeness = Completeness::default();
    let _ = graph.visit(0, &mut completeness);
    assert_eq!(completeness.0, [(1, false), (0, false)]);
}

#[test]
fn cut_cycles_drops_the_back_edge_in_name_order() {
    let config = config(
        r#"[
            {"tag":"b","type":"selector","groups":["a"]},
            {"tag":"a","type":"selector","groups":["b"]}
        ]"#,
    );
    let mut groups: HashMap<String, Group> = config
        .groups()
        .map(|group| (group.name.clone(), group.clone()))
        .collect();
    cut_cycles(&mut groups);
    assert_eq!(groups["a"].groups, ["b"]);
    assert!(groups["b"].groups.is_empty());
}
