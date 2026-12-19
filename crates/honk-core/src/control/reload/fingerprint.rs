use honk_config::Config;

fn normalize_reload_metadata(current: &Config, candidate: &mut Config) {
    for (node, current) in candidate.nodes_mut().zip(current.nodes()) {
        node.created_at = current.created_at;
        node.updated_at = current.updated_at;
    }
    let current_groups: Vec<&honk_config::group::Group> = current.groups().collect();
    let group_positions: Vec<usize> = candidate
        .outbounds
        .iter()
        .enumerate()
        .filter_map(|(pos, item)| item.as_group().map(|_| pos))
        .collect();
    // ponytail: quadratic matching is bounded by MAX_USER_GROUPS; index only if reload profiles justify it.
    for (g_idx, &pos) in group_positions.iter().enumerate().rev() {
        let name = candidate.outbounds[pos]
            .as_group()
            .expect("group position")
            .name
            .clone();
        let occurrence = group_positions[g_idx + 1..]
            .iter()
            .filter(|&&later_pos| {
                candidate.outbounds[later_pos]
                    .as_group()
                    .is_some_and(|later| later.name == name)
            })
            .count();
        let group = candidate.outbounds[pos]
            .as_group_mut()
            .expect("group position");
        let Some(current) = current_groups
            .iter()
            .rev()
            .filter(|current| current.name == group.name)
            .nth(occurrence)
        else {
            if current_groups.iter().any(|current| current.id == group.id) {
                group.id = uuid::Uuid::new_v4();
            }
            continue;
        };
        group.id = current.id;
        group.created_at = current.created_at;
    }
    for (subscription, current) in candidate
        .subscriptions
        .iter_mut()
        .zip(&current.subscriptions)
    {
        subscription.created_at = current.created_at;
        subscription.last_updated = current.last_updated;
        subscription.node_count = current.node_count;
    }
}

pub(in crate::control) fn effective_config_unchanged(
    current: &Config,
    candidate: &mut Config,
) -> bool {
    normalize_reload_metadata(current, candidate);
    current.log == candidate.log
        && current.inbounds == candidate.inbounds
        && current.nodes().eq(candidate.nodes())
        && current.groups().eq(candidate.groups())
        && current.endpoints == candidate.endpoints
        && current.subscriptions == candidate.subscriptions
        && current.routing == candidate.routing
        && current.dns == candidate.dns
        && current.experimental == candidate.experimental
        && current.http_clients == candidate.http_clients
        && current.services == candidate.services
        && current.certificate_providers == candidate.certificate_providers
}

/// Equal configurations may still come from a fresh source table, which later
/// refresh diagnostics name their declaring file through.
pub(in crate::control) fn declaring_sources_replaced(current: &Config, candidate: &Config) -> bool {
    current
        .subscriptions
        .iter()
        .zip(&candidate.subscriptions)
        .any(
            |(current, candidate)| match (&current.source, &candidate.source) {
                (Some(current), Some(candidate)) => !current.0.same_source(&candidate.0),
                (current, candidate) => current.is_some() != candidate.is_some(),
            },
        )
}

pub(in crate::control) fn dns_routing_state_reusable(current: &Config, candidate: &Config) -> bool {
    current.dns.routing == candidate.dns.routing
        && current.dns.fixed_domain_ttl == candidate.dns.fixed_domain_ttl
        && current.routing.rule_set == candidate.routing.rule_set
}
/// Whether a fetched subscription would change the effective node set.
/// Parse timestamps are metadata; every other node field participates in the
/// comparison so display, provenance, group filters, and dial tuning changes
/// still trigger a generation rebuild.
pub(in crate::control) fn subscription_nodes_unchanged(
    current: &Config,
    subscription_id: uuid::Uuid,
    candidate: &mut [honk_config::node::Node],
) -> bool {
    let existing = || {
        current
            .nodes()
            .filter(|node| node.subscription_id == Some(subscription_id))
    };
    if existing().count() != candidate.len() {
        return false;
    }
    let unchanged = existing()
        .zip(candidate.iter_mut())
        .all(|(previous, node)| {
            let created_at = node.created_at;
            let updated_at = node.updated_at;
            node.created_at = previous.created_at;
            node.updated_at = previous.updated_at;
            let unchanged = previous == node;
            node.created_at = created_at;
            node.updated_at = updated_at;
            unchanged
        });
    if unchanged {
        for (previous, node) in existing().zip(candidate) {
            node.created_at = previous.created_at;
            node.updated_at = previous.updated_at;
        }
    }
    unchanged
}

pub(in crate::control) fn routing_state_reusable(current: &Config, candidate: &Config) -> bool {
    current.routing == candidate.routing
        && current.ebpf_inbound().dial_mode == candidate.ebpf_inbound().dial_mode
        && current
            .groups()
            .map(|group| &group.name)
            .eq(candidate.groups().map(|group| &group.name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unrelated_fields_reuse_routing_state() {
        let first = Config::default();
        let mut second = first.clone();
        second.runtime_mut().check_interval_secs += 1;
        assert!(routing_state_reusable(&first, &second));

        second
            .routing
            .rules
            .push(honk_config::routing::RoutingRule {
                name: String::new(),
                condition: honk_config::routing::RoutingCondition {
                    rule_set: vec!["cn".into()],
                    ..Default::default()
                },
                outbound: honk_config::routing::RoutingOutbound::Simple("direct".into()),
                priority: 0,
                must: false,
                mark: 0,
            });
        assert!(!routing_state_reusable(&first, &second));
    }

    #[test]
    fn unrelated_dns_fields_reuse_router_but_fixed_ttl_does_not() {
        let first = Config::default();
        let mut second = first.clone();
        second.dns.cache.ttl += 1;
        assert!(dns_routing_state_reusable(&first, &second));

        second.dns.fixed_domain_ttl.insert("example.com".into(), 60);
        assert!(!dns_routing_state_reusable(&first, &second));
    }

    #[test]
    fn effective_config_ignores_only_runtime_metadata() {
        let mut current = Config::default();
        current.push_node(honk_config::node::Node::default());
        let repeated = honk_config::node::Group {
            name: "repeated".into(),
            ..Default::default()
        };
        let mut effective = repeated.clone();
        effective.id = uuid::Uuid::new_v4();
        effective.created_at += jiff::SignedDuration::from_secs(2);
        current.push_group(repeated);
        current.push_group(effective);
        current
            .subscriptions
            .push(honk_config::subscription::Subscription::default());
        let mut candidate = current.clone();
        let cand_node = candidate.nodes_mut().next().unwrap();
        cand_node.created_at += jiff::SignedDuration::from_secs(1);
        cand_node.updated_at += jiff::SignedDuration::from_secs(1);
        let cand_group = candidate.groups_mut().next().unwrap();
        cand_group.id = uuid::Uuid::new_v4();
        cand_group.created_at += jiff::SignedDuration::from_secs(1);
        candidate.subscriptions[0].created_at += jiff::SignedDuration::from_secs(1);
        candidate.subscriptions[0].last_updated = Some(jiff::Timestamp::now());
        candidate.subscriptions[0].node_count += 1;
        assert!(effective_config_unchanged(&current, &mut candidate));

        candidate
            .nodes_mut()
            .next()
            .unwrap()
            .shadowsocks_mut()
            .unwrap()
            .password = Some("changed".into());
        assert!(!effective_config_unchanged(&current, &mut candidate));
    }
}
