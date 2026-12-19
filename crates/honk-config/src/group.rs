use std::collections::HashMap;

use regex::Regex;

use crate::node::Node;
pub use crate::node::{Group, GroupPolicy, LoadBalanceStrategy, OwnOptions};
use crate::subscription::Subscription;

/// Groups one selection path may cross: the root is at depth 0 and a group
/// at depth `d` is entered only while `d < MAX_GROUP_DEPTH`.
pub const MAX_GROUP_DEPTH: usize = 8;

/// Resolve group member selectors (`outbounds`, `filter`, `exclude_filter`, `providers`)
/// into concrete node UUIDs.
pub fn resolve_group_filters(groups: &mut [Group], nodes: &[Node], subscriptions: &[Subscription]) {
    resolve_group_members(groups, nodes, subscriptions, true);
}

/// Resolve selectors and source-derived wildcards while retaining explicit member lists.
pub fn resolve_programmatic_groups(
    groups: &mut [Group],
    nodes: &[Node],
    subscriptions: &[Subscription],
) {
    resolve_group_members(groups, nodes, subscriptions, false);
}

fn resolve_group_members(
    groups: &mut [Group],
    nodes: &[Node],
    subscriptions: &[Subscription],
    append_unfiltered: bool,
) {
    let mut subscription_tags: HashMap<uuid::Uuid, Vec<&str>> = HashMap::new();
    for subscription in subscriptions {
        subscription_tags
            .entry(subscription.id)
            .or_default()
            .push(subscription.name.as_str());
    }
    if nodes.iter().any(unbound_chain) {
        return;
    }

    for group in groups.iter_mut() {
        let has_outbounds = !group.outbounds.is_empty();
        let has_dynamic_filter =
            group.filter.is_some() || group.exclude_filter.is_some() || !group.providers.is_empty();

        if !has_outbounds && !has_dynamic_filter {
            if (append_unfiltered || group.own.implicit_all_nodes) && group.groups.is_empty() {
                for node in nodes.iter().filter(|node| !is_builtin(node)) {
                    if !group.nodes.contains(&node.id) {
                        group.nodes.push(node.id);
                    }
                }
            }
            continue;
        }

        let include_re = match group.filter.as_deref() {
            Some(pat) => match Regex::new(pat) {
                Ok(re) => Some(re),
                Err(err) => {
                    tracing::warn!(
                        group = %group.name,
                        field = "filter",
                        error = %err,
                        "invalid group regex; clearing resolved members"
                    );
                    group.nodes.clear();
                    continue;
                }
            },
            None => None,
        };
        let exclude_re = match group.exclude_filter.as_deref() {
            Some(pat) => match Regex::new(pat) {
                Ok(re) => Some(re),
                Err(err) => {
                    tracing::warn!(
                        group = %group.name,
                        field = "exclude_filter",
                        error = %err,
                        "invalid group regex; clearing resolved members"
                    );
                    group.nodes.clear();
                    continue;
                }
            },
            None => None,
        };

        group.nodes.clear();

        // Explicit outbound tags/UUIDs (builtins are admitted only when named literally).
        for tag in &group.outbounds {
            let parsed_uuid = uuid::Uuid::parse_str(tag).ok();
            for node in nodes {
                if (node.name == *tag || parsed_uuid == Some(node.id))
                    && !group.nodes.contains(&node.id)
                {
                    group.nodes.push(node.id);
                }
            }
        }

        // Dynamic filters (`providers`, `filter`, `exclude_filter`) over non-builtin nodes.
        if has_dynamic_filter {
            for node in nodes.iter().filter(|node| !is_builtin(node)) {
                if !group.providers.is_empty() {
                    let in_provider = node
                        .subscription_id
                        .and_then(|id| subscription_tags.get(&id))
                        .is_some_and(|tags| {
                            tags.iter()
                                .any(|tag| group.providers.iter().any(|p| p == tag))
                        });
                    if !in_provider {
                        continue;
                    }
                }
                if let Some(re) = &include_re
                    && !re.is_match(&node.name)
                {
                    continue;
                }
                if let Some(re) = &exclude_re
                    && re.is_match(&node.name)
                {
                    continue;
                }
                if !group.nodes.contains(&node.id) {
                    group.nodes.push(node.id);
                }
            }
        }
    }
}

fn unbound_chain(node: &Node) -> bool {
    node.chain_hops().is_some() && node.resolved_chain_hops().is_none()
}

fn is_builtin(node: &Node) -> bool {
    matches!(
        node.outbound,
        crate::node::OutboundConfig::Direct
            | crate::node::OutboundConfig::Block
            | crate::node::OutboundConfig::Tailscale
    )
}
