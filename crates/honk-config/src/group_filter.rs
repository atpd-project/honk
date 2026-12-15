use std::collections::HashMap;

use regex::Regex;

use crate::diagnostic::ConfigDiagnostic;
use crate::group::Group;
use crate::node::Node;
use crate::subscription::Subscription;

/// Resolve group filters into concrete node UUIDs.
///
/// Each filter string is OR-ed. Predicates joined by `&&` within one filter
/// string are AND-ed and may be negated with `!`. Supported predicates are
/// `name(...)` and `subtag(...)`; both accept exact values, `keyword:`, and
/// `regex:` arguments.
pub fn resolve_group_filters(groups: &mut [Group], nodes: &[Node], subscriptions: &[Subscription]) {
    resolve_group_filters_inner(groups, nodes, subscriptions, true, None);
}

/// Resolve filters and source-derived wildcards while retaining explicit member lists.
pub fn resolve_programmatic_groups(
    groups: &mut [Group],
    nodes: &[Node],
    subscriptions: &[Subscription],
) {
    resolve_group_filters_inner(groups, nodes, subscriptions, false, None);
}

pub(crate) fn resolve_group_filters_inner(
    groups: &mut [Group],
    nodes: &[Node],
    subscriptions: &[Subscription],
    append_unfiltered: bool,
    mut diagnostics: Option<&mut Vec<ConfigDiagnostic>>,
) {
    let mut subscription_tags: HashMap<uuid::Uuid, Vec<&str>> = HashMap::new();
    for subscription in subscriptions {
        subscription_tags
            .entry(subscription.id)
            .or_default()
            .push(subscription.name.as_str());
    }
    let has_pending_chains = nodes.iter().any(unbound_chain);

    for group in groups.iter_mut() {
        let mut has_node_filter = false;
        let mut parsed_filters = Vec::new();
        for (filter_index, filter) in group.filters.iter().enumerate() {
            let (parsed, subgroup_has_members, message) = parse_runtime_filter(filter);
            if subgroup_has_members == Some(true) {
                continue;
            }
            has_node_filter = true;
            if let Some(parsed) = parsed {
                parsed_filters.push(parsed);
            } else if subgroup_has_members.is_none()
                && let Some(sink) = diagnostics.as_deref_mut()
            {
                sink.push(ConfigDiagnostic {
                    setting: format!("group.{}.filter", group.name),
                    value: (filter_index + 1).to_string(),
                    message: message.to_string(),
                });
            }
        }

        if has_pending_chains {
            continue;
        }

        // The injected `direct` and `block` are outbounds, not part of the
        // node pool a group draws from: an unfiltered group and every
        // pattern skip them, and only a filter line that spells the name
        // literally (`name(direct)`) admits one.
        if !has_node_filter {
            if (append_unfiltered || group.own.implicit_all_nodes) && group.groups.is_empty() {
                for node in nodes.iter().filter(|node| !is_builtin(node)) {
                    if !group.nodes.contains(&node.id) {
                        group.nodes.push(node.id);
                    }
                }
            }
            continue;
        }
        group.nodes.clear();

        for node in nodes {
            let admitted = parsed_filters.iter().any(|filter| {
                (!is_builtin(node) || filter.iter().any(|term| term.names_literally(&node.name)))
                    && filter
                        .iter()
                        .all(|term| term.matches(node, &subscription_tags))
            });
            if admitted && !group.nodes.contains(&node.id) {
                group.nodes.push(node.id);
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

struct GroupFilterTerm {
    matcher: GroupFilterMatcher,
    negated: bool,
}

enum GroupFilterMatcher {
    Name(Regex, Vec<String>),
    SubscriptionTag(Regex),
}

impl GroupFilterTerm {
    fn names_literally(&self, name: &str) -> bool {
        match &self.matcher {
            GroupFilterMatcher::Name(_, exact) => {
                !self.negated && exact.iter().any(|literal| literal == name)
            }
            GroupFilterMatcher::SubscriptionTag(_) => false,
        }
    }

    fn matches(&self, node: &Node, subscription_tags: &HashMap<uuid::Uuid, Vec<&str>>) -> bool {
        let matched = match &self.matcher {
            GroupFilterMatcher::Name(pattern, _) => pattern.is_match(&node.name),
            GroupFilterMatcher::SubscriptionTag(pattern) => node
                .subscription_id
                .and_then(|id| subscription_tags.get(&id))
                .is_some_and(|tags| tags.iter().any(|tag| pattern.is_match(tag))),
        };
        if self.negated { !matched } else { matched }
    }
}

fn parse_runtime_filter(
    filter: &str,
) -> (Option<Vec<GroupFilterTerm>>, Option<bool>, &'static str) {
    let text = strip_inline_comment(filter).trim();
    let subgroup_has_members = standalone_group_reference(text).map(|arguments| {
        arguments.into_iter().any(|argument| {
            unquote(argument)
                .split(['|', ','])
                .any(|tag| !tag.trim().is_empty())
        })
    });
    let message = if text.starts_with("group(") {
        if find_top_level_close_paren(text, "group(".len()).is_none() {
            "group(...) is unterminated; ignored"
        } else {
            "group(...) must be the whole filter line; ignored"
        }
    } else {
        "honk could not parse this filter; ignored"
    };
    (
        parse_group_filter_expression(text),
        subgroup_has_members,
        message,
    )
}

fn strip_inline_comment(input: &str) -> &str {
    let bytes = input.as_bytes();
    let mut quote = None;
    let mut escaped = false;
    let mut idx = 0;
    while idx < bytes.len() {
        let b = bytes[idx];
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' && q == b'"' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
            idx += 1;
            continue;
        }
        match b {
            b'\'' | b'"' => quote = Some(b),
            b'#' => return &input[..idx],
            _ => {}
        }
        idx += 1;
    }
    input
}

fn unquote(raw: &str) -> std::borrow::Cow<'_, str> {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
        return std::borrow::Cow::Borrowed(&trimmed[1..trimmed.len() - 1]);
    }
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        let inner = &trimmed[1..trimmed.len() - 1];
        if !inner.contains('\\') {
            return std::borrow::Cow::Borrowed(inner);
        }
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\'
                && let Some(escaped) = chars.next()
            {
                out.push(escaped);
            } else {
                out.push(ch);
            }
        }
        return std::borrow::Cow::Owned(out);
    }
    std::borrow::Cow::Borrowed(trimmed)
}

fn split_outside_quotes_and_parens<'a>(input: &'a str, sep: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let bytes = input.as_bytes();
    let sep_bytes = sep.as_bytes();
    let mut quote = None;
    let mut escaped = false;
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut idx = 0usize;
    while idx < bytes.len() {
        let b = bytes[idx];
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' && q == b'"' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
            idx += 1;
            continue;
        }
        match b {
            b'\'' | b'"' => quote = Some(b),
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            _ if depth == 0 && bytes[idx..].starts_with(sep_bytes) => {
                out.push(&input[start..idx]);
                idx += sep_bytes.len();
                start = idx;
                continue;
            }
            _ => {}
        }
        idx += 1;
    }
    out.push(&input[start..]);
    out
}

fn find_top_level_close_paren(input: &str, after_open: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    let mut quote = None;
    let mut escaped = false;
    let mut depth = 1usize;
    let mut idx = after_open;
    while idx < bytes.len() {
        let b = bytes[idx];
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' && q == b'"' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
            idx += 1;
            continue;
        }
        match b {
            b'\'' | b'"' => quote = Some(b),
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(idx);
                }
            }
            _ => {}
        }
        idx += 1;
    }
    None
}

fn standalone_group_reference(text: &str) -> Option<Vec<&str>> {
    let text = text.trim();
    if !text.starts_with("group(") {
        return None;
    }
    let close = find_top_level_close_paren(text, "group(".len())?;
    if !text[close + 1..].trim().is_empty() {
        return None;
    }
    let args = &text["group(".len()..close];
    if args.contains('(') {
        return None;
    }
    Some(split_outside_quotes_and_parens(args, ","))
}

fn parse_group_filter_expression(text: &str) -> Option<Vec<GroupFilterTerm>> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    let mut terms = Vec::new();
    for raw_term in split_outside_quotes_and_parens(text, "&&") {
        let raw_term = raw_term.trim();
        let (negated, predicate) = if let Some(rest) = raw_term.strip_prefix('!') {
            (true, rest.trim())
        } else {
            (false, raw_term)
        };
        let matcher = if predicate.starts_with("name(") {
            let (pattern, exact) = parse_text_filter(predicate, "name")?;
            GroupFilterMatcher::Name(pattern, exact)
        } else if predicate.starts_with("subtag(") {
            GroupFilterMatcher::SubscriptionTag(parse_text_filter(predicate, "subtag")?.0)
        } else {
            return None;
        };
        terms.push(GroupFilterTerm { matcher, negated });
    }
    (!terms.is_empty()).then_some(terms)
}

fn parse_text_filter(text: &str, function: &str) -> Option<(Regex, Vec<String>)> {
    let text = text.trim();
    let body = text.strip_prefix(function)?;
    if !body.starts_with('(') || !body.ends_with(')') {
        return None;
    }
    let args = &body[1..body.len() - 1];
    let mut patterns = Vec::new();
    let mut exact = Vec::new();
    for argument in split_outside_quotes_and_parens(args, ",") {
        let argument = argument.trim();
        let pattern = if let Some(rest) = argument.strip_prefix("keyword:") {
            let value = unquote(rest);
            if value.is_empty() {
                continue;
            }
            regex::escape(&value)
        } else if let Some(rest) = argument.strip_prefix("regex:") {
            let value = unquote(rest);
            if value.is_empty() {
                continue;
            }
            format!("(?:{value})")
        } else {
            let value = unquote(argument);
            if value.is_empty() {
                continue;
            }
            exact.push(value.into_owned());
            let escaped = regex::escape(&exact[exact.len() - 1]);
            format!("^(?:{escaped})$")
        };
        patterns.push(pattern);
    }
    if patterns.is_empty() {
        return None;
    }
    Some((Regex::new(&patterns.join("|")).ok()?, exact))
}
