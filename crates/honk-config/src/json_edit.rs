//! Pure-JSON source mutations and source-index inspection for `native_api`.

use std::collections::HashMap;
use std::ops::Range;

use serde_json::{Map, Value};

use crate::diagnostic::DiagnosticSources;
use crate::node::Node;
use crate::sources::{SourceSnapshot, merge_json_values, value_contains_api_secret};
use crate::subscription::Subscription;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupField {
    Policy,
    Default,
    Final,
    Tolerance,
    IdleTimeout,
    InterruptConnections,
    CheckUrl,
}

impl GroupField {
    fn canonical_key(self) -> &'static str {
        match self {
            Self::Policy => "policy",
            Self::Default => "default",
            Self::Final => "final_outbound",
            Self::Tolerance => "tolerance",
            Self::IdleTimeout => "idle_timeout",
            Self::InterruptConnections => "interrupt_connections",
            Self::CheckUrl => "check_url",
        }
    }

    fn sing_box_key(self) -> &'static str {
        match self {
            Self::Policy => "type",
            Self::Default => "default",
            Self::Final => "final",
            Self::Tolerance => "tolerance",
            Self::IdleTimeout => "idle_timeout",
            Self::InterruptConnections => "interrupt_exist_connections",
            Self::CheckUrl => "url",
        }
    }
}

#[derive(Debug, Default, thiserror::Error)]
#[error("source cannot represent the requested edit")]
pub struct SourceEditError {
    /// Static reason when the requested entry itself was rejected.
    pub reason: Option<&'static str>,
}

/// Edit mutable settings of group `name` in `source` (last matching declaration wins).
pub fn edit_group_source(
    source: &SourceSnapshot,
    name: &str,
    changes: &[(GroupField, Option<String>)],
) -> Result<String, SourceEditError> {
    for (index, (field, _)) in changes.iter().enumerate() {
        if changes[..index].iter().any(|(prev, _)| prev == field) {
            return Err(SourceEditError::default());
        }
    }

    let mut root: Value =
        serde_json::from_str(&source.content).map_err(|_| SourceEditError::default())?;
    let root_obj = root.as_object_mut().ok_or_else(SourceEditError::default)?;

    let mut edited = false;
    if let Some(groups) = root_obj.get_mut("groups").and_then(Value::as_array_mut)
        && let Some(group_obj) = groups
            .iter_mut()
            .filter_map(Value::as_object_mut)
            .filter(|g| g.get("name").and_then(Value::as_str) == Some(name))
            .last()
    {
        for (field, replacement) in changes {
            apply_group_field_change(group_obj, field.canonical_key(), replacement.as_deref())?;
        }
        edited = true;
    } else if let Some(outbounds) = root_obj.get_mut("outbounds").and_then(Value::as_array_mut)
        && let Some(group_obj) = outbounds
            .iter_mut()
            .filter_map(Value::as_object_mut)
            .filter(|o| {
                o.get("tag")
                    .or_else(|| o.get("name"))
                    .and_then(Value::as_str)
                    == Some(name)
                    && o.get("type")
                        .and_then(Value::as_str)
                        .is_some_and(is_sing_box_group_type)
            })
            .last()
    {
        for (field, replacement) in changes {
            apply_group_field_change(group_obj, field.sing_box_key(), replacement.as_deref())?;
        }
        edited = true;
    }

    if !edited {
        return Err(SourceEditError::default());
    }

    serde_json::to_string_pretty(&root).map_err(|_| SourceEditError::default())
}

fn apply_group_field_change(
    obj: &mut Map<String, Value>,
    key: &str,
    replacement: Option<&str>,
) -> Result<(), SourceEditError> {
    let Some(value) = replacement else {
        obj.remove(key);
        return Ok(());
    };
    let json_val = match key {
        "tolerance" | "idle_timeout" => {
            let num: u64 = value
                .trim()
                .parse()
                .map_err(|_| SourceEditError::default())?;
            Value::Number(num.into())
        }
        "interrupt_connections" | "interrupt_exist_connections" => {
            let flag = match value.trim().to_ascii_lowercase().as_str() {
                "true" => true,
                "false" => false,
                _ => return Err(SourceEditError::default()),
            };
            Value::Bool(flag)
        }
        _ => Value::String(value.to_owned()),
    };
    obj.insert(key.to_owned(), json_val);
    Ok(())
}

/// Append one validated, explicitly named node to a JSON source.
pub fn append_node_source(
    source: &SourceSnapshot,
    name: &str,
    link: &str,
) -> Result<String, SourceEditError> {
    if name.trim().is_empty() || name.contains(char::is_control) {
        return Err(SourceEditError::default());
    }

    let mut diagnostics = Vec::new();
    let mut node = Node::from_share_link_with_detailed_diagnostics(link, &mut diagnostics)
        .map_err(|err| SourceEditError {
            reason: Some(err.diagnostic.message),
        })?;
    if node.chain_hops().is_some() {
        return Err(SourceEditError::default());
    }
    node.name = name.to_owned();
    node.id = node.derive_id();

    let validation_cfg = crate::Config {
        nodes: vec![node.clone()],
        ..Default::default()
    };
    if let Err(err) = validation_cfg.validate_detailed() {
        return Err(SourceEditError {
            reason: Some(err.diagnostic.message),
        });
    }

    let mut root: Value =
        serde_json::from_str(&source.content).map_err(|_| SourceEditError::default())?;
    if let Ok(existing_cfg) = crate::Config::from_json_str(&source.content)
        && existing_cfg
            .nodes
            .iter()
            .any(|existing| existing.name == name || existing.id == node.id)
    {
        return Err(SourceEditError::default());
    }

    let root_obj = root.as_object_mut().ok_or_else(SourceEditError::default)?;
    if crate::sing_box_json::is_sing_box_root(&Value::Object(root_obj.clone())) {
        // Normalize existing sing-box root into canonical form when mutating managed nodes
        // or append directly into outbounds if canonical nodes aren't used.
        let mut canonical = crate::sing_box_json::translate_root(Value::Object(root_obj.clone()))
            .map_err(|_| SourceEditError::default())?;
        let node_val = serde_json::to_value(&node).map_err(|_| SourceEditError::default())?;
        let arr = canonical
            .as_object_mut()
            .ok_or_else(SourceEditError::default)?
            .entry("nodes")
            .or_insert_with(|| Value::Array(Vec::new()))
            .as_array_mut()
            .ok_or_else(SourceEditError::default)?;
        arr.push(node_val);
        return serde_json::to_string_pretty(&canonical).map_err(|_| SourceEditError::default());
    }

    let node_val = serde_json::to_value(&node).map_err(|_| SourceEditError::default())?;
    let nodes = root_obj
        .entry("nodes")
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
        .ok_or_else(SourceEditError::default)?;
    nodes.push(node_val);

    serde_json::to_string_pretty(&root).map_err(|_| SourceEditError::default())
}

/// Remove the unique node declaration with `id`. Returns `None` if absent.
pub fn remove_node_source(
    source: &SourceSnapshot,
    id: uuid::Uuid,
) -> Result<Option<String>, SourceEditError> {
    if id.is_nil() {
        return Ok(None);
    }
    let cfg =
        crate::Config::from_json_str(&source.content).map_err(|_| SourceEditError::default())?;
    let mut matching_names = Vec::new();
    for node in &cfg.nodes {
        if node.id == id {
            matching_names.push(node.name.clone());
        }
    }
    if matching_names.is_empty() {
        return Ok(None);
    }
    if matching_names.len() > 1 {
        return Err(SourceEditError::default());
    }
    let target_name = &matching_names[0];

    let mut root: Value =
        serde_json::from_str(&source.content).map_err(|_| SourceEditError::default())?;
    let root_obj = root.as_object_mut().ok_or_else(SourceEditError::default)?;

    let mut removed = false;
    if let Some(nodes) = root_obj.get_mut("nodes").and_then(Value::as_array_mut) {
        let matches: Vec<usize> = nodes
            .iter()
            .enumerate()
            .filter_map(|(idx, val)| {
                (val.get("name").and_then(Value::as_str) == Some(target_name.as_str()))
                    .then_some(idx)
            })
            .collect();
        if matches.len() > 1 {
            return Err(SourceEditError::default());
        }
        if let Some(idx) = matches.first().copied() {
            nodes.remove(idx);
            removed = true;
        }
    } else if let Some(outbounds) = root_obj.get_mut("outbounds").and_then(Value::as_array_mut) {
        let matches: Vec<usize> = outbounds
            .iter()
            .enumerate()
            .filter_map(|(idx, val)| {
                (val.get("tag")
                    .or_else(|| val.get("name"))
                    .and_then(Value::as_str)
                    == Some(target_name.as_str()))
                .then_some(idx)
            })
            .collect();
        if matches.len() > 1 {
            return Err(SourceEditError::default());
        }
        if let Some(idx) = matches.first().copied() {
            outbounds.remove(idx);
            removed = true;
        }
    }

    if !removed {
        return Ok(None);
    }
    serde_json::to_string_pretty(&root)
        .map(Some)
        .map_err(|_| SourceEditError::default())
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SubscriptionOptions<'a> {
    pub update_interval: Option<u64>,
    pub user_agent: Option<&'a str>,
    pub cache: Option<bool>,
}

/// Append an unfetched HTTP(S) subscription, rejecting duplicate names.
pub fn append_subscription_source(
    source: &SourceSnapshot,
    name: &str,
    url: &str,
    options: &SubscriptionOptions<'_>,
) -> Result<String, SourceEditError> {
    if name.trim().is_empty()
        || url::Url::parse(url).ok().is_none_or(|parsed| {
            parsed.host_str().is_none() || !matches!(parsed.scheme(), "http" | "https")
        })
    {
        return Err(SourceEditError::default());
    }

    let mut sub = Subscription {
        name: name.to_owned(),
        url: url.to_owned(),
        user_agent: options.user_agent.map(str::to_owned),
        ..Default::default()
    };
    if let Some(interval) = options.update_interval {
        sub.update_interval = interval;
    }
    if let Some(cache) = options.cache {
        sub.cache = cache;
    }

    let validation_cfg = crate::Config {
        subscriptions: vec![sub.clone()],
        ..Default::default()
    };
    if let Err(err) = validation_cfg.validate_detailed() {
        return Err(SourceEditError {
            reason: Some(err.diagnostic.message),
        });
    }

    let mut root: Value =
        serde_json::from_str(&source.content).map_err(|_| SourceEditError::default())?;
    let root_obj = root.as_object_mut().ok_or_else(SourceEditError::default)?;
    let subs = root_obj
        .entry("subscriptions")
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
        .ok_or_else(SourceEditError::default)?;

    if subs
        .iter()
        .any(|existing| existing.get("name").and_then(Value::as_str) == Some(name))
    {
        return Err(SourceEditError::default());
    }

    let sub_val = serde_json::to_value(&sub).map_err(|_| SourceEditError::default())?;
    subs.push(sub_val);
    serde_json::to_string_pretty(&root).map_err(|_| SourceEditError::default())
}

/// Remove the matching subscription declaration by name, URL, UA, and headers.
pub fn remove_subscription_source(
    source: &SourceSnapshot,
    subscription: &Subscription,
    _assets: &crate::assets::AssetsConfig,
) -> Result<Option<String>, SourceEditError> {
    let mut root: Value =
        serde_json::from_str(&source.content).map_err(|_| SourceEditError::default())?;
    let root_obj = root.as_object_mut().ok_or_else(SourceEditError::default)?;
    let Some(subs) = root_obj
        .get_mut("subscriptions")
        .and_then(Value::as_array_mut)
    else {
        return Ok(None);
    };

    let matches: Vec<usize> = subs
        .iter()
        .enumerate()
        .filter_map(|(idx, val)| {
            let parsed: Subscription = serde_json::from_value(val.clone()).ok()?;
            (parsed.name == subscription.name
                && parsed.url == subscription.url
                && parsed.user_agent.as_deref().unwrap_or_default()
                    == subscription.user_agent.as_deref().unwrap_or_default()
                && parsed.headers == subscription.headers)
                .then_some(idx)
        })
        .collect();

    if matches.is_empty() {
        return Ok(None);
    }
    if matches.len() > 1 {
        return Err(SourceEditError::default());
    }
    subs.remove(matches[0]);
    serde_json::to_string_pretty(&root)
        .map(Some)
        .map_err(|_| SourceEditError::default())
}

/// Remove every `secret` key inside `experimental.native_api` and `experimental.clash_api`.
pub fn strip_listener_secrets(content: &str) -> Result<String, SourceEditError> {
    let mut root: Value = serde_json::from_str(content).map_err(|_| SourceEditError::default())?;
    if let Some(exp) = root
        .as_object_mut()
        .and_then(|o| o.get_mut("experimental"))
        .and_then(Value::as_object_mut)
    {
        for key in ["native_api", "clash_api"] {
            if let Some(section) = exp.get_mut(key).and_then(Value::as_object_mut) {
                section.remove("secret");
            }
        }
    }
    if value_contains_api_secret(&root) {
        return Err(SourceEditError::default());
    }
    serde_json::to_string_pretty(&root).map_err(|_| SourceEditError::default())
}

pub fn visit_listener_secret_values(
    source: &SourceSnapshot,
    mut visit: impl FnMut(&str),
) -> Result<(), SourceEditError> {
    let root: Value =
        serde_json::from_str(&source.content).map_err(|_| SourceEditError::default())?;
    let Some(exp) = root.get("experimental").and_then(Value::as_object) else {
        return Ok(());
    };
    for key in ["native_api", "clash_api"] {
        if let Some(secret) = exp
            .get(key)
            .and_then(Value::as_object)
            .and_then(|section| section.get("secret"))
            .and_then(Value::as_str)
        {
            visit(secret);
        }
    }
    Ok(())
}

/// Put listener secrets back into JSON content that currently lacks secrets.
pub fn restore_listener_secrets(
    content: &str,
    native_api: &str,
    clash_api: &str,
) -> Result<String, SourceEditError> {
    let mut root: Value = serde_json::from_str(content).map_err(|_| SourceEditError::default())?;
    if value_contains_api_secret(&root) {
        return Err(SourceEditError::default());
    }
    for (api, value) in [("native_api", native_api), ("clash_api", clash_api)] {
        if value.is_empty() {
            continue;
        }
        let section = root
            .as_object_mut()
            .and_then(|o| o.get_mut("experimental"))
            .and_then(Value::as_object_mut)
            .and_then(|e| e.get_mut(api))
            .and_then(Value::as_object_mut)
            .ok_or_else(SourceEditError::default)?;
        section.insert("secret".to_owned(), Value::String(value.to_owned()));
    }
    serde_json::to_string_pretty(&root).map_err(|_| SourceEditError::default())
}

/// Merge multi-source JSON documents into one standalone JSON configuration.
pub fn inline_sources(sources: &[SourceSnapshot]) -> Result<String, SourceEditError> {
    let mut values = Vec::with_capacity(sources.len());
    for source in sources {
        let value: Value =
            serde_json::from_str(&source.content).map_err(|_| SourceEditError::default())?;
        if !value.is_object() {
            return Err(SourceEditError::default());
        }
        values.push(value);
    }
    let root = DiagnosticSources::new(None).root();
    let merged = merge_json_values(values, &root).map_err(|_| SourceEditError::default())?;
    serde_json::to_string_pretty(&merged).map_err(|_| SourceEditError::default())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSourceLocation {
    pub source_index: usize,
    pub bytes: Range<usize>,
    pub line: usize,
    pub column: usize,
    pub expression: String,
}

#[derive(Debug, Clone, Default)]
pub struct RuleSourceIndex {
    pub rules: Vec<RuleSourceLocation>,
    pub fallback: Option<RuleSourceLocation>,
    pub dns_request: DnsRuleSources,
    pub dns_response: DnsRuleSources,
}

#[derive(Debug, Clone, Default)]
pub struct DnsRuleSources {
    pub rules: Vec<RuleSourceLocation>,
    pub fallback: Option<RuleSourceLocation>,
}

/// Index group declaring sources and routing/DNS rule entries from JSON sources.
pub fn source_indices(
    sources: &[SourceSnapshot],
) -> Result<(HashMap<String, usize>, RuleSourceIndex), SourceEditError> {
    let mut groups = HashMap::new();
    let mut result = RuleSourceIndex::default();

    for (source_index, source) in sources.iter().enumerate() {
        let root: Value =
            serde_json::from_str(&source.content).map_err(|_| SourceEditError::default())?;

        if let Some(arr) = root.get("groups").and_then(Value::as_array) {
            for item in arr {
                if let Some(name) = item.get("name").and_then(Value::as_str) {
                    groups.insert(name.to_owned(), source_index);
                }
            }
        }
        if let Some(arr) = root.get("outbounds").and_then(Value::as_array) {
            for item in arr {
                if item
                    .get("type")
                    .and_then(Value::as_str)
                    .is_some_and(is_sing_box_group_type)
                    && let Some(tag) = item
                        .get("tag")
                        .or_else(|| item.get("name"))
                        .and_then(Value::as_str)
                {
                    groups.insert(tag.to_owned(), source_index);
                }
            }
        }

        if let Some(routing) = root.get("routing").or_else(|| root.get("route")) {
            if let Some(rules) = routing.get("rules").and_then(Value::as_array) {
                for rule in rules {
                    result.rules.push(RuleSourceLocation {
                        source_index,
                        bytes: 0..0,
                        line: 1,
                        column: 1,
                        expression: compact_rule_display(rule),
                    });
                }
            }
            if let Some(fallback) = routing
                .get("default_outbound")
                .or_else(|| routing.get("final"))
                .and_then(Value::as_str)
            {
                result.fallback = Some(RuleSourceLocation {
                    source_index,
                    bytes: 0..0,
                    line: 1,
                    column: 1,
                    expression: fallback.to_owned(),
                });
            }
        }

        if let Some(dns) = root.get("dns") {
            if let Some(req) = dns.get("routing").and_then(|r| r.get("request")) {
                if let Some(rules) = req.get("rules").and_then(Value::as_array) {
                    for rule in rules {
                        result.dns_request.rules.push(RuleSourceLocation {
                            source_index,
                            bytes: 0..0,
                            line: 1,
                            column: 1,
                            expression: compact_rule_display(rule),
                        });
                    }
                }
                if let Some(fb) = req.get("fallback") {
                    result.dns_request.fallback = Some(RuleSourceLocation {
                        source_index,
                        bytes: 0..0,
                        line: 1,
                        column: 1,
                        expression: compact_rule_display(fb),
                    });
                }
            } else if let Some(rules) = dns.get("rules").and_then(Value::as_array) {
                for rule in rules {
                    result.dns_request.rules.push(RuleSourceLocation {
                        source_index,
                        bytes: 0..0,
                        line: 1,
                        column: 1,
                        expression: compact_rule_display(rule),
                    });
                }
            }

            if let Some(resp) = dns.get("routing").and_then(|r| r.get("response")) {
                if let Some(rules) = resp.get("rules").and_then(Value::as_array) {
                    for rule in rules {
                        result.dns_response.rules.push(RuleSourceLocation {
                            source_index,
                            bytes: 0..0,
                            line: 1,
                            column: 1,
                            expression: compact_rule_display(rule),
                        });
                    }
                }
                if let Some(fb) = resp.get("fallback") {
                    result.dns_response.fallback = Some(RuleSourceLocation {
                        source_index,
                        bytes: 0..0,
                        line: 1,
                        column: 1,
                        expression: compact_rule_display(fb),
                    });
                }
            }
        }
    }

    Ok((groups, result))
}

fn compact_rule_display(rule: &Value) -> String {
    serde_json::to_string(rule).unwrap_or_default()
}

fn is_sing_box_group_type(kind: &str) -> bool {
    matches!(
        kind.to_ascii_lowercase().as_str(),
        "selector" | "select" | "urltest" | "loadbalance" | "roundrobin" | "fallback" | "score"
    )
}
