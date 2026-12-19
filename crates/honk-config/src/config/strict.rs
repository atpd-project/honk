//! Strict native `sing-box` schema checks behind `honk-box check`.
//!
//! The lenient loader keeps accepting legacy honk spellings so existing
//! deployments still start; the strict path fails closed on legacy dae
//! sections and on keys outside the modelled `sing-box` schema, including
//! nested keys in blocks whose serde types tolerate unknown fields.

use serde_json::Value;

use super::{Config, config_validation_error};
use crate::diagnostic::{DetailedDiagnostic, DiagnosticSources, SettingPath};
use crate::error::{DetailedConfigError, ErrorCategory};

const TOP_LEVEL: &[&str] = &[
    "$schema",
    "log",
    "dns",
    "ntp",
    "certificate",
    "certificate_providers",
    "http_clients",
    "network_namespaces",
    "endpoints",
    "inbounds",
    "outbounds",
    "providers",
    "route",
    "services",
    "experimental",
];

const LEGACY_SECTIONS: &[(&str, &str)] = &[
    (
        "global",
        "top-level 'global' is legacy dae format; move eBPF settings into inbounds[type=\"ebpf\"] and runtime settings into experimental.runtime",
    ),
    (
        "subscriptions",
        "top-level 'subscriptions' is legacy dae format; use 'providers'",
    ),
    (
        "assets",
        "top-level 'assets' is removed; use 'route.rule_set' (.srs) instead",
    ),
    (
        "include",
        "top-level 'include' is not sing-box; pass fragments with -c or -C instead",
    ),
];

const LOG: &[&str] = &[
    "disabled",
    "level",
    "output",
    "timestamp",
    "syslog_addr",
    "syslog_dns_enabled",
    "syslog_cee_enabled",
    "syslog_hostname",
    "syslog_app_name",
];

const DNS: &[&str] = &[
    "servers",
    "rules",
    "final",
    "reverse_mapping",
    "strategy",
    "timeout",
    "disable_cache",
    "disable_expire",
    "independent_cache",
    "cache_capacity",
    "client_subnet",
    // honk extensions
    "bind",
    "use_host",
    "hosts",
    "response",
    "cache",
    "fixed_domain_ttl",
];

const ROUTE: &[&str] = &[
    "rules",
    "rule_set",
    "final",
    "find_process",
    "auto_detect_interface",
    "override_android_vpn",
    "default_interface",
    "default_mark",
    "default_domain_resolver",
    "default_network_strategy",
    "default_network_type",
    "default_fallback_network_type",
    "default_fallback_delay",
    "default_http_client",
    "default_domain_match_strategy",
    // honk extension
    "default_must",
];

const PROVIDER: &[&str] = &[
    "type",
    "tag",
    "url",
    "user_agent",
    "update_interval",
    "download_detour",
    // honk extensions (persisted subscription state)
    "id",
    "name",
    "sub_type",
    "headers",
    "enabled",
    "cache",
    "last_updated",
    "node_count",
    "created_at",
];

const HTTP_CLIENT: &[&str] = &[
    "tag",
    "detour",
    // honk extensions
    "disable_http3",
    "timeout_ms",
    "idle_timeout_ms",
];

const GROUP: &[&str] = &[
    "id",
    "tag",
    "icon",
    "type",
    "strategy",
    "nodes",
    "outbounds",
    "filter",
    "exclude_filter",
    "providers",
    "groups",
    "default",
    "final",
    "exit",
    "url",
    "interval",
    "tolerance",
    "idle_timeout",
    "interrupt_exist_connections",
    "created_at",
];

/// Every key the strict schema rejects, as `block.key` or `block[n].key`
/// paths (one-based). Legacy dae sections are reported by their top-level
/// name. Keys starting with `_` are comments and always allowed.
pub fn unknown_sing_box_keys(root: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let Some(map) = root.as_object() else {
        return out;
    };
    for (key, value) in map {
        if key.starts_with('_') {
            continue;
        }
        match key.as_str() {
            "log" => object_keys(&mut out, "log", value, LOG),
            "dns" => object_keys(&mut out, "dns", value, DNS),
            "route" => object_keys(&mut out, "route", value, ROUTE),
            "providers" => array_keys(&mut out, "providers", value, PROVIDER),
            "http_clients" => array_keys(&mut out, "http_clients", value, HTTP_CLIENT),
            "outbounds" => group_keys(&mut out, value),
            other if !TOP_LEVEL.contains(&other) => out.push(other.to_owned()),
            _ => {}
        }
    }
    out
}

fn object_keys(out: &mut Vec<String>, path: &str, value: &Value, allowed: &[&str]) {
    if let Some(map) = value.as_object() {
        out.extend(
            map.keys()
                .filter(|key| !key.starts_with('_') && !allowed.contains(&key.as_str()))
                .map(|key| format!("{path}.{key}")),
        );
    }
}

fn group_keys(out: &mut Vec<String>, value: &Value) {
    if let Some(items) = value.as_array() {
        for (index, item) in items.iter().enumerate() {
            let is_group = item
                .get("type")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .is_some_and(|kind| super::seed::is_group_type(&kind));
            if is_group {
                object_keys(out, &format!("outbounds[{}]", index + 1), item, GROUP);
            }
        }
    }
}

fn array_keys(out: &mut Vec<String>, path: &str, value: &Value, allowed: &[&str]) {
    if let Some(items) = value.as_array() {
        for (index, item) in items.iter().enumerate() {
            object_keys(out, &format!("{path}[{}]", index + 1), item, allowed);
        }
    }
}

/// Static block name for a key path, so diagnostics never echo operator input.
fn block_of(path: &str) -> &'static str {
    TOP_LEVEL
        .iter()
        .copied()
        .find(|block| {
            path.strip_prefix(block)
                .is_some_and(|rest| rest.starts_with(['.', '[']))
        })
        .unwrap_or("config")
}

impl Config {
    /// Strict native `sing-box` JSON/JSONC parser and validator.
    pub fn check_sing_box_strict(raw: &str) -> Result<Self, DetailedConfigError> {
        Self::check_sing_box_strict_with_diagnostics(raw, &mut Vec::new())
    }

    /// [`Config::check_sing_box_strict`] keeping non-terminal parse diagnostics.
    ///
    /// Rejects legacy dae sections and unknown keys fail-closed, then parses
    /// once and runs full semantic validation.
    pub fn check_sing_box_strict_with_diagnostics(
        raw: &str,
        diagnostics: &mut Vec<DetailedDiagnostic>,
    ) -> Result<Self, DetailedConfigError> {
        let stripped = crate::jsonc::strip_jsonc(raw);
        let source = DiagnosticSources::new(None).root();
        let value: Value = serde_json::from_str(&stripped).map_err(|_| {
            DetailedConfigError::new(
                ErrorCategory::Parse,
                "invalid-json",
                source.clone(),
                SettingPath::new("config"),
                "configuration is not valid JSON/JSONC",
            )
        })?;
        if let Some(map) = value.as_object() {
            for &(key, message) in LEGACY_SECTIONS {
                if map.contains_key(key) {
                    return Err(config_validation_error(
                        &source,
                        SettingPath::new(key),
                        "removed-dae-section",
                        message,
                    ));
                }
            }
        }
        if let Some(first) = unknown_sing_box_keys(&value).first() {
            return Err(config_validation_error(
                &source,
                SettingPath::new(block_of(first)),
                "unknown-config-field",
                "unknown configuration field; `honk-box check` lists the exact key",
            ));
        }
        drop(value);
        let mut config = super::parse_json_str_detailed(&stripped, diagnostics, source.clone())?;
        config.derive_physical_node_ids(&source)?;
        config.validate_detailed()?;
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_nested_and_top_level_unknown_keys_with_paths() {
        let value = serde_json::json!({
            "_comment": "ok",
            "log": {"levl": "info", "_x": 1},
            "dns": {"disabel_cache": true, "servers": []},
            "route": {"auto_detect_interfce": true},
            "providers": [{"tag": "a", "url": "u"}, {"tag": "b", "bogus": 1}],
            "http_clients": [{"tag": "h", "detour": "direct", "nope": 1}],
            "outbounds": [
                {"type": "selector", "tag": "g1", "filters": ["hk"], "_note": "ok"},
                {"type": "direct", "tag": "direct", "extra": true}
            ],
            "mystery": {}
        });
        let mut keys = unknown_sing_box_keys(&value);
        keys.sort();
        assert_eq!(
            keys,
            [
                "dns.disabel_cache",
                "http_clients[1].nope",
                "log.levl",
                "mystery",
                "outbounds[1].filters",
                "providers[2].bogus",
                "route.auto_detect_interfce",
            ]
        );
        assert_eq!(block_of("log.levl"), "log");
        assert_eq!(block_of("outbounds[1].filters"), "outbounds");
        assert_eq!(block_of("providers[2].bogus"), "providers");
        assert_eq!(block_of("mystery"), "config");
    }

    #[test]
    fn strict_check_rejects_nested_typos_and_legacy_sections() {
        for raw in [
            r#"{"log":{"levl":"info"}}"#,
            r#"{"dns":{"disabel_cache":true}}"#,
            r#"{"route":{"auto_detect_interfce":true}}"#,
            r#"{"outbounds":[{"type":"selector","tag":"g1","filters":["hk"]}]}"#,
            r#"{"include":["a.json"]}"#,
            r#"{"assets":{}}"#,
        ] {
            assert!(Config::check_sing_box_strict(raw).is_err(), "{raw}");
        }
        assert!(Config::check_sing_box_strict(r#"{"log":{"level":"info"}}"#).is_ok());
        assert!(
            Config::check_sing_box_strict(
                r#"{"outbounds":[{"type":"selector","tag":"g1","filter":"hk","_note":"ok"}]}"#
            )
            .is_ok()
        );
    }
}
