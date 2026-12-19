use anyhow::{Result, bail};
use serde_json::{Map, Value, json};

use crate::client::{HonkApiClient, encode_path_segment};
use crate::config::McpConfig;
use honk_adapter::redact_sensitive_lines;

#[derive(Clone, Copy)]
pub struct ToolSpec {
    pub name: &'static str,
    pub description: &'static str,
    pub mutating: bool,
    pub schema: fn() -> Value,
}

fn with_device(mut properties: Map<String, Value>, required: &[&str]) -> Value {
    properties.insert(
        "device".into(),
        json!({
            "type": "string",
            "description": "Optional device profile name from config.toml (uses default device when omitted)."
        }),
    );
    let mut obj = Map::new();
    obj.insert("type".into(), json!("object"));
    obj.insert("properties".into(), Value::Object(properties));
    if !required.is_empty() {
        obj.insert("required".into(), json!(required));
    }
    Value::Object(obj)
}

fn empty_device_schema() -> Value {
    with_device(Map::new(), &[])
}

pub const TOOLS: &[ToolSpec] = &[
    ToolSpec {
        name: "list_devices",
        description: "List configured honk/Hurge devices (names and URLs; secrets are never returned).",
        mutating: false,
        schema: || json!({ "type": "object", "properties": {} }),
    },
    ToolSpec {
        name: "get_status",
        description: "Get live honk runtime status: version, uptime, active mode, memory, traffic, and health.",
        mutating: false,
        schema: empty_device_schema,
    },
    ToolSpec {
        name: "get_datapath_diagnostics",
        description: "Inspect eBPF datapath health, hooks, interfaces, counters, and kernel diagnostics.",
        mutating: false,
        schema: || {
            let mut props = Map::new();
            props.insert(
                "detail".into(),
                json!({
                    "type": "string",
                    "enum": ["summary", "deep"],
                    "default": "summary",
                    "description": "Diagnostic detail level: 'summary' or 'deep'."
                }),
            );
            with_device(props, &[])
        },
    },
    ToolSpec {
        name: "get_tailscale_status",
        description: "Inspect embedded Tailscale instances, self IPs, DERP region, peers, and exit node status.",
        mutating: false,
        schema: empty_device_schema,
    },
    ToolSpec {
        name: "list_groups",
        description: "List all outbound proxy groups, their policy types, selected nodes, and member counts.",
        mutating: false,
        schema: empty_device_schema,
    },
    ToolSpec {
        name: "get_group",
        description: "Get detailed members, active selection, and health/delay status of a specific proxy group.",
        mutating: false,
        schema: || {
            let mut props = Map::new();
            props.insert(
                "group_id".into(),
                json!({ "type": "string", "description": "Proxy group identifier or name." }),
            );
            with_device(props, &["group_id"])
        },
    },
    ToolSpec {
        name: "list_connections",
        description: "List active tracked connections with host, destination, UID/process, rule, and proxy chain.",
        mutating: false,
        schema: || {
            let mut props = Map::new();
            props.insert(
                "limit".into(),
                json!({ "type": "integer", "minimum": 1, "maximum": 500, "description": "Optional max entries to return." }),
            );
            props.insert(
                "filter".into(),
                json!({ "type": "string", "description": "Optional case-insensitive substring filter on host, process, rule, or chain." }),
            );
            with_device(props, &[])
        },
    },
    ToolSpec {
        name: "get_dns_logs",
        description: "Read recent DNS query logs from honk.",
        mutating: false,
        schema: || {
            let mut props = Map::new();
            props.insert(
                "limit".into(),
                json!({ "type": "integer", "minimum": 1, "maximum": 500 }),
            );
            with_device(props, &[])
        },
    },
    ToolSpec {
        name: "trace_route",
        description: "Dry-run honk's routing engine for a given domain/IP, port, protocol, and optional process name.",
        mutating: false,
        schema: || {
            let mut props = Map::new();
            props.insert("domain".into(), json!({ "type": "string" }));
            props.insert("dst_ip".into(), json!({ "type": "string" }));
            props.insert(
                "dst_port".into(),
                json!({ "type": "integer", "minimum": 1, "maximum": 65535, "default": 443 }),
            );
            props.insert(
                "network".into(),
                json!({ "type": "string", "enum": ["tcp", "udp"], "default": "tcp" }),
            );
            props.insert(
                "pname".into(),
                json!({ "type": "string", "description": "Optional process name." }),
            );
            props.insert(
                "resolve".into(),
                json!({ "type": "string", "enum": ["none", "live"], "default": "none" }),
            );
            with_device(props, &[])
        },
    },
    ToolSpec {
        name: "get_logs",
        description: "Fetch recent honk core logs (optional limit).",
        mutating: false,
        schema: || {
            let mut props = Map::new();
            props.insert(
                "limit".into(),
                json!({ "type": "integer", "minimum": 1, "maximum": 500 }),
            );
            with_device(props, &[])
        },
    },
    ToolSpec {
        name: "get_config",
        description: "Read active config metadata and optionally redacted config source text (auth_keys, secrets, and subscription tokens are always redacted).",
        mutating: false,
        schema: || {
            let mut props = Map::new();
            props.insert(
                "include_source".into(),
                json!({ "type": "boolean", "default": false, "description": "Also fetch and redact the main config source content." }),
            );
            with_device(props, &[])
        },
    },
    ToolSpec {
        name: "validate_config",
        description: "Dry-run validate a JSON configuration string against the target honk core without applying it.",
        mutating: false,
        schema: || {
            let mut props = Map::new();
            props.insert(
                "content".into(),
                json!({ "type": "string", "description": "Full JSON configuration text to validate." }),
            );
            with_device(props, &["content"])
        },
    },
    // --- Mutating tools (disabled in --read-only mode) ---
    ToolSpec {
        name: "set_mode",
        description: "Switch honk runtime routing mode (e.g. 'Rule', 'Global', 'Direct', or a custom mode) without restarting.",
        mutating: true,
        schema: || {
            let mut props = Map::new();
            props.insert(
                "mode".into(),
                json!({ "type": "string", "description": "Target mode name: Rule, Global, Direct, or a configured custom mode." }),
            );
            with_device(props, &["mode"])
        },
    },
    ToolSpec {
        name: "select_group_node",
        description: "Select a member node inside a selector proxy group.",
        mutating: true,
        schema: || {
            let mut props = Map::new();
            props.insert("group_id".into(), json!({ "type": "string" }));
            props.insert("member_id".into(), json!({ "type": "string" }));
            props.insert(
                "network".into(),
                json!({ "type": "string", "enum": ["all", "tcp", "udp"], "default": "all" }),
            );
            with_device(props, &["group_id", "member_id"])
        },
    },
    ToolSpec {
        name: "probe_delay",
        description: "Start a latency/connectivity probe for a node or proxy group.",
        mutating: true,
        schema: || {
            let mut props = Map::new();
            props.insert(
                "target_type".into(),
                json!({ "type": "string", "enum": ["group", "node"], "default": "group" }),
            );
            props.insert("target_id".into(), json!({ "type": "string" }));
            props.insert(
                "kind".into(),
                json!({ "type": "string", "enum": ["http", "tcp_connect", "dns"], "default": "http" }),
            );
            with_device(props, &["target_id"])
        },
    },
    ToolSpec {
        name: "set_tailscale_exit_node",
        description: "Set or clear the Tailscale exit node for a named Tailscale instance (pass null or empty string to clear).",
        mutating: true,
        schema: || {
            let mut props = Map::new();
            props.insert(
                "name".into(),
                json!({ "type": "string", "description": "Tailscale instance name." }),
            );
            props.insert(
                "exit_node".into(),
                json!({ "type": ["string", "null"], "description": "Exit node IP/hostname, or null to disable." }),
            );
            with_device(props, &["name"])
        },
    },
    ToolSpec {
        name: "flush_dns_cache",
        description: "Flush honk's DNS cache.",
        mutating: true,
        schema: empty_device_schema,
    },
    ToolSpec {
        name: "close_connection",
        description: "Terminate a specific active connection by its connection ID.",
        mutating: true,
        schema: || {
            let mut props = Map::new();
            props.insert("connection_id".into(), json!({ "type": "string" }));
            with_device(props, &["connection_id"])
        },
    },
    ToolSpec {
        name: "close_all_connections",
        description: "Terminate all active tracked connections.",
        mutating: true,
        schema: empty_device_schema,
    },
    ToolSpec {
        name: "reload_config",
        description: "Trigger a hot reload of honk's active configuration.",
        mutating: true,
        schema: empty_device_schema,
    },
];

pub fn list_tools_json(read_only: bool) -> Vec<Value> {
    TOOLS
        .iter()
        .filter(|spec| !read_only || !spec.mutating)
        .map(|spec| {
            json!({
                "name": spec.name,
                "description": spec.description,
                "inputSchema": (spec.schema)(),
            })
        })
        .collect()
}

pub async fn dispatch_tool(config: &McpConfig, name: &str, args: &Value) -> Result<Value> {
    let Some(spec) = TOOLS.iter().find(|t| t.name == name) else {
        bail!("unknown tool '{name}'");
    };
    if config.read_only && spec.mutating {
        bail!("tool '{name}' is disabled because honk-mcp is running in --read-only mode");
    }

    if name == "list_devices" {
        let devices: Vec<Value> = config
            .devices
            .iter()
            .map(|(dev_name, profile)| {
                json!({
                    "name": dev_name,
                    "url": profile.url,
                    "default": config.default_device.as_deref() == Some(dev_name.as_str()),
                    "has_secret": profile.bearer_secret().is_some(),
                })
            })
            .collect();
        return Ok(json!({
            "read_only": config.read_only,
            "default_device": config.default_device,
            "devices": devices,
        }));
    }

    let device_arg = args.get("device").and_then(Value::as_str);
    let (_device_name, profile) = config.resolve(device_arg)?;
    let client = HonkApiClient::from_profile(profile)?;

    match name {
        "get_status" => client.get_json("/api/v1/runtime").await,
        "get_datapath_diagnostics" => {
            let detail = match args.get("detail").and_then(Value::as_str) {
                Some("deep") => "deep",
                _ => "summary",
            };
            client
                .get_json(&format!(
                    "/api/v1/x-honk/datapath/diagnostics?detail={detail}"
                ))
                .await
        }
        "get_tailscale_status" => client.get_json("/api/v1/x-honk/tailscale").await,
        "list_groups" => client.get_json("/api/v1/groups").await,
        "get_group" => {
            let group_id = required_str(args, "group_id")?;
            client
                .get_json(&format!("/api/v1/groups/{}", encode_path_segment(group_id)))
                .await
        }
        "list_connections" => {
            let mut data = client.get_json("/api/v1/connections").await?;
            let filter = args
                .get("filter")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .map(|n| n.clamp(1, 500) as usize);

            if let Some(items) = data.get_mut("items").and_then(Value::as_array_mut) {
                if let Some(needle) = &filter {
                    items.retain(|item| item.to_string().to_ascii_lowercase().contains(needle));
                }
                if let Some(max) = limit {
                    items.truncate(max);
                }
            }
            Ok(data)
        }
        "get_dns_logs" => {
            let mut path = "/api/v1/dns/log".to_owned();
            if let Some(limit) = args.get("limit").and_then(Value::as_u64) {
                path.push_str(&format!("?limit={}", limit.clamp(1, 500)));
            }
            client.get_json(&path).await
        }
        "trace_route" => {
            let network = args.get("network").and_then(Value::as_str).unwrap_or("tcp");
            let dst_port = args.get("dst_port").and_then(Value::as_u64).unwrap_or(443);
            let resolve = args
                .get("resolve")
                .and_then(Value::as_str)
                .unwrap_or("none");
            let mut input = Map::new();
            input.insert("network".into(), json!(network));
            input.insert("dst_port".into(), json!(dst_port));
            if let Some(domain) = args
                .get("domain")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                input.insert("domain".into(), json!(domain));
            }
            if let Some(dst_ip) = args
                .get("dst_ip")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                input.insert("dst_ip".into(), json!(dst_ip));
            }
            if let Some(pname) = args
                .get("pname")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                input.insert("pname".into(), json!(pname));
            }
            let body = json!({
                "input": Value::Object(input),
                "resolve": resolve,
            });
            client.post_json("/api/v1/routing/trace", Some(&body)).await
        }
        "get_logs" => {
            let mut path = "/api/v1/logs".to_owned();
            if let Some(limit) = args.get("limit").and_then(Value::as_u64) {
                path.push_str(&format!("?limit={}", limit.clamp(1, 500)));
            }
            client.get_json(&path).await
        }
        "get_config" => {
            let mut meta = client.get_json("/api/v1/config").await?;
            let include_source = args
                .get("include_source")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if include_source
                && let Some(source_id) = meta
                    .get("sources")
                    .and_then(Value::as_array)
                    .and_then(|arr| arr.first())
                    .and_then(|s| s.get("id"))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                && let Ok(mut src) = client
                    .get_json(&format!(
                        "/api/v1/config/sources/{}",
                        encode_path_segment(&source_id)
                    ))
                    .await
            {
                if let Some(content) = src.get("content").and_then(Value::as_str) {
                    src["content"] = Value::String(redact_sensitive_lines(content));
                }
                if let Some(obj) = meta.as_object_mut() {
                    obj.insert("primary_source".into(), src);
                }
            }
            Ok(meta)
        }
        "validate_config" => {
            let content = required_str(args, "content")?;
            let body = json!({
                "sources": [{ "content": content }],
                "mode": "full",
            });
            client
                .post_json("/api/v1/config/validate", Some(&body))
                .await
        }
        "set_mode" => {
            let mode = required_str(args, "mode")?;
            client
                .put_json("/api/v1/x-honk/runtime/mode", &json!({ "mode": mode }))
                .await
        }
        "select_group_node" => {
            let group_id = required_str(args, "group_id")?;
            let member_id = required_str(args, "member_id")?;
            let network = args.get("network").and_then(Value::as_str).unwrap_or("all");
            client
                .put_json(
                    &format!("/api/v1/groups/{}/selection", encode_path_segment(group_id)),
                    &json!({ "member_id": member_id, "network": network }),
                )
                .await
        }
        "probe_delay" => {
            let target_type = args
                .get("target_type")
                .and_then(Value::as_str)
                .unwrap_or("group");
            let target_id = required_str(args, "target_id")?;
            let kind = args.get("kind").and_then(Value::as_str).unwrap_or("http");
            let target = if target_type == "node" {
                json!({ "type": "node", "node_id": target_id })
            } else {
                json!({ "type": "group", "group_id": target_id })
            };
            let body = json!({
                "target": target,
                "kind": kind,
                "transport": ["tcp"],
                "ip_version": "any",
                "warmth": "cold",
            });
            client.post_json("/api/v1/probes", Some(&body)).await
        }
        "set_tailscale_exit_node" => {
            let ts_name = required_str(args, "name")?;
            let exit_node = args
                .get("exit_node")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            client
                .put_json(
                    &format!(
                        "/api/v1/x-honk/tailscale/{}/exit-node",
                        encode_path_segment(ts_name)
                    ),
                    &json!({ "exit_node": exit_node }),
                )
                .await
        }
        "flush_dns_cache" => client.post_json("/api/v1/dns/cache/flush", None).await,
        "close_connection" => {
            let conn_id = required_str(args, "connection_id")?;
            client
                .delete_json(&format!(
                    "/api/v1/connections/{}",
                    encode_path_segment(conn_id)
                ))
                .await
        }
        "close_all_connections" => client.delete_json("/api/v1/connections").await,
        "reload_config" => client.post_json("/api/v1/operations/reload", None).await,
        _ => bail!("unhandled tool '{name}'"),
    }
}

fn required_str<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("missing required string parameter '{key}'"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_hides_mutating_tools() {
        let all = list_tools_json(false);
        let ro = list_tools_json(true);
        assert!(all.len() > ro.len());
        assert!(ro.iter().all(|t| t["name"] != "set_mode"));
        assert!(ro.iter().any(|t| t["name"] == "get_status"));
        assert!(
            all.iter()
                .all(|t| !t["name"].as_str().unwrap().contains("reauth"))
        );
    }

    #[tokio::test]
    async fn read_only_blocks_mutating_dispatch() {
        let cfg =
            McpConfig::load(None, Some("http://127.0.0.1:9080".into()), None, None, true).unwrap();
        let err = dispatch_tool(&cfg, "set_mode", &json!({ "mode": "Direct" }))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("--read-only"));
    }

    #[tokio::test]
    async fn list_devices_does_not_leak_secret() {
        let cfg = McpConfig::load(
            None,
            Some("http://100.64.0.10:9080".into()),
            Some("my-secret".into()),
            Some("y700".into()),
            false,
        )
        .unwrap();
        let out = dispatch_tool(&cfg, "list_devices", &json!({}))
            .await
            .unwrap();
        let text = out.to_string();
        assert!(!text.contains("my-secret"));
        assert!(text.contains("y700"));
        assert!(text.contains("100.64.0.10:9080"));
    }

    #[test]
    fn read_only_flags_match_shared_allowlist() {
        for spec in TOOLS {
            if spec.name == "list_devices" {
                assert!(!spec.mutating);
                continue;
            }
            assert_eq!(
                !spec.mutating,
                honk_adapter::is_read_only_mcp_tool(spec.name),
                "tool '{}' mutating flag drifted from honk_adapter::is_read_only_mcp_tool",
                spec.name
            );
        }
    }
}
