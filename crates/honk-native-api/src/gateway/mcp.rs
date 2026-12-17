//! Built-in MCP Streamable HTTP endpoint (`POST /mcp`) for `honk-core`.
//!
//! Reuses the in-process Native API handlers without extra network hops,
//! external binaries, or duplicated business logic.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use axum::Json;
use axum::body::Body;
use axum::extract::{Extension, Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, post};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use serde_json::{Map, Value, json};
use tower::ServiceExt as _;

use super::types::RequestId;
use super::{NativeState, Peer, body, handlers};

const DEFAULT_PROTOCOL_VERSION: &str = "2025-03-26";

const PATH_SEGMENT_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'`')
    .add(b'{')
    .add(b'}');

fn encode_segment(segment: &str) -> String {
    utf8_percent_encode(segment, PATH_SEGMENT_ENCODE_SET).to_string()
}

pub(super) fn route() -> MethodRouter<Arc<NativeState>> {
    post(handle_post)
        .delete(|| async { StatusCode::OK })
        .options(
            |Extension(id): Extension<RequestId>, request: Request| async move {
                super::security::preflight(&request, &["POST", "DELETE"], &id.0)
                    .unwrap_or_else(IntoResponse::into_response)
            },
        )
        .fallback(|| async {
            let mut resp = StatusCode::METHOD_NOT_ALLOWED.into_response();
            resp.headers_mut().insert(
                header::ALLOW,
                HeaderValue::from_static("POST, DELETE, OPTIONS"),
            );
            resp
        })
}

async fn handle_post(
    State(state): State<Arc<NativeState>>,
    Extension(id): Extension<RequestId>,
    request: Request,
) -> Response {
    let raw = body::buffered(request.into_body()).await;
    let payload: Value = match serde_json::from_slice(&raw) {
        Ok(v) => v,
        Err(err) => {
            return (
                StatusCode::OK,
                Json(json_rpc_error(
                    Value::Null,
                    -32700,
                    &format!("parse error: {err}"),
                )),
            )
                .into_response();
        }
    };

    const MAX_BATCH_SIZE: usize = 16;
    if let Some(batch) = payload.as_array() {
        if batch.len() > MAX_BATCH_SIZE {
            return (
                StatusCode::OK,
                Json(json_rpc_error(
                    Value::Null,
                    -32600,
                    "batch size exceeds maximum of 16 requests",
                )),
            )
                .into_response();
        }
        let mut replies = Vec::with_capacity(batch.len());
        for item in batch {
            if let Some(reply) = handle_rpc(&state, &id, item).await {
                replies.push(reply);
            }
        }
        return if replies.is_empty() {
            StatusCode::ACCEPTED.into_response()
        } else {
            (StatusCode::OK, Json(Value::Array(replies))).into_response()
        };
    }

    match handle_rpc(&state, &id, &payload).await {
        Some(reply) => (StatusCode::OK, Json(reply)).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

async fn handle_rpc(state: &Arc<NativeState>, req_id: &RequestId, req: &Value) -> Option<Value> {
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");

    if id.is_none() || method == "notifications/initialized" || method.starts_with("notifications/")
    {
        return None;
    }
    let id = id.unwrap_or(Value::Null);

    let reply = match method {
        "initialize" => {
            let version = req
                .get("params")
                .and_then(|p| p.get("protocolVersion"))
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_PROTOCOL_VERSION);
            json_rpc_result(
                id,
                json!({
                    "protocolVersion": version,
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "honk",
                        "version": honk_core::VERSION,
                    }
                }),
            )
        }
        "ping" => json_rpc_result(id, json!({})),
        "tools/list" => {
            let read_only = state.mcp.as_ref().is_some_and(|m| m.read_only);
            let tools = if read_only {
                list_tools_json()
                    .into_iter()
                    .filter(|t| {
                        t.get("name")
                            .and_then(Value::as_str)
                            .is_some_and(is_read_only_tool)
                    })
                    .collect()
            } else {
                list_tools_json()
            };
            json_rpc_result(id, json!({ "tools": tools }))
        }
        "tools/call" => {
            let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
            let tool_name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let arguments = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let read_only = state.mcp.as_ref().is_some_and(|m| m.read_only);
            let outcome = if read_only && !is_read_only_tool(tool_name) {
                Err(format!(
                    "tool '{tool_name}' is disabled because services[type=mcp].read_only is true"
                ))
            } else {
                dispatch_tool(state, req_id, tool_name, &arguments).await
            };
            match outcome {
                Ok(result) => {
                    let text = serde_json::to_string_pretty(&result)
                        .unwrap_or_else(|_| result.to_string());
                    json_rpc_result(
                        id,
                        json!({
                            "content": [{ "type": "text", "text": text }],
                            "isError": false,
                        }),
                    )
                }
                Err(msg) => json_rpc_result(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": msg }],
                        "isError": true,
                    }),
                ),
            }
        }
        other => json_rpc_error(id, -32601, &format!("method not found: {other}")),
    };

    Some(reply)
}

/// Fail-closed allowlist of read-only diagnostic MCP tools permitted when
/// `services[type="mcp"].read_only` is true.
fn is_read_only_tool(name: &str) -> bool {
    matches!(
        name,
        "get_status"
            | "get_datapath_diagnostics"
            | "get_tailscale_status"
            | "list_groups"
            | "get_group"
            | "list_connections"
            | "get_dns_logs"
            | "trace_route"
            | "get_logs"
            | "get_config"
            | "validate_config"
            | "list_config_revisions"
            | "list_providers"
            | "list_nodes"
            | "get_node"
            | "list_rules"
            | "list_dns_rules"
            | "query_dns"
            | "list_dns_cache"
            | "list_flows"
            | "get_flow"
            | "get_memory"
            | "get_outbounds"
            | "get_runtime_settings"
            | "get_operation"
    )
}

fn json_rpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn json_rpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
}

struct ToolSpec {
    name: &'static str,
    description: &'static str,
    schema: fn() -> Value,
}

fn empty_schema() -> Value {
    json!({ "type": "object", "properties": {} })
}

const TOOLS: &[ToolSpec] = &[
    ToolSpec {
        name: "get_status",
        description: "Get live honk runtime status: version, uptime, active mode, memory, traffic, and health.",
        schema: empty_schema,
    },
    ToolSpec {
        name: "get_datapath_diagnostics",
        description: "Inspect eBPF datapath health, hooks, interfaces, counters, and kernel diagnostics.",
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "detail": { "type": "string", "enum": ["summary", "deep"], "default": "summary" }
                }
            })
        },
    },
    ToolSpec {
        name: "get_tailscale_status",
        description: "Inspect embedded Tailscale instances, self IPs, DERP region, peers, and exit node status.",
        schema: empty_schema,
    },
    ToolSpec {
        name: "list_groups",
        description: "List all outbound proxy groups, policy types, selected nodes, and member counts.",
        schema: empty_schema,
    },
    ToolSpec {
        name: "get_group",
        description: "Get detailed members, active selection, and delay status of a specific proxy group.",
        schema: || {
            json!({
                "type": "object",
                "properties": { "group_id": { "type": "string" } },
                "required": ["group_id"]
            })
        },
    },
    ToolSpec {
        name: "list_connections",
        description: "List active tracked connections with host, destination, UID/process, rule, and proxy chain.",
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500 },
                    "filter": { "type": "string" }
                }
            })
        },
    },
    ToolSpec {
        name: "get_dns_logs",
        description: "Read recent DNS query logs from honk.",
        schema: || {
            json!({
                "type": "object",
                "properties": { "limit": { "type": "integer", "minimum": 1, "maximum": 500 } }
            })
        },
    },
    ToolSpec {
        name: "trace_route",
        description: "Dry-run honk's routing engine for a given domain/IP, port, protocol, and optional process name.",
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "domain": { "type": "string" },
                    "dst_ip": { "type": "string" },
                    "dst_port": { "type": "integer", "minimum": 1, "maximum": 65535, "default": 443 },
                    "network": { "type": "string", "enum": ["tcp", "udp"], "default": "tcp" },
                    "pname": { "type": "string" },
                    "resolve": { "type": "string", "enum": ["none", "live"], "default": "none" }
                }
            })
        },
    },
    ToolSpec {
        name: "get_logs",
        description: "Fetch recent honk core logs (newest last) from the in-memory ring buffer.",
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500 },
                    "level": { "type": "string", "enum": ["error", "warn", "info", "debug", "trace"] }
                }
            })
        },
    },
    ToolSpec {
        name: "get_config",
        description: "Read active config metadata and optionally redacted config source text (auth_keys, secrets, and subscription tokens are always redacted).",
        schema: || {
            json!({
                "type": "object",
                "properties": { "include_source": { "type": "boolean", "default": false } }
            })
        },
    },
    ToolSpec {
        name: "validate_config",
        description: "Dry-run validate a JSON configuration string without applying it.",
        schema: || {
            json!({
                "type": "object",
                "properties": { "content": { "type": "string" } },
                "required": ["content"]
            })
        },
    },
    ToolSpec {
        name: "set_mode",
        description: "Switch honk runtime routing mode (Rule, Global, Direct, or custom) without restarting.",
        schema: || {
            json!({
                "type": "object",
                "properties": { "mode": { "type": "string" } },
                "required": ["mode"]
            })
        },
    },
    ToolSpec {
        name: "select_group_node",
        description: "Select a member node inside a selector proxy group.",
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "group_id": { "type": "string" },
                    "member_id": { "type": "string" },
                    "network": { "type": "string", "enum": ["all", "tcp", "udp"], "default": "all" }
                },
                "required": ["group_id", "member_id"]
            })
        },
    },
    ToolSpec {
        name: "probe_delay",
        description: "Start a latency/connectivity probe for a node or proxy group.",
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "target_type": { "type": "string", "enum": ["group", "node"], "default": "group" },
                    "target_id": { "type": "string" },
                    "kind": { "type": "string", "enum": ["http", "tcp_connect", "dns"], "default": "http" }
                },
                "required": ["target_id"]
            })
        },
    },
    ToolSpec {
        name: "set_tailscale_exit_node",
        description: "Set or clear the Tailscale exit node for a named Tailscale instance (pass null or empty string to clear).",
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "name": { "type": "string" },
                    "exit_node": { "type": ["string", "null"] }
                },
                "required": ["name"]
            })
        },
    },
    ToolSpec {
        name: "flush_dns_cache",
        description: "Flush honk's DNS cache.",
        schema: empty_schema,
    },
    ToolSpec {
        name: "close_connection",
        description: "Terminate a specific active connection by its connection ID.",
        schema: || {
            json!({
                "type": "object",
                "properties": { "connection_id": { "type": "string" } },
                "required": ["connection_id"]
            })
        },
    },
    ToolSpec {
        name: "close_all_connections",
        description: "Terminate all active tracked connections.",
        schema: empty_schema,
    },
    ToolSpec {
        name: "reload_config",
        description: "Trigger a hot reload of honk's active configuration.",
        schema: empty_schema,
    },
    ToolSpec {
        name: "update_geodata",
        description: "Trigger a geodata (geosite/geoip) update check in honk.",
        schema: empty_schema,
    },
    ToolSpec {
        name: "update_config_source",
        description: "Validate and atomically replace a config source file (defaults to the primary config.json). Automatically supplies If-Match from the current revision if omitted.",
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "content": { "type": "string" },
                    "source_id": { "type": "string" },
                    "if_match": { "type": "string" }
                },
                "required": ["content"]
            })
        },
    },
    ToolSpec {
        name: "patch_config_source",
        description: "Search-and-replace a text snippet directly inside the live config source (defaults to primary config.json) without touching redacted secrets, then validate and atomically save.",
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "target": { "type": "string" },
                    "replacement": { "type": "string" },
                    "source_id": { "type": "string" },
                    "replace_all": { "type": "boolean", "default": false }
                },
                "required": ["target", "replacement"]
            })
        },
    },
    ToolSpec {
        name: "list_config_revisions",
        description: "List stored configuration revisions available for rollback.",
        schema: empty_schema,
    },
    ToolSpec {
        name: "activate_config_revision",
        description: "Roll back / activate a previously stored configuration revision by revision number.",
        schema: || {
            json!({
                "type": "object",
                "properties": { "number": { "type": "integer", "minimum": 1 } },
                "required": ["number"]
            })
        },
    },
    ToolSpec {
        name: "patch_group_config",
        description: "Patch runtime/source settings of a single proxy group (e.g. policy, check_url, interrupt_connections, tolerance).",
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "group_id": { "type": "string" },
                    "patch": { "type": "object" }
                },
                "required": ["group_id", "patch"]
            })
        },
    },
    ToolSpec {
        name: "list_providers",
        description: "List all subscription/inline providers with traffic usage, expiry, and node counts.",
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "maximum": 1000 }
                }
            })
        },
    },
    ToolSpec {
        name: "refresh_provider",
        description: "Trigger an asynchronous refresh of a subscription provider by provider ID.",
        schema: || {
            json!({
                "type": "object",
                "properties": { "provider_id": { "type": "string" } },
                "required": ["provider_id"]
            })
        },
    },
    ToolSpec {
        name: "list_nodes",
        description: "List outbound nodes with protocol, provider/subscription tag, group membership, and health latency samples.",
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "group_id": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 1000 },
                    "cursor": { "type": "string" }
                }
            })
        },
    },
    ToolSpec {
        name: "get_node",
        description: "Get detailed information and health observations for a single outbound node by ID.",
        schema: || {
            json!({
                "type": "object",
                "properties": { "node_id": { "type": "string" } },
                "required": ["node_id"]
            })
        },
    },
    ToolSpec {
        name: "list_rules",
        description: "List active traffic routing rules.",
        schema: empty_schema,
    },
    ToolSpec {
        name: "list_dns_rules",
        description: "List active DNS routing rules.",
        schema: empty_schema,
    },
    ToolSpec {
        name: "query_dns",
        description: "Execute a live DNS query through honk's internal DNS router and inspect upstream routing and answers.",
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "domain": { "type": "string" },
                    "types": { "type": "array", "items": { "type": "string" } },
                    "detail": { "type": "string", "enum": ["summary", "full"], "default": "full" }
                },
                "required": ["domain"]
            })
        },
    },
    ToolSpec {
        name: "list_dns_cache",
        description: "Inspect cached DNS entries in honk.",
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500 },
                    "detail": { "type": "string", "enum": ["summary", "full"], "default": "summary" }
                }
            })
        },
    },
    ToolSpec {
        name: "list_flows",
        description: "List recent historical/active flows with routing decisions, outbound chain, and byte counters.",
        schema: || {
            json!({
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "maximum": 1000 },
                    "cursor": { "type": "string" },
                    "detail": { "type": "string", "enum": ["summary", "full"], "default": "summary" }
                }
            })
        },
    },
    ToolSpec {
        name: "get_flow",
        description: "Get detailed trace and metadata for a single flow by flow ID.",
        schema: || {
            json!({
                "type": "object",
                "properties": { "flow_id": { "type": "string" } },
                "required": ["flow_id"]
            })
        },
    },
    ToolSpec {
        name: "get_memory",
        description: "Get live process memory statistics (RSS, PSS, allocator stats).",
        schema: empty_schema,
    },
    ToolSpec {
        name: "get_outbounds",
        description: "Get live outbound runtime summary and per-outbound statistics.",
        schema: empty_schema,
    },
    ToolSpec {
        name: "get_runtime_settings",
        description: "Read current runtime settings (such as dynamic log level).",
        schema: empty_schema,
    },
    ToolSpec {
        name: "patch_runtime_settings",
        description: "Update runtime settings dynamically (e.g. {\"log\":{\"level\":\"debug\"}}) without restarting.",
        schema: || {
            json!({
                "type": "object",
                "properties": { "settings": { "type": "object" } },
                "required": ["settings"]
            })
        },
    },
    ToolSpec {
        name: "get_operation",
        description: "Poll the status and result of an asynchronous honk operation (probe, provider refresh, geodata update, reload).",
        schema: || {
            json!({
                "type": "object",
                "properties": { "operation_id": { "type": "string" } },
                "required": ["operation_id"]
            })
        },
    },
    ToolSpec {
        name: "suspend",
        description: "Suspend honk traffic interception temporarily without exiting the daemon.",
        schema: empty_schema,
    },
    ToolSpec {
        name: "resume",
        description: "Resume honk traffic interception after a suspend.",
        schema: empty_schema,
    },
    ToolSpec {
        name: "reauth_tailscale",
        description: "Trigger re-authentication for a named embedded Tailscale instance.",
        schema: || {
            json!({
                "type": "object",
                "properties": { "name": { "type": "string" } },
                "required": ["name"]
            })
        },
    },
];

fn list_tools_json() -> Vec<Value> {
    TOOLS
        .iter()
        .map(|spec| {
            json!({
                "name": spec.name,
                "description": spec.description,
                "inputSchema": (spec.schema)(),
            })
        })
        .collect()
}

async fn call_internal(
    state: &Arc<NativeState>,
    req_id: &RequestId,
    method: Method,
    uri: &str,
    json_body: Option<&Value>,
) -> Result<Value, String> {
    call_internal_with_headers(state, req_id, method, uri, json_body, &[]).await
}

async fn call_internal_with_headers(
    state: &Arc<NativeState>,
    req_id: &RequestId,
    method: Method,
    uri: &str,
    json_body: Option<&Value>,
    extra_headers: &[(&str, &str)],
) -> Result<Value, String> {
    let mut builder = axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .header(header::ACCEPT, "application/json");
    for &(name, value) in extra_headers {
        builder = builder.header(name, value);
    }
    let body = if let Some(payload) = json_body {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
        let bytes = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
        Body::from(bytes)
    } else {
        Body::empty()
    };
    let mut req = builder.body(body).map_err(|e| e.to_string())?;
    req.extensions_mut().insert(req_id.clone());
    req.extensions_mut()
        .insert(Peer(IpAddr::V4(Ipv4Addr::LOCALHOST)));

    let app = handlers::routes().with_state(Arc::clone(state));
    let resp = app
        .oneshot(req)
        .await
        .map_err(|e| format!("internal dispatch error: {e}"))?;
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .map_err(|e| format!("failed to read internal response: {e}"))?;
    let text = String::from_utf8_lossy(&bytes);
    if !status.is_success() {
        let snippet: String = redact_sensitive_lines(&text).chars().take(600).collect();
        return Err(format!(
            "honk API returned HTTP {}: {}",
            status.as_u16(),
            snippet
        ));
    }
    if text.trim().is_empty() {
        return Ok(json!({ "ok": true, "status": status.as_u16() }));
    }
    serde_json::from_str::<Value>(&text)
        .or_else(|_| Ok(json!({ "raw": redact_sensitive_lines(&text) })))
}

async fn dispatch_tool(
    state: &Arc<NativeState>,
    req_id: &RequestId,
    name: &str,
    args: &Value,
) -> Result<Value, String> {
    match name {
        "get_status" => call_internal(state, req_id, Method::GET, "/api/v1/runtime", None).await,
        "get_datapath_diagnostics" => {
            let detail = match args.get("detail").and_then(Value::as_str) {
                Some("deep") => "deep",
                _ => "summary",
            };
            call_internal(
                state,
                req_id,
                Method::GET,
                &format!("/api/v1/x-honk/datapath/diagnostics?detail={detail}"),
                None,
            )
            .await
        }
        "get_tailscale_status" => {
            call_internal(state, req_id, Method::GET, "/api/v1/x-honk/tailscale", None).await
        }
        "list_groups" => call_internal(state, req_id, Method::GET, "/api/v1/groups", None).await,
        "get_group" => {
            let group_id = required_str(args, "group_id")?;
            call_internal(
                state,
                req_id,
                Method::GET,
                &format!("/api/v1/groups/{}", encode_segment(group_id)),
                None,
            )
            .await
        }
        "list_connections" => {
            let mut data =
                call_internal(state, req_id, Method::GET, "/api/v1/connections", None).await?;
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
                use std::fmt::Write as _;
                let _ = write!(path, "?limit={}", limit.clamp(1, 500));
            }
            call_internal(state, req_id, Method::GET, &path, None).await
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
            let payload = json!({
                "input": Value::Object(input),
                "resolve": resolve,
            });
            call_internal(
                state,
                req_id,
                Method::POST,
                "/api/v1/routing/trace",
                Some(&payload),
            )
            .await
        }
        "get_logs" => {
            state
                .observation
                .settings
                .renew(&state.observation, super::settings::Demand::LOGS);
            let level = args.get("level").and_then(Value::as_str);
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(100)
                .clamp(1, 500) as usize;
            let entries = state.observation.logs.snapshot(level, limit);
            Ok(json!({
                "count": entries.len(),
                "logs": entries,
            }))
        }
        "get_config" => {
            let mut meta =
                call_internal(state, req_id, Method::GET, "/api/v1/config", None).await?;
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
                && let Ok(mut src) = call_internal(
                    state,
                    req_id,
                    Method::GET,
                    &format!("/api/v1/config/sources/{}", encode_segment(&source_id)),
                    None,
                )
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
            let payload = json!({
                "sources": [{ "content": content }],
                "mode": "full",
            });
            call_internal(
                state,
                req_id,
                Method::POST,
                "/api/v1/config/validate",
                Some(&payload),
            )
            .await
        }
        "set_mode" => {
            let mode = required_str(args, "mode")?;
            call_internal(
                state,
                req_id,
                Method::PUT,
                "/api/v1/x-honk/runtime/mode",
                Some(&json!({ "mode": mode })),
            )
            .await
        }
        "select_group_node" => {
            let group_id = required_str(args, "group_id")?;
            let member_id = required_str(args, "member_id")?;
            let network = args.get("network").and_then(Value::as_str).unwrap_or("all");
            call_internal(
                state,
                req_id,
                Method::PUT,
                &format!("/api/v1/groups/{}/selection", encode_segment(group_id)),
                Some(&json!({ "member_id": member_id, "network": network })),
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
            let payload = json!({
                "target": target,
                "kind": kind,
                "transport": ["tcp"],
                "ip_version": "any",
                "warmth": "cold",
            });
            call_internal(
                state,
                req_id,
                Method::POST,
                "/api/v1/probes",
                Some(&payload),
            )
            .await
        }
        "set_tailscale_exit_node" => {
            let ts_name = required_str(args, "name")?;
            let exit_node = args
                .get("exit_node")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            call_internal(
                state,
                req_id,
                Method::PUT,
                &format!(
                    "/api/v1/x-honk/tailscale/{}/exit-node",
                    encode_segment(ts_name)
                ),
                Some(&json!({ "exit_node": exit_node })),
            )
            .await
        }
        "flush_dns_cache" => {
            call_internal(state, req_id, Method::POST, "/api/v1/dns/cache/flush", None).await
        }
        "close_connection" => {
            let conn_id = required_str(args, "connection_id")?;
            call_internal(
                state,
                req_id,
                Method::DELETE,
                &format!("/api/v1/connections/{}", encode_segment(conn_id)),
                None,
            )
            .await
        }
        "close_all_connections" => {
            call_internal(state, req_id, Method::DELETE, "/api/v1/connections", None).await
        }
        "reload_config" => {
            call_internal(
                state,
                req_id,
                Method::POST,
                "/api/v1/operations/reload",
                None,
            )
            .await
        }
        "update_geodata" => {
            call_internal(state, req_id, Method::POST, "/api/v1/geodata/update", None).await
        }
        "update_config_source" => {
            let content = required_str(args, "content")?;
            let source_id = resolve_source_id(state, req_id, args).await?;
            let if_match = match args
                .get("if_match")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(v) => v.to_owned(),
                None => {
                    let src = call_internal(
                        state,
                        req_id,
                        Method::GET,
                        &format!("/api/v1/config/sources/{}", encode_segment(&source_id)),
                        None,
                    )
                    .await?;
                    src.get("sha256")
                        .and_then(Value::as_str)
                        .map(|sha| format!("\"{sha}\""))
                        .unwrap_or_else(|| "*".to_owned())
                }
            };
            call_internal_with_headers(
                state,
                req_id,
                Method::PUT,
                &format!("/api/v1/config/sources/{}", encode_segment(&source_id)),
                Some(&json!({ "content": content })),
                &[("if-match", &if_match)],
            )
            .await
        }
        "patch_config_source" => {
            let target = args
                .get("target")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "missing required string parameter 'target'".to_owned())?;
            let replacement = args
                .get("replacement")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing required string parameter 'replacement'".to_owned())?;
            let replace_all = args
                .get("replace_all")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let source_id = resolve_source_id(state, req_id, args).await?;
            let src = call_internal(
                state,
                req_id,
                Method::GET,
                &format!("/api/v1/config/sources/{}", encode_segment(&source_id)),
                None,
            )
            .await?;
            let current = src
                .get("content")
                .and_then(Value::as_str)
                .ok_or_else(|| "config source content unavailable".to_owned())?;
            let matches = current.matches(target).count();
            if matches == 0 {
                return Err("target text not found in config source".to_owned());
            }
            if matches > 1 && !replace_all {
                return Err(format!(
                    "target text matched {matches} times; narrow target or set replace_all=true"
                ));
            }
            let updated = if replace_all {
                current.replace(target, replacement)
            } else {
                current.replacen(target, replacement, 1)
            };
            let if_match = src
                .get("sha256")
                .and_then(Value::as_str)
                .map(|sha| format!("\"{sha}\""))
                .unwrap_or_else(|| "*".to_owned());
            call_internal_with_headers(
                state,
                req_id,
                Method::PUT,
                &format!("/api/v1/config/sources/{}", encode_segment(&source_id)),
                Some(&json!({ "content": updated })),
                &[("if-match", &if_match)],
            )
            .await
        }
        "list_config_revisions" => {
            call_internal(
                state,
                req_id,
                Method::GET,
                "/api/v1/x-honk/config/revisions",
                None,
            )
            .await
        }
        "activate_config_revision" => {
            let number = args
                .get("number")
                .and_then(Value::as_u64)
                .filter(|&n| n >= 1)
                .ok_or_else(|| "missing required integer parameter 'number'".to_owned())?;
            call_internal(
                state,
                req_id,
                Method::POST,
                &format!("/api/v1/x-honk/config/revisions/{number}/activate"),
                None,
            )
            .await
        }
        "patch_group_config" => {
            let group_id = required_str(args, "group_id")?;
            let patch = args
                .get("patch")
                .filter(|v| v.is_object())
                .ok_or_else(|| "missing required object parameter 'patch'".to_owned())?;
            let group = call_internal(
                state,
                req_id,
                Method::GET,
                &format!("/api/v1/groups/{}", encode_segment(group_id)),
                None,
            )
            .await?;
            let if_match = group
                .get("config_revision")
                .and_then(Value::as_str)
                .map(|rev| format!("\"{rev}\""))
                .unwrap_or_else(|| "*".to_owned());
            call_internal_with_headers(
                state,
                req_id,
                Method::PATCH,
                &format!("/api/v1/groups/{}/config", encode_segment(group_id)),
                Some(patch),
                &[("if-match", &if_match)],
            )
            .await
        }
        "list_providers" => {
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(200)
                .clamp(1, 1000);
            call_internal(
                state,
                req_id,
                Method::GET,
                &format!("/api/v1/providers?limit={limit}"),
                None,
            )
            .await
        }
        "refresh_provider" => {
            let provider_id = required_str(args, "provider_id")?;
            call_internal(
                state,
                req_id,
                Method::POST,
                &format!("/api/v1/providers/{}/refresh", encode_segment(provider_id)),
                None,
            )
            .await
        }
        "list_nodes" => {
            let mut params = Vec::new();
            if let Some(group_id) = args
                .get("group_id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                params.push(format!("group_id={}", encode_segment(group_id)));
            }
            if let Some(limit) = args.get("limit").and_then(Value::as_u64) {
                params.push(format!("limit={}", limit.clamp(1, 1000)));
            }
            if let Some(cursor) = args
                .get("cursor")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                params.push(format!("cursor={}", encode_segment(cursor)));
            }
            let path = if params.is_empty() {
                "/api/v1/nodes".to_owned()
            } else {
                format!("/api/v1/nodes?{}", params.join("&"))
            };
            call_internal(state, req_id, Method::GET, &path, None).await
        }
        "get_node" => {
            let node_id = required_str(args, "node_id")?;
            call_internal(
                state,
                req_id,
                Method::GET,
                &format!("/api/v1/nodes/{}", encode_segment(node_id)),
                None,
            )
            .await
        }
        "list_rules" => call_internal(state, req_id, Method::GET, "/api/v1/rules", None).await,
        "list_dns_rules" => {
            call_internal(state, req_id, Method::GET, "/api/v1/dns/rules", None).await
        }
        "query_dns" => {
            let domain = required_str(args, "domain")?;
            let detail = match args.get("detail").and_then(Value::as_str) {
                Some("summary") => "summary",
                _ => "full",
            };
            let mut payload = Map::new();
            payload.insert("domain".into(), json!(domain));
            if let Some(types) = args.get("types").and_then(Value::as_array) {
                payload.insert("types".into(), Value::Array(types.clone()));
            }
            call_internal(
                state,
                req_id,
                Method::POST,
                &format!("/api/v1/dns/query?detail={detail}"),
                Some(&Value::Object(payload)),
            )
            .await
        }
        "list_dns_cache" => {
            let detail = match args.get("detail").and_then(Value::as_str) {
                Some("full") => "full",
                _ => "summary",
            };
            let mut path = format!("/api/v1/dns/cache?detail={detail}");
            if let Some(limit) = args.get("limit").and_then(Value::as_u64) {
                use std::fmt::Write as _;
                let _ = write!(path, "&limit={}", limit.clamp(1, 500));
            }
            call_internal(state, req_id, Method::GET, &path, None).await
        }
        "list_flows" => {
            let detail = match args.get("detail").and_then(Value::as_str) {
                Some("full") => "full",
                _ => "summary",
            };
            let mut params = vec![format!("detail={detail}")];
            if let Some(limit) = args.get("limit").and_then(Value::as_u64) {
                params.push(format!("limit={}", limit.clamp(1, 1000)));
            }
            if let Some(cursor) = args
                .get("cursor")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                params.push(format!("cursor={}", encode_segment(cursor)));
            }
            call_internal(
                state,
                req_id,
                Method::GET,
                &format!("/api/v1/flows?{}", params.join("&")),
                None,
            )
            .await
        }
        "get_flow" => {
            let flow_id = required_str(args, "flow_id")?;
            call_internal(
                state,
                req_id,
                Method::GET,
                &format!("/api/v1/flows/{}", encode_segment(flow_id)),
                None,
            )
            .await
        }
        "get_memory" => {
            call_internal(state, req_id, Method::GET, "/api/v1/runtime/memory", None).await
        }
        "get_outbounds" => {
            call_internal(
                state,
                req_id,
                Method::GET,
                "/api/v1/runtime/outbounds",
                None,
            )
            .await
        }
        "get_runtime_settings" => {
            call_internal(state, req_id, Method::GET, "/api/v1/runtime/settings", None).await
        }
        "patch_runtime_settings" => {
            let settings = args
                .get("settings")
                .filter(|v| v.is_object())
                .ok_or_else(|| "missing required object parameter 'settings'".to_owned())?;
            call_internal(
                state,
                req_id,
                Method::PATCH,
                "/api/v1/runtime/settings",
                Some(settings),
            )
            .await
        }
        "get_operation" => {
            let op_id = required_str(args, "operation_id")?;
            call_internal(
                state,
                req_id,
                Method::GET,
                &format!("/api/v1/operations/{}", encode_segment(op_id)),
                None,
            )
            .await
        }
        "suspend" => {
            call_internal(
                state,
                req_id,
                Method::POST,
                "/api/v1/operations/suspend",
                None,
            )
            .await
        }
        "resume" => {
            call_internal(
                state,
                req_id,
                Method::POST,
                "/api/v1/operations/resume",
                None,
            )
            .await
        }
        "reauth_tailscale" => {
            let ts_name = required_str(args, "name")?;
            call_internal(
                state,
                req_id,
                Method::POST,
                &format!(
                    "/api/v1/x-honk/tailscale/{}/reauth",
                    encode_segment(ts_name)
                ),
                None,
            )
            .await
        }
        other => Err(format!("unknown tool '{other}'")),
    }
}

async fn resolve_source_id(
    state: &Arc<NativeState>,
    req_id: &RequestId,
    args: &Value,
) -> Result<String, String> {
    if let Some(id) = args
        .get("source_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Ok(id.to_owned());
    }
    let meta = call_internal(state, req_id, Method::GET, "/api/v1/config", None).await?;
    meta.get("sources")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|s| s.get("id"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| "primary config source id not found".to_owned())
}

fn required_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("missing required string parameter '{key}'"))
}

fn redact_sensitive_lines(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for (idx, line) in input.lines().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let lower = line.trim().to_ascii_lowercase();
        let is_secret_kv = ["auth_key:", "secret:", "password:", "token:", "tskey-"]
            .iter()
            .any(|needle| lower.contains(needle));
        if is_secret_kv {
            if let Some((lhs, _)) = line.split_once(':') {
                out.push_str(lhs);
                out.push_str(": '<redacted>'");
            } else {
                out.push_str("<redacted>");
            }
            continue;
        }
        if (lower.contains("http://") || lower.contains("https://"))
            && (lower.contains("token=")
                || lower.contains("key=")
                || lower.contains("subscribe")
                || lower.contains("substore"))
        {
            if let Some((lhs, _)) = line.split_once(':') {
                out.push_str(lhs);
                out.push_str(": '<redacted-url>'");
            } else {
                out.push_str("<redacted-url>");
            }
            continue;
        }
        out.push_str(line);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_list_exposes_core_and_extended_tools() {
        let tools = list_tools_json();
        assert!(tools.len() >= 40);
        assert!(tools.iter().any(|t| t["name"] == "get_status"));
        assert!(tools.iter().any(|t| t["name"] == "patch_config_source"));
        assert!(tools.iter().any(|t| t["name"] == "update_config_source"));
        assert!(tools.iter().any(|t| t["name"] == "query_dns"));
        assert!(tools.iter().any(|t| t["name"] == "reauth_tailscale"));
    }

    #[test]
    fn redacts_auth_keys_and_subscription_tokens() {
        let raw = "auth_key: 'tskey-auth-12345'\nsub: 'https://a.example/subscribe?token=xyz'\nhostname: 'y700'";
        let out = redact_sensitive_lines(raw);
        assert!(!out.contains("tskey-auth-12345"));
        assert!(!out.contains("token=xyz"));
        assert!(out.contains("hostname: 'y700'"));
    }
}
