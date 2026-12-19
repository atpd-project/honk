use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, header};
use honk_adapter::{encode_path_segment, redact_sensitive_lines};
use serde_json::{Map, Value, json};
use tower::ServiceExt as _;

use super::super::types::RequestId;
use super::super::{NativeState, Peer, handlers};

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

pub(super) async fn dispatch_tool(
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
                &format!("/api/v1/groups/{}", encode_path_segment(group_id)),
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
                .renew(&state.observation, super::super::settings::Demand::LOGS);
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
                    &format!("/api/v1/config/sources/{}", encode_path_segment(&source_id)),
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
                &format!("/api/v1/groups/{}/selection", encode_path_segment(group_id)),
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
                    encode_path_segment(ts_name)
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
                &format!("/api/v1/connections/{}", encode_path_segment(conn_id)),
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
                        &format!("/api/v1/config/sources/{}", encode_path_segment(&source_id)),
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
                &format!("/api/v1/config/sources/{}", encode_path_segment(&source_id)),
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
                &format!("/api/v1/config/sources/{}", encode_path_segment(&source_id)),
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
                &format!("/api/v1/config/sources/{}", encode_path_segment(&source_id)),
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
                &format!("/api/v1/groups/{}", encode_path_segment(group_id)),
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
                &format!("/api/v1/groups/{}/config", encode_path_segment(group_id)),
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
                &format!(
                    "/api/v1/providers/{}/refresh",
                    encode_path_segment(provider_id)
                ),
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
                params.push(format!("group_id={}", encode_path_segment(group_id)));
            }
            if let Some(limit) = args.get("limit").and_then(Value::as_u64) {
                params.push(format!("limit={}", limit.clamp(1, 1000)));
            }
            if let Some(cursor) = args
                .get("cursor")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                params.push(format!("cursor={}", encode_path_segment(cursor)));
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
                &format!("/api/v1/nodes/{}", encode_path_segment(node_id)),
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
                params.push(format!("cursor={}", encode_path_segment(cursor)));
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
                &format!("/api/v1/flows/{}", encode_path_segment(flow_id)),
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
                &format!("/api/v1/operations/{}", encode_path_segment(op_id)),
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
                    encode_path_segment(ts_name)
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
