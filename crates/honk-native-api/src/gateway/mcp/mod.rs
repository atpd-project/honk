//! Built-in MCP Streamable HTTP endpoint (`POST /mcp`) for `honk-core`.
//!
//! Reuses the in-process Native API handlers without extra network hops,
//! external binaries, or duplicated business logic.

mod dispatch;
mod tools;

use std::sync::Arc;

use axum::Json;
use axum::extract::{Extension, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, post};
use honk_adapter::is_read_only_mcp_tool;
use serde_json::{Value, json};

use self::dispatch::dispatch_tool;
use self::tools::list_tools_json;
use super::NativeState;
use super::body;
use super::types::RequestId;

const DEFAULT_PROTOCOL_VERSION: &str = "2025-03-26";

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
                            .is_some_and(is_read_only_mcp_tool)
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
            let outcome = if read_only && !is_read_only_mcp_tool(tool_name) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use honk_adapter::redact_sensitive_lines;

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
