//! Cross-platform Native REST API & Streamable HTTP MCP [`Lifecycle`] component
//! backed by [`honk_core::userspace::UserspaceRouter`].
//!
//! Runs identically on Windows, macOS, Android, and Linux userspace without
//! depending on Unix-only eBPF or `ControlPlane` internals.

use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use honk_adapter::{Lifecycle, StartStage};
use honk_config::Config;
use honk_outbound::group::{SelectionNetwork, SelectorNetworks};
use serde::Deserialize;
use serde_json::{Value, json};
use tower_http::cors::CorsLayer;

use honk_core::userspace::UserspaceRouter;

struct NativeApiState {
    userspace: Arc<UserspaceRouter>,
    secret: String,
    mcp_enabled: bool,
    mcp_read_only: bool,
}

/// Cross-platform Native API + optional Streamable HTTP MCP [`Lifecycle`] component.
pub struct UserspaceNativeApiComponent {
    listen: SocketAddr,
    mcp_path: String,
    state: Arc<NativeApiState>,
    task: parking_lot::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl UserspaceNativeApiComponent {
    pub fn from_config(cfg: &Config, userspace: Arc<UserspaceRouter>) -> Option<Self> {
        let native = &cfg.experimental.native_api;
        let mcp = cfg.mcp.as_ref().filter(|m| m.enabled);
        if !native.enabled && mcp.is_none() {
            return None;
        }
        let listen_raw = if native.enabled && !native.listen.trim().is_empty() {
            native.listen.as_str()
        } else if let Some(m) = mcp
            && !m.listen.trim().is_empty()
        {
            m.listen.as_str()
        } else {
            "127.0.0.1:9080"
        };
        let listen: SocketAddr = listen_raw.parse().ok()?;
        let secret = if !native.secret.is_empty() {
            native.secret.clone()
        } else {
            mcp.map(|m| m.secret.clone()).unwrap_or_default()
        };
        let mcp_path = mcp
            .map(|m| {
                let p = m.path.trim();
                if p.is_empty() {
                    "/mcp".to_owned()
                } else if p.starts_with('/') {
                    p.to_owned()
                } else {
                    format!("/{p}")
                }
            })
            .unwrap_or_else(|| "/mcp".to_owned());
        let state = Arc::new(NativeApiState {
            userspace,
            secret,
            mcp_enabled: mcp.is_some(),
            mcp_read_only: mcp.is_some_and(|m| m.read_only),
        });
        Some(Self {
            listen,
            mcp_path,
            state,
            task: parking_lot::Mutex::new(None),
        })
    }
}

#[async_trait]
impl Lifecycle for UserspaceNativeApiComponent {
    fn name(&self) -> &str {
        "native_api"
    }

    async fn start(&self, stage: StartStage) -> anyhow::Result<()> {
        if stage != StartStage::Started {
            return Ok(());
        }
        self.state.userspace.connection_tracker().enable();
        let listener = tokio::net::TcpListener::bind(self.listen).await?;
        let app = build_router(Arc::clone(&self.state), &self.mcp_path);
        let listen = self.listen;
        let mcp_enabled = self.state.mcp_enabled;
        let mcp_path = self.mcp_path.clone();
        let handle = tokio::spawn(async move {
            tracing::info!(
                %listen,
                mcp_enabled,
                mcp_path = %mcp_path,
                "cross-platform Native API listening"
            );
            if let Err(err) = axum::serve(listener, app).await {
                tracing::warn!(%listen, error = %err, "cross-platform Native API exited");
            }
        });
        *self.task.lock() = Some(handle);
        Ok(())
    }

    async fn close(&self) -> anyhow::Result<()> {
        if let Some(handle) = self.task.lock().take() {
            handle.abort();
            self.state.userspace.connection_tracker().disable_api();
        }
        Ok(())
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn auth_middleware(
    State(state): State<Arc<NativeApiState>>,
    req: Request,
    next: Next,
) -> Response {
    if state.secret.is_empty() || req.method() == axum::http::Method::OPTIONS {
        return next.run(req).await;
    }
    let expected = format!("Bearer {}", state.secret);
    let provided = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
        next.run(req).await
    } else {
        (
            StatusCode::UNAUTHORIZED,
            axum::Json(json!({ "error": "unauthorized" })),
        )
            .into_response()
    }
}

fn build_router(state: Arc<NativeApiState>, mcp_path: &str) -> Router {
    let mut router = Router::new()
        .route("/api/v1/health", get(get_health))
        .route("/api/v1/runtime", get(get_runtime))
        .route("/api/v1/groups", get(get_groups))
        .route("/api/v1/groups/{name}/select", put(select_group_node))
        .route("/api/v1/connections", get(get_connections))
        .route("/api/v1/connections/{id}", delete(delete_connection))
        .route("/api/v1/rule-sets", get(get_rule_sets))
        .route("/api/v1/rule-sets/{tag}/refresh", post(refresh_rule_set))
        .route("/api/v1/reload", post(post_reload));
    if state.mcp_enabled {
        router = router.route(
            mcp_path,
            post(handle_mcp_post).delete(|| async { StatusCode::OK }),
        );
    }
    router
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            auth_middleware,
        ))
        .layer(CorsLayer::permissive())
        .with_state(state)
}

async fn get_health() -> impl IntoResponse {
    axum::Json(json!({
        "status": "ok",
        "version": honk_core::VERSION,
        "platform": std::env::consts::OS,
    }))
}

fn runtime_status_json(u: &UserspaceRouter) -> Value {
    let mode = u.mode_state().read().mode.clone();
    let tracker = u.connection_tracker();
    json!({
        "version": honk_core::VERSION,
        "platform": std::env::consts::OS,
        "mode": mode,
        "dns_enabled": u.dns_resolver().is_some(),
        "groups": u.group_names().len(),
        "nodes": u.nodes().len(),
        "active_connections": tracker.snapshot().len(),
    })
}

async fn get_runtime(State(s): State<Arc<NativeApiState>>) -> impl IntoResponse {
    axum::Json(runtime_status_json(&s.userspace))
}

fn groups_json(u: &UserspaceRouter) -> Value {
    let gm = u.groups();
    let list: Vec<Value> = u
        .group_names()
        .into_iter()
        .map(|name| {
            let all = gm.node_names_in_group(&name);
            let current = gm
                .get_selector_choice(&name, SelectionNetwork::Tcp)
                .or_else(|| all.first().cloned())
                .unwrap_or_default();
            json!({
                "name": name,
                "policy": gm.get_group_policy(&name).map(|p| format!("{p:?}")).unwrap_or_default(),
                "current": current,
                "members": all,
            })
        })
        .collect();
    json!({ "groups": list })
}

async fn get_groups(State(s): State<Arc<NativeApiState>>) -> impl IntoResponse {
    axum::Json(groups_json(&s.userspace))
}

#[derive(Deserialize)]
struct SelectBody {
    node: String,
}

async fn select_group_node(
    State(s): State<Arc<NativeApiState>>,
    Path(name): Path<String>,
    body: Bytes,
) -> Response {
    let Ok(parsed) = serde_json::from_slice::<SelectBody>(&body) else {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({ "error": "invalid JSON body" })),
        )
            .into_response();
    };
    match s
        .userspace
        .groups()
        .set_selector_choice(&name, &parsed.node, SelectorNetworks::Both)
    {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({ "error": format!("{err:?}") })),
        )
            .into_response(),
    }
}

async fn get_connections(State(s): State<Arc<NativeApiState>>) -> impl IntoResponse {
    let conns: Vec<Value> = s
        .userspace
        .connection_tracker()
        .snapshot()
        .into_iter()
        .map(|c| {
            json!({
                "id": c.id,
                "src": c.source,
                "dst": c.destination,
                "domain": c.domain,
                "proxy": c.proxy,
                "rule": c.rule,
                "upload": c.upload,
                "download": c.download,
            })
        })
        .collect();
    axum::Json(json!({ "connections": conns }))
}

async fn delete_connection(
    State(s): State<Arc<NativeApiState>>,
    Path(id): Path<String>,
) -> Response {
    s.userspace.connection_tracker().remove(&id);
    StatusCode::NO_CONTENT.into_response()
}

async fn get_rule_sets(State(s): State<Arc<NativeApiState>>) -> impl IntoResponse {
    let cfg = s.userspace.config();
    let items: Vec<Value> = cfg
        .routing
        .rule_set
        .iter()
        .map(|rs| {
            json!({
                "tag": rs.tag,
                "type": rs.kind,
                "format": rs.format,
                "rule_count": rs.rules.len(),
                "url": rs.url,
                "path": rs.path,
                "update_interval": rs.update_interval,
            })
        })
        .collect();
    axum::Json(json!({ "rule_sets": items }))
}

async fn refresh_rule_set(
    State(s): State<Arc<NativeApiState>>,
    Path(tag): Path<String>,
) -> Response {
    let cfg = s.userspace.config();
    if !cfg.routing.rule_set.iter().any(|rs| rs.tag == tag) {
        return (
            StatusCode::NOT_FOUND,
            axum::Json(json!({ "error": format!("rule_set '{tag}' not found") })),
        )
            .into_response();
    }
    match honk_core::rule_set_remote::refresh_remote_rule_set(&cfg, &tag).await {
        Ok(refreshed) => (
            StatusCode::OK,
            axum::Json(json!({ "tag": tag, "refreshed": refreshed })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::BAD_GATEWAY,
            axum::Json(json!({ "error": format!("rule_set refresh failed: {err}") })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct ReloadBody {
    path: String,
}

async fn post_reload(State(s): State<Arc<NativeApiState>>, body: Bytes) -> Response {
    let Ok(parsed) = serde_json::from_slice::<ReloadBody>(&body) else {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({ "error": "invalid JSON body" })),
        )
            .into_response();
    };
    let cfg = match Config::from_file(&parsed.path) {
        Ok(cfg) => cfg,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(json!({ "error": format!("config parse failed: {err}") })),
            )
                .into_response();
        }
    };
    match s.userspace.reload(&cfg) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            axum::Json(json!({ "error": format!("reload failed: {err}") })),
        )
            .into_response(),
    }
}

async fn handle_mcp_post(State(s): State<Arc<NativeApiState>>, body: Bytes) -> Response {
    let Ok(req) = serde_json::from_slice::<Value>(&body) else {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": "Parse error" }
            })),
        )
            .into_response();
    };
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let result = match method {
        "initialize" => json!({
            "protocolVersion": "2025-03-26",
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "honk-box", "version": honk_core::VERSION }
        }),
        "notifications/initialized" => return StatusCode::ACCEPTED.into_response(),
        "tools/list" => {
            let mut tools = vec![
                json!({ "name": "get_status", "description": "Get runtime status", "inputSchema": { "type": "object", "properties": {} } }),
                json!({ "name": "list_groups", "description": "List proxy groups", "inputSchema": { "type": "object", "properties": {} } }),
                json!({ "name": "list_connections", "description": "List active connections", "inputSchema": { "type": "object", "properties": {} } }),
            ];
            if !s.mcp_read_only {
                tools.push(json!({
                    "name": "select_group_node",
                    "description": "Select active node for a selector group",
                    "inputSchema": {
                        "type": "object",
                        "properties": { "group": { "type": "string" }, "node": { "type": "string" } },
                        "required": ["group", "node"]
                    }
                }));
            }
            json!({ "tools": tools })
        }
        "tools/call" => {
            let params = req.get("params").cloned().unwrap_or(Value::Null);
            let tool = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or(Value::Null);
            let payload = match tool {
                "get_status" => runtime_status_json(&s.userspace),
                "list_groups" => groups_json(&s.userspace),
                "list_connections" => json!({
                    "count": s.userspace.connection_tracker().snapshot().len()
                }),
                "select_group_node" if !s.mcp_read_only => {
                    let group = args.get("group").and_then(Value::as_str).unwrap_or("");
                    let node = args.get("node").and_then(Value::as_str).unwrap_or("");
                    match s.userspace.groups().set_selector_choice(
                        group,
                        node,
                        SelectorNetworks::Both,
                    ) {
                        Ok(_) => json!({ "selected": node, "group": group }),
                        Err(err) => json!({ "error": format!("{err:?}") }),
                    }
                }
                _ => {
                    return axum::Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32601, "message": format!("unknown or disallowed tool '{tool}'") }
                    }))
                    .into_response();
                }
            };
            json!({
                "content": [{ "type": "text", "text": payload.to_string() }]
            })
        }
        _ => {
            return axum::Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("method not found: {method}") }
            }))
            .into_response();
        }
    };
    axum::Json(json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tower::ServiceExt as _;

    #[tokio::test]
    async fn userspace_native_api_serves_health_runtime_and_mcp() {
        let cfg = Config::from_json_str(
            r#"{
                "outbounds": [{ "tag": "direct", "type": "direct" }],
                "route": { "final": "direct" },
                "experimental": {
                    "native_api": { "enabled": true, "listen": "127.0.0.1:0" }
                },
                "services": [{
                    "type": "mcp",
                    "tag": "mcp-ro",
                    "path": "/mcp",
                    "read_only": true
                }]
            }"#,
        )
        .expect("parse config");
        let userspace = Arc::new(UserspaceRouter::from_config(&cfg, None, None).expect("router"));
        let comp = UserspaceNativeApiComponent::from_config(&cfg, userspace).expect("component");
        let app = build_router(Arc::clone(&comp.state), &comp.mcp_path);

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/health")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/rule-sets")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/rule-sets/missing/refresh")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        let mcp_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "get_status", "arguments": {} }
        });
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(mcp_req.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
}
