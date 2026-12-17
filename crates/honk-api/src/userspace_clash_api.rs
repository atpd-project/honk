//! Cross-platform Clash/Zashboard REST API [`Lifecycle`] component backed by
//! [`honk_core::userspace::UserspaceRouter`].
//!
//! Runs identically on Windows, macOS, Android, and Linux without pulling in
//! Unix-only eBPF/control-plane modules.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get};
use honk_adapter::{Lifecycle, StartStage};
use honk_config::Config;
use honk_outbound::group::{SelectionNetwork, SelectorNetworks};
use serde::Deserialize;
use serde_json::{Value, json};
use tower_http::cors::CorsLayer;

use honk_core::userspace::UserspaceRouter;

struct ApiState {
    userspace: Arc<UserspaceRouter>,
    secret: String,
}

/// Cross-platform Clash REST API hosted inside [`honk_core::box_runtime::BoxRuntime`].
pub struct UserspaceClashApiComponent {
    listen: String,
    secret: String,
    userspace: Arc<UserspaceRouter>,
    task: parking_lot::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl UserspaceClashApiComponent {
    pub fn from_config(cfg: &Config, userspace: Arc<UserspaceRouter>) -> Option<Self> {
        let listen = cfg.experimental.clash_api.external_controller.trim();
        if listen.is_empty() {
            return None;
        }
        Some(Self {
            listen: listen.to_owned(),
            secret: cfg.experimental.clash_api.secret.clone(),
            userspace,
            task: parking_lot::Mutex::new(None),
        })
    }

    pub fn new(listen: String, secret: String, userspace: Arc<UserspaceRouter>) -> Self {
        Self {
            listen,
            secret,
            userspace,
            task: parking_lot::Mutex::new(None),
        }
    }
}

#[async_trait]
impl Lifecycle for UserspaceClashApiComponent {
    fn name(&self) -> &str {
        "userspace-clash-api"
    }

    async fn start(&self, stage: StartStage) -> anyhow::Result<()> {
        if stage != StartStage::PostStart {
            return Ok(());
        }
        let addr: SocketAddr = self.listen.parse().map_err(|e| {
            anyhow::anyhow!(
                "invalid clash_api external_controller '{}': {e}",
                self.listen
            )
        })?;
        let listener = tokio::net::TcpListener::bind(addr).await?;
        self.userspace.connection_tracker().enable();
        let state = Arc::new(ApiState {
            userspace: Arc::clone(&self.userspace),
            secret: self.secret.clone(),
        });
        let app = build_router(state);
        tracing::info!(listen = %addr, "userspace Clash API listening");
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        *self.task.lock() = Some(handle);
        Ok(())
    }

    async fn close(&self) -> anyhow::Result<()> {
        if let Some(handle) = self.task.lock().take() {
            handle.abort();
            self.userspace.connection_tracker().disable_api();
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

async fn auth_middleware(State(state): State<Arc<ApiState>>, req: Request, next: Next) -> Response {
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
            axum::Json(json!({ "message": "Unauthorized" })),
        )
            .into_response()
    }
}

fn build_router(state: Arc<ApiState>) -> Router {
    Router::new()
        .route("/", get(hello))
        .route("/version", get(version))
        .route(
            "/configs",
            get(get_configs).patch(patch_configs).put(put_configs),
        )
        .route("/proxies", get(get_proxies))
        .route("/proxies/{name}", get(get_proxy).put(put_proxy))
        .route("/rules", get(get_rules))
        .route("/connections", get(get_connections))
        .route("/connections/{id}", delete(delete_connection))
        .route("/traffic", get(get_traffic))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            auth_middleware,
        ))
        .layer(CorsLayer::permissive())
        .with_state(state)
}

async fn hello() -> impl IntoResponse {
    axum::Json(json!({ "hello": "honk" }))
}

async fn version() -> impl IntoResponse {
    axum::Json(json!({
        "version": honk_core::VERSION,
        "meta": true,
    }))
}

async fn get_configs(State(s): State<Arc<ApiState>>) -> impl IntoResponse {
    let mode = s.userspace.mode_state().read().mode.clone();
    axum::Json(json!({
        "mode": mode,
        "allow-lan": true,
    }))
}

#[derive(Deserialize)]
struct PatchConfigBody {
    mode: Option<String>,
}

async fn patch_configs(State(s): State<Arc<ApiState>>, body: Bytes) -> Response {
    let Ok(parsed) = serde_json::from_slice::<PatchConfigBody>(&body) else {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({ "message": "invalid JSON body" })),
        )
            .into_response();
    };
    if let Some(mode) = parsed.mode
        && !s.userspace.mode_state().write().set_mode_str(&mode)
    {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({ "message": format!("unsupported mode '{mode}'") })),
        )
            .into_response();
    }
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Deserialize)]
struct PutConfigBody {
    path: Option<String>,
}

async fn put_configs(State(s): State<Arc<ApiState>>, body: Bytes) -> Response {
    let Ok(parsed) = serde_json::from_slice::<PutConfigBody>(&body) else {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({ "message": "invalid JSON body" })),
        )
            .into_response();
    };
    let Some(path) = parsed.path.as_deref().filter(|p| !p.trim().is_empty()) else {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({ "message": "missing 'path' for config reload" })),
        )
            .into_response();
    };
    let cfg = match Config::from_file(path) {
        Ok(cfg) => cfg,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(json!({ "message": format!("failed to parse config: {err}") })),
            )
                .into_response();
        }
    };
    match s.userspace.reload(&cfg) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            axum::Json(json!({ "message": format!("reload failed: {err}") })),
        )
            .into_response(),
    }
}

fn proxy_entry(userspace: &UserspaceRouter, name: &str) -> Option<Value> {
    if name == "GLOBAL" {
        let mode = userspace.mode_state().read();
        let mut all: Vec<String> = vec!["DIRECT".to_owned(), "REJECT".to_owned()];
        all.extend(userspace.group_names().iter().cloned());
        all.extend(userspace.nodes().keys().cloned());
        return Some(json!({
            "name": "GLOBAL",
            "type": "Selector",
            "now": mode.global_selection(),
            "all": all,
            "alive": true,
            "udp": true,
            "history": [],
        }));
    }
    if name.eq_ignore_ascii_case("DIRECT") {
        return Some(json!({
            "name": "DIRECT",
            "type": "Direct",
            "alive": true,
            "udp": true,
            "history": [],
        }));
    }
    if name.eq_ignore_ascii_case("REJECT") {
        return Some(json!({
            "name": "REJECT",
            "type": "Reject",
            "alive": true,
            "udp": true,
            "history": [],
        }));
    }
    if let Some(policy) = userspace.groups().get_group_policy(name) {
        let all = userspace.groups().node_names_in_group(name);
        let now = userspace
            .groups()
            .get_selector_choice(name, SelectionNetwork::Tcp)
            .or_else(|| all.first().cloned())
            .unwrap_or_default();
        return Some(json!({
            "name": name,
            "type": format!("{policy:?}"),
            "now": now,
            "all": all,
            "alive": true,
            "udp": true,
            "history": [],
        }));
    }
    if let Some(node) = userspace.nodes().get(name) {
        return Some(json!({
            "name": node.name,
            "type": format!("{:?}", node.protocol()),
            "alive": true,
            "udp": true,
            "history": [],
        }));
    }
    if let Some(ep) = userspace.endpoints().get(name) {
        return Some(json!({
            "name": ep.tag(),
            "type": "Endpoint",
            "alive": true,
            "udp": true,
            "history": [],
        }));
    }
    None
}

async fn get_proxies(State(s): State<Arc<ApiState>>) -> impl IntoResponse {
    let mut map = BTreeMap::new();
    for builtin in ["GLOBAL", "DIRECT", "REJECT"] {
        if let Some(v) = proxy_entry(&s.userspace, builtin) {
            map.insert(builtin.to_owned(), v);
        }
    }
    for group in s.userspace.group_names() {
        if let Some(v) = proxy_entry(&s.userspace, &group) {
            map.insert(group, v);
        }
    }
    let nodes = s.userspace.nodes();
    for name in nodes.keys() {
        if let Some(v) = proxy_entry(&s.userspace, name) {
            map.insert(name.clone(), v);
        }
    }
    axum::Json(json!({ "proxies": map }))
}

async fn get_proxy(State(s): State<Arc<ApiState>>, Path(name): Path<String>) -> Response {
    match proxy_entry(&s.userspace, &name) {
        Some(v) => axum::Json(v).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            axum::Json(json!({ "message": "proxy not found" })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct PutProxyBody {
    name: String,
}

async fn put_proxy(
    State(s): State<Arc<ApiState>>,
    Path(group_name): Path<String>,
    body: Bytes,
) -> Response {
    let Ok(parsed) = serde_json::from_slice::<PutProxyBody>(&body) else {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({ "message": "invalid JSON body" })),
        )
            .into_response();
    };
    if group_name == "GLOBAL" {
        s.userspace
            .mode_state()
            .write()
            .set_global_name(parsed.name);
        return StatusCode::NO_CONTENT.into_response();
    }
    match s.userspace.groups().set_selector_choice(
        &group_name,
        &parsed.name,
        SelectorNetworks::Both,
    ) {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({ "message": format!("{err:?}") })),
        )
            .into_response(),
    }
}

async fn get_rules(State(s): State<Arc<ApiState>>) -> impl IntoResponse {
    let rules: Vec<Value> = s
        .userspace
        .rule_summaries()
        .iter()
        .map(|(ty, payload, proxy)| {
            json!({
                "type": ty,
                "payload": payload,
                "proxy": proxy,
            })
        })
        .collect();
    axum::Json(json!({ "rules": rules }))
}

async fn get_connections(State(s): State<Arc<ApiState>>) -> impl IntoResponse {
    let tracker = s.userspace.connection_tracker();
    let (closed_up, closed_down) = tracker.closed_totals();
    let snapshots = tracker.snapshot();
    let mut active_up = 0u64;
    let mut active_down = 0u64;
    let connections: Vec<Value> = snapshots
        .into_iter()
        .map(|c| {
            active_up += c.upload;
            active_down += c.download;
            json!({
                "id": c.id,
                "upload": c.upload,
                "download": c.download,
                "chains": c.chains,
                "rule": c.rule,
                "rulePayload": c.rule_payload,
                "metadata": {
                    "network": c.network,
                    "sourceIP": c.source,
                    "destinationIP": c.destination,
                    "host": c.domain.unwrap_or_default(),
                    "process": c.process.unwrap_or_default(),
                }
            })
        })
        .collect();
    axum::Json(json!({
        "uploadTotal": closed_up + active_up,
        "downloadTotal": closed_down + active_down,
        "connections": connections,
    }))
}

async fn delete_connection(State(s): State<Arc<ApiState>>, Path(id): Path<String>) -> Response {
    s.userspace.connection_tracker().remove(&id);
    StatusCode::NO_CONTENT.into_response()
}

async fn get_traffic(State(s): State<Arc<ApiState>>) -> impl IntoResponse {
    let (up, down) = s
        .userspace
        .stats()
        .snapshot()
        .values()
        .fold((0u64, 0u64), |(u, d), st| {
            (u.saturating_add(st.tx_bytes), d.saturating_add(st.rx_bytes))
        });
    let mut resp = axum::Json(json!({
        "up": up,
        "down": down,
    }))
    .into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn userspace_clash_api_serves_endpoints_and_enforces_secret() {
        let cfg = Config::default();
        let userspace = Arc::new(UserspaceRouter::from_config(&cfg, None, None).unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(ApiState {
            userspace,
            secret: "top-secret".to_owned(),
        });
        let app = build_router(state);
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // 1. Unauthorized without Bearer token
        let mut s1 = tokio::net::TcpStream::connect(addr).await.unwrap();
        s1.write_all(b"GET /version HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut out1 = String::new();
        s1.read_to_string(&mut out1).await.unwrap();
        assert!(out1.starts_with("HTTP/1.1 401"), "unexpected: {out1}");

        // 2. Authorized GET /version
        let mut s2 = tokio::net::TcpStream::connect(addr).await.unwrap();
        s2.write_all(
            b"GET /version HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer top-secret\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut out2 = String::new();
        s2.read_to_string(&mut out2).await.unwrap();
        assert!(out2.starts_with("HTTP/1.1 200"), "unexpected: {out2}");
        assert!(out2.contains("\"meta\":true"), "unexpected: {out2}");

        server.abort();
    }
}
