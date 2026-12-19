//! Clash-compatible REST API server for zashboard / Metacubexd dashboards.
//!
//! Enabled via `experimental.clash_api.external_controller` and compiled in
//! with the `clash-api` cargo feature (on by default). Implements the
//! sing-box `experimental/clashapi` minimal endpoint set: proxies, rules,
//! connections, configs/mode, delay tests, cache flush, log/traffic
//! websocket streams (with a chunked-HTTP fallback for plain GET clients),
//! `/dns/query`, proxy providers, and optional external UI hosting with
//! automatic dashboard download.

pub mod doh;
pub use honk_core::clash_log as logs;
mod score;
pub mod ui;

mod config;
mod dns_providers;
mod proxies;
mod stats;
mod streams;

use axum::{
    Router,
    extract::{FromRequestParts, State, ws::WebSocketUpgrade},
    http::{StatusCode, header, request::Parts},
    middleware::{self, Next},
    response::{IntoResponse, Json, Response},
    routing::{delete, get, post, put},
};
use bytes::Bytes;
use honk_config::Config;
use honk_core::mode::{DatapathFlagsHandle, SharedModeState};
use honk_group::alive::AliveDialerSet;
use honk_group::group::SharedGroupManager;
use std::sync::Arc;
use std::time::Duration;

pub(super) const STREAM_CHANNEL_CAPACITY: usize = 16;

/// Lazily populated fan-out for high-frequency API streams. A sampler checks
/// receiver count before it snapshots or serializes any data.
pub struct StreamSamplers {
    pub(super) connections: dashmap::DashMap<Duration, tokio::sync::broadcast::Sender<Arc<Bytes>>>,
    pub(super) traffic: tokio::sync::broadcast::Sender<Arc<Bytes>>,
    pub(super) traffic_started: std::sync::atomic::AtomicBool,
    pub(super) memory: tokio::sync::broadcast::Sender<Arc<Bytes>>,
    pub(super) memory_started: std::sync::atomic::AtomicBool,
}

impl StreamSamplers {
    pub fn new() -> Self {
        let (traffic, _) = tokio::sync::broadcast::channel(STREAM_CHANNEL_CAPACITY);
        let (memory, _) = tokio::sync::broadcast::channel(STREAM_CHANNEL_CAPACITY);
        Self {
            connections: dashmap::DashMap::new(),
            traffic,
            traffic_started: std::sync::atomic::AtomicBool::new(false),
            memory,
            memory_started: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

impl Default for StreamSamplers {
    fn default() -> Self {
        Self::new()
    }
}

pub struct ClashState {
    pub config: Arc<tokio::sync::RwLock<Arc<Config>>>,
    /// Access only while holding `config`; reload publishes both under that lock.
    pub diagnostics: honk_core::config_diagnostics::SharedDiagnostics,
    pub stats: Arc<honk_core::stats::StatsManager>,
    pub alive_set: Arc<AliveDialerSet>,
    /// Hot-swappable group manager cell; a config reload swaps the inner
    /// manager and this API sees the new groups on the next request.
    pub group_manager: SharedGroupManager,
    pub cache_db: Option<Arc<honk_provider::state::cache::CacheDb>>,
    pub connection_tracker: Arc<honk_core::connection_tracker::ConnectionTracker>,
    pub proxy_registry: Arc<honk_outbound::proxy::ProxyRegistry>,
    /// Hot-swappable runtime generation cell; delay measurements resolve
    /// their node's runtime through it so session protocols probe over the
    /// same generation-warm session the data path uses.
    pub runtime_registry: honk_outbound::runtime::SharedRuntimeRegistry,
    /// Shared clash mode + GLOBAL selection (also held by the control
    /// plane, which applies the mode override on the outbound path).
    pub mode_state: SharedModeState,
    /// Sole writer for mode/global persistence and datapath policy flags.
    pub datapath_flags: DatapathFlagsHandle,
    pub control: Option<honk_core::control::ControlClient>,
    pub ui_download: Arc<tokio::sync::Mutex<Option<ui::UiDownloadTask>>>,
    /// Bearer secret from `experimental.clash_api.secret`; empty = no auth.
    pub secret: String,
    /// Shared connection pool (ready-pool hit/miss metrics in `/stats`).
    pub connection_pool: Arc<honk_core::pool::ConnectionPool>,
    /// External UI directory (`experimental.clash_api.external_ui`).
    pub external_ui: String,
    /// Traffic router; the external-UI download routes its fetch through it
    /// like user traffic.
    pub router: Arc<tokio::sync::RwLock<honk_core::routing::Router>>,
    /// Active-level handle for the Clash API tracing layer.
    pub log_handle: logs::ClashLogHandle,
    pub dns_service: honk_dns::DnsService,
    /// Shared lazy samplers for high-fanout websocket/HTTP streams.
    pub stream_samplers: Arc<StreamSamplers>,
}

/// Managed [`honk_adapter::Lifecycle`] component for the Unix gateway Clash API.
pub struct GatewayClashApiComponent {
    state: Arc<ClashState>,
    listen: std::net::SocketAddr,
    ready_rx: parking_lot::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    stop_tx: parking_lot::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    task: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl GatewayClashApiComponent {
    pub fn from_launch(
        launch: honk_core::ClashApiLaunch,
    ) -> anyhow::Result<Arc<dyn honk_adapter::Lifecycle>> {
        let stream_samplers = Arc::new(StreamSamplers::new());
        let state = Arc::new(ClashState {
            diagnostics: launch.diagnostics,
            config: launch.config,
            stats: launch.stats,
            alive_set: launch.alive_set,
            group_manager: launch.group_manager,
            cache_db: launch.cache_db,
            connection_tracker: launch.connection_tracker,
            proxy_registry: launch.proxy_registry,
            runtime_registry: launch.runtime_registry,
            mode_state: launch.mode_state,
            datapath_flags: launch.datapath_flags,
            control: launch.control,
            ui_download: launch.ui_download,
            secret: launch.secret,
            connection_pool: launch.connection_pool,
            external_ui: launch.external_ui,
            router: launch.router,
            log_handle: launch.log_handle,
            dns_service: launch.dns_service,
            stream_samplers,
        });
        Ok(Arc::new(Self {
            state,
            listen: launch.listen,
            ready_rx: parking_lot::Mutex::new(Some(launch.ready_rx)),
            stop_tx: parking_lot::Mutex::new(None),
            task: tokio::sync::Mutex::new(None),
        }))
    }
}

#[async_trait::async_trait]
impl honk_adapter::Lifecycle for GatewayClashApiComponent {
    fn name(&self) -> &str {
        "clash-api"
    }

    async fn start(&self, stage: honk_adapter::StartStage) -> anyhow::Result<()> {
        if stage != honk_adapter::StartStage::Start {
            return Ok(());
        }
        let Some(ready_rx) = self.ready_rx.lock().take() else {
            return Ok(());
        };
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
        *self.stop_tx.lock() = Some(stop_tx);
        let state = Arc::clone(&self.state);
        let listen = self.listen;
        let handle = tokio::spawn(async move {
            serve_when_ready_with_shutdown(state, listen, ready_rx, stop_rx).await;
        });
        *self.task.lock().await = Some(handle);
        Ok(())
    }

    async fn close(&self) -> anyhow::Result<()> {
        let stop_tx = self.stop_tx.lock().take();
        if let Some(stop_tx) = stop_tx {
            let _ = stop_tx.send(());
        }
        let handle = self.task.lock().await.take();
        if let Some(handle) = handle {
            let _ = handle.await;
        }
        self.state.connection_tracker.disable_api();
        Ok(())
    }
}

/// Construct a managed [`GatewayClashApiComponent`] from `honk-core` launch handles.
pub fn from_launch(
    launch: honk_core::ClashApiLaunch,
) -> anyhow::Result<Arc<dyn honk_adapter::Lifecycle>> {
    GatewayClashApiComponent::from_launch(launch)
}

pub fn router(state: Arc<ClashState>) -> Router {
    let mut app = Router::new()
        .route("/", get(config::hello))
        .route("/version", get(config::version))
        .route(
            "/configs",
            get(config::get_configs)
                .put(config::put_configs)
                .patch(config::patch_configs),
        )
        .route("/proxies", get(proxies::get_proxies))
        .route(
            "/proxies/{name}",
            get(proxies::get_proxy).put(proxies::put_proxy),
        )
        .route("/proxies/{name}/delay", get(proxies::get_proxy_delay))
        .route("/group/{name}/delay", get(proxies::get_group_delay))
        .route("/rules", get(proxies::get_rules))
        .route(
            "/connections",
            get(streams::get_connections).delete(streams::delete_connections),
        )
        .route("/connections/{id}", delete(streams::delete_connection))
        .route("/traffic", get(streams::get_traffic))
        .route("/memory", get(streams::get_memory))
        .route("/stats", get(stats::get_outbound_stats))
        .route("/logs", get(streams::get_logs))
        .route("/dns/query", get(dns_providers::get_dns_query))
        .route("/cache/fakeip/flush", post(dns_providers::flush_fakeip))
        .route("/cache/dns/flush", post(dns_providers::flush_dns))
        .route(
            "/providers/proxies",
            get(dns_providers::get_proxy_providers),
        )
        .route("/providers/rules", get(dns_providers::get_rule_providers))
        .route(
            "/providers/rules/{name}",
            put(dns_providers::refresh_rule_provider),
        )
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            auth_middleware,
        ));

    // External UI hosting (outside auth, mirroring sing-box).
    if !state.external_ui.is_empty() {
        // sing-box server_resources.go: download the dashboard in the
        // background when the directory is missing/empty; ServeDir keeps
        // returning 404 until the files land (never blocks startup). The
        // fetch follows the traffic routing decision (direct/block/proxy).
        if let Ok(mut owner) = state.ui_download.try_lock()
            && owner.is_none()
        {
            *owner = Some(ui::spawn_ui_download_if_needed(ui::UiDownloadContext {
                external_ui: state.external_ui.clone(),
                router: Arc::clone(&state.router),
                config: Arc::clone(&state.config),
                group_manager: Arc::clone(&state.group_manager),
                proxy_registry: Arc::clone(&state.proxy_registry),
                runtime_registry: Arc::clone(&state.runtime_registry),
            }));
        }
        app = app
            // 301 Moved Permanently, matching sing-box's RedirectHandler.
            .route(
                "/ui",
                get(|| async {
                    Response::builder()
                        .status(StatusCode::MOVED_PERMANENTLY)
                        .header(header::LOCATION, "/ui/")
                        .body(axum::body::Body::empty())
                        .expect("static redirect response")
                }),
            )
            .nest_service(
                "/ui/",
                tower_http::services::ServeDir::new(&state.external_ui),
            );
    }

    // Dashboards are served from a different origin; allow cross-origin
    // calls the same way sing-box does (AccessControlAllowOrigin: *).
    app.layer(tower_http::cors::CorsLayer::permissive())
        .with_state(state)
}

async fn bind_listener(
    listen: std::net::SocketAddr,
    connection_tracker: &honk_core::connection_tracker::ConnectionTracker,
) -> Option<tokio::net::TcpListener> {
    match tokio::net::TcpListener::bind(listen).await {
        Ok(listener) => {
            connection_tracker.enable();
            Some(listener)
        }
        Err(error) => {
            tracing::error!("clash API failed to bind {}: {}", listen, error);
            None
        }
    }
}

pub async fn serve(state: Arc<ClashState>, listen: std::net::SocketAddr) {
    let Some(listener) = bind_listener(listen, &state.connection_tracker).await else {
        return;
    };
    let app = router(Arc::clone(&state));
    tracing::info!("clash API listening on http://{listen}");
    if let Err(error) = axum::serve(listener, app).await {
        tracing::error!("clash API server error: {}", error);
        state.connection_tracker.disable_api();
    }
}

/// Defer binding the Clash API listener until the control plane opens the
/// datapath so readiness probes never race an unready datapath.
pub async fn serve_when_ready(
    state: Arc<ClashState>,
    listen: std::net::SocketAddr,
    ready: tokio::sync::oneshot::Receiver<()>,
) {
    if ready.await.is_ok() {
        serve(state, listen).await;
    }
}

async fn serve_when_ready_with_shutdown(
    state: Arc<ClashState>,
    listen: std::net::SocketAddr,
    ready: tokio::sync::oneshot::Receiver<()>,
    mut stop: tokio::sync::oneshot::Receiver<()>,
) {
    tokio::select! {
        res = ready => {
            if res.is_err() {
                return;
            }
        }
        _ = &mut stop => return,
    }
    let Some(listener) = bind_listener(listen, &state.connection_tracker).await else {
        return;
    };
    let app = router(Arc::clone(&state));
    tracing::info!("clash API listening on http://{listen}");
    if let Err(error) = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = stop.await;
        })
        .await
    {
        tracing::error!("clash API server error: {}", error);
    }
    state.connection_tracker.disable_api();
}

/// Optional websocket upgrade: `None` when the request has no valid WS
/// handshake headers (plain GET). Used so endpoints can serve both the
/// JSON document and the WS stream on the same path.
pub(super) struct MaybeWs(pub(super) Option<WebSocketUpgrade>);

impl<S> FromRequestParts<S> for MaybeWs
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(
            WebSocketUpgrade::from_request_parts(parts, state)
                .await
                .ok(),
        ))
    }
}

/// When `secret` is configured, every request needs
/// `Authorization: Bearer <secret>` — except websocket upgrades, which may
/// pass `?token=<secret>` because browsers cannot set headers on WS
/// handshakes. The query token is percent-decoded before comparison so
/// secrets containing reserved characters (`+`, `=`, `&`, ...) match.
/// Failures get 401 `{"message":"Unauthorized"}`.
async fn auth_middleware(
    State(s): State<Arc<ClashState>>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    if s.secret.is_empty() {
        return next.run(req).await;
    }

    let is_ws_upgrade = req
        .headers()
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);
    if is_ws_upgrade
        && let Some(token) = req
            .uri()
            .query()
            .and_then(|q| query_param(q, "token"))
            .filter(|t| !t.is_empty())
    {
        let decoded = percent_encoding::percent_decode_str(token).decode_utf8_lossy();
        if decoded.as_ref() == s.secret.as_str() {
            return next.run(req).await;
        }
        return unauthorized();
    }

    let ok = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(|h| h == format!("Bearer {}", s.secret))
        .unwrap_or(false);
    if ok {
        next.run(req).await
    } else {
        unauthorized()
    }
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({"message": "Unauthorized"})),
    )
        .into_response()
}

/// Extract `key` from a raw `a=1&b=2` query string. The value is returned
/// verbatim (not percent-decoded); callers decode as needed — the WS auth
/// path percent-decodes the token before comparing it to the secret.
fn query_param<'q>(query: &'q str, key: &str) -> Option<&'q str> {
    query.split('&').find_map(|pair| {
        pair.split_once('=')
            .filter(|(k, _)| *k == key)
            .map(|(_, v)| v)
    })
}

/// JSON error body in the clash `{"message": ...}` shape.
pub(super) fn error_response(status: StatusCode, message: &str) -> Response {
    (status, Json(serde_json::json!({"message": message}))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn failed_bind_leaves_connection_tracking_disabled() {
        let occupied = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tracker = honk_core::connection_tracker::ConnectionTracker::new();

        assert!(
            bind_listener(occupied.local_addr().unwrap(), &tracker)
                .await
                .is_none()
        );
        assert!(!tracker.is_enabled());
    }
}
