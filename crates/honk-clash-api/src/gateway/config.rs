use super::{ClashState, error_response};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Json, Response},
};
use bytes::Bytes;
use std::sync::Arc;

/// GET / — health check; redirects browsers to the UI when one is hosted.
pub(super) async fn hello(State(s): State<Arc<ClashState>>, headers: HeaderMap) -> Response {
    let accepts_json = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(|a| a.contains("application/json"))
        .unwrap_or(false);
    if !s.external_ui.is_empty() && !accepts_json {
        // 302 Found, same as a dashboard would follow after login.
        return Response::builder()
            .status(StatusCode::FOUND)
            .header(header::LOCATION, "/ui/")
            .body(axum::body::Body::empty())
            .expect("static redirect response");
    }
    Json(serde_json::json!({"hello": "clash"})).into_response()
}

/// GET /version — version info enabling premium/meta features in dashboards.
pub(super) async fn version() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "version": format!("honk {}", honk_core::VERSION),
        "premium": true,
        "meta": true,
    }))
}

/// GET /configs — current configuration snapshot in Clash-compatible format.
pub(super) async fn get_configs(State(s): State<Arc<ClashState>>) -> Json<serde_json::Value> {
    // Reload publishes settings and diagnostic provenance under this lock.
    let config = s.config.read().await;
    let (mode, modes) = {
        let state = s.mode_state.read();
        (state.mode.clone(), state.modes().to_vec())
    };
    let diagnostics = s.diagnostics.read().snapshot(&config.subscriptions);
    Json(serde_json::json!({
        "mode": mode,
        "mode-list": modes,
        "port": 0,
        "socks-port": 0,
        "mixed-port": 0,
        "allow-lan": false,
        "ipv6": false,
        "bind-address": "*",
        "log-level": config.log.effective_level(),
        "tun": {"enable": false},
        "honk-diagnostics": diagnostics,
    }))
}

/// PUT /configs — accept full config body (no-op for now).
pub(super) async fn put_configs() -> StatusCode {
    StatusCode::NO_CONTENT
}

/// PATCH /configs — update specific fields; `{mode}` switches the clash
/// mode (any `mode-list` entry, ASCII case-insensitive) and persists it to
/// the state db.
/// The body is parsed regardless of Content-Type (dashboard parity).
pub(super) async fn patch_configs(State(s): State<Arc<ClashState>>, body: Bytes) -> Response {
    let body: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return error_response(StatusCode::BAD_REQUEST, &format!("invalid body: {e}")),
    };
    if let Some(mode_str) = body.get("mode").and_then(|v| v.as_str()) {
        let Some((mode, _)) = s.mode_state.read().resolve(mode_str) else {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid mode (expected a mode-list entry)",
            );
        };
        #[cfg(feature = "native-api")]
        if s.datapath_flags.snapshot().is_native() {
            let Some(control) = &s.control else {
                return error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "control owner is unavailable",
                );
            };
            return match control
                .mode(honk_core::control::client::ModeRequest::ClashMode(mode))
                .await
            {
                Ok(_) => StatusCode::NO_CONTENT.into_response(),
                Err(_) => error_response(StatusCode::SERVICE_UNAVAILABLE, "mode transition failed"),
            };
        }
        if let Err(error) = s.datapath_flags.set_mode(&mode).await {
            tracing::error!(%error, mode = %mode, "failed to update clash mode");
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to update clash mode",
            );
        }
        tracing::info!(mode = mode.as_str(), message = "clash mode updated");
    }
    StatusCode::NO_CONTENT.into_response()
}
