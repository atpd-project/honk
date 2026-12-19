use super::proxies::build_node_proxy_info;
use super::{ClashState, doh, error_response};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Json, Response},
};
use std::sync::Arc;

/// Query params for `/dns/query`: `?name=<domain>&type=<A|AAAA|...>`.
#[derive(Debug, serde::Deserialize)]
pub(super) struct DnsQueryParams {
    #[serde(default)]
    name: Option<String>,
    #[serde(default, rename = "type")]
    qtype: Option<String>,
}

/// GET /dns/query — resolve a name through the control plane's DNS
/// forwarder and return a DoH-style JSON document:
/// `{"Status":0,"Question":[...],"Answer":[{"name","type","TTL","data"}]}`.
/// NXDOMAIN maps to Status 3, upstream failures to Status 2 (SERVFAIL);
/// a missing `name` is a 400.
pub(super) async fn get_dns_query(
    State(s): State<Arc<ClashState>>,
    Query(q): Query<DnsQueryParams>,
) -> Response {
    let Some(name) = q.name.filter(|n| !n.trim().is_empty()) else {
        return error_response(StatusCode::BAD_REQUEST, "missing name parameter");
    };
    let name = name.trim().trim_end_matches('.').to_string();
    let qtype = match q.qtype.as_deref() {
        None => 1, // default: A
        Some(t) => match doh::parse_qtype(t) {
            Some(v) => v,
            None => {
                return error_response(StatusCode::BAD_REQUEST, "invalid type parameter");
            }
        },
    };

    let query = honk_dns::forwarder::build_dns_query(&name, qtype);
    let result = s
        .dns_service
        .resolve(&query, honk_dns::query::IngressProfile::Api)
        .await;
    match result {
        Ok(resp) => Json(doh::response_json(&name, qtype, &resp)).into_response(),
        // Upstream error or negative-cache hit: report SERVFAIL-style.
        Err(e) => {
            tracing::debug!("/dns/query {} type {} failed: {:#}", name, qtype, e);
            Json(serde_json::json!({
                "Status": 2,
                "Question": [{"name": name, "type": qtype}],
                "Answer": [],
            }))
            .into_response()
        }
    }
}

/// Flush FakeIP mappings from the active in-memory store and `honk.db`.
pub(super) async fn flush_fakeip(State(s): State<Arc<ClashState>>) -> StatusCode {
    if let Some(store) = s.dns_service.forwarder().fakeip_store() {
        let res = tokio::task::spawn_blocking(move || store.flush()).await;
        return match res {
            Ok(Ok(())) => StatusCode::NO_CONTENT,
            _ => StatusCode::SERVICE_UNAVAILABLE,
        };
    }
    let Some(db) = s.cache_db.clone() else {
        return StatusCode::NO_CONTENT;
    };
    match tokio::task::spawn_blocking(move || db.flush_fakeip()).await {
        Ok(Ok(())) => StatusCode::NO_CONTENT,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}

pub(super) async fn flush_dns(State(s): State<Arc<ClashState>>) -> StatusCode {
    match s.dns_service.flush_cache().await {
        Ok(true) => StatusCode::NO_CONTENT,
        Ok(false) => {
            let Some(db) = s.cache_db.clone() else {
                return StatusCode::NO_CONTENT;
            };
            match tokio::task::spawn_blocking(move || db.flush_dns()).await {
                Ok(Ok(())) => StatusCode::NO_CONTENT,
                _ => StatusCode::SERVICE_UNAVAILABLE,
            }
        }
        Err(_) => StatusCode::SERVICE_UNAVAILABLE,
    }
}

/// Each group is exposed as a proxy provider holding its members — the
/// minimal provider document dashboards (zashboard/Metacubexd) render. Nested
/// sub-groups appear under their own tag (their representative leaf
/// supplies the delay history), matching the `all` member list.
pub(super) async fn get_proxy_providers(
    State(s): State<Arc<ClashState>>,
) -> Json<serde_json::Value> {
    let config = s.config.read().await;
    let gm = s.group_manager.read().clone();
    let mut providers = serde_json::Map::new();
    let registry = s.runtime_registry.read();

    let nodes = config.nodes_vec();
    for group in config.groups() {
        let members = gm.delay_test_members(&group.name);
        // Skip empty groups (e.g. subscription-less groups at startup).
        if members.is_empty() {
            continue;
        }
        let proxies: Vec<serde_json::Value> = members
            .iter()
            .map(|(tag, leaf)| {
                let mut info = build_node_proxy_info(leaf, &nodes, &s.alive_set, &registry);
                info["name"] = serde_json::Value::String(tag.clone());
                info
            })
            .collect();
        providers.insert(
            group.name.clone(),
            serde_json::json!({
                "name": group.name,
                "type": "Proxy",
                "vehicleType": "Compatible",
                "updatedAt": null,
                "proxies": proxies,
            }),
        );
    }

    Json(serde_json::json!({"providers": providers}))
}

pub(super) async fn get_rule_providers(
    State(state): State<Arc<ClashState>>,
) -> Json<serde_json::Value> {
    let cfg = state.config.read().await;
    let mut providers = serde_json::Map::new();
    for rs in &cfg.routing.rule_set {
        let vehicle = if rs.kind.eq_ignore_ascii_case("remote") {
            "HTTP"
        } else if rs.kind.eq_ignore_ascii_case("local") {
            "File"
        } else {
            "Inline"
        };
        providers.insert(
            rs.tag.clone(),
            serde_json::json!({
                "name": rs.tag,
                "type": "Rule",
                "vehicleType": vehicle,
                "behavior": "classical",
                "format": rs.format,
                "ruleCount": rs.rules.len(),
                "updatedAt": null,
            }),
        );
    }
    Json(serde_json::json!({"providers": providers}))
}

pub(super) async fn refresh_rule_provider(
    State(state): State<Arc<ClashState>>,
    Path(name): Path<String>,
) -> Response {
    let cfg = Arc::clone(&*state.config.read().await);
    if !cfg.routing.rule_set.iter().any(|rs| rs.tag == name) {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"message": format!("rule provider '{name}' not found")})),
        )
            .into_response();
    }
    match honk_provider::rule_set_remote::refresh_remote_rule_set(&cfg, &name).await {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(err) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({"message": err.to_string()})),
        )
            .into_response(),
    }
}
