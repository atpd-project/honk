use super::{ClashState, error_response, score};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Json, Response},
};
use bytes::Bytes;
use honk_config::Config;
use honk_config::group::GroupPolicy;
use honk_config::node::{Group, Node};
use honk_config::types::NodeProtocol;
use honk_group::alive::{AliveDialerSet, HealthCheckError, IpVersion, ProbeDomain, ProbeTicket};
use honk_group::group::{GroupManager, SelectionNetwork};
use honk_group::urltest::{urltest_group_with_feedback, urltest_node_in_generation_with_feedback};
use std::sync::Arc;
use std::time::Duration;

/// Map a node protocol to a Clash-compatible type name.
fn clash_protocol_type(protocol: NodeProtocol) -> &'static str {
    match protocol {
        NodeProtocol::SS => "Shadowsocks",
        NodeProtocol::Trojan => "Trojan",
        NodeProtocol::VMess => "Vmess",
        NodeProtocol::VLess => "Vless",
        NodeProtocol::Socks5 => "Socks5",
        NodeProtocol::Hysteria2 => "Hysteria2",
        NodeProtocol::Tuic => "Tuic",
        NodeProtocol::AnyTLS => "AnyTLS",
        NodeProtocol::Snell => "Snell",
        NodeProtocol::Http => "Http",
        NodeProtocol::Naive => "Naive",
        NodeProtocol::ShadowTls => "ShadowTLS",
        NodeProtocol::WireGuard => "WireGuard",
        NodeProtocol::Masque => "MASQUE",
        NodeProtocol::Direct => "Direct",
        NodeProtocol::Block => "Reject",
        NodeProtocol::Chain => "Chain",
        NodeProtocol::Tailscale => "Tailscale",
    }
}

/// Map a GroupPolicy to a Clash-compatible type name.
fn clash_group_type(policy: GroupPolicy) -> &'static str {
    match policy {
        GroupPolicy::Selector => "selector",
        GroupPolicy::URLTest => "url_test",
        GroupPolicy::LoadBalance => "load_balance",
        GroupPolicy::Fallback => "fallback",
        GroupPolicy::Score => "url_test",
    }
}

/// Build a single proxy info object used by zashboard/Metacubexd for a group.
fn build_group_proxy_info(
    group: &Group,
    group_manager: &GroupManager,
    alive_set: &AliveDialerSet,
) -> serde_json::Value {
    let node_names = group_manager.node_names_in_group(&group.name);
    let verification = (group.policy == GroupPolicy::Score)
        .then(|| score::verification(group_manager, &group.name));
    // An explicit Selector choice or an automatic group's pin wins.
    let now = match (
        group.policy,
        group_manager.get_selector_choice(&group.name, SelectionNetwork::Tcp),
    ) {
        (_, Some(choice)) => choice,
        (GroupPolicy::Selector, None) => group
            .default
            .clone()
            .or_else(|| node_names.first().cloned())
            .unwrap_or_default(),
        (GroupPolicy::URLTest, None) => group_manager
            .get_urltest_selection(&group.name)
            .or_else(|| node_names.first().cloned())
            .unwrap_or_default(),
        // Round-robin has no stable selection to display; show the first.
        (GroupPolicy::LoadBalance, None) => node_names.first().cloned().unwrap_or_default(),
        (GroupPolicy::Fallback, None) => group_manager
            .get_fallback_selection(&group.name)
            .or_else(|| node_names.first().cloned())
            .unwrap_or_default(),
        (GroupPolicy::Score, None) => verification
            .as_ref()
            .and_then(|(selected, _)| selected.clone())
            .or_else(|| {
                group_manager.get_score_selection_for_network(&group.name, SelectionNetwork::Tcp)
            })
            .or_else(|| node_names.first().cloned())
            .unwrap_or_default(),
    };

    let mut history: Vec<serde_json::Value> = Vec::new();
    for name in &node_names {
        // Member tags may name sub-groups; only real nodes carry samples.
        let sample = group_manager
            .node_by_name(name)
            .and_then(|n| alive_set.get_last_real_sample(n.id, ProbeDomain::Tcp, IpVersion::V4));
        if let Some((latency, at)) = sample {
            history.push(delay_history_entry(latency.as_millis() as u64, at));
        }
    }

    let mut info = serde_json::json!({
        "name": group.name,
        "type": clash_group_type(group.policy),
        "all": node_names,
        "now": now,
        "history": history,
    });
    if let Some((_, verification)) = verification {
        info["scoreVerification"] = verification;
    }
    info
}

/// Build a proxy info object for an individual node.
///
/// Includes the per-node delay history (clash `{time, delay}` shape) so
/// dashboards can render per-node latencies — group members included.
/// `alive` is the TCP health of the address families that have a result,
/// so a single-stack node reads as its one family.
pub(super) fn build_node_proxy_info(
    node: &Node,
    nodes: &[Node],
    alive: &AliveDialerSet,
    registry: &honk_outbound::runtime::OutboundRuntimeRegistry,
) -> serde_json::Value {
    let udp = honk_outbound::descriptor::node_carries_udp(node, |id| {
        nodes.iter().find(|candidate| candidate.id == *id)
    });
    let mut info = serde_json::json!({
        "name": node.name,
        "type": clash_protocol_type(node.protocol()),
        "udp": udp,
        "alive": alive.tcp_alive_any_measured(node.id),
        "history": [],
    });
    if let Some((latency, at)) = alive.clash_node_latency(node.id, registry) {
        let ms = latency.as_millis() as u64;
        info["history"] = serde_json::json!([delay_history_entry(ms, at)]);
    }
    info
}

/// A clash-shaped delay history entry: the measurement's own wall-clock
/// time, not the render time (dashboards treat "now" timestamps as fresh).
fn delay_history_entry(ms: u64, at: std::time::SystemTime) -> serde_json::Value {
    serde_json::json!({
        "time": jiff::Timestamp::try_from(at)
            .unwrap_or(jiff::Timestamp::UNIX_EPOCH)
            .to_string(),
        "delay": ms,
    })
}

/// Build the synthetic GLOBAL selector from concrete configured groups and
/// nodes. Every `all` member resolves to a top-level proxy document.
fn build_global_proxy_info(config: &Config, global_selection: &str) -> serde_json::Value {
    let mut all: Vec<String> = Vec::new();
    let mut push_unique = |name: &str| {
        if name != "Direct" && name != "Block" && !all.iter().any(|n| n == name) {
            all.push(name.to_string());
        }
    };
    for group in config.groups() {
        push_unique(&group.name);
    }
    for node in config.nodes() {
        push_unique(&node.name);
    }
    let now = all
        .iter()
        .find(|name| name.as_str() == global_selection)
        .or_else(|| all.first())
        .map(String::as_str)
        .unwrap_or("");
    serde_json::json!({
        "name": "GLOBAL",
        "type": "selector",
        "all": all,
        "now": now,
    })
}

pub(super) async fn get_proxies(State(s): State<Arc<ClashState>>) -> Json<serde_json::Value> {
    let config = s.config.read().await;
    let global_selection = s.mode_state.read().global_selection().to_owned();
    let group_manager = s.group_manager.read().clone();
    let mut proxies = serde_json::Map::new();

    // Emit every node as a top-level proxy — including group members. Clash
    // dashboards resolve group members through these entries to display node
    // names and per-node delay history (real Clash behaves the same way).
    let registry = s.runtime_registry.read();
    let nodes = config.nodes_vec();
    for node in &nodes {
        proxies.insert(
            node.name.clone(),
            build_node_proxy_info(node, &nodes, &s.alive_set, &registry),
        );
    }
    drop(registry);

    for group in config.groups() {
        proxies.insert(
            group.name.clone(),
            build_group_proxy_info(group, &group_manager, &s.alive_set),
        );
    }

    proxies.insert(
        "GLOBAL".to_string(),
        build_global_proxy_info(&config, &global_selection),
    );

    Json(serde_json::json!({"proxies": proxies}))
}

pub(super) async fn get_proxy(
    State(s): State<Arc<ClashState>>,
    Path(name): Path<String>,
) -> Response {
    let config = s.config.read().await;
    let group_manager = s.group_manager.read().clone();

    if name == "GLOBAL" {
        let global_selection = s.mode_state.read().global_selection().to_owned();
        return Json(build_global_proxy_info(&config, &global_selection)).into_response();
    }

    if let Some(group) = config.groups().find(|g| g.name == name) {
        return Json(build_group_proxy_info(group, &group_manager, &s.alive_set)).into_response();
    }

    if let Some(node) = config.nodes().find(|n| n.name == name) {
        let nodes = config.nodes_vec();
        return Json(build_node_proxy_info(
            node,
            &nodes,
            &s.alive_set,
            &s.runtime_registry.read(),
        ))
        .into_response();
    }

    error_response(StatusCode::NOT_FOUND, "proxy not found")
}

/// Body for `/proxies/{name}` PUT: `{"name": "target_node"}`.
#[derive(Debug, serde::Deserialize)]
struct PutProxyBody {
    name: String,
}

pub(super) async fn put_proxy(
    State(s): State<Arc<ClashState>>,
    Path(group_name): Path<String>,
    body: Bytes,
) -> Response {
    // Dashboards (metacubexd/zashboard) PUT the selection without a JSON
    // Content-Type; accept any content type (mihomo parity) and fail only
    // on a genuinely malformed body.
    let body: PutProxyBody = match serde_json::from_slice(&body) {
        Ok(b) => b,
        Err(e) => return error_response(StatusCode::BAD_REQUEST, &format!("invalid body: {e}")),
    };
    // GLOBAL is a synthetic selector backed by the shared mode state.
    if group_name == "GLOBAL" {
        #[cfg(feature = "native-api")]
        if s.datapath_flags.snapshot().is_native() {
            let Some(control) = &s.control else {
                return error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "control owner is unavailable",
                );
            };
            return match control
                .mode(honk_core::control::client::ModeRequest::ClashSelection(
                    body.name,
                ))
                .await
            {
                Ok(_) => StatusCode::NO_CONTENT.into_response(),
                Err(honk_core::control::client::ControlError::Unsupported) => {
                    error_response(StatusCode::BAD_REQUEST, "unknown proxy name")
                }
                Err(_) => error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "GLOBAL selection transition could not be confirmed",
                ),
            };
        }
        let config = s.config.read().await;
        let valid = config.groups().any(|g| g.name == body.name)
            || config.nodes().any(|n| n.name == body.name);
        drop(config);
        if !valid {
            return error_response(StatusCode::BAD_REQUEST, "unknown proxy name");
        }
        if let Err(error) = s
            .datapath_flags
            .set_global_selection(body.name.clone())
            .await
        {
            tracing::error!(%error, selection = %body.name, "failed to update GLOBAL selection");
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to update GLOBAL selection",
            );
        }
        return StatusCode::NO_CONTENT.into_response();
    }

    let Some(control) = &s.control else {
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "control owner is unavailable",
        );
    };
    match control
        .select(honk_core::control::client::SelectionRequest::Name {
            group: group_name,
            member: body.name,
        })
        .await
    {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(honk_core::control::client::ControlError::NotFound) => {
            error_response(StatusCode::NOT_FOUND, "group not found")
        }
        Err(honk_core::control::client::ControlError::Unsupported) => {
            error_response(StatusCode::BAD_REQUEST, "selection is unsupported")
        }
        Err(_) => error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "selection transition could not be confirmed",
        ),
    }
}

/// Query params for delay endpoints: `?url=<url>&timeout=<ms>`.
#[derive(Debug, serde::Deserialize)]
pub(super) struct DelayQuery {
    #[serde(default)]
    url: String,
    #[serde(default)]
    timeout: Option<u64>,
}

impl DelayQuery {
    fn timeout(&self) -> Duration {
        // Zero means "use the urltest default" (the measurement normalizes it).
        self.timeout
            .map(Duration::from_millis)
            .unwrap_or(Duration::ZERO)
    }
}

/// Clamp a measured latency to clash's uint16 delay range.
fn delay_ms(d: Duration) -> u64 {
    (d.as_millis() as u64).min(u16::MAX as u64)
}

fn health_probe_error(error: HealthCheckError) -> Response {
    error_response(StatusCode::SERVICE_UNAVAILABLE, &error.to_string())
}

fn capture_delay_leaves<'a>(
    alive_set: &AliveDialerSet,
    members: &'a [(String, Node)],
) -> Vec<(&'a Node, ProbeTicket)> {
    members
        .iter()
        .map(|(_, leaf)| (leaf, alive_set.probe_ticket(leaf.id)))
        .collect()
}

fn reselect_urltest(s: &ClashState, captured: &Arc<GroupManager>, name: &str) {
    if captured.get_group_policy(name) != Some(GroupPolicy::URLTest) {
        return;
    }
    // Keep the manager published through selection and its activity update.
    let published = s.group_manager.read();
    if Arc::ptr_eq(&published, captured) {
        let _ = captured.select_node_for_domain(name, ProbeDomain::Tcp, IpVersion::V4);
    }
}

/// GET /proxies/{name}/delay — live latency measurement (HEAD request
/// through the node / group members). Successful scalar measurements of an
/// unregistered ordinary leaf are display-only. Errors return 503.
pub(super) async fn get_proxy_delay(
    State(s): State<Arc<ClashState>>,
    Path(name): Path<String>,
    Query(query): Query<DelayQuery>,
) -> Response {
    let owner = Arc::clone(&s.alive_set);
    owner
        .run_external_probe(move |cancel| async move { proxy_delay(s, name, query, cancel).await })
        .await
        .unwrap_or_else(health_probe_error)
}

async fn proxy_delay(
    s: Arc<ClashState>,
    name: String,
    query: DelayQuery,
    cancel: honk_group::alive::ProbeCancellation,
) -> Response {
    let config = s.config.read().await;

    let found_node = config.nodes().find(|n| n.name == name).cloned();
    if let Some(node) = found_node {
        let (group_manager, generation, ticket) = {
            let manager = s.group_manager.read();
            let (generation, ticket) = s.alive_set.clash_node_ticket(&node, &s.runtime_registry);
            (Arc::clone(&manager), generation, ticket)
        };
        drop(config);
        let Some(entry) = s.proxy_registry.find(node.protocol()) else {
            return error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "no handler for the node protocol",
            );
        };
        let tcp = Arc::clone(&entry.tcp);
        let warmable = entry.warmable.clone();
        let measured = urltest_node_in_generation_with_feedback(
            &generation,
            &node,
            tcp.as_ref(),
            warmable.as_deref(),
            &query.url,
            query.timeout(),
            &group_manager,
            cancel.clone(),
        )
        .await;
        return match measured {
            Ok(measurement) => {
                s.alive_set.record_urltest_latency(
                    &s.runtime_registry,
                    &generation,
                    &ticket,
                    measurement,
                );
                Json(serde_json::json!({"delay": delay_ms(measurement.latency)})).into_response()
            }
            Err(e) => error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                &format!("An error occurred in the delay test: {e}"),
            ),
        };
    }

    group_delay(&s, config, &name, &query, cancel, GroupDelayView::Selected).await
}

/// GET /group/{name}/delay — clash-meta group delay test: measures every
/// member concurrently and returns `{"<memberTag>": ms, ...}`; failed
/// members are omitted (sing-box api_meta_group.go semantics). Nested
/// sub-groups are measured through their representative leaf and reported
/// under their own tag.
pub(super) async fn get_group_delay(
    State(s): State<Arc<ClashState>>,
    Path(name): Path<String>,
    Query(query): Query<DelayQuery>,
) -> Response {
    let owner = Arc::clone(&s.alive_set);
    owner
        .run_external_probe(move |cancel| async move {
            let config = s.config.read().await;
            group_delay(&s, config, &name, &query, cancel, GroupDelayView::Members).await
        })
        .await
        .unwrap_or_else(health_probe_error)
}

enum GroupDelayView {
    Selected,
    Members,
}

async fn group_delay(
    s: &ClashState,
    config: tokio::sync::RwLockReadGuard<'_, Arc<Config>>,
    name: &str,
    query: &DelayQuery,
    cancel: honk_group::alive::ProbeCancellation,
    view: GroupDelayView,
) -> Response {
    if !config.groups().any(|group| group.name == name) {
        let reason = match view {
            GroupDelayView::Selected => "proxy not found",
            GroupDelayView::Members => "group not found",
        };
        return error_response(StatusCode::NOT_FOUND, reason);
    }
    let members;
    let (group_manager, generation, leaves) = {
        let manager = s.group_manager.read();
        let registry = s.runtime_registry.read();
        members = manager.delay_test_members(name);
        let leaves = capture_delay_leaves(&s.alive_set, &members);
        (Arc::clone(&manager), Arc::clone(&registry), leaves)
    };
    if members.is_empty() && matches!(view, GroupDelayView::Selected) {
        return error_response(StatusCode::SERVICE_UNAVAILABLE, "group has no members");
    }
    drop(config);
    let results = urltest_group_with_feedback(
        &leaves,
        &generation,
        &s.runtime_registry,
        &s.proxy_registry,
        &s.alive_set,
        &query.url,
        query.timeout(),
        Arc::clone(&group_manager),
        cancel.clone(),
    )
    .await;
    if cancel.is_cancelled() {
        return error_response(StatusCode::SERVICE_UNAVAILABLE, "delay test was cancelled");
    }
    reselect_urltest(s, &group_manager, name);
    if matches!(view, GroupDelayView::Selected) {
        // The selected tag may name a subgroup; the latency belongs to its leaf.
        let current = group_manager
            .get_selector_choice(name, SelectionNetwork::Tcp)
            .or_else(|| group_manager.get_urltest_selection(name))
            .or_else(|| group_manager.get_score_selection_for_network(name, SelectionNetwork::Tcp))
            .or_else(|| members.first().map(|(tag, _)| tag.clone()));
        if let Some(current) = current
            && let Some((_, leaf)) = members.iter().find(|(tag, _)| tag == &current)
            && let Some((_, Ok(latency))) = results.iter().find(|(n, _)| n == &leaf.name)
        {
            return Json(serde_json::json!({"delay": delay_ms(*latency)})).into_response();
        }
        return error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "An error occurred in the delay test",
        );
    }
    let mut delays = serde_json::Map::new();
    for (tag, leaf) in members {
        if let Some((_, Ok(latency))) = results.iter().find(|(n, _)| n == &leaf.name) {
            delays.insert(tag, serde_json::json!(delay_ms(*latency)));
        }
    }
    Json(serde_json::Value::Object(delays)).into_response()
}

pub(super) async fn get_rules(State(s): State<Arc<ClashState>>) -> Json<serde_json::Value> {
    let config = s.config.read().await;
    let rules = config
        .routing
        .rules
        .iter()
        .map(|rule| {
            let display = config.routing.clash_rule_display(rule);
            serde_json::json!({
                "type": display.rule_type(),
                "payload": display.payload(),
                "proxy": rule.outbound.as_str(),
            })
        })
        .collect::<Vec<_>>();

    Json(serde_json::json!({"rules": rules}))
}
