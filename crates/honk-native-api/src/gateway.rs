//! Independent, opt-in native observation API.

pub(crate) mod auth;
mod body;
pub(crate) mod catalog;
pub(crate) mod config;
mod config_write;
mod connections;
mod datapath;
pub(crate) mod dns;
pub(crate) mod events;
pub(crate) mod flows;
pub(crate) mod geodata;
mod groups;
mod handlers;
mod hashed_asset;
pub(crate) mod logs;
mod management;
mod mcp;
pub(crate) mod observation;
pub(crate) mod offline;
pub(crate) mod operations;
mod pages;
pub(crate) mod probes;
pub(crate) mod providers;
pub(crate) mod routing;
pub(crate) mod secrets;
mod security;
mod server;
mod settings;
mod startup;
pub(crate) mod store;
pub(crate) mod telemetry;
mod types;
mod ui;

pub use server::NativeServer;
pub use startup::GatewayNativeApiBridge;
pub use types::{ApiError, ErrorCode};

use std::collections::{BinaryHeap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime};

use axum::extract::{Extension, Query, Request, State};
use axum::http::{StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use honk_config::{Config, experimental::NativeApiConfig};
use tokio::sync::{RwLock, watch};

use honk_core::connection_tracker::{ConnectionEntry, ConnectionTracker};
use honk_core::control::{ControlPlane, EnginePhase};
use honk_core::observe::timestamp;
use honk_core::stats::StatsManager;
use types::*;

/// Process-owned handles; constructing a router never starts observers or I/O.
pub struct NativeState {
    settings: NativeApiConfig,
    pub(crate) mcp: Option<honk_config::experimental::McpServiceConfig>,
    security: security::Security,
    /// Present only in password mode: the administrator record, the live sessions and login admission.
    pub(crate) auth: Option<Arc<auth::Auth>>,
    /// Stored geodata sources and the update schedule; absent without a state db.
    pub(crate) geodata: Option<Arc<geodata::Sources>>,
    ui: Option<ui::Ui>,
    instance_id: String,
    started_at: SystemTime,
    started: Instant,
    config: Arc<RwLock<Arc<Config>>>,
    diagnostics: honk_core::config_diagnostics::SharedDiagnostics,
    stats: Arc<StatsManager>,
    tracker: Arc<ConnectionTracker>,
    pub(crate) observation: Arc<observation::NativeObservation>,
    alive_set: Arc<honk_outbound::alive::AliveDialerSet>,
    group_manager: honk_outbound::group::SharedGroupManager,
    dns: honk_core::dns::DnsService,
    traffic_router: Arc<RwLock<honk_core::routing::Router>>,
    backend: Arc<RwLock<Box<dyn honk_core::ebpf::EbpfBackend>>>,
    janitor_telemetry: Arc<honk_core::control::janitor::JanitorTelemetry>,
    datapath_flags: Option<honk_core::mode::DatapathFlagsHandle>,
    control_tx: tokio::sync::mpsc::Sender<honk_core::control::ControlCommand>,
    runtime_registry: honk_outbound::runtime::SharedRuntimeRegistry,
    proxy_registry: Arc<honk_core::proxy::ProxyRegistry>,
    #[cfg(feature = "tailscale")]
    tailscale_manager: Option<Arc<honk_core::tailscale::TailscaleManager>>,
    phase: watch::Receiver<EnginePhase>,
    healthy: Arc<AtomicBool>,
    #[cfg(test)]
    after_generation: parking_lot::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    sample: parking_lot::RwLock<Option<TrafficSummary>>,
    cpu_percent: parking_lot::RwLock<Option<f64>>,
    connection_rates: parking_lot::RwLock<ConnectionRateSampler>,
    connection_stream_clients: Arc<AtomicUsize>,
    stream_shutdown: watch::Sender<bool>,
}

#[derive(Default)]
struct ConnectionRateSampler {
    previous_at: Option<Instant>,
    previous_bytes: HashMap<String, (u64, u64)>,
    rates: HashMap<String, (u64, u64)>,
}

impl ConnectionRateSampler {
    fn sample(&mut self, tracker: &ConnectionTracker, now: Instant) {
        let mut current_bytes = HashMap::new();
        tracker.visit(|entry, _| {
            current_bytes.insert(
                entry.id.clone(),
                (
                    entry.upload.load(Ordering::Relaxed),
                    entry.download.load(Ordering::Relaxed),
                ),
            );
        });
        let mut next_rates = HashMap::new();
        if let Some(elapsed) = self
            .previous_at
            .and_then(|previous| now.checked_duration_since(previous))
            .filter(|elapsed| !elapsed.is_zero())
        {
            let elapsed_nanos = elapsed.as_nanos();
            let rate = |bytes: u64| {
                u64::try_from(u128::from(bytes) * 1_000_000_000 / elapsed_nanos).unwrap_or(u64::MAX)
            };
            for (id, &(up, down)) in &current_bytes {
                if let Some(&(prev_up, prev_down)) = self.previous_bytes.get(id) {
                    next_rates.insert(
                        id.clone(),
                        (
                            rate(up.saturating_sub(prev_up)),
                            rate(down.saturating_sub(prev_down)),
                        ),
                    );
                }
            }
        }
        self.previous_at = Some(now);
        self.previous_bytes = current_bytes;
        self.rates = next_rates;
    }
}

impl NativeState {
    pub async fn new(
        control: &mut ControlPlane,
        listen: SocketAddr,
        started_at: SystemTime,
        started: Instant,
    ) -> anyhow::Result<Self> {
        let observation = observation::NativeObservation::attach(control).await;
        Self::with_observation(control, observation, listen, started_at, started).await
    }

    pub(crate) async fn with_observation(
        control: &mut ControlPlane,
        observation: Arc<observation::NativeObservation>,
        listen: SocketAddr,
        started_at: SystemTime,
        started: Instant,
    ) -> anyhow::Result<Self> {
        let config = control.config_handle();
        let (settings, mcp, geodata_file, clash_secret, data_dir) = {
            let config = config.read().await;
            (
                config.experimental.native_api.clone(),
                config.mcp.clone(),
                config.assets.geodata.clone(),
                config.experimental.clash_api.secret.clone(),
                std::path::PathBuf::from(&config.global.data_dir),
            )
        };
        for (api, secret) in [
            ("native_api", &settings.secret),
            ("clash_api", &clash_secret),
        ] {
            if !secret.is_empty() && secret.len() < secrets::MIN_MASKED_SECRET {
                tracing::warn!(
                    api,
                    "listener secret shorter than {} bytes is not masked in native API responses",
                    secrets::MIN_MASKED_SECRET
                );
            }
        }
        // Password mode needs its record before the listener answers anything.
        let auth = if settings.password_auth {
            let db = control.state_db();
            Some(Arc::new(
                tokio::task::spawn_blocking(move || {
                    let db = match db {
                        Some(db) => db,
                        None => Arc::new(honk_core::state::StateDb::open(&data_dir).map_err(
                            |error| {
                                anyhow::anyhow!(
                                    "native API password login needs the state db: {error}"
                                )
                            },
                        )?),
                    };
                    auth::Auth::open(db).map_err(|error| {
                        anyhow::anyhow!(
                            "native API password login cannot use the state db: {error}"
                        )
                    })
                })
                .await??,
            ))
        } else {
            None
        };
        let geodata = match control.state_db() {
            Some(db) => match geodata::Sources::open(db, &settings, &geodata_file) {
                Ok(sources) => Some(Arc::new(sources)),
                Err(error @ geodata::SourcesError::ScheduleUnavailable) => return Err(error.into()),
                Err(geodata::SourcesError::Storage(error)) => {
                    tracing::warn!(
                        %error,
                        "geodata settings cannot be stored; geodata sources are not configurable"
                    );
                    None
                }
            },
            None => None,
        };
        observation.telemetry.discover().await;
        let phase = control.observe_phase();
        observation.configuration.attach_phase(phase.clone());
        Ok(Self {
            security: security::Security::new(&settings, listen),
            auth,
            geodata,
            ui: ui::load(&settings.ui).await?,
            settings,
            mcp,
            instance_id: observation.core.instance_id.clone(),
            observation,
            alive_set: control.alive_set(),
            group_manager: control.group_manager(),
            dns: control.dns_service(),
            traffic_router: control.traffic_router(),
            backend: control.ebpf_handle(),
            janitor_telemetry: control.janitor_telemetry_handle(),
            datapath_flags: control.datapath_flags_handle(),
            control_tx: control.command_sender(),
            runtime_registry: control.runtime_registry(),
            proxy_registry: control.proxy_registry(),
            #[cfg(feature = "tailscale")]
            tailscale_manager: control.tailscale_manager().cloned(),
            started_at,
            started,
            config,
            diagnostics: control.diagnostics_handle(),
            stats: control.stats_handle(),
            tracker: control.connection_tracker(),
            phase,
            #[cfg(test)]
            after_generation: parking_lot::Mutex::new(None),
            healthy: control.datapath_health_handle(),
            sample: parking_lot::RwLock::new(None),
            cpu_percent: parking_lot::RwLock::new(None),
            connection_rates: parking_lot::RwLock::new(ConnectionRateSampler::default()),
            connection_stream_clients: Arc::new(AtomicUsize::new(0)),
            stream_shutdown: watch::channel(false).0,
        })
    }

    pub(super) fn sample_connection_rates(&self, now: Instant) {
        self.connection_rates.write().sample(&self.tracker, now);
    }

    pub(super) fn shutdown_streams(&self) {
        let _ = self.stream_shutdown.send(true);
    }

    /// Who owns the operations this listener's callers start: the administrator when a credential protects the
    /// listener, the anonymous loopback caller otherwise. Sessions are not principals: an operation survives logout.
    pub(crate) fn principal(&self) -> &'static str {
        if self.settings.credentialed() {
            "control"
        } else {
            "anonymous"
        }
    }

    /// The bearer token a request carries, for the endpoints that need to name a session.
    pub(crate) fn security_bearer<'a>(
        &self,
        request: &'a axum::extract::Request,
    ) -> Option<&'a str> {
        self.security.bearer(request)
    }

    /// The authentication mode this listener runs in, as discovery reports it.
    pub(crate) fn auth_discovery(&self) -> types::AuthDiscovery {
        match &self.auth {
            Some(auth) => types::AuthDiscovery {
                mode: "password",
                setup_required: auth.store.setup_required(),
                anonymous_loopback: false,
                anonymous: false,
            },
            None => types::AuthDiscovery {
                mode: "token",
                setup_required: false,
                anonymous_loopback: self.security.anonymous_loopback(),
                anonymous: self.security.anonymous(),
            },
        }
    }

    pub(crate) fn require_running(&self) -> Result<(), ApiError> {
        match *self.phase.borrow() {
            EnginePhase::Running if self.healthy.load(Ordering::Acquire) => Ok(()),
            _ => Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                ErrorCode::TemporarilyUnavailable,
                "Engine is not ready for this operation",
                None,
            )),
        }
    }
}

/// The peer address of the accepted socket. Never derived from a header: a proxy cannot claim to be private.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Peer(pub(crate) IpAddr);

impl Peer {
    /// Loopback, RFC 1918, RFC 4193 ULA and link-local peers may claim an uninitialized account.
    pub(crate) fn may_set_up(self) -> bool {
        match self.0 {
            IpAddr::V4(ip) => ip.is_loopback() || ip.is_private() || ip.is_link_local(),
            IpAddr::V6(ip) => {
                ip.is_loopback()
                    || (ip.segments()[0] & 0xfe00) == 0xfc00
                    || (ip.segments()[0] & 0xffc0) == 0xfe80
            }
        }
    }
}

pub fn router(state: Arc<NativeState>) -> Router {
    let mut router = handlers::routes();
    if let Some(mcp_cfg) = state
        .mcp
        .as_ref()
        .filter(|m| m.enabled && m.listen.is_empty())
    {
        router = router.route(&mcp_cfg.path, mcp::route());
    }
    let router = if state.settings.ui.is_empty() {
        router.fallback(not_found)
    } else {
        router.fallback(ui_fallback)
    };
    router
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(&state),
            observation_request,
        ))
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(&state),
            security::boundary,
        ))
        .with_state(state)
}

/// Standalone router exposing ONLY the configured MCP Streamable HTTP endpoint
/// (used when `services[type="mcp"].listen` specifies a dedicated socket).
pub fn mcp_only_router(state: Arc<NativeState>) -> Router {
    let path = state
        .mcp
        .as_ref()
        .map(|m| m.path.as_str())
        .unwrap_or("/mcp");
    Router::new()
        .route(path, mcp::route())
        .fallback(not_found)
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(&state),
            observation_request,
        ))
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(&state),
            security::boundary,
        ))
        .with_state(state)
}

async fn observation_request(
    State(state): State<Arc<NativeState>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let get = request.method() == axum::http::Method::GET;
    let path = request.uri().path();
    let demand = if matches!(path, "/api/v1/flows")
        || path
            .strip_prefix("/api/v1/flows/")
            .is_some_and(|id| !id.is_empty() && !id.contains('/'))
    {
        settings::Demand::FLOWS
    } else if path == "/api/v1/dns/log" {
        settings::Demand::DNS_LOG
    } else {
        settings::Demand::NONE
    };
    let poll = get && demand != settings::Demand::NONE;
    let response = next.run(request).await;
    if poll && response.status().is_success() {
        state.observation.settings.renew(&state.observation, demand);
    }
    response
}

async fn ui_fallback(
    State(state): State<Arc<NativeState>>,
    Extension(id): Extension<RequestId>,
    request: Request,
) -> Response {
    if matches!(request.uri().path(), "/" | "/ui") || request.uri().path().starts_with("/ui/") {
        return state
            .ui
            .as_ref()
            .expect("configured UI was validated at startup")
            .serve(request)
            .await;
    }
    error(
        StatusCode::NOT_FOUND,
        ErrorCode::ResourceNotFound,
        "Resource not found",
        &id,
    )
    .into_response()
}

fn error(status: StatusCode, code: ErrorCode, message: &'static str, id: &RequestId) -> ApiError {
    ApiError::new(status, code, message, Some(id.0.clone()))
}

async fn not_found(Extension(id): Extension<RequestId>) -> Response {
    error(
        StatusCode::NOT_FOUND,
        ErrorCode::ResourceNotFound,
        "Resource not found",
        &id,
    )
    .into_response()
}

fn parse_query(
    uri: &Uri,
    allowed: &[&str],
    id: &RequestId,
) -> Result<HashMap<String, String>, ApiError> {
    let Query(pairs) =
        Query::<Vec<(String, String)>>::try_from_uri(uri).map_err(|_| invalid_query(id))?;
    let mut values = HashMap::with_capacity(pairs.len());
    for (key, value) in pairs {
        if !allowed.contains(&key.as_str()) || values.insert(key, value).is_some() {
            return Err(invalid_query(id));
        }
    }
    Ok(values)
}

fn invalid_query(id: &RequestId) -> ApiError {
    error(
        StatusCode::BAD_REQUEST,
        ErrorCode::InvalidRequest,
        "Invalid query parameters",
        id,
    )
}

fn full_detail(values: &HashMap<String, String>, id: &RequestId) -> Result<bool, ApiError> {
    match values
        .get("detail")
        .map(String::as_str)
        .unwrap_or("summary")
    {
        "summary" => Ok(false),
        "full" => Ok(true),
        _ => Err(invalid_query(id)),
    }
}

async fn runtime(state: &NativeState, uri: &Uri, id: &RequestId) -> Result<Response, ApiError> {
    let query = parse_query(uri, &["detail"], id)?;
    let full = full_detail(&query, id)?;
    let (
        generation,
        phase,
        healthy,
        reloading,
        activated_at,
        config_revision,
        last_reload,
        datapath_observation,
        degradations,
    ) = {
        let _config = state.config.read().await;
        let generation = state.diagnostics.read().generation;
        #[cfg(test)]
        {
            let hook = state.after_generation.lock().take();
            if let Some(hook) = hook {
                hook();
            }
        }
        let phase = *state.phase.borrow();
        (
            generation,
            phase,
            state.healthy.load(Ordering::Acquire),
            state.observation.core.reloading(),
            state.observation.core.activated_at(generation),
            state.observation.configuration.sources.revision(),
            state.observation.configuration.last_reload(),
            state.backend.read().await.observe_datapath(),
            // Reload updates these under the config writer, like the generation.
            state.observation.degradations.snapshot(),
        )
    };
    let lifecycle = match phase {
        EnginePhase::Starting => "starting",
        EnginePhase::Running if !healthy => "degraded",
        EnginePhase::Running if reloading => "reloading",
        EnginePhase::Running => "running",
        EnginePhase::Draining => "draining",
        EnginePhase::Failed => "failed",
    };
    let traffic = state
        .sample
        .read()
        .clone()
        .unwrap_or_else(|| TrafficSummary {
            scope: "visible",
            observed_by: "userspace",
            counter_since: Some(timestamp(state.stats.counter_since())),
            sampled_at: None,
            connections: TrafficConnections {
                tcp: None,
                udp: None,
                total: None,
            },
            bytes: TrafficBytes {
                upload: None,
                download: None,
            },
            rates: None,
        });
    Ok(Json(Runtime {
        observed_at: timestamp(SystemTime::now()),
        instance_id: state.instance_id.clone(),
        lifecycle: Lifecycle {
            state: lifecycle,
            started_at: Some(timestamp(state.started_at)),
            uptime_seconds: Some(state.started.elapsed().as_secs().to_string()),
        },
        generation: Generation {
            active_id: format!("{}:{generation}", state.instance_id),
            config_revision,
            state: if reloading { "reloading" } else { "active" },
            activated_at: activated_at.map(timestamp),
        },
        datapath: datapath::summary(&datapath_observation, &state.instance_id, healthy),
        traffic,
        process: Process {
            pid: full.then_some(std::process::id()),
            cpu_percent: *state.cpu_percent.read(),
        },
        last_reload,
        degradations: degradations
            .into_iter()
            .map(|entry| Degradation {
                code: entry.issue.code,
                message: entry.issue.message,
                details: match entry.rule {
                    Some(rule) => serde_json::json!({ "reason": entry.issue.reason, "rule": rule }),
                    None => serde_json::json!({ "reason": entry.issue.reason }),
                },
                component: entry.component.id(),
                since: timestamp(entry.since),
            })
            .collect(),
    })
    .into_response())
}

struct Candidate {
    observed: Instant,
    tcp: bool,
    value: Connection,
}
impl PartialEq for Candidate {
    fn eq(&self, other: &Self) -> bool {
        self.observed == other.observed && self.value.id == other.value.id
    }
}
impl Eq for Candidate {}
impl PartialOrd for Candidate {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Candidate {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        other
            .observed
            .cmp(&self.observed)
            .then_with(|| self.value.id.cmp(&other.value.id))
    }
}

fn connection(
    state: &NativeState,
    entry: &ConnectionEntry,
    uid: Option<u32>,
    full: bool,
) -> Connection {
    let evidence = entry
        .native_flow_id
        .as_deref()
        .and_then(|id| state.observation.core.flows.connection_evidence(id));
    let rates = state.connection_rates.read().rates.get(&entry.id).copied();
    Connection {
        id: entry.id.clone(),
        flow_id: entry.native_flow_id.clone(),
        pname: entry.process.clone(),
        process_path: entry.process_path.clone(),
        uid,
        state: "active",
        src: full.then(|| entry.source.clone()),
        dst: full.then(|| entry.destination.clone()),
        domain: full.then(|| entry.domain.clone()),
        outbound: entry.routed_outbound.clone(),
        chain: evidence
            .as_ref()
            .map(|value| value.chain.clone())
            .unwrap_or_default(),
        chain_source: evidence
            .as_ref()
            .map_or("unknown", |value| value.chain_source),
        rule_id: evidence.as_ref().and_then(|value| value.rule_id.clone()),
        rule_expression: evidence
            .as_ref()
            .and_then(|value| value.rule_expression.clone()),
        rule_source: evidence
            .as_ref()
            .map_or(honk_core::observe::vocab::RuleSource::Unknown, |value| {
                value.rule_source
            }),
        ingress: None,
        domain_source: evidence.as_ref().and_then(|value| value.domain_source),
        started_at: evidence.map(|value| value.started_at),
        observed_by: "userspace",
        upload_bytes: Some(entry.upload.load(Ordering::Relaxed).to_string()),
        download_bytes: Some(entry.download.load(Ordering::Relaxed).to_string()),
        upload_bytes_per_second: rates.map(|(up, _)| up.to_string()),
        download_bytes_per_second: rates.map(|(_, down)| down.to_string()),
    }
}

struct ConnectionsFilter {
    full: bool,
    kind: String,
    source: Option<IpAddr>,
    limit: usize,
}

impl ConnectionsFilter {
    fn from_query(query: &HashMap<String, String>, id: &RequestId) -> Result<Self, ApiError> {
        let full = full_detail(query, id)?;
        let kind = query.get("type").map(String::as_str).unwrap_or("all");
        if !matches!(kind, "all" | "tcp" | "udp") {
            return Err(invalid_query(id));
        }
        let source = query
            .get("src")
            .map(|value| value.parse::<IpAddr>().map(|ip| ip.to_canonical()))
            .transpose()
            .map_err(|_| invalid_query(id))?;
        let limit = pages::limit(query, id)?;
        Ok(Self {
            full,
            kind: kind.to_owned(),
            source,
            limit,
        })
    }
}

fn snapshot_connections_json(
    state: &NativeState,
    filter: &ConnectionsFilter,
) -> Result<serde_json::Value, ApiError> {
    let mut total_tcp = 0;
    let mut total_udp = 0;
    let mut selected: BinaryHeap<Candidate> = BinaryHeap::with_capacity(filter.limit);
    state.tracker.visit(|entry, uid| {
        let tcp = match entry.network.as_str() {
            "tcp" => true,
            "udp" => false,
            _ => return,
        };
        if (filter.kind != "all" && filter.kind != entry.network)
            || filter.source.is_some_and(|ip| {
                entry
                    .source
                    .parse::<SocketAddr>()
                    .ok()
                    .map(|addr| addr.ip().to_canonical())
                    != Some(ip)
            })
        {
            return;
        }
        if tcp {
            total_tcp += 1;
        } else {
            total_udp += 1;
        }
        if selected.len() == filter.limit {
            let worst = selected.peek().expect("nonzero limit");
            if entry.start_time < worst.observed
                || (entry.start_time == worst.observed && entry.id >= worst.value.id)
            {
                return;
            }
            selected.pop();
        }
        selected.push(Candidate {
            observed: entry.start_time,
            tcp,
            value: connection(state, entry, uid, filter.full),
        });
    });
    let truncated = total_tcp + total_udp > selected.len() as u64;
    let mut tcp = Vec::new();
    let mut udp = Vec::new();
    for entry in selected.into_sorted_vec() {
        if entry.tcp {
            tcp.push(entry.value);
        } else {
            udp.push(entry.value);
        }
    }
    let response = ConnectionList {
        observed_at: timestamp(SystemTime::now()),
        instance_id: state.instance_id.clone(),
        visibility: "partial",
        truncated,
        tcp,
        udp,
        total_tcp,
        total_udp,
    };
    config::administrative_projection(state, serde_json::json!(response))
}

fn connections(state: &NativeState, uri: &Uri, id: &RequestId) -> Result<Response, ApiError> {
    let query = parse_query(uri, &["type", "src", "limit", "detail"], id)?;
    let filter = ConnectionsFilter::from_query(&query, id)?;
    Ok(Json(snapshot_connections_json(state, &filter)?).into_response())
}

const MAX_CONNECTION_STREAMS: usize = 16;
const MIN_CONNECTION_STREAM_INTERVAL_MS: u64 = 200;
const MAX_CONNECTION_STREAM_INTERVAL_MS: u64 = 60_000;
const DEFAULT_CONNECTION_STREAM_INTERVAL_MS: u64 = 1_000;

struct ConnectionStreamGuard(Arc<AtomicUsize>);

impl Drop for ConnectionStreamGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_connection_stream(
    clients: &Arc<AtomicUsize>,
    id: &RequestId,
) -> Result<ConnectionStreamGuard, ApiError> {
    let mut current = clients.load(Ordering::Acquire);
    loop {
        if current >= MAX_CONNECTION_STREAMS {
            return Err(error(
                StatusCode::TOO_MANY_REQUESTS,
                ErrorCode::RateLimited,
                "Too many connection stream subscribers",
                id,
            ));
        }
        match clients.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return Ok(ConnectionStreamGuard(Arc::clone(clients))),
            Err(observed) => current = observed,
        }
    }
}

fn sse_frame(event: &str, payload: &serde_json::Value) -> bytes::Bytes {
    let json = serde_json::to_string(payload).expect("SSE payload is serializable");
    bytes::Bytes::from(format!("event: {event}\ndata: {json}\n\n"))
}

struct ConnectionStreamState {
    _guard: ConnectionStreamGuard,
    state: Arc<NativeState>,
    filter: ConnectionsFilter,
    stop: watch::Receiver<bool>,
    tick: tokio::time::Interval,
    heartbeat: tokio::time::Interval,
    pending: std::collections::VecDeque<bytes::Bytes>,
}

fn connections_stream(
    state: Arc<NativeState>,
    request: &Request,
    id: &RequestId,
) -> Result<Response, ApiError> {
    if !events::http::accepts_events(request.headers()) {
        return Err(invalid_query(id));
    }
    let query = parse_query(
        request.uri(),
        &["type", "src", "limit", "detail", "interval_ms"],
        id,
    )?;
    let filter = ConnectionsFilter::from_query(&query, id)?;
    let interval_ms = match query.get("interval_ms") {
        Some(raw) => {
            let value = raw.parse::<u64>().map_err(|_| invalid_query(id))?;
            if !(MIN_CONNECTION_STREAM_INTERVAL_MS..=MAX_CONNECTION_STREAM_INTERVAL_MS)
                .contains(&value)
            {
                return Err(invalid_query(id));
            }
            value
        }
        None => DEFAULT_CONNECTION_STREAM_INTERVAL_MS,
    };
    let guard = try_acquire_connection_stream(&state.connection_stream_clients, id)?;
    let ready = sse_frame(
        "stream.ready",
        &serde_json::json!({
            "instance_id": state.instance_id,
            "observed_at": timestamp(SystemTime::now()),
        }),
    );
    let initial = snapshot_connections_json(&state, &filter)?;
    let initial_frame = sse_frame("connections.snapshot", &initial);
    let stop = state.stream_shutdown.subscribe();
    let interval = Duration::from_millis(interval_ms);
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + interval, interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut heartbeat = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(15),
        Duration::from_secs(15),
    );
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut pending = std::collections::VecDeque::with_capacity(2);
    pending.push_back(ready);
    pending.push_back(initial_frame);
    let stream = futures::stream::unfold(
        ConnectionStreamState {
            _guard: guard,
            state,
            filter,
            stop,
            tick,
            heartbeat,
            pending,
        },
        |mut s| async move {
            if *s.stop.borrow() {
                return None;
            }
            if let Some(frame) = s.pending.pop_front() {
                return Some((Ok::<_, std::convert::Infallible>(frame), s));
            }
            tokio::select! {
                biased;
                _ = s.stop.changed() => None,
                _ = s.tick.tick() => {
                    let snapshot = snapshot_connections_json(&s.state, &s.filter).ok()?;
                    Some((Ok(sse_frame("connections.snapshot", &snapshot)), s))
                }
                _ = s.heartbeat.tick() => {
                    Some((Ok(bytes::Bytes::from_static(b": keepalive\n\n")), s))
                }
            }
        },
    );
    Ok((
        [
            (axum::http::header::CONTENT_TYPE, "text/event-stream"),
            (axum::http::header::CACHE_CONTROL, "no-store"),
            (
                axum::http::header::HeaderName::from_static("x-content-type-options"),
                "nosniff",
            ),
            (
                axum::http::header::HeaderName::from_static("x-accel-buffering"),
                "no",
            ),
        ],
        axum::body::Body::from_stream(stream),
    )
        .into_response())
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeModePutBody {
    mode: String,
}

fn runtime_mode_response(snapshot: &honk_core::mode::ModeState) -> serde_json::Value {
    serde_json::json!({
        "observed_at": timestamp(SystemTime::now()),
        "mode": snapshot.mode,
        "mode_list": snapshot.modes(),
    })
}

fn runtime_mode(state: &NativeState, uri: &Uri, id: &RequestId) -> Result<Response, ApiError> {
    parse_query(uri, &[], id)?;
    let Some(flags) = state.datapath_flags.as_ref() else {
        return Err(error(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::TemporarilyUnavailable,
            "Runtime mode is unavailable",
            id,
        ));
    };
    let snapshot = flags.snapshot();
    Ok(Json(runtime_mode_response(&snapshot)).into_response())
}

async fn set_runtime_mode(
    state: &NativeState,
    request: Request,
    id: &RequestId,
) -> Result<Response, ApiError> {
    parse_query(request.uri(), &[], id)?;
    state.require_running()?;
    config::json_type(&request)?;
    let bytes = body::buffered(request.into_body()).await;
    let body: RuntimeModePutBody = body::decode(&bytes, || {
        error(
            StatusCode::BAD_REQUEST,
            ErrorCode::InvalidRequest,
            "Request body must be JSON object {\"mode\": string}",
            id,
        )
    })?;
    if body.mode.is_empty() || body.mode.len() > 256 || body.mode.chars().any(char::is_control) {
        return Err(error(
            StatusCode::BAD_REQUEST,
            ErrorCode::InvalidRequest,
            "Runtime mode must be a non-empty string",
            id,
        ));
    }
    let updated = honk_core::control::client::ControlClient::new(state.control_tx.clone())
        .mode(honk_core::control::client::ModeRequest::ClashMode(
            body.mode,
        ))
        .await
        .map_err(|err| match err {
            honk_core::control::client::ControlError::Unsupported => error(
                StatusCode::UNPROCESSABLE_ENTITY,
                ErrorCode::UnsupportedValue,
                "Unsupported runtime mode",
                id,
            ),
            _ => error(
                StatusCode::SERVICE_UNAVAILABLE,
                ErrorCode::TemporarilyUnavailable,
                "Runtime mode transition is unavailable",
                id,
            ),
        })?;
    tracing::info!(
        mode = updated.mode.as_str(),
        message = "Runtime mode updated"
    );
    state
        .observation
        .events
        .publish("runtime.updated", serde_json::json!({}), None);
    Ok(Json(runtime_mode_response(&updated)).into_response())
}

#[cfg(test)]
mod tests {
    use super::server::sample_traffic;
    use super::*;
    use std::time::Duration;

    pub(crate) fn run_local_schedule_test(name: &str) -> bool {
        let (_, name) = name
            .split_once("::")
            .expect("test module path includes its crate");
        const CHILD: &str = "HONK_LOCAL_SCHEDULE_TEST";
        if std::env::var(CHILD).as_deref() == Ok(name) {
            return false;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, name)
            .env("TZ", "EST5EDT,M3.2.0/2,M11.1.0/2")
            .output()
            .unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        true
    }

    pub(super) async fn state() -> Arc<NativeState> {
        let mut config = Config::default();
        config.global.nfqueue_enable = false;
        config.experimental.native_api.enabled = true;
        config.experimental.native_api.allow_anonymous_loopback = true;
        config.ensure_builtin_nodes();
        let resolver = honk_core::dns::DnsResolver::new(&config.dns).unwrap();
        let forwarder = resolver.forwarder();
        let mut control = ControlPlane::new(
            config,
            Box::new(honk_core::ebpf::mock::MockEbpfBackend::new()),
            honk_core::routing::Router::new(&[], "direct").unwrap(),
            Arc::new(honk_core::proxy::ProxyRegistry::default_resolver().unwrap()),
            resolver,
            forwarder,
        )
        .unwrap();
        let state = NativeState::new(
            &mut control,
            "127.0.0.1:9080".parse().unwrap(),
            SystemTime::now(),
            Instant::now(),
        )
        .await
        .unwrap();
        control.publish_phase(EnginePhase::Running);
        Arc::new(state)
    }

    async fn runtime_body(state: &NativeState) -> serde_json::Value {
        let response = runtime(
            state,
            &"/api/v1/runtime".parse().unwrap(),
            &RequestId("test".into()),
        )
        .await
        .unwrap();
        serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn runtime_reports_reloading_and_activation_time() {
        let state = state().await;
        let idle = runtime_body(&state).await;
        assert_eq!(idle["generation"]["state"], "active");
        let started = idle["generation"]["activated_at"]
            .as_str()
            .expect("startup generation has an activation time")
            .to_owned();
        let reloading = state.observation.core.begin_reload();
        let during = runtime_body(&state).await;
        assert_eq!(during["lifecycle"]["state"], "reloading");
        assert_eq!(during["generation"]["state"], "reloading");
        assert_eq!(during["generation"]["activated_at"], started.as_str());
        drop(reloading);
        {
            let _writer = state.config.write().await;
            state.diagnostics.write().generation = 1;
        }
        let uncommitted = runtime_body(&state).await;
        assert!(uncommitted["generation"]["activated_at"].is_null());
        state
            .observation
            .core
            .committed(state.observation.core.catalog.snapshot(), 0, 1);
        let after = runtime_body(&state).await;
        assert_eq!(after["lifecycle"]["state"], "running");
        assert_eq!(after["generation"]["state"], "active");
        assert!(after["generation"]["activated_at"].as_str().unwrap() >= started.as_str());
    }

    #[tokio::test]
    async fn runtime_lists_degradations_and_announces_changes() {
        use honk_core::degradations::{Component, Issue};
        let state = state().await;
        state.observation.attach_for_test();
        assert_eq!(
            runtime_body(&state).await["degradations"],
            serde_json::json!([])
        );
        let updates = || {
            state
                .observation
                .events
                .buffered_kinds()
                .into_iter()
                .filter(|kind| *kind == "runtime.updated")
                .count()
        };
        let before = updates();
        state.observation.degradations.set(
            Component::Persistence,
            Issue {
                code: "persistence_unavailable",
                message: "Lost.",
                reason: "unsafe",
            },
        );
        assert_eq!(updates(), before + 1);
        let body = runtime_body(&state).await;
        let entry = &body["degradations"][0];
        assert_eq!(entry["component"], "persistence");
        assert_eq!(entry["code"], "persistence_unavailable");
        assert_eq!(entry["message"], "Lost.");
        assert_eq!(entry["details"]["reason"], "unsafe");
        assert!(chrono::DateTime::parse_from_rfc3339(entry["since"].as_str().unwrap()).is_ok());
        assert_eq!(body["lifecycle"]["state"], "running");
    }

    /// The documented API shape of an interface binding degradation.
    #[cfg(feature = "ebpf")]
    #[tokio::test]
    async fn runtime_projects_the_interface_binding_degradation() {
        let state = state().await;
        state.observation.attach_for_test();
        honk_core::ebpf::interface::status::publish(
            &state.observation.degradations,
            Some(honk_core::ebpf::interface::status::EntryState::Unsupported),
        );
        let body = runtime_body(&state).await;
        let entry = &body["degradations"][0];
        assert_eq!(entry["component"], "interface_binding");
        assert_eq!(entry["code"], "interface_binding_incomplete");
        assert_eq!(entry["details"]["reason"], "unsupported_type");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn native_snapshot_fences_generation_and_health() {
        let state = state().await;
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        *state.after_generation.lock() = Some(Box::new(move || {
            entered_tx.send(()).unwrap();
            release_rx.recv_timeout(Duration::from_secs(30)).unwrap();
        }));
        let read_state = Arc::clone(&state);
        let reader = tokio::spawn(async move { runtime_body(&read_state).await });
        entered_rx.await.unwrap();
        let commit = async {
            let writer = state.config.write().await;
            state.diagnostics.write().generation = 1;
            drop(writer);
            state.healthy.store(false, Ordering::Release);
        };
        tokio::pin!(commit);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut commit)
                .await
                .is_err()
        );
        release_tx.send(()).unwrap();
        let before = reader.await.unwrap();
        commit.await;
        let after = runtime_body(&state).await;
        assert!(
            before["generation"]["active_id"]
                .as_str()
                .unwrap()
                .ends_with(":0")
        );
        assert_eq!(before["lifecycle"]["state"], "running");
        assert!(
            after["generation"]["active_id"]
                .as_str()
                .unwrap()
                .ends_with(":1")
        );
        assert_eq!(after["lifecycle"]["state"], "degraded");
    }

    #[tokio::test(start_paused = true)]
    async fn native_sampler_reset_and_overflow_are_unknown() {
        let state = state().await;
        let (upload, _) = state
            .stats
            .byte_counters("first", honk_core::stats::OutboundKind::Node);
        upload.store_for_test(100);
        let (stop, receiver) = watch::channel(false);
        let sampler = tokio::spawn(sample_traffic(Arc::clone(&state), receiver));
        while state.sample.read().is_none() {
            tokio::task::yield_now().await;
        }
        assert!(state.sample.read().as_ref().unwrap().rates.is_none());
        upload.store_for_test(50);
        tokio::time::advance(Duration::from_secs(1)).await;
        while state
            .sample
            .read()
            .as_ref()
            .unwrap()
            .bytes
            .upload
            .as_deref()
            != Some("50")
        {
            tokio::task::yield_now().await;
        }
        assert!(state.sample.read().as_ref().unwrap().rates.is_none());
        state
            .stats
            .record_bytes("second", honk_core::stats::OutboundKind::Node, u64::MAX, 0);
        tokio::time::advance(Duration::from_secs(1)).await;
        while state.sample.read().as_ref().unwrap().bytes.upload.is_some() {
            tokio::task::yield_now().await;
        }
        assert!(state.sample.read().as_ref().unwrap().rates.is_none());
        stop.send(true).unwrap();
        sampler.await.unwrap();
    }

    #[test]
    fn cpu_percent_is_one_cpu_scaled_and_unknown_without_forward_time() {
        let start = Instant::now();
        let later = start + Duration::from_secs(2);
        let percent = |cpu: u64| {
            super::server::cpu_percent(
                (start, Duration::from_millis(500)),
                (later, Duration::from_millis(cpu)),
            )
        };
        assert_eq!(percent(1_500), Some(50.0));
        assert_eq!(percent(4_500), Some(200.0));
        assert_eq!(percent(500), Some(0.0));
        assert_eq!(percent(499), None);
        let same = (start, Duration::from_secs(1));
        assert_eq!(super::server::cpu_percent(same, same), None);
        assert_eq!(
            super::server::cpu_percent((later, Duration::ZERO), (start, Duration::from_secs(1))),
            None
        );
    }

    #[tokio::test]
    async fn runtime_reports_the_sampled_cpu_percent() {
        let state = state().await;
        assert!(runtime_body(&state).await["process"]["cpu_percent"].is_null());
        *state.cpu_percent.write() = Some(137.5);
        assert_eq!(runtime_body(&state).await["process"]["cpu_percent"], 137.5);
    }

    #[tokio::test(start_paused = true)]
    async fn native_sampler_measures_cpu_after_two_samples() {
        let state = state().await;
        let (stop, receiver) = watch::channel(false);
        let sampler = tokio::spawn(sample_traffic(Arc::clone(&state), receiver));
        while state.sample.read().is_none() {
            tokio::task::yield_now().await;
        }
        assert!(state.cpu_percent.read().is_none());
        // A tick writes the sample and cpu_percent without awaiting in between.
        *state.sample.write() = None;
        std::thread::sleep(Duration::from_millis(5));
        tokio::time::advance(Duration::from_secs(1)).await;
        while state.sample.read().is_none() {
            tokio::task::yield_now().await;
        }
        assert!(state.cpu_percent.read().is_some());
        stop.send(true).unwrap();
        sampler.await.unwrap();
    }

    #[tokio::test]
    async fn setting_capabilities_report_patch_bounds_not_current_values() {
        let state = state().await;
        let request = axum::http::Request::patch("/api/v1/runtime/settings")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                r#"{"flows":{"max_flows":64,"retention_seconds":60}}"#,
            ))
            .unwrap();
        settings::patch(&state, request, &RequestId("test".into()))
            .await
            .unwrap();
        let resources = &types::capabilities(&state).await["resources"];
        let flows = &resources["flows"];
        assert_eq!(flows["min_flows"], 64);
        assert_eq!(flows["max_flows"], 1024);
        assert_eq!(flows["retention_seconds"], 300);
        assert_eq!(resources["logs"]["min_buffered_records"], 64);
        assert_eq!(
            resources["logs"]["filters"],
            serde_json::json!(["level", "target"])
        );
        assert_eq!(resources["dns_log"]["min_records"], 64);
    }

    #[tokio::test]
    async fn flow_capability_scopes_include_dns_intercept_coverage() {
        let state = state().await;
        let flows = &types::capabilities(&state).await["resources"]["flows"];
        assert_eq!(
            flows["scopes"],
            serde_json::json!(["userspace_tcp", "userspace_udp", "dns_intercept"])
        );
    }

    #[tokio::test]
    async fn memory_capability_lists_metrics_before_the_first_sample() {
        let state = state().await;
        let metrics = &types::capabilities(&state).await["resources"]["runtime_memory"]["metrics"];
        assert!(
            metrics
                .as_array()
                .unwrap()
                .contains(&serde_json::json!("process.rss_bytes"))
        );
    }

    #[tokio::test]
    async fn observed_at_uses_the_shared_millisecond_format() {
        let state = state().await;
        let response = settings::get(
            &state,
            &"/api/v1/runtime/settings".parse().unwrap(),
            &RequestId("test".into()),
        )
        .await
        .unwrap();
        let settings: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap();
        for observed in [
            &types::capabilities(&state).await["observed_at"],
            &settings["observed_at"],
        ] {
            let observed = observed.as_str().unwrap();
            let parsed = chrono::DateTime::parse_from_rfc3339(observed).unwrap();
            assert_eq!(observed, timestamp(parsed.into()));
        }
    }

    #[tokio::test]
    async fn x_honk_tailscale_status_endpoint_reports_instances() {
        use tower::ServiceExt as _;

        let state = state().await;
        let app = router(state).layer(axum::Extension(Peer("127.0.0.1".parse().unwrap())));
        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/x-honk/tailscale")
                    .header("host", "127.0.0.1:9080")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(body["instances"].is_array());
    }

    #[cfg(feature = "tailscale")]
    #[tokio::test]
    async fn x_honk_tailscale_exit_node_and_reauth_routes() {
        use tower::ServiceExt as _;

        let mut cfg = Config::default();
        cfg.global.nfqueue_enable = false;
        cfg.experimental.native_api.enabled = true;
        cfg.experimental.native_api.allow_anonymous_loopback = true;
        cfg.tailscales
            .push(honk_config::tailscale::TailscaleConfig {
                name: "ts0".into(),
                control_url: "http://127.0.0.1:9".into(),
                auth_key: None,
                ephemeral: true,
                hostname: Some("honk-api-test".into()),
                accept_routes: false,
                exit_node: Some("old-exit".into()),
                advertise_exit_node: false,
                advertise_routes: Vec::new(),
                advertise_tags: vec!["tag:api".into()],
                detour: None,
                id: honk_config::tailscale::TailscaleConfig::derive_id(
                    "ts0",
                    "http://127.0.0.1:9",
                    Some("honk-api-test"),
                    true,
                    None,
                ),
                ..Default::default()
            });
        cfg.ensure_builtin_nodes();
        let manager = honk_core::tailscale::TailscaleManager::start_all_with_transport(
            &cfg,
            None,
            None,
            Arc::new(|_| {}),
            Arc::new(|ts| {
                Arc::new(honk_core::tailscale::CoreTailscaleTransport::new(
                    ts.detour.clone(),
                ))
            }),
        )
        .await
        .unwrap();

        let resolver = honk_core::dns::DnsResolver::new(&cfg.dns).unwrap();
        let forwarder = resolver.forwarder();
        let mut control = ControlPlane::new(
            cfg,
            Box::new(honk_core::ebpf::mock::MockEbpfBackend::new()),
            honk_core::routing::Router::new(&[], "direct").unwrap(),
            Arc::new(honk_core::proxy::ProxyRegistry::default_resolver().unwrap()),
            resolver,
            forwarder,
        )
        .unwrap();
        control.set_tailscale_manager(Arc::clone(&manager));
        let state = Arc::new(
            NativeState::new(
                &mut control,
                "127.0.0.1:9080".parse().unwrap(),
                SystemTime::now(),
                Instant::now(),
            )
            .await
            .unwrap(),
        );
        control.publish_phase(EnginePhase::Running);
        let app = router(state).layer(axum::Extension(Peer("127.0.0.1".parse().unwrap())));

        // 1. PUT exit-node updates the live handle and GET reflects it + advertise_tags.
        let put_resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method(axum::http::Method::PUT)
                    .uri("/api/v1/x-honk/tailscale/ts0/exit-node")
                    .header("host", "127.0.0.1:9080")
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(r#"{"exit_node":"exit-new"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(put_resp.status(), StatusCode::OK);
        let updated: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(put_resp.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(updated["exit_node"], "exit-new");
        assert_eq!(updated["advertise_tags"], serde_json::json!(["tag:api"]));

        // 2. Reject unknown JSON field and unknown instance cleanly.
        let bad_resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method(axum::http::Method::PUT)
                    .uri("/api/v1/x-honk/tailscale/ts0/exit-node")
                    .header("host", "127.0.0.1:9080")
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(r#"{"exit_node":null,"extra":1}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);

        // 3. POST reauth succeeds for known live instance and 404s for missing instance.
        let reauth_resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method(axum::http::Method::POST)
                    .uri("/api/v1/x-honk/tailscale/ts0/reauth")
                    .header("host", "127.0.0.1:9080")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reauth_resp.status(), StatusCode::OK);
        let reauth_body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(reauth_resp.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(reauth_body["reauth_requested"], true);

        let missing_resp = app
            .oneshot(
                axum::http::Request::builder()
                    .method(axum::http::Method::POST)
                    .uri("/api/v1/x-honk/tailscale/missing/reauth")
                    .header("host", "127.0.0.1:9080")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing_resp.status(), StatusCode::NOT_FOUND);

        manager.shutdown().await;
    }

    #[tokio::test]
    async fn x_honk_runtime_mode_reads_and_updates_clash_mode() {
        use tower::ServiceExt as _;

        let mut cfg = Config::default();
        cfg.global.nfqueue_enable = false;
        cfg.global.store_subscribe = false;
        cfg.experimental.native_api.enabled = true;
        cfg.experimental.native_api.allow_anonymous_loopback = true;
        cfg.ensure_builtin_nodes();

        let resolver = honk_core::dns::DnsResolver::new(&cfg.dns).unwrap();
        let forwarder = resolver.forwarder();
        let mut control = ControlPlane::new(
            cfg,
            Box::new(honk_core::ebpf::mock::MockEbpfBackend::new()),
            honk_core::routing::Router::new(&[], "direct").unwrap(),
            Arc::new(honk_core::proxy::ProxyRegistry::default_resolver().unwrap()),
            resolver,
            forwarder,
        )
        .unwrap();
        let modes: Arc<[String]> = honk_core::routing::builtin_clash_modes().into();
        let mode_state = Arc::new(parking_lot::RwLock::new(
            honk_core::mode::ModeState::native(modes),
        ));
        control.set_mode_state(mode_state);
        control.start_datapath_flags_coordinator().unwrap();
        control
            .datapath_flags_handle()
            .unwrap()
            .initialize(false, false, false)
            .await
            .unwrap();
        let state = Arc::new(
            NativeState::new(
                &mut control,
                "127.0.0.1:9080".parse().unwrap(),
                SystemTime::now(),
                Instant::now(),
            )
            .await
            .unwrap(),
        );
        let app =
            router(Arc::clone(&state)).layer(axum::Extension(Peer("127.0.0.1".parse().unwrap())));

        let initial_resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method(axum::http::Method::GET)
                    .uri("/api/v1/x-honk/runtime/mode")
                    .header("host", "127.0.0.1:9080")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(initial_resp.status(), StatusCode::OK);
        let initial: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(initial_resp.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(initial["mode"], "Rule");
        assert_eq!(
            initial["mode_list"],
            serde_json::json!(["Rule", "Global", "Direct"])
        );

        // Before EnginePhase::Running, PUT returns 503 temporarily_unavailable.
        let unready_resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method(axum::http::Method::PUT)
                    .uri("/api/v1/x-honk/runtime/mode")
                    .header("host", "127.0.0.1:9080")
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(r#"{"mode":"Direct"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unready_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        control.publish_phase(EnginePhase::Running);
        let control_client = honk_core::control::ControlClient::new(control.command_sender());
        let control_task = tokio::spawn(async move { control.serve_control_commands().await });

        let switched_resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method(axum::http::Method::PUT)
                    .uri("/api/v1/x-honk/runtime/mode")
                    .header("host", "127.0.0.1:9080")
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(r#"{"mode":"direct"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(switched_resp.status(), StatusCode::OK);
        let switched: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(switched_resp.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(switched["mode"], "Direct");
        assert_eq!(
            switched["mode_list"],
            serde_json::json!(["Rule", "Global", "Direct"])
        );

        let global_resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method(axum::http::Method::PUT)
                    .uri("/api/v1/x-honk/runtime/mode")
                    .header("host", "127.0.0.1:9080")
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(r#"{"mode":"Global"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(global_resp.status(), StatusCode::OK);
        let global: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(global_resp.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(global["mode"], "Global");

        let invalid_resp = app
            .oneshot(
                axum::http::Request::builder()
                    .method(axum::http::Method::PUT)
                    .uri("/api/v1/x-honk/runtime/mode")
                    .header("host", "127.0.0.1:9080")
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from(r#"{"mode":"NonExistentMode"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(invalid_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

        control_client.shutdown().await.unwrap();
        control_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn allow_anonymous_admits_non_loopback_without_credentials_and_blocks_cross_site() {
        use tower::ServiceExt as _;

        let mut cfg = Config::default();
        cfg.global.nfqueue_enable = false;
        cfg.global.store_subscribe = false;
        cfg.experimental.native_api.enabled = true;
        cfg.experimental.native_api.listen = "0.0.0.0:9080".into();
        cfg.experimental.native_api.allow_anonymous = true;
        cfg.ensure_builtin_nodes();

        let resolver = honk_core::dns::DnsResolver::new(&cfg.dns).unwrap();
        let forwarder = resolver.forwarder();
        let mut control = ControlPlane::new(
            cfg,
            Box::new(honk_core::ebpf::mock::MockEbpfBackend::new()),
            honk_core::routing::Router::new(&[], "direct").unwrap(),
            Arc::new(honk_core::proxy::ProxyRegistry::default_resolver().unwrap()),
            resolver,
            forwarder,
        )
        .unwrap();
        let state = Arc::new(
            NativeState::new(
                &mut control,
                "0.0.0.0:9080".parse().unwrap(),
                SystemTime::now(),
                Instant::now(),
            )
            .await
            .unwrap(),
        );
        let app = router(Arc::clone(&state))
            .layer(axum::Extension(Peer("192.168.1.50".parse().unwrap())));

        let discovery_resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api")
                    .header("host", "192.168.1.1:9080")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(discovery_resp.status(), StatusCode::OK);
        let discovery: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(discovery_resp.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(discovery["auth"]["anonymous"], true);
        assert_eq!(discovery["auth"]["anonymous_loopback"], false);

        let version_resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/version")
                    .header("host", "192.168.1.1:9080")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(version_resp.status(), StatusCode::OK);

        let cross_site = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/version")
                    .header("host", "192.168.1.1:9080")
                    .header("sec-fetch-site", "cross-site")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cross_site.status(), StatusCode::FORBIDDEN);

        let stray_bearer = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/v1/version")
                    .header("host", "192.168.1.1:9080")
                    .header("authorization", "Bearer unexpected")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(stray_bearer.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn connection_rate_sampler_computes_rates_and_prunes_closed() {
        let tracker = ConnectionTracker::new();
        tracker.enable_native();
        let up = Arc::new(std::sync::atomic::AtomicU64::new(100));
        let down = Arc::new(std::sync::atomic::AtomicU64::new(200));
        tracker.register(ConnectionEntry {
            id: "c1".into(),
            source: "127.0.0.1:1000".into(),
            destination: "1.1.1.1:443".into(),
            proxy: "direct".into(),
            routed_outbound: Some("direct".into()),
            native_flow_id: None,
            rule: "Match".into(),
            rule_payload: String::new(),
            chains: Vec::new(),
            upload: Arc::clone(&up),
            download: Arc::clone(&down),
            start_time: Instant::now(),
            domain: None,
            network: "tcp".into(),
            process: None,
            process_path: Some("/usr/bin/curl".into()),
        });

        let mut sampler = super::ConnectionRateSampler::default();
        let t0 = Instant::now();
        sampler.sample(&tracker, t0);
        assert!(!sampler.rates.contains_key("c1"));

        up.fetch_add(1_000, Ordering::Relaxed);
        down.fetch_add(4_000, Ordering::Relaxed);
        let t1 = t0 + Duration::from_secs(2);
        sampler.sample(&tracker, t1);
        assert_eq!(sampler.rates.get("c1").copied(), Some((500, 2_000)));

        tracker.remove("c1");
        sampler.sample(&tracker, t1 + Duration::from_secs(1));
        assert!(sampler.rates.is_empty());
        assert!(sampler.previous_bytes.is_empty());
    }
}
