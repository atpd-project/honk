//! One projection of backend-owned observations for runtime and datapath reads.

use super::{
    NativeState, full_detail, invalid_query, parse_query, timestamp,
    types::{ApiError, DatapathSummary, RequestId},
};
use axum::{
    Json,
    http::Uri,
    response::{IntoResponse, Response},
};
use honk_core::control::janitor::JanitorTelemetrySnapshot;
use honk_ebpf_runtime::degradations::{Component, Degradation as RuntimeDegradation};
use honk_ebpf_runtime::ebpf::{
    DatapathAttachment, DatapathAttachmentKind, DatapathCheck, DatapathDiagnosticsObservation,
    DatapathFlagsSnapshot, DatapathKind, DatapathMapEntry, DatapathMapPressure,
    DatapathObservation, DatapathObservationError, DatapathProgramDetail,
    KernelPlatformDiagnostics, PnameSupport, ReceiveTraceDiagnostics, probe::BatchProbeState,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::atomic::Ordering, time::SystemTime};

#[derive(Clone, Serialize)]
pub(super) struct EbpfSummary {
    backend: &'static str,
    programs: &'static str,
    hooks: &'static str,
    routing: RoutingSummary,
    health: &'static str,
    last_error: Option<&'static str>,
    checked_at: String,
}

#[derive(Clone, Serialize)]
struct RoutingSummary {
    state: &'static str,
    generation_id: Option<String>,
    epoch: Option<String>,
}

#[derive(Serialize)]
struct Datapath {
    observed_at: String,
    kind: &'static str,
    state: &'static str,
    visibility: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    vpn_server_bypass: Option<VpnServerBypassDetail>,
    ebpf: Option<EbpfDetail>,
    errors: Vec<SafeError>,
}

#[derive(Serialize)]
pub(super) struct VpnServerBypassDetail {
    enabled: bool,
    ready: bool,
    interface: Option<String>,
}

/// The kernel detail is optional in the contract: `detail=summary` (the
/// default) answers without attachments and maps.
#[derive(Serialize)]
struct EbpfDetail {
    #[serde(flatten)]
    summary: EbpfSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    attachments: Option<Vec<Attachment>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    maps: Option<Maps>,
}

#[derive(Serialize)]
struct Attachment {
    name: String,
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    interface: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    direction: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cgroup: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hook: Option<String>,
    state: &'static str,
}

#[derive(Serialize)]
struct Maps {
    state: &'static str,
    conn_state: Option<MapOccupancy>,
}

#[derive(Serialize)]
struct MapOccupancy {
    occupancy: Option<u64>,
    capacity: u32,
    occupancy_known: bool,
}

#[derive(Serialize)]
struct SafeError {
    code: &'static str,
    message: &'static str,
}

fn safe_error(error: DatapathObservationError) -> SafeError {
    let (code, message) = match error {
        DatapathObservationError::Programs => (
            "program_observation_failed",
            "Program state could not be verified.",
        ),
        DatapathObservationError::Hooks => (
            "hook_observation_incomplete",
            "One or more owned hooks could not be verified.",
        ),
        DatapathObservationError::Routing => (
            "routing_observation_failed",
            "The routing root could not be matched to its owner.",
        ),
        DatapathObservationError::Admission => (
            "admission_observation_failed",
            "Datapath admission could not be verified.",
        ),
        DatapathObservationError::Maps => (
            "map_observation_failed",
            "Map metadata could not be verified.",
        ),
        DatapathObservationError::Limit => (
            "observation_limit_reached",
            "The bounded datapath observation is incomplete.",
        ),
    };
    SafeError { code, message }
}

pub(super) fn summary(
    observation: &DatapathObservation,
    instance: &str,
    healthy: bool,
) -> DatapathSummary {
    let kind = match observation.kind {
        DatapathKind::Real => "ebpf",
        DatapathKind::Mock => "mock",
        DatapathKind::Unknown => "unknown",
    };
    if observation.kind != DatapathKind::Real {
        return DatapathSummary {
            kind,
            state: if observation.kind == DatapathKind::Mock {
                "disabled"
            } else {
                "unknown"
            },
            visibility: "none",
            ebpf: None,
        };
    }
    let verified = healthy
        && observation.programs == DatapathCheck::Verified
        && observation.hooks == DatapathCheck::Verified
        && observation.routing == DatapathCheck::Verified
        && observation.routing_generation.is_some()
        && observation.admission == Some(true)
        && observation.listeners_published == Some(true)
        && observation.conn_state_capacity.is_some()
        && observation.errors.is_empty();
    let state = if !healthy || !observation.errors.is_empty() {
        "degraded"
    } else if observation.programs == DatapathCheck::Absent
        || observation.hooks == DatapathCheck::Absent
    {
        "detached"
    } else if observation.admission == Some(false) {
        "disabled"
    } else if verified {
        "active"
    } else {
        "unknown"
    };
    DatapathSummary {
        kind,
        state,
        visibility: "partial",
        ebpf: Some(EbpfSummary {
            backend: "real",
            programs: match observation.programs {
                DatapathCheck::Verified => "loaded",
                DatapathCheck::Absent => "not_loaded",
                DatapathCheck::Error => "error",
                DatapathCheck::Unknown => "unknown",
            },
            hooks: match observation.hooks {
                DatapathCheck::Verified => "attached",
                DatapathCheck::Absent => "detached",
                _ if observation
                    .attachments
                    .iter()
                    .any(|attachment| attachment.state == DatapathCheck::Absent) =>
                {
                    "partially_attached"
                }
                _ => "unknown",
            },
            routing: RoutingSummary {
                state: match observation.routing {
                    DatapathCheck::Verified => "published",
                    DatapathCheck::Absent => "not_published",
                    DatapathCheck::Error => "error",
                    DatapathCheck::Unknown => "unknown",
                },
                generation_id: observation
                    .routing_generation
                    .filter(|_| observation.routing == DatapathCheck::Verified)
                    .map(|generation| format!("{instance}:datapath:{generation}")),
                epoch: None,
            },
            health: if verified {
                "healthy"
            } else if state == "degraded" {
                "degraded"
            } else {
                "unknown"
            },
            last_error: observation
                .errors
                .last()
                .map(|error| safe_error(*error).code),
            checked_at: timestamp(observation.checked_at),
        }),
    }
}

fn map_attachments(attachments: Vec<DatapathAttachment>) -> Vec<Attachment> {
    attachments
        .into_iter()
        .map(|attachment| {
            let state = match attachment.state {
                DatapathCheck::Verified => "attached",
                DatapathCheck::Absent => "detached",
                DatapathCheck::Error => "error",
                DatapathCheck::Unknown => "unknown",
            };
            match attachment.kind {
                DatapathAttachmentKind::Interface => Attachment {
                    name: attachment.program,
                    kind: "interface",
                    interface: Some(attachment.interface),
                    direction: Some(if attachment.egress {
                        "egress"
                    } else {
                        "ingress"
                    }),
                    cgroup: None,
                    hook: None,
                    state,
                },
                DatapathAttachmentKind::Cgroup => Attachment {
                    name: attachment.program,
                    kind: "cgroup",
                    interface: None,
                    direction: None,
                    cgroup: Some(attachment.interface),
                    hook: None,
                    state,
                },
                DatapathAttachmentKind::Other => Attachment {
                    name: attachment.program,
                    kind: "other",
                    interface: None,
                    direction: None,
                    cgroup: None,
                    hook: Some(attachment.interface),
                    state,
                },
            }
        })
        .collect()
}

fn detail(observation: DatapathObservation, instance: &str, healthy: bool, full: bool) -> Datapath {
    let summary = summary(&observation, instance, healthy);
    let vpn_server_bypass =
        observation
            .vpn_server_bypass
            .as_ref()
            .map(|vpn| VpnServerBypassDetail {
                enabled: vpn.enabled,
                ready: vpn.ready,
                interface: vpn.interface.clone(),
            });
    Datapath {
        observed_at: timestamp(SystemTime::now()),
        kind: summary.kind,
        state: summary.state,
        visibility: summary.visibility,
        vpn_server_bypass,
        ebpf: summary.ebpf.map(|summary| EbpfDetail {
            summary,
            attachments: full.then(|| map_attachments(observation.attachments)),
            maps: full.then(|| {
                let maps_error = observation.errors.contains(&DatapathObservationError::Maps);
                let occupancy = observation.conn_state_occupancy.filter(|_| !maps_error);
                Maps {
                    state: if maps_error {
                        "error"
                    } else if observation.conn_state_capacity.is_some() && occupancy.is_some() {
                        "ready"
                    } else if observation.conn_state_capacity.is_some() {
                        "partial"
                    } else {
                        "unknown"
                    },
                    conn_state: observation
                        .conn_state_capacity
                        .map(|capacity| MapOccupancy {
                            occupancy,
                            capacity,
                            occupancy_known: occupancy.is_some(),
                        }),
                }
            }),
        }),
        errors: observation.errors.into_iter().map(safe_error).collect(),
    }
}

pub(super) async fn get(
    state: &NativeState,
    uri: &Uri,
    id: &RequestId,
) -> Result<Response, ApiError> {
    let full = full_detail(&parse_query(uri, &["detail"], id)?, id)?;
    let (observation, healthy) = {
        let _config = state.config.read().await;
        let backend = state.backend.read().await;
        (
            backend.observe_datapath(),
            state.healthy.load(Ordering::Acquire),
        )
    };
    Ok(Json(detail(observation, &state.instance_id, healthy, full)).into_response())
}

pub(super) fn capability() -> Value {
    json!({"available": true, "kinds": ["ebpf", "mock"], "details": ["attachments", "maps"]})
}

#[derive(Serialize)]
struct XHonkDatapathDegradation {
    component: &'static str,
    code: &'static str,
    message: &'static str,
    reason: &'static str,
    since: String,
}

#[derive(Serialize)]
struct XHonkCounters {
    available: bool,
    observed_at: String,
    values: Option<BTreeMap<&'static str, String>>,
    error: Option<&'static str>,
}

#[derive(Serialize)]
struct XHonkTcStatus {
    health: &'static str,
    attach_mode: Option<&'static str>,
    attached_count: usize,
    expected_count: usize,
    attachments: Vec<Attachment>,
}

#[derive(Serialize)]
struct XHonkPolicyStatus {
    routing_state: &'static str,
    generation_id: Option<String>,
    listeners_published: Option<bool>,
    pname_support: &'static str,
}

#[derive(Serialize)]
struct XHonkJanitorStatus {
    sweeps_total: u64,
    last_sweep_at: Option<String>,
    last_duration_ms: u64,
    conn_state_scanned: u64,
    conn_state_deleted: u64,
    redirect_scanned: u64,
    redirect_deleted: u64,
    handoff_scanned: u64,
    handoff_deleted: u64,
    pressure_active: bool,
    admission_pressure: bool,
    pressure_transitions: u64,
    cadence_mode: &'static str,
}

#[derive(Serialize)]
struct XHonkBackendSelection {
    subsystem: &'static str,
    configured: &'static str,
    probed: &'static str,
    verified: bool,
    selected: &'static str,
    stage: &'static str,
    active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    fallback_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

const X_HONK_DATAPATH_SCHEMA_VERSION: u32 = 3;

#[derive(Serialize)]
struct XHonkMapHealthSummary {
    total: usize,
    observable: usize,
    configured: usize,
    not_applicable: usize,
    unavailable: usize,
    high: usize,
}

#[derive(Serialize)]
struct XHonkDatapathDiagnostics {
    schema_version: u32,
    observed_at: String,
    instance_id: String,
    detail: &'static str,
    kind: &'static str,
    state: &'static str,
    routing_generation_id: Option<String>,
    admission_enabled: Option<bool>,
    admission_pressure: Option<bool>,
    retire_active: Option<bool>,
    flags: DatapathFlagsSnapshot,
    tc: XHonkTcStatus,
    policy: XHonkPolicyStatus,
    platform: KernelPlatformDiagnostics,
    udp_trace: ReceiveTraceDiagnostics,
    janitor: XHonkJanitorStatus,
    map_health: XHonkMapHealthSummary,
    backend_selections: Vec<XHonkBackendSelection>,
    degradations: Vec<XHonkDatapathDegradation>,
    counters: XHonkCounters,
    maps: Vec<DatapathMapEntry>,
    programs: Option<Vec<DatapathProgramDetail>>,
    errors: Vec<SafeError>,
}

fn datapath_degradation(entry: RuntimeDegradation) -> Option<XHonkDatapathDegradation> {
    matches!(
        entry.component,
        Component::IfaceWatch
            | Component::InterfaceBinding
            | Component::PnameRouting
            | Component::UdpTrace
    )
    .then(|| XHonkDatapathDegradation {
        component: entry.component.id(),
        code: entry.issue.code,
        message: entry.issue.message,
        reason: entry.issue.reason,
        since: timestamp(entry.since),
    })
}

fn pname_support_label(support: PnameSupport) -> &'static str {
    match support {
        PnameSupport::Full => "full",
        PnameSupport::ThreadName => "thread_name",
        PnameSupport::Unavailable => "unavailable",
    }
}

fn summarize_map_health(maps: &[DatapathMapEntry]) -> XHonkMapHealthSummary {
    let mut summary = XHonkMapHealthSummary {
        total: maps.len(),
        observable: 0,
        configured: 0,
        not_applicable: 0,
        unavailable: 0,
        high: 0,
    };
    for map in maps {
        if map.error.is_some() || map.pressure == DatapathMapPressure::Unavailable {
            summary.unavailable += 1;
        } else if map.pressure == DatapathMapPressure::NotApplicable || !map.observable {
            summary.not_applicable += 1;
        } else if map.pressure == DatapathMapPressure::Configured || map.category == "policy" {
            summary.configured += 1;
        } else {
            summary.observable += 1;
            if matches!(
                map.pressure,
                DatapathMapPressure::Warning | DatapathMapPressure::Degraded
            ) {
                summary.high += 1;
            }
        }
    }
    summary
}

fn build_x_honk_diagnostics(
    mut diag: DatapathDiagnosticsObservation,
    degradations: Vec<RuntimeDegradation>,
    janitor_snapshot: JanitorTelemetrySnapshot,
    record_flows: bool,
    instance_id: &str,
    healthy: bool,
    deep: bool,
) -> XHonkDatapathDiagnostics {
    let summary = summary(&diag.observation, instance_id, healthy);
    let ebpf_summary = summary.ebpf.as_ref();
    let routing_generation_id = ebpf_summary.and_then(|ebpf| ebpf.routing.generation_id.clone());
    let routing_state = ebpf_summary.map_or("unknown", |ebpf| ebpf.routing.state);
    let hooks_health = ebpf_summary.map_or("unknown", |ebpf| ebpf.hooks);
    let is_real = diag.observation.kind == DatapathKind::Real;
    let attached_count = diag
        .observation
        .attachments
        .iter()
        .filter(|att| att.state == DatapathCheck::Verified)
        .count();
    let expected_count = diag.observation.attachments.len();
    let sk_lookup_attached = diag
        .observation
        .attachments
        .iter()
        .any(|att| att.program == "tproxy_sk_lookup" && att.state == DatapathCheck::Verified);
    let dae0_attached = diag
        .observation
        .attachments
        .iter()
        .any(|att| att.interface == "dae0" && att.state == DatapathCheck::Verified);
    let dae0peer_attached = diag
        .observation
        .attachments
        .iter()
        .any(|att| att.interface == "dae0peer" && att.state == DatapathCheck::Verified);
    let delivery_attached = dae0_attached && dae0peer_attached;
    let pname_label = pname_support_label(diag.pname_support);

    if !record_flows && diag.receive_trace.backend == "uninitialized" {
        diag.receive_trace.backend = "disabled";
    } else {
        diag.receive_trace.enabled = record_flows || diag.receive_trace.candidate_attached;
    }

    let tc_attached = hooks_health == "attached" || hooks_health == "partially_attached";
    let trace_attached = diag.receive_trace.candidate_attached
        && (diag.receive_trace.ipv4_attached || diag.receive_trace.ipv6_attached);
    let batch_supported = diag.batch_lookup == BatchProbeState::Supported;
    let flow_batch_supported = diag.flow_batch_lookup == BatchProbeState::Supported;
    let is_android = diag.platform.os == "android";
    let ownership = &diag.platform.socket_ownership;
    let sock_ops_hook = diag
        .platform
        .cgroup_hooks
        .iter()
        .find(|hook| hook.hook == "sock_ops");
    let sock_ops_attached = sock_ops_hook.is_some_and(|hook| hook.honk_attached);
    let identity_hooks: Vec<_> = diag
        .platform
        .cgroup_hooks
        .iter()
        .filter(|hook| hook.hook != "sock_ops")
        .collect();
    let android_identity_queried = !identity_hooks.is_empty();
    let android_identity_error = identity_hooks.iter().find_map(|hook| hook.error.clone());
    let android_netd_managed = identity_hooks.iter().any(|hook| hook.owner == "netd");

    let backend_selections = vec![
        XHonkBackendSelection {
            subsystem: "tc_hook",
            configured: "tcx_auto",
            probed: if diag.tc_attach_mode.is_some() {
                "pass"
            } else {
                "unknown"
            },
            verified: tc_attached,
            selected: diag.tc_attach_mode.unwrap_or("unavailable"),
            stage: if hooks_health == "attached" {
                "attached"
            } else if hooks_health == "partially_attached" {
                "partially_attached"
            } else if diag.tc_attach_mode.is_some() {
                "loaded"
            } else {
                "absent"
            },
            active: tc_attached,
            fallback_reason: (diag.tc_attach_mode == Some("clsact"))
                .then(|| "TCX unsupported; using clsact netlink filters".to_owned()),
            error: None,
        },
        XHonkBackendSelection {
            subsystem: "delivery_link",
            configured: "netkit_auto",
            probed: if diag.delivery_link.is_some() {
                "pass"
            } else {
                "unknown"
            },
            verified: delivery_attached && diag.delivery_link.is_some(),
            selected: diag.delivery_link.unwrap_or("unavailable"),
            stage: if delivery_attached {
                "attached"
            } else if diag.delivery_link.is_some() {
                "created"
            } else {
                "absent"
            },
            active: delivery_attached && diag.delivery_link.is_some(),
            fallback_reason: (diag.delivery_link == Some("veth"))
                .then(|| "Kernel netkit unsupported; using veth pair".to_owned()),
            error: None,
        },
        XHonkBackendSelection {
            subsystem: "redirect_peer",
            configured: "bpf_redirect_peer",
            probed: if diag.redirect_peer.is_some() {
                "pass"
            } else {
                "unknown"
            },
            verified: diag.redirect_peer.is_some() && hooks_health == "attached",
            selected: match diag.redirect_peer {
                Some(true) => "bpf_redirect_peer",
                Some(false) => "bpf_redirect",
                None => "unavailable",
            },
            stage: if diag.redirect_peer.is_some() {
                "configured"
            } else {
                "absent"
            },
            active: diag.redirect_peer == Some(true) && tc_attached,
            fallback_reason: (diag.redirect_peer == Some(false)).then(|| {
                "Kernel lacks CVE-2024-37959 bpf_redirect_peer support; using bpf_redirect"
                    .to_owned()
            }),
            error: None,
        },
        XHonkBackendSelection {
            subsystem: "udp_receive_trace",
            configured: if record_flows {
                "fentry_fexit"
            } else {
                "disabled"
            },
            probed: if !record_flows {
                "unknown"
            } else if diag.receive_trace.error.is_some() {
                "fail"
            } else if diag.receive_trace.backend != "uninitialized" {
                "pass"
            } else {
                "unknown"
            },
            verified: trace_attached,
            selected: diag.receive_trace.backend,
            stage: if !record_flows {
                "disabled"
            } else if trace_attached {
                "attached"
            } else if diag.receive_trace.error.is_some() {
                "error"
            } else {
                "probed"
            },
            active: trace_attached,
            fallback_reason: diag.receive_trace.fallback_reason.clone(),
            error: diag.receive_trace.error.clone(),
        },
        XHonkBackendSelection {
            subsystem: "process_identity",
            configured: if is_android {
                "netd_coexist"
            } else {
                "cgroup_argv"
            },
            probed: if !is_real {
                "unknown"
            } else if is_android {
                if android_identity_error.is_some() {
                    "fail"
                } else if android_identity_queried {
                    "pass"
                } else {
                    "unknown"
                }
            } else if diag.pname_support == PnameSupport::Unavailable {
                "fail"
            } else {
                "pass"
            },
            verified: is_real
                && if is_android {
                    android_identity_queried && android_identity_error.is_none()
                } else {
                    diag.pname_support != PnameSupport::Unavailable
                },
            selected: if is_android && is_real {
                if android_identity_error.is_some() || !android_identity_queried {
                    "unavailable"
                } else if android_netd_managed {
                    "netd_managed"
                } else {
                    "skipped_by_policy"
                }
            } else {
                pname_label
            },
            stage: if !is_real {
                "absent"
            } else if is_android {
                if android_identity_error.is_some() {
                    "error"
                } else if android_identity_queried {
                    "skipped_by_policy"
                } else {
                    "unprobed"
                }
            } else if diag.pname_support != PnameSupport::Unavailable {
                "attached"
            } else {
                "unavailable"
            },
            active: diag.pname_support != PnameSupport::Unavailable,
            fallback_reason: if is_android {
                if android_identity_error.is_some() || !android_identity_queried {
                    Some("Root cgroup identity hook query unavailable on Android".to_owned())
                } else if android_netd_managed {
                    Some(
                        "Android netd owns root cgroup identity hooks (BPF_F_ALLOW_NONE); pname() disabled by policy"
                            .to_owned(),
                    )
                } else {
                    Some(
                        "Android disables cgroup identity hooks by policy; pname() unavailable"
                            .to_owned(),
                    )
                }
            } else {
                match diag.pname_support {
                    PnameSupport::ThreadName => Some(
                        "Kernel argv capture unavailable; matching thread name (comm)".to_owned(),
                    ),
                    PnameSupport::Unavailable => {
                        Some("Cgroup hooks absent; pname() match unavailable".to_owned())
                    }
                    PnameSupport::Full => None,
                }
            },
            error: if is_android {
                android_identity_error
            } else {
                None
            },
        },
        XHonkBackendSelection {
            subsystem: "socket_ownership",
            configured: if is_android { "sk_storage" } else { "so_mark" },
            probed: if !is_real {
                "unknown"
            } else if ownership.active {
                "pass"
            } else {
                "fail"
            },
            verified: is_real && ownership.active,
            selected: if is_real {
                ownership.mode
            } else {
                "unavailable"
            },
            stage: if !is_real {
                "absent"
            } else if ownership.active {
                "attached"
            } else {
                "unavailable"
            },
            active: ownership.active,
            fallback_reason: (is_android && ownership.active).then(|| {
                "Android netd rewrites SO_MARK/fwmark; ownership isolated via SOCKET_IDENTITY sk_storage"
                    .to_owned()
            }),
            error: None,
        },
        XHonkBackendSelection {
            subsystem: "tcp_passive_proof",
            configured: "cgroup_sock_ops",
            probed: if !is_real {
                "unknown"
            } else if let Some(hook) = sock_ops_hook {
                if hook.error.is_some() || !hook.honk_attached {
                    "fail"
                } else {
                    "pass"
                }
            } else {
                "unknown"
            },
            verified: is_real && sock_ops_attached,
            selected: if !is_real {
                "unavailable"
            } else {
                sock_ops_hook.map_or("unavailable", |hook| hook.status)
            },
            stage: if !is_real {
                "absent"
            } else if sock_ops_attached {
                "attached"
            } else if sock_ops_hook.is_some_and(|hook| hook.error.is_some()) {
                "error"
            } else {
                "absent"
            },
            active: is_real && sock_ops_attached,
            fallback_reason: sock_ops_hook
                .is_some_and(|hook| hook.status == "coexisting")
                .then(|| {
                    "Coexisting with external root cgroup sock_ops via BPF_F_ALLOW_MULTI".to_owned()
                }),
            error: sock_ops_hook.and_then(|hook| hook.error.clone()),
        },
        XHonkBackendSelection {
            subsystem: "tproxy_dispatch",
            configured: "sk_lookup_daens",
            probed: if !is_real {
                "unknown"
            } else if sk_lookup_attached {
                "pass"
            } else {
                "fail"
            },
            verified: sk_lookup_attached,
            selected: if sk_lookup_attached {
                "sk_lookup"
            } else {
                "absent"
            },
            stage: if sk_lookup_attached {
                "attached"
            } else {
                "absent"
            },
            active: sk_lookup_attached,
            fallback_reason: None,
            error: None,
        },
        XHonkBackendSelection {
            subsystem: "flow_map_batch_lookup",
            configured: "bpf_map_lookup_batch_lock",
            probed: match diag.flow_batch_lookup {
                BatchProbeState::Supported => "pass",
                BatchProbeState::Unsupported => "fail",
                BatchProbeState::Unprobed => "unknown",
            },
            verified: flow_batch_supported,
            selected: match diag.flow_batch_lookup {
                BatchProbeState::Supported => "batch",
                BatchProbeState::Unsupported => "get_next_key",
                BatchProbeState::Unprobed => "unprobed",
            },
            stage: if diag.flow_batch_lookup == BatchProbeState::Unprobed {
                "unprobed"
            } else {
                "runtime_verified"
            },
            active: flow_batch_supported,
            fallback_reason: (diag.flow_batch_lookup == BatchProbeState::Unsupported).then(|| {
                "Kernel lacks BPF_F_LOCK batch lookup on flow maps; using get_next_key fallback"
                    .to_owned()
            }),
            error: None,
        },
        XHonkBackendSelection {
            subsystem: "map_batch_lookup",
            configured: "bpf_map_lookup_batch",
            probed: match diag.batch_lookup {
                BatchProbeState::Supported => "pass",
                BatchProbeState::Unsupported => "fail",
                BatchProbeState::Unprobed => "unknown",
            },
            verified: batch_supported,
            selected: match diag.batch_lookup {
                BatchProbeState::Supported => "batch",
                BatchProbeState::Unsupported => "get_next_key",
                BatchProbeState::Unprobed => "unprobed",
            },
            stage: if diag.batch_lookup == BatchProbeState::Unprobed {
                "unprobed"
            } else {
                "runtime_verified"
            },
            active: batch_supported,
            fallback_reason: (diag.batch_lookup == BatchProbeState::Unsupported).then(|| {
                "Kernel or map lacks BPF_MAP_LOOKUP_BATCH; using get_next_key fallback".to_owned()
            }),
            error: None,
        },
    ];
    let map_health = summarize_map_health(&diag.maps);

    let counters = XHonkCounters {
        available: diag.counters.available,
        observed_at: timestamp(diag.counters.observed_at),
        values: diag.counters.values.map(|entries| {
            entries
                .into_iter()
                .map(|(label, value)| (label, value.to_string()))
                .collect()
        }),
        error: diag.counters.error,
    };

    let attachments = std::mem::take(&mut diag.observation.attachments);
    let tc = XHonkTcStatus {
        health: hooks_health,
        attach_mode: diag.tc_attach_mode,
        attached_count,
        expected_count,
        attachments: map_attachments(attachments),
    };
    let policy = XHonkPolicyStatus {
        routing_state,
        generation_id: routing_generation_id.clone(),
        listeners_published: diag.observation.listeners_published,
        pname_support: pname_label,
    };
    let janitor = XHonkJanitorStatus {
        sweeps_total: janitor_snapshot.sweeps_total,
        last_sweep_at: janitor_snapshot.last_sweep_at.map(timestamp),
        last_duration_ms: janitor_snapshot.last_duration_ms,
        conn_state_scanned: janitor_snapshot.conn_state_scanned,
        conn_state_deleted: janitor_snapshot.conn_state_deleted,
        redirect_scanned: janitor_snapshot.redirect_scanned,
        redirect_deleted: janitor_snapshot.redirect_deleted,
        handoff_scanned: janitor_snapshot.handoff_scanned,
        handoff_deleted: janitor_snapshot.handoff_deleted,
        pressure_active: janitor_snapshot.pressure_active,
        admission_pressure: janitor_snapshot.admission_pressure,
        pressure_transitions: janitor_snapshot.pressure_transitions,
        cadence_mode: janitor_snapshot.cadence_mode,
    };

    XHonkDatapathDiagnostics {
        schema_version: X_HONK_DATAPATH_SCHEMA_VERSION,
        observed_at: timestamp(SystemTime::now()),
        instance_id: instance_id.to_owned(),
        detail: if deep { "deep" } else { "summary" },
        kind: summary.kind,
        state: summary.state,
        routing_generation_id,
        admission_enabled: diag.observation.admission,
        admission_pressure: diag.admission_pressure,
        retire_active: diag.retire_active,
        flags: diag.flags,
        tc,
        policy,
        platform: diag.platform,
        udp_trace: diag.receive_trace,
        janitor,
        map_health,
        backend_selections,
        degradations: degradations
            .into_iter()
            .filter_map(datapath_degradation)
            .collect(),
        counters,
        maps: diag.maps,
        programs: diag.programs,
        errors: diag
            .observation
            .errors
            .into_iter()
            .map(safe_error)
            .collect(),
    }
}

pub(super) async fn get_x_honk_diagnostics(
    state: &NativeState,
    uri: &Uri,
    id: &RequestId,
) -> Result<Response, ApiError> {
    let query = parse_query(uri, &["detail"], id)?;
    let deep = match query.get("detail").map(String::as_str).unwrap_or("summary") {
        "summary" => false,
        "deep" => true,
        _ => return Err(invalid_query(id)),
    };
    let (diag, degradations, janitor_snapshot, record_flows, healthy) = {
        let config = state.config.read().await;
        let backend = state.backend.read().await;
        (
            backend.observe_datapath_diagnostics(deep),
            state.observation.degradations.snapshot(),
            state.janitor_telemetry.snapshot(),
            config.experimental.native_api.record_flows,
            state.healthy.load(Ordering::Acquire),
        )
    };
    Ok(Json(build_x_honk_diagnostics(
        diag,
        degradations,
        janitor_snapshot,
        record_flows,
        &state.instance_id,
        healthy,
        deep,
    ))
    .into_response())
}

pub(super) fn x_honk_capability() -> Value {
    json!({"available": true, "details": ["summary", "deep"]})
}

#[cfg(test)]
mod tests {
    use super::*;
    use honk_ebpf_runtime::ebpf::{DatapathAttachment, EbpfBackend, mock::MockEbpfBackend};

    #[test]
    fn mock_admission_never_claims_kernel_activity() {
        let mut backend = MockEbpfBackend::new();
        backend.datapath_ready = true;
        backend.listener_sockets_published = true;
        let before = SystemTime::now();
        let observation = backend.observe_datapath();
        assert!(observation.checked_at >= before);
        assert!(observation.checked_at <= SystemTime::now());
        let body = serde_json::to_value(detail(observation, "instance", true, true)).unwrap();
        assert_eq!(body["kind"], "mock");
        assert_eq!(body["state"], "disabled");
        assert_eq!(body["visibility"], "none");
        assert!(body["ebpf"].is_null());
        assert!(backend.datapath_ready);
    }

    #[test]
    fn incomplete_observations_preserve_unknowns_and_checked_time() {
        let mut observation = DatapathObservation::unknown(DatapathKind::Real);
        observation.checked_at = SystemTime::UNIX_EPOCH;
        observation.programs = DatapathCheck::Verified;
        observation.routing = DatapathCheck::Verified;
        observation.routing_generation = Some(91);
        observation.admission = Some(true);
        observation.listeners_published = Some(true);
        observation.conn_state_capacity = Some(524_288);
        let mut backend = MockEbpfBackend::new();
        backend.datapath_observation_fixture = Some(observation);
        // The default projection stops at the summary; the kernel detail is asked for.
        let brief =
            serde_json::to_value(detail(backend.observe_datapath(), "instance", true, false))
                .unwrap();
        assert_eq!(
            brief["ebpf"]["routing"]["generation_id"],
            "instance:datapath:91"
        );
        assert!(brief["ebpf"].get("attachments").is_none());
        assert!(brief["ebpf"].get("maps").is_none());
        let body = serde_json::to_value(detail(backend.observe_datapath(), "instance", true, true))
            .unwrap();
        assert_eq!(body["state"], "unknown");
        assert_eq!(body["ebpf"]["checked_at"], "1970-01-01T00:00:00.000Z");
        assert_eq!(
            body["ebpf"]["routing"]["generation_id"],
            "instance:datapath:91"
        );
        assert!(body["ebpf"]["routing"]["epoch"].is_null());
        assert_eq!(body["ebpf"]["maps"]["conn_state"]["capacity"], 524_288);
        assert_eq!(body["ebpf"]["maps"]["conn_state"]["occupancy_known"], false);
        assert!(body["ebpf"]["maps"]["conn_state"]["occupancy"].is_null());
    }

    #[test]
    fn read_errors_are_bounded_safe_and_cannot_claim_active() {
        let mut observation = DatapathObservation::unknown(DatapathKind::Real);
        observation.programs = DatapathCheck::Verified;
        observation.hooks = DatapathCheck::Verified;
        observation.routing = DatapathCheck::Verified;
        observation.routing_generation = Some(1);
        observation.admission = Some(true);
        observation.listeners_published = Some(true);
        observation.conn_state_capacity = Some(1);
        assert_eq!(summary(&observation, "instance", true).state, "active");
        observation.admission = None;
        assert_eq!(summary(&observation, "instance", true).state, "unknown");
        observation.admission = Some(false);
        assert_eq!(summary(&observation, "instance", true).state, "disabled");
        observation.admission = Some(true);
        for _ in 0..1024 {
            observation.record_error(DatapathObservationError::Routing);
            observation.record_error(DatapathObservationError::Maps);
        }
        assert_eq!(observation.errors.len(), 2);
        observation.routing = DatapathCheck::Error;
        let body = serde_json::to_value(detail(observation, "instance", true, true)).unwrap();
        assert_eq!(body["state"], "degraded");
        assert!(body["ebpf"]["routing"]["generation_id"].is_null());
        assert_eq!(body["errors"][0]["code"], "routing_observation_failed");
        assert_eq!(body["ebpf"]["last_error"], "map_observation_failed");
        assert!(!body.to_string().contains("/sys/fs/bpf"));
    }

    fn tcx_observation(states: &[DatapathCheck]) -> DatapathObservation {
        let mut observation = DatapathObservation::unknown(DatapathKind::Real);
        observation.programs = DatapathCheck::Verified;
        observation.routing = DatapathCheck::Verified;
        observation.routing_generation = Some(1);
        observation.admission = Some(true);
        observation.listeners_published = Some(true);
        observation.conn_state_capacity = Some(1);
        for (index, state) in states.iter().enumerate() {
            if *state != DatapathCheck::Verified {
                observation.record_error(DatapathObservationError::Hooks);
            }
            observation.attachments.push(DatapathAttachment::interface(
                "tc_ingress",
                format!("eth{index}"),
                false,
                *state,
            ));
        }
        observation
    }

    #[test]
    fn attachments_report_their_interface_kind() {
        let body = serde_json::to_value(detail(
            tcx_observation(&[DatapathCheck::Verified]),
            "instance",
            true,
            true,
        ))
        .unwrap();
        assert_eq!(
            body["ebpf"]["attachments"],
            json!([{"name": "tc_ingress", "kind": "interface", "interface": "eth0",
                "direction": "ingress", "state": "attached"}])
        );
    }

    #[test]
    fn every_required_hook_verified_reports_active() {
        let mut observation = tcx_observation(&[DatapathCheck::Verified; 2]);
        observation.verify_required_hooks(2);
        let summary = summary(&observation, "instance", true);
        let ebpf = summary.ebpf.unwrap();
        assert_eq!(summary.state, "active");
        assert_eq!(summary.visibility, "partial");
        assert_eq!(ebpf.hooks, "attached");
        assert_eq!(ebpf.health, "healthy");
    }

    #[test]
    fn unchecked_required_hook_keeps_hooks_unknown() {
        let mut observation = tcx_observation(&[DatapathCheck::Verified; 2]);
        observation.verify_required_hooks(5);
        let unchecked = summary(&observation, "instance", true);
        let ebpf = unchecked.ebpf.unwrap();
        assert_eq!(unchecked.state, "unknown");
        assert_eq!(ebpf.hooks, "unknown");
        assert_eq!(ebpf.health, "unknown");

        let mut unqueried = tcx_observation(&[DatapathCheck::Verified]);
        unqueried.record_error(DatapathObservationError::Hooks);
        unqueried.verify_required_hooks(2);
        let summary = summary(&unqueried, "instance", true);
        let ebpf = summary.ebpf.unwrap();
        assert_eq!(summary.state, "degraded");
        assert_eq!(ebpf.hooks, "unknown");
        assert_eq!(ebpf.health, "degraded");
    }

    #[test]
    fn absent_required_hook_reports_partially_attached() {
        for required in [2, 5] {
            let mut observation =
                tcx_observation(&[DatapathCheck::Verified, DatapathCheck::Absent]);
            observation.verify_required_hooks(required);
            let summary = summary(&observation, "instance", true);
            let ebpf = summary.ebpf.unwrap();
            assert_eq!(summary.state, "degraded");
            assert_eq!(ebpf.hooks, "partially_attached");
            assert_eq!(ebpf.health, "degraded");
        }
    }

    #[test]
    fn no_owned_hook_reports_detached() {
        let mut observation = tcx_observation(&[]);
        observation.hooks = DatapathCheck::Absent;
        observation.verify_required_hooks(0);
        let summary = summary(&observation, "instance", true);
        let ebpf = summary.ebpf.unwrap();
        assert_eq!(summary.state, "detached");
        assert_eq!(ebpf.hooks, "detached");
        assert_eq!(ebpf.health, "unknown");
    }

    #[test]
    fn conn_state_entries_saturate_and_stay_within_capacity() {
        use honk_ebpf_runtime::ebpf::conn_state_entries;
        assert_eq!(conn_state_entries(10, 3, 2, Some(100)), 5);
        assert_eq!(conn_state_entries(3, 5, 4, Some(100)), 0);
        assert_eq!(conn_state_entries(u64::MAX, 0, 0, Some(100)), 100);
        assert_eq!(conn_state_entries(u64::MAX, 0, 0, None), u64::MAX);
    }

    #[test]
    fn auxiliary_maps_have_no_warning_band() {
        use honk_ebpf_runtime::ebpf::{DatapathMapPressure, gauge_map_pressure};
        assert_eq!(
            gauge_map_pressure("CONN_STATE_MAP", 75, 100),
            DatapathMapPressure::Warning
        );
        assert_eq!(
            gauge_map_pressure("REDIRECT_TRACK", 75, 100),
            DatapathMapPressure::Normal
        );
        assert_eq!(
            gauge_map_pressure("REDIRECT_TRACK", 80, 100),
            DatapathMapPressure::Degraded
        );
    }

    #[test]
    fn vpn_server_bypass_observation_serialization() {
        let mut observation = DatapathObservation::unknown(DatapathKind::Mock);
        assert!(observation.vpn_server_bypass.is_none());
        let body =
            serde_json::to_value(detail(observation.clone(), "instance", true, false)).unwrap();
        assert!(body.get("vpn_server_bypass").is_none());

        observation.vpn_server_bypass = Some(honk_ebpf_runtime::ebpf::VpnServerBypassObservation {
            enabled: true,
            ready: false,
            interface: None,
        });
        let body =
            serde_json::to_value(detail(observation.clone(), "instance", true, false)).unwrap();
        let bypass = body.get("vpn_server_bypass").unwrap();
        assert_eq!(bypass["enabled"], true);
        assert_eq!(bypass["ready"], false);
        assert!(bypass["interface"].is_null());

        observation.vpn_server_bypass = Some(honk_ebpf_runtime::ebpf::VpnServerBypassObservation {
            enabled: true,
            ready: true,
            interface: Some("tun0".to_owned()),
        });
        let body = serde_json::to_value(detail(observation, "instance", true, false)).unwrap();
        let bypass = body.get("vpn_server_bypass").unwrap();
        assert_eq!(bypass["enabled"], true);
        assert_eq!(bypass["ready"], true);
        assert_eq!(bypass["interface"], "tun0");
    }

    #[test]
    fn real_observation_populates_conn_state_occupancy_and_non_interface_attachments() {
        let mut observation = DatapathObservation::unknown(DatapathKind::Real);
        observation.programs = DatapathCheck::Verified;
        observation.hooks = DatapathCheck::Unknown;
        observation.routing = DatapathCheck::Verified;
        observation.routing_generation = Some(7);
        observation.admission = Some(true);
        observation.listeners_published = Some(true);
        observation.conn_state_capacity = Some(524_288);
        observation.conn_state_occupancy = Some(120);
        observation.attachments.push(DatapathAttachment::cgroup(
            "cgroup_sock_addr",
            "/sys/fs/cgroup",
            DatapathCheck::Unknown,
        ));
        observation.attachments.push(DatapathAttachment::other(
            "tproxy_sk_lookup",
            "sk_lookup in isolated daens",
            DatapathCheck::Unknown,
        ));
        let body = serde_json::to_value(detail(observation, "instance", true, true)).unwrap();
        assert_eq!(body["ebpf"]["maps"]["state"], "ready");
        assert_eq!(body["ebpf"]["maps"]["conn_state"]["occupancy"], 120);
        assert_eq!(body["ebpf"]["maps"]["conn_state"]["occupancy_known"], true);
        assert_eq!(
            body["ebpf"]["attachments"],
            json!([
                {"name": "cgroup_sock_addr", "kind": "cgroup", "cgroup": "/sys/fs/cgroup", "state": "unknown"},
                {"name": "tproxy_sk_lookup", "kind": "other", "hook": "sk_lookup in isolated daens", "state": "unknown"}
            ])
        );
    }

    #[test]
    fn x_honk_diagnostics_formats_counters_maps_and_isolates_faults() {
        let mut backend = MockEbpfBackend::new();
        backend.bpf_stats.insert(
            honk_ebpf_common::conn::BpfStatsKey::UdpConnOverflow as u32,
            7,
        );
        backend
            .admission_pressure
            .store(true, std::sync::atomic::Ordering::Relaxed);
        backend.datapath_ready = true;
        backend
            .datapath_flags_writes
            .lock()
            .push(honk_ebpf_common::DATAPATH_FLAG_VPN_GATE);

        let diag = backend.observe_datapath_diagnostics(false);
        let body = serde_json::to_value(build_x_honk_diagnostics(
            diag,
            Vec::new(),
            JanitorTelemetrySnapshot {
                sweeps_total: 3,
                last_duration_ms: 4,
                cadence_mode: "steady_60s",
                ..Default::default()
            },
            true,
            "inst-1",
            true,
            false,
        ))
        .unwrap();
        assert_eq!(body["schema_version"], X_HONK_DATAPATH_SCHEMA_VERSION);
        assert_eq!(body["detail"], "summary");
        assert_eq!(body["kind"], "mock");
        assert_eq!(body["admission_pressure"], true);
        assert_eq!(body["flags"]["vpn_gate"], true);
        assert_eq!(body["counters"]["available"], true);
        assert_eq!(body["counters"]["values"]["udp_conn_overflow"], "7");
        assert_eq!(body["janitor"]["sweeps_total"], 3);
        assert_eq!(body["janitor"]["cadence_mode"], "steady_60s");
        assert_eq!(body["map_health"]["total"], 3);
        assert_eq!(body["map_health"]["observable"], 3);
        assert_eq!(body["maps"][0]["category"], "conntrack");
        assert_eq!(body["maps"][0]["eviction_mode"], "fenced_janitor");
        assert_eq!(body["maps"][0]["observable"], true);
        assert_eq!(body["maps"][0]["admission_critical"], true);
        assert!(body["backend_selections"].is_array());
        assert_eq!(body["backend_selections"].as_array().unwrap().len(), 10);
        assert_eq!(body["backend_selections"][0]["probed"], "unknown");
        assert_eq!(body["backend_selections"][0]["verified"], false);
        assert!(body["platform"]["os"].is_string());
        assert!(body["platform"]["kernel_floor"].is_string());
        assert!(body["programs"].is_null());
        assert_eq!(body["maps"].as_array().unwrap().len(), 3);

        backend.telemetry_faults.lock().stats = true;
        let faulted = backend.observe_datapath_diagnostics(true);
        let faulted_body = serde_json::to_value(build_x_honk_diagnostics(
            faulted,
            Vec::new(),
            JanitorTelemetrySnapshot::default(),
            true,
            "inst-1",
            true,
            true,
        ))
        .unwrap();
        assert_eq!(faulted_body["detail"], "deep");
        assert_eq!(faulted_body["counters"]["available"], false);
        assert_eq!(faulted_body["counters"]["error"], "counter_read_failed");
        assert!(faulted_body["counters"]["values"].is_null());
        assert_eq!(faulted_body["programs"], json!([]));
    }
}
