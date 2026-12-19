//! Datapath observation, map metadata, and kernel platform diagnostics.

use super::{EbpfBackend, PnameSupport};

pub const MAX_DATAPATH_PROGRAMS: usize = 64;
pub const MAX_DATAPATH_ATTACHMENTS: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatapathKind {
    Real,
    Mock,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatapathCheck {
    Verified,
    Absent,
    Unknown,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatapathObservationError {
    Programs,
    Hooks,
    Routing,
    Admission,
    Maps,
    Limit,
}

#[derive(Debug, Clone)]
pub struct DatapathProgram {
    pub name: String,
    pub id: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DatapathAttachmentKind {
    #[default]
    Interface,
    Cgroup,
    Other,
}

#[derive(Debug, Clone)]
pub struct DatapathAttachment {
    pub program: String,
    pub kind: DatapathAttachmentKind,
    pub interface: String,
    pub egress: bool,
    pub state: DatapathCheck,
}

impl DatapathAttachment {
    pub fn interface(
        program: impl Into<String>,
        interface: impl Into<String>,
        egress: bool,
        state: DatapathCheck,
    ) -> Self {
        Self {
            program: program.into(),
            kind: DatapathAttachmentKind::Interface,
            interface: interface.into(),
            egress,
            state,
        }
    }

    pub fn cgroup(
        program: impl Into<String>,
        cgroup: impl Into<String>,
        state: DatapathCheck,
    ) -> Self {
        Self {
            program: program.into(),
            kind: DatapathAttachmentKind::Cgroup,
            interface: cgroup.into(),
            egress: false,
            state,
        }
    }

    pub fn other(
        program: impl Into<String>,
        hook: impl Into<String>,
        state: DatapathCheck,
    ) -> Self {
        Self {
            program: program.into(),
            kind: DatapathAttachmentKind::Other,
            interface: hook.into(),
            egress: false,
            state,
        }
    }
}

/// Facts checked during one read of the backend cell, not configuration intent.
/// VPN server bypass status for datapath observation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct VpnServerBypassObservation {
    pub enabled: bool,
    pub ready: bool,
    pub interface: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DatapathObservation {
    pub kind: DatapathKind,
    pub checked_at: std::time::SystemTime,
    pub programs: DatapathCheck,
    pub loaded_programs: Vec<DatapathProgram>,
    pub hooks: DatapathCheck,
    pub routing: DatapathCheck,
    pub routing_generation: Option<u64>,
    pub admission: Option<bool>,
    pub listeners_published: Option<bool>,
    pub attachments: Vec<DatapathAttachment>,
    pub conn_state_capacity: Option<u32>,
    pub conn_state_occupancy: Option<u64>,
    pub errors: Vec<DatapathObservationError>,
    pub vpn_server_bypass: Option<VpnServerBypassObservation>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DatapathOccupancyMode {
    PercpuGauge,
    ExactCount,
    InfoOnly,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DatapathMapPressure {
    Normal,
    Warning,
    Degraded,
    Configured,
    NotApplicable,
    Unavailable,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct DatapathMapEntry {
    pub name: String,
    pub id: Option<u32>,
    pub map_type: String,
    pub category: &'static str,
    pub purpose: &'static str,
    pub lifecycle: &'static str,
    pub eviction_mode: &'static str,
    pub observable: bool,
    pub admission_critical: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning_percent: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub critical_percent: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_size: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_size: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub map_flags: Option<u32>,
    pub entries: Option<u64>,
    pub max_entries: u32,
    pub occupancy_mode: DatapathOccupancyMode,
    pub pressure: DatapathMapPressure,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observation_fallback: Option<&'static str>,
    pub error: Option<&'static str>,
}

#[derive(Debug, Clone, Copy)]
pub struct MapSemanticMeta {
    pub category: &'static str,
    pub purpose: &'static str,
    pub lifecycle: &'static str,
    pub eviction_mode: &'static str,
    pub observable: bool,
    pub admission_critical: bool,
    pub warning_percent: Option<u8>,
    pub critical_percent: Option<u8>,
}

pub fn map_metadata(name: &str) -> MapSemanticMeta {
    match name {
        "CONN_STATE_MAP" => MapSemanticMeta {
            category: "conntrack",
            purpose: "Main TCP/UDP conntrack state and cached routing decision",
            lifecycle: "fenced_janitor",
            eviction_mode: "fenced_janitor",
            observable: true,
            admission_critical: true,
            warning_percent: Some(70),
            critical_percent: Some(85),
        },
        "REDIRECT_TRACK" => MapSemanticMeta {
            category: "routing",
            purpose: "Client reply NAT/redirection state for redirected UDP flows",
            lifecycle: "fenced_janitor",
            eviction_mode: "fenced_janitor",
            observable: true,
            admission_critical: false,
            warning_percent: Some(70),
            critical_percent: Some(85),
        },
        "ROUTING_HANDOFF_MAP" => MapSemanticMeta {
            category: "routing",
            purpose: "Userspace routing handoff state for queued TCP/UDP flows",
            lifecycle: "fenced_janitor",
            eviction_mode: "fenced_janitor",
            observable: true,
            admission_critical: false,
            warning_percent: Some(70),
            critical_percent: Some(85),
        },
        "CLIENT_REPLY_TRACK" => MapSemanticMeta {
            category: "routing",
            purpose: "LAN reply framing cache keyed by client tuple",
            lifecycle: "kernel_lru",
            eviction_mode: "kernel_lru",
            observable: true,
            admission_critical: false,
            warning_percent: None,
            critical_percent: None,
        },
        "CONN_STATE_OCCUPANCY" | "AUX_OCCUPANCY" => MapSemanticMeta {
            category: "telemetry",
            purpose: "Per-CPU insertion/deletion occupancy gauges",
            lifecycle: "static",
            eviction_mode: "none",
            observable: false,
            admission_critical: false,
            warning_percent: None,
            critical_percent: None,
        },
        "BPF_STATS_MAP" | "OUTBOUND_STATS" | "OUTBOUND_TX_RX_STATS" | "EVENT_RINGBUF" => {
            MapSemanticMeta {
                category: "telemetry",
                purpose: "Kernel counters, per-outbound byte/packet stats, and flow event ringbuf",
                lifecycle: "static",
                eviction_mode: "none",
                observable: false,
                admission_critical: false,
                warning_percent: None,
                critical_percent: None,
            }
        }
        "LISTEN_SOCKET_MAP" | "TCP_LIVE_PINS" | "TCP_PUBLISHING" | "TCP_SOCKET_BINDING"
        | "SOCKET_IDENTITY" => MapSemanticMeta {
            category: "socket",
            purpose: "TPROXY listener sockets, active TCP pins, and socket identity metadata",
            lifecycle: "runtime_owned",
            eviction_mode: if name == "TCP_PUBLISHING" {
                "kernel_lru"
            } else {
                "runtime_owned"
            },
            observable: name != "SOCKET_IDENTITY",
            admission_critical: false,
            warning_percent: None,
            critical_percent: None,
        },
        "ROUTING_POLICY_ROOT" | "OUTBOUND_CONNECTIVITY_MAP" => MapSemanticMeta {
            category: "policy",
            purpose: "Atomic generation-swapped routing policy root and outbound liveness",
            lifecycle: "generation_swap",
            eviction_mode: "generation_swap",
            observable: false,
            admission_critical: true,
            warning_percent: None,
            critical_percent: None,
        },
        "VPN_SERVER_IP" | "VPN_SERVER_PORT" => MapSemanticMeta {
            category: "policy",
            purpose: "Configured external VPN server endpoints eligible for ready-gated direct bypass",
            lifecycle: "runtime_owned",
            eviction_mode: "runtime_owned",
            observable: true,
            admission_critical: false,
            warning_percent: None,
            critical_percent: None,
        },
        "RECEIVE_TRACE"
        | "RECEIVE_TRACE_ACTIVE_COOKIE"
        | "ROUTE_TRACE_MAP"
        | "ROUTE_TRACE_SEQUENCE" => MapSemanticMeta {
            category: "trace",
            purpose: "UDP receive evidence trace batching and per-flow route witness cache",
            lifecycle: "socket_owned",
            eviction_mode: if name == "RECEIVE_TRACE" {
                "socket_owned"
            } else {
                "kernel_lru"
            },
            observable: name != "RECEIVE_TRACE",
            admission_critical: false,
            warning_percent: None,
            critical_percent: None,
        },
        "FRAG_VERDICT" | "NEW_FLOW_RATE" | "ADMISSION_PRESSURE" | "RETIRE_ACTIVE"
        | "RETIRE_FENCE" | "RETIRE_GRACE_ROOT" | "DATAPATH_STATE_MAP" | "DATAPATH_FLAGS_MAP" => {
            MapSemanticMeta {
                category: "guard",
                purpose: "Fragment verdicts, per-CPU new-flow rate guard, admission pressure, and fenced retirement",
                lifecycle: "runtime_guard",
                eviction_mode: if matches!(name, "FRAG_VERDICT" | "NEW_FLOW_RATE") {
                    "kernel_lru"
                } else {
                    "none"
                },
                observable: matches!(name, "FRAG_VERDICT" | "NEW_FLOW_RATE" | "RETIRE_FENCE"),
                admission_critical: false,
                warning_percent: None,
                critical_percent: None,
            }
        }
        _ if name.starts_with("ROUTING_") || name.starts_with("RULE_") => MapSemanticMeta {
            category: "policy",
            purpose: "Compiled routing policy fact/match table",
            lifecycle: "generation_swap",
            eviction_mode: "generation_swap",
            observable: name != "ROUTING_GENERATION_SEQUENCE",
            admission_critical: false,
            warning_percent: None,
            critical_percent: None,
        },
        _ => MapSemanticMeta {
            category: "internal",
            purpose: "Internal eBPF runtime coordination or scratch state",
            lifecycle: "static",
            eviction_mode: "none",
            observable: false,
            admission_critical: false,
            warning_percent: None,
            critical_percent: None,
        },
    }
}

impl DatapathMapEntry {
    pub fn with_error(mut self, error: &'static str) -> Self {
        self.error = Some(error);
        self
    }
}

pub fn new_map_entry(
    name: String,
    id: Option<u32>,
    map_type: String,
    entries: Option<u64>,
    max_entries: u32,
    occupancy_mode: DatapathOccupancyMode,
    pressure: DatapathMapPressure,
) -> DatapathMapEntry {
    let meta = map_metadata(&name);
    DatapathMapEntry {
        name,
        id,
        map_type,
        category: meta.category,
        purpose: meta.purpose,
        lifecycle: meta.lifecycle,
        eviction_mode: meta.eviction_mode,
        observable: meta.observable,
        admission_critical: meta.admission_critical,
        warning_percent: meta.warning_percent,
        critical_percent: meta.critical_percent,
        key_size: None,
        value_size: None,
        map_flags: None,
        entries,
        max_entries,
        occupancy_mode,
        pressure,
        observation_fallback: None,
        error: None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ReceiveTraceDiagnostics {
    pub enabled: bool,
    pub backend: &'static str,
    pub candidate_attached: bool,
    pub ipv4_attached: bool,
    pub ipv6_attached: bool,
    pub registered_sockets: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Default for ReceiveTraceDiagnostics {
    fn default() -> Self {
        Self {
            enabled: false,
            backend: "uninitialized",
            candidate_attached: false,
            ipv4_attached: false,
            ipv6_attached: false,
            registered_sockets: 0,
            fallback_reason: None,
            error: None,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct DatapathProgramDetail {
    pub id: u32,
    pub name: String,
    pub program_type: Option<String>,
    pub map_count: Option<u32>,
    pub map_ids: Vec<u32>,
}

#[derive(Debug, Clone)]
pub struct BpfStatsCountersSnapshot {
    pub available: bool,
    pub observed_at: std::time::SystemTime,
    pub values: Option<Vec<(&'static str, u64)>>,
    pub error: Option<&'static str>,
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct DatapathFlagsSnapshot {
    pub vpn_gate: bool,
    pub vpn_ready: bool,
    pub vpn_interface: Option<String>,
    pub raw_flags: Option<u32>,
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct SocketOwnershipDiagnostics {
    pub mode: &'static str,
    pub active: bool,
    pub so_mark_conflict_mitigated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<&'static str>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct CgroupHookObservation {
    pub hook: &'static str,
    pub owner: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flags: Option<u32>,
    pub multi_attach: bool,
    pub program_ids: Vec<u32>,
    pub honk_attached: bool,
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct KernelPlatformDiagnostics {
    pub os: &'static str,
    pub arch: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kernel_version: Option<String>,
    pub kernel_floor: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kernel_floor_met: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_size_bytes: Option<u64>,
    pub btf_available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub btf_size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bpf_jit_enable: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bpf_stats_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cgroup_v2_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub daens_netns_id: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub daens_netns_cookie: Option<u64>,
    pub socket_ownership: SocketOwnershipDiagnostics,
    pub cgroup_hooks: Vec<CgroupHookObservation>,
}

impl KernelPlatformDiagnostics {
    pub fn probe_host_base() -> Self {
        let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .ok()
            .map(|text| text.trim().to_owned())
            .filter(|text| !text.is_empty());
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let btf_meta = std::fs::metadata("/sys/kernel/btf/vmlinux").ok();
        let bpf_jit_enable = std::fs::read_to_string("/proc/sys/net/core/bpf_jit_enable")
            .ok()
            .and_then(|text| text.trim().parse::<i32>().ok());
        let bpf_stats_enabled = std::fs::read_to_string("/proc/sys/kernel/bpf_stats_enabled")
            .ok()
            .and_then(|text| match text.trim() {
                "0" => Some(false),
                "1" => Some(true),
                _ => None,
            });
        Self {
            os: if cfg!(target_os = "android") {
                "android"
            } else {
                std::env::consts::OS
            },
            arch: std::env::consts::ARCH,
            release,
            kernel_version: None,
            kernel_floor: if cfg!(target_os = "android") {
                "6.1.0"
            } else {
                "6.12.0"
            },
            kernel_floor_met: None,
            page_size_bytes: u64::try_from(page_size).ok().filter(|size| *size > 0),
            btf_available: btf_meta.is_some(),
            btf_size_bytes: btf_meta.map(|meta| meta.len()),
            bpf_jit_enable,
            bpf_stats_enabled,
            cgroup_v2_path: None,
            daens_netns_id: None,
            daens_netns_cookie: None,
            socket_ownership: SocketOwnershipDiagnostics {
                mode: "unknown",
                active: false,
                so_mark_conflict_mitigated: false,
                detail: None,
            },
            cgroup_hooks: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct DatapathDiagnosticsObservation {
    pub observation: DatapathObservation,
    pub admission_pressure: Option<bool>,
    pub retire_active: Option<bool>,
    pub flags: DatapathFlagsSnapshot,
    pub counters: BpfStatsCountersSnapshot,
    pub maps: Vec<DatapathMapEntry>,
    pub programs: Option<Vec<DatapathProgramDetail>>,
    pub pname_support: PnameSupport,
    pub tc_attach_mode: Option<&'static str>,
    pub delivery_link: Option<&'static str>,
    pub redirect_peer: Option<bool>,
    pub batch_lookup: crate::ebpf::probe::BatchProbeState,
    pub flow_batch_lookup: crate::ebpf::probe::BatchProbeState,
    pub receive_trace: ReceiveTraceDiagnostics,
    pub platform: KernelPlatformDiagnostics,
}

/// Live `CONN_STATE_MAP` entries from the per-CPU insert and delete gauges and
/// the userspace delete count, capped at the map's capacity when known.
pub fn conn_state_entries(
    inserts: u64,
    ebpf_deletes: u64,
    userspace_deletes: u64,
    capacity: Option<u32>,
) -> u64 {
    let live = inserts
        .saturating_sub(ebpf_deletes)
        .saturating_sub(userspace_deletes);
    capacity.map_or(live, |capacity| live.min(u64::from(capacity)))
}

pub fn gauge_map_pressure(name: &str, entries: u64, max_entries: u32) -> DatapathMapPressure {
    if max_entries == 0 {
        return DatapathMapPressure::Unavailable;
    }
    let ratio = (entries as f64) / (max_entries as f64);
    // The janitor has no elevated watermark for the auxiliary maps.
    let (elevated, degraded) = if name == "CONN_STATE_MAP" {
        (
            crate::watermarks::CONN_STATE_ELEVATED_WATERMARK,
            crate::watermarks::CONN_STATE_PRESSURE_WATERMARK,
        )
    } else {
        let degraded = crate::watermarks::AUX_MAP_PRESSURE_WATERMARK;
        (degraded, degraded)
    };
    if ratio >= degraded {
        DatapathMapPressure::Degraded
    } else if ratio >= elevated {
        DatapathMapPressure::Warning
    } else {
        DatapathMapPressure::Normal
    }
}

pub fn collect_gauge_maps(
    conn_res: Result<u64, &'static str>,
    conn_cap: u32,
    aux_res: anyhow::Result<(u64, u64)>,
) -> Vec<DatapathMapEntry> {
    let conn = match conn_res {
        Ok(entries) => new_map_entry(
            "CONN_STATE_MAP".to_owned(),
            None,
            "hash".to_owned(),
            Some(entries),
            conn_cap,
            DatapathOccupancyMode::PercpuGauge,
            gauge_map_pressure("CONN_STATE_MAP", entries, conn_cap),
        ),
        Err(error) => new_map_entry(
            "CONN_STATE_MAP".to_owned(),
            None,
            "hash".to_owned(),
            None,
            conn_cap,
            DatapathOccupancyMode::Unavailable,
            DatapathMapPressure::Unavailable,
        )
        .with_error(error),
    };
    let aux_cap = crate::watermarks::AUX_MAP_CAPACITY as u32;
    let (redirect, handoff) = match aux_res {
        Ok((redirect_entries, handoff_entries)) => (
            new_map_entry(
                "REDIRECT_TRACK".to_owned(),
                None,
                "hash".to_owned(),
                Some(redirect_entries),
                aux_cap,
                DatapathOccupancyMode::PercpuGauge,
                gauge_map_pressure("REDIRECT_TRACK", redirect_entries, aux_cap),
            ),
            new_map_entry(
                "ROUTING_HANDOFF_MAP".to_owned(),
                None,
                "hash".to_owned(),
                Some(handoff_entries),
                aux_cap,
                DatapathOccupancyMode::PercpuGauge,
                gauge_map_pressure("ROUTING_HANDOFF_MAP", handoff_entries, aux_cap),
            ),
        ),
        Err(_) => (
            new_map_entry(
                "REDIRECT_TRACK".to_owned(),
                None,
                "hash".to_owned(),
                None,
                aux_cap,
                DatapathOccupancyMode::Unavailable,
                DatapathMapPressure::Unavailable,
            )
            .with_error("aux_occupancy_read_failed"),
            new_map_entry(
                "ROUTING_HANDOFF_MAP".to_owned(),
                None,
                "hash".to_owned(),
                None,
                aux_cap,
                DatapathOccupancyMode::Unavailable,
                DatapathMapPressure::Unavailable,
            )
            .with_error("aux_occupancy_read_failed"),
        ),
    };
    vec![conn, redirect, handoff]
}

pub fn collect_bpf_stats_snapshot(
    backend: &(impl EbpfBackend + ?Sized),
) -> BpfStatsCountersSnapshot {
    let observed_at = std::time::SystemTime::now();
    let mut values = Vec::with_capacity(honk_ebpf_common::conn::BpfStatsKey::ALL.len());
    for key in honk_ebpf_common::conn::BpfStatsKey::ALL {
        match backend.get_bpf_stats(key as u32) {
            Ok(val) => values.push((key.label(), val.unwrap_or(0))),
            Err(_) => {
                return BpfStatsCountersSnapshot {
                    available: false,
                    observed_at,
                    values: None,
                    error: Some("counter_read_failed"),
                };
            }
        }
    }
    BpfStatsCountersSnapshot {
        available: true,
        observed_at,
        values: Some(values),
        error: None,
    }
}

impl DatapathObservation {
    pub fn unknown(kind: DatapathKind) -> Self {
        Self {
            kind,
            checked_at: std::time::SystemTime::now(),
            programs: DatapathCheck::Unknown,
            loaded_programs: Vec::new(),
            hooks: DatapathCheck::Unknown,
            routing: DatapathCheck::Unknown,
            routing_generation: None,
            admission: None,
            listeners_published: None,
            attachments: Vec::new(),
            conn_state_capacity: None,
            conn_state_occupancy: None,
            errors: Vec::new(),
            vpn_server_bypass: None,
        }
    }

    pub fn record_error(&mut self, error: DatapathObservationError) {
        if !self.errors.contains(&error) {
            self.errors.push(error);
        }
    }

    /// Claims hooks only when each of the `required` hooks was checked and found
    /// attached. A required hook that cannot be checked keeps `hooks` unknown.
    pub fn verify_required_hooks(&mut self, required: usize) {
        if required > 0
            && self.attachments.len() == required
            && self
                .attachments
                .iter()
                .all(|attachment| attachment.state == DatapathCheck::Verified)
        {
            self.hooks = DatapathCheck::Verified;
        }
    }
}
