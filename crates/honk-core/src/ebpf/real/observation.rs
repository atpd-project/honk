use super::*;
use crate::ebpf::interface::{Binding, Direction, OwnedLink};
use crate::ebpf::{
    DatapathAttachment, DatapathCheck, DatapathDiagnosticsObservation, DatapathFlagsSnapshot,
    DatapathKind, DatapathMapEntry, DatapathMapPressure, DatapathObservation,
    DatapathObservationError, DatapathOccupancyMode, DatapathProgram, DatapathProgramDetail,
    MAX_DATAPATH_ATTACHMENTS, MAX_DATAPATH_PROGRAMS, USERSPACE_CONN_STATE_DELETES,
    VpnServerBypassObservation, collect_bpf_stats_snapshot, collect_gauge_maps,
};
use aya::maps::IterableMap;
use aya::programs::{ProgramError, links::FdLink};
use std::os::fd::AsRawFd;

impl RealEbpfBackend {
    pub(super) fn observe_backend(&self) -> DatapathObservation {
        let mut result = DatapathObservation::unknown(DatapathKind::Real);
        let Some(loader) = &self.programs else {
            result.programs = DatapathCheck::Absent;
            result.hooks = DatapathCheck::Absent;
            result.routing = DatapathCheck::Absent;
            return result;
        };
        result.listeners_published = Some(self.listeners_published);
        if let Some(bpf) = loader.try_object() {
            result.programs = DatapathCheck::Absent;
            for (index, (name, program)) in bpf.programs().enumerate() {
                if index == MAX_DATAPATH_PROGRAMS {
                    result.programs = DatapathCheck::Unknown;
                    result.record_error(DatapathObservationError::Limit);
                    break;
                }
                match program.info() {
                    Ok(info) => {
                        result.loaded_programs.push(DatapathProgram {
                            name: name.to_owned(),
                            id: info.id(),
                        });
                        if result.programs != DatapathCheck::Error {
                            result.programs = DatapathCheck::Verified;
                        }
                    }
                    Err(ProgramError::NotLoaded) => {}
                    Err(_) => {
                        result.programs = DatapathCheck::Error;
                        result.record_error(DatapathObservationError::Programs);
                    }
                }
            }
        } else {
            result.programs = DatapathCheck::Unknown;
        }
        match self.observed_routing_generation() {
            Ok(Some(generation)) => {
                result.routing = DatapathCheck::Verified;
                result.routing_generation = Some(generation);
            }
            Ok(None) => result.routing = DatapathCheck::Absent,
            Err(_) => {
                result.routing = DatapathCheck::Error;
                result.record_error(DatapathObservationError::Routing);
            }
        }
        match self.array_get::<u32>("DATAPATH_STATE_MAP", 0) {
            Ok(Some(0)) => result.admission = Some(false),
            Ok(Some(1)) => result.admission = Some(true),
            _ => result.record_error(DatapathObservationError::Admission),
        }
        match self
            .hash_map::<TuplesKey, FlowMapValue<ConnState>>("CONN_STATE_MAP")
            .and_then(|map| Ok(map.map().info()?.max_entries()))
        {
            Ok(capacity) => result.conn_state_capacity = Some(capacity),
            Err(_) => result.record_error(DatapathObservationError::Maps),
        }
        match self.conn_state_occupancy() {
            Ok((inserts, ebpf_deletes)) => {
                let userspace_deletes =
                    USERSPACE_CONN_STATE_DELETES.load(std::sync::atomic::Ordering::Relaxed);
                let raw = inserts as i64 - ebpf_deletes as i64 - userspace_deletes as i64;
                let estimated = u64::try_from(raw.max(0)).unwrap_or(0);
                result.conn_state_occupancy = Some(
                    result
                        .conn_state_capacity
                        .map_or(estimated, |capacity| estimated.min(u64::from(capacity))),
                );
            }
            Err(_) => result.record_error(DatapathObservationError::Maps),
        }
        let flags = self
            .array_get::<u32>("DATAPATH_FLAGS_MAP", 0)
            .ok()
            .flatten()
            .unwrap_or(0);
        let gate_flag = (flags & honk_ebpf_common::DATAPATH_FLAG_VPN_GATE) != 0;
        if self.vpn_gate_enabled || gate_flag {
            let ready = (flags & honk_ebpf_common::DATAPATH_FLAG_VPN_READY) != 0;
            result.vpn_server_bypass = Some(VpnServerBypassObservation {
                enabled: true,
                ready,
                interface: if ready {
                    self.vpn_bypass_interface.clone()
                } else {
                    None
                },
            });
        }
        // A retained link FD alone does not prove its hook is still installed.
        // TCX queries below check the host interfaces and dae0. aya exposes no
        // query for the cgroup and sk_lookup hooks, and dae0peer sits in daens,
        // so those required hooks stay unchecked and `hooks` stays unknown.
        let owned = self.bindings.owned();
        if owned.is_empty()
            && self.cgroup_sock_links.is_empty()
            && self.cgroup_sock_addr_links.is_empty()
            && self.dae0_ingress_link.is_none()
            && self.dae0peer_ingress_link.is_none()
            && self.sk_lookup_link.is_none()
        {
            result.hooks = DatapathCheck::Absent;
        }
        let tracked = owned.len() + usize::from(self.dae0_ingress_link.is_some());
        let dae0 = self
            .dae0_ingress_link
            .as_ref()
            .filter(|_| owned.len() < MAX_DATAPATH_ATTACHMENTS)
            .map(|link| observe_dae0(link, &result.loaded_programs));
        let bound = owned
            .iter()
            .take(MAX_DATAPATH_ATTACHMENTS)
            .map(|(binding, link_id, link)| {
                observe_binding(binding, *link_id, link, &result.loaded_programs)
            })
            .chain(dae0)
            .collect::<Vec<_>>();
        for observed in bound {
            match observed {
                Ok(attachment) => {
                    if attachment.state != DatapathCheck::Verified {
                        result.record_error(DatapathObservationError::Hooks);
                    }
                    result.attachments.push(attachment);
                }
                Err(_) => result.record_error(DatapathObservationError::Hooks),
            }
        }
        if tracked > MAX_DATAPATH_ATTACHMENTS {
            result.record_error(DatapathObservationError::Limit);
        }
        if !self.cgroup_sock_links.is_empty() && result.attachments.len() < MAX_DATAPATH_ATTACHMENTS
        {
            result.attachments.push(DatapathAttachment::cgroup(
                "cgroup_sock",
                "/",
                DatapathCheck::Unknown,
            ));
        }
        if !self.cgroup_sock_addr_links.is_empty()
            && result.attachments.len() < MAX_DATAPATH_ATTACHMENTS
        {
            result.attachments.push(DatapathAttachment::cgroup(
                "cgroup_sock_addr",
                "/",
                DatapathCheck::Unknown,
            ));
        }
        if self.dae0peer_ingress_link.is_some()
            && result.attachments.len() < MAX_DATAPATH_ATTACHMENTS
        {
            result.attachments.push(DatapathAttachment::other(
                "dae0peer_ingress",
                "dae0peer ingress in isolated daens",
                DatapathCheck::Unknown,
            ));
        }
        if self.sk_lookup_link.is_some() && result.attachments.len() < MAX_DATAPATH_ATTACHMENTS {
            result.attachments.push(DatapathAttachment::other(
                "tproxy_sk_lookup",
                "sk_lookup in isolated daens",
                DatapathCheck::Unknown,
            ));
        }
        // Every hook the real datapath owns is required: the configured TCX
        // hooks, the cgroup hooks when cgroup v2 is present, and dae0_ingress,
        // dae0peer_ingress and tproxy_sk_lookup, which startup always attaches.
        let required =
            owned.len() + self.cgroup_sock_links.len() + self.cgroup_sock_addr_links.len() + 3;
        result.verify_required_hooks(required);
        result.checked_at = std::time::SystemTime::now();
        result
    }
}

/// An owned interface binding: the held link or clsact filter must match the
/// recorded program on that interface's chain.
fn observe_binding(
    binding: &Binding,
    link_id: u32,
    link: &OwnedLink,
    programs: &[DatapathProgram],
) -> anyhow::Result<DatapathAttachment> {
    match link {
        OwnedLink::Tcx(fd) => {
            let info = bindings::link_info(fd.as_raw_fd())?;
            anyhow::ensure!(
                info.id == link_id
                    && info.ifindex == binding.ifindex.get()
                    && info.attach_type == bindings::tcx_attach_type(binding.direction),
                "interface identity changed during observation"
            );
            let program = programs
                .iter()
                .find(|program| program.id == info.program_id)
                .ok_or_else(|| anyhow::anyhow!("hook program is not owned"))?;
            let verified = bindings::query_chain(binding.ifindex.get(), binding.direction)
                .map_err(|error| anyhow::anyhow!("query TCX chain: {error}"))?
                .contains_link(link_id);
            Ok(DatapathAttachment::interface(
                program.name.clone(),
                binding.interface.clone(),
                binding.direction == Direction::Egress,
                if verified {
                    DatapathCheck::Verified
                } else {
                    DatapathCheck::Absent
                },
            ))
        }
        OwnedLink::Clsact(cls) => {
            anyhow::ensure!(
                cls.handle == link_id
                    && cls.ifindex == binding.ifindex
                    && cls.direction == binding.direction,
                "clsact binding identity mismatch during observation"
            );
            let program_name = binding.program.name();
            let program = programs
                .iter()
                .find(|program| program.name == program_name)
                .ok_or_else(|| anyhow::anyhow!("hook program is not owned"))?;
            let verified = bindings::clsact_has(
                binding.ifindex.get(),
                binding.direction,
                cls.handle,
                cls.priority,
                program.id,
            )
            .map_err(|error| anyhow::anyhow!("query clsact filters: {error}"))?;
            Ok(DatapathAttachment::interface(
                program.name.clone(),
                binding.interface.clone(),
                binding.direction == Direction::Egress,
                if verified {
                    DatapathCheck::Verified
                } else {
                    DatapathCheck::Absent
                },
            ))
        }
    }
}

/// The dae0 ingress link: TCX FdLink/OwnedFd or netlink clsact filter.
fn verify_tcx_link_info(
    ifindex: u32,
    program_id: u32,
    link_id: u32,
    programs: &[DatapathProgram],
) -> anyhow::Result<DatapathAttachment> {
    let program = programs
        .iter()
        .find(|program| program.id == program_id)
        .ok_or_else(|| anyhow::anyhow!("hook program is not owned"))?;
    let verified = bindings::query_chain(ifindex, Direction::Ingress)
        .map_err(|error| anyhow::anyhow!("query TCX chain: {error}"))?
        .contains_link(link_id);
    Ok(DatapathAttachment::interface(
        program.name.clone(),
        "dae0",
        false,
        if verified {
            DatapathCheck::Verified
        } else {
            DatapathCheck::Absent
        },
    ))
}

fn observe_dae0(
    link: &InternalTcLink,
    programs: &[DatapathProgram],
) -> anyhow::Result<DatapathAttachment> {
    let ifindex = nix::net::if_::if_nametoindex("dae0")?;
    match link {
        InternalTcLink::Tcx(link) => {
            let fd: &FdLink = link.try_into()?;
            let info = fd.info()?;
            verify_tcx_link_info(ifindex, info.program_id(), info.id(), programs)
        }
        InternalTcLink::TcxFd(fd) => {
            let info = bindings::link_info(fd.as_raw_fd())
                .map_err(|error| anyhow::anyhow!("read TCX link info: {error}"))?;
            verify_tcx_link_info(ifindex, info.program_id, info.id, programs)
        }
        InternalTcLink::Clsact {
            ifindex: held_ifindex,
            prog_id,
            handle,
            priority,
            ..
        } => {
            anyhow::ensure!(
                ifindex == held_ifindex.get(),
                "dae0 ifindex changed during observation"
            );
            let program = programs
                .iter()
                .find(|program| program.id == *prog_id)
                .ok_or_else(|| anyhow::anyhow!("hook program is not owned"))?;
            let verified =
                bindings::clsact_has(ifindex, Direction::Ingress, *handle, *priority, *prog_id)
                    .map_err(|error| anyhow::anyhow!("query clsact filters: {error}"))?;
            Ok(DatapathAttachment::interface(
                program.name.clone(),
                "dae0",
                false,
                if verified {
                    DatapathCheck::Verified
                } else {
                    DatapathCheck::Absent
                },
            ))
        }
    }
}

impl RealEbpfBackend {
    pub(super) fn observe_diagnostics(&self, deep: bool) -> DatapathDiagnosticsObservation {
        let observation = self.observe_backend();
        let raw_flags = self
            .array_get::<u32>("DATAPATH_FLAGS_MAP", 0)
            .ok()
            .flatten();
        let flags = DatapathFlagsSnapshot {
            vpn_gate: raw_flags
                .is_some_and(|f| (f & honk_ebpf_common::DATAPATH_FLAG_VPN_GATE) != 0)
                || observation
                    .vpn_server_bypass
                    .as_ref()
                    .is_some_and(|vpn| vpn.enabled),
            vpn_ready: raw_flags
                .is_some_and(|f| (f & honk_ebpf_common::DATAPATH_FLAG_VPN_READY) != 0)
                || observation
                    .vpn_server_bypass
                    .as_ref()
                    .is_some_and(|vpn| vpn.ready),
            vpn_interface: observation
                .vpn_server_bypass
                .as_ref()
                .and_then(|vpn| vpn.interface.clone()),
            raw_flags,
        };
        let admission_pressure = self
            .array_get::<u32>("ADMISSION_PRESSURE", 0)
            .ok()
            .flatten()
            .map(|value| value != 0);
        let retire_active = self
            .array_get::<u32>("RETIRE_ACTIVE", 0)
            .ok()
            .flatten()
            .map(|value| value != 0);
        let counters = collect_bpf_stats_snapshot(self);
        let conn_cap = observation
            .conn_state_capacity
            .unwrap_or(honk_ebpf_common::conn::MAX_CONN_STATE_NUM);
        let conn_res = self
            .conn_state_occupancy()
            .map(|(inserts, ebpf_deletes)| {
                let userspace_deletes =
                    USERSPACE_CONN_STATE_DELETES.load(std::sync::atomic::Ordering::Relaxed);
                inserts
                    .saturating_sub(userspace_deletes)
                    .saturating_sub(ebpf_deletes)
            })
            .map_err(|_| "conn_state_occupancy_read_failed");
        let mut maps = collect_gauge_maps(conn_res, conn_cap, self.aux_occupancy());

        let programs = if deep {
            if let Ok(loaded_maps) = self.maps() {
                for gauge in &mut maps {
                    if let Some(map) = loaded_maps.get(&gauge.name)
                        && let Ok(info) = super::syscall::map_data(map).info()
                    {
                        gauge.id = Some(info.id());
                        if let Ok(kind) = info.map_type() {
                            gauge.map_type = format_map_type(kind);
                        }
                    }
                }
                let mut extra = loaded_maps
                    .iter()
                    .filter(|(name, _)| !maps.iter().any(|entry| entry.name == **name))
                    .map(|(name, map)| match super::syscall::map_data(map).info() {
                        Ok(info) => DatapathMapEntry {
                            name: name.clone(),
                            id: Some(info.id()),
                            map_type: info
                                .map_type()
                                .map(format_map_type)
                                .unwrap_or_else(|_| "unknown".to_owned()),
                            entries: None,
                            max_entries: info.max_entries(),
                            occupancy_mode: DatapathOccupancyMode::InfoOnly,
                            pressure: DatapathMapPressure::Normal,
                            error: None,
                        },
                        Err(_) => DatapathMapEntry {
                            name: name.clone(),
                            id: None,
                            map_type: "unknown".to_owned(),
                            entries: None,
                            max_entries: 0,
                            occupancy_mode: DatapathOccupancyMode::Unavailable,
                            pressure: DatapathMapPressure::Unavailable,
                            error: Some("map_info_read_failed"),
                        },
                    })
                    .collect::<Vec<_>>();
                extra.sort_unstable_by(|a, b| a.name.cmp(&b.name));
                maps.extend(extra);
            }
            Some(collect_deep_programs(
                self.programs.as_deref(),
                &observation,
            ))
        } else {
            None
        };

        DatapathDiagnosticsObservation {
            observation,
            admission_pressure,
            retire_active,
            flags,
            counters,
            maps,
            programs,
        }
    }
}

fn format_map_type(kind: aya::maps::MapType) -> String {
    match kind {
        aya::maps::MapType::Hash => "hash".to_owned(),
        aya::maps::MapType::Array => "array".to_owned(),
        aya::maps::MapType::ProgramArray => "prog_array".to_owned(),
        aya::maps::MapType::PerfEventArray => "perf_event_array".to_owned(),
        aya::maps::MapType::PerCpuHash => "percpu_hash".to_owned(),
        aya::maps::MapType::PerCpuArray => "percpu_array".to_owned(),
        aya::maps::MapType::LruHash => "lru_hash".to_owned(),
        aya::maps::MapType::LpmTrie => "lpm_trie".to_owned(),
        aya::maps::MapType::ArrayOfMaps => "array_of_maps".to_owned(),
        aya::maps::MapType::SockMap => "sock_map".to_owned(),
        aya::maps::MapType::RingBuf => "ring_buf".to_owned(),
        aya::maps::MapType::SkStorage => "sk_storage".to_owned(),
        other => format!("{other:?}").to_lowercase(),
    }
}

fn format_prog_type(kind: aya_obj::generated::bpf_prog_type) -> String {
    let raw = format!("{kind:?}");
    raw.strip_prefix("BPF_PROG_TYPE_")
        .unwrap_or(&raw)
        .to_lowercase()
}

fn collect_deep_programs(
    loader: Option<&programs::ProgramLoader>,
    observation: &DatapathObservation,
) -> Vec<DatapathProgramDetail> {
    let mut details = Vec::new();
    let mut seen_ids = std::collections::HashSet::new();
    if let Some(loader) = loader
        && let Some(object) = loader.try_object()
    {
        for (name, program) in object.programs() {
            if details.len() >= MAX_DATAPATH_PROGRAMS {
                break;
            }
            if let Ok(info) = program.info() {
                let id = info.id();
                seen_ids.insert(id);
                let map_ids = info.map_ids().ok().flatten().unwrap_or_default();
                details.push(DatapathProgramDetail {
                    id,
                    name: info
                        .name_as_str()
                        .map(str::to_owned)
                        .unwrap_or_else(|| name.to_owned()),
                    program_type: Some(format_prog_type(info.program_type())),
                    map_count: Some(map_ids.len() as u32),
                    map_ids,
                });
            }
        }
    }
    for program in &observation.loaded_programs {
        if details.len() >= MAX_DATAPATH_PROGRAMS {
            break;
        }
        if seen_ids.insert(program.id) {
            details.push(DatapathProgramDetail {
                id: program.id,
                name: program.name.clone(),
                program_type: None,
                map_count: None,
                map_ids: Vec::new(),
            });
        }
    }
    details.sort_unstable_by_key(|item| item.id);
    details
}
