use super::*;
use crate::ebpf::interface::{Binding, Direction, OwnedLink};
use crate::ebpf::{
    CgroupHookObservation, DatapathAttachment, DatapathCheck, DatapathDiagnosticsObservation,
    DatapathFlagsSnapshot, DatapathKind, DatapathMapPressure, DatapathObservation,
    DatapathObservationError, DatapathOccupancyMode, DatapathProgram, DatapathProgramDetail,
    KernelPlatformDiagnostics, MAX_DATAPATH_ATTACHMENTS, MAX_DATAPATH_PROGRAMS,
    SocketOwnershipDiagnostics, USERSPACE_CONN_STATE_DELETES, VpnServerBypassObservation,
    collect_bpf_stats_snapshot, collect_gauge_maps, conn_state_entries, new_map_entry,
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
                result.conn_state_occupancy = Some(conn_state_entries(
                    inserts,
                    ebpf_deletes,
                    USERSPACE_CONN_STATE_DELETES.load(std::sync::atomic::Ordering::Relaxed),
                    result.conn_state_capacity,
                ));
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
        // TCX queries below check host interfaces, dae0, and daens (`dae0peer`
        // and `tproxy_sk_lookup`); cgroup hooks stay unchecked if attached.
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
        let tracked = owned.len()
            + usize::from(self.dae0_ingress_link.is_some())
            + usize::from(self.dae0peer_ingress_link.is_some())
            + usize::from(self.sk_lookup_link.is_some());
        let mut extra = Vec::new();
        if let Some(link) = self.dae0_ingress_link.as_ref()
            && result.attachments.len() + owned.len() + extra.len() < MAX_DATAPATH_ATTACHMENTS
        {
            extra.push(observe_internal_tc("dae0", link, &result.loaded_programs));
        }
        if let Some(link) = self.dae0peer_ingress_link.as_ref()
            && result.attachments.len() + owned.len() + extra.len() < MAX_DATAPATH_ATTACHMENTS
        {
            extra.push(crate::daens::with_daens_netns(
                "observe dae0peer_ingress",
                || observe_internal_tc("dae0peer", link, &result.loaded_programs),
            ));
        }
        if let Some(link) = self.sk_lookup_link.as_ref()
            && result.attachments.len() + owned.len() + extra.len() < MAX_DATAPATH_ATTACHMENTS
        {
            extra.push(observe_sk_lookup(link, &result.loaded_programs));
        }
        let bound = owned
            .iter()
            .take(MAX_DATAPATH_ATTACHMENTS)
            .map(|(binding, link_id, link)| {
                observe_binding(binding, *link_id, link, &result.loaded_programs)
            })
            .chain(extra)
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
                self.cgroup_path.clone(),
                DatapathCheck::Unknown,
            ));
        }
        if !self.cgroup_sock_addr_links.is_empty()
            && result.attachments.len() < MAX_DATAPATH_ATTACHMENTS
        {
            result.attachments.push(DatapathAttachment::cgroup(
                "cgroup_sock_addr",
                self.cgroup_path.clone(),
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

/// One internal TC ingress link: TCX FdLink/OwnedFd or netlink clsact filter.
fn verify_tcx_link_info(
    iface: &str,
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
        iface,
        false,
        if verified {
            DatapathCheck::Verified
        } else {
            DatapathCheck::Absent
        },
    ))
}

fn observe_internal_tc(
    iface: &str,
    link: &InternalTcLink,
    programs: &[DatapathProgram],
) -> anyhow::Result<DatapathAttachment> {
    let ifindex = nix::net::if_::if_nametoindex(iface)?;
    match link {
        InternalTcLink::Tcx(link) => {
            let fd: &FdLink = link.try_into()?;
            let info = fd.info()?;
            verify_tcx_link_info(iface, ifindex, info.program_id(), info.id(), programs)
        }
        InternalTcLink::TcxFd(fd) => {
            let info = bindings::link_info(fd.as_raw_fd())
                .map_err(|error| anyhow::anyhow!("read TCX link info: {error}"))?;
            verify_tcx_link_info(iface, ifindex, info.program_id, info.id, programs)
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
                "{iface} ifindex changed during observation"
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
                iface,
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

fn observe_sk_lookup(
    link: &FdLink,
    programs: &[DatapathProgram],
) -> anyhow::Result<DatapathAttachment> {
    let info = link.info()?;
    anyhow::ensure!(
        programs
            .iter()
            .any(|program| program.id == info.program_id()),
        "hook program is not owned"
    );
    let chain = crate::daens::with_daens_netns("observe tproxy_sk_lookup", || {
        let netns = crate::daens::daens_fd()?;
        bindings::query_sk_lookup(netns.as_raw_fd())
            .map_err(|error| anyhow::anyhow!("query sk_lookup chain: {error}"))
    })?;
    let verified = chain.contains_link(info.id()) || chain.programs.contains(&info.program_id());
    Ok(DatapathAttachment::other(
        "tproxy_sk_lookup",
        "sk_lookup in isolated daens",
        if verified {
            DatapathCheck::Verified
        } else {
            DatapathCheck::Absent
        },
    ))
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
                .is_some_and(|f| (f & honk_ebpf_common::DATAPATH_FLAG_VPN_GATE) != 0),
            vpn_ready: raw_flags
                .is_some_and(|f| (f & honk_ebpf_common::DATAPATH_FLAG_VPN_READY) != 0),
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
        let conn_res = observation
            .conn_state_occupancy
            .ok_or("conn_state_occupancy_read_failed");
        let mut maps = collect_gauge_maps(conn_res, conn_cap, self.aux_occupancy());

        let programs = if deep {
            if let Ok(loaded_maps) = self.maps() {
                for gauge in &mut maps {
                    if let Some(map) = loaded_maps.get(&gauge.name)
                        && let Ok(info) = super::syscall::map_data(map).info()
                    {
                        gauge.id = Some(info.id());
                        gauge.key_size = Some(info.key_size());
                        gauge.value_size = Some(info.value_size());
                        gauge.map_flags = Some(info.map_flags());
                        if let Ok(kind) = info.map_type() {
                            gauge.map_type = format_map_type(kind);
                        }
                    }
                }
                let mut extra = loaded_maps
                    .iter()
                    .filter(|(name, _)| !maps.iter().any(|entry| entry.name == **name))
                    .map(|(name, map)| {
                        let data = super::syscall::map_data(map);
                        match data.info() {
                            Ok(info) => {
                                let kind = info.map_type();
                                let meta = crate::ebpf::map_metadata(name);
                                let enumerable_type = matches!(
                                    kind,
                                    Ok(aya::maps::MapType::Hash
                                        | aya::maps::MapType::PerCpuHash
                                        | aya::maps::MapType::LruHash
                                        | aya::maps::MapType::LruPerCpuHash
                                        | aya::maps::MapType::SockMap
                                        | aya::maps::MapType::LpmTrie,)
                                );
                                let observable = meta.observable && enumerable_type;
                                let max_entries = info.max_entries();
                                let key_size = info.key_size();
                                let (exact_entries, fallback) = if !observable {
                                    (None, None)
                                } else if max_entries == 0 || key_size == 0 || key_size > 256 {
                                    (None, Some("unsupported_key_layout"))
                                } else {
                                    match super::syscall::count_bounded_map_entries(
                                        data,
                                        key_size,
                                        max_entries,
                                        4096,
                                    ) {
                                        super::syscall::BoundedMapCount::Exact(count) => {
                                            (Some(count), None)
                                        }
                                        super::syscall::BoundedMapCount::ExceedsCap => {
                                            (None, Some("exceeds_scan_cap"))
                                        }
                                        super::syscall::BoundedMapCount::Failed => {
                                            (None, Some("get_next_key_failed"))
                                        }
                                    }
                                };
                                let occupancy_mode = if exact_entries.is_some() {
                                    DatapathOccupancyMode::ExactCount
                                } else {
                                    DatapathOccupancyMode::InfoOnly
                                };
                                let pressure = if meta.category == "policy" {
                                    DatapathMapPressure::Configured
                                } else if *name == "LISTEN_SOCKET_MAP" {
                                    match exact_entries {
                                        Some(count) if count > 0 => DatapathMapPressure::Configured,
                                        _ => DatapathMapPressure::Unavailable,
                                    }
                                } else if !observable {
                                    DatapathMapPressure::NotApplicable
                                } else if let Some(entries) = exact_entries {
                                    crate::ebpf::gauge_map_pressure(name, entries, max_entries)
                                } else if meta.eviction_mode == "kernel_lru" {
                                    DatapathMapPressure::Normal
                                } else {
                                    DatapathMapPressure::Unavailable
                                };
                                let mut entry = new_map_entry(
                                    name.clone(),
                                    Some(info.id()),
                                    kind.map(format_map_type)
                                        .unwrap_or_else(|_| "unknown".to_owned()),
                                    exact_entries,
                                    max_entries,
                                    occupancy_mode,
                                    pressure,
                                );
                                entry.observable = observable;
                                entry.key_size = Some(key_size);
                                entry.value_size = Some(info.value_size());
                                entry.map_flags = Some(info.map_flags());
                                entry.observation_fallback = fallback;
                                entry
                            }
                            Err(_) => new_map_entry(
                                name.clone(),
                                None,
                                "unknown".to_owned(),
                                None,
                                0,
                                DatapathOccupancyMode::Unavailable,
                                DatapathMapPressure::Unavailable,
                            )
                            .with_error("map_info_read_failed"),
                        }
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

        #[cfg(feature = "native-api")]
        let receive_trace = self
            .programs
            .as_ref()
            .map(|loader| loader.trace_diagnostics())
            .unwrap_or_default();
        #[cfg(not(feature = "native-api"))]
        let receive_trace = crate::ebpf::ReceiveTraceDiagnostics::default();

        let tc_attach_mode = Some(match self.bindings.mode() {
            crate::ebpf::interface::TcAttachMode::Tcx => "tcx",
            crate::ebpf::interface::TcAttachMode::Clsact => "clsact",
        });
        let delivery_link = self.delivery_link_kind.map(|kind| match kind {
            crate::netlink::LinkPairKind::Netkit => "netkit",
            crate::netlink::LinkPairKind::Veth => "veth",
        });
        self.probe_batch_capabilities();
        let platform = self.observe_platform_diagnostics(&observation.loaded_programs);

        DatapathDiagnosticsObservation {
            observation,
            admission_pressure,
            retire_active,
            flags,
            counters,
            maps,
            programs,
            pname_support: self.pname_support(),
            tc_attach_mode,
            delivery_link,
            redirect_peer: Some(self.redirect_peer_enabled),
            batch_lookup: self.cap_lookup_batch.state(),
            flow_batch_lookup: self.cap_flow_lookup_batch.state(),
            receive_trace,
            platform,
        }
    }

    fn probe_batch_capabilities(&self) {
        let Ok(bpf) = self.maps() else {
            return;
        };
        if self.cap_lookup_batch.state() == crate::ebpf::probe::BatchProbeState::Unprobed {
            let _ = super::syscall::bpf_lookup_batch_scan_cb::<
                TuplesKey,
                honk_ebpf_common::conn::RetirementFence,
            >(bpf, &self.cap_lookup_batch, RETIRE_FENCE_MAP, &mut |_| {
                false
            });
        }
        if self.cap_flow_lookup_batch.state() == crate::ebpf::probe::BatchProbeState::Unprobed {
            let mut cursor = None;
            let _ = super::syscall::bpf_lookup_batch_scan_cb_flags::<
                TuplesKey,
                FlowMapValue<ConnState>,
            >(
                bpf,
                &self.cap_flow_lookup_batch,
                "CONN_STATE_MAP",
                aya_obj::generated::BPF_F_LOCK as u64,
                &mut cursor,
                &mut |_| false,
            );
        }
    }

    fn observe_platform_diagnostics(
        &self,
        loaded_programs: &[DatapathProgram],
    ) -> KernelPlatformDiagnostics {
        let mut platform = KernelPlatformDiagnostics::probe_host_base();
        if let Some(version) = super::kernel_version() {
            platform.kernel_version = Some(format!("{}.{}.{}", version.0, version.1, version.2));
            platform.kernel_floor_met = Some(super::kernel::platform_floor_met(version));
        }
        platform.daens_netns_id = self.daens_netns_id;
        platform.daens_netns_cookie = self.daens_netns_cookie;

        #[cfg(target_os = "android")]
        {
            let has_identity_map = self
                .maps()
                .ok()
                .and_then(|maps| maps.get("SOCKET_IDENTITY"))
                .is_some();
            let active = self.socket_registration.is_some() && has_identity_map;
            platform.socket_ownership = SocketOwnershipDiagnostics {
                mode: "sk_storage",
                active,
                so_mark_conflict_mitigated: active,
                detail: Some("ANDROID_SOCKET_OWNERSHIP + SOCKET_IDENTITY (sk_storage)"),
            };
        }
        #[cfg(not(target_os = "android"))]
        {
            platform.socket_ownership = SocketOwnershipDiagnostics {
                mode: "so_mark",
                active: self.programs.is_some() && !loaded_programs.is_empty(),
                so_mark_conflict_mitigated: false,
                detail: Some("SO_MARK + cgroup identity"),
            };
        }

        let owned_program_id = |name: &str| -> (bool, Option<u32>) {
            match name {
                "sock_ops" => (
                    self.tcp_proof_link.is_some(),
                    loaded_programs
                        .iter()
                        .find(|program| program.name == "honk_tcp_passive")
                        .map(|program| program.id),
                ),
                "inet_sock_create" => (
                    !self.cgroup_sock_links.is_empty(),
                    loaded_programs
                        .iter()
                        .find(|program| program.name.starts_with("tproxy_wan_cg_sock_create_"))
                        .map(|program| program.id),
                ),
                "inet4_connect" => (
                    !self.cgroup_sock_addr_links.is_empty(),
                    loaded_programs
                        .iter()
                        .find(|program| program.name.starts_with("tproxy_wan_cg_connect4_"))
                        .map(|program| program.id),
                ),
                "inet6_connect" => (
                    !self.cgroup_sock_addr_links.is_empty(),
                    loaded_programs
                        .iter()
                        .find(|program| program.name.starts_with("tproxy_wan_cg_connect6_"))
                        .map(|program| program.id),
                ),
                "udp4_sendmsg" => (
                    !self.cgroup_sock_addr_links.is_empty(),
                    loaded_programs
                        .iter()
                        .find(|program| program.name.starts_with("tproxy_wan_cg_sendmsg4_"))
                        .map(|program| program.id),
                ),
                "udp6_sendmsg" => (
                    !self.cgroup_sock_addr_links.is_empty(),
                    loaded_programs
                        .iter()
                        .find(|program| program.name.starts_with("tproxy_wan_cg_sendmsg6_"))
                        .map(|program| program.id),
                ),
                _ => (false, None),
            }
        };

        match super::syscall::open_root_cgroup() {
            Ok((path, cgroup_fd)) => {
                platform.cgroup_v2_path = Some(path);
                let mut hooks = Vec::with_capacity(6);
                for (name, attach_type) in super::syscall::cgroup_hooks() {
                    let (link_held, honk_prog_id) = owned_program_id(name);
                    match super::syscall::query_cgroup_hook(&cgroup_fd, name, attach_type) {
                        Ok(state) => {
                            let honk_attached = link_held
                                && honk_prog_id.is_some_and(|id| state.program_ids.contains(&id));
                            let multi_attach =
                                (state.flags & aya_obj::generated::BPF_F_ALLOW_MULTI) != 0;
                            let (owner, status) = if honk_attached && state.program_ids.len() > 1 {
                                ("coexisting", "coexisting")
                            } else if honk_attached {
                                ("honk", "attached")
                            } else if !state.program_ids.is_empty()
                                && cfg!(target_os = "android")
                                && name != "sock_ops"
                            {
                                ("netd", "netd_managed")
                            } else if !state.program_ids.is_empty() && !multi_attach {
                                ("foreign", "conflict")
                            } else if !state.program_ids.is_empty() {
                                ("foreign", "absent")
                            } else if cfg!(target_os = "android") && name != "sock_ops" {
                                ("none", "skipped_by_policy")
                            } else {
                                ("none", "absent")
                            };
                            hooks.push(CgroupHookObservation {
                                hook: name,
                                owner,
                                flags: Some(state.flags),
                                multi_attach,
                                program_ids: state.program_ids,
                                honk_attached,
                                status,
                                error: None,
                            });
                        }
                        Err(error) => {
                            hooks.push(CgroupHookObservation {
                                hook: name,
                                owner: "unknown",
                                flags: None,
                                multi_attach: false,
                                program_ids: Vec::new(),
                                honk_attached: false,
                                status: "error",
                                error: Some(format!("{error:#}")),
                            });
                        }
                    }
                }
                platform.cgroup_hooks = hooks;
            }
            Err(_) => {
                platform.cgroup_v2_path = (!self.cgroup_path.is_empty())
                    .then(|| self.cgroup_path.clone())
                    .or_else(|| super::detect_cgroup_path().ok());
            }
        }
        platform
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
        aya::maps::MapType::LruPerCpuHash => "lru_percpu_hash".to_owned(),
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
