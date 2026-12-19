use super::*;
use anyhow::Context as _;

struct StartupPins<'a> {
    root: &'a Path,
    names: Vec<String>,
}

impl Drop for StartupPins<'_> {
    fn drop(&mut self) {
        for name in &self.names {
            if let Err(error) = std::fs::remove_file(self.root.join(name))
                && error.kind() != std::io::ErrorKind::NotFound
            {
                debug!(map = name, %error, "remove failed-start eBPF map pin");
            }
        }
    }
}

impl RealEbpfBackend {
    /// `local_ip` is the IPv4 (`u32::from_ne_bytes` of the octets) of the first
    /// resolved LAN, else WAN, interface; 0 when it has none. No configured
    /// interface is attached here: `bind_interfaces` does that. Only the TC
    /// variants in `programs` are verified now; see
    /// [`crate::ebpf::interface::initial_programs`].
    pub async fn load(
        obj: &[u8],
        pin_root: &Path,
        tproxy_port: u16,
        dae0: &crate::daens::Dae0Setup,
        local_ip: u32,
        programs: &[crate::ebpf::interface::TcProgram],
    ) -> anyhow::Result<Self> {
        Self::load_with_btf(
            obj,
            pin_root,
            tproxy_port,
            crate::daens::Dae0Source::Ready(dae0),
            local_ip,
            programs,
            None,
            None,
            None,
        )
        .await
        .map(|(backend, _)| backend)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn load_with_btf(
        obj: &[u8],
        pin_root: &Path,
        tproxy_port: u16,
        mut dae0: crate::daens::Dae0Source<'_>,
        local_ip: u32,
        programs: &[crate::ebpf::interface::TcProgram],
        preloaded_btf: Option<super::KernelBtfTask>,
        prebind_plan: Option<(
            &crate::ebpf::interface::InterfacePlan,
            Option<std::thread::JoinHandle<anyhow::Result<()>>>,
        )>,
        cache_dir: Option<&Path>,
    ) -> anyhow::Result<(Self, Option<bindings::PendingPrebind>)> {
        #[cfg(target_os = "android")]
        let _ = cache_dir;
        let entry_t0 = std::time::Instant::now();
        kernel::require_supported()?;
        crate::raise_memlock_rlimit();
        let btf_task = preloaded_btf.unwrap_or_else(super::spawn_kernel_btf_load);
        let ipv6_sockets_available =
            u8::from(crate::netlink::ipv6_socket_available().context("probe IPv6 socket family")?);
        let tc_attach_mode = bindings::detect_tc_attach_mode()?;

        let dae0_setup = dae0.resolve()?;
        let delivery_link_kind = dae0_setup.link_kind();
        let tcp_daens_netns_id = crate::daens::daens_netns_id()?;
        let tcp_daens_netns_cookie = crate::daens::daens_netns_cookie()?;

        let (dae0_ifindex, dae0peer_ifindex, dae0peer_mac) = (
            dae0_setup.ifindex(),
            dae0_setup.peer_ifindex(),
            dae0_setup.peer_mac(),
        );
        let mut prebind_input = prebind_plan;
        let mut held = None;
        if tc_attach_mode == crate::ebpf::interface::TcAttachMode::Tcx
            && let Some((plan, daens_setup)) = prebind_input.as_mut()
        {
            held = bindings::HeldLinks::spawn(
                dae0_ifindex,
                dae0peer_ifindex,
                &plan.bindings,
                daens_setup,
            );
        }
        info!("Loading eBPF programs ({} bytes)", obj.len());
        let wan_ifindex = 0u32;
        // Enable bpf_redirect_peer on kernels >= 6.8, and also on backported
        // LTS kernels that received the CVE-2024-37959 fix:
        //   5.15.164+, 6.1.99+, 6.6.40+
        // https://www.kernel.org/doc/Documentation/networking/netkit.rst
        let use_redirect_peer = match kernel_version() {
            Some((major, minor, patch)) => {
                let enabled = (major > 6 || (major == 6 && minor >= 8))   // >= 6.8
                    || (major == 5 && minor == 15 && patch >= 164)        // >= 5.15.164
                    || (major == 6 && minor == 1 && patch >= 99)          // >= 6.1.99
                    || (major == 6 && minor == 6 && patch >= 40); // >= 6.6.40
                if enabled {
                    info!(
                        "Kernel {}.{}.{} supports bpf_redirect_peer, enabling",
                        major, minor, patch
                    );
                    1u8
                } else {
                    info!(
                        "Kernel {}.{}.{} does not support bpf_redirect_peer, disabled",
                        major, minor, patch
                    );
                    0u8
                }
            }
            None => {
                warn!(
                    "Could not determine kernel version; bpf_redirect_peer disabled (safe default)"
                );
                0u8
            }
        };

        let btf_wait_t0 = std::time::Instant::now();
        let preloaded = btf_task
            .join()
            .map_err(|_| anyhow::anyhow!("kernel BTF loader thread panicked"))??;
        let btf_wait_ms = btf_wait_t0.elapsed().as_secs_f64() * 1000.0;
        let pre_btf_ms = (btf_wait_t0 - entry_t0).as_secs_f64() * 1000.0;
        let prep_t0 = std::time::Instant::now();
        let mut prep_ms = None;
        let mut post_elf_ms = 0.0f64;
        if preloaded.prevalidated_object != Some((obj.as_ptr() as usize, obj.len())) {
            layout::validate_object(obj)?;
        }
        let kernel_btf = preloaded.kernel_btf;
        let process_name_offsets = preloaded.process_name_offsets;
        #[cfg(feature = "native-api")]
        let receive_trace_offsets = preloaded.receive_trace_offsets;
        #[cfg(not(target_os = "android"))]
        let (
            save_cache_dir,
            cache_obj_sha,
            cache_vmlinux,
            cached_pname_mode,
            cached_use_redirect_peer,
        ) = (
            cache_dir.map(Path::to_path_buf).or(preloaded.cache_dir),
            preloaded.obj_sha256,
            preloaded.vmlinux_stat,
            preloaded.cached_pname_mode,
            preloaded.cached_use_redirect_peer,
        );

        std::fs::create_dir_all(pin_root)?;
        let sequence_pin = pin_root.join(UDP_DECISION_SEQUENCE_MAP);
        if sequence_pin.try_exists()? {
            syscall::validate_pinned_udp_decision_sequence(&sequence_pin)?;
        }
        let routing_generation_sequence = routing::open_routing_generation_sequence(
            &pin_root.join(routing::ROUTING_GENERATION_SEQUENCE_MAP),
        )?;

        // A stale pin must never hide a generation-owned map. Persistent
        // allocators are opened separately because generation reuse is forbidden.
        let _ = std::fs::remove_file(pin_root.join("LISTEN_SOCKET_MAP"));
        for name in [
            "COOKIE_PID_MAP",
            "UDP_DECISION_EPOCH",
            "UDP_DECISION_INFLIGHT",
            "UDP_DECISION_RETIRE_FENCE",
            "TCP_REQUEST_BINDINGS",
            "REQUEST_FENCE",
        ] {
            if let Err(error) = std::fs::remove_file(pin_root.join(name))
                && error.kind() != std::io::ErrorKind::NotFound
            {
                return Err(anyhow::Error::new(error)
                    .context(format!("remove obsolete eBPF map pin {name}")));
            }
        }

        // Optimistically load once with Argv0 on Linux when task/mm offsets exist,
        // avoiding a duplicate full ELF/BTF parse+load just to probe two helpers.
        // Only if cgroup verification rejects those helpers do we fall back once to Comm.
        let initial_pname_mode = if cfg!(target_os = "android") || process_name_offsets.is_none() {
            process_name::PnameCaptureMode::Comm
        } else {
            #[cfg(not(target_os = "android"))]
            {
                cached_pname_mode.unwrap_or(process_name::PnameCaptureMode::Argv0)
            }
            #[cfg(target_os = "android")]
            {
                process_name::PnameCaptureMode::Argv0
            }
        };
        let early_wait_t0 = std::time::Instant::now();
        let mut early_pins = Some(early_maps::EarlyPins::take(pin_root));
        let early_wait_ms = early_wait_t0.elapsed().as_secs_f64() * 1000.0;
        let mut pname_mode = initial_pname_mode;
        let mut elf_load_ms = 0.0f64;
        let mut verify_ms = 0.0f64;
        let mut saved_daens_res: Option<anyhow::Result<()>> = None;
        let mut saved_daens_handle: Option<std::thread::JoinHandle<anyhow::Result<()>>> = None;
        let (
            mut bpf,
            retained_maps,
            retirement_grace_inner,
            tc_batch,
            mut extra_results,
            cgroup_names,
            prebound,
        ) = loop {
            let dae_param = DaeParam {
                tproxy_port: tproxy_port.to_be() as u32,
                dae0_ifindex,
                wan_ifindex,
                dae0peer_mac,
                use_redirect_peer,
                has_bpf_get_current_task: matches!(
                    pname_mode,
                    process_name::PnameCaptureMode::Argv0
                ) as u8,
                dae_socket_mark: honk_transport::util::bypass_mark(),
                control_plane_pid: std::process::id(),
                tcp_daens_netns_id,
                local_ip,
                ..Default::default()
            };
            debug!(
                "PARAM: port={} dae0_ifindex={} local_ip={:#x}",
                tproxy_port, dae0_ifindex, local_ip
            );

            // Only the first attempt reuses the early maps; a retry creates its own.
            let pins = early_pins.take().unwrap_or_default();
            let mut loader = EbpfLoader::new();
            pins.configure(&mut loader);
            #[cfg(target_os = "android")]
            loader.override_global("ANDROID_SOCKET_OWNERSHIP", &1u8, true);
            if let Some(kernel_btf) = &kernel_btf {
                loader.btf(kernel_btf);
            }
            loader
                .override_global("PARAM", &dae_param, true)
                .override_global("WAN_IFINDEX", &wan_ifindex, true)
                .override_global("DAE0PEER_IFINDEX", &dae0peer_ifindex, true)
                .override_global("TCP_DAENS_NETNS_COOKIE", &tcp_daens_netns_cookie, true)
                .override_global("IPV6_SOCKETS_AVAILABLE", &ipv6_sockets_available, true)
                .map_pin_path(UDP_DECISION_SEQUENCE_MAP, sequence_pin.as_path());
            if matches!(pname_mode, process_name::PnameCaptureMode::Argv0)
                && let Some(offsets) = process_name_offsets.as_ref()
            {
                loader
                    .override_global("TASK_MM_OFFSET", &offsets.task_mm, true)
                    .override_global("MM_ARG_START_OFFSET", &offsets.mm_arg_start, true);
            }
            #[cfg(feature = "native-api")]
            if let Some(offsets) = &receive_trace_offsets {
                offsets.configure(&mut loader);
            }
            let elf_t0 = std::time::Instant::now();
            prep_ms.get_or_insert((elf_t0 - prep_t0).as_secs_f64() * 1000.0);
            let paused = held.as_ref().map(bindings::HeldLinks::pause);
            let mut bpf = loader.load(obj)?;
            let elf_end = std::time::Instant::now();
            elf_load_ms += (elf_end - elf_t0).as_secs_f64() * 1000.0;
            drop(loader);
            drop(pins);
            layout::validate_loaded_maps(&bpf)?;
            layout::validate_socket_identity(&bpf)?;
            syscall::validate_udp_decision_sequence_fd(syscall::map_raw_fd(
                bpf.map(UDP_DECISION_SEQUENCE_MAP)
                    .ok_or_else(|| anyhow::anyhow!("UDP decision sequence map unavailable"))?,
            ))?;
            let retained_maps = programs::retain_consumer_maps(&mut bpf)?;
            let retirement_grace_inner = retirement::init_retirement_grace(&mut bpf)?;

            let cgroup_names = if !cfg!(target_os = "android") {
                Some(match pname_mode {
                    process_name::PnameCaptureMode::Argv0 => (
                        "tproxy_wan_cg_sock_create",
                        [
                            "tproxy_wan_cg_connect4",
                            "tproxy_wan_cg_connect6",
                            "tproxy_wan_cg_sendmsg4",
                            "tproxy_wan_cg_sendmsg6",
                        ],
                    ),
                    process_name::PnameCaptureMode::Comm => (
                        "tproxy_wan_cg_sock_create_comm",
                        [
                            "tproxy_wan_cg_connect4_comm",
                            "tproxy_wan_cg_connect6_comm",
                            "tproxy_wan_cg_sendmsg4_comm",
                            "tproxy_wan_cg_sendmsg6_comm",
                        ],
                    ),
                })
            } else {
                None
            };
            let mut extra_preload: Vec<&'static str> = vec![
                "honk_tcp_passive",
                "dae0_ingress",
                "dae0peer_ingress",
                "tproxy_sk_lookup",
            ];
            if let Some((create_name, cg_addr_names)) = cgroup_names {
                extra_preload.push(create_name);
                extra_preload.extend_from_slice(&cg_addr_names);
            }
            drop(paused);
            let prebind_ctx =
                prebind_input
                    .take()
                    .map(|(plan, daens_setup)| bindings::StartupPrebindPlan {
                        mode: tc_attach_mode,
                        dae0_ifindex,
                        dae0peer_ifindex,
                        bindings: plan.bindings.clone(),
                        daens_setup,
                        held: held.take(),
                    });
            let verify_t0 = std::time::Instant::now();
            post_elf_ms += (verify_t0 - elf_end).as_secs_f64() * 1000.0;
            let (tc_batch, extra_results, prebound) = bindings::load_tc_and_extras_with_prebind(
                &mut bpf,
                programs,
                &extra_preload,
                prebind_ctx,
            );
            verify_ms += verify_t0.elapsed().as_secs_f64() * 1000.0;
            if !cfg!(target_os = "android")
                && pname_mode == process_name::PnameCaptureMode::Argv0
                && (extra_results
                    .get("tproxy_wan_cg_sock_create")
                    .is_some_and(Result::is_err)
                    || extra_results
                        .get("tproxy_wan_cg_connect4")
                        .is_some_and(Result::is_err))
            {
                if let Some(mut pre) = prebound.map(bindings::PendingPrebind::join) {
                    saved_daens_res = pre.daens_setup_result.take();
                    saved_daens_handle = pre.daens_setup_remaining.take();
                }
                debug!(
                    "kernel argv capture unsupported in cgroup verifier; retrying with thread comm"
                );
                pname_mode = process_name::PnameCaptureMode::Comm;
                continue;
            }
            let prebound = prebound.or_else(|| {
                if saved_daens_res.is_some() || saved_daens_handle.is_some() {
                    Some(bindings::PendingPrebind::ready(
                        bindings::StartupPrebindResult {
                            daens_setup_result: saved_daens_res.take(),
                            daens_setup_remaining: saved_daens_handle.take(),
                            ..Default::default()
                        },
                    ))
                } else {
                    None
                }
            });
            break (
                bpf,
                retained_maps,
                retirement_grace_inner,
                tc_batch,
                extra_results,
                cgroup_names,
                prebound,
            );
        };

        let pin_t0 = std::time::Instant::now();
        let mut pinned_maps = StartupPins {
            root: pin_root,
            names: Vec::new(),
        };
        for (name, map) in bpf.maps() {
            // aya exposes ELF internal sections (.rodata, .bss, etc.) as maps.
            // These cannot be pinned to bpffs; skip them to avoid noisy warnings.
            if name.starts_with('.') {
                debug!("skipping internal map '{}'", name);
                continue;
            }
            if name == UDP_DECISION_SEQUENCE_MAP || name == routing::ROUTING_GENERATION_SEQUENCE_MAP
            {
                continue;
            }
            let pin_path = pin_root.join(name);
            if let Err(error) = std::fs::remove_file(&pin_path)
                && error.kind() != std::io::ErrorKind::NotFound
            {
                debug!("remove stale pin '{}': {}", name, error);
            }
            if let Err(e) = map.pin(&pin_path) {
                warn!("pin '{}': {}", name, e);
            } else {
                // Only successful new pins belong to this attempt; failed replacement leaves
                // a pre-existing pin owned by someone else.
                pinned_maps.names.push(name.to_owned());
                debug!("pinned '{}'", name);
            }
        }
        let pin_ms = pin_t0.elapsed().as_secs_f64() * 1000.0;
        let event_map = bpf
            .take_map("EVENT_RINGBUF")
            .ok_or_else(|| anyhow::anyhow!("required EVENT_RINGBUF map not found"))?;
        let event_ring = aya::maps::RingBuf::try_from(event_map)
            .map_err(|error| anyhow::anyhow!("required EVENT_RINGBUF open: {error}"))?;
        let event_fd = unsafe {
            tokio::io::unix::AsyncFd::register_with_interest(
                event_ring,
                tokio::io::Interest::READABLE,
            )
        }
        .map_err(|error| anyhow::anyhow!("required EVENT_RINGBUF AsyncFd setup: {error}"))?;
        if !cfg!(target_os = "android") {
            match pname_mode {
                process_name::PnameCaptureMode::Argv0 => {
                    info!("process-name routing uses argv[0] basename")
                }
                process_name::PnameCaptureMode::Comm => {
                    warn!("kernel argv capture unavailable; using thread comm")
                }
            }
        }
        // Required socket-lifetime identity capture. Keep every link owned by
        // the backend; missing support or a partial attachment is fatal.
        let mut cgroup_sock_links = Vec::new();
        let mut cgroup_sock_addr_links = Vec::new();
        let cgroup_path = detect_cgroup_path()
            .map_err(|error| anyhow::anyhow!("required socket identity capture: {error}"))?;
        let cgroup_file = std::fs::File::open(&cgroup_path)
            .map_err(|e| anyhow::anyhow!("open cgroup {}: {}", cgroup_path, e))?;
        if let Some((create_name, cg_addr_names)) = cgroup_names {
            if let Some(Err(error)) = extra_results.remove(create_name) {
                return Err(anyhow::anyhow!(
                    "required socket identity program {create_name} load: {error}"
                ));
            }
            for name in cg_addr_names {
                if let Some(Err(error)) = extra_results.remove(name) {
                    return Err(anyhow::anyhow!(
                        "required socket identity program {name} load: {error}"
                    ));
                }
            }
            let p: &mut aya::programs::CgroupSock = bpf
                .program_mut(create_name)
                .and_then(|p| p.try_into().ok())
                .ok_or_else(|| {
                    anyhow::anyhow!("required socket identity program {} not found", create_name)
                })?;
            match p.load() {
                Ok(()) | Err(aya::programs::ProgramError::AlreadyLoaded) => {}
                Err(error) => {
                    return Err(anyhow::anyhow!(
                        "required socket identity program {create_name} load: {error}"
                    ));
                }
            }
            #[cfg(target_os = "android")]
            let attach_mode = aya::programs::CgroupAttachMode::AllowMultiple;
            #[cfg(not(target_os = "android"))]
            let attach_mode = aya::programs::CgroupAttachMode::Single;
            let link_id = p.attach(&cgroup_file, attach_mode).map_err(|error| {
                anyhow::anyhow!("required socket identity program {create_name} attach: {error}")
            })?;
            cgroup_sock_links.push(p.take_link(link_id)?);
            for name in &cg_addr_names {
                let p: &mut aya::programs::CgroupSockAddr = bpf
                    .program_mut(name)
                    .and_then(|p| p.try_into().ok())
                    .ok_or_else(|| {
                        anyhow::anyhow!("required socket identity program {} not found", name)
                    })?;
                match p.load() {
                    Ok(()) | Err(aya::programs::ProgramError::AlreadyLoaded) => {}
                    Err(error) => {
                        return Err(anyhow::anyhow!(
                            "required socket identity program {name} load: {error}"
                        ));
                    }
                }
                #[cfg(target_os = "android")]
                let attach_mode = aya::programs::CgroupAttachMode::AllowMultiple;
                #[cfg(not(target_os = "android"))]
                let attach_mode = aya::programs::CgroupAttachMode::Single;
                let link_id = p.attach(&cgroup_file, attach_mode).map_err(|error| {
                    anyhow::anyhow!("required socket identity program {name} attach: {error}")
                })?;
                cgroup_sock_addr_links.push(p.take_link(link_id)?);
            }
        }
        let tcp_proof_link = tcp_binding::attach(&mut bpf, &cgroup_file)?;
        info!(
            programs = cgroup_sock_links.len() + cgroup_sock_addr_links.len() + 1,
            "Attached required cgroup programs to {}", cgroup_path
        );
        // Initialize outbound connectivity map: all entries are alive by default.
        // This map is updated by health checks; until then we must not drop
        // proxy-bound traffic. Skipping entries here marks every outbound
        // dead, so an insert error aborts startup.
        let conn_init_t0 = std::time::Instant::now();
        let connectivity_map = bpf
            .map_mut("OUTBOUND_CONNECTIVITY_MAP")
            .ok_or_else(|| anyhow::anyhow!("OUTBOUND_CONNECTIVITY_MAP unavailable"))?;
        let conn_entries = honk_ebpf_common::MAX_OUTBOUNDS * 6;
        if !syscall::update_array_batch_u64(
            syscall::map_raw_fd(connectivity_map),
            conn_entries,
            1u64,
        )
        .map_err(|e| anyhow::anyhow!("OUTBOUND_CONNECTIVITY_MAP batch init: {e}"))?
        {
            for index in 0..conn_entries {
                set_array_value(
                    bpf.map_mut("OUTBOUND_CONNECTIVITY_MAP")
                        .ok_or_else(|| anyhow::anyhow!("OUTBOUND_CONNECTIVITY_MAP unavailable"))?,
                    "OUTBOUND_CONNECTIVITY_MAP",
                    index,
                    &1u64,
                )
                .map_err(|e| anyhow::anyhow!("OUTBOUND_CONNECTIVITY_MAP init: {e}"))?;
            }
        }
        let conn_init_ms = conn_init_t0.elapsed().as_secs_f64() * 1000.0;

        let bindings = bindings::InterfaceBindings::from_preloaded(tc_attach_mode, tc_batch)?;

        info!(
            pre_btf_ms = format_args!("{pre_btf_ms:.1}"),
            btf_wait_ms = format_args!("{btf_wait_ms:.1}"),
            prep_ms = format_args!("{:.1}", prep_ms.unwrap_or_default()),
            early_wait_ms = format_args!("{early_wait_ms:.1}"),
            post_elf_ms = format_args!("{post_elf_ms:.1}"),
            elf_load_ms = format_args!("{elf_load_ms:.1}"),
            verify_ms = format_args!("{verify_ms:.1}"),
            pin_ms = format_args!("{pin_ms:.1}"),
            conn_init_ms = format_args!("{conn_init_ms:.1}"),
            "eBPF loaded and attached"
        );
        if let Some(kernel_btf) = kernel_btf {
            let _ = std::thread::Builder::new()
                .name("honk-btf-drop".into())
                .spawn(move || drop(kernel_btf));
        }
        #[cfg(not(target_os = "android"))]
        if let Some(dir) = save_cache_dir
            && !layout::object_has_core_relos(obj)
            && (cached_pname_mode != Some(pname_mode)
                || cached_use_redirect_peer != Some(use_redirect_peer != 0))
        {
            let vstat = cache_vmlinux.or_else(super::startup_cache::vmlinux_stat);
            let obj_sha = cache_obj_sha.unwrap_or_else(|| super::startup_cache::object_sha256(obj));
            if let Some(vstat) = vstat {
                let entry = super::startup_cache::CachedStartup {
                    process_name_offsets,
                    #[cfg(feature = "native-api")]
                    receive_trace_offsets,
                    pname_mode: Some(pname_mode),
                    use_redirect_peer: Some(use_redirect_peer != 0),
                };
                let _ = std::thread::Builder::new()
                    .name("honk-cache-save".into())
                    .spawn(move || super::startup_cache::save(&dir, vstat, &obj_sha, &entry));
            }
        }

        // Consumer handles are duplicates; the loader retains the original relocation FDs.
        // Wait on the ringbuf fd with AsyncFd (official aya-log 0.4 pattern).
        // A fixed-interval flush was waking every 100ms even when empty and
        // could burn a full core under high eBPF log volume via spawn_blocking.
        let async_logger = match aya_log::EbpfLogger::init(&mut bpf) {
            Ok(logger) => {
                debug!("eBPF logger initialized");
                match unsafe {
                    tokio::io::unix::AsyncFd::register_with_interest(
                        logger,
                        tokio::io::Interest::READABLE,
                    )
                } {
                    Ok(async_logger) => Some(async_logger),
                    Err(e) => {
                        warn!(
                            "eBPF logger AsyncFd setup failed (logs will not be drained): {}",
                            e
                        );
                        None
                    }
                }
            }
            Err(e) => {
                debug!(
                    "eBPF logger init failed (no log statements or aya-log mismatch): {}",
                    e
                );
                None
            }
        };
        let tcp_live_pins = tcp_binding::take_live_pins(&mut bpf)?;
        #[cfg(any(test, feature = "test-support"))]
        let routing_test_targets = routing::prepare_test_target(&mut bpf)?;
        let (programs, maps) = programs::ProgramLoader::new(
            bpf,
            retained_maps,
            #[cfg(feature = "native-api")]
            receive_trace_offsets.is_some(),
        )?;
        #[cfg(target_os = "android")]
        let socket_registration = honk_transport::util::install_socket_registrar(
            std::sync::Arc::new(socket_registration::OwnedSocketRegistrar::from_map(
                maps.get("SOCKET_IDENTITY")
                    .ok_or_else(|| anyhow::anyhow!("SOCKET_IDENTITY unavailable"))?,
            )?),
        )?;

        // Spawned only after the last fallible step: an early return would detach them.
        let log_flush_handle = async_logger.map(|mut async_logger| {
            tokio::spawn(async move {
                loop {
                    let mut guard = match async_logger.readable_mut().await {
                        Ok(g) => g,
                        Err(e) => {
                            debug!("eBPF logger AsyncFd wait failed: {}", e);
                            break;
                        }
                    };
                    // Non-blocking drain; returns immediately when empty.
                    guard.get_inner_mut().flush();
                    guard.clear_ready();
                }
            })
        });
        let (expiry_tx, expiry_rx) = tokio::sync::mpsc::channel(RETIRE_BATCH_CAPACITY);
        let event_flush_handle = Some(tokio::spawn(consume_dae_events(event_fd, expiry_tx)));

        Ok((
            Self {
                maps: Some(maps),
                programs: Some(programs),
                #[cfg(any(test, feature = "test-support"))]
                routing_test_targets,
                pin_root: pin_root.to_path_buf(),
                pinned_maps: std::mem::take(&mut pinned_maps.names),
                bindings,
                cgroup_sock_links,
                cgroup_sock_addr_links,
                cgroup_path,
                #[cfg(target_os = "android")]
                socket_registration: Some(socket_registration),
                pname_mode,
                dae0_ingress_link: None,
                dae0peer_ingress_link: None,
                sk_lookup_link: None,
                listeners_published: false,
                log_flush_handle,
                event_flush_handle,
                expiry_hints: Some(expiry_rx),
                retirement_grace_inner,
                retirement_owner: 0,
                retirement_failed: false,
                #[cfg(any(test, feature = "test-support"))]
                retirement_faults: Default::default(),
                tcp_proof_link: Some(tcp_proof_link),
                cap_lookup_batch: BatchCapability::new(),
                cap_flow_lookup_batch: BatchCapability::new(),
                tcp_live_pins,
                routing_generation: None,
                routing_slot: 0,
                routing_generation_counter: 0,
                routing_generation_sequence,
                next_trace_policy: 0,
                #[cfg(feature = "native-api")]
                trace_dictionaries: Default::default(),
                udp_staging_quiesce_incomplete: false,
                aux_deletes: Default::default(),
                delivery_link_kind,
                redirect_peer_enabled: use_redirect_peer != 0,
                daens_netns_id: Some(tcp_daens_netns_id),
                daens_netns_cookie: Some(tcp_daens_netns_cookie),
                vpn_gate_enabled: false,
                vpn_bypass_interface: None,
            },
            prebound,
        ))
    }

    pub(super) fn attach_tc_clsact(
        bpf: &mut Ebpf,
        prog: &str,
        iface: &str,
        ingress: bool,
    ) -> anyhow::Result<(std::num::NonZeroU32, u32, u32, u16)> {
        let p: &mut aya::programs::SchedClassifier = bpf
            .program_mut(prog)
            .ok_or_else(|| anyhow::anyhow!("prog '{}' not found", prog))?
            .try_into()?;
        match p.load() {
            Ok(()) | Err(aya::programs::ProgramError::AlreadyLoaded) => {}
            Err(e) => return Err(anyhow::anyhow!("load '{}': {}", prog, e)),
        }
        let fd = p.fd()?.as_fd().as_raw_fd();
        let prog_id = p.info()?.id();
        let ifindex = crate::netlink::NlSock::new()?.get_link(iface)?.0;
        let ifindex_nz = std::num::NonZeroU32::new(ifindex)
            .ok_or_else(|| anyhow::anyhow!("interface '{}' has zero ifindex", iface))?;
        let handle = bindings::next_clsact_handle();
        let priority = bindings::HONK_CLSACT_PRIORITY;
        let filter_name = bindings::clsact_filter_name(prog);
        let mut nl = crate::netlink::NlSock::new()?;
        nl.tc_ensure_clsact(ifindex)?;
        nl.tc_attach_bpf(ifindex, ingress, fd, &filter_name, priority, handle, true)?;
        debug!(
            "attached clsact '{}' to {} (ifindex={}, ingress={}, handle={:#x})",
            prog, iface, ifindex, ingress, handle
        );
        Ok((ifindex_nz, prog_id, handle, priority))
    }

    fn attach_tc_at(
        bpf: &mut Ebpf,
        prog: &str,
        iface: &str,
        dir: aya::programs::TcAttachType,
    ) -> anyhow::Result<aya::programs::tc::SchedClassifierLinkId> {
        let p: &mut aya::programs::SchedClassifier = bpf
            .program_mut(prog)
            .ok_or_else(|| anyhow::anyhow!("prog '{}' not found", prog))?
            .try_into()?;
        // The program may already be loaded (`load` preloads the TC variants).
        match p.load() {
            Ok(()) => {}
            Err(aya::programs::ProgramError::AlreadyLoaded) => {}
            Err(e) => return Err(anyhow::anyhow!("load '{}': {}", prog, e)),
        }
        let name = std::ffi::CString::new(iface)
            .map_err(|e| anyhow::anyhow!("interface name '{}': {}", iface, e))?;
        let id = p
            .attach(
                name.as_c_str(),
                aya::programs::tc::TcAttach::Tcx {
                    attach_type: dir,
                    order: aya::programs::LinkOrder::default(),
                },
            )
            .map_err(|e| anyhow::anyhow!("attach '{}': {} (raw={:?})", prog, e, e))?;
        debug!(
            "attached '{}' to {} ({:?}) link_id={:?}",
            prog, iface, dir, id
        );
        Ok(id)
    }

    pub fn attach_tc(
        bpf: &mut Ebpf,
        prog: &str,
        iface: &str,
    ) -> anyhow::Result<aya::programs::tc::SchedClassifierLinkId> {
        Self::attach_tc_at(bpf, prog, iface, aya::programs::TcAttachType::Ingress)
    }
}
