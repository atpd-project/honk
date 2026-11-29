//! Android prerequisite checks that run before network state is changed.

#[cfg(target_os = "android")]
use std::io;
#[cfg(target_os = "android")]
use std::os::fd::{AsRawFd as _, OwnedFd};

#[cfg(target_os = "android")]
use anyhow::Context as _;
use aya_obj::generated::BPF_F_ALLOW_MULTI;
#[cfg(target_os = "android")]
use aya_obj::generated::{bpf_attach_type, bpf_attr, bpf_cmd};

#[cfg(target_os = "android")]
use super::syscall::bpf_syscall;

pub(super) const MANDATORY_PROGRAMS: [&str; 17] = [
    "lan_ingress_l2",
    "lan_ingress_l3",
    "lan_egress_l2",
    "lan_egress_l3",
    "wan_ingress_l2",
    "wan_ingress_l3",
    "wan_egress_l2",
    "wan_egress_l3",
    "dae0peer_ingress",
    "dae0_ingress",
    "tproxy_wan_cg_sock_create_comm",
    "tproxy_wan_cg_connect4_comm",
    "tproxy_wan_cg_connect6_comm",
    "tproxy_wan_cg_sendmsg4_comm",
    "tproxy_wan_cg_sendmsg6_comm",
    "honk_tcp_passive",
    "tproxy_sk_lookup",
];

pub(super) fn load_mandatory(program: &mut aya::programs::Program) -> anyhow::Result<()> {
    use aya::programs::Program;
    match program {
        Program::SchedClassifier(program) => program.load()?,
        Program::CgroupSock(program) => program.load()?,
        Program::CgroupSockAddr(program) => program.load()?,
        Program::SockOps(program) => program.load()?,
        Program::SkLookup(program) => program.load()?,
        _ => anyhow::bail!("unexpected mandatory program type"),
    }
    Ok(())
}

pub(super) fn diagnostic_object(object: &[u8], btf: &aya::Btf) -> anyhow::Result<aya::Ebpf> {
    super::layout::validate_object(object)?;
    let param = honk_ebpf_common::DaeParam {
        has_bpf_get_current_task: 0,
        tcp_daens_netns_id: 0,
        control_plane_pid: std::process::id(),
        ..Default::default()
    };
    Ok(aya::EbpfLoader::new()
        .btf(btf)
        .verifier_log_level(aya::VerifierLogLevel::VERBOSE | aya::VerifierLogLevel::STATS)
        .override_global("PARAM", &param, true)
        .override_global("ANDROID_SOCKET_OWNERSHIP", &1u8, true)
        .override_global("IPV6_SOCKETS_AVAILABLE", &1u8, true)
        // Zero would prune the passive child-proof callback from verification.
        .override_global("TCP_DAENS_NETNS_COOKIE", &1u64, true)
        .load(object)?)
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct CgroupHookState {
    name: &'static str,
    flags: u32,
    program_ids: Vec<u32>,
}

fn cgroup_hook_coexists(state: &CgroupHookState) -> bool {
    state.program_ids.is_empty() || state.flags & BPF_F_ALLOW_MULTI != 0
}

#[cfg(target_os = "android")]
fn query_cgroup_hook(
    cgroup: &OwnedFd,
    name: &'static str,
    attach_type: u32,
) -> anyhow::Result<CgroupHookState> {
    const INITIAL_CAPACITY: usize = 64;
    let mut capacity = INITIAL_CAPACITY;
    for attempt in 0..2 {
        let mut program_ids = vec![0u32; capacity];
        let mut attr: bpf_attr = unsafe { core::mem::zeroed() };
        attr.query.__bindgen_anon_1.target_fd = cgroup.as_raw_fd() as u32;
        attr.query.attach_type = attach_type;
        attr.query.__bindgen_anon_2.prog_cnt = capacity as u32;
        attr.query.prog_ids = program_ids.as_mut_ptr() as u64;
        let result = unsafe { bpf_syscall(bpf_cmd::BPF_PROG_QUERY as _, &mut attr) };
        let count = unsafe { attr.query.__bindgen_anon_2.prog_cnt } as usize;
        match result {
            Ok(_) => {
                program_ids.truncate(count);
                return Ok(CgroupHookState {
                    name,
                    flags: unsafe { attr.query.attach_flags },
                    program_ids,
                });
            }
            Err(code)
                if code == libc::ENOSPC as std::ffi::c_long && attempt == 0 && count > capacity =>
            {
                capacity = count;
            }
            Err(code) => {
                return Err(io::Error::from_raw_os_error(code as i32))
                    .with_context(|| format!("query root cgroup hook {name}"));
            }
        }
    }
    unreachable!("the second cgroup query attempt returns")
}

#[cfg(target_os = "android")]
fn open_root_cgroup() -> anyhow::Result<OwnedFd> {
    let path = super::detect_cgroup_path().context("discover Android cgroup v2 mount")?;
    let cgroup =
        std::fs::File::open(&path).with_context(|| format!("open Android root cgroup {path}"))?;
    Ok(cgroup.into())
}

#[cfg(target_os = "android")]
fn cgroup_hooks() -> [(&'static str, u32); 6] {
    [
        (
            "inet_sock_create",
            bpf_attach_type::BPF_CGROUP_INET_SOCK_CREATE as u32,
        ),
        (
            "inet4_connect",
            bpf_attach_type::BPF_CGROUP_INET4_CONNECT as u32,
        ),
        (
            "inet6_connect",
            bpf_attach_type::BPF_CGROUP_INET6_CONNECT as u32,
        ),
        (
            "udp4_sendmsg",
            bpf_attach_type::BPF_CGROUP_UDP4_SENDMSG as u32,
        ),
        (
            "udp6_sendmsg",
            bpf_attach_type::BPF_CGROUP_UDP6_SENDMSG as u32,
        ),
        ("sock_ops", bpf_attach_type::BPF_CGROUP_SOCK_OPS as u32),
    ]
}

#[cfg(target_os = "android")]
fn require_cgroup_coexistence() -> anyhow::Result<()> {
    let cgroup = open_root_cgroup()?;
    let states = cgroup_hooks()
        .into_iter()
        .filter(|(name, _)| *name == "sock_ops")
        .map(|(name, attach_type)| query_cgroup_hook(&cgroup, name, attach_type))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let conflicts = states
        .iter()
        .filter(|state| !cgroup_hook_coexists(state))
        .map(|state| {
            format!(
                "{} flags=0x{:x} programs={:?}",
                state.name, state.flags, state.program_ids
            )
        })
        .collect::<Vec<_>>();
    anyhow::ensure!(
        conflicts.is_empty(),
        "Android root cgroup has exclusive BPF hooks that honk will not detach or replace: {}; this device is outside the safe coexistence scope",
        conflicts.join(", ")
    );
    Ok(())
}

#[cfg(target_os = "android")]
fn report_check(name: &str, result: anyhow::Result<()>, failures: &mut usize) {
    match result {
        Ok(()) => println!("[ok] {name}"),
        Err(error) => {
            *failures += 1;
            println!("[FAIL] {name}: {error:#}");
        }
    }
}

/// Load anonymous programs and query prerequisites, then release their FDs.
/// This never calls the backend constructor or any attach/publication path.
#[cfg(target_os = "android")]
pub(crate) fn diagnose(object: anyhow::Result<Vec<u8>>, bypass_mark: u32) -> anyhow::Result<()> {
    let mut failures = 0;
    report_check(
        "kernel release",
        super::kernel_version()
            .map(|version| println!("Kernel: {}.{}.{}", version.0, version.1, version.2))
            .ok_or_else(|| anyhow::anyhow!("cannot determine kernel version")),
        &mut failures,
    );
    println!(
        "Program checks use synthetic comm parameters: IPv6=1, tcp_daens_netns_id=0, cookie=1, redirect_peer=0"
    );
    let loaded = object.and_then(|object| {
        super::btf::load_running_kernel().and_then(|(_, btf)| diagnostic_object(&object, &btf))
    });
    match loaded {
        Ok(mut bpf) => {
            for name in MANDATORY_PROGRAMS {
                let result = bpf
                    .program_mut(name)
                    .with_context(|| format!("mandatory program {name} missing"))
                    .and_then(load_mandatory);
                report_check(name, result, &mut failures);
            }
            let result = bpf
                .map("SOCKET_IDENTITY")
                .context("SOCKET_IDENTITY unavailable")
                .and_then(|map| super::socket_registration::check_round_trip(map, bypass_mark));
            report_check(
                "socket ownership across UDP connect (no payload)",
                result,
                &mut failures,
            );
        }
        Err(error) => report_check("object/BTF admission", Err(error), &mut failures),
    }
    match open_root_cgroup() {
        Ok(cgroup) => {
            for (name, attach_type) in cgroup_hooks() {
                let result = query_cgroup_hook(&cgroup, name, attach_type).and_then(|state| {
                    println!(
                        "Cgroup {name}: flags=0x{:x} programs={:?}",
                        state.flags, state.program_ids
                    );
                    if name != "sock_ops" {
                        println!("[info] {name}: Android leaves identity capture to netd");
                        return Ok(());
                    }
                    anyhow::ensure!(
                        cgroup_hook_coexists(&state),
                        "exclusive foreign hook; honk will not detach or replace it"
                    );
                    Ok(())
                });
                if name == "sock_ops" {
                    report_check(name, result, &mut failures);
                } else if let Err(error) = result {
                    println!("[info] {name}: unused identity hook query unavailable: {error:#}");
                }
            }
        }
        Err(error) => report_check("root cgroup discovery", Err(error), &mut failures),
    }
    match nix::net::if_::if_nametoindex("lo") {
        Ok(ifindex) => {
            for direction in [
                crate::ebpf::interface::Direction::Ingress,
                crate::ebpf::interface::Direction::Egress,
            ] {
                report_check(
                    &format!("TCX {direction:?}"),
                    super::bindings::query_chain(ifindex, direction)
                        .map(|_| ())
                        .map_err(Into::into),
                    &mut failures,
                );
            }
        }
        Err(error) => report_check("loopback lookup", Err(error.into()), &mut failures),
    }
    println!(
        "Unattached checks finished: {failures} failed. Routing extensions, attachment and forwarding remain untested; the normal kernel floor still applies."
    );
    anyhow::ensure!(failures == 0, "android-check: {failures} checks failed");
    Ok(())
}

/// Validate the Android kernel and externally owned integration points without
/// creating a link, route, namespace, pin, qdisc, filter, or attachment.
#[cfg(target_os = "android")]
pub(crate) fn run(object: &[u8], bypass_mark: u32) -> anyhow::Result<()> {
    let version = super::kernel_version()
        .ok_or_else(|| anyhow::anyhow!("cannot determine Android kernel version"))?;
    anyhow::ensure!(
        version >= (6, 12, 0),
        "compiled routing currently requires Linux 6.12 or newer (running {}.{}.{})",
        version.0,
        version.1,
        version.2
    );
    super::layout::validate_object(object).context("validate embedded eBPF object")?;
    let (_, kernel_btf) = super::btf::load_kernel().context("load exact running-kernel BTF")?;
    let bpf = diagnostic_object(object, &kernel_btf)
        .context("relocate Android eBPF object against running-kernel BTF")?;
    require_cgroup_coexistence()?;
    super::bindings::require_tcx().context("Android TCX prerequisite")?;
    super::socket_registration::check_round_trip(
        bpf.map("SOCKET_IDENTITY")
            .context("SOCKET_IDENTITY unavailable")?,
        bypass_mark,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_multi_cgroup_hooks_are_safe_to_join() {
        assert!(cgroup_hook_coexists(&CgroupHookState {
            name: "empty",
            flags: 0,
            program_ids: Vec::new(),
        }));
        assert!(cgroup_hook_coexists(&CgroupHookState {
            name: "multi",
            flags: BPF_F_ALLOW_MULTI,
            program_ids: vec![7, 9],
        }));
    }

    #[test]
    fn an_existing_exclusive_hook_is_never_rewritten() {
        assert!(!cgroup_hook_coexists(&CgroupHookState {
            name: "legacy",
            flags: 0,
            program_ids: vec![42],
        }));
        assert!(!cgroup_hook_coexists(&CgroupHookState {
            name: "override",
            flags: aya_obj::generated::BPF_F_ALLOW_OVERRIDE,
            program_ids: vec![43],
        }));
    }
}
