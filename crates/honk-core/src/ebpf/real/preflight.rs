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
fn require_cgroup_coexistence() -> anyhow::Result<()> {
    let path = super::detect_cgroup_path().context("discover Android cgroup v2 mount")?;
    let cgroup =
        std::fs::File::open(&path).with_context(|| format!("open Android root cgroup {path}"))?;
    let cgroup: OwnedFd = cgroup.into();
    let hooks = [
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
    ];
    let states = hooks
        .into_iter()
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
fn require_mark_round_trip(mark: u32) -> anyhow::Result<()> {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )
    .context("create Android SO_MARK preflight socket")?;
    socket
        .set_mark(mark)
        .with_context(|| format!("set Android bypass SO_MARK 0x{mark:08x}"))?;
    socket
        .connect(&"1.1.1.1:53".parse::<std::net::SocketAddr>().unwrap().into())
        .with_context(|| format!("route Android bypass SO_MARK 0x{mark:08x}"))?;
    let observed = socket.mark().context("read Android bypass SO_MARK")?;
    anyhow::ensure!(
        observed == mark,
        "Android changed bypass SO_MARK from 0x{mark:08x} to 0x{observed:08x}"
    );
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
    drop(
        aya::EbpfLoader::new()
            .btf(&kernel_btf)
            .load(object)
            .context("relocate Android eBPF object against running-kernel BTF")?,
    );
    require_cgroup_coexistence()?;
    super::bindings::require_tcx().context("Android TCX prerequisite")?;
    require_mark_round_trip(bypass_mark)?;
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
