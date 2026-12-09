//! Raw extensions for BPF map commands that Aya does not expose.
//!
//! Ordinary map reads, writes, deletes, iteration, and per-CPU access use
//! Aya's typed map APIs in `real::mod`. This module owns the atomic commands,
//! typed batch adapter and locked access to the persistent UDP token allocator.

use super::*;

use crate::ebpf::map_snapshot::{self, BatchError, BatchSpec};
use aya::Pod;
use aya_obj::generated::bpf_cmd::*;
use aya_obj::generated::{BPF_ANY, BPF_F_LOCK, bpf_attr, bpf_map_info, bpf_map_type};
use std::ffi::c_long;
use std::path::Path;

pub const BPF_BATCH_CHUNK: usize = 128;

pub type BatchVisitor<'a, K, V> = dyn FnMut(&[(K, V)]) -> bool + 'a;

pub(super) unsafe fn bpf_syscall(cmd: c_long, attr: &mut bpf_attr) -> Result<c_long, c_long> {
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            cmd,
            attr as *mut bpf_attr,
            core::mem::size_of::<bpf_attr>(),
        )
    };
    if ret < 0 {
        Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO) as c_long)
    } else {
        Ok(ret)
    }
}

pub(super) enum BoundedMapCount {
    Exact(u64),
    ExceedsCap,
    Failed,
}

pub(super) fn count_bounded_map_entries(
    data: &AyaMapData,
    key_size: u32,
    max_entries: u32,
    scan_cap: usize,
) -> BoundedMapCount {
    if key_size == 0 || key_size > 256 || max_entries == 0 || scan_cap == 0 {
        return BoundedMapCount::Failed;
    }
    let fd = data.fd().as_fd().as_raw_fd() as u32;
    let len = key_size as usize;
    let mut prev = vec![0u8; len];
    let mut next = vec![0u8; len];
    let mut has_prev = false;
    let mut count: u64 = 0;
    let limit = (max_entries as usize).min(scan_cap);
    for _ in 0..limit.saturating_add(1) {
        let mut attr: bpf_attr = unsafe { core::mem::zeroed() };
        attr.__bindgen_anon_2.map_fd = fd;
        attr.__bindgen_anon_2.key = if has_prev { prev.as_ptr() as u64 } else { 0 };
        attr.__bindgen_anon_2.__bindgen_anon_1.next_key = next.as_mut_ptr() as u64;
        match unsafe { bpf_syscall(BPF_MAP_GET_NEXT_KEY as c_long, &mut attr) } {
            Ok(_) => {
                count += 1;
                if count as usize > scan_cap {
                    return BoundedMapCount::ExceedsCap;
                }
                std::mem::swap(&mut prev, &mut next);
                has_prev = true;
            }
            Err(errno) if errno == libc::ENOENT as c_long => return BoundedMapCount::Exact(count),
            Err(_) => return BoundedMapCount::Failed,
        }
    }
    BoundedMapCount::ExceedsCap
}

pub(super) fn next_flow_key(
    fd: RawFd,
    previous: Option<&[u8; 40]>,
) -> anyhow::Result<Option<[u8; 40]>> {
    let mut next = [0u8; 40];
    let mut attr: bpf_attr = unsafe { core::mem::zeroed() };
    attr.__bindgen_anon_2.map_fd = fd as u32;
    attr.__bindgen_anon_2.key = previous.map_or(0, |key| key.as_ptr() as u64);
    attr.__bindgen_anon_2.__bindgen_anon_1.next_key = next.as_mut_ptr() as u64;
    match unsafe { bpf_syscall(BPF_MAP_GET_NEXT_KEY as c_long, &mut attr) } {
        Ok(_) => Ok(Some(next)),
        Err(errno) if errno == libc::ENOENT as c_long => Ok(None),
        Err(errno) => anyhow::bail!("bpf get_next_key errno={errno}"),
    }
}

pub(super) fn insert_tcp_live_pin(map: &AyaMapData, incarnation: u64) -> anyhow::Result<()> {
    let value = 1u8;
    let mut attr: bpf_attr = unsafe { core::mem::zeroed() };
    attr.__bindgen_anon_2.map_fd = map.fd().as_fd().as_raw_fd() as u32;
    attr.__bindgen_anon_2.key = (&incarnation as *const u64) as u64;
    attr.__bindgen_anon_2.__bindgen_anon_1.value = (&value as *const u8) as u64;
    attr.__bindgen_anon_2.flags = aya_obj::generated::BPF_NOEXIST as u64;
    unsafe { bpf_syscall(BPF_MAP_UPDATE_ELEM as c_long, &mut attr) }
        .map(|_| ())
        .map_err(|error| {
            anyhow::Error::new(std::io::Error::from_raw_os_error(error as i32))
                .context("TCP_LIVE_PINS no-exist insert")
        })
}

pub(super) fn remove_tcp_live_pin(map: &AyaMapData, incarnation: u64) -> anyhow::Result<()> {
    let mut attr: bpf_attr = unsafe { core::mem::zeroed() };
    attr.__bindgen_anon_2.map_fd = map.fd().as_fd().as_raw_fd() as u32;
    attr.__bindgen_anon_2.key = (&incarnation as *const u64) as u64;
    unsafe { bpf_syscall(BPF_MAP_DELETE_ELEM as c_long, &mut attr) }
        .map(|_| ())
        .map_err(|error| {
            anyhow::Error::new(std::io::Error::from_raw_os_error(error as i32))
                .context(format!("TCP_LIVE_PINS release {incarnation}"))
        })
}

pub(super) fn map_data(map: &aya::maps::Map) -> &AyaMapData {
    use aya::maps::Map;
    match map {
        Map::Array(d)
        | Map::ArrayOfMaps(d)
        | Map::BloomFilter(d)
        | Map::CgroupArray(d)
        | Map::CgroupStorage(d)
        | Map::CgrpStorage(d)
        | Map::CpuMap(d)
        | Map::DevMap(d)
        | Map::DevMapHash(d)
        | Map::HashMap(d)
        | Map::HashOfMaps(d)
        | Map::InodeStorage(d)
        | Map::LpmTrie(d)
        | Map::LruHashMap(d)
        | Map::PerCpuArray(d)
        | Map::PerCpuCgroupStorage(d)
        | Map::PerCpuHashMap(d)
        | Map::PerCpuLruHashMap(d)
        | Map::PerfEventArray(d)
        | Map::ProgramArray(d)
        | Map::Queue(d)
        | Map::ReusePortSockArray(d)
        | Map::RingBuf(d)
        | Map::SockHash(d)
        | Map::SockMap(d)
        | Map::SkStorage(d)
        | Map::Stack(d)
        | Map::StackTraceMap(d)
        | Map::Unsupported(d)
        | Map::XskMap(d) => d,
    }
}

pub(super) fn map_raw_fd(map: &aya::maps::Map) -> RawFd {
    map_data(map).fd().as_fd().as_raw_fd()
}

pub(super) fn map_fd(bpf: &super::programs::KernelMaps, name: &str) -> anyhow::Result<RawFd> {
    bpf.get(name)
        .map(map_raw_fd)
        .ok_or_else(|| anyhow::anyhow!("map '{name}' not found"))
}

pub(super) fn raw_map_info(fd: RawFd) -> anyhow::Result<bpf_map_info> {
    let mut info: bpf_map_info = unsafe { core::mem::zeroed() };
    let mut attr: bpf_attr = unsafe { core::mem::zeroed() };
    attr.info.bpf_fd = fd as u32;
    attr.info.info_len = core::mem::size_of::<bpf_map_info>() as u32;
    attr.info.info = (&mut info as *mut bpf_map_info) as u64;
    unsafe { bpf_syscall(BPF_OBJ_GET_INFO_BY_FD as c_long, &mut attr) }
        .map_err(|error| anyhow::anyhow!("BPF_OBJ_GET_INFO_BY_FD errno={error}"))?;
    Ok(info)
}

fn locked_udp_decision_sequence(fd: RawFd) -> anyhow::Result<UdpDecisionSequence> {
    let key = 0u32;
    let mut value = UdpDecisionSequence::default();
    let mut attr: bpf_attr = unsafe { core::mem::zeroed() };
    attr.__bindgen_anon_2.map_fd = fd as u32;
    attr.__bindgen_anon_2.key = (&key as *const u32) as u64;
    attr.__bindgen_anon_2.__bindgen_anon_1.value = (&mut value as *mut UdpDecisionSequence) as u64;
    attr.__bindgen_anon_2.flags = BPF_F_LOCK as u64;
    unsafe { bpf_syscall(BPF_MAP_LOOKUP_ELEM as c_long, &mut attr) }.map_err(|error| {
        anyhow::anyhow!(
            "locked UDP_DECISION_SEQUENCE lookup failed (spin-lock BTF incompatible), errno={error}"
        )
    })?;
    Ok(value)
}

fn update_locked_udp_decision_sequence(
    fd: RawFd,
    value: &UdpDecisionSequence,
) -> anyhow::Result<()> {
    let key = 0u32;
    let mut attr: bpf_attr = unsafe { core::mem::zeroed() };
    attr.__bindgen_anon_2.map_fd = fd as u32;
    attr.__bindgen_anon_2.key = (&key as *const u32) as u64;
    attr.__bindgen_anon_2.__bindgen_anon_1.value = (value as *const UdpDecisionSequence) as u64;
    attr.__bindgen_anon_2.flags = (BPF_ANY | BPF_F_LOCK) as u64;
    unsafe { bpf_syscall(BPF_MAP_UPDATE_ELEM as c_long, &mut attr) }.map_err(|error| {
        anyhow::anyhow!(
            "locked UDP_DECISION_SEQUENCE update failed (spin-lock BTF incompatible), errno={error}"
        )
    })?;
    Ok(())
}

fn validate_udp_decision_sequence_info(info: &bpf_map_info) -> anyhow::Result<()> {
    anyhow::ensure!(
        info.type_ == bpf_map_type::BPF_MAP_TYPE_ARRAY as u32,
        "UDP_DECISION_SEQUENCE has incompatible map type {}",
        info.type_
    );
    anyhow::ensure!(
        info.key_size == core::mem::size_of::<u32>() as u32,
        "UDP_DECISION_SEQUENCE has incompatible key size {}",
        info.key_size
    );
    anyhow::ensure!(
        info.value_size == core::mem::size_of::<UdpDecisionSequence>() as u32,
        "UDP_DECISION_SEQUENCE has incompatible value size {}",
        info.value_size
    );
    anyhow::ensure!(
        info.max_entries == 1,
        "UDP_DECISION_SEQUENCE has incompatible max_entries {}",
        info.max_entries
    );
    anyhow::ensure!(
        info.map_flags == 0,
        "UDP_DECISION_SEQUENCE has incompatible map flags 0x{:x}",
        info.map_flags
    );
    anyhow::ensure!(
        info.btf_id != 0 && info.btf_value_type_id != 0,
        "UDP_DECISION_SEQUENCE is missing value BTF"
    );
    Ok(())
}

fn validate_udp_decision_sequence_value(sequence: UdpDecisionSequence) -> anyhow::Result<()> {
    anyhow::ensure!(
        sequence.next <= honk_ebpf_common::NFQUEUE_TOKEN_MASK,
        "UDP_DECISION_SEQUENCE next token exceeds its token space"
    );
    anyhow::ensure!(
        sequence.exhausted <= 1,
        "UDP_DECISION_SEQUENCE has invalid exhausted flag {}",
        sequence.exhausted
    );
    if sequence.exhausted != 0 {
        anyhow::ensure!(
            sequence.next == honk_ebpf_common::NFQUEUE_TOKEN_MASK,
            "UDP_DECISION_SEQUENCE has an inconsistent exhausted flag"
        );
    }
    Ok(())
}

pub(super) fn validate_udp_decision_sequence_fd(fd: RawFd) -> anyhow::Result<UdpDecisionSequence> {
    let info = raw_map_info(fd)?;
    validate_udp_decision_sequence_info(&info)?;
    let sequence = locked_udp_decision_sequence(fd)?;
    validate_udp_decision_sequence_value(sequence)?;
    Ok(sequence)
}

pub fn validate_pinned_udp_decision_sequence(path: &Path) -> anyhow::Result<()> {
    let map = aya::maps::MapData::from_pin(path)
        .map_err(|error| anyhow::anyhow!("open persistent map '{}': {error}", path.display()))?;
    validate_udp_decision_sequence_fd(map.fd().as_fd().as_raw_fd()).map(|_| ())
}

pub fn validate_loaded_udp_decision_sequence(
    bpf: &super::programs::KernelMaps,
) -> anyhow::Result<UdpDecisionSequence> {
    validate_udp_decision_sequence_fd(map_fd(bpf, super::super::UDP_DECISION_SEQUENCE_MAP)?)
}

#[cfg(test)]
pub(super) fn read_udp_decision_sequence_locked(
    bpf: &super::programs::KernelMaps,
) -> anyhow::Result<UdpDecisionSequence> {
    locked_udp_decision_sequence(map_fd(bpf, super::super::UDP_DECISION_SEQUENCE_MAP)?)
}

pub fn reset_udp_decision_sequence_locked(
    bpf: &super::programs::KernelMaps,
    generation: u32,
) -> anyhow::Result<()> {
    let value = UdpDecisionSequence {
        next: generation << honk_ebpf_common::UDP_DECISION_GENERATION_SHIFT,
        ..Default::default()
    };
    update_locked_udp_decision_sequence(
        map_fd(bpf, super::super::UDP_DECISION_SEQUENCE_MAP)?,
        &value,
    )
}

#[cfg(test)]
pub(super) fn write_udp_decision_sequence_locked(
    bpf: &super::programs::KernelMaps,
    value: &UdpDecisionSequence,
) -> anyhow::Result<()> {
    update_locked_udp_decision_sequence(
        map_fd(bpf, super::super::UDP_DECISION_SEQUENCE_MAP)?,
        value,
    )
}

pub(super) fn validate_map_layout(
    bpf: &Ebpf,
    name: &str,
    type_: bpf_map_type,
    key: u32,
    value: u32,
    entries: u32,
    flags: u32,
) -> anyhow::Result<()> {
    let map = bpf
        .map(name)
        .ok_or_else(|| anyhow::anyhow!("map '{name}' not found"))?;
    let info = raw_map_info(map_raw_fd(map))?;
    anyhow::ensure!(
        info.type_ == type_ as u32
            && info.key_size == key
            && info.value_size == value
            && info.max_entries == entries
            && info.map_flags == flags,
        "map '{name}' has incompatible lifetime layout: type={} key={} value={} entries={} flags={}",
        info.type_,
        info.key_size,
        info.value_size,
        info.max_entries,
        info.map_flags
    );
    Ok(())
}

pub(super) fn update_array_batch_u64(fd: RawFd, count: u32, value: u64) -> std::io::Result<bool> {
    if count == 0 {
        return Ok(true);
    }
    #[repr(C)]
    #[derive(Default)]
    struct BatchAttr {
        in_batch: u64,
        out_batch: u64,
        keys: u64,
        values: u64,
        count: u32,
        map_fd: u32,
        elem_flags: u64,
        flags: u64,
    }
    let keys: Vec<u32> = (0..count).collect();
    let values = vec![value; count as usize];
    let mut attr = BatchAttr {
        keys: keys.as_ptr() as u64,
        values: values.as_ptr() as u64,
        count,
        map_fd: fd as u32,
        ..Default::default()
    };
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_UPDATE_BATCH as c_long,
            &mut attr as *mut BatchAttr,
            core::mem::size_of::<BatchAttr>() as u32,
        )
    };
    if ret >= 0 {
        return Ok(true);
    }
    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        Some(code) if code == libc::EINVAL || code == libc::ENOSYS || code == libc::EOPNOTSUPP => {
            Ok(false)
        }
        _ => Err(err),
    }
}

/// Streaming lookup-batch variant that keeps memory bounded to one chunk.
pub fn bpf_lookup_batch_scan_cb<K: Pod, V: Pod>(
    bpf: &super::programs::KernelMaps,
    cap: &BatchCapability,
    map: &str,
    visit: &mut BatchVisitor<'_, K, V>,
) -> anyhow::Result<bool> {
    bpf_lookup_batch_scan_cb_flags(bpf, cap, map, 0, &mut None, visit)
}

pub(super) fn bpf_lookup_batch_scan_cb_flags<K: Pod, V: Pod>(
    bpf: &super::programs::KernelMaps,
    cap: &BatchCapability,
    map: &str,
    elem_flags: u64,
    cursor: &mut Option<[u8; 4]>,
    visit: &mut BatchVisitor<'_, K, V>,
) -> anyhow::Result<bool> {
    if cap.is_unsupported() {
        return Ok(false);
    }
    scan_lookup_batch(map_fd(bpf, map)?, map, elem_flags, Some(cap), cursor, visit)
}

/// Drive one `BPF_MAP_LOOKUP_BATCH` traversal of `fd`, holding each hash bucket
/// stable while it copies, with memory bounded to one chunk. The caller owns the
/// fallback policy: given `cap`, an unsupported command returns `Ok(false)` so a
/// caller with a proven-safe fallback can take it; without `cap` every failure
/// is an error, so request maps and external pinned reads never get a singleton
/// fallback. `Ok(true)` means the scan finished or `visit` stopped it.
pub(crate) fn scan_lookup_batch<K: Pod, V: Pod>(
    fd: RawFd,
    map: &str,
    elem_flags: u64,
    cap: Option<&BatchCapability>,
    cursor: &mut Option<[u8; 4]>,
    visit: &mut BatchVisitor<'_, K, V>,
) -> anyhow::Result<bool> {
    let (key_len, value_len) = (core::mem::size_of::<K>(), core::mem::size_of::<V>());
    let mut chunk = Vec::with_capacity(BPF_BATCH_CHUNK);
    let project = |keys: &[u8], values: &[u8]| {
        chunk.clear();
        chunk.extend(
            keys.chunks_exact(key_len)
                .zip(values.chunks_exact(value_len))
                .map(|(key, value)| unsafe {
                    (
                        core::ptr::read_unaligned(key.as_ptr() as *const K),
                        core::ptr::read_unaligned(value.as_ptr() as *const V),
                    )
                }),
        );
        visit(&chunk)
    };
    let completed = unsafe {
        map_snapshot::scan(
            BatchSpec {
                fd,
                key_len,
                value_len,
                chunk: BPF_BATCH_CHUNK,
                elem_flags,
            },
            cursor,
            |result, count| {
                clamp_batch_count(count);
                cap.is_none_or(|cap| cap.observe(result.map_err(c_long::from)))
            },
            project,
        )
    }
    .map_err(|error| match error {
        BatchError::Errno {
            errno,
            after_progress: true,
        } => anyhow::anyhow!("bpf lookup_batch({map}) failed after a partial scan: errno={errno}"),
        BatchError::Errno { errno, .. } => {
            anyhow::anyhow!("bpf lookup_batch({map}) errno={errno}")
        }
        BatchError::InvalidCount {
            count: 0,
            terminal: false,
        } => anyhow::anyhow!("bpf lookup_batch({map}) returned an empty nonterminal batch"),
        BatchError::InvalidCount { count, terminal } => anyhow::anyhow!(
            "bpf lookup_batch({map}) returned invalid count {count} (terminal={terminal})"
        ),
    })?;
    if !completed {
        debug!(
            "bpf lookup_batch({}) unsupported; caller must select a safe fallback",
            map
        );
    }
    Ok(completed)
}

fn clamp_batch_count(count: &mut u32) {
    *count = (*count).min(BPF_BATCH_CHUNK as u32);
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct CgroupHookState {
    pub(super) name: &'static str,
    pub(super) flags: u32,
    pub(super) program_ids: Vec<u32>,
}

pub(super) fn cgroup_hooks() -> [(&'static str, u32); 6] {
    use aya_obj::generated::bpf_attach_type;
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

pub(super) fn open_root_cgroup() -> anyhow::Result<(String, std::os::fd::OwnedFd)> {
    use anyhow::Context as _;
    let path = super::detect_cgroup_path().context("discover cgroup v2 mount")?;
    let cgroup = std::fs::File::open(&path).with_context(|| format!("open root cgroup {path}"))?;
    Ok((path, cgroup.into()))
}

pub(super) fn query_cgroup_hook(
    cgroup: &std::os::fd::OwnedFd,
    name: &'static str,
    attach_type: u32,
) -> anyhow::Result<CgroupHookState> {
    use anyhow::Context as _;
    const INITIAL_CAPACITY: usize = 64;
    let mut capacity = INITIAL_CAPACITY;
    for attempt in 0..2 {
        let mut program_ids = vec![0u32; capacity];
        let mut attr: bpf_attr = unsafe { core::mem::zeroed() };
        attr.query.__bindgen_anon_1.target_fd = cgroup.as_raw_fd() as u32;
        attr.query.attach_type = attach_type;
        attr.query.__bindgen_anon_2.prog_cnt = capacity as u32;
        attr.query.prog_ids = program_ids.as_mut_ptr() as u64;
        let result = unsafe { bpf_syscall(BPF_PROG_QUERY as c_long, &mut attr) };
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
            Err(code) if code == libc::ENOSPC as c_long && attempt == 0 && count > capacity => {
                capacity = count;
            }
            Err(code) => {
                return Err(std::io::Error::from_raw_os_error(code as i32))
                    .with_context(|| format!("query root cgroup hook {name}"));
            }
        }
    }
    unreachable!("the second cgroup query attempt returns")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn raw_sequence_value_stays_compatible_with_rollback_allocator_across_generation_boundary() {
        let mut sequence = UdpDecisionSequence {
            next: udp_decision_token(1, 42).unwrap(),
            ..UdpDecisionSequence::default()
        };
        validate_udp_decision_sequence_value(sequence).unwrap();

        assert_eq!(sequence.exhausted, 0);
        sequence.next += 1;
        assert_eq!(sequence.next, udp_decision_token(1, 43).unwrap());

        sequence.next = udp_decision_token(0, UDP_DECISION_SEQUENCE_MASK).unwrap();
        validate_udp_decision_sequence_value(sequence).unwrap();
        sequence.next += 1;
        assert_eq!(sequence.next, 1 << UDP_DECISION_GENERATION_SHIFT);
        sequence.next += 1;
        assert_eq!(sequence.next, udp_decision_token(1, 1).unwrap());

        let exhausted = UdpDecisionSequence {
            next: NFQUEUE_TOKEN_MASK,
            exhausted: 1,
            ..UdpDecisionSequence::default()
        };
        validate_udp_decision_sequence_value(exhausted).unwrap();
    }

    #[test]
    fn malformed_sequence_values_are_rejected() {
        for malformed in [
            UdpDecisionSequence {
                next: NFQUEUE_TOKEN_MASK + 1,
                ..UdpDecisionSequence::default()
            },
            UdpDecisionSequence {
                exhausted: 2,
                ..UdpDecisionSequence::default()
            },
            UdpDecisionSequence {
                next: UDP_DECISION_SEQUENCE_MASK,
                exhausted: 1,
                ..UdpDecisionSequence::default()
            },
        ] {
            assert!(validate_udp_decision_sequence_value(malformed).is_err());
        }
    }

    fn compatible_sequence_info() -> bpf_map_info {
        let mut info: bpf_map_info = unsafe { core::mem::zeroed() };
        info.type_ = bpf_map_type::BPF_MAP_TYPE_ARRAY as u32;
        info.key_size = core::mem::size_of::<u32>() as u32;
        info.value_size = core::mem::size_of::<UdpDecisionSequence>() as u32;
        info.max_entries = 1;
        info.btf_id = 1;
        info.btf_value_type_id = 2;
        info
    }

    #[test]
    fn persistent_sequence_shape_must_match_exactly() {
        let info = compatible_sequence_info();
        validate_udp_decision_sequence_info(&info).unwrap();

        let mut wrong = info;
        wrong.value_size += 4;
        assert!(validate_udp_decision_sequence_info(&wrong).is_err());
        let mut wrong = info;
        wrong.max_entries = 2;
        assert!(validate_udp_decision_sequence_info(&wrong).is_err());
        let mut wrong = info;
        wrong.map_flags = 1;
        assert!(validate_udp_decision_sequence_info(&wrong).is_err());
        let mut wrong = info;
        wrong.btf_value_type_id = 0;
        assert!(validate_udp_decision_sequence_info(&wrong).is_err());
    }

    #[test]
    fn engine_clamps_oversized_batch_counts() {
        for count in [0, 1, 127, 128, 129, 255] {
            let mut clamped = count;
            clamp_batch_count(&mut clamped);
            assert_eq!(clamped as usize, (count as usize).min(BPF_BATCH_CHUNK));
        }
    }
}
