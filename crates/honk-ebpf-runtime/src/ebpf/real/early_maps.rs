//! Preallocated LRU maps created before the object loads.
//!
//! An LRU hash preallocates every element (per CPU for the per-CPU kind), so
//! `BPF_MAP_CREATE` for `NEW_FLOW_RATE` alone took about 13 ms and
//! `ROUTE_TRACE_MAP` about 7 ms of the loader's critical path. Only maps whose
//! programs need no map BTF qualify: a spin-lock value such as `CONN_STATE_MAP`
//! does. These maps are created on threads started with the kernel
//! BTF preload and handed to the loader through a pin. aya reuses a pinned map
//! only when its type, key and value sizes, capacity and flags match the
//! object's definition, and fails the load otherwise.

use std::ffi::CString;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::thread::JoinHandle;

use aya_obj::generated::bpf_attr;
use aya_obj::generated::bpf_cmd::{BPF_MAP_CREATE, BPF_OBJ_PIN};
use aya_obj::generated::bpf_map_type::{self, BPF_MAP_TYPE_LRU_HASH, BPF_MAP_TYPE_LRU_PERCPU_HASH};
use honk_ebpf_common::{KernelRouteWitness, ROUTE_TRACE_CAPACITY};
use tracing::debug;

use super::syscall::bpf_syscall;

/// Name, type, key size, value size and capacity, as declared in
/// `crates/honk-ebpf/src/maps.rs`.
const MAPS: [(&str, bpf_map_type, u32, u32, u32); 3] = [
    ("NEW_FLOW_RATE", BPF_MAP_TYPE_LRU_PERCPU_HASH, 16, 8, 16384),
    (
        "FLOW_EXPIRY_HINT",
        BPF_MAP_TYPE_LRU_PERCPU_HASH,
        40,
        16,
        4096,
    ),
    (
        "ROUTE_TRACE_MAP",
        BPF_MAP_TYPE_LRU_HASH,
        4,
        size_of::<KernelRouteWitness>() as u32,
        ROUTE_TRACE_CAPACITY,
    ),
];

type Created = Vec<(&'static str, OwnedFd)>;

static EARLY: parking_lot::Mutex<Option<JoinHandle<Created>>> = parking_lot::Mutex::new(None);

/// Starts creating the maps unless a creation is already pending.
pub(super) fn spawn() {
    let mut slot = EARLY.lock();
    if slot.is_none() {
        *slot = Some(std::thread::spawn(create_all));
    }
}

// One thread per map: each create is dominated by in-kernel preallocation, so
// serial creation made the loader wait for their sum.
fn create_all() -> Created {
    std::thread::scope(|scope| {
        #[allow(clippy::needless_collect)]
        let tasks: Vec<_> = MAPS
            .iter()
            .map(|&(name, type_, key, value, entries)| {
                scope.spawn(move || {
                    create(name, type_, key, value, entries)
                        .inspect_err(
                            |error| debug!(map = name, %error, "early eBPF map creation failed"),
                        )
                        .ok()
                        .map(|fd| (name, fd))
                })
            })
            .collect();
        tasks
            .into_iter()
            .filter_map(|task| task.join().ok().flatten())
            .collect()
    })
}

fn create(
    name: &str,
    type_: bpf_map_type,
    key: u32,
    value: u32,
    entries: u32,
) -> std::io::Result<OwnedFd> {
    let mut attr: bpf_attr = unsafe { core::mem::zeroed() };
    let map = unsafe { &mut attr.__bindgen_anon_1 };
    map.map_type = type_ as u32;
    map.key_size = key;
    map.value_size = value;
    map.max_entries = entries;
    // The kernel keeps 15 name bytes, as aya does when it creates the map.
    for (dst, src) in map
        .map_name
        .iter_mut()
        .zip(&name.as_bytes()[..name.len().min(15)])
    {
        *dst = *src as libc::c_char;
    }
    let fd = unsafe { bpf_syscall(BPF_MAP_CREATE as _, &mut attr) }
        .map_err(|errno| std::io::Error::from_raw_os_error(errno as i32))?;
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

fn pin(fd: &OwnedFd, path: &Path) -> std::io::Result<()> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    let mut attr: bpf_attr = unsafe { core::mem::zeroed() };
    attr.__bindgen_anon_4.pathname = path.as_ptr() as u64;
    attr.__bindgen_anon_4.bpf_fd = fd.as_raw_fd() as u32;
    unsafe { bpf_syscall(BPF_OBJ_PIN as _, &mut attr) }
        .map(drop)
        .map_err(|errno| std::io::Error::from_raw_os_error(errno as i32))
}

/// Pins of the early maps for one load; dropping removes them, so later
/// pinning by name and the next start see no leftover.
#[derive(Default)]
pub(super) struct EarlyPins(Vec<(&'static str, PathBuf)>);

impl EarlyPins {
    /// Waits for the pending creation and pins each map under `pin_root`.
    /// A map that failed to create or pin is left to the loader.
    pub(super) fn take(pin_root: &Path) -> Self {
        let Some(task) = EARLY.lock().take() else {
            return Self::default();
        };
        let Ok(created) = task.join() else {
            return Self::default();
        };
        let mut pins = Self::default();
        for (name, fd) in created {
            let path = pin_root.join(name);
            let _ = std::fs::remove_file(&path);
            match pin(&fd, &path) {
                Ok(()) => pins.0.push((name, path)),
                Err(error) => debug!(map = name, %error, "pin early eBPF map failed"),
            }
        }
        pins
    }

    pub(super) fn configure<'a>(&'a self, loader: &mut aya::EbpfLoader<'a>) {
        for (name, path) in &self.0 {
            loader.map_pin_path(name, path);
        }
    }
}

impl Drop for EarlyPins {
    fn drop(&mut self) {
        for (name, path) in &self.0 {
            if let Err(error) = std::fs::remove_file(path)
                && error.kind() != std::io::ErrorKind::NotFound
            {
                debug!(map = *name, %error, "remove early eBPF map pin");
            }
        }
    }
}
