#![recursion_limit = "256"]
#![cfg_attr(not(unix), allow(dead_code))]

//! Linux/Unix eBPF datapath runtime: userspace loader (`ebpf`), BPF routing
//! policy compiler (`routing_matcher`), raw netlink (`netlink`), isolated
//! `daens` netns (`daens`), kernel sysctls (`sysctl`), DNS domain projection
//! (`projection`), and datapath degradation tracking (`degradations`).

pub mod degradations;
pub mod routing_matcher;

/// Counting allocator so allocation-budget tests observe real allocations.
#[cfg(test)]
#[global_allocator]
static TEST_ALLOCATOR: &stats_alloc::StatsAlloc<std::alloc::System> =
    &stats_alloc::INSTRUMENTED_SYSTEM;

#[cfg(unix)]
pub mod daens;
#[cfg(unix)]
pub mod ebpf;
#[cfg(all(unix, feature = "native-api"))]
pub mod kernel;
#[cfg(all(unix, feature = "ebpf"))]
pub mod netlink;
#[cfg(unix)]
pub mod projection;
#[cfg(all(unix, feature = "ebpf"))]
pub mod sysctl;

#[cfg(all(unix, any(test, feature = "test-support"), feature = "ebpf"))]
#[doc(hidden)]
pub mod test_support {
    pub mod optmem;
}

/// Shared map watermark constants also referenced by `honk-core::control::janitor`.
pub mod watermarks {
    pub const CONN_STATE_ELEVATED_WATERMARK: f64 = 0.70;
    pub const CONN_STATE_PRESSURE_WATERMARK: f64 = 0.85;
    pub const AUX_MAP_CAPACITY: usize = 65_536;
    pub const AUX_MAP_PRESSURE_WATERMARK: f64 = 0.80;
}

/// Embedded compiled eBPF ELF object (provided by `build.rs` when `ebpf` is enabled).
#[cfg(all(unix, feature = "ebpf"))]
pub const DEFAULT_BPF_OBJECT: &[u8] = include_bytes!(env!("HONK_EBPF_OBJECT"));

/// The interface `auto` resolves to; `None` when unresolved or unreadable.
#[cfg(all(unix, feature = "ebpf"))]
pub fn detect_default_interface() -> Option<String> {
    let links = ebpf::interface::dump_links().ok()?;
    ebpf::interface::default_route_interface(&links)
        .ok()
        .flatten()
}

/// Best-effort `RLIMIT_MEMLOCK` raise for kernels that still charge BPF maps
/// against `RLIMIT_MEMLOCK`.
#[cfg(all(unix, feature = "ebpf"))]
pub fn raise_memlock_rlimit() -> Option<&'static str> {
    use std::sync::OnceLock;

    use nix::sys::resource::{RLIM_INFINITY, Resource, getrlimit, setrlimit};

    static MEMLOCK_WARNING: OnceLock<Option<String>> = OnceLock::new();
    MEMLOCK_WARNING
        .get_or_init(|| {
            let (soft, hard) = match getrlimit(Resource::RLIMIT_MEMLOCK) {
                Ok(limits) => limits,
                Err(error) => {
                    let message = format!("Failed to inspect RLIMIT_MEMLOCK: {error}");
                    tracing::warn!("{message}");
                    return Some(message);
                }
            };
            if soft == RLIM_INFINITY && hard == RLIM_INFINITY {
                return None;
            }
            match setrlimit(Resource::RLIMIT_MEMLOCK, RLIM_INFINITY, RLIM_INFINITY) {
                Ok(()) => {
                    tracing::info!("Raised RLIMIT_MEMLOCK to infinity for eBPF maps");
                    None
                }
                Err(error) => {
                    let message = format!(
                        "Failed to raise RLIMIT_MEMLOCK to infinity ({error}); eBPF map creation may fail on older kernels"
                    );
                    tracing::warn!("{message}");
                    Some(message)
                }
            }
        })
        .as_deref()
}
