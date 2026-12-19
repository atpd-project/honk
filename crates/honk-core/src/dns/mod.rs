//! eBPF domain-routing `projection` and DNS benchmark support.

#[cfg(all(unix, feature = "dns-bench"))]
pub mod bench_support;
#[cfg(unix)]
pub use honk_ebpf_runtime::projection;
