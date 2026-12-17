//! Generation-pinned DNS forwarding, caching, routing, and transports
//! (re-exported from `honk-dns`), plus eBPF domain-routing `projection`.

pub use honk_dns::*;

#[cfg(all(unix, feature = "dns-bench"))]
pub mod bench_support;
#[cfg(unix)]
pub use honk_ebpf_runtime::projection;
