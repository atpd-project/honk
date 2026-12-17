//! Generation-pinned DNS forwarding, caching, routing, and transports
//! (re-exported from `honk-dns`), plus eBPF domain-routing `projection`.

pub use honk_dns::*;

#[cfg(unix)]
pub use honk_ebpf_runtime::projection;
