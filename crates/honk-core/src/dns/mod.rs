//! DNS benchmark support.

#[cfg(all(unix, feature = "dns-bench"))]
pub mod bench_support;
