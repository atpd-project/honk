#![recursion_limit = "256"]
#![cfg_attr(not(unix), allow(dead_code))]

//! `honk-core`: unified cross-platform proxy engine library.
//!
//! - Cross-platform core (Linux, Windows, macOS, Android): configuration,
//!   routing (`honk-router`), protocol registry, outbound proxy/group stack,
//!   remote `.srs` rule-set fetching & caching (`rule_set_remote`), sniffing,
//!   and HTTP/TLS download transport (`marked_http`).
//! - Unix / Linux gateway datapath (`#[cfg(unix)]` + optional `ebpf`,
//!   `clash-api`, `native-api`, `tailscale`, `server`, `mcp`, `dns-syslog`):
//!   eBPF TC/sk_lookup transparent proxy, isolated `daens` netns, DNS engine,
//!   Clash/Native APIs, and control plane.

#[cfg_attr(not(feature = "dns-syslog"), path = "audit/inert.rs")]
mod audit;
#[cfg(all(test, not(feature = "dns-syslog")))]
#[path = "audit/inert_tests.rs"]
mod audit_feature_tests;
pub mod box_runtime;
#[cfg(all(unix, feature = "clash-api"))]
pub use experimental::clash_api;
pub mod config_diagnostics;
#[cfg(unix)]
pub(crate) mod configuration;
#[cfg(unix)]
pub mod connection_tracker;
#[cfg(unix)]
pub mod control;
#[cfg(unix)]
pub mod daens;
#[cfg(unix)]
pub(crate) mod degradations;
pub(crate) mod digest;
pub mod dns;
#[cfg(unix)]
pub(crate) mod download_route;
#[cfg(unix)]
pub mod ebpf;
pub mod experimental;
#[cfg(all(unix, feature = "server"))]
pub mod inbound;
#[cfg(unix)]
mod logging;
#[cfg(not(unix))]
pub(crate) mod logging {
    macro_rules! warn_throttled {
        ($($arg:tt)*) => {
            tracing::warn!($($arg)*);
        };
    }
    pub(crate) use warn_throttled;
}
pub(crate) mod marked_http;
pub mod rule_set_remote;
pub use experimental::mode;
#[cfg(all(unix, feature = "native-api"))]
pub use service::api as native_api;
#[cfg(all(unix, feature = "ebpf"))]
pub(crate) mod netlink;
#[cfg_attr(not(feature = "native-api"), path = "observe/inert.rs")]
pub(crate) mod observe;
pub use honk_platform as platform;
#[cfg(unix)]
pub mod pool;
pub mod protocol;
#[cfg(unix)]
pub mod relay;
pub use honk_router as route;
pub use honk_router as routing;
#[cfg(all(unix, test))]
mod routing_memory_tests;
#[cfg(all(unix, test))]
mod routing_tests;
#[cfg(unix)]
pub mod service;
pub mod sniffing;
pub use experimental::state;
pub mod stats;
#[cfg(unix)]
pub mod subscription;
#[cfg(all(unix, feature = "ebpf"))]
mod sysctl;
#[cfg(all(unix, feature = "tailscale"))]
pub mod tailscale;
#[cfg(feature = "userspace")]
pub mod userspace;

#[cfg(not(unix))]
pub use honk_outbound::{group, proxy};
#[cfg(not(unix))]
pub const VERSION: &str = env!("HONK_VERSION");

#[cfg(unix)]
include!("unix_lib.rs");
