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

pub use honk_dns::audit;
pub mod box_runtime;
#[cfg(all(unix, feature = "clash-api"))]
pub mod clash_log;
pub use honk_provider::config_diagnostics;
#[cfg(unix)]
#[doc(hidden)]
pub mod configuration;
pub mod connection_tracker;
#[cfg(unix)]
pub mod control;
#[cfg(unix)]
pub use honk_ebpf_runtime::daens;
#[cfg(unix)]
#[doc(hidden)]
pub use honk_ebpf_runtime::degradations;
#[doc(hidden)]
pub mod digest;
pub mod dns;
#[cfg(unix)]
pub use honk_ebpf_runtime::ebpf;
pub use honk_provider::download_route;
#[cfg(all(unix, test, feature = "ebpf"))]
mod ebpf_routing_tests;
pub mod experimental;
#[cfg(all(unix, feature = "server"))]
pub mod inbound;
#[cfg(unix)]
#[doc(hidden)]
pub mod logging;
#[cfg(not(unix))]
pub(crate) mod logging {
    macro_rules! warn_on_entry {
        ($enter:expr, $($arg:tt)+) => {
            if $enter {
                tracing::warn!($($arg)+);
            }
        };
    }
    pub(crate) use warn_on_entry;
}
pub use honk_provider::marked_http;
pub mod rule_set_remote;
pub use experimental::mode;
#[cfg(all(unix, feature = "native-api"))]
pub mod native_bridge;
#[cfg(all(unix, feature = "ebpf"))]
pub(crate) use honk_ebpf_runtime::netlink;
#[cfg_attr(not(feature = "native-api"), path = "observe/inert.rs")]
#[doc(hidden)]
pub mod observe;
pub use honk_platform as platform;
pub mod pool;
pub mod protocol;
pub mod relay;
pub use honk_router as route;
pub use honk_router as routing;
#[cfg(all(unix, test))]
mod routing_memory_tests;
#[cfg(all(unix, test))]
mod routing_tests;
pub mod service;
pub mod sniffing;
pub use experimental::state;
pub mod stats;
#[cfg(all(unix, feature = "ebpf"))]
use honk_ebpf_runtime::sysctl;
pub use honk_provider::subscription;
#[cfg(feature = "tailscale")]
pub mod tailscale;
#[cfg(feature = "userspace")]
pub mod userspace;

#[cfg(not(unix))]
pub use honk_outbound::{group, proxy};
#[cfg(not(unix))]
pub const VERSION: &str = env!("HONK_VERSION");

#[cfg(unix)]
include!("unix_lib.rs");
