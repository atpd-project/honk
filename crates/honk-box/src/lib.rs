#![recursion_limit = "256"]

//! `honk-box`: Windows TUN driver loader, process lookup, route guard, and
//! L3 TUN adapter bridge backed by `honk-core::userspace::UserspaceRouter`.

pub mod dll;
pub mod process;
pub mod route;
pub mod tun;

pub use dll::resolve_wintun_dll_path;
pub use process::lookup_process_name;
pub use route::{RouteGuard, collect_bypass_server_ips};
pub use tun::{WindowsTunBridge, WindowsTunComponent, WindowsTunConfig};
