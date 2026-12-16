//! `honk-wintun`: Single-binary embedded `wintun.dll` loader and Windows L3 TUN
//! adapter bridged into `ShardedNetstack` + `honk_inbound::InboundRouter`.

pub mod dll;
pub mod process;
pub mod route;
pub mod routing;
pub mod tun;

pub use dll::resolve_wintun_dll_path;
pub use process::lookup_process_name;
pub use route::{RouteGuard, collect_bypass_server_ips};
pub use routing::{FlowMeta, RouteDecision, StandaloneRuleEngine};
pub use tun::{WintunBridge, WintunConfig};
