//! `honk-wintun`: Single-binary embedded `wintun.dll` loader and Windows L3 TUN
//! adapter bridged into `ShardedNetstack` + `honk_inbound::InboundRouter`.

pub mod dll;
pub mod tun;

pub use dll::resolve_wintun_dll_path;
pub use tun::{WintunBridge, WintunConfig};
