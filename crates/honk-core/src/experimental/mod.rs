//! Experimental control-plane and runtime persistence modules aligned with
//! `sing-box/experimental/` (`clashapi`, `clashmode`, `cachefile`).

#[cfg(feature = "clash-api")]
pub mod clash_api;

pub mod mode;
pub mod state;
