//! Experimental control-plane and runtime persistence modules aligned with
//! `sing-box/experimental/` (`clashmode`, `cachefile`).

pub mod mode;
pub use honk_provider::state;

#[cfg(all(unix, test))]
mod state_startup_cli_tests;
