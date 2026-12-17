//! Experimental control-plane and runtime persistence modules aligned with
//! `sing-box/experimental/` (`clashmode`, `cachefile`).

pub mod mode;

#[cfg(unix)]
pub mod state;

#[cfg(not(unix))]
#[path = "state/non_unix.rs"]
pub mod state;
