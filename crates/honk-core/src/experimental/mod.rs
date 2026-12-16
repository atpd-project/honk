//! Experimental control-plane and runtime persistence modules aligned with
//! `sing-box/experimental/` (`clashapi`, `clashmode`, `cachefile`).

#[cfg(all(unix, feature = "clash-api"))]
pub mod clash_api;

#[cfg(all(feature = "userspace", feature = "clash-api"))]
pub mod userspace_clash_api;

pub mod mode;

#[cfg(unix)]
pub mod state;

#[cfg(not(unix))]
pub mod state {
    #[path = "cache_stub.rs"]
    pub mod cache;
}
