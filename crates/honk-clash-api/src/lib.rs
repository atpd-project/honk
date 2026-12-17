#![recursion_limit = "256"]

//! Clash/Zashboard-compatible HTTP/WebSocket control-plane API layered above `honk-core`.

#[cfg(unix)]
pub mod gateway;
pub mod userspace;

pub use userspace::UserspaceClashApiComponent;
