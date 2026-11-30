#![forbid(unsafe_code)]

//! Pure-Rust userspace Tailscale client components for `honk`.

pub mod control;
pub mod keys;
pub mod transport;
