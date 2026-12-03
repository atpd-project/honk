#![forbid(unsafe_code)]

//! Pure-Rust userspace Tailscale client components for `honk`.

pub mod control;
pub mod derp;
pub mod disco;
pub mod engine;
pub mod filter;
pub mod keys;
pub mod netstack;
pub mod transport;
pub mod wg;
