#![forbid(unsafe_code)]

//! Pure-Rust userspace Tailscale client components for `honk`.

pub mod control;
pub mod derp;
pub mod disco;
pub mod engine;
pub mod filter;
pub mod keys;
pub use honk_netstack::sharded as netstack;
pub mod relay;
pub mod ssh;
pub mod taildrop;
mod tls;
pub mod transport;
pub mod wg;
