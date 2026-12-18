#![cfg_attr(
    test,
    allow(
        clippy::clone_on_ref_ptr,
        clippy::redundant_clone,
        clippy::needless_collect
    )
)]

//! Outbound group selection, alive tracking, route health, and URLTest probing.
//!
//! ## Modules
//! - `alive` — Per-protocol-per-IP-version alive detection, route health, and QUIC probes
//! - `group` — Node group manager with load balancing, Score policy, and exit chaining
//! - `urltest` — HTTP/1 and HTTP/2 URLTest probing and ephemeral runtime admission

pub mod alive;
pub mod group;
pub mod urltest;

pub use alive::quic_probe::quic_handshake_probe;

#[cfg(test)]
mod test_support;
