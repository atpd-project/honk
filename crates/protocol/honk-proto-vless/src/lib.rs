//! Pure VLESS protocol codecs: request header framing, Xray VLESS Encryption
//! (`mlkem768x25519plus`), Mux.Cool / XUDP wire framing, and Vision inner-TLS
//! record observation.

#![cfg_attr(test, allow(clippy::clone_on_ref_ptr, clippy::redundant_clone))]

pub mod cool;
pub mod encryption;
pub mod header;
pub mod vision_tls;

/// Test allocator used by `encryption::tests` to assert steady-state zero
/// allocations in an isolated child process.
#[cfg(test)]
#[global_allocator]
pub(crate) static ALLOCATOR: &stats_alloc::StatsAlloc<std::alloc::System> =
    &stats_alloc::INSTRUMENTED_SYSTEM;

#[cfg(target_arch = "x86_64")]
pub(crate) fn aes_gcm_hardware_available() -> bool {
    std::is_x86_feature_detected!("aes")
        && std::is_x86_feature_detected!("pclmulqdq")
        && std::is_x86_feature_detected!("sse4.1")
        && std::is_x86_feature_detected!("ssse3")
}

#[cfg(target_arch = "aarch64")]
pub(crate) fn aes_gcm_hardware_available() -> bool {
    std::arch::is_aarch64_feature_detected!("aes")
        && std::arch::is_aarch64_feature_detected!("pmull")
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub(crate) fn aes_gcm_hardware_available() -> bool {
    false
}
