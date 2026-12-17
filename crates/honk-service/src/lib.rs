//! Orthogonal ecosystem services aligned with `sing-box/service/`.
//!
//! Each service implements [`honk_adapter::Service`] (or [`honk_adapter::CertificateProvider`])
//! and has zero reverse dependency on `honk-core`.

pub mod cert_provider;
pub mod derp;
pub mod oomkiller;
pub mod resolved;

#[cfg(feature = "ssmapi")]
pub mod ssmapi;
