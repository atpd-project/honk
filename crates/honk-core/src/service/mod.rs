//! Orthogonal system services aligned with `sing-box/service/`.
//!
//! Each service is managed through [`honk_adapter::Service`] and
//! [`honk_adapter::ServiceManager`] lifecycle stages.

#[cfg(feature = "mcp")]
pub mod mcp;
