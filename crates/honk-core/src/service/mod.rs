//! Orthogonal system services aligned with `sing-box/service/`.
//!
//! Each service is managed through [`honk_adapter::Service`] and
//! [`honk_adapter::ServiceManager`] lifecycle stages.

pub use honk_adapter::{Service, ServiceManager, StartStage};

#[cfg(all(unix, feature = "native-api"))]
pub mod api;

#[cfg(all(feature = "userspace", feature = "native-api"))]
pub mod userspace_native_api;

#[cfg(feature = "mcp")]
pub mod mcp;
