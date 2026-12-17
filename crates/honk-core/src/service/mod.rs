//! Orthogonal system services aligned with `sing-box/service/`.
//!
//! Each service is managed through [`honk_adapter::Service`] and
//! [`honk_adapter::ServiceManager`] lifecycle stages.

pub use honk_adapter::{Service, ServiceManager, StartStage};

#[cfg(all(unix, feature = "native-api"))]
pub mod api;

#[cfg(feature = "mcp")]
pub mod mcp;

pub use honk_service::{cert_provider, derp, oomkiller, resolved};

#[cfg(feature = "userspace")]
pub use honk_service::ssmapi;
