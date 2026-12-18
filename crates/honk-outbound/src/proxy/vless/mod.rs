//! VLESS outbound handler and reusable carrier backends.

pub(crate) mod cool;
#[cfg(feature = "rprx")]
pub(crate) use honk_proto_vless::encryption;
#[cfg(feature = "rprx")]
mod handler;
pub(crate) mod mux;

#[cfg(feature = "rprx")]
pub use cool::{VlessXudpTransport, is_vless_source_post_admission_cancel};
#[cfg(feature = "rprx")]
pub use handler::{VLessHandler, VisionSplice};
#[cfg(feature = "rprx")]
pub(crate) use handler::{is_plain_vless_tcp, try_unwrap_plain_vless_tcp};
