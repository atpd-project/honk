#![recursion_limit = "256"]

//! Native control-plane HTTP API, Streamable HTTP MCP endpoint, and optional
//! embedded Doona UI layered above `honk-core`.

#[cfg(all(unix, feature = "gateway"))]
pub mod gateway;
pub mod userspace;
pub use userspace::UserspaceNativeApiComponent;
