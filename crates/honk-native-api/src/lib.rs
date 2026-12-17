//! Native control-plane HTTP API and Streamable HTTP MCP endpoint layered above `honk-core`.

pub mod userspace;
pub use userspace::UserspaceNativeApiComponent;
