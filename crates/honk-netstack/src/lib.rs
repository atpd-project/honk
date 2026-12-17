#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)
)]

pub mod compat;
pub use compat::{Attached, CONGESTION_CONTROLLERS, DirectIo, OwnedTcp, SocketObserver, pressure};

mod attach;
mod bbr;
pub mod buffer;
mod cc;
mod engine;
pub mod frag;
#[cfg(any(test, feature = "fuzzing"))]
pub mod fuzzing;
pub mod icmp;
mod readiness;
mod seq;
#[cfg(feature = "sharded")]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "sharded active+passive L3 stack migrated from honk-tailscale"
)]
pub mod sharded;
mod stream;
mod tcp;
pub mod wire;

pub use attach::{Gather, INLINE_WRITE_SUPPORTED as INLINE_RX_SUPPORTED};
pub use buffer::{ChunkPool, POOL_LIMIT, POOL_LIMIT_MIN};
pub use cc::Congestion;
pub use engine::{
    Accepted, Admit, FlowOwner, MIN_FLOW_CAPACITY, StackConfig, TcpArrival, TcpInput, TcpStack,
};
pub use readiness::{SocketOwner, SocketReady};
pub use stream::{NetReadHalf, NetStream, NetWriteHalf};
pub use tcp::{Egress, PAYLOAD_SLICES, TcpConfig};

#[cfg(test)]
mod tests;
