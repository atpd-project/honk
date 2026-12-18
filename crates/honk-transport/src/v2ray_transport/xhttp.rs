//! H2 XHTTP: a node-owned carrier pool and bounded, cancellation-owned logical streams.

use std::sync::Arc;

use super::ErrorRetainer;

const MAX_CARRIERS: usize = 2;
pub const MAX_REQUESTS: usize = 128;
pub const MAX_PIPELINE: usize = 8;
const STREAM_WRITE: usize = 16 * 1024;
pub const RECEIVE_WINDOW: u32 = 256 * 1024;
const CONNECTION_WINDOW: u32 = 4 * 1024 * 1024;

/// Host runtime hooks required by [`XhttpRuntime`] to scope tasks, track
/// transport quality, enforce carrier concurrency limits, and retain the
/// enclosing runtime while an XHTTP stream is alive.
pub trait XhttpHost: Send + Sync + std::fmt::Debug + 'static {
    fn transport_quality(&self) -> Arc<crate::transport_quality::TransportQuality>;
    fn acquire_carrier_permit(&self) -> anyhow::Result<Option<tokio::sync::OwnedSemaphorePermit>>;
    #[cfg(feature = "owned-tasks")]
    fn task_owner(&self) -> Option<Arc<crate::tasks::TaskOwner>>;
    fn error_retainer(&self) -> ErrorRetainer {
        ErrorRetainer::NONE
    }
}

#[cfg(any(test, feature = "test-util"))]
pub mod browser;
#[cfg(not(any(test, feature = "test-util")))]
mod browser;

#[cfg(any(test, feature = "test-util"))]
pub mod preparation;
#[cfg(not(any(test, feature = "test-util")))]
mod preparation;
pub use preparation::XhttpPreparation;

#[cfg(any(test, feature = "test-util"))]
pub mod runtime;
#[cfg(not(any(test, feature = "test-util")))]
mod runtime;
pub use runtime::{Peer, XhttpRuntime};

#[cfg(any(test, feature = "test-util"))]
pub mod request;
#[cfg(not(any(test, feature = "test-util")))]
mod request;

#[cfg(any(test, feature = "test-util"))]
pub mod session;
#[cfg(not(any(test, feature = "test-util")))]
mod session;
pub use session::XhttpSession;

#[cfg(any(test, feature = "test-util"))]
pub mod response;
#[cfg(not(any(test, feature = "test-util")))]
mod response;

#[cfg(any(test, feature = "test-util"))]
pub mod stream;
#[cfg(not(any(test, feature = "test-util")))]
mod stream;

#[cfg(any(test, feature = "test-util"))]
pub mod upload;
#[cfg(not(any(test, feature = "test-util")))]
mod upload;
