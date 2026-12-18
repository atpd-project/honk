//! TUIC v5 proxy handler adapter (delegates wire framing and UDP fragmentation
//! to `honk-proto-tuic`).

#[cfg(feature = "with-quic")]
mod enabled;
#[cfg(feature = "with-quic")]
pub use enabled::{TuicHandler, TuicUdpTransport};

#[cfg(not(feature = "with-quic"))]
mod disabled;
#[cfg(not(feature = "with-quic"))]
pub use disabled::{TuicHandler, TuicUdpTransport};
