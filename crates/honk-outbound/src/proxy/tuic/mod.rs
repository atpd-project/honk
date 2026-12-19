//! TUIC v5 proxy handler adapter (delegates wire framing and UDP fragmentation
//! to `honk-proto-tuic`).

#[cfg(feature = "with-quic")]
mod enabled;
#[cfg(all(feature = "with-quic", windows))]
pub(crate) use enabled::is_tcp_stream;
#[cfg(feature = "with-quic")]
pub use enabled::{TuicHandler, TuicUdpTransport};

#[cfg(not(feature = "with-quic"))]
mod disabled;
#[cfg(all(not(feature = "with-quic"), windows))]
pub(crate) use disabled::is_tcp_stream;
#[cfg(not(feature = "with-quic"))]
pub use disabled::{TuicHandler, TuicUdpTransport};
