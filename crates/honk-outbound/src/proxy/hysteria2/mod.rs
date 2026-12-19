//! Hysteria2 proxy handler adapter (delegates wire framing, Salamander/Gecko
//! obfuscation, port hopping, and UDP fragmentation to `honk-proto-hysteria2`).

#[cfg(feature = "with-quic")]
mod enabled;
#[cfg(feature = "with-quic")]
pub use enabled::{Hy2UdpTransport, Hysteria2Handler, codec};
#[cfg(all(feature = "with-quic", windows))]
pub(crate) use enabled::{ReadDefer, is_tcp_stream};

#[cfg(not(feature = "with-quic"))]
mod disabled;
#[cfg(all(not(feature = "with-quic"), windows))]
pub(crate) use disabled::is_tcp_stream;
#[cfg(not(feature = "with-quic"))]
pub use disabled::{Hy2UdpTransport, Hysteria2Handler};
