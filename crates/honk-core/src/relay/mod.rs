//! TCP relay engine.
//!
//! Handles bidirectional data relay between a client connection and a
//! proxy connection. Wrapped streams (TLS/protocol) use async I/O with
//! a pair of frame-sized async copy loops; when both ends are plain `TcpStream`s
//! (direct connections), the `splice` module relays them zero-copy via
//! `splice(2)` with automatic fallback to the copy path. An unencrypted Vision
//! carrier starts in the copy loops and may lend its socket to the same
//! splice engine once both directions are Direct (`vision`).
//!
//! ## Architecture
//!
//! ```text
//! Client ◄═══════► honk-core ◄═══════► Proxy Server ◄═══════► Target
//!          (TCP)              (SOCKS5)                  (TCP)
//! ```

mod copy;
mod drain;
mod io;
#[cfg(unix)]
pub mod splice;
#[cfg(all(unix, test))]
mod tests;
#[cfg(all(unix, feature = "rprx"))]
mod vision;

pub use self::copy::relay_tcp;
use self::copy::relay_tcp_split_client;
#[cfg(all(unix, feature = "rprx"))]
use self::copy::{Park, copy_phase, relay_outcome};
#[cfg(unix)]
use self::drain::drain_idle;
#[cfg(unix)]
pub(crate) use self::io::ClientIoError;
pub use self::io::{AggregateCounter, OptionalRelayProgress, RelayProgress, RelayStats};
#[cfg(unix)]
use self::io::{RelayError, relay_io_pair};
use std::net::SocketAddr;
#[cfg(all(unix, test))]
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

#[cfg(all(unix, test))]
mod progress_tests;

/// Relay a transparent client connection through a dialed proxy stream.
///
/// A direct dial yields a plain `TcpStream` and relays through `splice(2)`;
/// an unencrypted Vision carrier copies until both directions are Direct and
/// may then splice its socket. Every other wrapped stream uses the copy relay.
/// All paths update the connection's live byte counters as data flows.
pub async fn relay_proxy(
    client: &mut TcpStream,
    proxy: honk_outbound::ProxyStream,
    client_addr: SocketAddr,
    target_addr: SocketAddr,
    progress: RelayProgress,
) -> anyhow::Result<RelayStats> {
    #[cfg(unix)]
    {
        let proxy = match proxy.into_tcp_stream() {
            Ok(upstream) => {
                return splice::relay_splice(
                    client,
                    upstream,
                    client_addr,
                    target_addr,
                    Some(progress),
                )
                .await;
            }
            Err(proxy) => proxy,
        };
        #[cfg(feature = "rprx")]
        let proxy = match honk_outbound::proxy::vless::VisionSplice::from_proxy_stream(proxy) {
            Ok(vision) => {
                return vision::relay_vision(client, vision, client_addr, target_addr, progress)
                    .await;
            }
            Err(proxy) => proxy,
        };
        splice::relay_auto_tcp(
            client,
            proxy.stream,
            client_addr,
            target_addr,
            Some(progress),
        )
        .await
    }
    #[cfg(not(unix))]
    {
        relay_tcp_split_client(
            client,
            proxy.stream,
            client_addr,
            target_addr,
            Some(progress),
        )
        .await
    }
}

/// Check whether a connection error is ignorable (normal connection closure).
///
/// These errors occur during normal network operation and should not be
/// logged at warn level:
/// - `ConnectionReset` — peer sent RST
/// - `BrokenPipe` — writing to a closed connection
/// - `UnexpectedEof` — connection closed cleanly
/// - `TimedOut` — network timeout
/// - `NotConnected` — socket not connected
///
/// Go ref: `daerrors.IsIgnorableConnectionError`
pub fn is_ignorable_connection_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::NotConnected
    )
}

/// Grace window after the first source EOF, counted as idle time. See
/// [`splice::DRAIN_DEADLINE`] for why the drain must be bounded.
#[cfg(unix)]
const DRAIN_DEADLINE: std::time::Duration = splice::DRAIN_DEADLINE;
#[cfg(not(unix))]
const DRAIN_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);
