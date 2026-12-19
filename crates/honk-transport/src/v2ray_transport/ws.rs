//! WebSocket carrier trait, handshake builder, and early-data wrapper.

use std::borrow::Cow;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use honk_adapter::AsyncReadWrite;
use honk_config::node::Node;
#[cfg(feature = "rprx")]
use tokio_tungstenite::tungstenite::Error as WsError;

#[cfg(feature = "rprx")]
use super::ws_close_wire;
use super::ws_relay::ObservedWs;
use super::{ErrorRetainer, bracket_ipv6_host, encode_uri_path, relay_upload};

// Only the physical VMess upgrade instantiates the wire witness. Other WS
// bridges carry a unit completion and drive their original socket directly.
pub trait WsCarrier:
    tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + std::fmt::Debug + 'static
{
    type End: Copy + Default + Send + Unpin + std::fmt::Debug + 'static;
    const TRACK_PEER_END: bool = false;

    fn finish_upgrade(&mut self) {}
    fn completion(&self, _clean: bool, _forwarded: u64, _rejected: bool) -> Self::End {
        Self::End::default()
    }
    fn shutdown_result(_end: Self::End) -> io::Result<()> {
        Ok(())
    }
    #[cfg(feature = "rprx")]
    fn forwarded(_end: Self::End) -> Option<u64> {
        None
    }
}

impl<S: AsyncReadWrite + ?Sized + 'static> WsCarrier for Box<S> {
    type End = ();
}

#[cfg(feature = "rprx")]
pub(super) type FlatVmessWire = ws_close_wire::WsCloseWire<Box<dyn AsyncReadWrite>>;

#[cfg(feature = "rprx")]
#[derive(Debug, Default, Copy, Clone)]
pub struct FlatWsEnd {
    forwarded: Option<u64>,
    rejected_terminator: bool,
}

#[cfg(feature = "rprx")]
impl WsCarrier for FlatVmessWire {
    type End = FlatWsEnd;
    const TRACK_PEER_END: bool = true;

    fn finish_upgrade(&mut self) {
        ws_close_wire::WsCloseWire::finish_upgrade(self);
    }

    fn completion(&self, clean: bool, forwarded: u64, rejected_terminator: bool) -> FlatWsEnd {
        FlatWsEnd {
            forwarded: (clean && self.eligible_close()).then_some(forwarded),
            rejected_terminator,
        }
    }

    fn shutdown_result(end: FlatWsEnd) -> io::Result<()> {
        if end.rejected_terminator {
            use tokio_tungstenite::tungstenite::error::ProtocolError;
            return Err(io::Error::other(WsError::Protocol(
                ProtocolError::SendAfterClosing,
            )));
        }
        Ok(())
    }

    fn forwarded(end: FlatWsEnd) -> Option<u64> {
        end.forwarded
    }
}

fn build_ws_request(
    node: &Node,
    early_data: &[u8],
) -> anyhow::Result<(
    tokio_tungstenite::tungstenite::http::Request<()>,
    Option<String>,
)> {
    use base64::Engine as _;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    let transport = node.transport().unwrap();
    let ws_path = transport.ws_path.as_deref().unwrap_or("/");
    let slash = if ws_path.starts_with('/') { "" } else { "/" };
    let host = bracket_ipv6_host(node.host(), false);
    let encoded_ed = (!early_data.is_empty())
        .then(|| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(early_data));
    let raw_path = match (&encoded_ed, &transport.ws_early_data_header) {
        (Some(encoded), None) => {
            let (path_only, query) = ws_path
                .split_once('?')
                .map_or((ws_path, None), |(p, q)| (p, Some(q)));
            match query {
                Some(q) => Cow::Owned(format!("{slash}{path_only}{encoded}?{q}")),
                None => Cow::Owned(format!("{slash}{path_only}{encoded}")),
            }
        }
        _ => Cow::Owned(format!("{slash}{ws_path}")),
    };

    // Build the request from the URI so tungstenite generates the full
    // handshake header set (Sec-WebSocket-Key, Upgrade, ...); a bare
    // `http::Request` passed to `client_async` is sent as-is and real
    // servers reject the missing key.
    let uri = format!("ws://{host}:{}{}", node.port, encode_uri_path(&raw_path));
    let mut request = uri
        .into_client_request()
        .map_err(|e| anyhow::anyhow!("WebSocket request build failed: {}", e))?;
    let ws_host = transport
        .ws_host
        .as_deref()
        .filter(|name| !name.is_empty())
        .map_or(host, |name| bracket_ipv6_host(name, false));
    request.headers_mut().insert(
        tokio_tungstenite::tungstenite::http::header::HOST,
        ws_host
            .parse()
            .map_err(|e| anyhow::anyhow!("invalid WebSocket host header: {}", e))?,
    );
    for (name, value) in &transport.ws_headers {
        request.headers_mut().insert(
            name.parse::<tokio_tungstenite::tungstenite::http::HeaderName>()
                .map_err(|e| anyhow::anyhow!("invalid WebSocket header name: {}", e))?,
            value
                .parse::<tokio_tungstenite::tungstenite::http::HeaderValue>()
                .map_err(|e| anyhow::anyhow!("invalid WebSocket header value: {}", e))?,
        );
    }
    let mut expected_subprotocol = None;
    if let (Some(encoded), Some(header_name)) = (encoded_ed, &transport.ws_early_data_header) {
        let header = header_name
            .parse::<tokio_tungstenite::tungstenite::http::HeaderName>()
            .map_err(|e| anyhow::anyhow!("invalid WebSocket early data header name: {}", e))?;
        let value = encoded
            .parse::<tokio_tungstenite::tungstenite::http::HeaderValue>()
            .map_err(|e| anyhow::anyhow!("invalid WebSocket early data header value: {}", e))?;
        if header_name.eq_ignore_ascii_case("sec-websocket-protocol") {
            expected_subprotocol = Some(encoded);
        }
        request.headers_mut().insert(header, value);
    }
    Ok((request, expected_subprotocol))
}

async fn finish_ws_upgrade<S: WsCarrier>(
    node: Node,
    stream: S,
    early_data: Vec<u8>,
    pipe: relay_upload::Writer,
    reader: relay_upload::Reader,
    retain_carrier_failure: bool,
    retainer: ErrorRetainer,
) -> io::Result<ObservedWs<S>> {
    let (request, expected_subprotocol) =
        build_ws_request(&node, &early_data).map_err(io::Error::other)?;
    let (mut ws_stream, response) = tokio_tungstenite::client_async(request, stream)
        .await
        .map_err(|error| {
            io::Error::other(anyhow::Error::new(error).context("WebSocket upgrade failed"))
        })?;
    if let Some(expected) = expected_subprotocol
        && let Some(actual) = response.headers().get("sec-websocket-protocol")
        && actual.as_bytes() != expected.as_bytes()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected WebSocket early data subprotocol",
        ));
    }
    ws_stream.get_mut().finish_upgrade();
    ObservedWs::bridge_with_pipe(ws_stream, pipe, reader, retain_carrier_failure, retainer)
        .map_err(io::Error::other)
}

/// Upgrade an already-connected (optionally TLS-wrapped) stream to
/// WebSocket, then bridge through a duplex so the caller gets a
/// plain `AsyncRead + AsyncWrite` handle.
pub async fn wrap_ws<S: WsCarrier>(
    node: &Node,
    stream: S,
    retain_carrier_failure: bool,
    retainer: ErrorRetainer,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    let transport = node.transport().unwrap();
    if transport.ws_max_early_data > 0 {
        return Ok(Box::new(EarlyDataWs::new(
            node.clone(),
            stream,
            transport.ws_max_early_data as usize,
            retain_carrier_failure,
            retainer,
        )));
    }
    let (request, _) = build_ws_request(node, &[])?;
    let (mut ws_stream, _response) = tokio_tungstenite::client_async(request, stream)
        .await
        .map_err(|error| anyhow::Error::new(error).context("WebSocket upgrade failed"))?;
    ws_stream.get_mut().finish_upgrade();

    Ok(Box::new(ObservedWs::bridge_with_retainer(
        ws_stream,
        retain_carrier_failure,
        retainer,
    )?))
}

type EarlyUpgradeFuture<S> =
    Pin<Box<dyn Future<Output = io::Result<ObservedWs<S>>> + Send + 'static>>;

#[allow(clippy::large_enum_variant)]
enum EarlyDataState<S: WsCarrier> {
    Idle {
        node: Node,
        stream: S,
        early_buf: Vec<u8>,
        retain_carrier_failure: bool,
        retainer: ErrorRetainer,
        pipe: relay_upload::Writer,
        reader: relay_upload::Reader,
    },
    Upgrading(EarlyUpgradeFuture<S>),
    Open(ObservedWs<S>),
    Failed(io::ErrorKind, String),
}

pub(super) struct EarlyDataWs<S: WsCarrier> {
    state: EarlyDataState<S>,
    max_early_data: usize,
    #[cfg(feature = "rprx")]
    pub(super) pipe_owner: std::sync::Weak<relay_upload::MarkerSlot>,
}

impl<S: WsCarrier> std::fmt::Debug for EarlyDataWs<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EarlyDataWs")
            .field("max_early_data", &self.max_early_data)
            .finish_non_exhaustive()
    }
}

impl<S: WsCarrier> EarlyDataWs<S> {
    fn new(
        node: Node,
        stream: S,
        max_early_data: usize,
        retain_carrier_failure: bool,
        retainer: ErrorRetainer,
    ) -> Self {
        let (pipe, reader) = relay_upload::pipe();
        #[cfg(feature = "rprx")]
        let pipe_owner = pipe.owner();
        Self {
            state: EarlyDataState::Idle {
                node,
                stream,
                early_buf: Vec::new(),
                retain_carrier_failure,
                retainer,
                pipe,
                reader,
            },
            max_early_data,
            #[cfg(feature = "rprx")]
            pipe_owner,
        }
    }

    fn start_upgrade(&mut self) {
        if !matches!(self.state, EarlyDataState::Idle { .. }) {
            return;
        }
        let EarlyDataState::Idle {
            node,
            stream,
            early_buf,
            retain_carrier_failure,
            retainer,
            pipe,
            reader,
        } = std::mem::replace(
            &mut self.state,
            EarlyDataState::Failed(io::ErrorKind::Other, "WebSocket upgrade interrupted".into()),
        )
        else {
            unreachable!();
        };
        self.state = EarlyDataState::Upgrading(Box::pin(finish_ws_upgrade(
            node,
            stream,
            early_buf,
            pipe,
            reader,
            retain_carrier_failure,
            retainer,
        )));
    }

    fn poll_open(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<&mut ObservedWs<S>>> {
        self.start_upgrade();
        if let EarlyDataState::Upgrading(future) = &mut self.state {
            let result = std::task::ready!(future.as_mut().poll(cx));
            self.state = match result {
                Ok(ws) => EarlyDataState::Open(ws),
                Err(error) => {
                    let kind = error.kind();
                    let msg = error.to_string();
                    self.state = EarlyDataState::Failed(kind, msg);
                    return Poll::Ready(Err(error));
                }
            };
        }
        match &mut self.state {
            EarlyDataState::Open(ws) => Poll::Ready(Ok(ws)),
            EarlyDataState::Failed(kind, msg) => {
                Poll::Ready(Err(io::Error::new(*kind, msg.clone())))
            }
            EarlyDataState::Idle { .. } | EarlyDataState::Upgrading(_) => unreachable!(),
        }
    }
}

impl<S: WsCarrier> tokio::io::AsyncRead for EarlyDataWs<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let ws = std::task::ready!(self.poll_open(cx))?;
        Pin::new(ws).poll_read(cx, buf)
    }
}

impl<S: WsCarrier> tokio::io::AsyncWrite for EarlyDataWs<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let max = self.max_early_data;
        if let EarlyDataState::Idle { early_buf, .. } = &mut self.state
            && early_buf.len() < max
        {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let take = buf.len().min(max - early_buf.len());
            early_buf.extend_from_slice(&buf[..take]);
            return Poll::Ready(Ok(take));
        }
        let ws = std::task::ready!(self.poll_open(cx))?;
        Pin::new(ws).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let max = self.max_early_data;
        if let EarlyDataState::Idle { early_buf, .. } = &mut self.state
            && early_buf.len() < max
        {
            let Some(first) = bufs.iter().find(|slice| !slice.is_empty()) else {
                return Poll::Ready(Ok(0));
            };
            let take = first.len().min(max - early_buf.len());
            early_buf.extend_from_slice(&first[..take]);
            return Poll::Ready(Ok(take));
        }
        let ws = std::task::ready!(self.poll_open(cx))?;
        Pin::new(ws).poll_write_vectored(cx, bufs)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let ws = std::task::ready!(self.poll_open(cx))?;
        Pin::new(ws).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let ws = std::task::ready!(self.poll_open(cx))?;
        Pin::new(ws).poll_shutdown(cx)
    }
}
