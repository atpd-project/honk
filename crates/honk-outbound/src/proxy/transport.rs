//! Shared stream-transport helpers for proxy handlers.
//!
//! Trojan, VMess and VLESS all wrap their connections in the same order:
//!
//! ```text
//! TCP -> (TLS/REALITY) -> (WebSocket | gRPC | XHTTP) -> protocol header
//! ```
//!
//! This module provides the reusable pieces so each handler only implements
//! its own protocol handshake:
//!
//! - [`wrap_transport`]: cold or supplied TCP/TLS wrapping, including one-shot XHTTP,
//! - [`wrap_transport_runtime`]: XHTTP physical reuse owned by the node generation,
//! - [`maybe_tls_wrap`]: just the TCP/TLS step, preserving the same setup budget.
//! - [`wrap_tunnel`]: TLS and transport over a stream tunneled through earlier hops.
//! - [`grpc`]: gRPC gun framing over a connection-owned HTTP/2 client.
//! - [`xhttp`]: raw XHTTP bodies over bounded node-owned HTTP/2 carriers.

use std::borrow::Cow;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};

use bytes::{Buf, Bytes};
use futures_util::{SinkExt, StreamExt};
use honk_config::node::Node;
use percent_encoding::{AsciiSet, CONTROLS, PercentEncode, utf8_percent_encode};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};

use crate::proxy::transport::grpc::wrap_grpc;

use super::AsyncReadWrite;
use crate::transport_quality::tcp::ObservedTcp;

pub(crate) struct TransportPreparation(Option<xhttp::XhttpPreparation>);

impl TransportPreparation {
    pub(crate) fn none() -> Self {
        Self(None)
    }

    pub(crate) fn commit(self) -> anyhow::Result<()> {
        self.0.map_or(Ok(()), xhttp::XhttpPreparation::commit)
    }
}

pub(crate) async fn write_request<W: tokio::io::AsyncWrite + Unpin + ?Sized>(
    stream: &mut W,
    request: &[u8],
) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;
    let write = async {
        stream.write_all(request).await?;
        stream.flush().await
    };
    crate::runtime::flow_observation::request_write(std::pin::pin!(write)).await
}

/// Connect if needed, then apply TLS and `node.transport` wrapping.
pub(crate) async fn wrap_transport(
    node: &Node,
    tcp: Option<TcpStream>,
    connect_timeout: std::time::Duration,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    if node.is_xhttp() {
        let owner = crate::runtime::NodeRuntime::try_ephemeral_guarded(node)?;
        let runtime = owner.runtime();
        let stream = wrap_transport_runtime(&runtime, tcp, connect_timeout).await?;
        return Ok(Box::new(crate::proxy::RuntimeOwnedIo {
            inner: stream,
            _owner: owner,
        }));
    }
    let (stream, alpn) = maybe_tls_wrap_with_alpn(node, tcp, connect_timeout).await?;
    wrap_after_tls_with_alpn(node, stream, alpn.as_deref()).await
}

/// Reuse the node-owned physical H2 pool, not a pool of logical protocol streams.
pub(crate) async fn wrap_transport_runtime(
    runtime: &std::sync::Arc<crate::runtime::NodeRuntime>,
    tcp: Option<TcpStream>,
    connect_timeout: std::time::Duration,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    let (stream, preparation) = prepare_transport_runtime(runtime, tcp, connect_timeout).await?;
    preparation.commit()?;
    Ok(stream)
}

pub(super) async fn prepare_transport(
    node: &Node,
    runtime: Option<&Arc<crate::runtime::NodeRuntime>>,
    tcp: Option<TcpStream>,
    timeout: std::time::Duration,
) -> anyhow::Result<(Box<dyn AsyncReadWrite>, TransportPreparation)> {
    match runtime {
        Some(runtime) => prepare_transport_runtime(runtime, tcp, timeout).await,
        None => Ok((
            wrap_transport(node, tcp, timeout).await?,
            TransportPreparation::none(),
        )),
    }
}

/// Caller-owned preparation: unpublished XHTTP carriers roll back unless the
/// selected UDP candidate commits them through its existing preparation fence.
pub(crate) async fn prepare_transport_runtime(
    runtime: &std::sync::Arc<crate::runtime::NodeRuntime>,
    tcp: Option<TcpStream>,
    connect_timeout: std::time::Duration,
) -> anyhow::Result<(Box<dyn AsyncReadWrite>, TransportPreparation)> {
    if let Some(xhttp) = &runtime.xhttp {
        let (stream, preparation) = xhttp.prepare(runtime, tcp, connect_timeout).await?;
        return Ok((stream, TransportPreparation(Some(preparation))));
    }
    let (stream, alpn) = maybe_tls_wrap_with_alpn(&runtime.node, tcp, connect_timeout).await?;
    Ok((
        wrap_after_tls_with_alpn(&runtime.node, stream, alpn.as_deref()).await?,
        TransportPreparation::none(),
    ))
}

pub(crate) async fn wrap_after_tls(
    node: &Node,
    stream: Box<dyn AsyncReadWrite>,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    wrap_after_tls_with_alpn(node, stream, None).await
}

pub(crate) async fn wrap_after_tls_with_alpn(
    node: &Node,
    stream: Box<dyn AsyncReadWrite>,
    alpn: Option<&[u8]>,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    match node.transport().unwrap().transport.as_str() {
        "" | "tcp" | "quic" => Ok(stream), // raw TCP/TLS or QUIC stream already established
        #[cfg(feature = "rprx")]
        "ws" if node.protocol() == honk_config::types::NodeProtocol::VMess => {
            wrap_ws(node, ws_close_wire::WsCloseWire::new(stream), false).await
        }
        "ws" => wrap_ws(node, stream, false).await,
        "http" => wrap_http(node, stream, alpn).await,
        "httpupgrade" => wrap_httpupgrade(node, stream).await,
        "grpc" => wrap_grpc(node, stream).await,
        // Unknown transport must not silently degrade to raw TCP — a
        // mistyped transport means a different protocol than intended.
        other => anyhow::bail!(
            "node '{}': unsupported transport '{}' (expected tcp/ws/http/httpupgrade/grpc; xhttp requires its runtime)",
            node.name,
            other
        ),
    }
}

/// Connect if needed and apply TLS or authenticated REALITY. `None` identifies
/// a cold dial whose admission may be reused after dropping its failed socket;
/// a supplied socket always needs fresh admission for a replacement.
pub(crate) async fn maybe_tls_wrap(
    node: &Node,
    tcp: Option<TcpStream>,
    connect_timeout: std::time::Duration,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    maybe_tls_wrap_with_alpn(node, tcp, connect_timeout)
        .await
        .map(|(stream, _)| stream)
}

pub(crate) async fn maybe_tls_wrap_with_alpn(
    node: &Node,
    tcp: Option<TcpStream>,
    connect_timeout: std::time::Duration,
) -> anyhow::Result<(Box<dyn AsyncReadWrite>, Option<Vec<u8>>)> {
    if node
        .transport()
        .is_some_and(|transport| transport.transport == "quic")
    {
        anyhow::ensure!(
            tcp.is_none(),
            "node '{}': QUIC transport cannot reuse a supplied TCP stream",
            node.name
        );
        return Ok((connect_quic_stream(node, connect_timeout).await?, None));
    }
    match maybe_tls_wrap_fast(node, tcp, connect_timeout).await? {
        (MaybeFastTls::Fast(stream), alpn) => Ok((Box::new(stream), alpn)),
        (MaybeFastTls::Tls(stream), alpn) => {
            Ok((Box::new(crate::tls::TlsBatchStream::new(stream)), alpn))
        }
        (MaybeFastTls::Plain(stream), _) => Ok((stream, None)),
    }
}

/// [`maybe_tls_wrap`] without erasing the concrete stream type: the XTLS
/// Vision direct-copy switch must reach the raw TCP socket under the TLS
/// stream once the server abandons the outer TLS session.
pub(crate) enum MaybeTls {
    Tls(crate::tls::TlsStream<ObservedTcp>),
    Plain(Box<ObservedTcp>),
}

/// Non-Vision concrete TCP/TLS stream that uses [`crate::tls::FastTlsStream`]
/// for standard TLS connections while keeping REALITY on BoringSSL.
pub(crate) enum MaybeFastTls {
    Fast(crate::tls::FastTlsStream<ObservedTcp>),
    Tls(crate::tls::TlsStream<ObservedTcp>),
    Plain(Box<ObservedTcp>),
}

pub(crate) async fn maybe_tls_wrap_fast(
    node: &Node,
    tcp: Option<TcpStream>,
    connect_timeout: std::time::Duration,
) -> anyhow::Result<(MaybeFastTls, Option<Vec<u8>>)> {
    let tls = node.tls().unwrap();
    if !tls.enabled || crate::reality::parse_reality_config(node)?.is_some() || node.is_xhttp() {
        return match maybe_tls_wrap_concrete(node, tcp, connect_timeout).await? {
            MaybeTls::Tls(stream) => {
                let alpn = stream.ssl().selected_alpn_protocol().map(<[u8]>::to_vec);
                Ok((MaybeFastTls::Tls(stream), alpn))
            }
            MaybeTls::Plain(stream) => Ok((MaybeFastTls::Plain(stream), None)),
        };
    }
    validate_stream_options(node)?;
    let tcp = connect_observed_tcp(node, tcp, connect_timeout).await?;
    let connector = crate::tls::build_connector(node)?;
    let server_name = node.tls_server_name();
    let (mut fast, alpn) = connector
        .connect_fast_with_error_retainer(&server_name, tcp, crate::proxy::retain_typed_io_error)
        .await?;
    fast.get_mut().activate();
    crate::runtime::flow_observation::milestone(
        crate::runtime::flow_observation::Milestone::TransportReady,
    );
    Ok((MaybeFastTls::Fast(fast), alpn))
}

/// Run the protocol validator when the node sets a TLS ALPN or WebSocket
/// headers, for both the physical and the tunneled TLS path.
fn validate_stream_options(node: &Node) -> anyhow::Result<()> {
    if node
        .tls()
        .is_some_and(|tls| !tls.alpn.is_empty() || !tls.key_exchange_groups.is_empty())
        || node.transport().is_some_and(|transport| {
            !transport.ws_headers.is_empty()
                || transport.ws_max_early_data > 0
                || transport.ws_early_data_header.is_some()
        })
    {
        node.validate_protocol()?;
    }
    Ok(())
}

fn validate_xhttp_alpn(node: &Node, selected: Option<&[u8]>) -> anyhow::Result<()> {
    if !node.is_xhttp() {
        return Ok(());
    }
    let alpn = &node.tls().unwrap().alpn;
    if alpn.is_empty() || alpn.iter().all(|a| a == "h2") {
        anyhow::ensure!(selected == Some(b"h2"), "XHTTP requires negotiated h2 ALPN");
    } else if alpn.iter().all(|a| a == "http/1.1") {
        anyhow::ensure!(
            matches!(selected, Some(b"http/1.1") | None),
            "XHTTP requires negotiated http/1.1 ALPN"
        );
    } else {
        anyhow::ensure!(
            matches!(selected, Some(b"h2" | b"http/1.1") | None),
            "XHTTP requires negotiated h2 or http/1.1 ALPN"
        );
    }
    Ok(())
}

async fn connect_quic_stream(
    node: &Node,
    connect_timeout: std::time::Duration,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    let tls = node.tls().unwrap();
    node.validate_protocol()?;
    let alpn_refs: Vec<&[u8]> = tls.alpn.iter().map(String::as_bytes).collect();
    let client_cfg = crate::quic::client_config(node, &alpn_refs, Default::default()).await?;
    let server_name = node.tls_server_name();
    let resolution = crate::bootstrap::resolve(node.host());
    let (resolved, selection) =
        crate::runtime::flow_observation::observe_resolution(resolution).await;
    let addrs: Vec<std::net::SocketAddr> = resolved
        .map_err(|e| anyhow::anyhow!("resolve {}:{}: {e}", node.host(), node.port))?
        .into_iter()
        .map(|ip| std::net::SocketAddr::new(ip, node.port))
        .collect();
    anyhow::ensure!(
        !addrs.is_empty(),
        "resolve {}:{}: no addresses",
        node.host(),
        node.port
    );

    let (conn, endpoint) = crate::address_race::race_resolved_addrs(&addrs, |server_addr| {
        let dial_config = client_cfg.clone();
        let server_name = server_name.clone();
        let selection = selection.as_ref();
        async move {
            let dialer = crate::dialer::OutboundDialer::from_node(node, connect_timeout);
            let endpoint = dialer.quic_endpoint(server_addr.is_ipv6(), 1252)?;
            if let Some(selection) = selection {
                selection.selected_ip(server_addr.ip());
            }
            let connecting = endpoint.connect_with(dial_config, server_addr, &server_name)?;
            let conn = tokio::time::timeout(connect_timeout, connecting)
                .await
                .map_err(|_| anyhow::anyhow!("QUIC connect to {server_addr} timed out"))??;
            Ok::<_, anyhow::Error>((conn, endpoint))
        }
    })
    .await
    .ok_or_else(|| anyhow::anyhow!("resolve {}:{}: no addresses", node.host(), node.port))??;

    crate::runtime::flow_observation::milestone(
        crate::runtime::flow_observation::Milestone::TransportReady,
    );
    let (send, recv) = tokio::time::timeout(connect_timeout, conn.open_bi())
        .await
        .map_err(|_| anyhow::anyhow!("QUIC open_bi timed out"))??;
    let close_conn = conn.clone();
    let close_ep = endpoint;
    Ok(Box::new(
        crate::quic::QuicBiStream::new(send, recv).with_on_drop(move || {
            close_conn.close(quinn::VarInt::from_u32(0), b"stream closed");
            close_ep.close(quinn::VarInt::from_u32(0), b"endpoint closed");
        }),
    ))
}

async fn connect_observed_tcp(
    node: &Node,
    tcp: Option<TcpStream>,
    connect_timeout: std::time::Duration,
) -> anyhow::Result<ObservedTcp> {
    let tcp = match tcp {
        Some(tcp) => {
            if let Some(observer) = crate::runtime::flow_observation::current() {
                observer.publish(
                    crate::runtime::flow_observation::FlowEvent::TransportAttached {
                        server_addr: tcp.peer_addr().ok(),
                        resolution_location:
                            crate::runtime::flow_observation::ResolutionLocation::Unknown,
                    },
                );
            }
            tcp
        }
        None => {
            let addr = format!("{}:{}", node.host(), node.port);
            crate::dialer::OutboundDialer::from_node(node, connect_timeout)
                .connect_proxy_tcp(&addr)
                .await?
        }
    };
    Ok(ObservedTcp::new(tcp))
}

async fn wrap_carrier_security(
    node: &Node,
    carrier: Box<dyn AsyncReadWrite>,
    tls: &honk_config::node::TlsOptions,
    reality_key_shares: bool,
    connect_timeout: std::time::Duration,
    allow_ech_discovery: bool,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    wrap_carrier_security_with_alpn(
        node,
        carrier,
        tls,
        reality_key_shares,
        connect_timeout,
        allow_ech_discovery,
    )
    .await
    .map(|(stream, _)| stream)
}

async fn wrap_carrier_security_with_alpn(
    node: &Node,
    carrier: Box<dyn AsyncReadWrite>,
    tls: &honk_config::node::TlsOptions,
    reality_key_shares: bool,
    connect_timeout: std::time::Duration,
    allow_ech_discovery: bool,
) -> anyhow::Result<(Box<dyn AsyncReadWrite>, Option<Vec<u8>>)> {
    if let Some(reality) = crate::reality::parse_reality_config(node)? {
        let alpn = if node.is_xhttp() {
            match tls.alpn.first().map(String::as_str) {
                Some("http/1.1") => Some(b"\x08http/1.1".as_slice()),
                _ => Some(b"\x02h2".as_slice()),
            }
        } else {
            None
        };
        let handshake = crate::reality::reality_connect_with_key_shares_and_retainer(
            carrier,
            &reality,
            crate::tls::chrome_mode(),
            reality_key_shares,
            alpn,
            crate::proxy::retain_typed_io_error,
        );
        let tls_stream = tokio::time::timeout(connect_timeout * 3, handshake)
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "REALITY setup timeout")
            })??;
        return Ok((Box::new(crate::tls::BatchRead::new(tls_stream)), None));
    }
    if tls.enabled {
        let connector = crate::tls::build_connector(node)?;
        let server_name = node.tls_server_name();
        if !allow_ech_discovery && connector.discovers_ech(&server_name) {
            return Err(crate::proxy::TunnelUnsupported("tls ech discovery").into());
        }
        let tls_stream = connector
            .connect_with_error_retainer(&server_name, carrier, crate::proxy::retain_typed_io_error)
            .await?;
        let alpn = tls_stream
            .ssl()
            .selected_alpn_protocol()
            .map(<[u8]>::to_vec);
        validate_xhttp_alpn(node, alpn.as_deref())?;
        return Ok((Box::new(crate::tls::BatchRead::new(tls_stream)), alpn));
    }
    Ok((carrier, None))
}

pub(crate) async fn maybe_tls_wrap_concrete(
    node: &Node,
    tcp: Option<TcpStream>,
    connect_timeout: std::time::Duration,
) -> anyhow::Result<MaybeTls> {
    let tls = node.tls().unwrap();
    validate_stream_options(node)?;
    let cold = tcp.is_none();
    let initial_tcp = async {
        match tcp {
            Some(tcp) => {
                if let Some(observer) = crate::runtime::flow_observation::current() {
                    observer.publish(
                        crate::runtime::flow_observation::FlowEvent::TransportAttached {
                            server_addr: tcp.peer_addr().ok(),
                            resolution_location:
                                crate::runtime::flow_observation::ResolutionLocation::Unknown,
                        },
                    );
                }
                Ok(tcp)
            }
            None => {
                let addr = format!("{}:{}", node.host(), node.port);
                crate::dialer::OutboundDialer::from_node(node, connect_timeout)
                    .connect_proxy_tcp(&addr)
                    .await
            }
        }
    };
    if let Some(reality) = crate::reality::parse_reality_config(node)? {
        let deadline = tokio::time::Instant::now() + connect_timeout * 3;
        let alpn = if node.is_xhttp() {
            match node.tls().unwrap().alpn.first().map(String::as_str) {
                Some("http/1.1") => Some(b"\x08http/1.1".as_slice()),
                _ => Some(b"\x02h2".as_slice()),
            }
        } else {
            None
        };
        let setup = async {
            let tcp = initial_tcp.await?;
            let peer = tcp.peer_addr()?;
            let tcp = ObservedTcp::new(tcp);
            let chrome = crate::tls::chrome_mode();
            let mut tls_stream = match crate::reality::reality_connect_with_key_shares_and_retainer(
                tcp,
                &reality,
                chrome,
                true,
                alpn,
                crate::proxy::retain_typed_io_error,
            )
            .await
            {
                Ok(stream) => stream,
                Err(error) if error.is::<crate::reality::RealityMaskCertificate>() => {
                    // The failed handshake has dropped its SSL/TCP before admission
                    // transfers. Supplied sockets cannot spend another dial's credit.
                    let replacement = async {
                        let remaining =
                            deadline.saturating_duration_since(tokio::time::Instant::now());
                        if remaining.is_zero() {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "REALITY setup timeout",
                            )
                            .into());
                        }
                        let tcp = crate::dialer::OutboundDialer::from_node(
                            node,
                            connect_timeout.min(remaining),
                        )
                        .connect_proxy_addr(peer)
                        .await?;
                        let tcp = ObservedTcp::new(tcp);
                        crate::reality::reality_connect_with_key_shares_and_retainer(
                            tcp,
                            &reality,
                            chrome,
                            false,
                            alpn,
                            crate::proxy::retain_typed_io_error,
                        )
                        .await
                    };
                    crate::runtime::admit_replacement_dial(replacement, cold).await?
                }
                Err(error) => return Err(error),
            };
            // Xray REALITY omits server ALPN; XHTTP selects H2 after authentication.
            tls_stream.get_mut().activate();
            crate::runtime::flow_observation::milestone(
                crate::runtime::flow_observation::Milestone::TransportReady,
            );
            Ok(MaybeTls::Tls(tls_stream))
        };
        return tokio::time::timeout_at(deadline, setup)
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "REALITY setup timeout")
            })?;
    }
    let mut tcp = ObservedTcp::new(initial_tcp.await?);
    if tls.enabled {
        tcp.enable_read_ahead();
        let connector = crate::tls::build_connector(node)?;
        let server_name = node.tls_server_name();
        let mut tls_stream = connector
            .connect_with_error_retainer(&server_name, tcp, crate::proxy::retain_typed_io_error)
            .await?;
        if node.is_xhttp() {
            validate_xhttp_alpn(node, tls_stream.ssl().selected_alpn_protocol())?;
        }
        tls_stream.get_mut().activate();
        crate::runtime::flow_observation::milestone(
            crate::runtime::flow_observation::Milestone::TransportReady,
        );
        return Ok(MaybeTls::Tls(tls_stream));
    }
    tcp.activate();
    crate::runtime::flow_observation::milestone(
        crate::runtime::flow_observation::Milestone::TransportReady,
    );
    Ok(MaybeTls::Plain(Box::new(tcp)))
}

/// Apply TLS or REALITY and `node.transport` over `carrier`, a stream already
/// connected to this node's server through earlier hops. Nothing here
/// connects, resolves or retries: a REALITY mask certificate stays the
/// returned error for the caller to redial with `reality_key_shares` disabled.
pub(crate) async fn wrap_tunnel(
    node: &Node,
    carrier: Box<dyn AsyncReadWrite>,
    options: crate::proxy::TunnelDialOptions,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    // XHTTP needs a node-owned pool of physical H2 carriers; QUIC is datagram-based.
    if node.is_xhttp() {
        return Err(crate::proxy::TunnelUnsupported("xhttp").into());
    }
    if node
        .transport()
        .is_some_and(|transport| transport.transport == "quic")
    {
        return Err(crate::proxy::TunnelUnsupported("quic").into());
    }
    let (Some(tls), Some(transport)) = (node.tls(), node.transport()) else {
        return Err(crate::proxy::TunnelUnsupported(node.protocol().as_str()).into());
    };
    validate_stream_options(node)?;
    let stream = wrap_carrier_security(
        node,
        carrier,
        tls,
        options.reality_key_shares,
        options.connect_timeout,
        false,
    )
    .await?;
    if transport.transport == "ws" {
        return wrap_ws(node, stream, true).await;
    }
    wrap_after_tls(node, stream).await
}

fn bracket_ipv6_host(host: &str, canonical: bool) -> Cow<'_, str> {
    match host.parse::<std::net::Ipv6Addr>() {
        // gRPC has always formatted the parsed address; WS and XHTTP keep its spelling.
        Ok(ip) if canonical => format!("[{ip}]").into(),
        Ok(_) => format!("[{host}]").into(),
        Err(_) => host.into(),
    }
}

fn encode_uri_path(path: &str) -> PercentEncode<'_> {
    // Paths may already contain escapes and query delimiters; preserve both.
    const ENCODE_SET: &AsciiSet = &CONTROLS
        .add(b' ')
        .add(b'"')
        .add(b'<')
        .add(b'>')
        .add(b'`')
        .add(b'{')
        .add(b'}')
        .add(b'|')
        .add(b'\\')
        .add(b'^');
    utf8_percent_encode(path, ENCODE_SET)
}

// Only the physical VMess upgrade instantiates the wire witness. Other WS
// bridges carry a unit completion and drive their original socket directly.
trait WsCarrier:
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
type FlatVmessWire = ws_close_wire::WsCloseWire<Box<dyn AsyncReadWrite>>;

#[cfg(feature = "rprx")]
#[derive(Debug, Default, Copy, Clone)]
struct FlatWsEnd {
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
    ObservedWs::bridge_with_pipe(ws_stream, pipe, reader, retain_carrier_failure)
        .map_err(io::Error::other)
}

/// Upgrade an already-connected (optionally TLS-wrapped) stream to
/// WebSocket, then bridge through a duplex so the caller gets a
/// plain `AsyncRead + AsyncWrite` handle.
async fn wrap_ws<S: WsCarrier>(
    node: &Node,
    stream: S,
    retain_carrier_failure: bool,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    let transport = node.transport().unwrap();
    if transport.ws_max_early_data > 0 {
        return Ok(Box::new(EarlyDataWs::new(
            node.clone(),
            stream,
            transport.ws_max_early_data as usize,
            retain_carrier_failure,
        )));
    }
    let (request, _) = build_ws_request(node, &[])?;
    let (mut ws_stream, _response) = tokio_tungstenite::client_async(request, stream)
        .await
        .map_err(|error| anyhow::Error::new(error).context("WebSocket upgrade failed"))?;
    ws_stream.get_mut().finish_upgrade();

    Ok(Box::new(ObservedWs::bridge(
        ws_stream,
        retain_carrier_failure,
    )?))
}

#[derive(Debug)]
pub(crate) struct PrependStream<S> {
    pub(crate) head: Bytes,
    pub(crate) inner: S,
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for PrependStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.head.is_empty() {
            let take = self.head.len().min(buf.remaining());
            buf.put_slice(&self.head[..take]);
            self.head.advance(take);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for PrependStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub(crate) struct Http1Head {
    pub(crate) status_line: String,
    pub(crate) status_code: u16,
    pub(crate) header_lines: Vec<String>,
    pub(crate) trailing: Bytes,
}

/// Read an HTTP/1.x status line and headers capped at 16 KiB, returning any trailing bytes.
pub(crate) async fn read_http1_head(
    stream: &mut Box<dyn AsyncReadWrite>,
    label: &str,
) -> anyhow::Result<Http1Head> {
    use tokio::io::AsyncReadExt;

    const MAX_HTTP1_HEAD: usize = 16 * 1024;
    let mut head = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        let n = stream.read(&mut chunk).await?;
        anyhow::ensure!(n > 0, "{label} peer closed before response headers");
        head.extend_from_slice(&chunk[..n]);
        if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            let header_end = pos + 4;
            anyhow::ensure!(
                header_end <= MAX_HTTP1_HEAD,
                "{label} response header exceeds 16 KiB limit"
            );
            break header_end;
        }
        anyhow::ensure!(
            head.len() < MAX_HTTP1_HEAD,
            "{label} response header exceeds 16 KiB limit"
        );
    };

    let head_str = std::str::from_utf8(&head[..header_end])
        .map_err(|_| anyhow::anyhow!("{label} response header is not valid UTF-8"))?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().unwrap_or("").to_owned();
    let mut status_parts = status_line.split_whitespace();
    let version = status_parts.next().unwrap_or("");
    let code_str = status_parts.next().unwrap_or("");
    anyhow::ensure!(
        matches!(version, "HTTP/1.1" | "HTTP/1.0"),
        "{label} unexpected HTTP version"
    );
    let status_code: u16 = code_str
        .parse()
        .map_err(|_| anyhow::anyhow!("{label} invalid HTTP status code"))?;
    let header_lines = lines
        .take_while(|line| !line.is_empty())
        .map(str::to_owned)
        .collect();
    let trailing = Bytes::copy_from_slice(&head[header_end..]);
    Ok(Http1Head {
        status_line,
        status_code,
        header_lines,
        trailing,
    })
}

/// Upgrade an already-connected stream via V2Ray/sing-box HTTPUpgrade (`101`),
/// then pass the raw TCP/TLS byte stream directly to the inner protocol.
async fn wrap_httpupgrade(
    node: &Node,
    mut stream: Box<dyn AsyncReadWrite>,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    use tokio::io::AsyncWriteExt;

    let transport = node.transport().unwrap();
    let ws_path = transport.ws_path.as_deref().unwrap_or("/");
    let slash = if ws_path.starts_with('/') { "" } else { "/" };
    let target = format!("{slash}{ws_path}");
    let encoded_target = encode_uri_path(&target);
    let host = bracket_ipv6_host(node.host(), false);
    let ws_host = transport
        .ws_host
        .as_deref()
        .filter(|name| !name.is_empty())
        .map_or(host, |name| bracket_ipv6_host(name, false));

    let mut req = format!(
        "GET {encoded_target} HTTP/1.1\r\nHost: {ws_host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
    );
    for (name, value) in &transport.ws_headers {
        anyhow::ensure!(
            !name.contains(['\r', '\n']) && !value.contains(['\r', '\n']),
            "HTTPUpgrade header contains CR/LF"
        );
        req.push_str(name);
        req.push_str(": ");
        req.push_str(value);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let head = read_http1_head(&mut stream, "HTTPUpgrade").await?;
    anyhow::ensure!(
        head.status_code == 101,
        "HTTPUpgrade unexpected status: {}",
        head.status_line
    );
    let mut has_conn_upgrade = false;
    let mut has_upgrade_ws = false;
    for line in &head.header_lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("connection") {
            has_conn_upgrade |= value
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"));
        } else if name.eq_ignore_ascii_case("upgrade") {
            has_upgrade_ws |= value
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("websocket"));
        }
    }
    anyhow::ensure!(
        has_conn_upgrade && has_upgrade_ws,
        "HTTPUpgrade response missing Upgrade: websocket / Connection: Upgrade"
    );

    Ok(Box::new(PrependStream {
        head: head.trailing,
        inner: stream,
    }))
}

/// Upgrade an already-connected TCP/TLS stream via V2Ray HTTP/1.1 or HTTP/2 stream transport.
async fn wrap_http(
    node: &Node,
    mut stream: Box<dyn AsyncReadWrite>,
    alpn: Option<&[u8]>,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    use tokio::io::AsyncWriteExt;

    let transport = node.transport().unwrap();
    let method = transport.http_method.as_deref().unwrap_or("PUT");
    let raw_path = transport.ws_path.as_deref().unwrap_or("/");
    let slash = if raw_path.starts_with('/') { "" } else { "/" };
    let target = format!("{slash}{raw_path}");
    let encoded_target = encode_uri_path(&target).to_string();
    let default_host = bracket_ipv6_host(node.host(), false);
    let authority = transport
        .ws_host
        .as_deref()
        .filter(|name| !name.is_empty())
        .map_or(default_host, |name| bracket_ipv6_host(name, false));

    let tls_enabled = node.tls().is_some_and(|t| t.enabled);
    let use_h2 = alpn == Some(b"h2")
        || (alpn.is_none()
            && node
                .tls()
                .is_some_and(|t| t.enabled && t.alpn.iter().any(|a| a == "h2")));

    if use_h2 {
        let (tracked, flush_state) = super::http::H2FlushTrackIo::new(stream);
        let (mut client, connection) = h2::client::handshake(tracked).await?;
        let flush_driver = Arc::clone(&flush_state);
        let driver = crate::runtime::spawn_owned(async move {
            let _guard = super::http::H2FlushDriverGuard(flush_driver);
            let _ = connection.await;
        })
        .ok_or_else(|| anyhow::anyhow!("HTTP transport H2 driver task owner is closed"))?;
        let mut abort_guard = super::http::AbortOnDrop(Some(driver));
        futures_util::future::poll_fn(|cx| client.poll_ready(cx)).await?;

        let scheme = if tls_enabled { "https" } else { "http" };
        let uri = format!("{scheme}://{authority}{encoded_target}");
        let mut builder = http::Request::builder()
            .method(method)
            .version(http::Version::HTTP_2)
            .uri(uri.as_str());
        for (name, value) in &transport.ws_headers {
            builder = builder.header(name.as_str(), value.as_str());
        }
        let req = builder.body(()).map_err(anyhow::Error::from)?;
        let (resp_fut, send) = client.send_request(req, false)?;
        let resp = resp_fut.await?;
        anyhow::ensure!(
            resp.status().is_success(),
            "HTTP/2 transport rejected with status {}",
            resp.status().as_u16()
        );
        return Ok(Box::new(super::http::H2ConnectStream::new(
            send,
            resp.into_body(),
            Some(flush_state),
            abort_guard.0.take(),
        )));
    }

    let mut req = format!("{method} {encoded_target} HTTP/1.1\r\nHost: {authority}\r\n");
    for (name, value) in &transport.ws_headers {
        anyhow::ensure!(
            !name.contains(['\r', '\n']) && !value.contains(['\r', '\n']),
            "HTTP transport header contains CR/LF"
        );
        req.push_str(name);
        req.push_str(": ");
        req.push_str(value);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let head = read_http1_head(&mut stream, "HTTP transport").await?;
    anyhow::ensure!(
        (200..300).contains(&head.status_code),
        "HTTP transport rejected with status {}",
        head.status_code
    );
    Ok(Box::new(PrependStream {
        head: head.trailing,
        inner: stream,
    }))
}

#[derive(Clone)]
struct RelayWork(Arc<parking_lot::Mutex<Option<futures_util::future::BoxFuture<'static, ()>>>>);

impl RelayWork {
    fn poll(&self, cx: &mut Context<'_>) -> Poll<()> {
        match &mut *self.0.lock() {
            Some(relay) => relay.as_mut().poll(cx),
            None => Poll::Ready(()),
        }
    }
}

impl Drop for RelayWork {
    fn drop(&mut self) {
        // Either owner can retire first. Finish destruction under the same lock
        // so the other cannot return while a nested bridge still owns its writer.
        *self.0.lock() = None;
    }
}

pub(super) struct RelayTask {
    _work: RelayWork,
    task: tokio::task::AbortHandle,
}

impl std::fmt::Debug for RelayTask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(&self.task, f)
    }
}

impl RelayTask {
    pub(super) fn spawn(relay: impl Future<Output = ()> + Send + 'static) -> anyhow::Result<Self> {
        let work = RelayWork(Arc::new(parking_lot::Mutex::new(Some(Box::pin(relay)))));
        let worker = work.clone();
        let task = crate::runtime::spawn_owned(std::future::poll_fn(move |cx| worker.poll(cx)))
            .ok_or(crate::proxy::PacketRejection::Cancelled)?;
        Ok(Self { _work: work, task })
    }
}

impl Drop for RelayTask {
    fn drop(&mut self) {
        // A queued Tokio abort cannot prevent a nested transport resuming first.
        // Dispose of the lower carrier and any pending send between polls.
        self.task.abort();
    }
}

#[derive(Debug)]
pub(super) enum UploadEnd<T = ()> {
    Waiting(tokio::sync::oneshot::Receiver<io::Result<T>>),
    Finished(Result<T, Arc<io::Error>>),
}

impl<T: Copy> UploadEnd<T> {
    pub(super) fn channel() -> (tokio::sync::oneshot::Sender<io::Result<T>>, Self) {
        let (tx, rx) = tokio::sync::oneshot::channel();
        (tx, Self::Waiting(rx))
    }

    pub(super) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<T>> {
        if let Self::Waiting(rx) = self {
            let result = std::task::ready!(Pin::new(rx).poll(cx))
                .unwrap_or_else(|_| Err(io::ErrorKind::BrokenPipe.into()));
            *self = Self::Finished(result.map_err(Arc::new));
        }
        match self {
            Self::Finished(Err(error)) => Poll::Ready(Err(match error.raw_os_error() {
                Some(code) => io::Error::from_raw_os_error(code),
                None => io::Error::new(error.kind(), error.clone()),
            })),
            Self::Finished(Ok(end)) => Poll::Ready(Ok(*end)),
            Self::Waiting(_) => unreachable!(),
        }
    }
}

type WsRelayResult = Arc<OnceLock<WsRelayFailure>>;

#[derive(Debug)]
struct WsRelayFailure {
    kind: io::ErrorKind,
    cause: crate::SharedError,
    buffered: parking_lot::Mutex<Bytes>,
}

impl WsRelayFailure {
    fn io_error(&self) -> io::Error {
        io::Error::new(self.kind, self.cause.clone())
    }
}

#[cfg(feature = "rprx")]
#[derive(Debug)]
pub(super) struct WsPeerEnd(std::sync::Weak<relay_upload::MarkerSlot>);

#[cfg(feature = "rprx")]
#[derive(Debug, thiserror::Error)]
#[error("WebSocket peer closed with {unforwarded} accepted bytes unsent")]
struct WsOmission {
    owner: WsPeerEnd,
    unforwarded: u64,
}

#[cfg(feature = "rprx")]
impl WsPeerEnd {
    pub(super) fn for_stream(stream: &dyn AsyncReadWrite) -> Option<Self> {
        if let Some(ws) = stream.as_any().downcast_ref::<ObservedWs<FlatVmessWire>>() {
            return Some(Self(ws.pipe.owner()));
        }
        let early = stream
            .as_any()
            .downcast_ref::<EarlyDataWs<FlatVmessWire>>()?;
        Some(Self(early.pipe_owner.clone()))
    }

    pub(super) fn omitted(&self, error: &io::Error, accepted_terminator_bytes: usize) -> bool {
        // Only this immediate socket can issue the error. Walking the source
        // chain could use a buffered descendant's completion as our own.
        error
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<WsOmission>())
            .is_some_and(|end| {
                self.0.ptr_eq(&end.owner.0)
                    && usize::try_from(end.unforwarded) == Ok(accepted_terminator_bytes)
            })
    }
}

#[derive(Debug)]
struct ObservedWs<S: WsCarrier> {
    _relay: RelayTask,
    inner: tokio::io::DuplexStream,
    pipe: relay_upload::Writer,
    failure: Option<WsRelayResult>,
    finished: UploadEnd<S::End>,
}

impl<S: WsCarrier> ObservedWs<S> {
    fn bridge(
        ws: tokio_tungstenite::WebSocketStream<S>,
        retain_carrier_failure: bool,
    ) -> anyhow::Result<Self> {
        let (pipe, reader) = relay_upload::pipe();
        Self::bridge_with_pipe(ws, pipe, reader, retain_carrier_failure)
    }

    fn bridge_with_pipe(
        ws: tokio_tungstenite::WebSocketStream<S>,
        pipe: relay_upload::Writer,
        reader: relay_upload::Reader,
        retain_carrier_failure: bool,
    ) -> anyhow::Result<Self> {
        let (inner, server) = tokio::io::duplex(65536);
        let failure = retain_carrier_failure.then(Arc::default);
        let relay = ws_bridge_relay(ws, server, reader, failure.clone());
        let (done, finished) = UploadEnd::channel();
        let task = RelayTask::spawn(async move {
            let _ = done.send(relay.await);
        })?;
        Ok(Self {
            inner,
            pipe,
            failure,
            _relay: task,
            finished,
        })
    }

    fn relay_failure(&self) -> Option<&WsRelayFailure> {
        self.failure.as_ref()?.get()
    }

    fn poll_upload_error<T>(
        &mut self,
        cx: &mut Context<'_>,
        error: io::Error,
    ) -> Poll<io::Result<T>> {
        let end = std::task::ready!(self.finished.poll(cx))?;
        #[cfg(feature = "rprx")]
        if S::TRACK_PEER_END
            && relay_upload::is_terminator()
            && let Some(unforwarded) = S::forwarded(end).and_then(|n| self.pipe.unforwarded(n))
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                WsOmission {
                    owner: WsPeerEnd(self.pipe.owner()),
                    unforwarded,
                },
            )));
        }
        S::shutdown_result(end)?;
        Poll::Ready(Err(error))
    }

    fn poll_pipe_write(
        &mut self,
        cx: &mut Context<'_>,
        write: impl FnOnce(
            Pin<&mut tokio::io::DuplexStream>,
            &mut Context<'_>,
        ) -> Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        let inner = &mut self.inner;
        match self.pipe.poll_write(cx, |cx| write(Pin::new(inner), cx)) {
            Poll::Ready(Err(error)) => {
                if let Some(failure) = self.relay_failure() {
                    return Poll::Ready(Err(failure.io_error()));
                }
                if S::TRACK_PEER_END && relay_upload::is_terminator() {
                    return self.poll_upload_error(cx, error);
                }
                Poll::Ready(Err(error))
            }
            result => result,
        }
    }
}

impl<S: WsCarrier> tokio::io::AsyncRead for ObservedWs<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.failure.is_none() || buf.remaining() == 0 {
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(())))
            && buf.filled().len() == before
            && let Some(failure) = self.relay_failure()
        {
            let mut buffered = failure.buffered.lock();
            if buffered.is_empty() {
                return Poll::Ready(Err(failure.io_error()));
            }
            let len = buffered.len().min(buf.remaining());
            buf.put_slice(&buffered[..len]);
            if len == buffered.len() {
                *buffered = Bytes::new();
            } else {
                buffered.advance(len);
            }
        }
        result
    }
}

impl<S: WsCarrier> tokio::io::AsyncWrite for ObservedWs<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut()
            .poll_pipe_write(cx, |inner, cx| inner.poll_write(cx, buf))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.get_mut()
            .poll_pipe_write(cx, |inner, cx| inner.poll_write_vectored(cx, bufs))
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(failure) = self.relay_failure() {
            return Poll::Ready(Err(failure.io_error()));
        }
        if let Err(error) = std::task::ready!(self.pipe.poll_flush(cx)) {
            return self.poll_upload_error(cx, error);
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(Pin::new(&mut self.inner).poll_shutdown(cx))?;
        Poll::Ready(std::task::ready!(self.finished.poll(cx)).and_then(S::shutdown_result))
    }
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
        pipe: relay_upload::Writer,
        reader: relay_upload::Reader,
    },
    Upgrading(EarlyUpgradeFuture<S>),
    Open(ObservedWs<S>),
    Failed(io::ErrorKind, String),
}

struct EarlyDataWs<S: WsCarrier> {
    state: EarlyDataState<S>,
    max_early_data: usize,
    #[cfg(feature = "rprx")]
    pipe_owner: std::sync::Weak<relay_upload::MarkerSlot>,
}

impl<S: WsCarrier> std::fmt::Debug for EarlyDataWs<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EarlyDataWs")
            .field("max_early_data", &self.max_early_data)
            .finish_non_exhaustive()
    }
}

impl<S: WsCarrier> EarlyDataWs<S> {
    fn new(node: Node, stream: S, max_early_data: usize, retain_carrier_failure: bool) -> Self {
        let (pipe, reader) = relay_upload::pipe();
        #[cfg(feature = "rprx")]
        let pipe_owner = pipe.owner();
        Self {
            state: EarlyDataState::Idle {
                node,
                stream,
                early_buf: Vec::new(),
                retain_carrier_failure,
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

/// Background task that bridges a WebSocket stream to a duplex half.
/// Reads binary/text messages from the WebSocket and writes them to
/// the duplex; reads from the duplex and sends as binary WebSocket
/// messages.
async fn ws_bridge_relay<S: WsCarrier>(
    ws: tokio_tungstenite::WebSocketStream<S>,
    server: tokio::io::DuplexStream,
    pipe: relay_upload::Reader,
    failure: Option<WsRelayResult>,
) -> io::Result<S::End> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_tungstenite::tungstenite::error::ProtocolError;

    let (mut ws_sink, mut ws_stream) = ws.split();
    let (mut server_read, mut server_write) = tokio::io::split(server);

    // Keep the unforwarded part of a decoded frame if the upload fails while
    // the download is waiting for space in the duplex.
    let mut buffered = Bytes::new();
    // Shared by two futures in the same Send task, and touched only on close.
    let normal_close = AtomicBool::new(false);
    let download = async {
        loop {
            buffered = match ws_stream.next().await {
                Some(Ok(Message::Binary(data))) => data,
                Some(Ok(Message::Text(data))) => data.into(),
                Some(Ok(Message::Close(frame))) => {
                    if S::TRACK_PEER_END {
                        use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
                        normal_close.store(
                            frame.is_none_or(|frame| frame.code == CloseCode::Normal),
                            Ordering::Relaxed,
                        );
                    }
                    // The peer has finished sending. A flow-controlled Close
                    // reply must not hide EOF from the copy drain supervisor.
                    server_write.shutdown().await?;
                    continue;
                }
                Some(Ok(_)) => continue,
                Some(Err(error)) => {
                    tracing::debug!(%error, "ws bridge recv error");
                    return Err(error);
                }
                // A closed download also interrupts a still-unflushed upload.
                None => return Err(WsError::ConnectionClosed),
            };
            while !buffered.is_empty() {
                let n = server_write.write(&buffered).await?;
                if n == 0 {
                    return Err(io::Error::from(io::ErrorKind::WriteZero).into());
                }
                buffered.advance(n);
            }
            buffered = Bytes::new();
        }
    };

    let mut relayed = 0u64;
    let mut certain = true;
    let mut rejected_terminator = false;
    let result = async {
        let mut download = std::pin::pin!(download);
        let mut buf = vec![0u8; 65536];
        loop {
            let n = tokio::select! {
                result = download.as_mut() => return result,
                n = server_read.read(&mut buf) => n?,
            };
            if n == 0 {
                certain = false;
                return tokio::select! {
                    result = download.as_mut() => result,
                    result = ws_sink.close() => result,
                };
            }
            let through = relayed + n as u64;
            let send = async {
                // Start the frame before a Pong or Close can flush its remainder
                // from a read poll. Both halves then drive the same request.
                tokio::select! {
                    biased;
                    result = ws_sink.send(Message::Binary(buf[..n].to_vec().into())) => {
                        // This direct codec error precedes queuing the Binary. An I/O
                        // error with the same nested source never establishes that.
                        rejected_terminator = S::TRACK_PEER_END
                            && matches!(result, Err(WsError::Protocol(ProtocolError::SendAfterClosing)))
                            && normal_close.load(Ordering::Relaxed)
                            && relay_upload::is_terminator();
                        result
                    },
                    result = download.as_mut() => result,
                }
            };
            if let Err(error) = pipe.forward(through, |_| send).await {
                // The reader can flush part of an interrupted send. Only a
                // direct prequeue rejection leaves its wire extent known.
                certain = rejected_terminator;
                return Err(error);
            }
            relayed = through;
        }
    }
    .await;
    let result = async {
        let peer_closing = match result {
            Ok(()) => false,
            Err(WsError::ConnectionClosed) => true,
            Err(WsError::Protocol(ProtocolError::SendAfterClosing)) if rejected_terminator => true,
            Err(error) => return Err(error),
        };
        let mut ws = ws_sink
            .reunite(ws_stream)
            .expect("both halves of the same websocket");
        if peer_closing {
            // The reciprocal Close can still be buffered when the reader sees FIN.
            ws.flush().await?;
        }
        ws.get_mut().shutdown().await.map_err(WsError::Io)?;
        // A peer can wait for our TCP FIN before sending its own. Its Close
        // already ruled out any further messages, but a reset must still fail.
        if rejected_terminator && ws.next().await.transpose()?.is_some() {
            return Err(WsError::Protocol(ProtocolError::ReceivedAfterClosing));
        }
        Ok(ws.get_ref().completion(
            S::TRACK_PEER_END && peer_closing && certain && normal_close.load(Ordering::Relaxed),
            relayed,
            rejected_terminator,
        ))
    }
    .await;
    let error = match result {
        Ok(end) => return Ok(end),
        Err(WsError::Io(error)) => error,
        Err(error) => return Err(io::Error::other(error)),
    };
    #[cfg(feature = "rprx")]
    let error = if S::TRACK_PEER_END {
        ws_close_wire::restore_reset(error)
    } else {
        error
    };
    if let Some(failure) = failure {
        let error = if super::error::io_node_failure(&error) || super::io_target_failure(&error) {
            // We own the error and can keep provenance outside a shared cause too.
            error
        } else if let Some(error) = super::retain_typed_io_error(&error) {
            error
        } else {
            return Err(error);
        };
        // Publish before the duplex halves drop and wake a waiter with EOF or BrokenPipe.
        let failure = failure.get_or_init(|| WsRelayFailure {
            kind: error.kind(),
            cause: crate::SharedError::new(error.into()),
            buffered: parking_lot::Mutex::new(buffered),
        });
        return Err(failure.io_error());
    }
    Err(error)
}

mod grpc;
mod h2_io;
pub(super) mod relay_upload;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tunnel_tests;
#[cfg(feature = "rprx")]
mod ws_close_wire;
pub(crate) mod xhttp;

#[cfg(test)]
mod tls_wrap_tests {
    use std::io::Read;
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;

    use boring::pkey::PKey;
    use boring::ssl::{SslAcceptor, SslMethod};
    use boring::x509::X509;
    use honk_config::node::Node;
    use honk_config::types::NodeProtocol;

    use super::{MaybeTls, maybe_tls_wrap_concrete};

    fn test_node() -> Node {
        let mut node = Node {
            name: "t".into(),
            protocol: NodeProtocol::Trojan,
            host: "127.0.0.1".into(),
            port: 443,
            ..Default::default()
        };
        node.tls_mut().unwrap().skip_cert_verify = true;
        node
    }

    fn server_cert() -> (String, String) {
        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    fn spawn_server(cert_pem: &str, key_pem: &str) -> (u16, thread::JoinHandle<Vec<u8>>) {
        let mut acceptor = SslAcceptor::mozilla_intermediate(SslMethod::tls()).unwrap();
        acceptor
            .set_certificate(&X509::from_pem(cert_pem.as_bytes()).unwrap())
            .unwrap();
        acceptor
            .set_private_key(&PKey::private_key_from_pem(key_pem.as_bytes()).unwrap())
            .unwrap();
        let acceptor = acceptor.build();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut tls = acceptor.accept(stream).unwrap();
            let mut buf = Vec::new();
            let _ = tls.read_to_end(&mut buf);
            buf
        });
        (port, handle)
    }

    fn spawn_sni_server(
        cert_pem: &str,
        key_pem: &str,
    ) -> (u16, thread::JoinHandle<Option<String>>) {
        let mut acceptor = SslAcceptor::mozilla_intermediate(SslMethod::tls()).unwrap();
        acceptor
            .set_certificate(&X509::from_pem(cert_pem.as_bytes()).unwrap())
            .unwrap();
        acceptor
            .set_private_key(&PKey::private_key_from_pem(key_pem.as_bytes()).unwrap())
            .unwrap();
        let acceptor = acceptor.build();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let tls = acceptor.accept(stream).ok()?;
            tls.ssl()
                .servername(boring::ssl::NameType::HOST_NAME)
                .map(str::to_owned)
        });
        (port, handle)
    }

    #[tokio::test]
    async fn xhttp_tls_rejects_missing_h2_but_raw_tls_preserves_no_alpn() {
        tokio::time::timeout(Duration::from_secs(5), async {
            for xhttp in [false, true] {
                let (cert, key) = server_cert();
                let (port, server) = spawn_server(&cert, &key);
                let mut node = test_node();
                let tls = node.tls_mut().unwrap();
                tls.enabled = true;
                tls.sni = Some("localhost".into());
                if xhttp {
                    tls.alpn = vec!["h2".into()];
                    let transport = node.transport_mut().unwrap();
                    transport.transport = "xhttp".into();
                    transport.xhttp = Some(Default::default());
                }
                let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
                    .await
                    .unwrap();
                let result =
                    maybe_tls_wrap_concrete(&node, Some(tcp), Duration::from_secs(1)).await;
                if xhttp {
                    let Err(error) = result else {
                        panic!("XHTTP accepted TLS without negotiated h2");
                    };
                    assert!(
                        error
                            .to_string()
                            .contains("XHTTP requires negotiated h2 ALPN")
                    );
                } else {
                    let MaybeTls::Tls(tls) = result.unwrap() else {
                        panic!("enabled TLS returned plaintext");
                    };
                    assert_eq!(tls.ssl().selected_alpn_protocol(), None);
                    drop(tls);
                }
                assert!(server.join().unwrap().is_empty());
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn ws_tls_dial_offers_the_host_header_as_sni() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (cert, key) = server_cert();
            for (endpoint, ws_host, expected_sni) in [
                ("127.0.0.1", Some("cdn.example:8443"), Some("cdn.example")),
                ("edge.example", Some("2001:db8::1"), None),
                ("[2001:db8::1]", None, None),
                ("edge.example", Some("[::1]:8443"), None),
            ] {
                let (port, server) = spawn_sni_server(&cert, &key);
                let mut node = test_node();
                node.host = endpoint.into();
                node.port = port;
                node.tls_mut().unwrap().enabled = true;
                let transport = node.transport_mut().unwrap();
                transport.transport = "ws".into();
                transport.ws_host = ws_host.map(str::to_owned);
                let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
                    .await
                    .unwrap();
                let stream = maybe_tls_wrap_concrete(&node, Some(tcp), Duration::from_secs(3))
                    .await
                    .unwrap();
                assert_eq!(
                    server.join().unwrap().as_deref(),
                    expected_sni,
                    "{endpoint}, {ws_host:?}"
                );
                drop(stream);
            }
        })
        .await
        .unwrap();
    }
}
