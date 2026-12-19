//! Shared stream-transport helpers for V2Ray-family proxy handlers.
//!
//! Trojan, VMess and VLESS all wrap their connections in the same order:
//!
//! ```text
//! TCP -> (TLS/REALITY) -> (WebSocket | HTTP | HTTPUpgrade | gRPC | XHTTP) -> protocol header
//! ```

use std::borrow::Cow;
use std::io;

use honk_adapter::{AsyncReadWrite, TunnelDialOptions, TunnelUnsupported};
use honk_config::node::Node;
use percent_encoding::{AsciiSet, CONTROLS, PercentEncode, utf8_percent_encode};
use tokio::net::TcpStream;

use crate::transport_quality::tcp::ObservedTcp;
use crate::v2ray_transport::grpc::wrap_grpc_with_retainer;

pub mod grpc;
pub mod h2_io;
mod http_transport;
pub mod relay_upload;
mod ws;
#[cfg(feature = "rprx")]
mod ws_close_wire;
mod ws_relay;
pub mod xhttp;

pub use http_transport::{wrap_http, wrap_httpupgrade};
#[cfg(feature = "rprx")]
pub use ws::FlatWsEnd;
pub use ws::{WsCarrier, wrap_ws};
#[cfg(feature = "rprx")]
pub use ws_relay::WsPeerEnd;
pub use ws_relay::{ObservedWs, RelayTask, UploadEnd};

/// Callbacks supplied by the host proxy layer to retain typed I/O error
/// provenance (e.g. `NodeFailure`, `TargetFailure`, `IntermediateTargetFailure`)
/// across TLS, gRPC, and WebSocket relay boundaries.
#[derive(Clone, Copy)]
pub struct ErrorRetainer {
    /// Recover an owned copy of a shareable typed cause from a borrowed `io::Error`.
    pub retain_borrowed: fn(&io::Error) -> Option<io::Error>,
    /// Whether an owned `io::Error` already carries node or target provenance
    /// that should be preserved directly in a WebSocket relay failure.
    pub keep_owned: fn(&io::Error) -> bool,
}

impl ErrorRetainer {
    pub const NONE: Self = Self {
        retain_borrowed: |_| None,
        keep_owned: |_| false,
    };
}

pub struct TransportPreparation(Option<xhttp::XhttpPreparation>);

impl TransportPreparation {
    pub fn none() -> Self {
        Self(None)
    }

    pub fn from_xhttp(preparation: xhttp::XhttpPreparation) -> Self {
        Self(Some(preparation))
    }

    pub fn commit(self) -> anyhow::Result<()> {
        self.0.map_or(Ok(()), xhttp::XhttpPreparation::commit)
    }
}

pub async fn wrap_after_tls(
    node: &Node,
    stream: Box<dyn AsyncReadWrite>,
    retainer: ErrorRetainer,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    wrap_after_tls_with_alpn(node, stream, None, retainer).await
}

pub async fn wrap_after_tls_with_alpn(
    node: &Node,
    stream: Box<dyn AsyncReadWrite>,
    alpn: Option<&[u8]>,
    retainer: ErrorRetainer,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    match node.transport().unwrap().transport.as_str() {
        "" | "tcp" | "quic" => Ok(stream), // raw TCP/TLS or QUIC stream already established
        #[cfg(feature = "rprx")]
        "ws" if node.protocol() == honk_config::types::NodeProtocol::VMess => {
            wrap_ws(
                node,
                ws_close_wire::WsCloseWire::new(stream),
                false,
                retainer,
            )
            .await
        }
        "ws" => wrap_ws(node, stream, false, retainer).await,
        "http" => wrap_http(node, stream, alpn).await,
        "httpupgrade" => wrap_httpupgrade(node, stream).await,
        "grpc" => wrap_grpc_with_retainer(node, stream, retainer.retain_borrowed).await,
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
pub async fn maybe_tls_wrap(
    node: &Node,
    tcp: Option<TcpStream>,
    connect_timeout: std::time::Duration,
    retainer: ErrorRetainer,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    maybe_tls_wrap_with_alpn(node, tcp, connect_timeout, retainer)
        .await
        .map(|(stream, _)| stream)
}

pub async fn maybe_tls_wrap_with_alpn(
    node: &Node,
    tcp: Option<TcpStream>,
    connect_timeout: std::time::Duration,
    retainer: ErrorRetainer,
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
    match maybe_tls_wrap_fast(node, tcp, connect_timeout, retainer).await? {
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
pub enum MaybeTls {
    Tls(crate::tls::TlsStream<ObservedTcp>),
    Plain(Box<ObservedTcp>),
}

/// Non-Vision concrete TCP/TLS stream that uses [`crate::tls::FastTlsStream`]
/// for standard TLS connections while keeping REALITY on BoringSSL.
pub enum MaybeFastTls {
    Fast(crate::tls::FastTlsStream<ObservedTcp>),
    Tls(crate::tls::TlsStream<ObservedTcp>),
    Plain(Box<ObservedTcp>),
}

pub async fn maybe_tls_wrap_fast(
    node: &Node,
    tcp: Option<TcpStream>,
    connect_timeout: std::time::Duration,
    retainer: ErrorRetainer,
) -> anyhow::Result<(MaybeFastTls, Option<Vec<u8>>)> {
    let tls = node.tls().unwrap();
    if !tls.enabled || crate::reality::parse_reality_config(node)?.is_some() || node.is_xhttp() {
        return match maybe_tls_wrap_concrete(node, tcp, connect_timeout, retainer).await? {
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
        .connect_fast_with_error_retainer(&server_name, tcp, retainer.retain_borrowed)
        .await?;
    fast.get_mut().activate();
    crate::flow_observation::milestone(crate::flow_observation::Milestone::TransportReady);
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
    let (resolved, selection) = crate::flow_observation::observe_resolution(resolution).await;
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

    crate::flow_observation::milestone(crate::flow_observation::Milestone::TransportReady);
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
            if let Some(observer) = crate::flow_observation::current() {
                observer.publish(crate::flow_observation::FlowEvent::TransportAttached {
                    server_addr: tcp.peer_addr().ok(),
                    resolution_location: crate::flow_observation::ResolutionLocation::Unknown,
                });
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
    retainer: ErrorRetainer,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    wrap_carrier_security_with_alpn(
        node,
        carrier,
        tls,
        reality_key_shares,
        connect_timeout,
        allow_ech_discovery,
        retainer,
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
    retainer: ErrorRetainer,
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
            retainer.retain_borrowed,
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
            return Err(TunnelUnsupported("tls ech discovery").into());
        }
        let tls_stream = connector
            .connect_with_error_retainer(&server_name, carrier, retainer.retain_borrowed)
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

pub async fn maybe_tls_wrap_concrete(
    node: &Node,
    tcp: Option<TcpStream>,
    connect_timeout: std::time::Duration,
    retainer: ErrorRetainer,
) -> anyhow::Result<MaybeTls> {
    let tls = node.tls().unwrap();
    validate_stream_options(node)?;
    let cold = tcp.is_none();
    let initial_tcp = async {
        match tcp {
            Some(tcp) => {
                if let Some(observer) = crate::flow_observation::current() {
                    observer.publish(crate::flow_observation::FlowEvent::TransportAttached {
                        server_addr: tcp.peer_addr().ok(),
                        resolution_location: crate::flow_observation::ResolutionLocation::Unknown,
                    });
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
                retainer.retain_borrowed,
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
                            retainer.retain_borrowed,
                        )
                        .await
                    };
                    crate::admission::admit_replacement_dial(replacement, cold).await?
                }
                Err(error) => return Err(error),
            };
            // Xray REALITY omits server ALPN; XHTTP selects H2 after authentication.
            tls_stream.get_mut().activate();
            crate::flow_observation::milestone(crate::flow_observation::Milestone::TransportReady);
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
            .connect_with_error_retainer(&server_name, tcp, retainer.retain_borrowed)
            .await?;
        if node.is_xhttp() {
            validate_xhttp_alpn(node, tls_stream.ssl().selected_alpn_protocol())?;
        }
        tls_stream.get_mut().activate();
        crate::flow_observation::milestone(crate::flow_observation::Milestone::TransportReady);
        return Ok(MaybeTls::Tls(tls_stream));
    }
    tcp.activate();
    crate::flow_observation::milestone(crate::flow_observation::Milestone::TransportReady);
    Ok(MaybeTls::Plain(Box::new(tcp)))
}

/// Apply TLS or REALITY and `node.transport` over `carrier`, a stream already
/// connected to this node's server through earlier hops. Nothing here
/// connects, resolves or retries: a REALITY mask certificate stays the
/// returned error for the caller to redial with `reality_key_shares` disabled.
pub async fn wrap_tunnel(
    node: &Node,
    carrier: Box<dyn AsyncReadWrite>,
    options: TunnelDialOptions,
    retainer: ErrorRetainer,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    // XHTTP needs a node-owned pool of physical H2 carriers; QUIC is datagram-based.
    if node.is_xhttp() {
        return Err(TunnelUnsupported("xhttp").into());
    }
    if node
        .transport()
        .is_some_and(|transport| transport.transport == "quic")
    {
        return Err(TunnelUnsupported("quic").into());
    }
    let (Some(tls), Some(transport)) = (node.tls(), node.transport()) else {
        return Err(TunnelUnsupported(node.protocol().as_str()).into());
    };
    validate_stream_options(node)?;
    let stream = wrap_carrier_security(
        node,
        carrier,
        tls,
        options.reality_key_shares,
        options.connect_timeout,
        false,
        retainer,
    )
    .await?;
    if transport.transport == "ws" {
        return wrap_ws(node, stream, true, retainer).await;
    }
    wrap_after_tls(node, stream, retainer).await
}

pub(crate) fn bracket_ipv6_host(host: &str, canonical: bool) -> Cow<'_, str> {
    match host.parse::<std::net::Ipv6Addr>() {
        // gRPC has always formatted the parsed address; WS and XHTTP keep its spelling.
        Ok(ip) if canonical => format!("[{ip}]").into(),
        Ok(_) => format!("[{host}]").into(),
        Err(_) => host.into(),
    }
}

pub fn encode_uri_path(path: &str) -> PercentEncode<'_> {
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

#[cfg(test)]
#[allow(clippy::clone_on_ref_ptr, clippy::redundant_clone)]
mod tls_wrap_tests {
    use std::io::Read;
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;

    use boring::pkey::PKey;
    use boring::ssl::{SslAcceptor, SslMethod};
    use boring::x509::X509;
    use honk_config::node::{Node, OutboundConfig};

    use super::{ErrorRetainer, MaybeTls, maybe_tls_wrap_concrete};

    fn test_node() -> Node {
        let mut node = Node {
            name: "t".into(),
            outbound: OutboundConfig::Trojan(Default::default()),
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
                let result = maybe_tls_wrap_concrete(
                    &node,
                    Some(tcp),
                    Duration::from_secs(1),
                    ErrorRetainer::NONE,
                )
                .await;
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
                let stream = maybe_tls_wrap_concrete(
                    &node,
                    Some(tcp),
                    Duration::from_secs(3),
                    ErrorRetainer::NONE,
                )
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
