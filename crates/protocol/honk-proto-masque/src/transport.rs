//! RFC 9484 CONNECT-IP transports: HTTP/3 (QUIC Datagram + Capsule fallback),
//! HTTP/2 Extended CONNECT (`:protocol = connect-ip`), and HTTP/1.1 Upgrade.

use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Context;
use bytes::{Bytes, BytesMut};
use honk_config::node::{MasqueConfig, Node, parse_wireguard_local_ip};
use http::header;
use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, watch};
use tracing::{debug, trace, warn};

use super::warp_tls::{WARP_DEFAULT_SNI, WarpTlsMaterial};
use super::wire::{
    AddressRange, AssignedAddress, Capsule, CapsuleDecoder, H3_FRAME_DATA, H3_SETTINGS_H3_DATAGRAM,
    MasqueVersion, basic_auth_header, decode_h3_datagram, encode_datagram_capsule_with_context_id,
    encode_h3_datagram, format_authority, inspect_ip_packet, read_varint_slice,
};
use honk_adapter::AsyncReadWrite;
use honk_transport::h3_wire::h3::{
    H3_FRAME_SETTINGS, H3_SETTINGS_ENABLE_CONNECT_PROTOCOL, H3_SETTINGS_QPACK_BLOCKED_STREAMS,
    H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY, H3_STREAM_CONTROL, H3_STREAM_QPACK_DECODER,
    H3_STREAM_QPACK_ENCODER, h3_headers_frame, qpack_encode_request_fields,
    read_h3_response_headers,
};
use honk_transport::h3_wire::varint::{
    MAX_FIELD_SECTION, read_varint_stream, skip_bytes, write_varint,
};
use honk_transport::tasks::AbortOnDrop;
use honk_transport::{PrependStream, read_http1_head};

/// Events pushed from an active MASQUE session into the netstack tunnel.
pub(super) enum SessionEvent {
    Packet(Vec<u8>),
    AssignedAddresses(Vec<AssignedAddress>),
    Routes(Vec<super::wire::AddressRange>),
}

/// Active transport handle returned once HTTP CONNECT-IP negotiation succeeds.
pub(super) struct MasqueTransport {
    pub outbound_tx: mpsc::Sender<Vec<u8>>,
    pub inbound_rx: mpsc::Receiver<SessionEvent>,
    pub negotiated_version: MasqueVersion,
    closed: Arc<AtomicBool>,
    on_close: Option<Box<dyn FnOnce() + Send>>,
    _driver: AbortOnDrop,
}

impl MasqueTransport {
    pub(super) fn close_now(&mut self) {
        self.closed.store(true, Ordering::Release);
        if let Some(cb) = self.on_close.take() {
            cb();
        }
        self._driver = AbortOnDrop(None);
    }
}

#[derive(Debug)]
struct ConnectFailure {
    auth_rejected: bool,
    err: anyhow::Error,
}

impl ConnectFailure {
    fn fatal_auth(err: anyhow::Error) -> Self {
        Self {
            auth_rejected: true,
            err,
        }
    }

    fn retriable(err: anyhow::Error) -> Self {
        Self {
            auth_rejected: false,
            err,
        }
    }
}

pub(super) async fn connect_masque(
    node: &Node,
    config: &MasqueConfig,
    connect_timeout: Duration,
) -> anyhow::Result<MasqueTransport> {
    let candidates = MasqueVersion::candidate_sequence(config);
    anyhow::ensure!(
        !candidates.is_empty(),
        "node '{}': no compatible MASQUE HTTP version matches current TLS/ALPN config",
        node.name
    );
    let warp_material = if config.warp {
        let priv_key = config
            .private_key
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("WARP MASQUE requires masque_private_key"))?;
        Some(WarpTlsMaterial::from_config(
            priv_key,
            config.peer_public_key.as_deref(),
        )?)
    } else {
        None
    };

    let mut last_err = None;
    for (idx, &version) in candidates.iter().enumerate() {
        let attempt = match version {
            MasqueVersion::H3 => {
                connect_h3(node, config, warp_material.as_ref(), connect_timeout).await
            }
            MasqueVersion::H2 => {
                connect_h2(node, config, warp_material.as_ref(), connect_timeout).await
            }
            MasqueVersion::H1 => connect_h1(node, config, connect_timeout).await,
        };
        match attempt {
            Ok(transport) => return Ok(transport),
            Err(failure) => {
                if failure.auth_rejected || idx + 1 == candidates.len() {
                    return Err(failure.err);
                }
                debug!(
                    node = %node.name,
                    ?version,
                    error = %failure.err,
                    "MASQUE transport attempt failed; falling back to next HTTP version"
                );
                last_err = Some(failure.err);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("all MASQUE transport attempts failed")))
}

fn validate_custom_headers(headers: &BTreeMap<String, String>) -> anyhow::Result<()> {
    for (name, value) in headers {
        anyhow::ensure!(
            header::HeaderName::from_bytes(name.as_bytes()).is_ok()
                && header::HeaderValue::from_str(value).is_ok()
                && !value.bytes().any(|b| b < 32 || b == 127),
            "invalid MASQUE custom header '{name}'"
        );
    }
    Ok(())
}

fn classify_http_status(status: u16, label: &str) -> ConnectFailure {
    let err = anyhow::anyhow!("{label} rejected with HTTP status {status}");
    if matches!(status, 401 | 407) {
        ConnectFailure::fatal_auth(err)
    } else {
        ConnectFailure::retriable(err)
    }
}

fn requested_address_capsule(config: &MasqueConfig) -> Option<Vec<u8>> {
    if !config.requests_static_addresses() {
        return None;
    }
    let items: Vec<AssignedAddress> = config
        .local_address
        .iter()
        .enumerate()
        .filter_map(|(i, raw)| {
            let ip = parse_wireguard_local_ip(raw)?;
            let prefix_len = raw
                .split_once('/')
                .and_then(|(_, p)| p.trim().parse::<u8>().ok())
                .unwrap_or(if ip.is_ipv4() { 32 } else { 128 });
            Some(AssignedAddress {
                request_id: (i as u64) + 1,
                ip,
                prefix_len,
            })
        })
        .collect();
    (!items.is_empty()).then(|| super::wire::encode_address_request(&items))
}

fn parse_cidr_range(raw: &str) -> Option<AddressRange> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let (ip_str, prefix_str) = raw.trim().split_once('/')?;
    let prefix: u32 = prefix_str.trim().parse().ok()?;
    match ip_str.trim().parse::<IpAddr>().ok()? {
        IpAddr::V4(v4) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                !0u32 << (32 - prefix)
            };
            let net = u32::from(v4) & mask;
            Some(AddressRange {
                start: IpAddr::V4(Ipv4Addr::from(net)),
                end: IpAddr::V4(Ipv4Addr::from(net | !mask)),
                ip_protocol: 0,
            })
        }
        IpAddr::V6(v6) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0
            } else {
                !0u128 << (128 - prefix)
            };
            let net = u128::from(v6) & mask;
            Some(AddressRange {
                start: IpAddr::V6(Ipv6Addr::from(net)),
                end: IpAddr::V6(Ipv6Addr::from(net | !mask)),
                ip_protocol: 0,
            })
        }
        _ => None,
    }
}

fn advertised_routes_capsule(config: &MasqueConfig) -> Option<Vec<u8>> {
    let ranges: Vec<AddressRange> = config
        .advertise_routes
        .iter()
        .filter_map(|raw| parse_cidr_range(raw))
        .collect();
    (!ranges.is_empty()).then(|| super::wire::encode_route_advertisement(&ranges))
}

// ---------------------------------------------------------------------------
// HTTP/3 (QUIC Datagram + H3 Capsule fallback)
// ---------------------------------------------------------------------------

fn h3_masque_preface() -> Vec<u8> {
    let mut payload = Vec::new();
    for (id, value) in [
        (H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY, 0),
        (H3_SETTINGS_QPACK_BLOCKED_STREAMS, 0),
        (H3_SETTINGS_ENABLE_CONNECT_PROTOCOL, 1),
        (H3_SETTINGS_H3_DATAGRAM, 1),
    ] {
        write_varint(&mut payload, id);
        write_varint(&mut payload, value);
    }
    let mut out = Vec::with_capacity(8 + payload.len());
    write_varint(&mut out, H3_STREAM_CONTROL);
    write_varint(&mut out, H3_FRAME_SETTINGS);
    write_varint(&mut out, payload.len() as u64);
    out.extend_from_slice(&payload);
    out
}

async fn resolve_remote_addrs(node: &Node) -> anyhow::Result<Vec<SocketAddr>> {
    let resolution = honk_transport::bootstrap::resolve(node.host());
    let (resolved, _) = honk_transport::flow_observation::observe_resolution(resolution).await;
    let addrs: Vec<SocketAddr> = resolved
        .map_err(|e| anyhow::anyhow!("resolve {}:{}: {e}", node.host(), node.port))?
        .into_iter()
        .map(|ip| SocketAddr::new(ip, node.port))
        .collect();
    anyhow::ensure!(
        !addrs.is_empty(),
        "resolve {}:{}: no addresses",
        node.host(),
        node.port
    );
    Ok(addrs)
}

fn effective_server_name(node: &Node, config: &MasqueConfig) -> String {
    if config.warp
        && node
            .tls()
            .and_then(|t| t.sni.as_deref())
            .is_none_or(|s| s.trim().is_empty())
    {
        WARP_DEFAULT_SNI.to_owned()
    } else {
        node.tls_server_name().into_owned()
    }
}

async fn connect_h3(
    node: &Node,
    config: &MasqueConfig,
    warp: Option<&WarpTlsMaterial>,
    connect_timeout: Duration,
) -> Result<MasqueTransport, ConnectFailure> {
    connect_h3_inner(node, config, warp, connect_timeout)
        .await
        .map_err(ConnectFailure::retriable)
        .and_then(|res| res)
}

async fn connect_h3_inner(
    node: &Node,
    config: &MasqueConfig,
    warp: Option<&WarpTlsMaterial>,
    connect_timeout: Duration,
) -> anyhow::Result<Result<MasqueTransport, ConnectFailure>> {
    validate_custom_headers(&config.headers)?;
    let (client_cert_pem, client_key_pem, pin_spki_sha256) = match warp {
        Some(mat) => {
            let (cert, key) = mat.current_client_cert_and_key()?;
            (Some(cert), Some(key), mat.pin_spki_sha256())
        }
        None => (None, None, None),
    };
    let opts = honk_transport::quic::QuicClientOptions {
        congestion: Some(honk_transport::quic::congestion_factory(
            config.congestion.as_deref(),
        )),
        keep_alive: Some(Duration::from_secs(15)),
        max_udp_payload_size: config.mtu.map(|m| m.saturating_add(80)),
        pin_spki_sha256,
        client_cert_pem,
        client_key_pem,
        ..Default::default()
    };
    let client_cfg = honk_transport::quic::client_config(node, &[b"h3"], opts).await?;
    let addrs = resolve_remote_addrs(node).await?;
    let server_name = effective_server_name(node, config);
    let endpoint_mtu = config.mtu.map(|m| m.saturating_add(80));

    let (conn, endpoint) =
        honk_transport::address_race::race_resolved_addrs(&addrs, |server_addr| {
            let dial_config = client_cfg.clone();
            let server_name = server_name.clone();
            let dialer = honk_transport::dialer::OutboundDialer::from_node(node, connect_timeout);
            async move {
                let endpoint =
                    dialer.quic_endpoint(server_addr.is_ipv6(), endpoint_mtu.unwrap_or(1252))?;
                let connecting = endpoint.connect_with(dial_config, server_addr, &server_name)?;
                let conn = tokio::time::timeout(connect_timeout, connecting)
                    .await
                    .map_err(|_| {
                        anyhow::anyhow!("MASQUE HTTP/3 connect to {server_addr} timed out")
                    })??;
                Ok::<_, anyhow::Error>((conn, endpoint))
            }
        })
        .await
        .ok_or_else(|| {
            anyhow::anyhow!(
                "MASQUE HTTP/3 resolve {}:{} returned no addresses",
                node.host(),
                node.port
            )
        })??;

    let setup_res = tokio::time::timeout(connect_timeout, async {
        let mut control = conn.open_uni().await.context("MASQUE H3 control stream")?;
        control.write_all(&h3_masque_preface()).await?;
        let mut qpack_enc = conn.open_uni().await.context("MASQUE H3 QPACK encoder")?;
        qpack_enc.write_all(&[H3_STREAM_QPACK_ENCODER as u8]).await?;
        let mut qpack_dec = conn.open_uni().await.context("MASQUE H3 QPACK decoder")?;
        qpack_dec.write_all(&[H3_STREAM_QPACK_DECODER as u8]).await?;

        let (server_h3_dgram_tx, server_h3_dgram_rx) = watch::channel(None);
        let uni_conn = conn.clone();
        const MAX_SERVER_UNI_TASKS: usize = 8;
        let uni_task = honk_transport::tasks::spawn_owned(async move {
            let mut uni_guards: Vec<AbortOnDrop> = Vec::new();
            loop {
                let Ok(mut uni) = uni_conn.accept_uni().await else {
                    break;
                };
                uni_guards.retain(|g| g.0.as_ref().is_some_and(|h| !h.is_finished()));
                if uni_guards.len() >= MAX_SERVER_UNI_TASKS {
                    continue;
                }
                let tx = server_h3_dgram_tx.clone();
                if let Some(handle) = honk_transport::tasks::spawn_owned(async move {
                    let Ok(stream_type) = read_varint_stream(&mut uni).await else {
                        return;
                    };
                    if stream_type != H3_STREAM_CONTROL {
                        return;
                    }
                    loop {
                        let Ok(frame_type) = read_varint_stream(&mut uni).await else {
                            break;
                        };
                        let Ok(len) = read_varint_stream(&mut uni).await else {
                            break;
                        };
                        if frame_type == H3_FRAME_SETTINGS && len <= MAX_FIELD_SECTION {
                            let mut payload = vec![0u8; len as usize];
                            if honk_transport::quic::recv_read_exact(&mut uni, &mut payload)
                                .await
                                .is_err()
                            {
                                break;
                            }
                            let mut cur = payload.as_slice();
                            let mut dgram_ok = false;
                            while let (Some((id, _)), Some((val, _))) =
                                (read_varint_slice(&mut cur), read_varint_slice(&mut cur))
                            {
                                if id == H3_SETTINGS_H3_DATAGRAM && val == 1 {
                                    dgram_ok = true;
                                }
                            }
                            let _ = tx.send(Some(dgram_ok));
                        } else if skip_bytes(&mut uni, len).await.is_err() {
                            break;
                        }
                    }
                }) {
                    uni_guards.push(AbortOnDrop(Some(handle)));
                }
            }
        });

        let (mut send, mut recv) = conn.open_bi().await.context("MASQUE H3 request stream")?;
        let quarter_stream_id = u64::from(send.id()) / 4;
        let auth_host = if config.warp {
            server_name.as_str()
        } else {
            node.host()
        };
        let authority = format_authority(auth_host, node.port, true);
        let path = config.effective_path();
        let auth_hdr = basic_auth_header(config.username.as_deref(), config.password.as_deref());

        let mut fields: Vec<(&str, &str)> = vec![
            (":method", "CONNECT"),
            (":protocol", "connect-ip"),
            (":scheme", "https"),
            (":authority", &authority),
            (":path", &path),
            ("capsule-protocol", "?1"),
        ];
        if config.warp {
            fields.push(("cf-connect-ip", "1"));
        }
        if let Some(auth) = auth_hdr.as_deref() {
            fields.push(("authorization", auth));
        }
        for (k, v) in &config.headers {
            fields.push((k.as_str(), v.as_str()));
        }
        let section = qpack_encode_request_fields(&fields);
        send.write_all(&h3_headers_frame(&section)).await?;

        let resp_headers = read_h3_response_headers(&mut recv)
            .await
            .context("MASQUE H3 read response headers")?;
        let status: u16 = resp_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(":status"))
            .and_then(|(_, v)| v.parse().ok())
            .unwrap_or(0);
        if status != 200 {
            return Ok::<_, anyhow::Error>(Err(classify_http_status(status, "MASQUE HTTP/3")));
        }
        for cap in [
            requested_address_capsule(config),
            advertised_routes_capsule(config),
        ]
        .into_iter()
        .flatten()
        {
            let mut frame = Vec::with_capacity(8 + cap.len());
            write_varint(&mut frame, H3_FRAME_DATA);
            write_varint(&mut frame, cap.len() as u64);
            frame.extend_from_slice(&cap);
            send.write_all(&frame).await?;
        }

        let include_ctx_id = config.includes_capsule_context_id();
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<Vec<u8>>(512);
        let (inbound_tx, inbound_rx) = mpsc::channel::<SessionEvent>(512);
        let closed = Arc::new(AtomicBool::new(false));

        let driver_closed = Arc::clone(&closed);
        let driver_conn = conn.clone();
        let close_conn = conn.clone();
        let close_ep = endpoint.clone();

        let driver_handle = honk_transport::tasks::spawn_owned(async move {
            let _preface = (control, qpack_enc, qpack_dec);
            let _uni_guard = AbortOnDrop(uni_task);
            let _ep = endpoint;

            let mut capsule_decoder = CapsuleDecoder::with_context_id(include_ctx_id);
            let mut h3_buf = BytesMut::new();

            loop {
                tokio::select! {
                    maybe_out = outbound_rx.recv() => {
                        let Some(pkt) = maybe_out else { break };
                        let can_dgram = *server_h3_dgram_rx.borrow() == Some(true)
                            && driver_conn.max_datagram_size().is_some();
                        if can_dgram {
                            let dgram = encode_h3_datagram(quarter_stream_id, &pkt);
                            if driver_conn
                                .max_datagram_size()
                                .is_some_and(|max| dgram.len() <= max)
                            {
                                if let Err(err) = driver_conn.send_datagram(Bytes::from(dgram)) {
                                    debug!("MASQUE H3 datagram send error: {err}");
                                    break;
                                }
                                continue;
                            }
                        }
                        let cap = encode_datagram_capsule_with_context_id(&pkt, include_ctx_id);
                        let mut frame = Vec::with_capacity(8 + cap.len());
                        write_varint(&mut frame, H3_FRAME_DATA);
                        write_varint(&mut frame, cap.len() as u64);
                        frame.extend_from_slice(&cap);
                        if let Err(err) = send.write_all(&frame).await {
                            debug!("MASQUE H3 capsule write error: {err}");
                            break;
                        }
                    }
                    dgram_res = driver_conn.read_datagram() => {
                        match dgram_res {
                            Ok(bytes) => {
                                if let Some((qsid, ctx, payload)) = decode_h3_datagram(&bytes)
                                    && qsid == quarter_stream_id
                                    && ctx == 0
                                    && inspect_ip_packet(payload).is_some()
                                {
                                    let _ = inbound_tx.try_send(SessionEvent::Packet(payload.to_vec()));
                                }
                            }
                            Err(err) => {
                                debug!("MASQUE H3 datagram read ended: {err}");
                                break;
                            }
                        }
                    }
                    chunk_res = recv.read_chunk(16_384, true) => {
                        match chunk_res {
                            Ok(Some(chunk)) => {
                                if h3_buf.len().saturating_add(chunk.bytes.len()) > (MAX_FIELD_SECTION as usize * 4) {
                                    warn!("MASQUE H3 frame buffer exceeded");
                                    break;
                                }
                                h3_buf.extend_from_slice(&chunk.bytes);
                                if process_h3_frames(&mut h3_buf, &mut capsule_decoder, &inbound_tx).is_err() {
                                    break;
                                }
                            }
                            Ok(None) => break,
                            Err(err) => {
                                debug!("MASQUE H3 stream read error: {err}");
                                break;
                            }
                        }
                    }
                }
            }
            driver_closed.store(true, Ordering::Release);
            driver_conn.close(quinn::VarInt::from_u32(0), b"masque closed");
        });

        Ok(Ok(MasqueTransport {
            outbound_tx,
            inbound_rx,
            negotiated_version: MasqueVersion::H3,
            closed,
            on_close: Some(Box::new(move || {
                close_conn.close(quinn::VarInt::from_u32(0), b"masque closed");
                close_ep.close(quinn::VarInt::from_u32(0), b"masque closed");
            })),
            _driver: AbortOnDrop(driver_handle),
        }))
    })
    .await
    .context("MASQUE HTTP/3 handshake timed out")??;

    Ok(setup_res)
}

fn process_h3_frames(
    h3_buf: &mut BytesMut,
    decoder: &mut CapsuleDecoder,
    inbound_tx: &mpsc::Sender<SessionEvent>,
) -> anyhow::Result<()> {
    use bytes::Buf;
    loop {
        let mut cursor: &[u8] = h3_buf;
        let Some((frame_type, _)) = read_varint_slice(&mut cursor) else {
            break;
        };
        let Some((len, _)) = read_varint_slice(&mut cursor) else {
            break;
        };
        let len_usize = usize::try_from(len).context("H3 frame len overflow")?;
        if len_usize > MAX_FIELD_SECTION as usize * 2 {
            anyhow::bail!("MASQUE H3 frame too large");
        }
        if cursor.len() < len_usize {
            break;
        }
        let header_len = h3_buf.len() - cursor.len();
        h3_buf.advance(header_len);
        let frame_payload = h3_buf.split_to(len_usize);
        if frame_type == H3_FRAME_DATA {
            decoder.feed(&frame_payload)?;
            dispatch_decoded_capsules(decoder, inbound_tx)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// HTTP/2 Extended CONNECT (`:protocol = connect-ip`)
// ---------------------------------------------------------------------------

async fn dial_tcp_with_alpn(
    node: &Node,
    config: &MasqueConfig,
    warp: Option<&WarpTlsMaterial>,
    alpn: &str,
    connect_timeout: Duration,
) -> anyhow::Result<(Box<dyn AsyncReadWrite>, Option<Vec<u8>>)> {
    let addrs = resolve_remote_addrs(node).await?;
    let dialer = honk_transport::dialer::OutboundDialer::from_node(node, connect_timeout);
    let tcp = honk_transport::address_race::race_resolved_addrs(&addrs, |addr| {
        let dialer = dialer.clone();
        async move { dialer.connect_proxy_addr(addr).await }
    })
    .await
    .ok_or_else(|| anyhow::anyhow!("MASQUE resolved no addresses"))??;

    if let Some(mat) = warp {
        let (cert_pem, key_pem) = mat.current_client_cert_and_key()?;
        let connector = honk_transport::tls::build_mtls_ssl_connector(
            &[alpn.as_bytes()],
            &cert_pem,
            &key_pem,
            mat.pin_spki_sha256(),
            config.tls.skip_cert_verify,
        )?;
        let server_name = effective_server_name(node, config);
        let mut ssl_cfg = connector.configure()?;
        if mat.pin_spki_sha256().is_some() || config.tls.skip_cert_verify {
            ssl_cfg.set_verify_hostname(false);
        }
        let tls_stream = tokio::time::timeout(
            connect_timeout,
            tokio_boring::connect(ssl_cfg, &server_name, tcp),
        )
        .await
        .map_err(|_| anyhow::anyhow!("WARP MASQUE H2 TLS handshake timed out"))?
        .map_err(|e| anyhow::anyhow!("WARP MASQUE H2 TLS handshake failed: {e}"))?;
        let negotiated = tls_stream
            .ssl()
            .selected_alpn_protocol()
            .map(<[u8]>::to_vec);
        return Ok((Box::new(tls_stream), negotiated));
    }

    if !config.tls.enabled {
        return Ok((Box::new(tcp), None));
    }

    let mut dial_node = node.clone();
    if let Some(tls) = dial_node.tls_mut() {
        tls.alpn = vec![alpn.to_owned()];
    }
    let connector = honk_transport::tls::build_connector(&dial_node)?;
    let server_name = dial_node.tls_server_name();
    let tls_stream = tokio::time::timeout(connect_timeout, connector.connect(&server_name, tcp))
        .await
        .map_err(|_| anyhow::anyhow!("MASQUE TLS handshake timed out"))??;
    let negotiated = tls_stream
        .ssl()
        .selected_alpn_protocol()
        .map(<[u8]>::to_vec);
    Ok((Box::new(tls_stream), negotiated))
}

async fn connect_h2(
    node: &Node,
    config: &MasqueConfig,
    warp: Option<&WarpTlsMaterial>,
    connect_timeout: Duration,
) -> Result<MasqueTransport, ConnectFailure> {
    connect_h2_inner(node, config, warp, connect_timeout)
        .await
        .map_err(ConnectFailure::retriable)
        .and_then(|res| res)
}

async fn connect_h2_inner(
    node: &Node,
    config: &MasqueConfig,
    warp: Option<&WarpTlsMaterial>,
    connect_timeout: Duration,
) -> anyhow::Result<Result<MasqueTransport, ConnectFailure>> {
    validate_custom_headers(&config.headers)?;
    let (stream, negotiated_alpn) =
        dial_tcp_with_alpn(node, config, warp, "h2", connect_timeout).await?;
    if config.tls.enabled && !matches!(negotiated_alpn.as_deref(), Some(b"h2") | None) {
        anyhow::bail!("MASQUE HTTP/2 server negotiated non-h2 ALPN");
    }

    let (mut client, connection) =
        tokio::time::timeout(connect_timeout, h2::client::handshake(stream))
            .await
            .context("MASQUE HTTP/2 handshake timed out")??;

    let conn_driver = honk_transport::tasks::spawn_owned(async move {
        if let Err(err) = connection.await {
            debug!("MASQUE H2 connection closed: {err}");
        }
    });
    let mut conn_guard = AbortOnDrop(conn_driver);

    tokio::time::timeout(
        connect_timeout,
        std::future::poll_fn(|cx| client.poll_ready(cx)),
    )
    .await
    .context("MASQUE H2 client poll_ready timed out")??;

    let scheme = if config.tls.enabled { "https" } else { "http" };
    let auth_host = if config.warp {
        effective_server_name(node, config)
    } else {
        node.host().to_owned()
    };
    let plain_h2_connect = !config.warp && config.is_plain_h2_connect();
    let authority = format_authority(&auth_host, node.port, config.tls.enabled);
    let path = config.effective_path();
    let uri = if plain_h2_connect {
        let host_part = if auth_host.contains(':') && !auth_host.starts_with('[') {
            format!("[{auth_host}]")
        } else {
            auth_host.clone()
        };
        let connect_authority = format!("{host_part}:{}", node.port);
        http::Uri::builder()
            .authority(connect_authority.as_str())
            .build()
            .context("build MASQUE plain HTTP/2 CONNECT URI")?
    } else {
        http::Uri::builder()
            .scheme(scheme)
            .authority(authority.as_str())
            .path_and_query(path.as_str())
            .build()
            .context("build MASQUE HTTP/2 URI")?
    };

    let mut req_builder = http::Request::builder()
        .method(http::Method::CONNECT)
        .version(http::Version::HTTP_2)
        .uri(uri);
    if !plain_h2_connect {
        req_builder = req_builder
            .extension(h2::ext::Protocol::from_static("connect-ip"))
            .header("capsule-protocol", "?1");
    }
    if config.warp {
        req_builder = req_builder.header("cf-connect-ip", "1");
    }
    if let Some(auth) = basic_auth_header(config.username.as_deref(), config.password.as_deref()) {
        req_builder = req_builder.header(header::AUTHORIZATION, auth);
    }
    for (k, v) in &config.headers {
        req_builder = req_builder.header(k.as_str(), v.as_str());
    }
    let request = req_builder
        .body(())
        .context("build MASQUE HTTP/2 request")?;
    let (response_fut, mut send_stream) = client.send_request(request, false)?;
    let response = tokio::time::timeout(connect_timeout, response_fut)
        .await
        .context("MASQUE H2 Extended CONNECT response timed out")??;
    let status = response.status().as_u16();
    if status != 200 {
        return Ok(Err(classify_http_status(status, "MASQUE HTTP/2")));
    }

    if let Some(addr_req) = requested_address_capsule(config) {
        send_h2_bytes(&mut send_stream, Bytes::from(addr_req)).await?;
    }
    if config.warp {
        if !config.advertise_routes.is_empty() {
            warn!(
                node = %node.name,
                "MASQUE WARP HTTP/2 fallback ignores advertise_routes"
            );
        }
    } else if let Some(route_adv) = advertised_routes_capsule(config) {
        send_h2_bytes(&mut send_stream, Bytes::from(route_adv)).await?;
    }

    let include_ctx_id = config.includes_capsule_context_id();
    let mut recv_stream = response.into_body();
    let (outbound_tx, mut outbound_rx) = mpsc::channel::<Vec<u8>>(512);
    let (inbound_tx, inbound_rx) = mpsc::channel::<SessionEvent>(512);
    let closed = Arc::new(AtomicBool::new(false));
    let driver_closed = Arc::clone(&closed);
    let owned_conn = AbortOnDrop(conn_guard.0.take());

    let driver_handle = honk_transport::tasks::spawn_owned(async move {
        let _conn = owned_conn;
        let _client = client;
        let mut decoder = CapsuleDecoder::with_context_id(include_ctx_id);
        loop {
            tokio::select! {
                maybe_out = outbound_rx.recv() => {
                    let Some(pkt) = maybe_out else { break };
                    let cap = Bytes::from(encode_datagram_capsule_with_context_id(&pkt, include_ctx_id));
                    if let Err(err) = send_h2_bytes(&mut send_stream, cap).await {
                        debug!("MASQUE H2 capsule send error: {err}");
                        break;
                    }
                }
                chunk_res = recv_stream.data() => {
                    match chunk_res {
                        Some(Ok(chunk)) => {
                            let _ = recv_stream.flow_control().release_capacity(chunk.len());
                            if decoder.feed(&chunk).is_err()
                                || dispatch_decoded_capsules(&mut decoder, &inbound_tx).is_err()
                            {
                                break;
                            }
                        }
                        Some(Err(err)) => {
                            debug!("MASQUE H2 recv error: {err}");
                            break;
                        }
                        None => break,
                    }
                }
            }
        }
        let _ = send_stream.send_data(Bytes::new(), true);
        driver_closed.store(true, Ordering::Release);
    });

    Ok(Ok(MasqueTransport {
        outbound_tx,
        inbound_rx,
        negotiated_version: MasqueVersion::H2,
        closed,
        on_close: None,
        _driver: AbortOnDrop(driver_handle),
    }))
}

async fn send_h2_bytes(send: &mut h2::SendStream<Bytes>, mut data: Bytes) -> anyhow::Result<()> {
    while !data.is_empty() {
        send.reserve_capacity(data.len());
        match std::future::poll_fn(|cx| send.poll_capacity(cx)).await {
            Some(Ok(cap)) => {
                let n = cap.min(data.len());
                let chunk = data.split_to(n);
                send.send_data(chunk, false)?;
            }
            Some(Err(err)) => return Err(err.into()),
            None => anyhow::bail!("MASQUE HTTP/2 send stream closed"),
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// HTTP/1.1 Upgrade (`Upgrade: connect-ip`)
// ---------------------------------------------------------------------------

async fn connect_h1(
    node: &Node,
    config: &MasqueConfig,
    connect_timeout: Duration,
) -> Result<MasqueTransport, ConnectFailure> {
    connect_h1_inner(node, config, connect_timeout)
        .await
        .map_err(ConnectFailure::retriable)
        .and_then(|res| res)
}

async fn connect_h1_inner(
    node: &Node,
    config: &MasqueConfig,
    connect_timeout: Duration,
) -> anyhow::Result<Result<MasqueTransport, ConnectFailure>> {
    validate_custom_headers(&config.headers)?;
    let (mut stream, negotiated_alpn) =
        dial_tcp_with_alpn(node, config, None, "http/1.1", connect_timeout).await?;
    if config.tls.enabled && negotiated_alpn.as_deref() == Some(b"h2") {
        anyhow::bail!("MASQUE HTTP/1.1 Upgrade requires http/1.1, but server negotiated h2");
    }

    let authority = format_authority(node.host(), node.port, config.tls.enabled);
    let path = config.effective_path();
    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: Upgrade\r\nUpgrade: connect-ip\r\nCapsule-Protocol: ?1\r\n"
    );
    if let Some(auth) = basic_auth_header(config.username.as_deref(), config.password.as_deref()) {
        req.push_str("Authorization: ");
        req.push_str(&auth);
        req.push_str("\r\n");
    }
    for (k, v) in &config.headers {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");

    let head = tokio::time::timeout(connect_timeout, async {
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;
        read_http1_head(&mut stream, "MASQUE HTTP/1.1 Upgrade").await
    })
    .await
    .context("MASQUE HTTP/1.1 handshake timed out")??;

    if head.status_code != 101 {
        return Ok(Err(classify_http_status(
            head.status_code,
            "MASQUE HTTP/1.1 Upgrade",
        )));
    }
    let upgrade_ok = head.header_lines.iter().any(|line| {
        line.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("upgrade") && v.trim().eq_ignore_ascii_case("connect-ip")
        })
    });
    anyhow::ensure!(
        upgrade_ok,
        "MASQUE HTTP/1.1 101 missing 'Upgrade: connect-ip' header"
    );

    let mut io = PrependStream {
        head: head.trailing,
        inner: stream,
    };
    for cap in [
        requested_address_capsule(config),
        advertised_routes_capsule(config),
    ]
    .into_iter()
    .flatten()
    {
        io.write_all(&cap).await?;
    }
    io.flush().await?;

    let include_ctx_id = config.includes_capsule_context_id();
    let (mut reader, mut writer) = tokio::io::split(io);
    let (outbound_tx, mut outbound_rx) = mpsc::channel::<Vec<u8>>(512);
    let (inbound_tx, inbound_rx) = mpsc::channel::<SessionEvent>(512);
    let closed = Arc::new(AtomicBool::new(false));
    let driver_closed = Arc::clone(&closed);

    let driver_handle = honk_transport::tasks::spawn_owned(async move {
        use tokio::io::AsyncReadExt;
        let mut decoder = CapsuleDecoder::with_context_id(include_ctx_id);
        let mut read_buf = vec![0u8; 16_384];
        loop {
            tokio::select! {
                maybe_out = outbound_rx.recv() => {
                    let Some(pkt) = maybe_out else { break };
                    let cap = encode_datagram_capsule_with_context_id(&pkt, include_ctx_id);
                    if let Err(err) = writer.write_all(&cap).await {
                        debug!("MASQUE H1 capsule write error: {err}");
                        break;
                    }
                    let _ = writer.flush().await;
                }
                read_res = reader.read(&mut read_buf) => {
                    match read_res {
                        Ok(0) => break,
                        Ok(n) => {
                            if decoder.feed(&read_buf[..n]).is_err()
                                || dispatch_decoded_capsules(&mut decoder, &inbound_tx).is_err()
                            {
                                break;
                            }
                        }
                        Err(err) => {
                            debug!("MASQUE H1 capsule read error: {err}");
                            break;
                        }
                    }
                }
            }
        }
        driver_closed.store(true, Ordering::Release);
    });

    Ok(Ok(MasqueTransport {
        outbound_tx,
        inbound_rx,
        negotiated_version: MasqueVersion::H1,
        closed,
        on_close: None,
        _driver: AbortOnDrop(driver_handle),
    }))
}

fn dispatch_decoded_capsules(
    decoder: &mut CapsuleDecoder,
    inbound_tx: &mpsc::Sender<SessionEvent>,
) -> io::Result<()> {
    while let Some(cap) = decoder.next_capsule()? {
        match cap {
            Capsule::Datagram(pkt) => {
                if inspect_ip_packet(&pkt).is_some() {
                    let _ = inbound_tx.try_send(SessionEvent::Packet(pkt));
                }
            }
            Capsule::AddressAssign(addrs) => {
                let _ = inbound_tx.try_send(SessionEvent::AssignedAddresses(addrs));
            }
            Capsule::RouteAdvertisement(routes) => {
                let _ = inbound_tx.try_send(SessionEvent::Routes(routes));
            }
            Capsule::AddressRequest(_) | Capsule::Unknown { .. } => {
                trace!("ignoring unsolicited MASQUE capsule");
            }
        }
    }
    Ok(())
}
