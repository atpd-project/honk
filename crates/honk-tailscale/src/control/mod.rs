//! TS2021 Noise-over-H2 control plane client.

pub mod noise;
pub mod types;

#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, anyhow};
use boring::ssl::{SslConnector, SslMethod};
use boring::x509::X509;
use bytes::{BufMut as _, Bytes, BytesMut};
use http::Request;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::{mpsc, watch};
use url::Url;

use crate::keys::NodeIdentity;
use crate::transport::{AsyncReadWrite, TailscaleTransport};

use base64::Engine as _;
use noise::{Prepend, TS2021_HANDSHAKE_HEADER, TS2021_UPGRADE_PROTOCOL};
use types::{
    MapAccumulator, WireControlPublicKey, WireHostinfo, WireMapRequest, WireMapResponse,
    WireRegisterAuth, WireRegisterRequest, WireRegisterResponse, encode_prefixed_hex_key,
    parse_key32, parse_rfc3339_unix_secs,
};

pub use types::{
    AuthEvent, ControlCommand, ControlConfig, ControlEvent, DerpMap, DerpNode, DerpRegion,
    DnsMapConfig, MapSnapshot, PeerInfo,
};

/// Capability version advertised in `/key?v=...` and `RegisterRequest` / `MapRequest`.
/// Version 152 advertises support for Tailscale hybrid post-quantum handshakes (`Noise_IKhfs`).
pub const CAPABILITY_VERSION: u32 = 152;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// Control sends a KeepAlive MapResponse about once a minute on a healthy stream.
const MAP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const HEALTHY_SESSION: Duration = Duration::from_secs(60);
const AUTH_FOLLOWUP_MIN_INTERVAL: Duration = Duration::from_secs(1);
const KEY_ROTATE_LEEWAY_SECS: i64 = 300;
const KEY_ROTATE_MIN_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct RegistrationRejected(&'static str);

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;
const MAX_MAP_FRAME_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum StreamOutcome {
    Reauth,
}

/// Control session driving registration (`auth_key` / `AuthURL`) and streaming `MapResponse`.
pub struct ControlSession {
    pub config: ControlConfig,
    pub identity: NodeIdentity,
    pub transport: Arc<dyn TailscaleTransport>,
    endpoints_rx: Option<watch::Receiver<Vec<SocketAddr>>>,
    cmd_rx: Option<mpsc::Receiver<ControlCommand>>,
    old_node_key: Option<String>,
    last_rotated_at: Option<tokio::time::Instant>,
}

impl ControlSession {
    /// Construct a new TS2021 control session backed by `transport`.
    pub fn new(
        config: ControlConfig,
        identity: NodeIdentity,
        transport: Arc<dyn TailscaleTransport>,
    ) -> Self {
        Self {
            config,
            identity,
            transport,
            endpoints_rx: None,
            cmd_rx: None,
            old_node_key: None,
            last_rotated_at: None,
        }
    }

    /// Attach a live watcher emitting updated local/STUN UDP endpoints to publish to control.
    pub fn with_endpoints_watcher(mut self, rx: watch::Receiver<Vec<SocketAddr>>) -> Self {
        self.endpoints_rx = Some(rx);
        self
    }

    /// Attach a command channel for runtime control operations (such as key rotation / reauth).
    pub fn with_command_rx(mut self, rx: mpsc::Receiver<ControlCommand>) -> Self {
        self.cmd_rx = Some(rx);
        self
    }

    fn wire_hostinfo(&self) -> WireHostinfo {
        WireHostinfo {
            ipn_version: Some(self.config.ipn_version()),
            backend_log_id: backend_log_id(&self.identity.machine.public),
            hostname: self.config.hostname.clone(),
            os: std::env::consts::OS.to_owned(),
            os_version: os_version(),
            machine: std::env::consts::ARCH.to_owned(),
            go_arch: go_arch().to_owned(),
            userspace: Some(true),
            userspace_router: Some(true),
            routable_ips: self.config.routable_ips(),
            request_tags: self.config.advertise_tags.clone(),
        }
    }

    /// Run registration and streaming map synchronization until aborted or closed.
    pub async fn run(&mut self, events: mpsc::Sender<ControlEvent>) -> anyhow::Result<()> {
        let endpoint = ControlEndpoint::parse(&self.config.control_url)?;
        let mut backoff = Duration::from_millis(250);

        loop {
            let started = tokio::time::Instant::now();
            match self.run_once(&endpoint, &events).await {
                Ok(()) => return Ok(()),
                Err(err) => {
                    if events.is_closed() {
                        return Ok(());
                    }
                    let event = if err.is::<RegistrationRejected>() {
                        AuthEvent::Rejected(err.to_string())
                    } else {
                        AuthEvent::Disconnected(err.to_string())
                    };
                    let _ = events.send(ControlEvent::Auth(event)).await;
                    tokio::select! {
                        _ = tokio::time::sleep(backoff) => {}
                        _ = events.closed() => return Ok(()),
                    }
                    backoff = if started.elapsed() >= HEALTHY_SESSION {
                        Duration::from_millis(250)
                    } else {
                        (backoff * 2).min(Duration::from_secs(30))
                    };
                }
            }
        }
    }

    async fn run_once(
        &mut self,
        endpoint: &ControlEndpoint,
        events: &mpsc::Sender<ControlEvent>,
    ) -> anyhow::Result<()> {
        let mut send_req = tokio::time::timeout(CONNECT_TIMEOUT, async {
            let server_pub = self.fetch_control_key(endpoint).await?;
            self.connect_ts2021_h2(endpoint, &server_pub).await
        })
        .await
        .map_err(|_| anyhow!("control connect timed out"))??;

        loop {
            self.register_node(endpoint, &mut send_req, events).await?;
            if events.is_closed() {
                return Ok(());
            }
            match self.stream_map(endpoint, &mut send_req, events).await? {
                StreamOutcome::Reauth => continue,
            }
        }
    }

    async fn fetch_control_key(&self, endpoint: &ControlEndpoint) -> anyhow::Result<[u8; 32]> {
        let mut stream = endpoint.connect(self.transport.as_ref()).await?;
        let path = endpoint.joined_path(&format!("/key?v={CAPABILITY_VERSION}"));
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
            endpoint.host_header()
        );
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;

        let (status, headers, mut trailing) = read_http_response_head(&mut *stream).await?;
        if status != 200 {
            anyhow::bail!("GET {path} returned HTTP {status}");
        }
        let body = read_http1_body(&mut *stream, &headers, &mut trailing).await?;
        let parsed: WireControlPublicKey =
            serde_json::from_slice(&body).context("invalid /key JSON payload")?;
        parse_key32(&parsed.public_key)
            .ok_or_else(|| anyhow!("unrecognized control publicKey format"))
    }

    async fn connect_ts2021_h2(
        &self,
        endpoint: &ControlEndpoint,
        server_pub: &[u8; 32],
    ) -> anyhow::Result<h2::client::SendRequest<Bytes>> {
        let mut stream = endpoint.connect(self.transport.as_ref()).await?;
        let path = endpoint.joined_path("/ts2021");
        let (init, handshake) = noise::client_initiation(
            &self.identity.machine.private,
            server_pub,
            CAPABILITY_VERSION as u16,
        )?;
        let init_b64 = base64::engine::general_purpose::STANDARD.encode(&init);
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {}\r\nUpgrade: {TS2021_UPGRADE_PROTOCOL}\r\nConnection: upgrade\r\n{TS2021_HANDSHAKE_HEADER}: {init_b64}\r\nContent-Length: 0\r\n\r\n",
            endpoint.host_header()
        );
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;

        let (status, _headers, trailing) = read_http_response_head(&mut *stream).await?;
        if status != 101 {
            anyhow::bail!("POST {path} upgrade returned HTTP {status}");
        }

        let noise = handshake
            .finish(Prepend::new(trailing, stream))
            .await
            .context("TS2021 Noise_IK handshake failed")?;
        let noise = noise::skip_early_payload(noise)
            .await
            .context("TS2021 early payload")?;

        let (send_req, connection) = h2::client::handshake(noise)
            .await
            .context("TS2021 H2 handshake failed")?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(send_req)
    }

    async fn register_node(
        &mut self,
        endpoint: &ControlEndpoint,
        send_req: &mut h2::client::SendRequest<Bytes>,
        events: &mpsc::Sender<ControlEvent>,
    ) -> anyhow::Result<()> {
        let path = endpoint.joined_path("/machine/register");
        let mut followup = None;
        let mut rotated_this_attempt = false;
        loop {
            let payload = serde_json::to_vec(&WireRegisterRequest {
                version: CAPABILITY_VERSION,
                node_key: encode_prefixed_hex_key("nodekey:", &self.identity.node.public),
                old_node_key: self.old_node_key.clone(),
                auth: self.config.auth_key.clone().map(|key| WireRegisterAuth {
                    auth_key: Some(key),
                }),
                followup: followup.clone(),
                hostinfo: self.wire_hostinfo(),
                ephemeral: self.config.ephemeral,
            })?;

            let resp_bytes = h2_post_json(send_req, endpoint, &path, Bytes::from(payload)).await?;
            let reg: WireRegisterResponse =
                serde_json::from_slice(&resp_bytes).context("invalid RegisterResponse JSON")?;

            if reg.machine_authorized {
                self.old_node_key = None;
                events
                    .send(ControlEvent::Auth(AuthEvent::Authenticated))
                    .await
                    .map_err(|_| anyhow!("control event receiver closed"))?;
                return Ok(());
            }
            if reg.node_key_expired && !rotated_this_attempt {
                rotated_this_attempt = true;
                followup = None;
                rotate_node_key_fields(
                    &mut self.identity,
                    &mut self.old_node_key,
                    &mut self.last_rotated_at,
                    events,
                )
                .await;
                continue;
            }
            if let Some(url) = reg.auth_url.filter(|u| !u.is_empty()) {
                if followup.as_deref() != Some(url.as_str()) {
                    events
                        .send(ControlEvent::Auth(AuthEvent::NeedsInteractiveAuth {
                            url: url.clone(),
                        }))
                        .await
                        .map_err(|_| anyhow!("control event receiver closed"))?;
                    followup = Some(url);
                }
                // A control server that answers the followup poll immediately must not be spun on.
                tokio::time::sleep(AUTH_FOLLOWUP_MIN_INTERVAL).await;
                continue;
            }
            if reg.node_key_expired {
                return Err(RegistrationRejected("control plane rejected rotated NodeKey").into());
            }
            return Err(RegistrationRejected(
                "control plane rejected registration without AuthURL",
            )
            .into());
        }
    }

    async fn stream_map(
        &mut self,
        endpoint: &ControlEndpoint,
        send_req: &mut h2::client::SendRequest<Bytes>,
        events: &mpsc::Sender<ControlEvent>,
    ) -> anyhow::Result<StreamOutcome> {
        let path = endpoint.joined_path("/machine/map");
        let mut endpoints_rx = self.endpoints_rx.clone();
        let initial_endpoints: Vec<String> = endpoints_rx
            .as_ref()
            .map(|rx| rx.borrow().iter().map(ToString::to_string).collect())
            .unwrap_or_default();
        let hostinfo = self.wire_hostinfo();
        let node_key = encode_prefixed_hex_key("nodekey:", &self.identity.node.public);
        let disco_key = encode_prefixed_hex_key("discokey:", &self.identity.disco.public);
        // CapVer >= 68 treats `Stream: true` as read-only and ignores `Hostinfo` and `Endpoints`.
        // Push an initial non-streaming update so reconnecting nodes refresh Hostinfo without key rotation.
        let init_update = serde_json::to_vec(&WireMapRequest {
            version: CAPABILITY_VERSION,
            node_key: node_key.clone(),
            disco_key: disco_key.clone(),
            endpoints: initial_endpoints.clone(),
            stream: false,
            omit_peers: true,
            hostinfo: hostinfo.clone(),
        })?;
        match tokio::time::timeout(Duration::from_secs(5), async {
            let mut resp_body =
                h2_post_stream(send_req, endpoint, &path, Bytes::from(init_update)).await?;
            while let Some(Ok(chunk)) = resp_body.data().await {
                let _ = resp_body.flow_control().release_capacity(chunk.len());
            }
            anyhow::Ok(())
        })
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                tracing::warn!(error = %err, "initial TS2021 hostinfo map update failed");
            }
            Err(_) => {
                tracing::warn!("initial TS2021 hostinfo map update timed out");
            }
        }
        let payload = serde_json::to_vec(&WireMapRequest {
            version: CAPABILITY_VERSION,
            node_key: node_key.clone(),
            disco_key: disco_key.clone(),
            endpoints: initial_endpoints,
            stream: true,
            omit_peers: false,
            hostinfo: hostinfo.clone(),
        })?;

        let mut body = h2_post_stream(send_req, endpoint, &path, Bytes::from(payload)).await?;
        let mut buf = BytesMut::new();
        let mut acc = MapAccumulator::default();
        let mut _endpoint_update: Option<AbortOnDrop> = None;
        let mut expiry_deadline: Option<tokio::time::Instant> = None;

        loop {
            let chunk = tokio::select! {
                data = tokio::time::timeout(MAP_IDLE_TIMEOUT, body.data()) => match data {
                    Err(_) => anyhow::bail!("TS2021 map stream idle for {MAP_IDLE_TIMEOUT:?}"),
                    Ok(Some(chunk)) => chunk.context("H2 map stream body error")?,
                    Ok(None) => break,
                },
                cmd = async {
                    match &mut self.cmd_rx {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                } => {
                    if matches!(cmd, Some(ControlCommand::Reauth)) {
                        rotate_node_key_fields(
                            &mut self.identity,
                            &mut self.old_node_key,
                            &mut self.last_rotated_at,
                            events,
                        )
                        .await;
                        return Ok(StreamOutcome::Reauth);
                    }
                    continue;
                },
                _ = async {
                    match expiry_deadline {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending().await,
                    }
                } => {
                    let cooled = self
                        .last_rotated_at
                        .is_none_or(|t| t.elapsed() >= KEY_ROTATE_MIN_INTERVAL);
                    if cooled {
                        rotate_node_key_fields(
                            &mut self.identity,
                            &mut self.old_node_key,
                            &mut self.last_rotated_at,
                            events,
                        )
                        .await;
                        return Ok(StreamOutcome::Reauth);
                    }
                    expiry_deadline = Some(tokio::time::Instant::now() + KEY_ROTATE_MIN_INTERVAL);
                    continue;
                },
                changed = async {
                    match &mut endpoints_rx {
                        Some(rx) => rx.changed().await,
                        None => std::future::pending().await,
                    }
                } => {
                    if changed.is_ok()
                        && let Some(rx) = &endpoints_rx
                    {
                        let next_eps: Vec<String> =
                            rx.borrow().iter().map(ToString::to_string).collect();
                        let update_payload = serde_json::to_vec(&WireMapRequest {
                            version: CAPABILITY_VERSION,
                            node_key: node_key.clone(),
                            disco_key: disco_key.clone(),
                            endpoints: next_eps,
                            stream: false,
                            omit_peers: true,
                            hostinfo: hostinfo.clone(),
                        })?;
                        let mut ep_req = send_req.clone();
                        let scheme = endpoint.scheme.clone();
                        let host_header = endpoint.host_header();
                        let ep_path = path.clone();
                        // Only the newest endpoint set matters; a slower earlier POST is superseded.
                        _endpoint_update = Some(AbortOnDrop(tokio::spawn(async move {
                            let ep = ControlEndpoint {
                                scheme,
                                host: String::new(),
                                port: 0,
                                base_path: String::new(),
                            };
                            let _ = h2_post_stream_with_host(
                                &mut ep_req,
                                &ep.scheme,
                                &host_header,
                                &ep_path,
                                Bytes::from(update_payload),
                            )
                            .await;
                        })));
                    }
                    continue;
                }
            };
            let _ = body.flow_control().release_capacity(chunk.len());
            buf.extend_from_slice(&chunk);

            while buf.len() >= 4 {
                let len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                if len == 0 || len > MAX_MAP_FRAME_BYTES {
                    anyhow::bail!("invalid MapResponse frame size {len}");
                }
                if buf.len() < 4 + len {
                    break;
                }
                let _ = buf.split_to(4);
                let frame = buf.split_to(len);
                let msg: WireMapResponse =
                    serde_json::from_slice(&frame).context("invalid MapResponse JSON")?;
                if let Some(snapshot) = acc.apply(msg) {
                    expiry_deadline = key_expiry_wait_duration(snapshot.key_expiry.as_deref())
                        .map(|wait| tokio::time::Instant::now() + wait);
                    events
                        .send(ControlEvent::Map(snapshot))
                        .await
                        .map_err(|_| anyhow!("control event receiver closed"))?;
                }
            }
        }
        anyhow::bail!("TS2021 map stream ended unexpectedly")
    }
}

async fn rotate_node_key_fields(
    identity: &mut NodeIdentity,
    old_node_key: &mut Option<String>,
    last_rotated_at: &mut Option<tokio::time::Instant>,
    events: &mpsc::Sender<ControlEvent>,
) {
    *old_node_key = Some(encode_prefixed_hex_key("nodekey:", &identity.node.public));
    identity.rotate_node_key();
    *last_rotated_at = Some(tokio::time::Instant::now());
    let _ = events
        .send(ControlEvent::IdentityRotated(identity.clone()))
        .await;
}

fn key_expiry_wait_duration(key_expiry: Option<&str>) -> Option<Duration> {
    let expiry_unix = parse_rfc3339_unix_secs(key_expiry?)?;
    let now_unix = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs(),
    )
    .ok()?;
    let remaining = expiry_unix
        .saturating_sub(now_unix)
        .saturating_sub(KEY_ROTATE_LEEWAY_SECS);
    Some(Duration::from_secs(
        u64::try_from(remaining.max(0)).unwrap_or(0),
    ))
}

async fn h2_post_json(
    send_req: &mut h2::client::SendRequest<Bytes>,
    endpoint: &ControlEndpoint,
    path: &str,
    payload: Bytes,
) -> anyhow::Result<Bytes> {
    let mut body = h2_post_stream(send_req, endpoint, path, payload).await?;
    const MAX_JSON_BODY: usize = 1 << 20;
    let mut out = BytesMut::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.context("H2 response body error")?;
        let _ = body.flow_control().release_capacity(chunk.len());
        anyhow::ensure!(
            out.len() + chunk.len() <= MAX_JSON_BODY,
            "control response body exceeds {MAX_JSON_BODY} bytes"
        );
        out.put_slice(&chunk);
    }
    Ok(out.freeze())
}

async fn h2_post_stream(
    send_req: &mut h2::client::SendRequest<Bytes>,
    endpoint: &ControlEndpoint,
    path: &str,
    payload: Bytes,
) -> anyhow::Result<h2::RecvStream> {
    h2_post_stream_with_host(
        send_req,
        &endpoint.scheme,
        &endpoint.host_header(),
        path,
        payload,
    )
    .await
}

async fn h2_post_stream_with_host(
    send_req: &mut h2::client::SendRequest<Bytes>,
    scheme: &str,
    host_header: &str,
    path: &str,
    payload: Bytes,
) -> anyhow::Result<h2::RecvStream> {
    let mut ready = send_req
        .clone()
        .ready()
        .await
        .context("H2 client not ready")?;
    let request = Request::builder()
        .method("POST")
        .uri(format!("{scheme}://{host_header}{path}"))
        .header("content-type", "application/json")
        .body(())
        .context("build H2 request")?;
    let (resp_fut, mut send_stream) = ready
        .send_request(request, false)
        .context("send H2 request headers")?;
    send_stream
        .send_data(payload, true)
        .context("send H2 request body")?;
    let resp = resp_fut.await.context("await H2 response headers")?;
    if !resp.status().is_success() {
        anyhow::bail!("POST {path} returned H2 status {}", resp.status());
    }
    Ok(resp.into_body())
}

fn backend_log_id(machine_pub: &[u8; 32]) -> String {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    ctx.update(b"honk-tailscale-backend-log-id:");
    ctx.update(machine_pub);
    let digest = ctx.finish();
    let mut raw = [0u8; 32];
    raw.copy_from_slice(digest.as_ref());
    encode_prefixed_hex_key("", &raw)
}

fn os_version() -> Option<String> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        None
    }
}

fn go_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        "arm" => "arm",
        "riscv64" => "riscv64",
        "loongarch64" => "loong64",
        "s390x" => "s390x",
        "powerpc64" => {
            if cfg!(target_endian = "little") {
                "ppc64le"
            } else {
                "ppc64"
            }
        }
        other => other,
    }
}

struct ControlEndpoint {
    scheme: String,
    host: String,
    port: u16,
    base_path: String,
}

impl ControlEndpoint {
    fn parse(raw: &str) -> anyhow::Result<Self> {
        let url = Url::parse(raw).context("invalid Tailscale control_url")?;
        let scheme = match url.scheme() {
            "https" | "http" => url.scheme().to_owned(),
            other => anyhow::bail!("unsupported control_url scheme '{other}'"),
        };
        let host = url
            .host_str()
            .ok_or_else(|| anyhow!("control_url missing host"))?
            .to_owned();
        let port = url
            .port_or_known_default()
            .ok_or_else(|| anyhow!("control_url missing port"))?;
        let base_path = url.path().trim_end_matches('/').to_owned();
        Ok(Self {
            scheme,
            host,
            port,
            base_path,
        })
    }

    fn host_header(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    fn joined_path(&self, suffix: &str) -> String {
        if self.base_path.is_empty() {
            suffix.to_owned()
        } else {
            format!("{}{}", self.base_path, suffix)
        }
    }

    async fn connect(
        &self,
        transport: &dyn TailscaleTransport,
    ) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
        let tcp = connect_resolved_host(transport, &self.host, self.port).await?;
        if self.scheme == "http" {
            return Ok(tcp);
        }
        tls_wrap(tcp, &self.host).await
    }
}

async fn connect_resolved_host(
    transport: &dyn TailscaleTransport,
    host: &str,
    port: u16,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<std::net::IpAddr>() {
        return Ok(transport
            .connect_tcp(SocketAddr::new(ip, port), DIAL_TIMEOUT)
            .await?);
    }
    let addrs = transport.resolve(host, port).await?;
    let mut last_err = None;
    for addr in addrs {
        match transport.connect_tcp(addr, DIAL_TIMEOUT).await {
            Ok(stream) => return Ok(stream),
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err
        .map(anyhow::Error::from)
        .unwrap_or_else(|| anyhow!("failed to resolve {host}:{port}")))
}

async fn tls_wrap(
    stream: Box<dyn AsyncReadWrite>,
    sni: &str,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    let mut builder = SslConnector::builder(SslMethod::tls())?;
    let store = builder.cert_store_mut();
    for cert in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
        let parsed = X509::from_der(cert)?;
        store.add_cert(parsed)?;
    }
    let cfg = builder.build().configure()?;
    let tls = tokio_boring::connect(cfg, sni, stream)
        .await
        .map_err(|e| anyhow!("TS2021 TLS handshake failed: {e}"))?;
    Ok(Box::new(tls))
}

async fn read_http_response_head(
    stream: &mut (impl tokio::io::AsyncRead + Unpin + ?Sized),
) -> anyhow::Result<(u16, String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 256];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head_end = pos + 4;
            let trailing = buf.split_off(head_end);
            let head = String::from_utf8_lossy(&buf).into_owned();
            let status_line = head.lines().next().unwrap_or("");
            let status: u16 = status_line
                .split_whitespace()
                .nth(1)
                .and_then(|code| code.parse().ok())
                .ok_or_else(|| anyhow!("malformed HTTP status line: {status_line}"))?;
            return Ok((status, head, trailing));
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            anyhow::bail!("HTTP response header exceeded {MAX_HTTP_HEADER_BYTES} bytes");
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            anyhow::bail!("EOF before HTTP response headers");
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn read_http1_body(
    stream: &mut (impl tokio::io::AsyncRead + Unpin + ?Sized),
    headers: &str,
    trailing: &mut Vec<u8>,
) -> anyhow::Result<Vec<u8>> {
    let content_length = headers.lines().find_map(|line| {
        let (name, val) = line.split_once(':')?;
        if name.trim().eq_ignore_ascii_case("content-length") {
            val.trim().parse::<usize>().ok()
        } else {
            None
        }
    });
    // Only the unauthenticated `/key` response is read here; it is a few hundred bytes.
    const MAX_BODY: usize = 64 << 10;
    let mut out = std::mem::take(trailing);
    if let Some(len) = content_length {
        anyhow::ensure!(
            len <= MAX_BODY,
            "HTTP response body exceeds {MAX_BODY} bytes"
        );
        while out.len() < len {
            let mut chunk = [0u8; 1024];
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                anyhow::bail!("truncated HTTP response body");
            }
            out.extend_from_slice(&chunk[..n]);
        }
        out.truncate(len);
        return Ok(out);
    }
    (&mut *stream)
        .take(MAX_BODY as u64 + 1)
        .read_to_end(&mut out)
        .await?;
    anyhow::ensure!(
        out.len() <= MAX_BODY,
        "HTTP response body exceeds {MAX_BODY} bytes"
    );
    Ok(out)
}
