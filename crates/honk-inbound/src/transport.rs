//! Shared server-side stream transport demuxers (`ws`, `httpupgrade`, `grpc`, `http`, `xhttp`).

use std::collections::HashMap;
use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use base64::Engine as _;
use bytes::{Buf, Bytes, BytesMut};
use futures_util::{Sink, Stream};
use honk_adapter::AsyncReadWrite;
use honk_config::node::StreamTransportOptions;
use honk_transport::transport::{
    H2_MAX_WRITE, H2_PREFACE, WS_MAGIC, grpc_service_path, normalize_transport_path,
};
use parking_lot::Mutex;
use sha1::{Digest as _, Sha1};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};

use crate::reality::PrependStream;

const MAX_HTTP_HEAD: usize = 16 * 1024;
const MAX_WS_MESSAGE_SIZE: usize = 16 * 1024 * 1024;
const MAX_WS_FRAME_SIZE: usize = 4 * 1024 * 1024;
const MAX_XHTTP_SESSIONS: usize = 1024;
const XHTTP_SESSION_IDLE_TTL: Duration = Duration::from_secs(60);
const GRPC_INITIAL_WINDOW_SIZE: u32 = 256 * 1024;
const GRPC_INITIAL_CONN_WINDOW_SIZE: u32 = 4 * 1024 * 1024;
const GRPC_MAX_CONCURRENT_STREAMS: u32 = 256;
/// Maximum gRPC message payload size (matches standard gRPC / `sing-box` 4 MiB default).
const MAX_GRPC_FRAME_LEN: usize = 4 * 1024 * 1024;
const MAX_GRPC_PENDING_BYTES: usize = GRPC_INITIAL_WINDOW_SIZE as usize;

pub(crate) type StreamHandler =
    Arc<dyn Fn(Box<dyn AsyncReadWrite>) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// Server-side stream transport unwrapper configured from `InboundConfig.transport`.
#[derive(Clone)]
pub(crate) enum ServerTransport {
    Raw,
    Ws {
        path: String,
        early_data_header: Option<String>,
        max_early_data: u32,
    },
    HttpUpgrade {
        path: String,
    },
    Http {
        path: String,
    },
    Grpc {
        path: String,
    },
    Xhttp {
        path: String,
    },
}

impl ServerTransport {
    pub(crate) fn from_config(opt: Option<&StreamTransportOptions>) -> anyhow::Result<Self> {
        let Some(cfg) = opt else {
            return Ok(Self::Raw);
        };
        match cfg.transport.trim().to_ascii_lowercase().as_str() {
            "" | "tcp" => Ok(Self::Raw),
            "quic" => anyhow::bail!("quic transport is not supported on TCP inbound carrier"),
            "ws" => Ok(Self::Ws {
                path: normalize_transport_path(cfg.ws_path.as_deref(), "/"),
                early_data_header: cfg.ws_early_data_header.clone(),
                max_early_data: cfg.ws_max_early_data,
            }),
            "httpupgrade" => Ok(Self::HttpUpgrade {
                path: normalize_transport_path(cfg.ws_path.as_deref(), "/"),
            }),
            "http" => Ok(Self::Http {
                path: normalize_transport_path(cfg.ws_path.as_deref(), "/"),
            }),
            "grpc" => Ok(Self::Grpc {
                path: grpc_service_path(cfg.grpc_service.as_deref()),
            }),
            "xhttp" => {
                let p = cfg
                    .xhttp
                    .as_ref()
                    .map(|x| x.path.as_str())
                    .or(cfg.ws_path.as_deref());
                Ok(Self::Xhttp {
                    path: normalize_transport_path(p, "/"),
                })
            }
            other => anyhow::bail!("unsupported inbound transport '{other}'"),
        }
    }

    pub(crate) async fn serve_connection(
        &self,
        stream: Box<dyn AsyncReadWrite>,
        on_stream: StreamHandler,
    ) -> io::Result<()> {
        match self {
            Self::Raw => {
                on_stream(stream).await;
                Ok(())
            }
            Self::Ws {
                path,
                early_data_header,
                max_early_data,
            } => {
                let ws =
                    accept_ws(stream, path, early_data_header.as_deref(), *max_early_data).await?;
                on_stream(ws).await;
                Ok(())
            }
            Self::HttpUpgrade { path } => {
                let upgraded = accept_httpupgrade(stream, path).await?;
                on_stream(upgraded).await;
                Ok(())
            }
            Self::Http { path } => accept_http(stream, path, on_stream).await,
            Self::Grpc { path } => accept_grpc(stream, path, on_stream).await,
            Self::Xhttp { path } => accept_xhttp(stream, path, on_stream).await,
        }
    }
}

struct ParsedHttpHead {
    method: String,
    target_path: String,
    headers: HashMap<String, String>,
    leftover: Vec<u8>,
}

async fn read_http1_head<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<ParsedHttpHead> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= MAX_HTTP_HEAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP request header too large",
            ));
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated HTTP request header",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head_bytes = &buf[..header_end];
    let leftover = buf[header_end + 4..].to_vec();
    let head_str = std::str::from_utf8(head_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 HTTP header"))?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP request line"))?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP method"))?
        .to_ascii_uppercase();
    let target = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP path"))?;
    let target_path = target.split_once('?').map_or(target, |(p, _)| p).to_owned();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    Ok(ParsedHttpHead {
        method,
        target_path,
        headers,
        leftover,
    })
}

fn check_path_match(expected: &str, actual: &str) -> bool {
    expected == "/" || actual == expected || actual.starts_with(expected)
}

async fn accept_ws(
    mut stream: Box<dyn AsyncReadWrite>,
    expected_path: &str,
    early_data_header: Option<&str>,
    max_early_data: u32,
) -> io::Result<Box<dyn AsyncReadWrite>> {
    let head = read_http1_head(&mut stream).await?;
    if head.method != "GET" || !check_path_match(expected_path, &head.target_path) {
        let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\n\r\n").await;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("unexpected WebSocket path '{}'", head.target_path),
        ));
    }
    let is_upgrade = head
        .headers
        .get("upgrade")
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let Some(ws_key) = head.headers.get("sec-websocket-key") else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing Sec-WebSocket-Key",
        ));
    };
    if !is_upgrade {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing Upgrade: websocket header",
        ));
    }
    let mut sha1 = Sha1::new();
    sha1.update(ws_key.as_bytes());
    sha1.update(WS_MAGIC);
    let accept_val = base64::engine::general_purpose::STANDARD.encode(sha1.finalize());

    let mut early_data = Vec::new();
    let header_key = early_data_header
        .unwrap_or("sec-websocket-protocol")
        .to_ascii_lowercase();
    let mut echo_subprotocol = None;
    if let Some(raw_ed) = head.headers.get(&header_key)
        && let Ok(decoded) = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(raw_ed)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(raw_ed))
        && (max_early_data == 0 || decoded.len() <= max_early_data as usize)
    {
        early_data = decoded;
        if header_key == "sec-websocket-protocol" {
            echo_subprotocol = Some(raw_ed.as_str());
        }
    }

    let mut resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept_val}\r\n"
    );
    if let Some(subproto) = echo_subprotocol {
        resp.push_str("Sec-WebSocket-Protocol: ");
        resp.push_str(subproto);
        resp.push_str("\r\n");
    }
    resp.push_str("\r\n");
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;

    let mut ws_config = WebSocketConfig::default();
    ws_config.max_message_size = Some(MAX_WS_MESSAGE_SIZE);
    ws_config.max_frame_size = Some(MAX_WS_FRAME_SIZE);
    let ws_stream = WebSocketStream::from_raw_socket(
        PrependStream::new(stream, head.leftover),
        Role::Server,
        Some(ws_config),
    )
    .await;
    Ok(Box::new(PrependStream::new(
        WsIo::new(ws_stream),
        early_data,
    )))
}

struct WsIo<S> {
    ws: WebSocketStream<S>,
    read_buf: BytesMut,
    pending_write: Option<Vec<u8>>,
    eof: bool,
}

impl<S> std::fmt::Debug for WsIo<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WsIo")
            .field("eof", &self.eof)
            .finish_non_exhaustive()
    }
}

impl<S> WsIo<S> {
    fn new(ws: WebSocketStream<S>) -> Self {
        Self {
            ws,
            read_buf: BytesMut::new(),
            pending_write: None,
            eof: false,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.read_buf.is_empty() {
                let n = self.read_buf.len().min(buf.remaining());
                buf.put_slice(&self.read_buf[..n]);
                self.read_buf.advance(n);
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            match Pin::new(&mut self.ws).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(err))) => return Poll::Ready(Err(io::Error::other(err))),
                Poll::Ready(Some(Ok(msg))) => match msg {
                    Message::Binary(data) => {
                        self.read_buf.extend_from_slice(&data);
                    }
                    Message::Text(txt) => {
                        self.read_buf.extend_from_slice(txt.as_bytes());
                    }
                    Message::Close(_) => {
                        self.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => continue,
                },
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(pending) = self.pending_write.take() {
            match Pin::new(&mut self.ws).poll_ready(cx) {
                Poll::Pending => {
                    self.pending_write = Some(pending);
                    return Poll::Pending;
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(io::Error::other(err))),
                Poll::Ready(Ok(())) => {
                    if let Err(err) =
                        Pin::new(&mut self.ws).start_send(Message::Binary(pending.into()))
                    {
                        return Poll::Ready(Err(io::Error::other(err)));
                    }
                }
            }
        }
        match Pin::new(&mut self.ws).poll_ready(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => Poll::Ready(Err(io::Error::other(err))),
            Poll::Ready(Ok(())) => {
                let len = buf.len().min(64 * 1024);
                let msg = Message::Binary(buf[..len].to_vec().into());
                Pin::new(&mut self.ws)
                    .start_send(msg)
                    .map_err(io::Error::other)?;
                Poll::Ready(Ok(len))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.ws)
            .poll_flush(cx)
            .map_err(io::Error::other)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.ws)
            .poll_close(cx)
            .map_err(io::Error::other)
    }
}

async fn accept_httpupgrade(
    mut stream: Box<dyn AsyncReadWrite>,
    expected_path: &str,
) -> io::Result<Box<dyn AsyncReadWrite>> {
    let head = read_http1_head(&mut stream).await?;
    if head.method != "GET" || !check_path_match(expected_path, &head.target_path) {
        let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\n\r\n").await;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("unexpected HTTPUpgrade path '{}'", head.target_path),
        ));
    }
    let is_upgrade = head
        .headers
        .get("upgrade")
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    if !is_upgrade {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing Upgrade: websocket header",
        ));
    }
    stream
        .write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
        )
        .await?;
    stream.flush().await?;
    Ok(Box::new(PrependStream::new(stream, head.leftover)))
}

async fn accept_http(
    mut stream: Box<dyn AsyncReadWrite>,
    expected_path: &str,
    on_stream: StreamHandler,
) -> io::Result<()> {
    let mut peek = [0u8; 24];
    let n = stream.read(&mut peek).await?;
    if n == 0 {
        return Ok(());
    }
    let prepended = Box::new(PrependStream::new(stream, peek[..n].to_vec()));
    if n == H2_PREFACE.len() && &peek == H2_PREFACE {
        let mut h2_conn = h2::server::handshake(prepended)
            .await
            .map_err(io::Error::other)?;
        while let Some(res) = h2_conn.accept().await {
            let (req, mut respond) = match res {
                Ok(pair) => pair,
                Err(_) => break,
            };
            let path = req.uri().path().to_owned();
            if !check_path_match(expected_path, &path) {
                let resp = http::Response::builder()
                    .status(http::StatusCode::NOT_FOUND)
                    .body(())
                    .expect("valid response");
                let _ = respond.send_response(resp, true);
                continue;
            }
            let resp = http::Response::builder()
                .status(http::StatusCode::OK)
                .body(())
                .expect("valid response");
            let Ok(send) = respond.send_response(resp, false) else {
                continue;
            };
            let handler = Arc::clone(&on_stream);
            tokio::spawn(async move {
                let h2_stream = H2BodyStream::new(req.into_body(), send);
                handler(Box::new(h2_stream)).await;
            });
        }
        return Ok(());
    }

    let mut prepended = prepended;
    let head = read_http1_head(&mut prepended).await?;
    if !check_path_match(expected_path, &head.target_path) {
        let _ = prepended.write_all(b"HTTP/1.1 404 Not Found\r\n\r\n").await;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("unexpected HTTP path '{}'", head.target_path),
        ));
    }
    prepended.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await?;
    prepended.flush().await?;
    on_stream(Box::new(PrependStream::new(prepended, head.leftover))).await;
    Ok(())
}

async fn accept_grpc(
    stream: Box<dyn AsyncReadWrite>,
    expected_path: &str,
    on_stream: StreamHandler,
) -> io::Result<()> {
    let mut h2_conn = h2::server::Builder::new()
        .initial_window_size(GRPC_INITIAL_WINDOW_SIZE)
        .initial_connection_window_size(GRPC_INITIAL_CONN_WINDOW_SIZE)
        .max_concurrent_streams(GRPC_MAX_CONCURRENT_STREAMS)
        .handshake::<_, Bytes>(stream)
        .await
        .map_err(io::Error::other)?;
    while let Some(res) = h2_conn.accept().await {
        let (req, mut respond) = match res {
            Ok(pair) => pair,
            Err(_) => break,
        };
        let valid_path = req.uri().path() == expected_path;
        let is_post = req.method() == http::Method::POST;
        if !is_post || !valid_path {
            let resp = http::Response::builder()
                .status(http::StatusCode::NOT_FOUND)
                .body(())
                .expect("valid response");
            let _ = respond.send_response(resp, true);
            continue;
        }
        let resp = http::Response::builder()
            .status(http::StatusCode::OK)
            .header("content-type", "application/grpc")
            .body(())
            .expect("valid response");
        let Ok(send) = respond.send_response(resp, false) else {
            continue;
        };
        let handler = Arc::clone(&on_stream);
        tokio::spawn(async move {
            let grpc = ServerGrpcStream::new(req.into_body(), send);
            handler(Box::new(grpc)).await;
        });
    }
    Ok(())
}

struct XhttpSplitSession {
    ul_tx: mpsc::Sender<io::Result<Bytes>>,
    last_active: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XhttpRegisterError {
    Duplicate,
    CapacityExceeded,
}

fn prune_xhttp_sessions(
    sessions: &mut HashMap<String, XhttpSplitSession>,
    now: Instant,
    idle_ttl: Duration,
) {
    sessions.retain(|_, s| {
        !s.ul_tx.is_closed() && now.saturating_duration_since(s.last_active) < idle_ttl
    });
}

fn try_register_xhttp_session(
    sessions: &mut HashMap<String, XhttpSplitSession>,
    session_id: String,
    ul_tx: mpsc::Sender<io::Result<Bytes>>,
    now: Instant,
    max_sessions: usize,
    idle_ttl: Duration,
) -> Result<(), XhttpRegisterError> {
    prune_xhttp_sessions(sessions, now, idle_ttl);
    if sessions.contains_key(&session_id) {
        return Err(XhttpRegisterError::Duplicate);
    }
    if sessions.len() >= max_sessions {
        return Err(XhttpRegisterError::CapacityExceeded);
    }
    sessions.insert(
        session_id,
        XhttpSplitSession {
            ul_tx,
            last_active: now,
        },
    );
    Ok(())
}

async fn accept_xhttp(
    stream: Box<dyn AsyncReadWrite>,
    expected_path: &str,
    on_stream: StreamHandler,
) -> io::Result<()> {
    let mut h2_conn = h2::server::Builder::new()
        .initial_window_size(256 * 1024)
        .initial_connection_window_size(4 * 1024 * 1024)
        .handshake::<_, Bytes>(stream)
        .await
        .map_err(io::Error::other)?;

    let split_sessions: Arc<Mutex<HashMap<String, XhttpSplitSession>>> =
        Arc::new(Mutex::new(HashMap::new()));

    while let Some(res) = h2_conn.accept().await {
        let (req, mut respond) = match res {
            Ok(pair) => pair,
            Err(_) => break,
        };
        let path = req.uri().path().to_owned();
        if !check_path_match(expected_path, &path) {
            let resp = http::Response::builder()
                .status(http::StatusCode::NOT_FOUND)
                .body(())
                .expect("valid response");
            let _ = respond.send_response(resp, true);
            continue;
        }
        let suffix = path
            .strip_prefix(expected_path)
            .unwrap_or("")
            .trim_matches('/');

        if req.method() == http::Method::POST && suffix.is_empty() {
            // `stream-one`: single bidirectional H2 POST request/response body.
            let resp = http::Response::builder()
                .status(http::StatusCode::OK)
                .header("content-type", "application/grpc")
                .body(())
                .expect("valid response");
            let Ok(send) = respond.send_response(resp, false) else {
                continue;
            };
            let handler = Arc::clone(&on_stream);
            tokio::spawn(async move {
                handler(Box::new(H2BodyStream::new(req.into_body(), send))).await;
            });
            continue;
        }

        // Split modes (`stream-up` / `packet-up`): suffix is `<session>` (GET/POST) or `<session>/<seq>` (POST).
        let session_id = suffix
            .split('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("default")
            .to_owned();

        if req.method() == http::Method::GET {
            let (ul_tx, mut ul_rx) = mpsc::channel::<io::Result<Bytes>>(128);
            let register_res = {
                let mut sessions = split_sessions.lock();
                try_register_xhttp_session(
                    &mut sessions,
                    session_id.clone(),
                    ul_tx.clone(),
                    Instant::now(),
                    MAX_XHTTP_SESSIONS,
                    XHTTP_SESSION_IDLE_TTL,
                )
            };
            if let Err(err) = register_res {
                let status = match err {
                    XhttpRegisterError::Duplicate => http::StatusCode::CONFLICT,
                    XhttpRegisterError::CapacityExceeded => http::StatusCode::TOO_MANY_REQUESTS,
                };
                let resp = http::Response::builder()
                    .status(status)
                    .body(())
                    .expect("valid response");
                let _ = respond.send_response(resp, true);
                continue;
            }
            let resp = http::Response::builder()
                .status(http::StatusCode::OK)
                .body(())
                .expect("valid response");
            let Ok(mut send) = respond.send_response(resp, false) else {
                let mut sessions = split_sessions.lock();
                if sessions
                    .get(&session_id)
                    .is_some_and(|s| s.ul_tx.same_channel(&ul_tx))
                {
                    sessions.remove(&session_id);
                }
                continue;
            };
            let (dl_tx, mut dl_rx) = mpsc::channel::<Bytes>(128);
            let (bridge_a, bridge_b) = tokio::io::duplex(256 * 1024);
            let handler = Arc::clone(&on_stream);
            tokio::spawn(async move {
                handler(Box::new(bridge_a)).await;
            });
            let (mut br, mut bw) = tokio::io::split(bridge_b);
            tokio::spawn(async move {
                while let Some(chunk) = ul_rx.recv().await {
                    match chunk {
                        Ok(data) => {
                            if bw.write_all(&data).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let _ = bw.shutdown().await;
            });
            let sessions_ref = Arc::clone(&split_sessions);
            tokio::spawn(async move {
                let mut pump_task = tokio::spawn(async move {
                    let mut buf = vec![0u8; 16 * 1024];
                    while let Ok(n) = br.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if dl_tx.send(Bytes::copy_from_slice(&buf[..n])).await.is_err() {
                            break;
                        }
                    }
                });
                while let Some(data) = dl_rx.recv().await {
                    if send_h2_bytes(&mut send, data, false).await.is_err() {
                        break;
                    }
                }
                let _ = send.send_data(Bytes::new(), true);
                pump_task.abort();
                let _ = (&mut pump_task).await;
                let mut sessions = sessions_ref.lock();
                if sessions
                    .get(&session_id)
                    .is_some_and(|s| s.ul_tx.same_channel(&ul_tx))
                {
                    sessions.remove(&session_id);
                }
            });
        } else if req.method() == http::Method::POST {
            let now = Instant::now();
            let ul_tx = {
                let mut sessions = split_sessions.lock();
                prune_xhttp_sessions(&mut sessions, now, XHTTP_SESSION_IDLE_TTL);
                sessions.get_mut(&session_id).map(|s| {
                    s.last_active = now;
                    s.ul_tx.clone()
                })
            };
            let resp = http::Response::builder()
                .status(http::StatusCode::OK)
                .body(())
                .expect("valid response");
            let Ok(_send) = respond.send_response(resp, true) else {
                continue;
            };
            if let Some(tx) = ul_tx {
                let mut body = req.into_body();
                tokio::spawn(async move {
                    while let Some(res) = body.data().await {
                        match res {
                            Ok(chunk) => {
                                let _ = body.flow_control().release_capacity(chunk.len());
                                if !chunk.is_empty() && tx.send(Ok(chunk)).await.is_err() {
                                    break;
                                }
                            }
                            Err(err) => {
                                let _ = tx.send(Err(io::Error::other(err))).await;
                                break;
                            }
                        }
                    }
                });
            }
        }
    }
    Ok(())
}

async fn send_h2_bytes(
    send: &mut h2::SendStream<Bytes>,
    mut data: Bytes,
    end_stream: bool,
) -> io::Result<()> {
    while !data.is_empty() {
        let len = data.len().min(H2_MAX_WRITE);
        send.reserve_capacity(len);
        let cap = loop {
            match poll_fn(|cx| send.poll_capacity(cx)).await {
                Some(Ok(c)) if c > 0 => break c.min(len),
                Some(Ok(_)) => continue,
                Some(Err(e)) => return Err(io::Error::other(e)),
                None => return Err(io::Error::from(io::ErrorKind::BrokenPipe)),
            }
        };
        let chunk = data.split_to(cap);
        send.send_data(chunk, end_stream && data.is_empty())
            .map_err(io::Error::other)?;
    }
    Ok(())
}

pub(crate) struct H2BodyStream {
    recv: h2::RecvStream,
    send: h2::SendStream<Bytes>,
    read_buf: BytesMut,
    eof: bool,
    closed: bool,
}

impl std::fmt::Debug for H2BodyStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("H2BodyStream")
            .field("eof", &self.eof)
            .finish_non_exhaustive()
    }
}

impl H2BodyStream {
    pub(crate) fn new(recv: h2::RecvStream, send: h2::SendStream<Bytes>) -> Self {
        Self {
            recv,
            send,
            read_buf: BytesMut::new(),
            eof: false,
            closed: false,
        }
    }
}

impl AsyncRead for H2BodyStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.read_buf.is_empty() {
                let n = self.read_buf.len().min(buf.remaining());
                buf.put_slice(&self.read_buf[..n]);
                self.read_buf.advance(n);
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            match self.recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(err))) => return Poll::Ready(Err(io::Error::other(err))),
                Poll::Ready(Some(Ok(data))) => {
                    if !data.is_empty() {
                        let _ = self.recv.flow_control().release_capacity(data.len());
                        self.read_buf.extend_from_slice(&data);
                    }
                }
            }
        }
    }
}

impl AsyncWrite for H2BodyStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.closed {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let target = buf.len().min(H2_MAX_WRITE);
        self.send.reserve_capacity(target);
        match self.send.poll_capacity(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe))),
            Poll::Ready(Some(Err(err))) => Poll::Ready(Err(io::Error::other(err))),
            Poll::Ready(Some(Ok(cap))) => {
                let n = target.min(cap).max(1).min(buf.len());
                self.send
                    .send_data(Bytes::copy_from_slice(&buf[..n]), false)
                    .map_err(io::Error::other)?;
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.closed {
            self.closed = true;
            let _ = self.send.send_data(Bytes::new(), true);
        }
        Poll::Ready(Ok(()))
    }
}

struct ServerGrpcStream {
    recv: h2::RecvStream,
    send: h2::SendStream<Bytes>,
    frames: BytesMut,
    payload_remaining: usize,
    trailing_skip: usize,
    eof: bool,
    closed: bool,
}

impl std::fmt::Debug for ServerGrpcStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerGrpcStream")
            .field("eof", &self.eof)
            .finish_non_exhaustive()
    }
}

fn validate_grpc_frame_len(raw_len: u32) -> io::Result<usize> {
    let _ = raw_len
        .checked_add(5)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "gRPC frame length overflow"))?;
    let body_len = usize::try_from(raw_len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "gRPC frame length overflow"))?;
    let _ = 5usize
        .checked_add(body_len)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "gRPC frame length overflow"))?;
    if body_len > MAX_GRPC_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("gRPC frame body length {body_len} exceeds max {MAX_GRPC_FRAME_LEN}"),
        ));
    }
    Ok(body_len)
}

impl ServerGrpcStream {
    fn new(recv: h2::RecvStream, send: h2::SendStream<Bytes>) -> Self {
        Self {
            recv,
            send,
            frames: BytesMut::new(),
            payload_remaining: 0,
            trailing_skip: 0,
            eof: false,
            closed: false,
        }
    }

    fn consume_frames(&mut self, n: usize) {
        self.frames.advance(n);
        if n > 0 {
            let _ = self.recv.flow_control().release_capacity(n);
        }
    }

    fn parse_next_frame_header(&mut self) -> io::Result<bool> {
        if self.frames.len() < 5 {
            return Ok(false);
        }
        let raw_len = u32::from_be_bytes([
            self.frames[1],
            self.frames[2],
            self.frames[3],
            self.frames[4],
        ]);
        let body_len = validate_grpc_frame_len(raw_len)?;
        if body_len == 0 {
            self.consume_frames(5);
            return Ok(true);
        }
        if self.frames.len() < 6 {
            return Ok(false);
        }
        if self.frames[5] != 0x0a {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected gRPC protobuf field tag",
            ));
        }
        let frame_end = 5usize.checked_add(body_len).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "gRPC frame length overflow")
        })?;
        let available_end = self.frames.len().min(frame_end);
        let (data_len, hdr_len) = match parse_varint(&self.frames[6..available_end]) {
            VarintParse::Complete(val, len) => (val, len),
            VarintParse::Incomplete => {
                if self.frames.len() >= frame_end {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid gRPC protobuf varint",
                    ));
                }
                return Ok(false);
            }
            VarintParse::Invalid => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid gRPC protobuf varint",
                ));
            }
        };
        let payload_offset = 1usize.checked_add(hdr_len).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "gRPC payload length overflow")
        })?;
        let payload_end = payload_offset.checked_add(data_len).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "gRPC payload length overflow")
        })?;
        if payload_end > body_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated gRPC payload",
            ));
        }
        self.consume_frames(5 + payload_offset);
        self.payload_remaining = data_len;
        self.trailing_skip = body_len - payload_end;
        Ok(true)
    }
}

impl AsyncRead for ServerGrpcStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.payload_remaining > 0 {
                if !self.frames.is_empty() {
                    let n = self
                        .frames
                        .len()
                        .min(self.payload_remaining)
                        .min(buf.remaining());
                    buf.put_slice(&self.frames[..n]);
                    self.payload_remaining -= n;
                    self.consume_frames(n);
                    return Poll::Ready(Ok(()));
                }
            } else if self.trailing_skip > 0 {
                if !self.frames.is_empty() {
                    let n = self.frames.len().min(self.trailing_skip);
                    self.trailing_skip -= n;
                    self.consume_frames(n);
                    continue;
                }
            } else if self.parse_next_frame_header()? {
                continue;
            }

            if self.eof {
                if self.payload_remaining > 0 || self.trailing_skip > 0 || !self.frames.is_empty() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated gRPC frame",
                    )));
                }
                return Poll::Ready(Ok(()));
            }

            match self.recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.eof = true;
                }
                Poll::Ready(Some(Err(err))) => return Poll::Ready(Err(io::Error::other(err))),
                Poll::Ready(Some(Ok(data))) => {
                    if !data.is_empty() {
                        if self.frames.len().saturating_add(data.len()) > MAX_GRPC_PENDING_BYTES {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "gRPC receive buffer limit exceeded",
                            )));
                        }
                        self.frames.extend_from_slice(&data);
                    }
                }
            }
        }
    }
}

impl AsyncWrite for ServerGrpcStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.closed {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let len = buf.len().min(H2_MAX_WRITE - 16);
        let body_len = 1 + varint_len(len) + len;
        let mut msg = Vec::with_capacity(5 + body_len);
        msg.push(0);
        msg.extend_from_slice(&(body_len as u32).to_be_bytes());
        msg.push(0x0a);
        push_varint(&mut msg, len);
        msg.extend_from_slice(&buf[..len]);

        self.send.reserve_capacity(msg.len());
        match self.send.poll_capacity(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe))),
            Poll::Ready(Some(Err(err))) => Poll::Ready(Err(io::Error::other(err))),
            Poll::Ready(Some(Ok(_))) => {
                self.send
                    .send_data(Bytes::from(msg), false)
                    .map_err(io::Error::other)?;
                Poll::Ready(Ok(len))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.closed {
            self.closed = true;
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", "0".parse().expect("valid status"));
            let _ = self.send.send_trailers(trailers);
        }
        Poll::Ready(Ok(()))
    }
}

enum VarintParse {
    Complete(usize, usize),
    Incomplete,
    Invalid,
}

fn parse_varint(bytes: &[u8]) -> VarintParse {
    let mut value = 0usize;
    for (index, &byte) in bytes.iter().enumerate() {
        if index >= 10 {
            return VarintParse::Invalid;
        }
        let part = usize::from(byte & 0x7f);
        let shift = (index * 7) as u32;
        let Some(max_part) = usize::MAX.checked_shr(shift) else {
            return VarintParse::Invalid;
        };
        if part > max_part {
            return VarintParse::Invalid;
        }
        value |= part << shift;
        if byte & 0x80 == 0 {
            return VarintParse::Complete(value, index + 1);
        }
    }
    if bytes.len() >= 10 {
        VarintParse::Invalid
    } else {
        VarintParse::Incomplete
    }
}

fn push_varint(out: &mut Vec<u8>, mut value: usize) {
    while value >= 0x80 {
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn varint_len(mut value: usize) -> usize {
    let mut len = 1;
    while value >= 0x80 {
        value >>= 7;
        len += 1;
    }
    len
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    async fn echo_roundtrip(
        transport: ServerTransport,
        client_fn: impl AsyncFnOnce(Box<dyn AsyncReadWrite>),
    ) {
        let (srv_io, cli_io) = duplex(128 * 1024);
        let handler: StreamHandler = Arc::new(|mut stream| {
            Box::pin(async move {
                let mut buf = [0u8; 64];
                let n = stream.read(&mut buf).await.unwrap();
                stream.write_all(&buf[..n]).await.unwrap();
                stream.flush().await.unwrap();
                let _ = stream.shutdown().await;
            })
        });
        let srv = tokio::spawn(async move {
            transport
                .serve_connection(Box::new(srv_io), handler)
                .await
                .unwrap();
        });
        client_fn(Box::new(cli_io)).await;
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn ws_with_early_data_and_httpupgrade_roundtrip() {
        let ws = ServerTransport::Ws {
            path: "/ws".into(),
            early_data_header: Some("Sec-WebSocket-Protocol".into()),
            max_early_data: 2048,
        };
        echo_roundtrip(ws, async |cli| {
            let ed = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"early-");
            let req = http::Request::builder()
                .uri("ws://localhost/ws")
                .header("Host", "localhost")
                .header("Connection", "Upgrade")
                .header("Upgrade", "websocket")
                .header("Sec-WebSocket-Version", "13")
                .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
                .header("Sec-WebSocket-Protocol", ed)
                .body(())
                .unwrap();
            let (mut stream, _) = tokio_tungstenite::client_async(req, cli).await.unwrap();
            let msg = futures_util::StreamExt::next(&mut stream)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(msg.into_data(), b"early-".as_slice());
        })
        .await;

        let hu = ServerTransport::HttpUpgrade {
            path: "/upgrade".into(),
        };
        echo_roundtrip(hu, async |mut cli| {
            cli.write_all(
                b"GET /upgrade HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nhello",
            )
            .await
            .unwrap();
            let mut buf = [0u8; 256];
            let n = cli.read(&mut buf).await.unwrap();
            let s = String::from_utf8_lossy(&buf[..n]);
            assert!(s.starts_with("HTTP/1.1 101 Switching Protocols"));
            let pos = buf[..n].windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            let mut echoed = buf[pos + 4..n].to_vec();
            while echoed.len() < 5 {
                let m = cli.read(&mut buf).await.unwrap();
                echoed.extend_from_slice(&buf[..m]);
            }
            assert_eq!(&echoed, b"hello");
        })
        .await;
    }

    #[tokio::test]
    async fn grpc_and_h2_xhttp_roundtrip() {
        let grpc = ServerTransport::Grpc {
            path: "/GunService/Tun".into(),
        };
        echo_roundtrip(grpc, async |cli| {
            let (mut sender, conn) = h2::client::handshake(cli).await.unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            poll_fn(|cx| sender.poll_ready(cx)).await.unwrap();
            let req = http::Request::builder()
                .method(http::Method::POST)
                .uri("https://localhost/GunService/Tun")
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let (resp_fut, mut send) = sender.send_request(req, false).unwrap();
            let mut frame = vec![0u8, 0, 0, 0, 7, 0x0a, 5];
            frame.extend_from_slice(b"hello");
            send.send_data(frame.into(), true).unwrap();
            let mut resp = resp_fut.await.unwrap();
            assert_eq!(resp.status(), 200);
            let chunk = resp.body_mut().data().await.unwrap().unwrap();
            assert_eq!(&chunk[7..], b"hello");
        })
        .await;

        let xhttp = ServerTransport::Xhttp {
            path: "/xhttp".into(),
        };
        echo_roundtrip(xhttp, async |cli| {
            let (mut sender, conn) = h2::client::handshake(cli).await.unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            poll_fn(|cx| sender.poll_ready(cx)).await.unwrap();
            let req = http::Request::builder()
                .method(http::Method::POST)
                .uri("https://localhost/xhttp")
                .body(())
                .unwrap();
            let (resp_fut, mut send) = sender.send_request(req, false).unwrap();
            send.send_data(Bytes::from_static(b"xhttp-ok"), true)
                .unwrap();
            let mut resp = resp_fut.await.unwrap();
            assert_eq!(resp.status(), 200);
            let chunk = resp.body_mut().data().await.unwrap().unwrap();
            assert_eq!(&chunk[..], b"xhttp-ok");
        })
        .await;
    }

    #[test]
    fn xhttp_split_session_enforces_cap_overwrite_and_ttl() {
        let mut sessions = HashMap::new();
        let base = Instant::now();
        let ttl = Duration::from_secs(60);

        let (tx1, _rx1) = mpsc::channel(4);
        assert_eq!(
            try_register_xhttp_session(&mut sessions, "s1".into(), tx1, base, 2, ttl),
            Ok(())
        );

        // Rejects overwriting an active session with the same session ID.
        let (tx1_dup, _rx1_dup) = mpsc::channel(4);
        assert_eq!(
            try_register_xhttp_session(
                &mut sessions,
                "s1".into(),
                tx1_dup,
                base + Duration::from_secs(1),
                2,
                ttl,
            ),
            Err(XhttpRegisterError::Duplicate)
        );

        // Second distinct session fills the cap of 2.
        let (tx2, _rx2) = mpsc::channel(4);
        assert_eq!(
            try_register_xhttp_session(&mut sessions, "s2".into(), tx2, base, 2, ttl),
            Ok(())
        );

        // Third distinct session exceeds the cap while both are active.
        let (tx3, _rx3) = mpsc::channel(4);
        assert_eq!(
            try_register_xhttp_session(
                &mut sessions,
                "s3".into(),
                tx3,
                base + Duration::from_secs(10),
                2,
                ttl,
            ),
            Err(XhttpRegisterError::CapacityExceeded)
        );

        // After idle TTL elapses, stale sessions are pruned and new registration succeeds.
        let (tx3_retry, _rx3_retry) = mpsc::channel(4);
        assert_eq!(
            try_register_xhttp_session(
                &mut sessions,
                "s3".into(),
                tx3_retry,
                base + ttl + Duration::from_secs(1),
                2,
                ttl,
            ),
            Ok(())
        );
        assert_eq!(sessions.len(), 1);
        assert!(sessions.contains_key("s3"));
    }

    #[test]
    fn grpc_validate_frame_len_rejects_oversized_and_overflow() {
        assert_eq!(validate_grpc_frame_len(0).unwrap(), 0);
        assert_eq!(
            validate_grpc_frame_len(MAX_GRPC_FRAME_LEN as u32).unwrap(),
            MAX_GRPC_FRAME_LEN
        );
        let oversized = validate_grpc_frame_len((MAX_GRPC_FRAME_LEN + 1) as u32).unwrap_err();
        assert_eq!(oversized.kind(), io::ErrorKind::InvalidData);
        let overflow_max = validate_grpc_frame_len(u32::MAX).unwrap_err();
        assert_eq!(overflow_max.kind(), io::ErrorKind::InvalidData);
        let overflow_boundary = validate_grpc_frame_len(u32::MAX - 4).unwrap_err();
        assert_eq!(overflow_boundary.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn grpc_stream_rejects_oversized_body_len() {
        let grpc = ServerTransport::Grpc {
            path: "/GunService/Tun".into(),
        };
        let (srv_io, cli_io) = duplex(64 * 1024);
        let (err_tx, mut err_rx) = mpsc::channel::<io::ErrorKind>(1);
        let handler: StreamHandler = Arc::new(move |mut stream| {
            let err_tx = err_tx.clone();
            Box::pin(async move {
                let mut buf = [0u8; 64];
                if let Err(err) = stream.read(&mut buf).await {
                    let _ = err_tx.send(err.kind()).await;
                }
            })
        });
        let srv = tokio::spawn(async move {
            let _ = grpc.serve_connection(Box::new(srv_io), handler).await;
        });

        let (mut sender, conn) = h2::client::handshake(cli_io).await.unwrap();
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });
        poll_fn(|cx| sender.poll_ready(cx)).await.unwrap();
        let req = http::Request::builder()
            .method(http::Method::POST)
            .uri("https://localhost/GunService/Tun")
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let (resp_fut, mut send) = sender.send_request(req, false).unwrap();
        let mut bad_header = [0u8; 5];
        bad_header[1..5].copy_from_slice(&((MAX_GRPC_FRAME_LEN + 1) as u32).to_be_bytes());
        send.send_data(Bytes::copy_from_slice(&bad_header), true)
            .unwrap();

        let kind = err_rx.recv().await.expect("expected InvalidData error");
        assert_eq!(kind, io::ErrorKind::InvalidData);
        drop(resp_fut);
        drop(send);
        drop(sender);
        conn_task.abort();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), srv).await;
    }
}
