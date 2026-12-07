//! HTTP and HTTPS CONNECT outbound handler (HTTP/1.1 and HTTP/2).

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::{Buf, Bytes};
use futures_util::future::poll_fn;
use honk_config::node::{HttpConfig, Node};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tracing::debug;

use super::transport::{MaybeTls, PrependStream, maybe_tls_wrap_concrete, read_http1_head};
use super::{
    AsyncReadWrite, ProbeableOutbound, ProxyStream, TcpOutbound, TunnelDialOptions,
    TunnelUnsupported,
};

/// HTTP/HTTPS CONNECT proxy handler supporting HTTP/1.1 and HTTP/2.
#[derive(Default)]
pub struct HttpProxyHandler;

impl HttpProxyHandler {
    pub fn new() -> Self {
        Self
    }
}

pub(super) struct AbortOnDrop(pub(super) Option<tokio::task::AbortHandle>);

impl fmt::Debug for AbortOnDrop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AbortOnDrop").finish_non_exhaustive()
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct H2FlushState {
    write_gen: AtomicU64,
    flushed_gen: AtomicU64,
    driver_exited: AtomicBool,
    waiters: parking_lot::Mutex<Vec<Waker>>,
}

impl H2FlushState {
    fn bump(&self) -> u64 {
        self.write_gen.fetch_add(1, Ordering::SeqCst) + 1
    }

    fn poll_flushed(&self, target_gen: u64, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.flushed_gen.load(Ordering::SeqCst) >= target_gen {
            return Poll::Ready(Ok(()));
        }
        if self.driver_exited.load(Ordering::SeqCst) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP/2 connection closed before flush",
            )));
        }
        self.waiters.lock().push(cx.waker().clone());
        if self.flushed_gen.load(Ordering::SeqCst) >= target_gen {
            return Poll::Ready(Ok(()));
        }
        if self.driver_exited.load(Ordering::SeqCst) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP/2 connection closed before flush",
            )));
        }
        Poll::Pending
    }

    fn wake_all(&self) {
        let waiters: Vec<Waker> = std::mem::take(&mut *self.waiters.lock());
        for waker in waiters {
            waker.wake();
        }
    }
}

pub(super) struct H2FlushDriverGuard(pub(super) Arc<H2FlushState>);

impl Drop for H2FlushDriverGuard {
    fn drop(&mut self) {
        self.0.driver_exited.store(true, Ordering::SeqCst);
        self.0.wake_all();
    }
}

pub(super) struct H2FlushTrackIo {
    inner: Box<dyn AsyncReadWrite>,
    state: Arc<H2FlushState>,
    written_gen: u64,
}

impl H2FlushTrackIo {
    pub(super) fn new(inner: Box<dyn AsyncReadWrite>) -> (Self, Arc<H2FlushState>) {
        let state = Arc::new(H2FlushState::default());
        (
            Self {
                inner,
                state: Arc::clone(&state),
                written_gen: 0,
            },
            state,
        )
    }
}

impl AsyncRead for H2FlushTrackIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for H2FlushTrackIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.written_gen = self
            .written_gen
            .max(self.state.write_gen.load(Ordering::SeqCst));
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let target = self.written_gen;
        ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
        self.state.flushed_gen.fetch_max(target, Ordering::SeqCst);
        self.state.wake_all();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let target = self.written_gen;
        ready!(Pin::new(&mut self.inner).poll_shutdown(cx))?;
        self.state.flushed_gen.fetch_max(target, Ordering::SeqCst);
        self.state.wake_all();
        Poll::Ready(Ok(()))
    }
}

#[derive(Debug)]
pub(super) struct H2ConnectStream {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    current: Bytes,
    write_closed: bool,
    target_gen: u64,
    flush: Option<Arc<H2FlushState>>,
    _driver: AbortOnDrop,
}

impl H2ConnectStream {
    pub(super) fn new(
        send: h2::SendStream<Bytes>,
        recv: h2::RecvStream,
        flush: Option<Arc<H2FlushState>>,
        driver: Option<tokio::task::AbortHandle>,
    ) -> Self {
        Self {
            send,
            recv,
            current: Bytes::new(),
            write_closed: false,
            target_gen: 0,
            flush,
            _driver: AbortOnDrop(driver),
        }
    }
}

impl Drop for H2ConnectStream {
    fn drop(&mut self) {
        if !self.write_closed {
            self.send.send_reset(h2::Reason::CANCEL);
        }
    }
}

fn h2_io_error(error: h2::Error) -> io::Error {
    if let Some(io) = error.get_io() {
        return io::Error::new(io.kind(), error);
    }
    io::Error::new(io::ErrorKind::BrokenPipe, error)
}

impl AsyncRead for H2ConnectStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !self.current.is_empty() {
                let n = self.current.len().min(buf.remaining());
                buf.put_slice(&self.current[..n]);
                self.current.advance(n);
                let _ = self.recv.flow_control().release_capacity(n);
                return Poll::Ready(Ok(()));
            }
            match ready!(self.recv.poll_data(cx)) {
                Some(Ok(chunk)) => {
                    if !chunk.is_empty() {
                        self.current = chunk;
                    }
                }
                Some(Err(error)) => return Poll::Ready(Err(h2_io_error(error))),
                None => return Poll::Ready(Ok(())),
            }
        }
    }
}

impl AsyncWrite for H2ConnectStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            self.send.reserve_capacity(buf.len());
            match ready!(self.send.poll_capacity(cx)) {
                None => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
                Some(Err(error)) => return Poll::Ready(Err(h2_io_error(error))),
                Some(Ok(0)) => continue,
                Some(Ok(cap)) => {
                    let n = cap.min(buf.len());
                    let next_gen = self.flush.as_ref().map_or(0, |f| f.bump());
                    self.send
                        .send_data(Bytes::copy_from_slice(&buf[..n]), false)
                        .map_err(h2_io_error)?;
                    self.target_gen = next_gen;
                    return Poll::Ready(Ok(n));
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(flush) = &self.flush
            && self.target_gen != 0
        {
            return flush.poll_flushed(self.target_gen, cx);
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_closed {
            let next_gen = self.flush.as_ref().map_or(0, |f| f.bump());
            self.send
                .send_data(Bytes::new(), true)
                .map_err(h2_io_error)?;
            self.target_gen = next_gen;
            self.write_closed = true;
        }
        if let Some(flush) = &self.flush
            && self.target_gen != 0
        {
            return flush.poll_flushed(self.target_gen, cx);
        }
        Poll::Ready(Ok(()))
    }
}

pub(super) fn format_authority(
    target: SocketAddr,
    target_domain: Option<&str>,
    resolve_hostname: bool,
) -> String {
    if !resolve_hostname && let Some(domain) = target_domain.filter(|d| !d.trim().is_empty()) {
        let trimmed = domain.trim();
        let unbracketed = trimmed.trim_start_matches('[').trim_end_matches(']');
        if unbracketed.parse::<IpAddr>().is_ok() && unbracketed.contains(':') {
            return format!("[{unbracketed}]:{}", target.port());
        }
        return format!("{trimmed}:{}", target.port());
    }
    target.to_string()
}

pub(super) fn basic_auth_header(username: Option<&str>, password: Option<&str>) -> Option<String> {
    if username.is_none() && password.is_none() {
        return None;
    }
    let user = username.unwrap_or("");
    let pass = password.unwrap_or("");
    let encoded = BASE64.encode(format!("{user}:{pass}").as_bytes());
    Some(format!("Basic {encoded}"))
}

fn basic_auth_value(config: &HttpConfig) -> Option<String> {
    basic_auth_header(config.username.as_deref(), config.password.as_deref())
}

fn select_use_h2(config: &HttpConfig, negotiated_alpn: Option<&[u8]>) -> anyhow::Result<bool> {
    if config.tls.enabled {
        match config.http_version.as_deref() {
            Some("h2") => {
                anyhow::ensure!(
                    matches!(negotiated_alpn, Some(b"h2") | None),
                    "HTTP proxy requires HTTP/2, but server negotiated non-h2 ALPN"
                );
                Ok(true)
            }
            Some("http/1.1") => {
                anyhow::ensure!(
                    negotiated_alpn != Some(b"h2"),
                    "HTTP proxy requires HTTP/1.1, but server negotiated h2 ALPN"
                );
                Ok(false)
            }
            _ => Ok(negotiated_alpn == Some(b"h2")),
        }
    } else {
        Ok(config.http_version.as_deref() == Some("h2"))
    }
}

async fn connect_http1(
    mut stream: Box<dyn AsyncReadWrite>,
    authority: &str,
    config: &HttpConfig,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\n");
    let has_custom_host = config
        .headers
        .keys()
        .any(|name| name.eq_ignore_ascii_case("host"));
    if !has_custom_host {
        req.push_str("Host: ");
        req.push_str(authority);
        req.push_str("\r\n");
    }
    if let Some(auth) = basic_auth_value(config) {
        req.push_str("Proxy-Authorization: ");
        req.push_str(&auth);
        req.push_str("\r\n");
    }
    for (name, value) in &config.headers {
        anyhow::ensure!(
            http::header::HeaderName::from_bytes(name.as_bytes()).is_ok()
                && http::header::HeaderValue::from_str(value).is_ok()
                && !value.bytes().any(|byte| byte < 32 || byte == 127),
            "HTTP CONNECT custom header is invalid"
        );
        req.push_str(name);
        req.push_str(": ");
        req.push_str(value);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let head = read_http1_head(&mut stream, "HTTP CONNECT").await?;
    anyhow::ensure!(
        (200..300).contains(&head.status_code),
        "HTTP CONNECT rejected with status {}",
        head.status_code
    );
    Ok(Box::new(PrependStream {
        head: head.trailing,
        inner: stream,
    }))
}

pub(super) async fn open_h2_connect_stream(
    client: &mut h2::client::SendRequest<Bytes>,
    authority: &str,
    auth: Option<&str>,
    headers: &std::collections::BTreeMap<String, String>,
    extra_headers: &[(&str, &str)],
    flush: Option<Arc<H2FlushState>>,
    driver: Option<tokio::task::AbortHandle>,
) -> anyhow::Result<(http::HeaderMap, H2ConnectStream)> {
    poll_fn(|cx| client.poll_ready(cx)).await?;

    let mut builder = http::Request::builder()
        .method(http::Method::CONNECT)
        .version(http::Version::HTTP_2)
        .uri(authority);
    if let Some(auth) = auth {
        let mut value = http::HeaderValue::from_str(auth)
            .map_err(|_| anyhow::anyhow!("invalid HTTP CONNECT credentials"))?;
        value.set_sensitive(true);
        builder = builder.header(http::header::PROXY_AUTHORIZATION, value);
    }
    for (name, value) in headers {
        let header_name = http::header::HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| anyhow::anyhow!("invalid HTTP CONNECT header name"))?;
        let header_value = http::header::HeaderValue::from_str(value)
            .map_err(|_| anyhow::anyhow!("invalid HTTP CONNECT header value"))?;
        builder = builder.header(header_name, header_value);
    }
    for (name, value) in extra_headers {
        let header_name = http::header::HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| anyhow::anyhow!("invalid HTTP CONNECT extra header name"))?;
        let header_value = http::header::HeaderValue::from_str(value)
            .map_err(|_| anyhow::anyhow!("invalid HTTP CONNECT extra header value"))?;
        builder = builder.header(header_name, header_value);
    }
    let request = builder
        .body(())
        .map_err(|e| anyhow::anyhow!("failed to build HTTP/2 CONNECT request: {e}"))?;
    let (response_fut, send) = client.send_request(request, false)?;
    let response = response_fut.await?;
    let status = response.status();
    anyhow::ensure!(
        status.is_success(),
        "HTTP/2 CONNECT rejected with status {}",
        status.as_u16()
    );
    let (parts, recv) = response.into_parts();
    Ok((
        parts.headers,
        H2ConnectStream::new(send, recv, flush, driver),
    ))
}

async fn connect_http2(
    stream: Box<dyn AsyncReadWrite>,
    authority: &str,
    config: &HttpConfig,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    let (tracked, flush_state) = H2FlushTrackIo::new(stream);
    let (mut client, connection) = h2::client::handshake(tracked).await?;
    let flush_driver = Arc::clone(&flush_state);
    let driver = crate::runtime::spawn_owned(async move {
        let _guard = H2FlushDriverGuard(flush_driver);
        let _ = connection.await;
    })
    .ok_or_else(|| anyhow::anyhow!("HTTP/2 connection driver task owner is closed"))?;
    let mut abort_guard = AbortOnDrop(Some(driver));
    let auth = basic_auth_value(config);
    let (_, mut h2_stream) = open_h2_connect_stream(
        &mut client,
        authority,
        auth.as_deref(),
        &config.headers,
        &[],
        Some(flush_state),
        None,
    )
    .await?;
    h2_stream._driver = AbortOnDrop(abort_guard.0.take());
    Ok(Box::new(h2_stream))
}

async fn connect_tunnel(
    stream: Box<dyn AsyncReadWrite>,
    negotiated_alpn: Option<&[u8]>,
    target: SocketAddr,
    target_domain: Option<&str>,
    config: &HttpConfig,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    let authority = format_authority(target, target_domain, config.resolve_hostname);
    if select_use_h2(config, negotiated_alpn)? {
        connect_http2(stream, &authority, config).await
    } else {
        connect_http1(stream, &authority, config).await
    }
}

#[async_trait]
impl TcpOutbound for HttpProxyHandler {
    fn confirms_target_on_open(&self) -> bool {
        true
    }

    async fn dial(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        let addr = format!("{}:{}", node.host(), node.port);
        debug!("HTTP CONNECT: connecting to {} for target {}", addr, target);
        let stream = crate::util::connect_proxy(&addr, connect_timeout).await?;
        self.dial_with_tcp(node, target, target_domain, stream, connect_timeout)
            .await
    }

    async fn dial_with_tcp(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        tcp: TcpStream,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        let config = node
            .http()
            .ok_or_else(|| anyhow::anyhow!("expected Http outbound config"))?;
        node.validate_protocol()?;
        let (stream, negotiated_alpn): (Box<dyn AsyncReadWrite>, Option<Vec<u8>>) =
            match tokio::time::timeout(
                connect_timeout,
                maybe_tls_wrap_concrete(node, Some(tcp), connect_timeout),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP CONNECT TLS timeout"))??
            {
                MaybeTls::Tls(tls_stream) => {
                    let alpn = tls_stream
                        .ssl()
                        .selected_alpn_protocol()
                        .map(<[u8]>::to_vec);
                    (Box::new(crate::tls::TlsBatchStream::new(tls_stream)), alpn)
                }
                MaybeTls::Plain(plain) => (plain, None),
            };
        let wrapped = tokio::time::timeout(
            connect_timeout,
            connect_tunnel(
                stream,
                negotiated_alpn.as_deref(),
                target,
                target_domain,
                config,
            ),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP CONNECT handshake timeout"))??;
        Ok(ProxyStream {
            stream: wrapped,
            target_addr: target,
            target_domain: target_domain.map(str::to_owned),
        })
    }

    async fn dial_over(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        carrier: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        target_domain: Option<&str>,
        options: TunnelDialOptions,
    ) -> anyhow::Result<ProxyStream> {
        let node = runtime.node.as_ref();
        let config = node
            .http()
            .ok_or_else(|| anyhow::anyhow!("expected Http outbound config"))?;
        node.validate_protocol()?;
        if node
            .tls()
            .is_some_and(|tls| tls.effective_reality_public_key().ok().flatten().is_some())
        {
            return Err(TunnelUnsupported("http reality").into());
        }
        let (stream, negotiated_alpn): (Box<dyn AsyncReadWrite>, Option<Vec<u8>>) = if config
            .tls
            .enabled
        {
            let connector = crate::tls::build_connector(node)?;
            let server_name = node.tls_server_name();
            if connector.discovers_ech(&server_name) {
                return Err(TunnelUnsupported("tls ech discovery").into());
            }
            let tls_stream = tokio::time::timeout(
                options.connect_timeout,
                connector.connect(&server_name, carrier),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP CONNECT TLS timeout"))??;
            let alpn = tls_stream
                .ssl()
                .selected_alpn_protocol()
                .map(<[u8]>::to_vec);
            (Box::new(crate::tls::BatchRead::new(tls_stream)), alpn)
        } else {
            (carrier, None)
        };
        let wrapped = tokio::time::timeout(
            options.connect_timeout,
            connect_tunnel(
                stream,
                negotiated_alpn.as_deref(),
                target,
                target_domain,
                config,
            ),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP CONNECT handshake timeout"))??;
        Ok(ProxyStream {
            stream: wrapped,
            target_addr: target,
            target_domain: target_domain.map(str::to_owned),
        })
    }
}

#[async_trait]
impl ProbeableOutbound for HttpProxyHandler {}

#[cfg(test)]
mod tests;
