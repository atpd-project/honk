#![cfg_attr(test, allow(clippy::clone_on_ref_ptr, clippy::redundant_clone))]
//! HTTP and HTTPS CONNECT outbound protocol (HTTP/1.1, HTTP/2, and HTTP/3).

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::{Buf, Bytes};
use futures_util::future::poll_fn;
use honk_adapter::{AsyncReadWrite, TunnelUnsupported};
use honk_config::node::{HttpConfig, Node};
use honk_transport::ProxyStream;
use honk_transport::error::quic_carrier_io_error;
use honk_transport::h3_wire::h3::{
    H3_STREAM_QPACK_DECODER, H3_STREAM_QPACK_ENCODER, client_preface, h3_headers_frame,
    qpack_encode_request_fields, read_h3_response_headers,
};
use honk_transport::h3_wire::varint::write_varint;
use honk_transport::stream::{PrependStream, read_http1_head};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tracing::debug;

pub use honk_transport::tasks::AbortOnDrop;

#[derive(Debug, Default)]
pub struct H2FlushState {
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

pub struct H2FlushDriverGuard(pub Arc<H2FlushState>);

impl Drop for H2FlushDriverGuard {
    fn drop(&mut self) {
        self.0.driver_exited.store(true, Ordering::SeqCst);
        self.0.wake_all();
    }
}

pub struct H2FlushTrackIo {
    inner: Box<dyn AsyncReadWrite>,
    state: Arc<H2FlushState>,
    written_gen: u64,
}

impl H2FlushTrackIo {
    pub fn new(inner: Box<dyn AsyncReadWrite>) -> (Self, Arc<H2FlushState>) {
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
pub struct H2ConnectStream {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    current: Bytes,
    write_closed: bool,
    target_gen: u64,
    flush: Option<Arc<H2FlushState>>,
    _driver: AbortOnDrop,
}

impl H2ConnectStream {
    pub fn new(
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

pub fn format_authority(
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

pub fn basic_auth_header(username: Option<&str>, password: Option<&str>) -> Option<String> {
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

/// Shared QUIC/HTTP/3 session used by HTTP/3 CONNECT and NaiveProxy over QUIC.
#[derive(Debug)]
pub struct H3Session {
    conn: quinn::Connection,
    _endpoint: quinn::Endpoint,
    _control: quinn::SendStream,
    _qpack_enc: quinn::SendStream,
    _qpack_dec: quinn::SendStream,
    _uni_drain: AbortOnDrop,
}

impl H3Session {
    pub fn is_ready(&self) -> bool {
        self.conn.close_reason().is_none()
    }

    pub fn close_now(&self) {
        self.conn.close(quinn::VarInt::from_u32(0), b"closed");
    }
}

#[derive(Debug)]
enum H3ReadState {
    Header {
        is_type: bool,
        stage: [u8; 8],
        len: usize,
    },
    Data(u64),
    Skip(u64),
}

/// HTTP/3 `CONNECT` bidirectional stream framing payloads as HTTP/3 `DATA` frames (`0x00`).
pub struct H3ConnectStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    read_state: H3ReadState,
    write_buf: Vec<u8>,
    write_off: usize,
    shutting_down: bool,
    _session: Option<Arc<H3Session>>,
}

impl std::fmt::Debug for H3ConnectStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("H3ConnectStream").finish_non_exhaustive()
    }
}

impl H3ConnectStream {
    pub fn new(
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        session: Option<Arc<H3Session>>,
    ) -> Self {
        Self {
            send,
            recv,
            read_state: H3ReadState::Header {
                is_type: true,
                stage: [0u8; 8],
                len: 0,
            },
            write_buf: Vec::new(),
            write_off: 0,
            shutting_down: false,
            _session: session,
        }
    }

    fn poll_drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_off < self.write_buf.len() {
            let n = ready!(AsyncWrite::poll_write(
                Pin::new(&mut self.send),
                cx,
                &self.write_buf[self.write_off..],
            ))
            .map_err(quic_carrier_io_error)?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "H3 CONNECT stream write zero",
                )));
            }
            self.write_off += n;
        }
        self.write_buf.clear();
        self.write_off = 0;
        Poll::Ready(Ok(()))
    }
}

fn decode_varint_prefix(buf: &[u8]) -> Option<u64> {
    let first = *buf.first()?;
    let need = 1usize << (first >> 6);
    if buf.len() < need {
        return None;
    }
    let mut v = u64::from(first & 0x3f);
    for &b in &buf[1..need] {
        v = (v << 8) | u64::from(b);
    }
    Some(v)
}

impl AsyncRead for H3ConnectStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            match self.read_state {
                H3ReadState::Header {
                    is_type,
                    mut stage,
                    mut len,
                } => {
                    let target_len = if len == 0 {
                        1
                    } else {
                        1usize << (stage[0] >> 6)
                    };
                    while len < target_len {
                        let mut one = [0u8; 1];
                        let mut rb = ReadBuf::new(&mut one);
                        ready!(AsyncRead::poll_read(Pin::new(&mut self.recv), cx, &mut rb))
                            .map_err(quic_carrier_io_error)?;
                        if rb.filled().is_empty() {
                            return Poll::Ready(Ok(()));
                        }
                        stage[len] = one[0];
                        len += 1;
                    }
                    let Some(val) = decode_varint_prefix(&stage[..len]) else {
                        self.read_state = H3ReadState::Header {
                            is_type,
                            stage,
                            len,
                        };
                        continue;
                    };
                    if is_type {
                        self.read_state = H3ReadState::Header {
                            is_type: false,
                            stage: [0u8; 8],
                            len: 0,
                        };
                        // Track frame type inside `Skip` vs `Data` via temporary zero? Store frame_type cleanly:
                        if val == 0x00 {
                            // DATA frame: read length next and transition to Data(frame_len).
                            // Use Header with `stage[0]` sentinel or decode inline!
                            let mut lstage = [0u8; 8];
                            let mut llen = 0usize;
                            loop {
                                let ltarget = if llen == 0 {
                                    1
                                } else {
                                    1usize << (lstage[0] >> 6)
                                };
                                if llen >= ltarget {
                                    break;
                                }
                                let mut one = [0u8; 1];
                                let mut rb = ReadBuf::new(&mut one);
                                match AsyncRead::poll_read(Pin::new(&mut self.recv), cx, &mut rb) {
                                    Poll::Pending => {
                                        self.read_state = H3ReadState::Header {
                                            is_type: false,
                                            stage: lstage,
                                            len: llen,
                                        };
                                        return Poll::Pending;
                                    }
                                    Poll::Ready(Err(e)) => {
                                        return Poll::Ready(Err(quic_carrier_io_error(e)));
                                    }
                                    Poll::Ready(Ok(())) if rb.filled().is_empty() => {
                                        return Poll::Ready(Ok(()));
                                    }
                                    Poll::Ready(Ok(())) => {
                                        lstage[llen] = one[0];
                                        llen += 1;
                                    }
                                }
                            }
                            let flen = decode_varint_prefix(&lstage[..llen]).unwrap_or(0);
                            self.read_state = if flen == 0 {
                                H3ReadState::Header {
                                    is_type: true,
                                    stage: [0u8; 8],
                                    len: 0,
                                }
                            } else {
                                H3ReadState::Data(flen)
                            };
                        } else {
                            self.read_state = H3ReadState::Header {
                                is_type: false,
                                stage: [0u8; 8],
                                len: 0,
                            };
                            let mut lstage = [0u8; 8];
                            let mut llen = 0usize;
                            loop {
                                let ltarget = if llen == 0 {
                                    1
                                } else {
                                    1usize << (lstage[0] >> 6)
                                };
                                if llen >= ltarget {
                                    break;
                                }
                                let mut one = [0u8; 1];
                                let mut rb = ReadBuf::new(&mut one);
                                match AsyncRead::poll_read(Pin::new(&mut self.recv), cx, &mut rb) {
                                    Poll::Pending => {
                                        // Unknown non-DATA frame partial length; fall back safely.
                                        self.read_state = H3ReadState::Skip(0);
                                        return Poll::Pending;
                                    }
                                    Poll::Ready(Err(e)) => {
                                        return Poll::Ready(Err(quic_carrier_io_error(e)));
                                    }
                                    Poll::Ready(Ok(())) if rb.filled().is_empty() => {
                                        return Poll::Ready(Ok(()));
                                    }
                                    Poll::Ready(Ok(())) => {
                                        lstage[llen] = one[0];
                                        llen += 1;
                                    }
                                }
                            }
                            let flen = decode_varint_prefix(&lstage[..llen]).unwrap_or(0);
                            self.read_state = if flen == 0 {
                                H3ReadState::Header {
                                    is_type: true,
                                    stage: [0u8; 8],
                                    len: 0,
                                }
                            } else {
                                H3ReadState::Skip(flen)
                            };
                        }
                    } else {
                        // Resumed DATA length reading.
                        self.read_state = if val == 0 {
                            H3ReadState::Header {
                                is_type: true,
                                stage: [0u8; 8],
                                len: 0,
                            }
                        } else {
                            H3ReadState::Data(val)
                        };
                    }
                }
                H3ReadState::Data(rem) => {
                    let max_take = usize::try_from(rem)
                        .unwrap_or(usize::MAX)
                        .min(buf.remaining());
                    let before = buf.filled().len();
                    let mut limited = buf.take(max_take);
                    ready!(AsyncRead::poll_read(
                        Pin::new(&mut self.recv),
                        cx,
                        &mut limited
                    ))
                    .map_err(quic_carrier_io_error)?;
                    let got = limited.filled().len();
                    unsafe {
                        buf.assume_init(before + got);
                    }
                    buf.set_filled(before + got);
                    if got == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    let left = rem - got as u64;
                    self.read_state = if left == 0 {
                        H3ReadState::Header {
                            is_type: true,
                            stage: [0u8; 8],
                            len: 0,
                        }
                    } else {
                        H3ReadState::Data(left)
                    };
                    return Poll::Ready(Ok(()));
                }
                H3ReadState::Skip(rem) => {
                    let mut scratch = [0u8; 512];
                    let take = usize::try_from(rem)
                        .unwrap_or(usize::MAX)
                        .min(scratch.len());
                    let mut rb = ReadBuf::new(&mut scratch[..take]);
                    ready!(AsyncRead::poll_read(Pin::new(&mut self.recv), cx, &mut rb))
                        .map_err(quic_carrier_io_error)?;
                    let got = rb.filled().len();
                    if got == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    let left = rem - got as u64;
                    self.read_state = if left == 0 {
                        H3ReadState::Header {
                            is_type: true,
                            stage: [0u8; 8],
                            len: 0,
                        }
                    } else {
                        H3ReadState::Skip(left)
                    };
                }
            }
        }
    }
}

impl AsyncWrite for H3ConnectStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.shutting_down {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "H3 CONNECT stream closed",
            )));
        }
        ready!(self.poll_drain_write(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk = buf.len().min(32 * 1024);
        self.write_buf.reserve(1 + 8 + chunk);
        write_varint(&mut self.write_buf, 0x00); // H3_FRAME_DATA
        write_varint(&mut self.write_buf, chunk as u64);
        self.write_buf.extend_from_slice(&buf[..chunk]);
        self.write_off = 0;
        let _ = self.poll_drain_write(cx)?;
        Poll::Ready(Ok(chunk))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain_write(cx))?;
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx).map_err(quic_carrier_io_error)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.shutting_down = true;
        ready!(self.poll_drain_write(cx))?;
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx).map_err(quic_carrier_io_error)
    }
}

pub async fn dial_h3_session(
    node: &Node,
    cc: Option<&str>,
    connect_timeout: Duration,
) -> anyhow::Result<Arc<H3Session>> {
    node.validate_protocol()?;
    let opts = honk_transport::quic::QuicClientOptions {
        congestion: cc.map(|c| honk_transport::quic::congestion_factory(Some(c))),
        keep_alive: Some(Duration::from_secs(10)),
        ..Default::default()
    };
    let client_cfg = honk_transport::quic::client_config(node, &[b"h3"], opts).await?;
    let resolution = honk_transport::bootstrap::resolve(node.host());
    let (resolved, selection) =
        honk_transport::flow_observation::observe_resolution(resolution).await;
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
    let server_name = node.tls_server_name().into_owned();
    let (conn, endpoint) =
        honk_transport::address_race::race_resolved_addrs(&addrs, |server_addr| {
            let dial_config = client_cfg.clone();
            let server_name = server_name.clone();
            let selection = selection.as_ref();
            async move {
                let dialer =
                    honk_transport::dialer::OutboundDialer::from_node(node, connect_timeout);
                let endpoint = dialer.quic_endpoint(server_addr.is_ipv6(), 1252)?;
                if let Some(selection) = selection {
                    selection.selected_ip(server_addr.ip());
                }
                let connecting = endpoint.connect_with(dial_config, server_addr, &server_name)?;
                let conn = tokio::time::timeout(connect_timeout, connecting)
                    .await
                    .map_err(|_| anyhow::anyhow!("H3 connect to {server_addr} timed out"))??;
                Ok::<_, anyhow::Error>((conn, endpoint))
            }
        })
        .await
        .ok_or_else(|| anyhow::anyhow!("resolve {}:{}: no addresses", node.host(), node.port))??;

    honk_transport::flow_observation::milestone(
        honk_transport::flow_observation::Milestone::TransportReady,
    );

    let mut control = conn.open_uni().await?;
    control.write_all(&client_preface()).await?;
    let mut qpack_enc = conn.open_uni().await?;
    qpack_enc
        .write_all(&[H3_STREAM_QPACK_ENCODER as u8])
        .await?;
    let mut qpack_dec = conn.open_uni().await?;
    qpack_dec
        .write_all(&[H3_STREAM_QPACK_DECODER as u8])
        .await?;

    let uni_conn = conn.clone();
    let uni_handle = honk_transport::tasks::spawn_owned(async move {
        while let Ok(mut recv) = uni_conn.accept_uni().await {
            let mut buf = [0u8; 512];
            while matches!(recv.read(&mut buf).await, Ok(Some(_))) {}
        }
    });

    Ok(Arc::new(H3Session {
        conn,
        _endpoint: endpoint,
        _control: control,
        _qpack_enc: qpack_enc,
        _qpack_dec: qpack_dec,
        _uni_drain: AbortOnDrop(uni_handle),
    }))
}

pub async fn open_h3_connect_stream(
    session: &Arc<H3Session>,
    authority: &str,
    auth: Option<&str>,
    headers: &std::collections::BTreeMap<String, String>,
    extra_headers: &[(&str, &str)],
) -> anyhow::Result<(http::HeaderMap, H3ConnectStream)> {
    let (mut send, mut recv) = session.conn.open_bi().await?;
    let mut fields: Vec<(&str, &str)> = vec![(":method", "CONNECT"), (":authority", authority)];
    if let Some(auth) = auth {
        fields.push(("proxy-authorization", auth));
    }
    for (name, value) in headers {
        anyhow::ensure!(
            http::header::HeaderName::from_bytes(name.as_bytes()).is_ok()
                && http::header::HeaderValue::from_str(value).is_ok(),
            "HTTP/3 CONNECT invalid header"
        );
        fields.push((name.as_str(), value.as_str()));
    }
    for (name, value) in extra_headers {
        fields.push((name, value));
    }
    let section = qpack_encode_request_fields(&fields);
    send.write_all(&h3_headers_frame(&section)).await?;

    let resp_fields = read_h3_response_headers(&mut recv).await?;
    let status: u16 = resp_fields
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(":status"))
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    anyhow::ensure!(
        (200..300).contains(&status),
        "HTTP/3 CONNECT rejected with status {status}"
    );
    let mut header_map = http::HeaderMap::new();
    for (k, v) in resp_fields {
        if !k.starts_with(':')
            && let (Ok(hn), Ok(hv)) = (
                http::header::HeaderName::from_bytes(k.as_bytes()),
                http::header::HeaderValue::from_str(&v),
            )
        {
            header_map.append(hn, hv);
        }
    }
    Ok((
        header_map,
        H3ConnectStream::new(send, recv, Some(Arc::clone(session))),
    ))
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

pub async fn open_h2_connect_stream(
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
    let driver = honk_transport::tasks::spawn_owned(async move {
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

/// Dial an HTTP/HTTPS/HTTP3 CONNECT proxy node.
pub async fn dial(
    node: &Node,
    target: SocketAddr,
    target_domain: Option<&str>,
    connect_timeout: Duration,
    retain_error: fn(&io::Error) -> Option<io::Error>,
) -> anyhow::Result<ProxyStream> {
    let config = node
        .http()
        .ok_or_else(|| anyhow::anyhow!("expected Http outbound config"))?;
    if config.http_version.as_deref() == Some("h3") {
        let authority = format_authority(target, target_domain, config.resolve_hostname);
        let auth = basic_auth_value(config);
        let h3_res: anyhow::Result<ProxyStream> = async {
            let session = dial_h3_session(
                node,
                config.h3_congestion_control.as_deref(),
                connect_timeout,
            )
            .await?;
            let (_, stream) = tokio::time::timeout(
                connect_timeout,
                open_h3_connect_stream(&session, &authority, auth.as_deref(), &config.headers, &[]),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP/3 CONNECT timeout"))??;
            Ok(ProxyStream {
                stream: Box::new(stream),
                target_addr: target,
                target_domain: target_domain.map(str::to_owned),
            })
        }
        .await;
        match h3_res {
            Ok(stream) => return Ok(stream),
            Err(err) if config.disable_version_fallback => return Err(err),
            Err(err) => {
                debug!(node = %node.name, error = %err, "HTTP/3 CONNECT failed; falling back to TCP");
            }
        }
    }
    let addr = format!("{}:{}", node.host(), node.port);
    debug!("HTTP CONNECT: connecting to {} for target {}", addr, target);
    let stream = honk_transport::dialer::OutboundDialer::from_node(node, connect_timeout)
        .connect_proxy_tcp(&addr)
        .await?;
    dial_with_tcp(
        node,
        target,
        target_domain,
        stream,
        connect_timeout,
        retain_error,
    )
    .await
}

/// Perform HTTP/HTTPS CONNECT over a pre-connected TCP stream.
pub async fn dial_with_tcp(
    node: &Node,
    target: SocketAddr,
    target_domain: Option<&str>,
    tcp: TcpStream,
    connect_timeout: Duration,
    retain_error: fn(&io::Error) -> Option<io::Error>,
) -> anyhow::Result<ProxyStream> {
    let config = node
        .http()
        .ok_or_else(|| anyhow::anyhow!("expected Http outbound config"))?;
    node.validate_protocol()?;
    let (stream, negotiated_alpn): (Box<dyn AsyncReadWrite>, Option<Vec<u8>>) =
        if config.tls.enabled {
            let tcp = honk_transport::transport_quality::tcp::ObservedTcp::new(tcp);
            let connector = honk_transport::tls::build_connector(node)?;
            let server_name = node.tls_server_name();
            let (mut fast, alpn) = tokio::time::timeout(
                connect_timeout,
                connector.connect_fast_with_error_retainer(&server_name, tcp, retain_error),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP CONNECT TLS timeout"))??;
            fast.get_mut().activate();
            honk_transport::flow_observation::milestone(
                honk_transport::flow_observation::Milestone::TransportReady,
            );
            (Box::new(fast), alpn)
        } else {
            honk_transport::flow_observation::milestone(
                honk_transport::flow_observation::Milestone::TransportReady,
            );
            (
                Box::new(honk_transport::transport_quality::tcp::ObservedTcp::new(
                    tcp,
                )),
                None,
            )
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

/// Perform HTTP/HTTPS CONNECT over an arbitrary tunneled `carrier`.
pub async fn dial_over(
    node: &Node,
    carrier: Box<dyn AsyncReadWrite>,
    target: SocketAddr,
    target_domain: Option<&str>,
    connect_timeout: Duration,
) -> anyhow::Result<ProxyStream> {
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
    let (stream, negotiated_alpn): (Box<dyn AsyncReadWrite>, Option<Vec<u8>>) =
        if config.tls.enabled {
            let connector = honk_transport::tls::build_connector(node)?;
            let server_name = node.tls_server_name();
            if connector.discovers_ech(&server_name) {
                return Err(TunnelUnsupported("tls ech discovery").into());
            }
            let tls_stream =
                tokio::time::timeout(connect_timeout, connector.connect(&server_name, carrier))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "HTTP CONNECT TLS timeout")
                    })??;
            let alpn = tls_stream
                .ssl()
                .selected_alpn_protocol()
                .map(<[u8]>::to_vec);
            (
                Box::new(honk_transport::tls::BatchRead::new(tls_stream)),
                alpn,
            )
        } else {
            (carrier, None)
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

#[cfg(test)]
mod tests;
