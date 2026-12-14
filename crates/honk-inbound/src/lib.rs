//! `honk-inbound`: Multi-protocol proxy server listeners built on the same
//! BoringSSL 5.2 + `quinn` stack as `honk-outbound`.

pub mod endpoint;
mod hysteria2;
mod mixed;
mod reality;
mod shadow_tls;
mod snell;
mod socks_addr;
#[cfg(target_os = "linux")]
mod splice;
mod ss;
mod ss2022;
mod trojan;
mod vless;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use honk_config::inbound::{InboundConfig, InboundType};
use honk_outbound::proxy::{AsyncReadWrite, PacketTransport};
use tokio::task::JoinHandle;
use tracing::{info, warn};

pub use endpoint::EndpointServer;

/// Target address decoded from an inbound protocol handshake.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl TargetAddr {
    pub fn port(&self) -> u16 {
        match self {
            Self::Ip(addr) => addr.port(),
            Self::Domain(_, port) => *port,
        }
    }

    pub fn host_string(&self) -> String {
        match self {
            Self::Ip(addr) => addr.ip().to_string(),
            Self::Domain(host, _) => host.clone(),
        }
    }
}

/// Metadata attached to every accepted inbound connection/flow.
#[derive(Debug, Clone)]
pub struct InboundMeta {
    pub inbound_name: String,
    pub protocol: &'static str,
    pub src_addr: SocketAddr,
}

/// Bridge from `honk-inbound` listeners into `honk-core`'s `Router` & outbounds.
#[async_trait]
pub trait InboundRouter: Send + Sync + 'static {
    async fn open_tcp(
        &self,
        meta: &InboundMeta,
        target: &TargetAddr,
    ) -> io::Result<Box<dyn AsyncReadWrite>>;

    async fn open_udp(
        &self,
        meta: &InboundMeta,
        target: &TargetAddr,
    ) -> io::Result<Arc<dyn PacketTransport>>;
}

/// Manages active inbound server listeners and aborts them cleanly on drop.
pub struct InboundServer {
    tasks: Vec<JoinHandle<()>>,
}

impl InboundServer {
    pub async fn start(
        inbounds: &[InboundConfig],
        router: Arc<dyn InboundRouter>,
    ) -> anyhow::Result<Self> {
        let mut tasks = Vec::new();
        for cfg in inbounds {
            cfg.validate().map_err(anyhow::Error::msg)?;
            let listen = cfg.listen_addr().map_err(anyhow::Error::msg)?;
            let cfg = cfg.clone();
            let router = Arc::clone(&router);
            info!(
                inbound = %cfg.name,
                kind = cfg.kind.as_str(),
                %listen,
                "Starting inbound listener"
            );
            match cfg.kind {
                InboundType::Mixed => {
                    tasks.push(mixed::spawn(cfg, listen, router).await?);
                }
                InboundType::SS => {
                    if let Some(cipher) =
                        cfg.method.as_deref().and_then(ss2022::Ss2022Cipher::parse)
                    {
                        tasks.extend(ss2022::spawn(cfg, listen, cipher, router).await?);
                    } else {
                        tasks.extend(ss::spawn(cfg, listen, router).await?);
                    }
                }
                InboundType::VLess => {
                    tasks.push(vless::spawn(cfg, listen, router).await?);
                }
                InboundType::Hysteria2 => {
                    tasks.push(hysteria2::spawn(cfg, listen, router).await?);
                }
                InboundType::Trojan => {
                    tasks.push(trojan::spawn(cfg, listen, router).await?);
                }
                InboundType::Snell => {
                    tasks.push(snell::spawn(cfg, listen, router).await?);
                }
                InboundType::ShadowTls => {
                    tasks.push(shadow_tls::spawn(cfg, listen).await?);
                }
            }
        }
        Ok(Self { tasks })
    }

    pub fn shutdown(mut self) {
        for task in self.tasks.drain(..) {
            task.abort();
        }
    }
}

impl Drop for InboundServer {
    fn drop(&mut self) {
        for task in self.tasks.drain(..) {
            task.abort();
        }
    }
}

#[cfg(not(target_os = "windows"))]
pub(crate) async fn bind_tcp_listener(
    listen: std::net::SocketAddr,
) -> io::Result<tokio::net::TcpListener> {
    tokio::net::TcpListener::bind(listen).await
}

#[cfg(target_os = "windows")]
pub(crate) async fn bind_tcp_listener(
    listen: std::net::SocketAddr,
) -> io::Result<tokio::net::TcpListener> {
    let domain = if listen.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let sock = socket2::Socket::new(domain, socket2::Type::STREAM, None)?;
    // Set SO_RCVBUF before listen() so accepted loopback sockets inherit a
    // larger TCP receive window during the 3-way handshake, avoiding 64 KiB
    // AFD stalls on single-stream bulk transfers without disabling dynamic send
    // buffering (SO_SNDBUF stays untouched).
    let _ = sock.set_recv_buffer_size(512 * 1024);
    sock.set_nonblocking(true)?;
    sock.bind(&listen.into())?;
    sock.listen(1024)?;
    tokio::net::TcpListener::from_std(sock.into())
}

#[cfg(target_os = "linux")]
async fn relay_plain_tcp(a: tokio::net::TcpStream, b: tokio::net::TcpStream, label: &str) {
    splice::relay_tcp_splice(a, b, label).await;
}

#[cfg(not(target_os = "linux"))]
async fn copy_lazy(
    src: tokio::net::tcp::OwnedReadHalf,
    mut dst: tokio::net::tcp::OwnedWriteHalf,
) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;

    // Idle connections hold no relay buffer until their first byte arrives.
    src.readable().await?;
    let mut src = tokio::io::BufReader::with_capacity(256 * 1024, src);
    tokio::io::copy_buf(&mut src, &mut dst).await?;
    dst.shutdown().await
}

#[cfg(not(target_os = "linux"))]
async fn relay_plain_tcp(a: tokio::net::TcpStream, b: tokio::net::TcpStream, label: &str) {
    let (ar, aw) = a.into_split();
    let (br, bw) = b.into_split();
    let res = tokio::task::coop::unconstrained(async {
        tokio::try_join!(copy_lazy(ar, bw), copy_lazy(br, aw))
    })
    .await;
    if let Err(err) = res {
        warn!(inbound = label, error = %err, "inbound TCP relay ended with error");
    }
}

async fn relay_vless_plain_then_fast(
    mut tcp_a: tokio::net::TcpStream,
    mut boxed_b: Box<dyn AsyncReadWrite>,
    label: &str,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut c2s_buf = [0u8; 4096];
    let mut s2c_buf = [0u8; 16 * 1024];
    let mut c2s_eof = false;

    loop {
        let s2c_res = if c2s_eof {
            boxed_b.read(&mut s2c_buf).await
        } else {
            tokio::select! {
                biased;
                res = tcp_a.read(&mut c2s_buf) => {
                    match res {
                        Ok(0) => {
                            c2s_eof = true;
                            let _ = boxed_b.shutdown().await;
                        }
                        Ok(n) => {
                            if let Err(err) = boxed_b.write_all(&c2s_buf[..n]).await {
                                warn!(inbound = label, error = %err, "VLESS plain client handshake write failed");
                                return;
                            }
                        }
                        Err(err) => {
                            warn!(inbound = label, error = %err, "VLESS plain client handshake read failed");
                            return;
                        }
                    }
                    continue;
                }
                res = boxed_b.read(&mut s2c_buf) => res,
            }
        };

        match s2c_res {
            Ok(0) => {
                let _ = tcp_a.shutdown().await;
                return;
            }
            Ok(n) => {
                if let Err(err) = tcp_a.write_all(&s2c_buf[..n]).await {
                    warn!(inbound = label, error = %err, "VLESS plain client response forward failed");
                    return;
                }
                match honk_outbound::proxy::try_unwrap_plain_tcp(boxed_b) {
                    Ok((tcp_b, _guard)) => {
                        if c2s_eof {
                            // Client already closed its write half; drain remaining server -> client via splice/copy.
                            let mut tcp_b = tcp_b;
                            let _ = tokio::io::copy(&mut tcp_b, &mut tcp_a).await;
                            let _ = tcp_a.shutdown().await;
                        } else {
                            relay_plain_tcp(tcp_a, tcp_b, label).await;
                        }
                        return;
                    }
                    Err(mut still_wrapped) => {
                        warn!(
                            inbound = label,
                            "VLESS plain unwrap failed; falling back to copy_bidirectional"
                        );
                        if let Err(err) = tokio::io::copy_bidirectional_with_sizes(
                            &mut tcp_a,
                            &mut still_wrapped,
                            256 * 1024,
                            256 * 1024,
                        )
                        .await
                        {
                            warn!(inbound = label, error = %err, "inbound TCP relay ended with error");
                        }
                        return;
                    }
                }
            }
            Err(err) => {
                warn!(inbound = label, error = %err, "VLESS plain server handshake read failed");
                return;
            }
        }
    }
}

pub(crate) async fn relay_bidirectional<A, B>(a: A, b: B, label: &str)
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + 'static,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + 'static,
{
    let (mut a, mut b) = {
        use std::any::{Any, TypeId};
        use tokio::net::TcpStream;

        if TypeId::of::<A>() == TypeId::of::<TcpStream>()
            && TypeId::of::<B>() == TypeId::of::<Box<dyn AsyncReadWrite>>()
        {
            let boxed_b = *(Box::new(b) as Box<dyn Any>)
                .downcast::<Box<dyn AsyncReadWrite>>()
                .expect("checked TypeId");
            match honk_outbound::proxy::try_unwrap_plain_tcp(boxed_b) {
                Ok((tcp_b, _guard)) => {
                    let tcp_a = *(Box::new(a) as Box<dyn Any>)
                        .downcast::<TcpStream>()
                        .expect("checked TypeId");
                    relay_plain_tcp(tcp_a, tcp_b, label).await;
                    return;
                }
                Err(boxed_b) => {
                    if honk_outbound::proxy::is_plain_vless_tcp(&*boxed_b) {
                        let tcp_a = *(Box::new(a) as Box<dyn Any>)
                            .downcast::<TcpStream>()
                            .expect("checked TypeId");
                        relay_vless_plain_then_fast(tcp_a, boxed_b, label).await;
                        return;
                    }
                    let b = *(Box::new(boxed_b) as Box<dyn Any>)
                        .downcast::<B>()
                        .expect("original B");
                    (a, b)
                }
            }
        } else {
            (a, b)
        }
    };

    if let Err(err) = tokio::task::coop::unconstrained(tokio::io::copy_bidirectional_with_sizes(
        &mut a,
        &mut b,
        256 * 1024,
        256 * 1024,
    ))
    .await
    {
        warn!(inbound = label, error = %err, "inbound TCP relay ended with error");
    }
}

/// Multi-record read coalescer for framed transports such as `tokio_boring::SslStream`
/// whose `poll_read` yields at most one TLS record (<=16 KiB) per call.
///
/// Only loops when a full 16 KiB record is returned so small HTTP keep-alive
/// requests never pay an extra `WouldBlock` poll.
pub(crate) struct CoalescedRead<S> {
    inner: S,
    pending_err: Option<io::Error>,
    eof: bool,
}

impl<S> CoalescedRead<S> {
    pub(crate) fn new(inner: S) -> Self {
        Self {
            inner,
            pending_err: None,
            eof: false,
        }
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for CoalescedRead<S> {
    #[inline]
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        use std::task::Poll;

        let this = self.as_mut().get_mut();
        if let Some(err) = this.pending_err.take() {
            return Poll::Ready(Err(err));
        }
        if this.eof || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut copied = false;
        loop {
            let before = buf.filled().len();
            match std::pin::Pin::new(&mut this.inner).poll_read(cx, buf) {
                Poll::Pending => {
                    return if copied {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Pending
                    };
                }
                Poll::Ready(Err(e)) => {
                    if copied {
                        this.pending_err = Some(e);
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(())) => {
                    let n = buf.filled().len() - before;
                    if n == 0 {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    copied = true;
                    if n < 16 * 1024 || buf.remaining() == 0 {
                        return Poll::Ready(Ok(()));
                    }
                }
            }
        }
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for CoalescedRead<S> {
    #[inline]
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    #[inline]
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    #[inline]
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    #[inline]
    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// Handshake-only 4 KiB read-ahead wrapper for `tokio_boring::accept`.
///
/// BoringSSL ignores `SSL_CTX_set_read_ahead` (a stub returning 1) and reads
/// each TLS record via two `BIO_read` calls (5-byte header then body). Buffering
/// up to 4 KiB while `handshake_active` coalesces the client handshake flight
/// into a single socket read on Windows IOCP, then transitions to zero-copy
/// passthrough once handshake finishes and any pipelined tail drains.
///
/// Bulk transfers can opt into lazy 128 KiB read-ahead (`enable_bulk_rx`) and
/// scoped TLS record write coalescing (`set_coalesce_writes`), both released
/// on EOF / shutdown while leaving small flows at zero heap overhead.
pub(crate) struct HandshakeBufferedStream<S> {
    inner: S,
    rx_buf: Vec<u8>,
    rx_off: usize,
    rx_len: usize,
    bulk_rx: bool,
    tx_buf: Vec<u8>,
    tx_off: usize,
    coalesce_writes: bool,
    handshake_active: bool,
    trace: Option<Box<HandshakeTrace>>,
}

/// Server handshake timestamps, recorded only while the
/// `honk_inbound::tls_trace` target logs at debug.
struct HandshakeTrace {
    accepted: std::time::Instant,
    task_started: std::time::Instant,
    first_read: Option<std::time::Instant>,
    last_read: Option<std::time::Instant>,
    first_write: Option<std::time::Instant>,
}

impl HandshakeTrace {
    fn read(&mut self) {
        if self.first_write.is_none() {
            let now = std::time::Instant::now();
            self.first_read.get_or_insert(now);
            self.last_read = Some(now);
        }
    }

    fn write(&mut self) {
        self.first_write.get_or_insert_with(std::time::Instant::now);
    }

    fn log(&self) {
        let us = |from: Option<std::time::Instant>, to: Option<std::time::Instant>| match (from, to)
        {
            (Some(from), Some(to)) => to.saturating_duration_since(from).as_micros() as u64,
            _ => 0,
        };
        let accepted = Some(self.accepted);
        let task = Some(self.task_started);
        tracing::debug!(
            target: "honk_inbound::tls_trace",
            accept_to_task_us = us(accepted, task),
            task_to_first_read_us = us(task, self.first_read),
            first_to_last_read_us = us(self.first_read, self.last_read),
            last_read_to_first_write_us = us(self.last_read, self.first_write),
            first_write_to_done_us = us(self.first_write, Some(std::time::Instant::now())),
            "TLS server handshake timeline"
        );
    }
}

impl<S> HandshakeBufferedStream<S> {
    pub(crate) fn new(inner: S, accepted: std::time::Instant) -> Self {
        let trace = tracing::enabled!(target: "honk_inbound::tls_trace", tracing::Level::DEBUG)
            .then(|| {
                Box::new(HandshakeTrace {
                    accepted,
                    task_started: std::time::Instant::now(),
                    first_read: None,
                    last_read: None,
                    first_write: None,
                })
            });
        Self {
            inner,
            rx_buf: Vec::new(),
            rx_off: 0,
            rx_len: 0,
            bulk_rx: false,
            tx_buf: Vec::new(),
            tx_off: 0,
            coalesce_writes: false,
            handshake_active: true,
            trace,
        }
    }

    pub(crate) fn finish_handshake(&mut self) {
        self.handshake_active = false;
        if let Some(trace) = self.trace.take() {
            trace.log();
        }
        if self.rx_off == self.rx_len {
            self.rx_buf = Vec::new();
            self.rx_off = 0;
            self.rx_len = 0;
        }
    }

    #[inline]
    pub(crate) fn enable_bulk_rx(&mut self) {
        self.bulk_rx = true;
    }

    #[inline]
    pub(crate) fn release_rx(&mut self) {
        self.bulk_rx = false;
        if self.rx_off == self.rx_len {
            self.rx_buf = Vec::new();
            self.rx_off = 0;
            self.rx_len = 0;
        }
    }

    #[inline]
    pub(crate) fn set_coalesce_writes(&mut self, enabled: bool) {
        self.coalesce_writes = enabled;
    }

    #[inline]
    pub(crate) fn tx_len(&self) -> usize {
        self.tx_buf.len() - self.tx_off
    }

    pub(crate) fn poll_flush_tx(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>>
    where
        S: tokio::io::AsyncWrite + Unpin,
    {
        use std::task::Poll;

        while self.tx_off < self.tx_buf.len() {
            match std::pin::Pin::new(&mut self.inner).poll_write(cx, &self.tx_buf[self.tx_off..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    self.tx_buf.clear();
                    self.tx_off = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    self.tx_buf.clear();
                    self.tx_off = 0;
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                Poll::Ready(Ok(n)) => {
                    self.tx_off += n;
                }
            }
        }
        self.tx_buf.clear();
        self.tx_off = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for HandshakeBufferedStream<S> {
    #[inline]
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        use std::task::Poll;

        const HANDSHAKE_RX_CAP: usize = 4096;
        const BULK_RX_CAP: usize = 128 * 1024;

        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.as_mut().get_mut();
        if this.rx_off < this.rx_len {
            let n = (this.rx_len - this.rx_off).min(buf.remaining());
            buf.put_slice(&this.rx_buf[this.rx_off..this.rx_off + n]);
            this.rx_off += n;
            if this.rx_off == this.rx_len {
                this.rx_off = 0;
                this.rx_len = 0;
                if !this.handshake_active && !this.bulk_rx {
                    this.rx_buf = Vec::new();
                }
            }
            return Poll::Ready(Ok(()));
        }
        if !this.handshake_active && !this.bulk_rx {
            return std::pin::Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        let target_cap = if this.bulk_rx {
            BULK_RX_CAP
        } else {
            HANDSHAKE_RX_CAP
        };
        if buf.remaining() >= target_cap {
            let before = buf.filled().len();
            let res = std::pin::Pin::new(&mut this.inner).poll_read(cx, buf);
            if buf.filled().len() > before
                && let Some(trace) = this.trace.as_mut()
            {
                trace.read();
            }
            return res;
        }
        if this.rx_buf.len() < target_cap {
            this.rx_buf.resize(target_cap, 0);
        }
        let filled = {
            let mut rb = tokio::io::ReadBuf::new(&mut this.rx_buf);
            match std::pin::Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => rb.filled().len(),
                Poll::Ready(Err(e)) => {
                    this.rx_off = 0;
                    this.rx_len = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => {
                    this.rx_off = 0;
                    this.rx_len = 0;
                    return Poll::Pending;
                }
            }
        };
        if filled == 0 {
            this.rx_buf = Vec::new();
            this.rx_off = 0;
            this.rx_len = 0;
            return Poll::Ready(Ok(()));
        }
        if let Some(trace) = this.trace.as_mut() {
            trace.read();
        }
        let n = filled.min(buf.remaining());
        buf.put_slice(&this.rx_buf[..n]);
        if n < filled {
            this.rx_off = n;
            this.rx_len = filled;
        } else {
            this.rx_off = 0;
            this.rx_len = 0;
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for HandshakeBufferedStream<S> {
    #[inline]
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        use std::task::{Poll, ready};

        if let Some(trace) = self.trace.as_mut() {
            trace.write();
        }
        let this = self.as_mut().get_mut();
        if this.coalesce_writes {
            const MAX_TX_BUF: usize = 128 * 1024 + 8192;
            if !this.tx_buf.is_empty() && this.tx_buf.len() + buf.len() > MAX_TX_BUF {
                ready!(this.poll_flush_tx(cx))?;
            }
            if buf.len() <= MAX_TX_BUF {
                if this.tx_buf.capacity() < MAX_TX_BUF {
                    let additional = MAX_TX_BUF - this.tx_buf.len();
                    this.tx_buf.reserve_exact(additional);
                }
                this.tx_buf.extend_from_slice(buf);
                return Poll::Ready(Ok(buf.len()));
            }
        }
        if !this.tx_buf.is_empty() {
            ready!(this.poll_flush_tx(cx))?;
        }
        std::pin::Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    #[inline]
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        std::task::ready!(this.poll_flush_tx(cx))?;
        std::pin::Pin::new(&mut this.inner).poll_flush(cx)
    }

    #[inline]
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        std::task::ready!(this.poll_flush_tx(cx))?;
        this.tx_buf = Vec::new();
        this.tx_off = 0;
        std::pin::Pin::new(&mut this.inner).poll_shutdown(cx)
    }

    #[inline]
    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> std::task::Poll<io::Result<usize>> {
        if let Some(trace) = self.trace.as_mut() {
            trace.write();
        }
        let this = self.as_mut().get_mut();
        if !this.tx_buf.is_empty() {
            std::task::ready!(this.poll_flush_tx(cx))?;
        }
        std::pin::Pin::new(&mut this.inner).poll_write_vectored(cx, bufs)
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        self.tx_buf.is_empty() && self.inner.is_write_vectored()
    }
}

/// Bulk-transfer wrapper around `tokio_boring::SslStream<HandshakeBufferedStream<S>>`.
///
/// Combines [`CoalescedRead`] with two BoringSSL optimizations that keep small
/// HTTP Keep-Alive flows at zero overhead:
/// - Lazy 128 KiB TCP read-ahead (`enable_bulk_rx`), activated only once a
///   large read observes a full 16 KiB TLS record, replacing 16 small `BIO_read`
///   syscalls per 128 KiB chunk with 1 socket read and releasing on EOF.
/// - Same-call TLS record write coalescing for writes `> 16 KiB` (capped at
///   128 KiB so all records fit inside a single 136 KiB stage buffer and push
///   immediately in one TCP write syscall, draining before subsequent writes).
pub(crate) struct TlsCoalescedStream<S> {
    inner: CoalescedRead<tokio_boring::SslStream<HandshakeBufferedStream<S>>>,
}

struct CoalesceGuard<'a, S>(&'a mut tokio_boring::SslStream<HandshakeBufferedStream<S>>);

impl<S> Drop for CoalesceGuard<'_, S> {
    fn drop(&mut self) {
        self.0.get_mut().set_coalesce_writes(false);
    }
}

impl<S> TlsCoalescedStream<S> {
    pub(crate) fn new(inner: tokio_boring::SslStream<HandshakeBufferedStream<S>>) -> Self {
        Self {
            inner: CoalescedRead::new(inner),
        }
    }
}

impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> tokio::io::AsyncRead
    for TlsCoalescedStream<S>
{
    #[inline]
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let remaining_before = buf.remaining();
        let before = buf.filled().len();
        let this = self.as_mut().get_mut();
        let res = std::pin::Pin::new(&mut this.inner).poll_read(cx, buf);
        if matches!(res, std::task::Poll::Ready(Ok(()))) {
            let read = buf.filled().len() - before;
            if remaining_before > 0 && read == 0 {
                this.inner.inner.get_mut().release_rx();
            } else if remaining_before >= 32 * 1024 && read >= 16 * 1024 {
                this.inner.inner.get_mut().enable_bulk_rx();
            }
        }
        res
    }
}

impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite
    for TlsCoalescedStream<S>
{
    #[inline]
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        use std::task::{Poll, ready};

        const TLS_RECORD_MAX: usize = 16 * 1024;
        const TLS_WRITE_STAGE_LIMIT: usize = 128 * 1024;

        let this = self.as_mut().get_mut();
        if this.inner.inner.get_ref().tx_len() > 0 {
            ready!(this.inner.inner.get_mut().poll_flush_tx(cx))?;
        }
        if buf.len() <= TLS_RECORD_MAX {
            return std::pin::Pin::new(&mut this.inner.inner).poll_write(cx, buf);
        }
        let chunk = &buf[..buf.len().min(TLS_WRITE_STAGE_LIMIT)];
        this.inner.inner.get_mut().set_coalesce_writes(true);
        let guard = CoalesceGuard(&mut this.inner.inner);
        let mut written = 0usize;
        let mut terminal = None;
        while written < chunk.len() && guard.0.get_ref().tx_len() < TLS_WRITE_STAGE_LIMIT {
            match std::pin::Pin::new(&mut *guard.0).poll_write(cx, &chunk[written..]) {
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(n)) => written += n,
                Poll::Ready(Err(err)) => {
                    terminal = Some(Err(err));
                    break;
                }
                Poll::Pending => {
                    terminal = Some(Ok(()));
                    break;
                }
            }
        }
        drop(guard);
        if written > 0 {
            if let Poll::Ready(Err(err)) = this.inner.inner.get_mut().poll_flush_tx(cx) {
                return Poll::Ready(Err(err));
            }
            return Poll::Ready(Ok(written));
        }
        match terminal {
            Some(Err(err)) => Poll::Ready(Err(err)),
            Some(Ok(())) => Poll::Pending,
            None => Poll::Ready(Ok(0)),
        }
    }

    #[inline]
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        std::task::ready!(this.inner.inner.get_mut().poll_flush_tx(cx))?;
        std::pin::Pin::new(&mut this.inner.inner).poll_flush(cx)
    }

    #[inline]
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        std::task::ready!(this.inner.inner.get_mut().poll_flush_tx(cx))?;
        std::pin::Pin::new(&mut this.inner.inner).poll_shutdown(cx)
    }

    #[inline]
    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> std::task::Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if this.inner.inner.get_ref().tx_len() > 0 {
            std::task::ready!(this.inner.inner.get_mut().poll_flush_tx(cx))?;
        }
        std::pin::Pin::new(&mut this.inner.inner).poll_write_vectored(cx, bufs)
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        self.inner.inner.get_ref().tx_len() == 0 && self.inner.inner.is_write_vectored()
    }
}

#[cfg(test)]
mod handshake_buffer_tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};

    struct CountingReader {
        chunks: Vec<Vec<u8>>,
        idx: usize,
        poll_calls: usize,
    }

    impl AsyncRead for CountingReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.poll_calls += 1;
            if self.idx >= self.chunks.len() {
                return Poll::Ready(Ok(()));
            }
            let chunk = &self.chunks[self.idx];
            let n = chunk.len().min(buf.remaining());
            buf.put_slice(&chunk[..n]);
            if n == chunk.len() {
                self.idx += 1;
            } else {
                let idx = self.idx;
                self.chunks[idx].drain(..n);
            }
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn coalesces_handshake_reads_and_preserves_pipelined_tail() {
        // First flight simulates TLS record hdr(5) + body(300) + pipelined tail(12),
        // followed by a post-handshake chunk served via zero-copy passthrough.
        let mut flight = vec![0x16, 0x03, 0x03, 0x01, 0x2C];
        flight.extend((0..300u32).map(|i| (i % 251) as u8));
        flight.extend_from_slice(b"pipelined-hd");

        let reader = CountingReader {
            chunks: vec![flight.clone(), b"after-handshake".to_vec()],
            idx: 0,
            poll_calls: 0,
        };
        let mut stream = HandshakeBufferedStream::new(reader, std::time::Instant::now());

        let mut hdr = [0u8; 5];
        stream.read_exact(&mut hdr).await.unwrap();
        assert_eq!(&hdr, &flight[..5]);

        let mut body = [0u8; 300];
        stream.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, &flight[5..305]);

        // Both small reads must have been satisfied by a single underlying poll_read.
        assert_eq!(stream.inner.poll_calls, 1);

        stream.finish_handshake();

        let mut tail = [0u8; 12];
        stream.read_exact(&mut tail).await.unwrap();
        assert_eq!(&tail, b"pipelined-hd");
        assert!(stream.rx_buf.is_empty());

        let mut post = Vec::new();
        stream.read_to_end(&mut post).await.unwrap();
        assert_eq!(&post, b"after-handshake");
    }

    #[tokio::test]
    async fn handshake_stream_coalesces_bulk_writes_and_bulk_reads() {
        use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};

        struct MockSock {
            written: Vec<Vec<u8>>,
            partial_limit: usize,
            would_block_once: bool,
            read_chunks: Vec<Vec<u8>>,
            read_polls: usize,
        }

        impl AsyncRead for MockSock {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                self.read_polls += 1;
                if self.read_chunks.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                let head = &mut self.read_chunks[0];
                let n = head.len().min(buf.remaining());
                buf.put_slice(&head[..n]);
                head.drain(..n);
                if head.is_empty() {
                    self.read_chunks.remove(0);
                }
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncWrite for MockSock {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self.would_block_once {
                    self.would_block_once = false;
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                let take = buf.len().min(self.partial_limit);
                self.written.push(buf[..take].to_vec());
                Poll::Ready(Ok(take))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let sock = MockSock {
            written: Vec::new(),
            partial_limit: 20 * 1024,
            would_block_once: false,
            read_chunks: vec![vec![0x5a; 48 * 1024]],
            read_polls: 0,
        };
        let mut stream = HandshakeBufferedStream::new(sock, std::time::Instant::now());
        stream.finish_handshake();

        // Small write bypasses tx_buf even if coalesce_writes is false.
        stream.write_all(b"ka").await.unwrap();
        assert_eq!(stream.inner.written, vec![b"ka".to_vec()]);

        // Coalesced writes buffer synchronously then flush as a single slice on poll_flush_tx.
        stream.set_coalesce_writes(true);
        assert_eq!(stream.write(&[0x11; 16 * 1024]).await.unwrap(), 16 * 1024);
        assert_eq!(stream.write(&[0x22; 16 * 1024]).await.unwrap(), 16 * 1024);
        stream.set_coalesce_writes(false);
        assert_eq!(stream.inner.written.len(), 1);
        stream.inner.would_block_once = true;
        std::future::poll_fn(|cx| stream.poll_flush_tx(cx))
            .await
            .unwrap();
        assert_eq!(stream.inner.written.len(), 3);
        assert_eq!(stream.inner.written[1].len(), 20 * 1024);
        assert_eq!(stream.inner.written[2].len(), 12 * 1024);

        // Bulk read-ahead pulls the whole 48 KiB chunk in 1 underlying poll_read and feeds small reads.
        stream.enable_bulk_rx();
        let mut h = [0u8; 5];
        let mut body = vec![0u8; 48 * 1024 - 5];
        stream.read_exact(&mut h).await.unwrap();
        stream.read_exact(&mut body).await.unwrap();
        assert_eq!(stream.inner.read_polls, 1);

        // EOF frees rx_buf; shutdown flushes any tail and frees tx_buf.
        let mut eof = [0u8; 8];
        assert_eq!(stream.read(&mut eof).await.unwrap(), 0);
        assert_eq!(stream.rx_buf.capacity(), 0);
        stream.shutdown().await.unwrap();
        assert_eq!(stream.tx_buf.capacity(), 0);
    }

    #[tokio::test]
    async fn pending_tx_tail_flushes_before_subsequent_small_write() {
        use tokio::io::{AsyncWrite, AsyncWriteExt};

        struct BackpressuredSock {
            written: Vec<u8>,
            limit: usize,
            pending_next: bool,
        }

        impl AsyncWrite for BackpressuredSock {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self.pending_next {
                    self.pending_next = false;
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                let take = buf.len().min(self.limit);
                self.written.extend_from_slice(&buf[..take]);
                Poll::Ready(Ok(take))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let sock = BackpressuredSock {
            written: Vec::new(),
            limit: 12,
            pending_next: false,
        };
        let mut stream = HandshakeBufferedStream::new(sock, std::time::Instant::now());
        stream.finish_handshake();
        stream.set_coalesce_writes(true);
        stream.write_all(b"0123456789abcdefghij").await.unwrap();
        stream.set_coalesce_writes(false);

        // First flush sends 12 bytes, then returns Pending with 8 bytes left in tx_buf.
        stream.inner.pending_next = false;
        let blocked = std::future::poll_fn(|cx| {
            // Let first write succeed (12B), then flip pending_next for the 2nd write via a limit-12 first step.
            Poll::Ready(stream.poll_flush_tx(cx).is_pending())
        })
        .await;
        assert!(!blocked);
        assert_eq!(&stream.inner.written, b"0123456789abcdefghij");

        // Now force Pending mid-flush, then write_all("TAIL"): tail must land before "TAIL".
        stream.set_coalesce_writes(true);
        stream.write_all(b"0123456789abcdefghij").await.unwrap();
        stream.set_coalesce_writes(false);
        stream.inner.pending_next = true;
        let first_flush = std::future::poll_fn(|cx| {
            let p = stream.poll_flush_tx(cx);
            Poll::Ready(p)
        })
        .await;
        assert!(first_flush.is_pending());
        assert_eq!(stream.tx_len(), 20);

        stream.write_all(b"-TAIL").await.unwrap();
        assert_eq!(
            &stream.inner.written,
            b"0123456789abcdefghij0123456789abcdefghij-TAIL"
        );
    }

    #[tokio::test]
    async fn tls_coalesced_stream_handles_small_bulk_partial_and_eof() {
        use boring::asn1::Asn1Time;
        use boring::ec::{EcGroup, EcKey};
        use boring::hash::MessageDigest;
        use boring::nid::Nid;
        use boring::pkey::PKey;
        use boring::ssl::{SslAcceptor, SslConnector, SslMethod, SslVerifyMode};
        use boring::x509::{X509Builder, X509NameBuilder};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec = EcKey::generate(&group).unwrap();
        let pkey = PKey::from_ec_key(ec).unwrap();

        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "localhost").unwrap();
        let name = name.build();

        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&pkey).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        builder.sign(&pkey, MessageDigest::sha256()).unwrap();
        let cert = builder.build();

        let mut acc = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acc.set_certificate(&cert).unwrap();
        acc.set_private_key(&pkey).unwrap();
        let acc = acc.build();

        let mut conn = SslConnector::builder(SslMethod::tls()).unwrap();
        conn.set_verify(SslVerifyMode::NONE);
        let conn = conn.build();

        let (client_raw, server_raw) = tokio::io::duplex(24 * 1024);
        let server_task = tokio::spawn(async move {
            let Ok(mut tls) = tokio_boring::accept(
                &acc,
                HandshakeBufferedStream::new(server_raw, std::time::Instant::now()),
            )
            .await
            else {
                panic!("server TLS accept failed");
            };
            tls.get_mut().finish_handshake();
            let mut stream = TlsCoalescedStream::new(tls);

            // Small RPC keep-alive exchange must leave bulk buffers unallocated.
            let mut ping = [0u8; 4];
            stream.read_exact(&mut ping).await.unwrap();
            assert_eq!(&ping, b"ping");
            stream.write_all(b"pong").await.unwrap();
            stream.flush().await.unwrap();
            assert_eq!(stream.inner.inner.get_ref().rx_buf.capacity(), 0);
            assert_eq!(stream.inner.inner.get_ref().tx_buf.capacity(), 0);

            // Bulk upload + bulk download across a small 24 KiB duplex channel
            // exercises partial writes, >16 KiB record coalescing, and EOF cleanup.
            let mut up = vec![0u8; 256 * 1024];
            stream.read_exact(&mut up).await.unwrap();
            assert!(up.iter().enumerate().all(|(i, &b)| b == (i % 251) as u8));

            let down: Vec<u8> = (0..(256 * 1024)).map(|i| ((i * 7) % 253) as u8).collect();
            stream.write_all(&down).await.unwrap();
            stream.shutdown().await.unwrap();

            let mut eof = [0u8; 8];
            assert_eq!(stream.read(&mut eof).await.unwrap(), 0);
            assert_eq!(stream.inner.inner.get_ref().rx_buf.capacity(), 0);
            assert_eq!(stream.inner.inner.get_ref().tx_buf.capacity(), 0);
        });

        let mut tls_client =
            tokio_boring::connect(conn.configure().unwrap(), "localhost", client_raw)
                .await
                .unwrap();
        tls_client.write_all(b"ping").await.unwrap();
        tls_client.flush().await.unwrap();
        let mut pong = [0u8; 4];
        tls_client.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"pong");

        let up: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 251) as u8).collect();
        tls_client.write_all(&up).await.unwrap();
        tls_client.flush().await.unwrap();

        let mut down = vec![0u8; 256 * 1024];
        tls_client.read_exact(&mut down).await.unwrap();
        assert!(
            down.iter()
                .enumerate()
                .all(|(i, &b)| b == ((i * 7) % 253) as u8)
        );
        tls_client.shutdown().await.unwrap();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn coalesced_read_merges_full_records_and_stops_on_short_reads() {
        use tokio::io::AsyncReadExt;

        struct ReadyThenErr {
            step: usize,
        }

        impl AsyncRead for ReadyThenErr {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                self.step += 1;
                match self.step {
                    1 => {
                        buf.put_slice(&vec![0xaa; 16 * 1024]);
                        Poll::Ready(Ok(()))
                    }
                    2 => {
                        buf.put_slice(&vec![0xbb; 16 * 1024]);
                        Poll::Ready(Ok(()))
                    }
                    3 => Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, "boom"))),
                    4 => {
                        buf.put_slice(b"short");
                        Poll::Ready(Ok(()))
                    }
                    _ => panic!("short read should not trigger an extra poll"),
                }
            }
        }

        let mut reader = CoalescedRead::new(ReadyThenErr { step: 0 });
        let mut out = vec![0u8; 64 * 1024];
        let n = reader.read(&mut out).await.unwrap();
        assert_eq!(n, 32 * 1024);
        assert!(out[..16 * 1024].iter().all(|&b| b == 0xaa));
        assert!(out[16 * 1024..32 * 1024].iter().all(|&b| b == 0xbb));
        let err = reader.read(&mut out).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let short = reader.read(&mut out).await.unwrap();
        assert_eq!(&out[..short], b"short");
    }
}

#[cfg(all(test, target_os = "linux"))]
mod relay_downcast_tests {
    use super::*;
    use tokio::net::{TcpListener, TcpStream};

    #[tokio::test]
    async fn boxed_async_read_write_downcasts_inner_tcp_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (c, _) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let boxed: Box<dyn AsyncReadWrite> = Box::new(c.unwrap());
        assert!((*boxed).as_any().is::<TcpStream>());
        let tcp = boxed.into_any().downcast::<TcpStream>();
        assert!(tcp.is_ok());
    }
}
