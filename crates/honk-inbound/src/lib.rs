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
pub(crate) struct HandshakeBufferedStream<S> {
    inner: S,
    rx_buf: Vec<u8>,
    rx_off: usize,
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
            handshake_active: true,
            trace,
        }
    }

    pub(crate) fn finish_handshake(&mut self) {
        self.handshake_active = false;
        if let Some(trace) = self.trace.take() {
            trace.log();
        }
        if self.rx_off == self.rx_buf.len() {
            self.rx_buf = Vec::new();
            self.rx_off = 0;
        }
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

        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.as_mut().get_mut();
        if this.rx_off < this.rx_buf.len() {
            let n = (this.rx_buf.len() - this.rx_off).min(buf.remaining());
            buf.put_slice(&this.rx_buf[this.rx_off..this.rx_off + n]);
            this.rx_off += n;
            if this.rx_off == this.rx_buf.len() {
                this.rx_off = 0;
                if this.handshake_active {
                    this.rx_buf.clear();
                } else {
                    this.rx_buf = Vec::new();
                }
            }
            return Poll::Ready(Ok(()));
        }
        if !this.handshake_active {
            return std::pin::Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        if buf.remaining() >= 4096 {
            let before = buf.filled().len();
            let res = std::pin::Pin::new(&mut this.inner).poll_read(cx, buf);
            if buf.filled().len() > before
                && let Some(trace) = this.trace.as_mut()
            {
                trace.read();
            }
            return res;
        }

        this.rx_buf.resize(4096, 0);
        let filled = {
            let mut rb = tokio::io::ReadBuf::new(&mut this.rx_buf);
            match std::pin::Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => rb.filled().len(),
                Poll::Ready(Err(e)) => {
                    this.rx_buf.clear();
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => {
                    this.rx_buf.clear();
                    return Poll::Pending;
                }
            }
        };
        if filled == 0 {
            this.rx_buf.clear();
            return Poll::Ready(Ok(()));
        }
        if let Some(trace) = this.trace.as_mut() {
            trace.read();
        }
        this.rx_buf.truncate(filled);
        let n = filled.min(buf.remaining());
        buf.put_slice(&this.rx_buf[..n]);
        if n < filled {
            this.rx_off = n;
        } else {
            this.rx_buf.clear();
            this.rx_off = 0;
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
        if let Some(trace) = self.trace.as_mut() {
            trace.write();
        }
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
        if let Some(trace) = self.trace.as_mut() {
            trace.write();
        }
        std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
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
