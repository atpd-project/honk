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

#[cfg(target_os = "linux")]
async fn relay_plain_tcp(a: tokio::net::TcpStream, b: tokio::net::TcpStream, label: &str) {
    splice::relay_tcp_splice(a, b, label).await;
}

#[cfg(not(target_os = "linux"))]
async fn copy_lazy_ramping(
    mut src: tokio::net::tcp::OwnedReadHalf,
    mut dst: tokio::net::tcp::OwnedWriteHalf,
) -> std::io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const INIT_BUF: usize = 64 * 1024;
    const MAX_BUF: usize = 512 * 1024;
    let mut buf: Vec<u8> = Vec::new();
    loop {
        if buf.is_empty() {
            src.readable().await?;
            buf.resize(INIT_BUF, 0);
        }
        let n = src.read(&mut buf).await?;
        if n == 0 {
            let _ = dst.shutdown().await;
            return Ok(());
        }
        dst.write_all(&buf[..n]).await?;
        if n == buf.len() && buf.len() < MAX_BUF {
            let next = (buf.len() * 2).min(MAX_BUF);
            buf.resize(next, 0);
        }
    }
}

#[cfg(not(target_os = "linux"))]
async fn relay_plain_tcp(a: tokio::net::TcpStream, b: tokio::net::TcpStream, label: &str) {
    let (ar, aw) = a.into_split();
    let (br, bw) = b.into_split();
    let res = tokio::task::coop::unconstrained(async {
        tokio::try_join!(copy_lazy_ramping(ar, bw), copy_lazy_ramping(br, aw))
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
}

impl<S> HandshakeBufferedStream<S> {
    pub(crate) fn new(inner: S) -> Self {
        Self {
            inner,
            rx_buf: Vec::new(),
            rx_off: 0,
            handshake_active: true,
        }
    }

    pub(crate) fn finish_handshake(&mut self) {
        self.handshake_active = false;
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
        if !this.handshake_active || buf.remaining() >= 4096 {
            return std::pin::Pin::new(&mut this.inner).poll_read(cx, buf);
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
        let mut stream = HandshakeBufferedStream::new(reader);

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
