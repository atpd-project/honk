//! Shared stream wrappers and HTTP/1.x response-head parser.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes};
use honk_adapter::{AsyncReadWrite, RuntimeOwnedIo};

#[derive(Debug)]
pub struct ProxyStream {
    /// Boxed so it can hold either a plain TCP or TLS-wrapped stream.
    pub stream: Box<dyn AsyncReadWrite>,
    pub target_addr: SocketAddr,
    /// Domain-based routing support.
    pub target_domain: Option<String>,
}

impl ProxyStream {
    /// If the dialled stream is a plain `TcpStream` (direct/bypass
    /// connections), return it as an owned socket so the relay can use the
    /// zero-copy `splice(2)` path. Returns `self` unchanged for wrapped
    /// (TLS/protocol) streams.
    pub fn into_tcp_stream(self) -> Result<tokio::net::TcpStream, Self> {
        // NOTE: `(*stream).as_any()` dispatches through the trait
        // object's vtable. `self.stream.as_any()` would instead resolve to
        // the blanket `impl<T> AsyncReadWrite for T` with T = `Box<dyn
        // AsyncReadWrite>` (tokio implements AsyncRead/AsyncWrite for
        // Box<T>, so the Box itself satisfies the blanket bound), and the
        // returned `Any` would wrap the Box — every downcast would fail.
        if !(*self.stream).as_any().is::<tokio::net::TcpStream>() {
            return Err(self);
        }
        let Self { stream, .. } = self;
        match stream.into_any().downcast::<tokio::net::TcpStream>() {
            Ok(stream) => Ok(*stream),
            // The type was checked immediately above.
            Err(_) => unreachable!("AsyncReadWrite type changed between checks"),
        }
    }

    /// Borrowed file descriptor of the underlying TCP socket, if directly reachable.
    /// Returns `None` for non-TCP carriers; callers must treat `None` conservatively.
    #[cfg(unix)]
    pub fn borrowed_fd(&self) -> Option<std::os::unix::io::BorrowedFd<'_>> {
        use std::os::unix::io::AsFd;
        // Vtable dispatch required — see into_tcp_stream.
        let any = (*self.stream).as_any();
        if let Some(tcp) = any.downcast_ref::<tokio::net::TcpStream>() {
            return Some(tcp.as_fd());
        }
        if let Some(tcp) = any.downcast_ref::<crate::transport_quality::tcp::ObservedTcp>() {
            return Some(tcp.as_fd());
        }
        if let Some(batched) =
            any.downcast_ref::<crate::tls::BatchRead<
                crate::tls::TlsStream<crate::transport_quality::tcp::ObservedTcp>,
            >>()
        {
            return Some(batched.get_ref().get_ref().as_fd());
        }
        if let Some(batched) = any.downcast_ref::<crate::tls::TlsBatchStream>() {
            return Some(batched.get_ref().get_ref().as_fd());
        }
        if let Some(fast) = any
            .downcast_ref::<crate::tls::FastTlsStream<crate::transport_quality::tcp::ObservedTcp>>()
        {
            return Some(fast.get_ref().as_fd());
        }
        None
    }

    pub fn with_owner<T>(mut self, owner: T) -> Self
    where
        T: Send + Unpin + 'static,
    {
        self.stream = Box::new(RuntimeOwnedIo::new(self.stream, owner));
        self
    }
}

#[derive(Debug)]
pub struct PrependStream<S> {
    pub head: Bytes,
    pub inner: S,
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

pub struct Http1Head {
    pub status_line: String,
    pub status_code: u16,
    pub header_lines: Vec<String>,
    pub trailing: Bytes,
}

/// Read an HTTP/1.x status line and headers capped at 16 KiB, returning any trailing bytes.
pub async fn read_http1_head(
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

/// Write a full protocol request header and flush it under flow observation.
pub async fn write_request<W: tokio::io::AsyncWrite + Unpin + ?Sized>(
    stream: &mut W,
    request: &[u8],
) -> io::Result<()> {
    use tokio::io::AsyncWriteExt;
    let write = async {
        stream.write_all(request).await?;
        stream.flush().await
    };
    crate::flow_observation::request_write(std::pin::pin!(write)).await
}

/// Poison flag of a reliable stream that carries every destination's frames.
///
/// A write cancelled or failed partway leaves a partial frame, so the flag
/// stays set until the frame completes; dropping the guard never clears it.
/// Callers already hold the stream's writer lock, so `begin` is not a CAS.
#[derive(Debug, Default)]
pub struct FramePoison(std::sync::atomic::AtomicBool);

impl FramePoison {
    /// Fails fast on a torn stream without marking a new write in flight.
    pub fn check(&self) -> std::io::Result<()> {
        if self.is_set() {
            return Err(honk_adapter::FrameInterrupted.into());
        }
        Ok(())
    }

    /// Marks a frame write in flight. From here the write can leave a partial
    /// frame, so the datagram is `admitted`: a later deadline tears the stream
    /// rather than staying packet-local congestion.
    pub fn begin(
        &self,
        admitted: Option<&std::sync::atomic::AtomicBool>,
    ) -> std::io::Result<FrameWrite<'_>> {
        self.check()?;
        self.0.store(true, std::sync::atomic::Ordering::Release);
        if let Some(admitted) = admitted {
            admitted.store(true, std::sync::atomic::Ordering::Release);
        }
        Ok(FrameWrite(&self.0))
    }

    /// The caller serializes the frame writer. TLS can take custody on its
    /// first poll even if it returns Pending. A byte-counting socket or queue
    /// takes custody only when it reports a positive write.
    pub async fn write_checked<W: tokio::io::AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
        frame: &[u8],
        admitted: Option<&std::sync::atomic::AtomicBool>,
        tls_handoff: bool,
        current: &(dyn Fn() -> bool + Send + Sync),
    ) -> std::io::Result<()> {
        use std::io::{Error, ErrorKind};
        use tokio::io::AsyncWriteExt;

        self.check()?;
        let accepted = if tls_handoff {
            if !current() {
                return Err(honk_adapter::PacketRejection::Cancelled.into());
            }
            0
        } else {
            let n = std::future::poll_fn(|cx| {
                if !current() {
                    return std::task::Poll::Ready(Err(
                        honk_adapter::PacketRejection::Cancelled.into()
                    ));
                }
                std::pin::Pin::new(&mut *writer).poll_write(cx, frame)
            })
            .await?;
            if n == 0 {
                return Err(Error::from(ErrorKind::WriteZero));
            }
            n
        };
        let write = self.begin(admitted)?;
        writer.write_all(&frame[accepted..]).await?;
        writer.flush().await?;
        write.complete();
        Ok(())
    }

    pub fn is_set(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::Acquire)
    }
}

#[must_use]
pub struct FrameWrite<'a>(&'a std::sync::atomic::AtomicBool);

impl FrameWrite<'_> {
    pub fn complete(self) {
        self.0.store(false, std::sync::atomic::Ordering::Release);
    }
}

/// Shared dial-time network gate: no `network` restriction means UDP is allowed;
/// otherwise the comma-separated list must contain "udp".
pub fn network_allows_udp(node: &honk_config::node::Node) -> bool {
    node.network().is_none_or(|network| {
        network
            .split(',')
            .any(|entry| entry.trim().eq_ignore_ascii_case("udp"))
    })
}
