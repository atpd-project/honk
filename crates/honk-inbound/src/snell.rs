//! Snell v4 & v6 TCP server inbound reusing `honk_outbound::proxy::snell::{v4::V4Conn, v6::V6Conn}`.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use honk_config::inbound::InboundConfig;
use std::pin::Pin;
use std::task::{Context, Poll};

use honk_outbound::proxy::snell::protocol::{
    COMMAND_CONNECT, COMMAND_CONNECT_V2, HEADER_VERSION, RESPONSE_ERROR, RESPONSE_PONG,
    RESPONSE_TUNNEL, is_zero_chunk,
};
use honk_outbound::proxy::snell::v4::V4Conn;
use honk_outbound::proxy::snell::v6::{SnellV6Mode, V6Codec, V6Conn};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tracing::debug;

use crate::{InboundMeta, InboundRouter, TargetAddr, relay_bidirectional};

const COMMAND_PING: u8 = 0;

pub async fn spawn(
    cfg: InboundConfig,
    listen: SocketAddr,
    router: Arc<dyn InboundRouter>,
) -> anyhow::Result<JoinHandle<()>> {
    let psk: Arc<[u8]> = Arc::from(
        cfg.password
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("snell inbound requires password (psk)"))?
            .as_bytes(),
    );
    let version = cfg.version.unwrap_or(4);
    let v6_mode = SnellV6Mode::parse(cfg.snell_mode.as_deref().unwrap_or("")).ok_or_else(|| {
        anyhow::anyhow!("invalid snell_mode (expected default, unshaped, or unsafe-raw)")
    })?;
    let listener = TcpListener::bind(listen).await?;
    let name = cfg.name.clone();

    Ok(tokio::spawn(async move {
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(pair) => pair,
                Err(err) => {
                    debug!(inbound = %name, error = %err, "snell accept error");
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            let psk = Arc::clone(&psk);
            let router = Arc::clone(&router);
            let name = name.clone();
            tokio::spawn(async move {
                let res = if version == 6 {
                    let codec = V6Codec::new(v6_mode, &psk);
                    let conn = V6Conn::new_stream(stream, psk, codec);
                    handle_snell_stream(conn, peer, &name, router).await
                } else {
                    let conn = V4Conn::new(stream, psk);
                    handle_snell_stream(conn, peer, &name, router).await
                };
                if let Err(err) = res {
                    debug!(inbound = %name, %peer, error = %err, "snell client ended");
                }
            });
        }
    }))
}

async fn handle_snell_stream<S>(
    mut conn: S,
    peer: SocketAddr,
    inbound_name: &str,
    router: Arc<dyn InboundRouter>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut hdr = [0u8; 3];
    conn.read_exact(&mut hdr).await?;
    if hdr[0] != HEADER_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported snell version",
        ));
    }
    let cmd = hdr[1];
    let client_id_len = hdr[2] as usize;
    if client_id_len > 0 {
        let mut client_id = vec![0u8; client_id_len];
        conn.read_exact(&mut client_id).await?;
    }

    match cmd {
        COMMAND_PING => {
            conn.write_all(&[RESPONSE_PONG]).await?;
            conn.flush().await?;
            Ok(())
        }
        COMMAND_CONNECT | COMMAND_CONNECT_V2 => {
            let mut host_len = [0u8; 1];
            conn.read_exact(&mut host_len).await?;
            let mut host_bytes = vec![0u8; host_len[0] as usize];
            conn.read_exact(&mut host_bytes).await?;
            let mut port_bytes = [0u8; 2];
            conn.read_exact(&mut port_bytes).await?;

            let host = String::from_utf8(host_bytes)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid snell host"))?;
            let port = u16::from_be_bytes(port_bytes);
            let target = match host.parse::<IpAddr>() {
                Ok(ip) => TargetAddr::Ip(SocketAddr::new(ip, port)),
                Err(_) => TargetAddr::Domain(host, port),
            };

            let meta = InboundMeta {
                inbound_name: inbound_name.to_owned(),
                inbound_type: "snell",
                protocol: "snell",
                auth_user: None,
                src_addr: peer,
            };

            match router.open_tcp(&meta, &target).await {
                Ok(upstream) => {
                    conn.write_all(&[RESPONSE_TUNNEL]).await?;
                    conn.flush().await?;
                    relay_bidirectional(ZeroChunkEof::new(conn), upstream, inbound_name).await;
                    Ok(())
                }
                Err(err) => {
                    let msg = err.to_string();
                    let msg_bytes = &msg.as_bytes()[..msg.len().min(255)];
                    let mut resp = Vec::with_capacity(3 + msg_bytes.len());
                    resp.push(RESPONSE_ERROR);
                    resp.push(1);
                    resp.push(msg_bytes.len() as u8);
                    resp.extend_from_slice(msg_bytes);
                    let _ = conn.write_all(&resp).await;
                    let _ = conn.flush().await;
                    Err(err)
                }
            }
        }
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported snell command",
        )),
    }
}

/// Surfaces the client's zero-chunk half-close as EOF, so the relay forwards
/// the shutdown upstream and keeps the download direction open.
struct ZeroChunkEof<S> {
    inner: S,
    eof: bool,
}

impl<S> ZeroChunkEof<S> {
    fn new(inner: S) -> Self {
        Self { inner, eof: false }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ZeroChunkEof<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.eof {
            return Poll::Ready(Ok(()));
        }
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Err(e)) if is_zero_chunk(&e) => {
                self.eof = true;
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ZeroChunkEof<S> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn zero_chunk_half_close_reads_as_eof_and_keeps_writes_open() {
        let (a, b) = tokio::io::duplex(8192);
        let psk: Arc<[u8]> = Arc::from(b"k".as_slice());
        let mut client = V4Conn::new(a, Arc::clone(&psk));
        let mut server = ZeroChunkEof::new(V4Conn::new(b, psk));

        client.write_all(b"abc").await.unwrap();
        std::future::poll_fn(|cx| Pin::new(&mut client).poll_write(cx, &[]))
            .await
            .unwrap();
        client.flush().await.unwrap();

        let mut got = Vec::new();
        server.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"abc");
        assert_eq!(server.read(&mut [0u8; 1]).await.unwrap(), 0);

        server.write_all(b"reply").await.unwrap();
        server.flush().await.unwrap();
        let mut reply = [0u8; 5];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"reply");
    }
}
