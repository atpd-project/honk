//! NaiveProxy HTTP/2 CONNECT server inbound with Basic Auth and Variant 1 padding.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use base64::Engine as _;
use bytes::{Buf, Bytes};
use honk_config::inbound::NaiveInboundConfig;
use honk_outbound::proxy::naive::{NaivePaddingStream, PaddingType, generate_padding_header};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::JoinHandle;
use tracing::debug;

use crate::{InboundMeta, InboundRouter, TargetAddr, relay_bidirectional};

pub(crate) async fn spawn(
    cfg: NaiveInboundConfig,
    listen: SocketAddr,
    router: Arc<dyn InboundRouter>,
    mut shutdown: crate::InboundShutdown,
) -> anyhow::Result<JoinHandle<()>> {
    let auth_headers: Arc<Vec<(String, String)>> = Arc::new(
        cfg.effective_users()
            .into_iter()
            .map(|u| {
                let raw = format!("{}:{}", u.name, u.credential);
                let b64 = base64::engine::general_purpose::STANDARD.encode(raw.as_bytes());
                (u.name, format!("Basic {b64}"))
            })
            .collect(),
    );
    if auth_headers.is_empty() {
        anyhow::bail!("naive inbound requires at least one user");
    }
    let tls_acceptor = crate::tls::ServerTlsAcceptor::from_tls_config(cfg.tls.as_ref(), "naive")?;
    let listener = crate::bind_tcp_listener(listen).await?;
    let limiter = crate::InboundConnLimiter::default_limits();
    let name = cfg.tag.clone();

    Ok(tokio::spawn(async move {
        loop {
            let (stream, peer) = tokio::select! {
                _ = shutdown.cancelled() => break,
                res = crate::accept_with_backoff(&listener) => match res {
                    Ok(pair) => pair,
                    Err(err) => {
                        debug!(inbound = %name, error = %err, "naive accept error");
                        break;
                    }
                },
            };
            let Some(permit) = limiter.try_acquire(peer.ip()) else {
                debug!(inbound = %name, %peer, "naive connection limit reached; dropping");
                continue;
            };
            let _ = stream.set_nodelay(true);
            let tls_acceptor = tls_acceptor.clone();
            let auth_headers = Arc::clone(&auth_headers);
            let router = Arc::clone(&router);
            let name = name.clone();
            let mut conn_shutdown = shutdown.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let carrier: Box<dyn honk_adapter::AsyncReadWrite> = match tls_acceptor {
                    Some(acceptor) => {
                        let is_reality =
                            matches!(acceptor, crate::tls::ServerTlsAcceptor::Reality(_));
                        let accept_res = if is_reality {
                            tokio::select! {
                                _ = conn_shutdown.cancelled() => return,
                                res = acceptor.accept(stream) => Ok(res),
                            }
                        } else {
                            tokio::select! {
                                _ = conn_shutdown.cancelled() => return,
                                res = tokio::time::timeout(
                                    crate::DEFAULT_HANDSHAKE_TIMEOUT,
                                    acceptor.accept(stream),
                                ) => res,
                            }
                        };
                        match accept_res {
                            Ok(Ok(Some(crate::tls::AcceptedTlsStream::Standard(s)))) => Box::new(s),
                            Ok(Ok(Some(crate::tls::AcceptedTlsStream::Reality(s)))) => Box::new(s),
                            Ok(Ok(None)) => return,
                            Ok(Err(err)) => {
                                debug!(inbound = %name, %peer, error = %err, "naive TLS accept failed");
                                return;
                            }
                            Err(_) => {
                                debug!(inbound = %name, %peer, "naive TLS handshake timed out");
                                return;
                            }
                        }
                    }
                    None => Box::new(stream),
                };
                if let Err(err) = serve_h2_connection(
                    carrier,
                    peer,
                    auth_headers,
                    name.clone(),
                    router,
                    conn_shutdown,
                )
                .await
                {
                    debug!(inbound = %name, %peer, error = %err, "naive H2 connection ended");
                }
            });
        }
    }))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn negotiate_request_padding(headers: &http::HeaderMap) -> (PaddingType, bool) {
    let has_padding_header = headers.contains_key("padding");
    if let Some(req) = headers.get("padding-type-request")
        && let Ok(text) = req.to_str()
    {
        for item in text.split(',') {
            if item.trim() == "1" {
                return (PaddingType::Variant1, true);
            }
        }
    }
    (PaddingType::None, has_padding_header)
}

fn parse_authority_target(authority: &str) -> io::Result<TargetAddr> {
    if let Ok(sock) = authority.parse::<SocketAddr>() {
        return Ok(TargetAddr::Ip(sock));
    }
    let (host, port_str) = authority.rsplit_once(':').ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "missing port in CONNECT target",
        )
    })?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let port: u16 = port_str
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid CONNECT port"))?;
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        Ok(TargetAddr::Ip(SocketAddr::new(ip, port)))
    } else {
        Ok(TargetAddr::Domain(host.to_owned(), port))
    }
}

async fn serve_h2_connection<S>(
    carrier: S,
    peer: SocketAddr,
    auth_headers: Arc<Vec<(String, String)>>,
    inbound_name: String,
    router: Arc<dyn InboundRouter>,
    mut shutdown: crate::InboundShutdown,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let handshake = h2::server::Builder::new()
        .initial_window_size(4 * 1024 * 1024)
        .initial_connection_window_size(8 * 1024 * 1024)
        .max_frame_size(64 * 1024)
        .max_concurrent_streams(1024)
        .handshake::<S, Bytes>(carrier);
    let mut conn = tokio::select! {
        _ = shutdown.cancelled() => return Ok(()),
        res = tokio::time::timeout(crate::DEFAULT_HANDSHAKE_TIMEOUT, handshake) => {
            res.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "naive H2 handshake timed out"))?
                .map_err(io::Error::other)?
        }
    };

    loop {
        let next = tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            res = conn.accept() => res,
        };
        let Some(res) = next else {
            break;
        };
        let (req, mut respond) = match res {
            Ok(pair) => pair,
            Err(err) => return Err(io::Error::other(err)),
        };
        let auth_headers = Arc::clone(&auth_headers);
        let router = Arc::clone(&router);
        let inbound_name = inbound_name.clone();
        let mut stream_shutdown = shutdown.clone();
        tokio::spawn(async move {
            if req.method() != http::Method::CONNECT {
                let resp = http::Response::builder()
                    .status(http::StatusCode::METHOD_NOT_ALLOWED)
                    .body(())
                    .unwrap();
                let _ = respond.send_response(resp, true);
                return;
            }
            let auth_val = req
                .headers()
                .get(http::header::PROXY_AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let Some((user_name, _)) = auth_headers
                .iter()
                .find(|(_, expected)| constant_time_eq(auth_val.as_bytes(), expected.as_bytes()))
            else {
                let resp = http::Response::builder()
                    .status(http::StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                    .header(http::header::PROXY_AUTHENTICATE, "Basic realm=\"naive\"")
                    .body(())
                    .unwrap();
                let _ = respond.send_response(resp, true);
                return;
            };
            let Some(authority) = req.uri().authority().map(|a| a.as_str()) else {
                let resp = http::Response::builder()
                    .status(http::StatusCode::BAD_REQUEST)
                    .body(())
                    .unwrap();
                let _ = respond.send_response(resp, true);
                return;
            };
            let Ok(target) = parse_authority_target(authority) else {
                let resp = http::Response::builder()
                    .status(http::StatusCode::BAD_REQUEST)
                    .body(())
                    .unwrap();
                let _ = respond.send_response(resp, true);
                return;
            };

            let (padding_type, reply_padding_header) = negotiate_request_padding(req.headers());
            let meta = InboundMeta {
                inbound_name: inbound_name.clone(),
                inbound_type: "naive",
                protocol: "naive",
                auth_user: Some(user_name.clone()),
                src_addr: peer,
            };
            let Ok(outbound) = router.open_tcp(&meta, &target).await else {
                let resp = http::Response::builder()
                    .status(http::StatusCode::BAD_GATEWAY)
                    .body(())
                    .unwrap();
                let _ = respond.send_response(resp, true);
                return;
            };

            let mut resp_builder = http::Response::builder().status(http::StatusCode::OK);
            if reply_padding_header {
                resp_builder = resp_builder.header("padding", generate_padding_header());
            }
            if padding_type == PaddingType::Variant1 {
                resp_builder = resp_builder.header("padding-type-reply", "1");
            }
            let resp = resp_builder.body(()).unwrap();
            let Ok(send_stream) = respond.send_response(resp, false) else {
                return;
            };
            let h2_io = H2ConnectStream::new(req.into_body(), send_stream);
            let client_stream = NaivePaddingStream::new(h2_io, padding_type);
            tokio::select! {
                _ = stream_shutdown.cancelled() => {}
                _ = relay_bidirectional(client_stream, outbound, &inbound_name) => {}
            }
        });
    }
    Ok(())
}

struct H2ConnectStream {
    recv: h2::RecvStream,
    send: h2::SendStream<Bytes>,
    pending: Bytes,
}

impl H2ConnectStream {
    fn new(recv: h2::RecvStream, send: h2::SendStream<Bytes>) -> Self {
        Self {
            recv,
            send,
            pending: Bytes::new(),
        }
    }
}

impl AsyncRead for H2ConnectStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pending.is_empty() {
            match self.recv.poll_data(cx) {
                Poll::Ready(Some(Ok(chunk))) => {
                    let _ = self.recv.flow_control().release_capacity(chunk.len());
                    if chunk.is_empty() {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    self.pending = chunk;
                }
                Poll::Ready(Some(Err(err))) => {
                    if matches!(
                        err.reason(),
                        Some(h2::Reason::NO_ERROR | h2::Reason::CANCEL)
                    ) {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::Error::other(err)));
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
        let n = buf.remaining().min(self.pending.len());
        buf.put_slice(&self.pending[..n]);
        self.pending.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for H2ConnectStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let max = buf.len().min(64 * 1024);
        self.send.reserve_capacity(max);
        match self.send.poll_capacity(cx) {
            Poll::Ready(Some(Ok(cap))) => {
                let n = cap.min(max);
                self.send
                    .send_data(Bytes::copy_from_slice(&buf[..n]), false)
                    .map_err(io::Error::other)?;
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Some(Err(err))) => Poll::Ready(Err(io::Error::other(err))),
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "h2 send stream closed",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.send.send_data(Bytes::new(), true);
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct EchoRouter;

    #[async_trait]
    impl InboundRouter for EchoRouter {
        async fn open_tcp(
            &self,
            _meta: &InboundMeta,
            _target: &TargetAddr,
        ) -> io::Result<Box<dyn honk_adapter::AsyncReadWrite>> {
            let (client, mut server) = tokio::io::duplex(8192);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = server.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if server.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
            Ok(Box::new(client))
        }

        async fn open_udp(
            &self,
            _meta: &InboundMeta,
            _target: &TargetAddr,
        ) -> io::Result<Arc<dyn honk_adapter::PacketTransport>> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "unused"))
        }
    }

    #[tokio::test]
    async fn naive_h2_connect_variant1_padding_echo_and_auth_rejection() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let auth = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(b"alice:secret")
        );
        let auth_headers = Arc::new(vec![("alice".to_owned(), auth.clone())]);
        let peer: SocketAddr = "127.0.0.1:46000".parse().unwrap();

        let (_shutdown_tx, shutdown) = crate::InboundShutdown::new_pair();
        let server_task = tokio::spawn(async move {
            serve_h2_connection(
                server_io,
                peer,
                auth_headers,
                "naive-in".to_owned(),
                Arc::new(EchoRouter),
                shutdown,
            )
            .await
        });

        let (mut send_req, conn) = h2::client::handshake(client_io).await.unwrap();
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        // 1. Unauthorized request -> 407
        let bad_req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri("example.com:443")
            .header(http::header::PROXY_AUTHORIZATION, "Basic d3Jvbmc6cGFzcw==")
            .body(())
            .unwrap();
        let (bad_fut, _) = send_req.send_request(bad_req, true).unwrap();
        let bad_resp = bad_fut.await.unwrap();
        assert_eq!(
            bad_resp.status(),
            http::StatusCode::PROXY_AUTHENTICATION_REQUIRED
        );
        drop(bad_resp);

        // 2. Authorized request with Variant 1 padding -> 200 OK + echo
        let ok_req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri("example.com:443")
            .header(http::header::PROXY_AUTHORIZATION, auth)
            .header("padding", generate_padding_header())
            .header("padding-type-request", "1, 0")
            .body(())
            .unwrap();
        let (resp_fut, send_stream) = send_req.send_request(ok_req, false).unwrap();
        let resp = resp_fut.await.unwrap();
        assert_eq!(resp.status(), http::StatusCode::OK);
        assert_eq!(resp.headers()["padding-type-reply"], "1");

        let h2_io = H2ConnectStream::new(resp.into_body(), send_stream);
        let mut padded = NaivePaddingStream::new(h2_io, PaddingType::Variant1);
        padded.write_all(b"hello-naive-server").await.unwrap();
        padded.flush().await.unwrap();
        let mut buf = [0u8; 18];
        padded.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello-naive-server");
        padded.shutdown().await.unwrap();

        drop(padded);
        drop(send_req);
        let _ = conn_task.await;
        let _ = server_task.await;
    }
}
