//! Trojan TLS TCP/UDP server inbound (BoringSSL 5.2).

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use honk_config::inbound::TrojanInboundConfig;
use sha2::{Digest as _, Sha224};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::debug;

use crate::socks_addr::{encode_socket_addr, read_socks_addr};
use crate::{InboundMeta, InboundRouter, TargetAddr, relay_bidirectional};

const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;
const MAX_UDP_SESSIONS: usize = 256;
const UDP_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const UDP_REPLY_QUEUE_CAP: usize = 256;

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct UdpSession {
    transport: Arc<dyn honk_adapter::PacketTransport>,
    reply_task: JoinHandle<()>,
    last_active_ms: Arc<AtomicU64>,
}

impl Drop for UdpSession {
    fn drop(&mut self) {
        self.reply_task.abort();
    }
}

fn elapsed_ms(started_at: Instant) -> u64 {
    u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn prune_idle_sessions(sessions: &mut HashMap<TargetAddr, UdpSession>, now_ms: u64) {
    let idle_ms = u64::try_from(UDP_SESSION_IDLE_TIMEOUT.as_millis()).unwrap_or(u64::MAX);
    sessions.retain(|_, sess| {
        !sess.reply_task.is_finished()
            && now_ms.saturating_sub(sess.last_active_ms.load(Ordering::Relaxed)) < idle_ms
    });
}

fn spawn_udp_reply_task(
    udp_recv: Arc<dyn honk_adapter::PacketTransport>,
    reply_tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    started_at: Instant,
    last_active_ms: Arc<AtomicU64>,
) -> JoinHandle<()> {
    let idle_ms = u64::try_from(UDP_SESSION_IDLE_TIMEOUT.as_millis()).unwrap_or(u64::MAX);
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            match tokio::time::timeout(UDP_SESSION_IDLE_TIMEOUT, udp_recv.recv_packet(&mut buf))
                .await
            {
                Ok(Ok((n, src))) => {
                    last_active_ms.store(elapsed_ms(started_at), Ordering::Relaxed);
                    if reply_tx.send((src, buf[..n].to_vec())).await.is_err() {
                        break;
                    }
                }
                Ok(Err(_)) => break,
                Err(_) => {
                    let now_ms = elapsed_ms(started_at);
                    if now_ms.saturating_sub(last_active_ms.load(Ordering::Relaxed)) >= idle_ms {
                        break;
                    }
                }
            }
        }
    })
}

pub async fn spawn(
    cfg: TrojanInboundConfig,
    listen: SocketAddr,
    router: Arc<dyn InboundRouter>,
) -> anyhow::Result<JoinHandle<()>> {
    let user_hashes: Arc<Vec<(String, [u8; 56])>> = Arc::new(
        cfg.effective_users()
            .into_iter()
            .map(|u| (u.name, trojan_password_hash(&u.credential)))
            .collect(),
    );
    if user_hashes.is_empty() {
        anyhow::bail!("trojan inbound requires at least one password/user");
    }
    let tls_acceptor = crate::tls::ServerTlsAcceptor::from_tls_config(cfg.tls.as_ref(), "trojan")?;
    let server_transport = crate::transport::ServerTransport::from_config(cfg.transport.as_ref())?;
    let mux_enabled = cfg.multiplex.as_ref().is_some_and(|m| m.enabled);

    let listener = crate::bind_tcp_listener(listen).await?;
    let name = cfg.tag.clone();
    Ok(tokio::spawn(async move {
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(pair) => pair,
                Err(err) => {
                    debug!(inbound = %name, error = %err, "trojan accept error");
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            let tls_acceptor = tls_acceptor.clone();
            let server_transport = server_transport.clone();
            let router = Arc::clone(&router);
            let user_hashes = Arc::clone(&user_hashes);
            let name = name.clone();
            tokio::spawn(async move {
                let carrier: Box<dyn honk_adapter::AsyncReadWrite> = match tls_acceptor {
                    Some(acceptor) => match acceptor.accept(stream).await {
                        Ok(Some(crate::tls::AcceptedTlsStream::Standard(s))) => Box::new(s),
                        Ok(Some(crate::tls::AcceptedTlsStream::Reality(s))) => Box::new(s),
                        Ok(None) => return,
                        Err(err) => {
                            debug!(inbound = %name, %peer, error = %err, "trojan TLS accept failed");
                            return;
                        }
                    },
                    None => Box::new(stream),
                };
                let handler_name = name.clone();
                let handler: crate::transport::StreamHandler = Arc::new(move |logical| {
                    let user_hashes = Arc::clone(&user_hashes);
                    let router = Arc::clone(&router);
                    let name = handler_name.clone();
                    Box::pin(async move {
                        if let Err(err) =
                            handle_client(logical, peer, &user_hashes, &name, mux_enabled, router)
                                .await
                        {
                            debug!(inbound = %name, %peer, error = %err, "trojan client ended");
                        }
                    })
                });
                if let Err(err) = server_transport.serve_connection(carrier, handler).await {
                    debug!(inbound = %name, %peer, error = %err, "trojan transport ended");
                }
            });
        }
    }))
}

fn trojan_password_hash(password: &str) -> [u8; 56] {
    let digest = Sha224::digest(password.as_bytes());
    let mut hex = [0u8; 56];
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (i, &b) in digest.iter().enumerate() {
        hex[i * 2] = HEX[(b >> 4) as usize];
        hex[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
    hex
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

async fn handle_client<S>(
    stream: S,
    peer: SocketAddr,
    user_hashes: &[(String, [u8; 56])],
    inbound_name: &str,
    mux_enabled: bool,
    router: Arc<dyn InboundRouter>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut reader = crate::HeadBuf::new(stream);
    let mut hash_buf = [0u8; 56];
    reader.read_exact(&mut hash_buf).await?;
    let Some((user_name, _)) = user_hashes
        .iter()
        .find(|(_, expected)| constant_time_eq(&hash_buf, expected))
    else {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "trojan password mismatch",
        ));
    };
    debug!(inbound = inbound_name, user = %user_name, %peer, "trojan user authenticated");

    let mut crlf = [0u8; 2];
    reader.read_exact(&mut crlf).await?;
    if crlf != *b"\r\n" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trojan missing CRLF after hash",
        ));
    }

    let mut cmd = [0u8; 1];
    reader.read_exact(&mut cmd).await?;
    let target = read_socks_addr(&mut reader).await?;
    reader.read_exact(&mut crlf).await?;
    if crlf != *b"\r\n" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trojan missing CRLF after target",
        ));
    }

    let meta = InboundMeta {
        inbound_name: inbound_name.to_owned(),
        inbound_type: "trojan",
        protocol: "trojan",
        auth_user: Some(user_name.to_owned()),
        src_addr: peer,
    };

    match cmd[0] {
        CMD_CONNECT if mux_enabled && crate::mux::is_mux_target(&target) => {
            reader.finish_head();
            crate::mux::serve_mux_session(reader, meta, router).await
        }
        CMD_CONNECT => {
            let mut upstream = router.open_tcp(&meta, &target).await?;
            let (stream, head_buf, pos, len) = reader.into_parts();
            if pos < len {
                upstream.write_all(&head_buf[pos..len]).await?;
            }
            relay_bidirectional(stream, upstream, inbound_name).await;
            Ok(())
        }
        CMD_UDP_ASSOCIATE => {
            reader.finish_head();
            let (mut reader, mut writer) = tokio::io::split(reader);
            let (reply_tx, mut reply_rx) =
                mpsc::channel::<(SocketAddr, Vec<u8>)>(UDP_REPLY_QUEUE_CAP);
            let _writer_guard = AbortOnDrop(tokio::spawn(async move {
                let mut frame = Vec::with_capacity(2048);
                while let Some((src, data)) = reply_rx.recv().await {
                    let Ok(len) = u16::try_from(data.len()) else {
                        continue;
                    };
                    frame.clear();
                    encode_socket_addr(src, &mut frame);
                    frame.extend_from_slice(&len.to_be_bytes());
                    frame.extend_from_slice(b"\r\n");
                    frame.extend_from_slice(&data);
                    if writer.write_all(&frame).await.is_err() || writer.flush().await.is_err() {
                        break;
                    }
                }
            }));

            let started_at = Instant::now();
            let mut sessions: HashMap<TargetAddr, UdpSession> = HashMap::new();
            let mut pkt_buf = Vec::new();
            loop {
                if reply_tx.is_closed() {
                    break;
                }
                let Ok(dst) = read_socks_addr(&mut reader).await else {
                    break;
                };
                let mut hdr = [0u8; 4];
                if reader.read_exact(&mut hdr).await.is_err() {
                    break;
                }
                if &hdr[2..4] != b"\r\n" {
                    break;
                }
                let len = u16::from_be_bytes([hdr[0], hdr[1]]) as usize;
                pkt_buf.resize(len, 0);
                if reader.read_exact(&mut pkt_buf).await.is_err() {
                    break;
                }

                let now_ms = elapsed_ms(started_at);
                let transport = if let Some(sess) = sessions.get(&dst)
                    && !sess.reply_task.is_finished()
                {
                    sess.last_active_ms.store(now_ms, Ordering::Relaxed);
                    Arc::clone(&sess.transport)
                } else {
                    sessions.remove(&dst);
                    prune_idle_sessions(&mut sessions, now_ms);
                    if sessions.len() >= MAX_UDP_SESSIONS
                        && let Some(oldest_key) = sessions
                            .iter()
                            .min_by_key(|(_, s)| s.last_active_ms.load(Ordering::Relaxed))
                            .map(|(k, _)| k.clone())
                    {
                        sessions.remove(&oldest_key);
                    }
                    let Ok(t) = router.open_udp(&meta, &dst).await else {
                        debug!(inbound = inbound_name, ?dst, "trojan open_udp failed");
                        continue;
                    };
                    let last_active_ms = Arc::new(AtomicU64::new(elapsed_ms(started_at)));
                    let reply_task = spawn_udp_reply_task(
                        Arc::clone(&t),
                        reply_tx.clone(),
                        started_at,
                        Arc::clone(&last_active_ms),
                    );
                    sessions.insert(
                        dst.clone(),
                        UdpSession {
                            transport: Arc::clone(&t),
                            reply_task,
                            last_active_ms,
                        },
                    );
                    t
                };

                if transport.send_packet(&pkt_buf).await.is_err() {
                    sessions.remove(&dst);
                }
            }
            Ok(())
        }
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported trojan command",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use honk_adapter::PacketTransport;
    use parking_lot::Mutex as SyncMutex;

    type RecordedPackets = Arc<SyncMutex<Vec<(SocketAddr, Vec<u8>)>>>;

    #[derive(Debug)]
    struct MockTargetTransport {
        target: SocketAddr,
        log: RecordedPackets,
        tx: mpsc::Sender<Vec<u8>>,
        rx: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    }

    #[async_trait]
    impl PacketTransport for MockTargetTransport {
        fn relay_addr(&self) -> SocketAddr {
            self.target
        }

        async fn send_packet(&self, data: &[u8]) -> io::Result<()> {
            self.log.lock().push((self.target, data.to_vec()));
            let mut reply = b"echo:".to_vec();
            reply.extend_from_slice(data);
            self.tx
                .send(reply)
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "mock closed"))
        }

        async fn recv_packet(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            let mut rx = self.rx.lock().await;
            let Some(pkt) = rx.recv().await else {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "mock closed"));
            };
            let n = pkt.len().min(buf.len());
            buf[..n].copy_from_slice(&pkt[..n]);
            Ok((n, self.target))
        }
    }

    struct MultiTargetUdpRouter {
        log: RecordedPackets,
    }

    #[async_trait]
    impl InboundRouter for MultiTargetUdpRouter {
        async fn open_tcp(
            &self,
            _meta: &InboundMeta,
            _target: &TargetAddr,
        ) -> io::Result<Box<dyn honk_adapter::AsyncReadWrite>> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "unused"))
        }

        async fn open_udp(
            &self,
            _meta: &InboundMeta,
            target: &TargetAddr,
        ) -> io::Result<Arc<dyn PacketTransport>> {
            let TargetAddr::Ip(addr) = *target else {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "ip only"));
            };
            let (tx, rx) = mpsc::channel(16);
            Ok(Arc::new(MockTargetTransport {
                target: addr,
                log: Arc::clone(&self.log),
                tx,
                rx: tokio::sync::Mutex::new(rx),
            }))
        }
    }

    #[tokio::test]
    async fn trojan_udp_multi_target_routes_per_packet() {
        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let password = "secret-trojan-password";
        let user_hashes = vec![("alice".to_owned(), trojan_password_hash(password))];
        let peer: SocketAddr = "127.0.0.1:46000".parse().unwrap();
        let log = Arc::new(SyncMutex::new(Vec::new()));
        let router = Arc::new(MultiTargetUdpRouter {
            log: Arc::clone(&log),
        });

        let server_task = tokio::spawn(async move {
            handle_client(server, peer, &user_hashes, "trojan-in", false, router).await
        });

        let target_a: SocketAddr = "198.51.100.1:5353".parse().unwrap();
        let target_b: SocketAddr = "203.0.113.2:4433".parse().unwrap();

        // Trojan UDP associate handshake referencing target_a.
        let mut req = Vec::new();
        req.extend_from_slice(&trojan_password_hash(password));
        req.extend_from_slice(b"\r\n");
        req.push(CMD_UDP_ASSOCIATE);
        encode_socket_addr(target_a, &mut req);
        req.extend_from_slice(b"\r\n");

        // Packet 1 -> target_a
        encode_socket_addr(target_a, &mut req);
        req.extend_from_slice(&(6u16).to_be_bytes());
        req.extend_from_slice(b"\r\n");
        req.extend_from_slice(b"ping-a");

        // Packet 2 -> target_b (must NOT be misrouted to target_a)
        encode_socket_addr(target_b, &mut req);
        req.extend_from_slice(&(6u16).to_be_bytes());
        req.extend_from_slice(b"\r\n");
        req.extend_from_slice(b"ping-b");

        client.write_all(&req).await.unwrap();
        client.flush().await.unwrap();

        let mut replies = HashMap::new();
        for _ in 0..2 {
            let src = read_socks_addr(&mut client).await.unwrap();
            let mut hdr = [0u8; 4];
            client.read_exact(&mut hdr).await.unwrap();
            assert_eq!(&hdr[2..4], b"\r\n");
            let len = u16::from_be_bytes([hdr[0], hdr[1]]) as usize;
            let mut payload = vec![0u8; len];
            client.read_exact(&mut payload).await.unwrap();
            replies.insert(src, payload);
        }

        assert_eq!(
            replies.get(&TargetAddr::Ip(target_a)).map(Vec::as_slice),
            Some(b"echo:ping-a".as_slice())
        );
        assert_eq!(
            replies.get(&TargetAddr::Ip(target_b)).map(Vec::as_slice),
            Some(b"echo:ping-b".as_slice())
        );

        let recorded = log.lock().clone();
        assert!(recorded.contains(&(target_a, b"ping-a".to_vec())));
        assert!(recorded.contains(&(target_b, b"ping-b".to_vec())));

        drop(client);
        server_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn trojan_rejects_wrong_password() {
        let (mut client, server) = tokio::io::duplex(4096);
        let user_hashes = vec![("alice".to_owned(), trojan_password_hash("correct"))];
        let peer: SocketAddr = "127.0.0.1:46001".parse().unwrap();
        let router = Arc::new(MultiTargetUdpRouter {
            log: Arc::new(SyncMutex::new(Vec::new())),
        });

        let server_task = tokio::spawn(async move {
            handle_client(server, peer, &user_hashes, "trojan-in", false, router).await
        });

        client
            .write_all(&trojan_password_hash("wrong"))
            .await
            .unwrap();
        let err = server_task.await.unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }
}
