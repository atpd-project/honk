//! Trojan TLS TCP/UDP server inbound (BoringSSL 5.2).

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use honk_config::inbound::TrojanInboundConfig;
use sha2::{Digest as _, Sha224};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::task::JoinHandle;
use tracing::debug;

use crate::socks_addr::{encode_socket_addr, read_socks_addr};
use crate::{InboundMeta, InboundRouter, relay_bidirectional};

const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;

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
                let carrier: Box<dyn honk_outbound::proxy::AsyncReadWrite> = match tls_acceptor {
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
            let udp = router.open_udp(&meta, &target).await?;
            reader.finish_head();
            let (mut reader, mut writer) = tokio::io::split(reader);
            let udp_recv = Arc::clone(&udp);
            let reply_task = tokio::spawn(async move {
                let mut buf = vec![0u8; 65535];
                let mut frame = Vec::with_capacity(2048);
                while let Ok((n, src)) = udp_recv.recv_packet(&mut buf).await {
                    let Ok(len) = u16::try_from(n) else {
                        continue;
                    };
                    frame.clear();
                    encode_socket_addr(src, &mut frame);
                    frame.extend_from_slice(&len.to_be_bytes());
                    frame.extend_from_slice(b"\r\n");
                    frame.extend_from_slice(&buf[..n]);
                    if writer.write_all(&frame).await.is_err() || writer.flush().await.is_err() {
                        break;
                    }
                }
            });

            let mut pkt_buf = Vec::new();
            loop {
                if read_socks_addr(&mut reader).await.is_err() {
                    break;
                }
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
                if udp.send_packet(&pkt_buf).await.is_err() {
                    break;
                }
            }
            reply_task.abort();
            Ok(())
        }
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported trojan command",
        )),
    }
}
