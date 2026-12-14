//! Trojan TLS TCP/UDP server inbound (BoringSSL 5.2).

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Context as _;
use boring::ssl::{SslAcceptor, SslFiletype, SslMethod};
use honk_config::inbound::InboundConfig;
use sha2::{Digest as _, Sha224};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tracing::debug;

use crate::socks_addr::{encode_socket_addr, read_socks_addr};
use crate::{InboundMeta, InboundRouter, relay_bidirectional};

const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;

pub async fn spawn(
    cfg: InboundConfig,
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
    let cert_path = cfg
        .tls_cert
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("trojan inbound requires tls_cert"))?;
    let key_path = cfg
        .tls_key
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("trojan inbound requires tls_key"))?;

    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
    builder.set_read_ahead(true);
    builder
        .set_certificate_chain_file(cert_path)
        .with_context(|| format!("failed to load trojan TLS cert '{cert_path}'"))?;
    builder
        .set_private_key_file(key_path, SslFiletype::PEM)
        .with_context(|| format!("failed to load trojan TLS key '{key_path}'"))?;
    builder
        .check_private_key()
        .context("trojan TLS cert and key do not match")?;
    let acceptor = Arc::new(builder.build());

    let listener = TcpListener::bind(listen).await?;
    let name = cfg.name.clone();
    Ok(tokio::spawn(async move {
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(pair) => pair,
                Err(err) => {
                    debug!(inbound = %name, error = %err, "trojan accept error");
                    continue;
                }
            };
            let accepted = std::time::Instant::now();
            let _ = stream.set_nodelay(true);
            let acceptor = Arc::clone(&acceptor);
            let router = Arc::clone(&router);
            let user_hashes = Arc::clone(&user_hashes);
            let name = name.clone();
            tokio::spawn(async move {
                match tokio_boring::accept(
                    &acceptor,
                    crate::HandshakeBufferedStream::new(stream, accepted),
                )
                .await
                {
                    Ok(mut tls_stream) => {
                        tls_stream.get_mut().finish_handshake();
                        if let Err(err) = handle_client(
                            crate::TlsCoalescedStream::new(tls_stream),
                            peer,
                            &user_hashes,
                            &name,
                            router,
                        )
                        .await
                        {
                            debug!(inbound = %name, %peer, error = %err, "trojan client ended");
                        }
                    }
                    Err(err) => {
                        debug!(inbound = %name, %peer, error = %err, "trojan TLS accept failed");
                    }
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
    mut stream: S,
    peer: SocketAddr,
    user_hashes: &[(String, [u8; 56])],
    inbound_name: &str,
    router: Arc<dyn InboundRouter>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut hash_buf = [0u8; 56];
    stream.read_exact(&mut hash_buf).await?;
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
    stream.read_exact(&mut crlf).await?;
    if crlf != *b"\r\n" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trojan missing CRLF after hash",
        ));
    }

    let mut cmd = [0u8; 1];
    stream.read_exact(&mut cmd).await?;
    let target = read_socks_addr(&mut stream).await?;
    stream.read_exact(&mut crlf).await?;
    if crlf != *b"\r\n" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trojan missing CRLF after target",
        ));
    }

    let meta = InboundMeta {
        inbound_name: inbound_name.to_owned(),
        protocol: "trojan",
        src_addr: peer,
    };

    match cmd[0] {
        CMD_CONNECT => {
            let upstream = router.open_tcp(&meta, &target).await?;
            relay_bidirectional(stream, upstream, inbound_name).await;
            Ok(())
        }
        CMD_UDP_ASSOCIATE => {
            let udp = router.open_udp(&meta, &target).await?;
            let (mut reader, mut writer) = tokio::io::split(stream);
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
