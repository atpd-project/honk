use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use anyhow::Context as _;
use boring::ssl::{SslAcceptor, SslFiletype, SslMethod};
use honk_config::inbound::InboundConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tracing::debug;

use crate::reality::{self, RealityAcceptResult, RealityServerConfig};
use crate::{InboundMeta, InboundRouter, TargetAddr, relay_bidirectional};

const VLESS_VERSION: u8 = 0;
const CMD_TCP: u8 = 1;
const CMD_UDP: u8 = 2;

const ATYP_IPV4: u8 = 1;
const ATYP_DOMAIN: u8 = 2;
const ATYP_IPV6: u8 = 3;

pub async fn spawn(
    cfg: InboundConfig,
    listen: SocketAddr,
    router: Arc<dyn InboundRouter>,
) -> anyhow::Result<JoinHandle<()>> {
    let expected_uuid = parse_uuid(cfg.uuid.as_deref().unwrap_or_default())
        .ok_or_else(|| anyhow::anyhow!("invalid VLESS uuid"))?;

    let reality_cfg = match (&cfg.reality_dest, &cfg.reality_private_key) {
        (Some(dest), Some(priv_key)) => Some(Arc::new(RealityServerConfig::new(
            dest.clone(),
            priv_key,
            &cfg.reality_short_ids,
            cfg.reality_server_names.clone(),
        )?)),
        (None, None) => None,
        _ => anyhow::bail!("vless REALITY requires both reality_dest and reality_private_key"),
    };

    let tls_acceptor = match (&cfg.tls_cert, &cfg.tls_key) {
        (Some(cert), Some(key)) => Some(Arc::new(build_tls_acceptor(cert, key)?)),
        (None, None) => None,
        _ => anyhow::bail!("vless inbound requires both tls_cert and tls_key when TLS is enabled"),
    };

    let listener = TcpListener::bind(listen).await?;
    let name = cfg.name.clone();
    Ok(tokio::spawn(async move {
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(pair) => pair,
                Err(err) => {
                    debug!(inbound = %name, error = %err, "vless accept error");
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            let router = Arc::clone(&router);
            let name = name.clone();
            let tls_acceptor = tls_acceptor.clone();
            let reality_cfg = reality_cfg.clone();
            tokio::spawn(async move {
                let res = if let Some(rcfg) = reality_cfg {
                    match reality::accept(stream, &rcfg).await {
                        Ok(RealityAcceptResult::Authenticated(tls_stream)) => {
                            handle_client(tls_stream, peer, expected_uuid, &name, router).await
                        }
                        Ok(RealityAcceptResult::FallbackHandled) => Ok(()),
                        Err(err) => Err(err),
                    }
                } else {
                    match tls_acceptor {
                        Some(acceptor) => match tokio_boring::accept(&acceptor, stream).await {
                            Ok(tls_stream) => {
                                handle_client(tls_stream, peer, expected_uuid, &name, router).await
                            }
                            Err(err) => {
                                debug!(inbound = %name, %peer, error = %err, "vless TLS accept failed");
                                return;
                            }
                        },
                        None => handle_client(stream, peer, expected_uuid, &name, router).await,
                    }
                };
                if let Err(err) = res {
                    debug!(inbound = %name, %peer, error = %err, "vless client ended");
                }
            });
        }
    }))
}

fn build_tls_acceptor(cert_path: &str, key_path: &str) -> anyhow::Result<SslAcceptor> {
    let mut builder = SslAcceptor::mozilla_modern(SslMethod::tls())?;
    builder
        .set_certificate_chain_file(cert_path)
        .with_context(|| format!("failed to load TLS certificate chain '{cert_path}'"))?;
    builder
        .set_private_key_file(key_path, SslFiletype::PEM)
        .with_context(|| format!("failed to load TLS private key '{key_path}'"))?;
    builder
        .check_private_key()
        .context("TLS certificate and private key do not match")?;
    Ok(builder.build())
}

async fn handle_client<S>(
    mut stream: S,
    peer: SocketAddr,
    expected_uuid: [u8; 16],
    inbound_name: &str,
    router: Arc<dyn InboundRouter>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut header = [0u8; 18];
    stream.read_exact(&mut header).await?;
    if header[0] != VLESS_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported VLESS version",
        ));
    }
    if !constant_time_eq(&header[1..17], &expected_uuid) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "VLESS UUID mismatch",
        ));
    }
    let addons_len = header[17] as usize;
    if addons_len > 0 {
        let mut addons = vec![0u8; addons_len];
        stream.read_exact(&mut addons).await?;
    }

    let mut cmd_port = [0u8; 3];
    stream.read_exact(&mut cmd_port).await?;
    let cmd = cmd_port[0];
    let port = u16::from_be_bytes([cmd_port[1], cmd_port[2]]);
    let target = read_vless_addr(&mut stream, port).await?;

    let meta = InboundMeta {
        inbound_name: inbound_name.to_string(),
        protocol: "vless",
        src_addr: peer,
    };

    match cmd {
        CMD_TCP => {
            let upstream = router.open_tcp(&meta, &target).await?;
            stream.write_all(&[VLESS_VERSION, 0x00]).await?;
            relay_bidirectional(stream, upstream, inbound_name).await;
            Ok(())
        }
        CMD_UDP => {
            let udp = router.open_udp(&meta, &target).await?;
            stream.write_all(&[VLESS_VERSION, 0x00]).await?;
            let (mut reader, mut writer) = tokio::io::split(stream);
            let udp_recv = Arc::clone(&udp);
            let recv_task = tokio::spawn(async move {
                let mut buf = vec![0u8; 65535];
                loop {
                    let Ok((n, _src)) = udp_recv.recv_packet(&mut buf).await else {
                        break;
                    };
                    let Ok(len) = u16::try_from(n) else {
                        continue;
                    };
                    if writer.write_all(&len.to_be_bytes()).await.is_err() {
                        break;
                    }
                    if writer.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
            let mut len_buf = [0u8; 2];
            let mut pkt_buf = Vec::new();
            while reader.read_exact(&mut len_buf).await.is_ok() {
                let pkt_len = u16::from_be_bytes(len_buf) as usize;
                pkt_buf.resize(pkt_len, 0);
                if reader.read_exact(&mut pkt_buf).await.is_err() {
                    break;
                }
                if udp.send_packet(&pkt_buf).await.is_err() {
                    break;
                }
            }
            recv_task.abort();
            Ok(())
        }
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported VLESS command",
        )),
    }
}

async fn read_vless_addr<R: AsyncRead + Unpin>(
    reader: &mut R,
    port: u16,
) -> io::Result<TargetAddr> {
    let mut atyp = [0u8; 1];
    reader.read_exact(&mut atyp).await?;
    match atyp[0] {
        ATYP_IPV4 => {
            let mut ip = [0u8; 4];
            reader.read_exact(&mut ip).await?;
            Ok(TargetAddr::Ip(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(ip)),
                port,
            )))
        }
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            reader.read_exact(&mut len).await?;
            let mut host = vec![0u8; len[0] as usize];
            reader.read_exact(&mut host).await?;
            let host = String::from_utf8(host)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid domain UTF-8"))?;
            Ok(TargetAddr::Domain(host, port))
        }
        ATYP_IPV6 => {
            let mut ip = [0u8; 16];
            reader.read_exact(&mut ip).await?;
            Ok(TargetAddr::Ip(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(ip)),
                port,
            )))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid VLESS address type",
        )),
    }
}

fn parse_uuid(raw: &str) -> Option<[u8; 16]> {
    let hex: String = raw.chars().filter(|&c| c != '-').collect();
    if hex.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, chunk) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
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
