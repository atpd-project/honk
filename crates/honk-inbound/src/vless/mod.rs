mod udp;
mod vision;
mod vision_handoff;
mod vision_tls;

#[cfg(test)]
mod tests;

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use honk_adapter::constant_time_eq;
use honk_config::inbound::VlessInboundConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::task::JoinHandle;
use tracing::debug;

use crate::tls::{AcceptedTlsStream, ServerTlsAcceptor};
use crate::{InboundMeta, InboundRouter, TargetAddr, relay_bidirectional};

use udp::{handle_packetaddr_udp, handle_xudp};
use vision::relay_vision;

const VLESS_VERSION: u8 = 0;
const CMD_TCP: u8 = 1;
const CMD_UDP: u8 = 2;
const CMD_MUX: u8 = 3;

const ATYP_IPV4: u8 = 1;
const ATYP_DOMAIN: u8 = 2;
const ATYP_IPV6: u8 = 3;

const VISION_FLOW: &str = "xtls-rprx-vision";
const VISION_CMD_CONTINUE: u8 = 0x00;
const VISION_CMD_END: u8 = 0x01;
const VISION_CMD_DIRECT: u8 = 0x02;

struct VlessUser {
    name: String,
    uuid: [u8; 16],
    vision: bool,
}

pub async fn spawn(
    cfg: VlessInboundConfig,
    listen: SocketAddr,
    router: Arc<dyn InboundRouter>,
) -> anyhow::Result<JoinHandle<()>> {
    let default_vision = cfg.flow.as_deref() == Some(VISION_FLOW);
    let mut parsed_users = Vec::new();
    for u in cfg.effective_users() {
        let uuid = parse_uuid(&u.credential)
            .ok_or_else(|| anyhow::anyhow!("invalid VLESS uuid for user '{}'", u.name))?;
        let vision = default_vision || u.flow.as_deref() == Some(VISION_FLOW);
        parsed_users.push(VlessUser {
            name: u.name,
            uuid,
            vision,
        });
    }
    if parsed_users.is_empty() {
        anyhow::bail!("vless inbound requires at least one uuid/user");
    }
    let users = Arc::new(parsed_users);

    let tls_acceptor = ServerTlsAcceptor::from_tls_config(cfg.tls.as_ref(), "vless")?;
    let server_transport = crate::transport::ServerTransport::from_config(cfg.transport.as_ref())?;
    let mux_enabled = cfg.multiplex.as_ref().is_some_and(|m| m.enabled);

    let listener = crate::bind_tcp_listener(listen).await?;
    let name = cfg.tag.clone();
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
            let server_transport = server_transport.clone();
            let users = Arc::clone(&users);
            tokio::spawn(async move {
                if matches!(server_transport, crate::transport::ServerTransport::Raw) {
                    let res = match tls_acceptor {
                        Some(acceptor) => match acceptor.accept(stream).await {
                            Ok(Some(AcceptedTlsStream::Standard(tls_stream))) => {
                                handle_client(tls_stream, peer, &users, &name, mux_enabled, router)
                                    .await
                            }
                            Ok(Some(AcceptedTlsStream::Reality(tls_stream))) => {
                                handle_client(tls_stream, peer, &users, &name, mux_enabled, router)
                                    .await
                            }
                            Ok(None) => Ok(()),
                            Err(err) => {
                                debug!(inbound = %name, %peer, error = %err, "vless TLS accept failed");
                                return;
                            }
                        },
                        None => {
                            handle_client(stream, peer, &users, &name, mux_enabled, router).await
                        }
                    };
                    if let Err(err) = res {
                        debug!(inbound = %name, %peer, error = %err, "vless client ended");
                    }
                    return;
                }

                let carrier: Box<dyn honk_adapter::AsyncReadWrite> = match tls_acceptor {
                    Some(acceptor) => match acceptor.accept(stream).await {
                        Ok(Some(AcceptedTlsStream::Standard(s))) => Box::new(s),
                        Ok(Some(AcceptedTlsStream::Reality(s))) => Box::new(s),
                        Ok(None) => return,
                        Err(err) => {
                            debug!(inbound = %name, %peer, error = %err, "vless TLS accept failed");
                            return;
                        }
                    },
                    None => Box::new(stream),
                };
                let handler_name = name.clone();
                let handler: crate::transport::StreamHandler = Arc::new(move |logical| {
                    let users = Arc::clone(&users);
                    let router = Arc::clone(&router);
                    let name = handler_name.clone();
                    Box::pin(async move {
                        if let Err(err) =
                            handle_client(logical, peer, &users, &name, mux_enabled, router).await
                        {
                            debug!(inbound = %name, %peer, error = %err, "vless client ended");
                        }
                    })
                });
                if let Err(err) = server_transport.serve_connection(carrier, handler).await {
                    debug!(inbound = %name, %peer, error = %err, "vless transport ended");
                }
            });
        }
    }))
}

async fn handle_client<S>(
    stream: S,
    peer: SocketAddr,
    users: &[VlessUser],
    inbound_name: &str,
    mux_enabled: bool,
    router: Arc<dyn InboundRouter>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut stream = stream;
    if users.iter().any(|u| u.vision)
        && let Some(tls) = as_fast_tls_mut(&mut stream)
    {
        tls.set_one_record_per_read(true);
    }
    let mut reader = crate::HeadBuf::new(stream);
    let mut header = [0u8; 18];
    reader.read_exact(&mut header).await?;
    if header[0] != VLESS_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported VLESS version",
        ));
    }
    let matched_user = users
        .iter()
        .find(|u| constant_time_eq(&header[1..17], &u.uuid))
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "VLESS UUID mismatch"))?;
    debug!(inbound = inbound_name, user = %matched_user.name, %peer, "VLESS user authenticated");
    let expected_uuid = matched_user.uuid;
    let vision_enabled = matched_user.vision;
    let addons_len = header[17] as usize;
    let mut client_flow = None;
    if addons_len > 0 {
        let mut addons = vec![0u8; addons_len];
        reader.read_exact(&mut addons).await?;
        client_flow = parse_addons_flow(&addons);
    }

    let cmd = reader.read_u8().await?;
    let meta = InboundMeta {
        inbound_name: inbound_name.to_string(),
        inbound_type: "vless",
        protocol: "vless",
        auth_user: Some(matched_user.name.clone()),
        src_addr: peer,
    };

    if cmd == CMD_MUX {
        if let Some(tls) = as_fast_tls_mut(reader.get_mut()) {
            tls.set_one_record_per_read(false);
        }
        reader.finish_head();
        return handle_xudp(reader, meta, router).await;
    }

    let port = reader.read_u16().await?;
    let target = read_vless_addr(&mut reader, port).await?;

    if client_flow.as_deref() == Some(VISION_FLOW) && !vision_enabled {
        debug!(
            inbound = inbound_name,
            user = %matched_user.name,
            %peer,
            "VLESS client requested vision flow for user without vision enabled"
        );
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "vless vision flow is not enabled for this user",
        ));
    }
    let use_vision = vision_enabled;

    match cmd {
        CMD_TCP if mux_enabled && crate::mux::is_mux_target(&target) => {
            if let Some(tls) = as_fast_tls_mut(reader.get_mut()) {
                tls.set_one_record_per_read(false);
            }
            let (mut stream, head_buf, pos, len) = reader.into_parts();
            let leftover = head_buf[pos..len].to_vec();
            stream.write_all(&[VLESS_VERSION, 0x00]).await?;
            stream.flush().await?;
            crate::mux::serve_mux_session(
                crate::reality::PrependStream::new(stream, leftover),
                meta,
                router,
            )
            .await
        }
        CMD_TCP => {
            let mut upstream = router.open_tcp(&meta, &target).await?;
            let (mut stream, head_buf, pos, len) = reader.into_parts();
            let leftover = &head_buf[pos..len];
            if use_vision {
                relay_vision(stream, leftover, upstream, expected_uuid, inbound_name).await
            } else {
                if let Some(tls) = as_fast_tls_mut(&mut stream) {
                    tls.set_one_record_per_read(false);
                }
                if !leftover.is_empty() {
                    upstream.write_all(leftover).await?;
                    crate::relay_bidirectional_with_reply_prefix(
                        stream,
                        upstream,
                        &[VLESS_VERSION, 0x00],
                        inbound_name,
                    )
                    .await;
                } else {
                    stream.write_all(&[VLESS_VERSION, 0x00]).await?;
                    stream.flush().await?;
                    relay_bidirectional(stream, upstream, inbound_name).await;
                }
                Ok(())
            }
        }
        CMD_UDP => {
            if let Some(tls) = as_fast_tls_mut(reader.get_mut()) {
                tls.set_one_record_per_read(false);
            }
            if matches!(
                &target,
                TargetAddr::Domain(host, 0) if host.eq_ignore_ascii_case("sp.packet-addr.v2fly.arpa")
            ) {
                return handle_packetaddr_udp(reader, &meta, router).await;
            }
            reader.finish_head();
            let udp = router.open_udp(&meta, &target).await?;
            reader.write_all(&[VLESS_VERSION, 0x00]).await?;
            reader.flush().await?;
            let (mut reader, mut writer) = tokio::io::split(reader);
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
                    if writer.flush().await.is_err() {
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

/// Extract `flow` (protobuf field 1, length-delimited string) from VLESS addons.
fn parse_addons_flow(addons: &[u8]) -> Option<String> {
    if addons.len() < 2 || addons[0] != 0x0a {
        return None;
    }
    let len = addons[1] as usize;
    if 2 + len > addons.len() {
        return None;
    }
    std::str::from_utf8(&addons[2..2 + len])
        .ok()
        .map(ToOwned::to_owned)
}

fn as_fast_tls_mut<S: 'static>(
    stream: &mut S,
) -> Option<&mut honk_transport::tls::FastTlsStream<tokio::net::TcpStream>> {
    (stream as &mut dyn std::any::Any).downcast_mut()
}
