//! Snell v4 & v6 TCP server inbound reusing `honk_outbound::proxy::snell::{v4::V4Conn, v6::V6Conn}`.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use honk_config::inbound::InboundConfig;
use honk_outbound::proxy::snell::protocol::{
    COMMAND_CONNECT, COMMAND_CONNECT_V2, HEADER_VERSION, RESPONSE_ERROR, RESPONSE_PONG,
    RESPONSE_TUNNEL,
};
use honk_outbound::proxy::snell::v4::V4Conn;
use honk_outbound::proxy::snell::v6::{SnellV6Mode, V6Codec, V6Conn};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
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
                    let conn = V6Conn::new(stream, psk, codec);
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
                protocol: "snell",
                src_addr: peer,
            };

            match router.open_tcp(&meta, &target).await {
                Ok(upstream) => {
                    conn.write_all(&[RESPONSE_TUNNEL]).await?;
                    conn.flush().await?;
                    relay_bidirectional(conn, upstream, inbound_name).await;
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
