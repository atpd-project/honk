use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use rand::RngExt as _;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::{
    VISION_CMD_CONTINUE, VISION_CMD_DIRECT, VISION_CMD_END, VLESS_VERSION, as_fast_tls_mut,
};

pub(super) const RAW_BUF_SIZE: usize = 256 * 1024;

pub(super) enum C2uState {
    NeedUuid {
        buf: [u8; 16],
        filled: usize,
    },
    NeedHdr {
        buf: [u8; 5],
        filled: usize,
    },
    ForwardContent {
        buf: Vec<u8>,
        filled: usize,
        total: usize,
        written: usize,
        cmd: u8,
        pad_len: usize,
    },
    SkipPad {
        rem: usize,
        cmd: u8,
    },
    ForwardRawPrefix {
        buf: [u8; 16],
        pos: usize,
    },
    FlushLeftover,
    Raw {
        buf: Vec<u8>,
        pos: usize,
        cap: usize,
        need_flush: bool,
    },
    Shutdown,
    Done,
}

pub(super) enum U2cState {
    ReadFrame {
        sent_header: bool,
    },
    WriteFrame {
        frame: Vec<u8>,
        pos: usize,
        eof_after: bool,
        cmd: u8,
    },
    FlushFrame {
        eof_after: bool,
        cmd: u8,
    },
    Raw {
        buf: Vec<u8>,
        pos: usize,
        cap: usize,
        need_flush: bool,
    },
    ShutdownClient,
    Done,
}

pub(super) enum VisionHandoff {
    Bidi,
    U2cOnly,
    C2uOnly,
    Done,
}

pub(super) fn poll_read_c2u<S: AsyncRead + Unpin>(
    leftover: &[u8],
    leftover_off: &mut usize,
    client: &mut S,
    cx: &mut Context<'_>,
    dst: &mut [u8],
) -> Poll<io::Result<usize>> {
    if *leftover_off < leftover.len() {
        let n = (leftover.len() - *leftover_off).min(dst.len());
        dst[..n].copy_from_slice(&leftover[*leftover_off..*leftover_off + n]);
        *leftover_off += n;
        return Poll::Ready(Ok(n));
    }
    let mut rb = ReadBuf::new(dst);
    ready!(Pin::new(client).poll_read(cx, &mut rb))?;
    Poll::Ready(Ok(rb.filled().len()))
}

pub(super) fn finish_c2u_cmd<S: 'static>(
    cmd: u8,
    client: &mut S,
    c2u_direct: &mut bool,
) -> io::Result<C2uState> {
    match cmd {
        VISION_CMD_CONTINUE => Ok(C2uState::NeedHdr {
            buf: [0u8; 5],
            filled: 0,
        }),
        VISION_CMD_END => {
            if let Some(tls) = as_fast_tls_mut(client) {
                tls.set_one_record_per_read(false);
            }
            Ok(C2uState::FlushLeftover)
        }
        VISION_CMD_DIRECT => {
            if let Some(tls) = as_fast_tls_mut(client) {
                if !tls.can_direct_tcp() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "VISION_CMD_DIRECT on non-TLS1.3 fast stream",
                    ));
                }
                tls.enable_direct_rx();
                *c2u_direct = true;
            }
            Ok(C2uState::FlushLeftover)
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown VLESS Vision padding command {cmd}"),
        )),
    }
}

pub(super) fn build_u2c_frame(
    sent_header: bool,
    uuid: &[u8; 16],
    cmd: u8,
    payload: &[u8],
) -> Vec<u8> {
    let pad_len: usize = if payload.len() < 900 {
        rand::rng().random_range(16..=64)
    } else {
        0
    };
    let mut frame =
        Vec::with_capacity((if sent_header { 0 } else { 2 + 16 }) + 5 + payload.len() + pad_len);
    if !sent_header {
        frame.extend_from_slice(&[VLESS_VERSION, 0x00]);
        frame.extend_from_slice(uuid);
    }
    frame.push(cmd);
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(&(pad_len as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    if pad_len > 0 {
        let start = frame.len();
        frame.resize(start + pad_len, 0);
        rand::rng().fill(&mut frame[start..]);
    }
    frame
}

pub(super) async fn complete_handoff<S, U>(
    handoff: io::Result<VisionHandoff>,
    mut client: S,
    mut upstream: U,
    c2u_direct: bool,
    u2c_direct: bool,
    #[cfg_attr(not(target_os = "linux"), allow(unused_variables))] inbound_name: &str,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + 'static,
    U: AsyncRead + AsyncWrite + Unpin + 'static,
{
    match handoff {
        Ok(VisionHandoff::Bidi) => {
            use honk_adapter::AsyncReadWrite;
            use std::any::{Any, TypeId};

            let is_fast_tls = as_fast_tls_mut(&mut client).is_some_and(|tls| tls.can_direct_tcp());
            let upstream_is_tcp = TypeId::of::<U>() == TypeId::of::<tokio::net::TcpStream>();
            let upstream_is_boxed = TypeId::of::<U>() == TypeId::of::<Box<dyn AsyncReadWrite>>();
            if c2u_direct && u2c_direct && is_fast_tls && (upstream_is_tcp || upstream_is_boxed) {
                let unwrapped_upstream: Result<
                    (tokio::net::TcpStream, Option<Box<dyn Any + Send>>),
                    U,
                > = if upstream_is_tcp {
                    Ok((
                        *(Box::new(upstream) as Box<dyn Any>)
                            .downcast::<tokio::net::TcpStream>()
                            .expect("checked TcpStream"),
                        None,
                    ))
                } else {
                    let boxed = *(Box::new(upstream) as Box<dyn Any>)
                        .downcast::<Box<dyn AsyncReadWrite>>()
                        .expect("checked Box<dyn AsyncReadWrite>");
                    match honk_outbound::proxy::try_unwrap_plain_tcp(boxed) {
                        Ok((tcp, guard)) => Ok((tcp, guard)),
                        Err(boxed) => Err(*(Box::new(boxed) as Box<dyn Any>)
                            .downcast::<U>()
                            .expect("original U")),
                    }
                };
                match unwrapped_upstream {
                    Ok((mut upstream_tcp, _upstream_guard)) => {
                        let fast_tls = *(Box::new(client) as Box<dyn Any>)
                            .downcast::<honk_transport::tls::FastTlsStream<tokio::net::TcpStream>>()
                            .expect("checked FastTlsStream<TcpStream>");
                        match fast_tls.try_into_direct_tcp() {
                            Ok((client_tcp, prefix)) => {
                                #[cfg(not(target_os = "linux"))]
                                let mut client_tcp = client_tcp;
                                let prefix_res = if prefix.is_empty() {
                                    Ok(())
                                } else {
                                    async {
                                        upstream_tcp.write_all(&prefix).await?;
                                        upstream_tcp.flush().await
                                    }
                                    .await
                                };
                                if let Err(err) = prefix_res {
                                    Err(err)
                                } else {
                                    #[cfg(target_os = "linux")]
                                    {
                                        crate::splice::relay_tcp_splice(
                                            client_tcp,
                                            upstream_tcp,
                                            inbound_name,
                                        )
                                        .await;
                                        Ok(())
                                    }
                                    #[cfg(not(target_os = "linux"))]
                                    {
                                        tokio::task::coop::unconstrained(
                                            tokio::io::copy_bidirectional_with_sizes(
                                                &mut client_tcp,
                                                &mut upstream_tcp,
                                                RAW_BUF_SIZE,
                                                RAW_BUF_SIZE,
                                            ),
                                        )
                                        .await
                                        .map(|_| ())
                                    }
                                }
                            }
                            Err(mut restored_tls) => tokio::task::coop::unconstrained(
                                tokio::io::copy_bidirectional_with_sizes(
                                    &mut restored_tls,
                                    &mut upstream_tcp,
                                    RAW_BUF_SIZE,
                                    RAW_BUF_SIZE,
                                ),
                            )
                            .await
                            .map(|_| ()),
                        }
                    }
                    Err(mut restored_upstream) => {
                        tokio::task::coop::unconstrained(tokio::io::copy_bidirectional_with_sizes(
                            &mut client,
                            &mut restored_upstream,
                            RAW_BUF_SIZE,
                            RAW_BUF_SIZE,
                        ))
                        .await
                        .map(|_| ())
                    }
                }
            } else {
                tokio::task::coop::unconstrained(tokio::io::copy_bidirectional_with_sizes(
                    &mut client,
                    &mut upstream,
                    RAW_BUF_SIZE,
                    RAW_BUF_SIZE,
                ))
                .await
                .map(|_| ())
            }
        }
        Ok(VisionHandoff::U2cOnly) => copy_one_way(&mut upstream, &mut client).await,
        Ok(VisionHandoff::C2uOnly) => copy_one_way(&mut client, &mut upstream).await,
        Ok(VisionHandoff::Done) => Ok(()),
        Err(e) => Err(e),
    }
}

/// One-way adaptive copy (`4 KiB` inline stack buffer promoting to `256 KiB`
/// on full reads), shutting `writer` down at EOF.
pub(super) async fn copy_one_way<R, W>(reader: &mut R, writer: &mut W) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    crate::copy_one_way_adaptive(reader, writer).await
}
