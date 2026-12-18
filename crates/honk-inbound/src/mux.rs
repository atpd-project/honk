//! Server-side `sing-mux` (`h2mux` / `smux` / `yamux`) demuxer with record padding
//! and multi-target UDP PacketAddr support.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::{Bytes, BytesMut};
use honk_outbound::proxy::{H2MUX_BACKEND, PaddingStream, SMUX_BACKEND, YAMUX_BACKEND};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;
use tokio_util::sync::PollSender;

use crate::socks_addr::{decode_socks_addr_slice, encode_socket_addr, read_socks_addr};
use crate::transport::H2BodyStream;
use crate::{InboundMeta, InboundRouter, TargetAddr, relay_bidirectional};

pub(crate) const MUX_MAGIC_ADDRESS: &str = "sp.mux.sing-box.arpa";
pub(crate) const MUX_MAGIC_PORT: u16 = 444;
const BRUTAL_EXCHANGE_DOMAIN: &str = "_BrutalBwExchange";

const FLAG_UDP: u16 = 1;
const FLAG_ADDR: u16 = 2;

const SMUX_VERSION: u8 = 1;
const SMUX_CMD_SYN: u8 = 0;
const SMUX_CMD_FIN: u8 = 1;
const SMUX_CMD_PSH: u8 = 2;
const SMUX_CMD_NOP: u8 = 3;

const YAMUX_VERSION: u8 = 0;
const YAMUX_TYPE_DATA: u8 = 0;
const YAMUX_TYPE_WINDOW_UPDATE: u8 = 1;
const YAMUX_TYPE_PING: u8 = 2;
const YAMUX_TYPE_GOAWAY: u8 = 3;
const YAMUX_FLAG_SYN: u16 = 1;
const YAMUX_FLAG_ACK: u16 = 2;
const YAMUX_FLAG_FIN: u16 = 4;
const YAMUX_FLAG_RST: u16 = 8;
/// Matches `hashicorp/yamux`'s initial stream window (256 KiB).
const MAX_YAMUX_FRAME_LEN: u32 = 256 * 1024;
const FRAMED_MUX_TX_CAPACITY: usize = 128;

pub(crate) fn is_mux_target(target: &TargetAddr) -> bool {
    matches!(target, TargetAddr::Domain(host, MUX_MAGIC_PORT) if host.eq_ignore_ascii_case(MUX_MAGIC_ADDRESS))
}

/// Read the `sing-mux` session preface and serve multiplexed streams over `stream`.
pub(crate) async fn serve_mux_session<S>(
    mut stream: S,
    meta: InboundMeta,
    router: Arc<dyn InboundRouter>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).await?;
    let padded = match hdr[0] {
        0 => false,
        1 => {
            let mut pad_hdr = [0u8; 3];
            stream.read_exact(&mut pad_hdr).await?;
            let pad_len = u16::from_be_bytes([pad_hdr[1], pad_hdr[2]]) as usize;
            if pad_len > 0 {
                let mut discard = vec![0u8; pad_len];
                stream.read_exact(&mut discard).await?;
            }
            true
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported sing-mux version {other}"),
            ));
        }
    };
    let backend = hdr[1];
    let wrapped = PaddingStream::new(stream, padded);
    match backend {
        H2MUX_BACKEND => serve_h2mux(wrapped, meta, router).await,
        SMUX_BACKEND => serve_framed_mux(wrapped, false, meta, router).await,
        YAMUX_BACKEND => serve_framed_mux(wrapped, true, meta, router).await,
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported sing-mux backend {other}"),
        )),
    }
}

async fn serve_h2mux<S>(
    stream: S,
    meta: InboundMeta,
    router: Arc<dyn InboundRouter>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut conn = h2::server::Builder::new()
        .initial_window_size(2 * 1024 * 1024)
        .initial_connection_window_size(16 * 1024 * 1024)
        .handshake::<_, Bytes>(stream)
        .await
        .map_err(io::Error::other)?;
    while let Some(res) = conn.accept().await {
        let (req, mut respond) = match res {
            Ok(pair) => pair,
            Err(_) => break,
        };
        let resp = http::Response::builder()
            .status(http::StatusCode::OK)
            .body(())
            .expect("valid response");
        let Ok(send) = respond.send_response(resp, false) else {
            continue;
        };
        let meta = meta.clone();
        let router = Arc::clone(&router);
        tokio::spawn(async move {
            let io = H2BodyStream::new(req.into_body(), send);
            let _ = handle_mux_stream(io, meta, router).await;
        });
    }
    Ok(())
}

enum FrameTxCmd {
    Data { sid: u32, data: Bytes },
    WindowUpdate { sid: u32, delta: u32 },
    PingAck { opaque: u32 },
    SynAck { sid: u32 },
    Close { sid: u32 },
}

async fn serve_framed_mux<S>(
    stream: S,
    is_yamux: bool,
    meta: InboundMeta,
    router: Arc<dyn InboundRouter>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (tx_cmd, mut rx_cmd) = mpsc::channel::<FrameTxCmd>(FRAMED_MUX_TX_CAPACITY);
    let streams: Arc<Mutex<HashMap<u32, mpsc::Sender<io::Result<Bytes>>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let wr_task = tokio::spawn(async move {
        let mut batch = BytesMut::with_capacity(4096);
        while let Some(cmd) = rx_cmd.recv().await {
            batch.clear();
            encode_frame_cmd(&mut batch, is_yamux, cmd);
            while batch.len() < 32 * 1024
                && let Ok(next) = rx_cmd.try_recv()
            {
                encode_frame_cmd(&mut batch, is_yamux, next);
            }
            if wr.write_all(&batch).await.is_err() || wr.flush().await.is_err() {
                break;
            }
        }
    });

    let open_stream = |sid: u32| {
        let (tx, rx) = mpsc::channel(64);
        let replaced = streams.lock().insert(sid, tx.clone());
        if replaced.is_none() {
            let io = FramedMuxStream {
                sid,
                rx,
                buf: Bytes::new(),
                tx_cmd: PollSender::new(tx_cmd.clone()),
                ctrl_tx: tx_cmd.clone(),
                pending_window_update: 0,
                closed: false,
                is_yamux,
            };
            let meta = meta.clone();
            let router = Arc::clone(&router);
            let streams_map = Arc::clone(&streams);
            tokio::spawn(async move {
                let _ = handle_mux_stream(io, meta, router).await;
                streams_map.lock().remove(&sid);
            });
        }
        tx
    };

    let mut session_err = None;
    if is_yamux {
        let mut hdr = [0u8; 12];
        while rd.read_exact(&mut hdr).await.is_ok() {
            if hdr[0] != YAMUX_VERSION {
                break;
            }
            let ty = hdr[1];
            let flags = u16::from_be_bytes([hdr[2], hdr[3]]);
            let sid = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
            let len = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
            match ty {
                YAMUX_TYPE_DATA => {
                    if len > MAX_YAMUX_FRAME_LEN {
                        session_err = Some(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("yamux frame length {len} exceeds max {MAX_YAMUX_FRAME_LEN}"),
                        ));
                        break;
                    }
                    let mut payload = vec![0u8; len as usize];
                    if len > 0 && rd.read_exact(&mut payload).await.is_err() {
                        break;
                    }
                    if flags & YAMUX_FLAG_SYN != 0 {
                        if tx_cmd.send(FrameTxCmd::SynAck { sid }).await.is_err() {
                            break;
                        }
                        let tx = open_stream(sid);
                        if !payload.is_empty() {
                            let _ = tx.send(Ok(Bytes::from(payload))).await;
                        }
                    } else if !payload.is_empty() {
                        let tx = streams.lock().get(&sid).cloned();
                        if let Some(tx) = tx {
                            let _ = tx.send(Ok(Bytes::from(payload))).await;
                        }
                    }
                    if flags & (YAMUX_FLAG_FIN | YAMUX_FLAG_RST) != 0 {
                        streams.lock().remove(&sid);
                    }
                }
                YAMUX_TYPE_WINDOW_UPDATE => {
                    if flags & YAMUX_FLAG_SYN != 0 {
                        if tx_cmd.send(FrameTxCmd::SynAck { sid }).await.is_err() {
                            break;
                        }
                        open_stream(sid);
                    }
                    if flags & (YAMUX_FLAG_FIN | YAMUX_FLAG_RST) != 0 {
                        streams.lock().remove(&sid);
                    }
                }
                YAMUX_TYPE_PING => {
                    if flags & YAMUX_FLAG_ACK == 0
                        && tx_cmd
                            .send(FrameTxCmd::PingAck { opaque: len })
                            .await
                            .is_err()
                    {
                        break;
                    }
                }
                YAMUX_TYPE_GOAWAY => break,
                _ => {}
            }
        }
    } else {
        let mut hdr = [0u8; 8];
        while rd.read_exact(&mut hdr).await.is_ok() {
            if hdr[0] != SMUX_VERSION {
                break;
            }
            let cmd = hdr[1];
            let len = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
            let sid = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
            let mut payload = vec![0u8; len];
            if len > 0 && rd.read_exact(&mut payload).await.is_err() {
                break;
            }
            match cmd {
                SMUX_CMD_NOP => {}
                SMUX_CMD_SYN => {
                    open_stream(sid);
                }
                SMUX_CMD_PSH => {
                    let tx = streams.lock().get(&sid).cloned();
                    if let Some(tx) = tx
                        && !payload.is_empty()
                    {
                        let _ = tx.send(Ok(Bytes::from(payload))).await;
                    }
                }
                SMUX_CMD_FIN => {
                    streams.lock().remove(&sid);
                }
                _ => {}
            }
        }
    }

    streams.lock().clear();
    wr_task.abort();
    match session_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

fn encode_frame_cmd(out: &mut BytesMut, is_yamux: bool, cmd: FrameTxCmd) {
    if is_yamux {
        match cmd {
            FrameTxCmd::SynAck { sid } => {
                out.extend_from_slice(&[YAMUX_VERSION, YAMUX_TYPE_WINDOW_UPDATE]);
                out.extend_from_slice(&YAMUX_FLAG_ACK.to_be_bytes());
                out.extend_from_slice(&sid.to_be_bytes());
                out.extend_from_slice(&0u32.to_be_bytes());
            }
            FrameTxCmd::Data { sid, data } => {
                out.extend_from_slice(&[YAMUX_VERSION, YAMUX_TYPE_DATA]);
                out.extend_from_slice(&0u16.to_be_bytes());
                out.extend_from_slice(&sid.to_be_bytes());
                out.extend_from_slice(&(data.len() as u32).to_be_bytes());
                out.extend_from_slice(&data);
            }
            FrameTxCmd::WindowUpdate { sid, delta } => {
                out.extend_from_slice(&[YAMUX_VERSION, YAMUX_TYPE_WINDOW_UPDATE]);
                out.extend_from_slice(&0u16.to_be_bytes());
                out.extend_from_slice(&sid.to_be_bytes());
                out.extend_from_slice(&delta.to_be_bytes());
            }
            FrameTxCmd::PingAck { opaque } => {
                out.extend_from_slice(&[YAMUX_VERSION, YAMUX_TYPE_PING]);
                out.extend_from_slice(&YAMUX_FLAG_ACK.to_be_bytes());
                out.extend_from_slice(&0u32.to_be_bytes());
                out.extend_from_slice(&opaque.to_be_bytes());
            }
            FrameTxCmd::Close { sid } => {
                out.extend_from_slice(&[YAMUX_VERSION, YAMUX_TYPE_WINDOW_UPDATE]);
                out.extend_from_slice(&YAMUX_FLAG_FIN.to_be_bytes());
                out.extend_from_slice(&sid.to_be_bytes());
                out.extend_from_slice(&0u32.to_be_bytes());
            }
        }
    } else {
        match cmd {
            FrameTxCmd::Data { sid, data } => {
                out.extend_from_slice(&[SMUX_VERSION, SMUX_CMD_PSH]);
                out.extend_from_slice(&(data.len() as u16).to_le_bytes());
                out.extend_from_slice(&sid.to_le_bytes());
                out.extend_from_slice(&data);
            }
            FrameTxCmd::Close { sid } => {
                out.extend_from_slice(&[SMUX_VERSION, SMUX_CMD_FIN]);
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&sid.to_le_bytes());
            }
            FrameTxCmd::WindowUpdate { .. }
            | FrameTxCmd::PingAck { .. }
            | FrameTxCmd::SynAck { .. } => {}
        }
    }
}

struct FramedMuxStream {
    sid: u32,
    rx: mpsc::Receiver<io::Result<Bytes>>,
    buf: Bytes,
    tx_cmd: PollSender<FrameTxCmd>,
    ctrl_tx: mpsc::Sender<FrameTxCmd>,
    pending_window_update: u32,
    closed: bool,
    is_yamux: bool,
}

impl FramedMuxStream {
    fn flush_window_update(&mut self) {
        if self.is_yamux && self.pending_window_update > 0 {
            let delta = self.pending_window_update;
            if self
                .ctrl_tx
                .try_send(FrameTxCmd::WindowUpdate {
                    sid: self.sid,
                    delta,
                })
                .is_ok()
            {
                self.pending_window_update = 0;
            }
        }
    }
}

impl AsyncRead for FramedMuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.buf.is_empty() {
                let n = self.buf.len().min(dst.remaining());
                dst.put_slice(&self.buf[..n]);
                let _ = self.buf.split_to(n);
                if self.is_yamux {
                    self.pending_window_update =
                        self.pending_window_update.saturating_add(n as u32);
                    self.flush_window_update();
                }
                return Poll::Ready(Ok(()));
            }
            self.flush_window_update();
            match self.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(err))) => return Poll::Ready(Err(err)),
                Poll::Ready(Some(Ok(chunk))) => {
                    self.buf = chunk;
                }
            }
        }
    }
}

impl AsyncWrite for FramedMuxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.closed {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match self.tx_cmd.poll_reserve(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe))),
            Poll::Ready(Ok(())) => {
                let n = buf.len().min(32 * 1024);
                let sid = self.sid;
                self.tx_cmd
                    .send_item(FrameTxCmd::Data {
                        sid,
                        data: Bytes::copy_from_slice(&buf[..n]),
                    })
                    .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.closed {
            match self.tx_cmd.poll_reserve(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => {
                    self.closed = true;
                    let sid = self.sid;
                    let _ = self.tx_cmd.send_item(FrameTxCmd::Close { sid });
                }
                Poll::Ready(Err(_)) => {
                    self.closed = true;
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

async fn write_mux_error<W: AsyncWrite + Unpin>(writer: &mut W, msg: &str) {
    let mut out = Vec::with_capacity(4 + msg.len());
    out.push(1);
    let mut n = msg.len();
    while n >= 0x80 {
        out.push((n as u8) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
    out.extend_from_slice(msg.as_bytes());
    let _ = writer.write_all(&out).await;
    let _ = writer.flush().await;
}

async fn write_brutal_error<W: AsyncWrite + Unpin>(writer: &mut W, msg: &str) -> io::Result<()> {
    let mut out = Vec::with_capacity(1 + 4 + msg.len());
    out.push(0);
    let mut n = msg.len();
    while n >= 0x80 {
        out.push((n as u8) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
    out.extend_from_slice(msg.as_bytes());
    writer.write_all(&out).await?;
    writer.flush().await
}

async fn handle_mux_stream<S>(
    mut stream: S,
    meta: InboundMeta,
    router: Arc<dyn InboundRouter>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let flags = stream.read_u16().await?;
    let target = read_socks_addr(&mut stream).await?;
    let is_udp = (flags & FLAG_UDP) != 0;
    let is_packet_addr = (flags & FLAG_ADDR) != 0;

    if !is_udp && matches!(&target, TargetAddr::Domain(host, _) if host == BRUTAL_EXCHANGE_DOMAIN) {
        stream.write_all(&[0]).await?;
        stream.flush().await?;
        let mut req = [0u8; 8];
        stream.read_exact(&mut req).await?;
        return write_brutal_error(&mut stream, "brutal is not enabled by the server").await;
    }

    if !is_udp {
        match router.open_tcp(&meta, &target).await {
            Ok(upstream) => {
                stream.write_all(&[0]).await?;
                stream.flush().await?;
                let label = meta.inbound_name.clone();
                relay_bidirectional(stream, upstream, &label).await;
                Ok(())
            }
            Err(err) => {
                write_mux_error(&mut stream, &err.to_string()).await;
                Err(err)
            }
        }
    } else if !is_packet_addr {
        let udp = match router.open_udp(&meta, &target).await {
            Ok(u) => u,
            Err(err) => {
                write_mux_error(&mut stream, &err.to_string()).await;
                return Err(err);
            }
        };
        stream.write_all(&[0]).await?;
        stream.flush().await?;
        let (mut rd, mut wr) = tokio::io::split(stream);
        let udp_recv = Arc::clone(&udp);
        let reply_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            let mut frame = Vec::with_capacity(2048);
            while let Ok((n, _src)) = udp_recv.recv_packet(&mut buf).await {
                let Ok(len) = u16::try_from(n) else {
                    continue;
                };
                frame.clear();
                frame.extend_from_slice(&len.to_be_bytes());
                frame.extend_from_slice(&buf[..n]);
                if wr.write_all(&frame).await.is_err() || wr.flush().await.is_err() {
                    break;
                }
            }
        });
        let mut len_buf = [0u8; 2];
        let mut pkt = Vec::new();
        while rd.read_exact(&mut len_buf).await.is_ok() {
            let len = u16::from_be_bytes(len_buf) as usize;
            pkt.resize(len, 0);
            if rd.read_exact(&mut pkt).await.is_err() {
                break;
            }
            if udp.send_packet(&pkt).await.is_err() {
                break;
            }
        }
        reply_task.abort();
        Ok(())
    } else {
        // PacketAddr (`FLAG_ADDR`): `[ATYP][addr][port][u16 len][payload]` per datagram.
        let (mut rd, mut wr) = tokio::io::split(stream);
        wr.write_all(&[0]).await?;
        wr.flush().await?;

        let (reply_tx, mut reply_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(256);
        let writer_task = tokio::spawn(async move {
            let mut frame = Vec::with_capacity(2048);
            while let Some((src, data)) = reply_rx.recv().await {
                let Ok(len) = u16::try_from(data.len()) else {
                    continue;
                };
                frame.clear();
                encode_socket_addr(src, &mut frame);
                frame.extend_from_slice(&len.to_be_bytes());
                frame.extend_from_slice(&data);
                if wr.write_all(&frame).await.is_err() || wr.flush().await.is_err() {
                    break;
                }
            }
        });

        let mut sessions: HashMap<TargetAddr, Arc<dyn honk_adapter::PacketTransport>> =
            HashMap::new();
        let mut reply_tasks = Vec::new();
        let mut pkt_buf = Vec::new();
        while let Ok(dst) = read_socks_addr(&mut rd).await {
            let Ok(len) = rd.read_u16().await else {
                break;
            };
            pkt_buf.resize(len as usize, 0);
            if rd.read_exact(&mut pkt_buf).await.is_err() {
                break;
            }
            let transport = if let Some(t) = sessions.get(&dst) {
                Arc::clone(t)
            } else {
                let Ok(t) = router.open_udp(&meta, &dst).await else {
                    continue;
                };
                let t_recv = Arc::clone(&t);
                let tx = reply_tx.clone();
                reply_tasks.push(tokio::spawn(async move {
                    let mut buf = vec![0u8; 65535];
                    while let Ok((n, src)) = t_recv.recv_packet(&mut buf).await {
                        if tx.send((src, buf[..n].to_vec())).await.is_err() {
                            break;
                        }
                    }
                }));
                sessions.insert(dst, Arc::clone(&t));
                t
            };
            if transport.send_packet(&pkt_buf).await.is_err() {
                break;
            }
        }
        writer_task.abort();
        for t in reply_tasks {
            t.abort();
        }
        Ok(())
    }
}

/// Decode `decode_socks_addr_slice` helper export check.
pub(crate) fn _check_addr_slice(buf: &[u8]) -> io::Result<(TargetAddr, usize)> {
    decode_socks_addr_slice(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use honk_adapter::{AsyncReadWrite, PacketTransport};
    use tokio::io::duplex;
    use tokio::net::{TcpListener, TcpStream};

    struct MuxTestRouter;

    #[async_trait]
    impl InboundRouter for MuxTestRouter {
        async fn open_tcp(
            &self,
            _meta: &InboundMeta,
            target: &TargetAddr,
        ) -> io::Result<Box<dyn AsyncReadWrite>> {
            let TargetAddr::Ip(addr) = target else {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "ip only"));
            };
            Ok(Box::new(TcpStream::connect(*addr).await?))
        }

        async fn open_udp(
            &self,
            _meta: &InboundMeta,
            _target: &TargetAddr,
        ) -> io::Result<Arc<dyn PacketTransport>> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "udp unused"))
        }
    }

    #[tokio::test]
    async fn server_smux_padded_session_multiplexes_tcp_streams() {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    let n = s.read(&mut buf).await.unwrap();
                    s.write_all(&buf[..n]).await.unwrap();
                });
            }
        });

        let (srv_io, mut cli_io) = duplex(128 * 1024);
        let meta = InboundMeta {
            inbound_name: "mux-test".into(),
            inbound_type: "vless",
            protocol: "vless",
            auth_user: None,
            src_addr: "127.0.0.1:10000".parse().unwrap(),
        };
        let srv = tokio::spawn(async move {
            serve_mux_session(srv_io, meta, Arc::new(MuxTestRouter))
                .await
                .unwrap();
        });

        // Write padded SMUX preface (`version=1`, `backend=0`, `padding=1`, 8 bytes pad).
        cli_io.write_all(&[1, SMUX_BACKEND, 1, 0, 8]).await.unwrap();
        cli_io.write_all(&[0u8; 8]).await.unwrap();
        let mut padded_cli = PaddingStream::new(cli_io, true);

        // Open SMUX stream 1 (`SYN`) -> request flags(0) + IPv4 echo_addr -> send `ping`.
        let mut syn = [0u8; 8];
        syn[0] = SMUX_VERSION;
        syn[1] = SMUX_CMD_SYN;
        syn[4..8].copy_from_slice(&1u32.to_le_bytes());
        padded_cli.write_all(&syn).await.unwrap();

        let mut req = Vec::new();
        req.extend_from_slice(&0u16.to_be_bytes());
        encode_socket_addr(echo_addr, &mut req);
        req.extend_from_slice(b"ping");
        let mut psh = vec![SMUX_VERSION, SMUX_CMD_PSH];
        psh.extend_from_slice(&(req.len() as u16).to_le_bytes());
        psh.extend_from_slice(&1u32.to_le_bytes());
        psh.extend_from_slice(&req);
        padded_cli.write_all(&psh).await.unwrap();
        padded_cli.flush().await.unwrap();

        // Read SMUX PSH response frame: `[1, PSH, len_le, sid_le]` containing `[0x00, "ping"]`.
        let mut rhdr = [0u8; 8];
        padded_cli.read_exact(&mut rhdr).await.unwrap();
        assert_eq!(rhdr[1], SMUX_CMD_PSH);
        let rlen = u16::from_le_bytes([rhdr[2], rhdr[3]]) as usize;
        let mut rdata = vec![0u8; rlen];
        padded_cli.read_exact(&mut rdata).await.unwrap();
        assert_eq!(rdata[0], 0);
        if rdata.len() == 1 {
            padded_cli.read_exact(&mut rhdr).await.unwrap();
            let rlen2 = u16::from_le_bytes([rhdr[2], rhdr[3]]) as usize;
            let mut rdata2 = vec![0u8; rlen2];
            padded_cli.read_exact(&mut rdata2).await.unwrap();
            assert_eq!(&rdata2, b"ping");
        } else {
            assert_eq!(&rdata[1..], b"ping");
        }
        drop(padded_cli);
        let _ = srv.await;
    }

    #[tokio::test]
    async fn yamux_rejects_oversized_frame_without_allocating() {
        let (srv_io, mut cli_io) = duplex(16 * 1024);
        let meta = InboundMeta {
            inbound_name: "yamux-oversize".into(),
            inbound_type: "vless",
            protocol: "vless",
            auth_user: None,
            src_addr: "127.0.0.1:10001".parse().unwrap(),
        };
        let srv =
            tokio::spawn(
                async move { serve_mux_session(srv_io, meta, Arc::new(MuxTestRouter)).await },
            );

        // Unpadded YAMUX preface (`version=0`, `backend=YAMUX_BACKEND`).
        cli_io.write_all(&[0, YAMUX_BACKEND]).await.unwrap();
        // 12-byte yamux DATA header declaring a 4 GiB payload (`u32::MAX`).
        let mut hdr = [0u8; 12];
        hdr[0] = YAMUX_VERSION;
        hdr[1] = YAMUX_TYPE_DATA;
        hdr[2..4].copy_from_slice(&YAMUX_FLAG_SYN.to_be_bytes());
        hdr[4..8].copy_from_slice(&1u32.to_be_bytes());
        hdr[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
        cli_io.write_all(&hdr).await.unwrap();
        cli_io.flush().await.unwrap();

        let err = srv
            .await
            .unwrap()
            .expect_err("oversized yamux frame must fail session");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn framed_mux_stream_write_applies_backpressure() {
        struct FlagWaker(std::sync::atomic::AtomicBool);

        impl std::task::Wake for FlagWaker {
            fn wake(self: Arc<Self>) {
                self.0.store(true, std::sync::atomic::Ordering::Release);
            }

            fn wake_by_ref(self: &Arc<Self>) {
                self.0.store(true, std::sync::atomic::Ordering::Release);
            }
        }

        let (_rx_tx, rx) = mpsc::channel(4);
        let (tx_cmd, mut rx_cmd) = mpsc::channel(2);
        let mut stream = FramedMuxStream {
            sid: 1,
            rx,
            buf: Bytes::new(),
            tx_cmd: PollSender::new(tx_cmd.clone()),
            ctrl_tx: tx_cmd,
            pending_window_update: 0,
            closed: false,
            is_yamux: true,
        };

        let flag = Arc::new(FlagWaker(std::sync::atomic::AtomicBool::new(false)));
        let waker = std::task::Waker::from(Arc::clone(&flag));
        let mut cx = Context::from_waker(&waker);

        // Fill the bounded queue (capacity 2).
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, b"one"),
            Poll::Ready(Ok(3))
        ));
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, b"two"),
            Poll::Ready(Ok(3))
        ));

        // Third write must return Poll::Pending until a slot is drained.
        flag.0.store(false, std::sync::atomic::Ordering::Release);
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, b"three"),
            Poll::Pending
        ));

        // Drain one frame and verify the writer waker fires and write succeeds.
        assert!(rx_cmd.recv().await.is_some());
        assert!(flag.0.load(std::sync::atomic::Ordering::Acquire));
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, b"three"),
            Poll::Ready(Ok(5))
        ));
    }
}
