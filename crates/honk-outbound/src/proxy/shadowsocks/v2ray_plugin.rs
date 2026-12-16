//! SIP003 `v2ray-plugin` client transport wrapper (`mode=websocket` / `mode=quic`
//! with optional TLS and single-session Mux.Cool framing).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use honk_config::node::{
    Node, OutboundConfig, StreamTransportOptions, TlsOptions, V2RayPluginConfig, V2RayPluginMode,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::proxy::AsyncReadWrite;

const STATUS_NEW: u8 = 0x01;
const STATUS_KEEP: u8 = 0x02;
const STATUS_END: u8 = 0x03;
const OPTION_DATA: u8 = 0x01;
const NETWORK_TCP: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x02;
const MAX_MUX_META: usize = 512;
const MUX_TARGET_DOMAIN: &[u8] = b"v1.mux.cool";
const MUX_TARGET_PORT: u16 = 9527;

pub(super) fn derived_plugin_node(node: &Node, plugin: &V2RayPluginConfig) -> Node {
    let host = plugin
        .host
        .clone()
        .unwrap_or_else(|| "cloudfront.com".to_owned());
    let path = plugin.path.clone().unwrap_or_else(|| "/".to_owned());
    let mut derived = node.clone();
    if let OutboundConfig::Shadowsocks(ss) = &mut derived.outbound {
        ss.plugin = None;
        ss.plugin_opts = None;
        ss.transport = match plugin.mode {
            V2RayPluginMode::Websocket => StreamTransportOptions {
                transport: "ws".to_owned(),
                ws_path: Some(path),
                ws_host: Some(host.clone()),
                ..Default::default()
            },
            V2RayPluginMode::Quic => StreamTransportOptions {
                transport: "quic".to_owned(),
                ..Default::default()
            },
        };
        ss.tls = if plugin.tls || plugin.mode == V2RayPluginMode::Quic {
            TlsOptions {
                enabled: true,
                sni: Some(host),
                alpn: match plugin.mode {
                    V2RayPluginMode::Websocket => vec!["http/1.1".to_owned()],
                    V2RayPluginMode::Quic => Vec::new(),
                },
                ..ss.tls.clone()
            }
        } else {
            TlsOptions::default()
        };
    }
    derived
}

pub(super) async fn wrap_websocket_stream(
    node: &Node,
    carrier: Box<dyn AsyncReadWrite>,
    plugin: &V2RayPluginConfig,
    connect_timeout: Duration,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    anyhow::ensure!(
        plugin.mode == V2RayPluginMode::Websocket,
        "v2ray-plugin mode=quic cannot wrap an existing TCP carrier"
    );
    let derived = derived_plugin_node(node, plugin);
    let wrapped = crate::proxy::transport::wrap_tunnel(
        &derived,
        carrier,
        crate::proxy::TunnelDialOptions::new(connect_timeout),
    )
    .await?;
    if plugin.mux > 0 {
        Ok(Box::new(V2RayMuxStream::new(wrapped)))
    } else {
        Ok(wrapped)
    }
}

pub(super) async fn dial_quic_stream(
    node: &Node,
    plugin: &V2RayPluginConfig,
    connect_timeout: Duration,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    anyhow::ensure!(
        plugin.mode == V2RayPluginMode::Quic,
        "expected v2ray-plugin mode=quic"
    );
    let derived = derived_plugin_node(node, plugin);
    crate::proxy::transport::maybe_tls_wrap(&derived, None, connect_timeout).await
}

fn push_new_frame(out: &mut Vec<u8>) {
    let meta_len = 2 + 1 + 1 + 1 + 2 + 1 + 1 + MUX_TARGET_DOMAIN.len();
    out.extend_from_slice(&(meta_len as u16).to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.push(STATUS_NEW);
    out.push(0);
    out.push(NETWORK_TCP);
    out.extend_from_slice(&MUX_TARGET_PORT.to_be_bytes());
    out.push(ATYP_DOMAIN);
    out.push(MUX_TARGET_DOMAIN.len() as u8);
    out.extend_from_slice(MUX_TARGET_DOMAIN);
}

#[derive(Debug)]
enum ReadState {
    HeaderLen {
        buf: [u8; 2],
        pos: usize,
    },
    Meta {
        data: Vec<u8>,
        pos: usize,
    },
    PayloadLen {
        eof_after: bool,
        buf: [u8; 2],
        pos: usize,
    },
    Payload {
        remaining: usize,
        eof_after: bool,
    },
}

/// Single-stream Mux.Cool adapter (`mux > 0` in `v2ray-plugin`).
pub(super) struct V2RayMuxStream {
    inner: Box<dyn AsyncReadWrite>,
    read_state: ReadState,
    read_eof: bool,
    write_buf: Vec<u8>,
    write_off: usize,
    need_new_header: bool,
    end_queued: bool,
}

impl std::fmt::Debug for V2RayMuxStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("V2RayMuxStream")
            .field("read_eof", &self.read_eof)
            .finish_non_exhaustive()
    }
}

impl V2RayMuxStream {
    pub(super) fn new(inner: Box<dyn AsyncReadWrite>) -> Self {
        Self {
            inner,
            read_state: ReadState::HeaderLen {
                buf: [0; 2],
                pos: 0,
            },
            read_eof: false,
            write_buf: Vec::new(),
            write_off: 0,
            need_new_header: true,
            end_queued: false,
        }
    }

    fn poll_drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_off < self.write_buf.len() {
            let n = ready!(
                Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_off..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "v2ray-plugin mux write zero",
                )));
            }
            self.write_off += n;
        }
        self.write_buf.clear();
        self.write_off = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for V2RayMuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_eof || out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = &mut *self;
        loop {
            match &mut this.read_state {
                ReadState::HeaderLen { buf, pos } => {
                    while *pos < 2 {
                        let mut slice = [0u8; 2];
                        let mut rb = ReadBuf::new(&mut slice[..2 - *pos]);
                        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                        let got = rb.filled().len();
                        if got == 0 {
                            if *pos == 0 {
                                this.read_eof = true;
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "v2ray-plugin mux truncated header length",
                            )));
                        }
                        buf[*pos..*pos + got].copy_from_slice(rb.filled());
                        *pos += got;
                    }
                    let meta_len = u16::from_be_bytes(*buf) as usize;
                    if !(4..=MAX_MUX_META).contains(&meta_len) {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "v2ray-plugin mux metadata length out of bounds",
                        )));
                    }
                    this.read_state = ReadState::Meta {
                        data: vec![0u8; meta_len],
                        pos: 0,
                    };
                }
                ReadState::Meta { data, pos } => {
                    while *pos < data.len() {
                        let mut rb = ReadBuf::new(&mut data[*pos..]);
                        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                        let got = rb.filled().len();
                        if got == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "v2ray-plugin mux truncated metadata",
                            )));
                        }
                        *pos += got;
                    }
                    let status = data[2];
                    let options = data[3];
                    let has_data = (options & OPTION_DATA) != 0;
                    let eof_after = status == STATUS_END;
                    if has_data {
                        this.read_state = ReadState::PayloadLen {
                            eof_after,
                            buf: [0; 2],
                            pos: 0,
                        };
                    } else if eof_after {
                        this.read_eof = true;
                        return Poll::Ready(Ok(()));
                    } else {
                        this.read_state = ReadState::HeaderLen {
                            buf: [0; 2],
                            pos: 0,
                        };
                    }
                }
                ReadState::PayloadLen {
                    eof_after,
                    buf,
                    pos,
                } => {
                    while *pos < 2 {
                        let mut slice = [0u8; 2];
                        let mut rb = ReadBuf::new(&mut slice[..2 - *pos]);
                        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                        let got = rb.filled().len();
                        if got == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "v2ray-plugin mux truncated payload length",
                            )));
                        }
                        buf[*pos..*pos + got].copy_from_slice(rb.filled());
                        *pos += got;
                    }
                    let plen = u16::from_be_bytes(*buf) as usize;
                    let eof_after = *eof_after;
                    if plen == 0 {
                        if eof_after {
                            this.read_eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        this.read_state = ReadState::HeaderLen {
                            buf: [0; 2],
                            pos: 0,
                        };
                    } else {
                        this.read_state = ReadState::Payload {
                            remaining: plen,
                            eof_after,
                        };
                    }
                }
                ReadState::Payload {
                    remaining,
                    eof_after,
                } => {
                    let want = (*remaining).min(out.remaining());
                    let before = out.filled().len();
                    let mut sub = out.take(want);
                    ready!(Pin::new(&mut this.inner).poll_read(cx, &mut sub))?;
                    let got = sub.filled().len();
                    // SAFETY: `sub` initialized `got` bytes directly inside `out`.
                    unsafe {
                        out.assume_init(before + got);
                    }
                    out.set_filled(before + got);
                    if got == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "v2ray-plugin mux truncated payload",
                        )));
                    }
                    *remaining -= got;
                    let eof_after = *eof_after;
                    if *remaining == 0 {
                        if eof_after {
                            this.read_eof = true;
                        }
                        this.read_state = ReadState::HeaderLen {
                            buf: [0; 2],
                            pos: 0,
                        };
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl AsyncWrite for V2RayMuxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.poll_drain_write(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk_len = buf.len().min(u16::MAX as usize);
        if self.need_new_header {
            push_new_frame(&mut self.write_buf);
            self.need_new_header = false;
        }
        self.write_buf
            .extend_from_slice(&[0x00, 0x04, 0x00, 0x01, STATUS_KEEP, OPTION_DATA]);
        self.write_buf
            .extend_from_slice(&(chunk_len as u16).to_be_bytes());
        self.write_buf.extend_from_slice(&buf[..chunk_len]);
        let _ = self.poll_drain_write(cx)?;
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain_write(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.end_queued {
            ready!(self.poll_drain_write(cx))?;
            if self.need_new_header {
                push_new_frame(&mut self.write_buf);
                self.need_new_header = false;
            }
            self.write_buf
                .extend_from_slice(&[0x00, 0x04, 0x00, 0x01, STATUS_END, 0x00]);
            self.end_queued = true;
        }
        ready!(self.poll_drain_write(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
