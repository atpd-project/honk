//! TS2021 Noise_IK_25519_ChaChaPoly_BLAKE2s stream framing over upgraded TCP/TLS.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};

/// Noise protocol suite used by TS2021 (`controlbase`).
pub const TS2021_NOISE_PATTERN: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
pub const TS2021_UPGRADE_PROTOCOL: &str = "tailscale-control-protocol";
const TS2021_PROLOGUE: &[u8] = b"Tailscale Control Protocol v1";

const MSG_INIT: u8 = 0x01;
const MSG_RESP: u8 = 0x02;
const MSG_RECORD: u8 = 0x04;
const MAX_PLAINTEXT_CHUNK: usize = 4096;
const AEAD_TAG_LEN: usize = 16;

enum ReadPhase {
    Header { buf: [u8; 3], filled: usize },
    Payload { buf: Vec<u8>, filled: usize },
    Plaintext { buf: Vec<u8>, pos: usize },
}

/// Encrypted async duplex stream backed by `snow::TransportState`.
pub struct NoiseStream<S> {
    inner: S,
    transport: snow::TransportState,
    read_phase: ReadPhase,
    write_buf: Vec<u8>,
    write_pos: usize,
    plain_written: usize,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> NoiseStream<S> {
    /// Perform client-side Noise_IK handshake over an upgraded TS2021 stream.
    pub async fn connect_client(
        mut stream: S,
        client_machine_private: &[u8; 32],
        server_public: &[u8; 32],
    ) -> io::Result<Self> {
        let params: snow::params::NoiseParams = TS2021_NOISE_PATTERN
            .parse()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
        let mut hs = snow::Builder::new(params)
            .prologue(TS2021_PROLOGUE)
            .map_err(io::Error::other)?
            .local_private_key(client_machine_private)
            .map_err(io::Error::other)?
            .remote_public_key(server_public)
            .map_err(io::Error::other)?
            .build_initiator()
            .map_err(io::Error::other)?;

        let mut scratch = vec![0u8; 512];
        let n = hs
            .write_message(&[], &mut scratch)
            .map_err(io::Error::other)?;
        let mut out = Vec::with_capacity(3 + n);
        out.push(MSG_INIT);
        out.extend_from_slice(&(n as u16).to_be_bytes());
        out.extend_from_slice(&scratch[..n]);
        stream.write_all(&out).await?;
        stream.flush().await?;

        let mut hdr = [0u8; 3];
        stream.read_exact(&mut hdr).await?;
        if hdr[0] != MSG_RESP {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected TS2021 handshake frame type {}", hdr[0]),
            ));
        }
        let resp_len = u16::from_be_bytes([hdr[1], hdr[2]]) as usize;
        let mut resp = vec![0u8; resp_len];
        stream.read_exact(&mut resp).await?;
        let _ = hs
            .read_message(&resp, &mut scratch)
            .map_err(io::Error::other)?;

        let transport = hs.into_transport_mode().map_err(io::Error::other)?;
        Ok(Self::from_transport(stream, transport))
    }

    /// Perform responder-side Noise_IK handshake (used by tests and loopback fixtures).
    pub async fn accept_server(mut stream: S, server_private: &[u8; 32]) -> io::Result<Self> {
        let params: snow::params::NoiseParams = TS2021_NOISE_PATTERN
            .parse()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
        let mut hs = snow::Builder::new(params)
            .prologue(TS2021_PROLOGUE)
            .map_err(io::Error::other)?
            .local_private_key(server_private)
            .map_err(io::Error::other)?
            .build_responder()
            .map_err(io::Error::other)?;

        let mut hdr = [0u8; 3];
        stream.read_exact(&mut hdr).await?;
        if hdr[0] != MSG_INIT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("expected TS2021 init frame, got {}", hdr[0]),
            ));
        }
        let msg_len = u16::from_be_bytes([hdr[1], hdr[2]]) as usize;
        let mut payload = vec![0u8; msg_len];
        stream.read_exact(&mut payload).await?;
        let mut scratch = vec![0u8; 512];
        let _ = hs
            .read_message(&payload, &mut scratch)
            .map_err(io::Error::other)?;

        let n = hs
            .write_message(&[], &mut scratch)
            .map_err(io::Error::other)?;
        let mut out = Vec::with_capacity(3 + n);
        out.push(MSG_RESP);
        out.extend_from_slice(&(n as u16).to_be_bytes());
        out.extend_from_slice(&scratch[..n]);
        stream.write_all(&out).await?;
        stream.flush().await?;

        let transport = hs.into_transport_mode().map_err(io::Error::other)?;
        Ok(Self::from_transport(stream, transport))
    }

    fn from_transport(inner: S, transport: snow::TransportState) -> Self {
        Self {
            inner,
            transport,
            read_phase: ReadPhase::Header {
                buf: [0u8; 3],
                filled: 0,
            },
            write_buf: Vec::new(),
            write_pos: 0,
            plain_written: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for NoiseStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out_buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            match &mut this.read_phase {
                ReadPhase::Plaintext { buf, pos } => {
                    let avail = buf.len() - *pos;
                    let take = avail.min(out_buf.remaining());
                    out_buf.put_slice(&buf[*pos..*pos + take]);
                    *pos += take;
                    if *pos == buf.len() {
                        this.read_phase = ReadPhase::Header {
                            buf: [0u8; 3],
                            filled: 0,
                        };
                    }
                    return Poll::Ready(Ok(()));
                }
                ReadPhase::Header { buf, filled } => {
                    while *filled < 3 {
                        let mut rb = ReadBuf::new(&mut buf[*filled..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    if *filled == 0 {
                                        return Poll::Ready(Ok(()));
                                    }
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated TS2021 record header",
                                    )));
                                }
                                *filled += n;
                            }
                        }
                    }
                    if buf[0] != MSG_RECORD {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unexpected TS2021 record type {}", buf[0]),
                        )));
                    }
                    let payload_len = u16::from_be_bytes([buf[1], buf[2]]) as usize;
                    if payload_len == 0 || payload_len > MAX_PLAINTEXT_CHUNK + AEAD_TAG_LEN + 256 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid TS2021 record size {payload_len}"),
                        )));
                    }
                    this.read_phase = ReadPhase::Payload {
                        buf: vec![0u8; payload_len],
                        filled: 0,
                    };
                }
                ReadPhase::Payload { buf, filled } => {
                    while *filled < buf.len() {
                        let mut rb = ReadBuf::new(&mut buf[*filled..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated TS2021 ciphertext record",
                                    )));
                                }
                                *filled += n;
                            }
                        }
                    }
                    let mut plain = vec![0u8; buf.len()];
                    let n = this
                        .transport
                        .read_message(buf, &mut plain)
                        .map_err(io::Error::other)?;
                    plain.truncate(n);
                    if plain.is_empty() {
                        this.read_phase = ReadPhase::Header {
                            buf: [0u8; 3],
                            filled: 0,
                        };
                    } else {
                        this.read_phase = ReadPhase::Plaintext { buf: plain, pos: 0 };
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for NoiseStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.write_pos >= this.write_buf.len() {
            let take = buf.len().min(MAX_PLAINTEXT_CHUNK);
            let mut enc = vec![0u8; 3 + take + AEAD_TAG_LEN + 64];
            let ct_len = this
                .transport
                .write_message(&buf[..take], &mut enc[3..])
                .map_err(io::Error::other)?;
            enc[0] = MSG_RECORD;
            enc[1..3].copy_from_slice(&(ct_len as u16).to_be_bytes());
            enc.truncate(3 + ct_len);
            this.write_buf = enc;
            this.write_pos = 0;
            this.plain_written = take;
        }
        while this.write_pos < this.write_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf[this.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    this.write_buf.clear();
                    this.write_pos = 0;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "underlying TS2021 stream write returned 0",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        let written = this.plain_written;
        this.write_buf.clear();
        this.write_pos = 0;
        this.plain_written = 0;
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while this.write_pos < this.write_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf[this.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "underlying TS2021 stream write returned 0 during flush",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        this.write_buf.clear();
        this.write_pos = 0;
        this.plain_written = 0;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
