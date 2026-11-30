//! TS2021 `controlbase` framing: a Noise_IK_25519_ChaChaPoly_BLAKE2s handshake followed by
//! length-prefixed ChaCha20-Poly1305 records.
//!
//! The handshake is standard Noise (driven by `snow`), but the transport is not: `controlbase`
//! encodes the record nonce counter big-endian, so records are sealed here with raw split keys.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use chacha20poly1305::aead::{AeadInOut as _, KeyInit as _};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};

/// Noise protocol suite used by TS2021 (`controlbase`).
pub const TS2021_NOISE_PATTERN: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
pub const TS2021_UPGRADE_PROTOCOL: &str = "tailscale-control-protocol";
/// HTTP header carrying the base64 initiation message on the upgrade request.
pub const TS2021_HANDSHAKE_HEADER: &str = "X-Tailscale-Handshake";

const PROLOGUE_PREFIX: &str = "Tailscale Control Protocol v";
const MSG_INIT: u8 = 0x01;
const MSG_RESP: u8 = 0x02;
const MSG_ERROR: u8 = 0x03;
const MSG_RECORD: u8 = 0x04;
const HEADER_LEN: usize = 3;
const INIT_HEADER_LEN: usize = 5;
const INIT_PAYLOAD_LEN: usize = 96;
const RESP_PAYLOAD_LEN: usize = 48;
const AEAD_TAG_LEN: usize = 16;
/// `controlbase.maxMessageSize`: a whole record frame, header included.
const MAX_MESSAGE_SIZE: usize = 4096;
const MAX_CIPHERTEXT: usize = MAX_MESSAGE_SIZE - HEADER_LEN;
const MAX_PLAINTEXT: usize = MAX_CIPHERTEXT - AEAD_TAG_LEN;

fn prologue(version: u16) -> Vec<u8> {
    format!("{PROLOGUE_PREFIX}{version}").into_bytes()
}

fn noise_builder<'a>(prologue: &'a [u8]) -> io::Result<snow::Builder<'a>> {
    let params: snow::params::NoiseParams = TS2021_NOISE_PATTERN
        .parse()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
    snow::Builder::new(params)
        .prologue(prologue)
        .map_err(io::Error::other)
}

/// Client half of a deferred handshake: the initiation travels in the upgrade request header.
pub struct ClientHandshake {
    hs: snow::HandshakeState,
}

/// Build the 101-byte initiation message and the state that completes the handshake.
pub fn client_initiation(
    client_machine_private: &[u8; 32],
    server_public: &[u8; 32],
    version: u16,
) -> io::Result<(Vec<u8>, ClientHandshake)> {
    let prologue = prologue(version);
    let mut hs = noise_builder(&prologue)?
        .local_private_key(client_machine_private)
        .map_err(io::Error::other)?
        .remote_public_key(server_public)
        .map_err(io::Error::other)?
        .build_initiator()
        .map_err(io::Error::other)?;
    let mut init = vec![0u8; INIT_HEADER_LEN + INIT_PAYLOAD_LEN];
    init[0..2].copy_from_slice(&version.to_be_bytes());
    init[2] = MSG_INIT;
    init[3..5].copy_from_slice(&(INIT_PAYLOAD_LEN as u16).to_be_bytes());
    let n = hs
        .write_message(&[], &mut init[INIT_HEADER_LEN..])
        .map_err(io::Error::other)?;
    if n != INIT_PAYLOAD_LEN {
        return Err(io::Error::other("unexpected TS2021 initiation length"));
    }
    Ok((init, ClientHandshake { hs }))
}

impl ClientHandshake {
    /// Read the server response from the upgraded stream and switch to record mode.
    pub async fn finish<S: AsyncRead + AsyncWrite + Unpin>(
        mut self,
        mut stream: S,
    ) -> io::Result<NoiseStream<S>> {
        let mut hdr = [0u8; HEADER_LEN];
        stream.read_exact(&mut hdr).await?;
        let len = usize::from(u16::from_be_bytes([hdr[1], hdr[2]]));
        match hdr[0] {
            MSG_RESP if len == RESP_PAYLOAD_LEN => {}
            MSG_ERROR => {
                let mut msg = vec![0u8; len];
                stream.read_exact(&mut msg).await?;
                return Err(io::Error::other(format!(
                    "TS2021 server error: {}",
                    String::from_utf8_lossy(&msg)
                )));
            }
            kind => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected TS2021 handshake response type {kind} length {len}"),
                ));
            }
        }
        let mut resp = [0u8; RESP_PAYLOAD_LEN];
        stream.read_exact(&mut resp).await?;
        let mut scratch = [0u8; RESP_PAYLOAD_LEN];
        self.hs
            .read_message(&resp, &mut scratch)
            .map_err(io::Error::other)?;
        let (tx, rx) = self.hs.dangerously_get_raw_split();
        Ok(NoiseStream::new(stream, tx, rx))
    }
}

/// Responder side used by loopback fixtures: `init` is the decoded upgrade header value.
pub async fn accept_server<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    server_private: &[u8; 32],
    init: &[u8],
) -> io::Result<NoiseStream<S>> {
    if init.len() != INIT_HEADER_LEN + INIT_PAYLOAD_LEN || init[2] != MSG_INIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed TS2021 initiation",
        ));
    }
    let version = u16::from_be_bytes([init[0], init[1]]);
    let prologue = prologue(version);
    let mut hs = noise_builder(&prologue)?
        .local_private_key(server_private)
        .map_err(io::Error::other)?
        .build_responder()
        .map_err(io::Error::other)?;
    let mut scratch = [0u8; INIT_PAYLOAD_LEN];
    hs.read_message(&init[INIT_HEADER_LEN..], &mut scratch)
        .map_err(io::Error::other)?;
    let mut out = vec![0u8; HEADER_LEN + RESP_PAYLOAD_LEN];
    out[0] = MSG_RESP;
    out[1..3].copy_from_slice(&(RESP_PAYLOAD_LEN as u16).to_be_bytes());
    hs.write_message(&[], &mut out[HEADER_LEN..])
        .map_err(io::Error::other)?;
    stream.write_all(&out).await?;
    stream.flush().await?;
    let (initiator_to_responder, responder_to_initiator) = hs.dangerously_get_raw_split();
    Ok(NoiseStream::new(
        stream,
        responder_to_initiator,
        initiator_to_responder,
    ))
}

/// One direction of record protection with `controlbase`'s big-endian nonce counter.
struct CipherState {
    aead: ChaCha20Poly1305,
    counter: u64,
}

impl CipherState {
    fn new(key: [u8; 32]) -> Self {
        Self {
            aead: ChaCha20Poly1305::new(&Key::from(key)),
            counter: 0,
        }
    }

    fn next_nonce(&mut self) -> io::Result<Nonce> {
        if self.counter == u64::MAX {
            return Err(io::Error::other("TS2021 cipher exhausted"));
        }
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&self.counter.to_be_bytes());
        self.counter += 1;
        Ok(Nonce::from(nonce))
    }
}

enum ReadPhase {
    Header {
        buf: [u8; HEADER_LEN],
        filled: usize,
    },
    Payload {
        buf: Vec<u8>,
        filled: usize,
    },
    Plaintext {
        buf: Vec<u8>,
        pos: usize,
    },
}

/// Encrypted async duplex stream speaking `controlbase` records.
pub struct NoiseStream<S> {
    inner: S,
    tx: CipherState,
    rx: CipherState,
    read_phase: ReadPhase,
    write_buf: Vec<u8>,
    write_pos: usize,
    plain_written: usize,
}

impl<S> NoiseStream<S> {
    fn new(inner: S, tx_key: [u8; 32], rx_key: [u8; 32]) -> Self {
        Self {
            inner,
            tx: CipherState::new(tx_key),
            rx: CipherState::new(rx_key),
            read_phase: ReadPhase::Header {
                buf: [0u8; HEADER_LEN],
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
                    let take = (buf.len() - *pos).min(out_buf.remaining());
                    out_buf.put_slice(&buf[*pos..*pos + take]);
                    *pos += take;
                    if *pos == buf.len() {
                        this.read_phase = ReadPhase::Header {
                            buf: [0u8; HEADER_LEN],
                            filled: 0,
                        };
                    }
                    return Poll::Ready(Ok(()));
                }
                ReadPhase::Header { buf, filled } => {
                    while *filled < HEADER_LEN {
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
                    let len = usize::from(u16::from_be_bytes([buf[1], buf[2]]));
                    if !(AEAD_TAG_LEN..=MAX_CIPHERTEXT).contains(&len) {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid TS2021 record size {len}"),
                        )));
                    }
                    this.read_phase = ReadPhase::Payload {
                        buf: vec![0u8; len],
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
                    let mut plain = std::mem::take(buf);
                    let nonce = this.rx.next_nonce()?;
                    this.rx
                        .aead
                        .decrypt_in_place(&nonce, &[], &mut plain)
                        .map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "TS2021 record decrypt failed",
                            )
                        })?;
                    this.read_phase = if plain.is_empty() {
                        ReadPhase::Header {
                            buf: [0u8; HEADER_LEN],
                            filled: 0,
                        }
                    } else {
                        ReadPhase::Plaintext { buf: plain, pos: 0 }
                    };
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> NoiseStream<S> {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "underlying TS2021 stream write returned 0",
                    )));
                }
                Poll::Ready(Ok(n)) => self.write_pos += n,
            }
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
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
        // A sealed record consumed a nonce; it must reach the wire before anything else.
        if this.write_buf.is_empty() {
            let take = buf.len().min(MAX_PLAINTEXT);
            let mut record = Vec::with_capacity(HEADER_LEN + take + AEAD_TAG_LEN);
            record.extend_from_slice(&[MSG_RECORD, 0, 0]);
            record.extend_from_slice(&buf[..take]);
            let mut body = record.split_off(HEADER_LEN);
            let nonce = this.tx.next_nonce()?;
            this.tx
                .aead
                .encrypt_in_place(&nonce, &[], &mut body)
                .map_err(|_| io::Error::other("TS2021 record encrypt failed"))?;
            record[1..3].copy_from_slice(&(body.len() as u16).to_be_bytes());
            record.extend_from_slice(&body);
            this.write_buf = record;
            this.write_pos = 0;
            this.plain_written = take;
        }
        match this.poll_drain(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(std::mem::take(&mut this.plain_written))),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match this.poll_drain(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match this.poll_drain(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

/// Stream that first yields bytes already read past a protocol boundary.
pub struct Prepend<S> {
    head: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> Prepend<S> {
    pub fn new(head: Vec<u8>, inner: S) -> Self {
        Self {
            head,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Prepend<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.pos < this.head.len() {
            let take = (this.head.len() - this.pos).min(buf.remaining());
            buf.put_slice(&this.head[this.pos..this.pos + take]);
            this.pos += take;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prepend<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// `ts2021.EarlyPayloadMagic`: the server may send `magic || u32 len || JSON` before HTTP/2.
const EARLY_PAYLOAD_MAGIC: &[u8; 5] = b"\xff\xff\xffTS";
const EARLY_HEADER_LEN: usize = 9;
const MAX_EARLY_PAYLOAD: usize = 10 << 20;

/// Consume the optional early-noise payload, returning a stream positioned at the HTTP/2 preface.
pub async fn skip_early_payload<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
) -> io::Result<Prepend<S>> {
    let mut hdr = [0u8; EARLY_HEADER_LEN];
    stream.read_exact(&mut hdr).await?;
    if &hdr[..EARLY_PAYLOAD_MAGIC.len()] != EARLY_PAYLOAD_MAGIC {
        return Ok(Prepend::new(hdr.to_vec(), stream));
    }
    let len = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) as usize;
    if len > MAX_EARLY_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid TS2021 early payload length",
        ));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await?;
    Ok(Prepend::new(Vec::new(), stream))
}

#[cfg(test)]
mod wire_tests {
    use super::*;

    /// Pins the wire format to `controlbase`: version-suffixed prologue, 5-byte initiation
    /// header, big-endian record nonces and the 4096-byte frame cap.
    #[tokio::test]
    async fn records_use_controlbase_framing() {
        let server = crate::keys::KeyPair32::generate();
        let client = crate::keys::KeyPair32::generate();
        let (init, hs) = client_initiation(&client.private, &server.public, 106).unwrap();
        assert_eq!(&init[..5], &[0, 106, MSG_INIT, 0, 96]);

        let (a, b) = tokio::io::duplex(1 << 20);
        let srv = tokio::spawn(async move {
            let mut s = accept_server(b, &server.private, &init).await.unwrap();
            let mut got = vec![0u8; 10_000];
            s.read_exact(&mut got).await.unwrap();
            got
        });
        let mut c = hs.finish(a).await.unwrap();
        let payload: Vec<u8> = (0..10_000u32).map(|i| i as u8).collect();
        c.write_all(&payload).await.unwrap();
        c.flush().await.unwrap();
        assert_eq!(srv.await.unwrap(), payload);

        // Second record seals with nonce 1 encoded big-endian in bytes 4..12.
        let mut cs = CipherState::new([7u8; 32]);
        cs.next_nonce().unwrap();
        assert_eq!(
            cs.next_nonce().unwrap().as_slice(),
            &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        );
        assert_eq!(MAX_PLAINTEXT, 4077);
    }

    #[tokio::test]
    async fn early_payload_is_skipped_and_other_bytes_are_kept() {
        let mut framed = EARLY_PAYLOAD_MAGIC.to_vec();
        framed.extend_from_slice(&2u32.to_be_bytes());
        framed.extend_from_slice(b"{}PRI * HTTP/2.0");
        let mut s = skip_early_payload(std::io::Cursor::new(framed))
            .await
            .unwrap();
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"PRI * HTTP/2.0");

        let plain = b"PRI * HTTP/2.0\r\n".to_vec();
        let mut s = skip_early_payload(std::io::Cursor::new(plain.clone()))
            .await
            .unwrap();
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, plain);
    }
}
