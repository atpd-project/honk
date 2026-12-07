//! ShadowTLS v3 authenticated TLS ApplicationData record stream.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::hmac::ShadowTlsHmac;
use crate::proxy::AsyncReadWrite;

const TLS_HEADER_LEN: usize = 5;
const TLS_FRAME_MAX_LEN: usize = TLS_HEADER_LEN + 65535;
const MAX_WRITE_PAYLOAD_LEN: usize = 16380;
const WRITE_BUF_LEN: usize = TLS_HEADER_LEN + 4 + MAX_WRITE_PAYLOAD_LEN;
const MAX_SKIPPED_RECORDS_PER_POLL: usize = 64;

const CONTENT_TYPE_ALERT: u8 = 0x15;
const CONTENT_TYPE_APPLICATION_DATA: u8 = 0x17;

enum DeframeState {
    NeedData,
    Success,
    ReceivedAlert,
    HandshakeFrame,
    EmptyApplicationFrame,
}

#[derive(Debug)]
pub(crate) struct ShadowTlsStream {
    stream: Box<dyn AsyncReadWrite>,
    read_hmac: ShadowTlsHmac,
    write_hmac: ShadowTlsHmac,
    handshake_hmac: Option<ShadowTlsHmac>,
    is_eof: bool,
    unprocessed: Vec<u8>,
    unprocessed_end: usize,
    processed: Vec<u8>,
    processed_start: usize,
    processed_end: usize,
    write_buf: Vec<u8>,
    write_pos: usize,
    write_end: usize,
}

impl ShadowTlsStream {
    pub(super) fn new(
        stream: Box<dyn AsyncReadWrite>,
        read_hmac: ShadowTlsHmac,
        write_hmac: ShadowTlsHmac,
        handshake_hmac: Option<ShadowTlsHmac>,
    ) -> Self {
        let mut write_buf = vec![0u8; WRITE_BUF_LEN];
        write_buf[0] = CONTENT_TYPE_APPLICATION_DATA;
        write_buf[1] = 0x03;
        write_buf[2] = 0x03;
        Self {
            stream,
            read_hmac,
            write_hmac,
            handshake_hmac,
            is_eof: false,
            unprocessed: vec![0u8; TLS_FRAME_MAX_LEN],
            unprocessed_end: 0,
            processed: vec![0u8; TLS_FRAME_MAX_LEN],
            processed_start: 0,
            processed_end: 0,
            write_buf,
            write_pos: 0,
            write_end: 0,
        }
    }

    pub(super) fn feed_initial_read_data(&mut self, data: &[u8]) -> io::Result<()> {
        if data.len() > self.unprocessed.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ShadowTLS initial read buffer overflow",
            ));
        }
        self.unprocessed[..data.len()].copy_from_slice(data);
        self.unprocessed_end = data.len();
        Ok(())
    }

    fn drain_processed(&mut self, buf: &mut ReadBuf<'_>) {
        let avail = self.processed_end - self.processed_start;
        let copy = avail.min(buf.remaining());
        buf.put_slice(&self.processed[self.processed_start..self.processed_start + copy]);
        self.processed_start += copy;
        if self.processed_start == self.processed_end {
            self.processed_start = 0;
            self.processed_end = 0;
        }
    }

    fn consume_unprocessed(&mut self, len: usize) {
        if len < self.unprocessed_end {
            self.unprocessed.copy_within(len..self.unprocessed_end, 0);
            self.unprocessed_end -= len;
        } else {
            self.unprocessed_end = 0;
        }
    }

    fn try_deframe(&mut self) -> io::Result<DeframeState> {
        if self.unprocessed_end < TLS_HEADER_LEN {
            return Ok(DeframeState::NeedData);
        }
        let header = &self.unprocessed[..TLS_HEADER_LEN];
        let content_type = header[0];
        if content_type == CONTENT_TYPE_ALERT {
            self.is_eof = true;
            return Ok(DeframeState::ReceivedAlert);
        }
        let frame_len = u16::from_be_bytes([header[3], header[4]]) as usize;
        let total_len = TLS_HEADER_LEN + frame_len;
        if self.unprocessed_end < total_len {
            return Ok(DeframeState::NeedData);
        }
        if content_type != CONTENT_TYPE_APPLICATION_DATA {
            if self.handshake_hmac.is_some() {
                self.consume_unprocessed(total_len);
                return Ok(DeframeState::HandshakeFrame);
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ShadowTLS invalid TLS record content type",
            ));
        }
        if frame_len < 4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ShadowTLS frame too short for HMAC tag",
            ));
        }
        let payload_len = frame_len - 4;
        let body = &self.unprocessed[TLS_HEADER_LEN..total_len];
        let received_digest = &body[..4];
        let payload = &body[4..];

        if let Some(ref mut handshake_hmac) = self.handshake_hmac {
            let mut candidate = handshake_hmac.clone();
            candidate.update(payload);
            let expected = candidate.digest();
            if ShadowTlsHmac::authenticates_tag(received_digest, &expected) {
                *handshake_hmac = candidate;
                self.consume_unprocessed(total_len);
                return Ok(DeframeState::HandshakeFrame);
            }
            self.handshake_hmac = None;
        }

        self.read_hmac.update(payload);
        let expected_digest = self.read_hmac.digest();
        if !ShadowTlsHmac::authenticates_tag(received_digest, &expected_digest) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ShadowTLS record HMAC verification failed",
            ));
        }
        self.read_hmac.update(&expected_digest);

        self.processed[..payload_len].copy_from_slice(payload);
        self.processed_end = payload_len;
        self.consume_unprocessed(total_len);
        Ok(if payload_len == 0 {
            DeframeState::EmptyApplicationFrame
        } else {
            DeframeState::Success
        })
    }

    fn poll_drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_end {
            let n = ready!(
                Pin::new(&mut self.stream)
                    .poll_write(cx, &self.write_buf[self.write_pos..self.write_end])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "ShadowTLS write returned zero",
                )));
            }
            self.write_pos += n;
        }
        self.write_pos = 0;
        self.write_end = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for ShadowTlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.processed_end > 0 {
            this.drain_processed(buf);
            return Poll::Ready(Ok(()));
        }
        if this.is_eof {
            return Poll::Ready(Ok(()));
        }

        let mut skipped = 0usize;
        loop {
            match this.try_deframe()? {
                DeframeState::Success => {
                    this.drain_processed(buf);
                    return Poll::Ready(Ok(()));
                }
                DeframeState::NeedData => {}
                DeframeState::ReceivedAlert => return Poll::Ready(Ok(())),
                DeframeState::HandshakeFrame | DeframeState::EmptyApplicationFrame => {
                    skipped += 1;
                    if skipped >= MAX_SKIPPED_RECORDS_PER_POLL {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    continue;
                }
            }
            if this.unprocessed_end >= this.unprocessed.len() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ShadowTLS unprocessed frame buffer full",
                )));
            }
            let mut tmp = ReadBuf::new(&mut this.unprocessed[this.unprocessed_end..]);
            ready!(Pin::new(&mut this.stream).poll_read(cx, &mut tmp))?;
            let n = tmp.filled().len();
            if n == 0 {
                this.is_eof = true;
                return Poll::Ready(Ok(()));
            }
            this.unprocessed_end += n;
        }
    }
}

impl AsyncWrite for ShadowTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        ready!(this.poll_drain_write(cx))?;

        let take = buf.len().min(MAX_WRITE_PAYLOAD_LEN);
        let payload = &buf[..take];
        let frame_len = take + 4;
        this.write_buf[3..5].copy_from_slice(&(frame_len as u16).to_be_bytes());
        this.write_hmac.update(payload);
        let digest = this.write_hmac.digest();
        this.write_hmac.update(&digest);
        this.write_buf[5..9].copy_from_slice(&digest);
        this.write_buf[9..9 + take].copy_from_slice(payload);
        this.write_pos = 0;
        this.write_end = TLS_HEADER_LEN + frame_len;
        if let Poll::Ready(Err(err)) = this.poll_drain_write(cx) {
            return Poll::Ready(Err(err));
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_write(cx))?;
        Pin::new(&mut this.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
