//! NaiveProxy HTTP/2 header and bidirectional frame padding (Variant 1).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use rand::RngExt as _;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub(super) const NUM_FIRST_PADDINGS: usize = 8;
const PADDING_HEADER_SIZE: usize = 3;
const MAX_PADDING_SIZE: usize = 255;
const MAX_PAYLOAD_PER_FRAME: usize = 64 * 1024 - PADDING_HEADER_SIZE - MAX_PADDING_SIZE;
const MAX_FRAME_SIZE: usize = PADDING_HEADER_SIZE + u16::MAX as usize + MAX_PADDING_SIZE;

/// First 17 ASCII printable characters with >= 8-bit RFC 7541 Huffman codes.
const NONINDEX_CHARS: &[u8] = b"!\"#$&'()*+,;<>?@X";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PaddingType {
    None = 0,
    Variant1 = 1,
}

impl PaddingType {
    pub(super) fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::None),
            1 => Some(Self::Variant1),
            _ => None,
        }
    }
}

pub(super) fn generate_padding_header() -> String {
    let mut rng = rand::rng();
    let len = rng.random_range(16..=32);
    let mut buf = Vec::with_capacity(len);
    for _ in 0..len.min(16) {
        buf.push(NONINDEX_CHARS[rng.random_range(0..16)]);
    }
    buf.resize(len, NONINDEX_CHARS[16]);
    String::from_utf8(buf).expect("nonindex characters are ASCII")
}

pub(super) fn negotiate_reply_padding(headers: &http::HeaderMap, requested: bool) -> PaddingType {
    if !requested {
        return PaddingType::None;
    }
    if let Some(reply) = headers.get("padding-type-reply") {
        let parsed = reply
            .to_str()
            .ok()
            .and_then(|s| s.trim().parse::<u8>().ok())
            .and_then(PaddingType::from_u8);
        return parsed.unwrap_or(PaddingType::Variant1);
    }
    if headers.contains_key("padding") {
        PaddingType::Variant1
    } else {
        PaddingType::None
    }
}

/// Client-side Variant 1 stream wrapper: frames the first 8 reads/writes in
/// each direction with `[payload_len: u16be, padding_len: u8, payload, zeros]`,
/// then switches to zero-overhead passthrough.
#[derive(Debug)]
pub(super) struct NaivePaddingStream<S> {
    inner: S,
    padding_type: PaddingType,
    read_frames: usize,
    written_frames: usize,
    read_buf: Vec<u8>,
    read_start: usize,
    read_end: usize,
    current_frame: Option<(usize, usize, usize)>,
    write_buf: Vec<u8>,
    write_start: usize,
    write_end: usize,
}

impl<S> NaivePaddingStream<S> {
    pub(super) fn new(inner: S, padding_type: PaddingType) -> Self {
        Self {
            inner,
            padding_type,
            read_frames: 0,
            written_frames: 0,
            read_buf: vec![0u8; MAX_FRAME_SIZE],
            read_start: 0,
            read_end: 0,
            current_frame: None,
            write_buf: vec![0u8; MAX_FRAME_SIZE],
            write_start: 0,
            write_end: 0,
        }
    }

    fn pad_reads(&self) -> bool {
        self.padding_type != PaddingType::None && self.read_frames < NUM_FIRST_PADDINGS
    }

    fn pad_writes(&self) -> bool {
        self.padding_type != PaddingType::None && self.written_frames < NUM_FIRST_PADDINGS
    }

    fn drain_read_buffer(&mut self, buf: &mut ReadBuf<'_>) -> usize {
        let available = self.read_end - self.read_start;
        let to_copy = available.min(buf.remaining());
        buf.put_slice(&self.read_buf[self.read_start..self.read_start + to_copy]);
        self.read_start += to_copy;
        if self.read_start == self.read_end {
            self.read_start = 0;
            self.read_end = 0;
        }
        to_copy
    }

    fn try_decode_to_buf(&mut self, buf: &mut ReadBuf<'_>) -> Option<usize> {
        let available = self.read_end - self.read_start;
        let (payload_len, padding_len, delivered) = match self.current_frame {
            Some(state) => state,
            None => {
                if available < PADDING_HEADER_SIZE {
                    return None;
                }
                let payload_len = u16::from_be_bytes([
                    self.read_buf[self.read_start],
                    self.read_buf[self.read_start + 1],
                ]) as usize;
                let padding_len = self.read_buf[self.read_start + 2] as usize;
                self.read_start += PADDING_HEADER_SIZE;
                self.current_frame = Some((payload_len, padding_len, 0));
                (payload_len, padding_len, 0)
            }
        };

        let payload_remaining = payload_len - delivered;
        let available = self.read_end - self.read_start;
        if payload_remaining > 0 {
            if available == 0 {
                return None;
            }
            let copy = payload_remaining.min(available).min(buf.remaining());
            buf.put_slice(&self.read_buf[self.read_start..self.read_start + copy]);
            self.read_start += copy;
            let new_delivered = delivered + copy;
            if new_delivered < payload_len {
                self.current_frame = Some((payload_len, padding_len, new_delivered));
                return Some(copy);
            }
            let available = self.read_end - self.read_start;
            if available < padding_len {
                self.current_frame = Some((payload_len, padding_len, new_delivered));
                return Some(copy);
            }
            self.read_start += padding_len;
            self.current_frame = None;
            self.read_frames += 1;
            if self.read_start == self.read_end {
                self.read_start = 0;
                self.read_end = 0;
            }
            return Some(copy);
        }

        if available < padding_len {
            return None;
        }
        self.read_start += padding_len;
        self.current_frame = None;
        self.read_frames += 1;
        if self.read_start == self.read_end {
            self.read_start = 0;
            self.read_end = 0;
        }
        Some(0)
    }

    fn encode_frame(&mut self, payload: &[u8]) -> io::Result<()> {
        if payload.len() > u16::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "NaiveProxy padded payload exceeds 65535 bytes",
            ));
        }
        let padding_len: u8 = rand::rng().random_range(0..=u8::MAX);
        let payload_len = payload.len() as u16;
        let frame_len = PADDING_HEADER_SIZE + payload.len() + padding_len as usize;
        self.write_buf[0] = (payload_len >> 8) as u8;
        self.write_buf[1] = (payload_len & 0xff) as u8;
        self.write_buf[2] = padding_len;
        self.write_buf[PADDING_HEADER_SIZE..PADDING_HEADER_SIZE + payload.len()]
            .copy_from_slice(payload);
        let pad_start = PADDING_HEADER_SIZE + payload.len();
        self.write_buf[pad_start..frame_len].fill(0);
        self.write_start = 0;
        self.write_end = frame_len;
        Ok(())
    }
}

impl<S: AsyncWrite + Unpin> NaivePaddingStream<S> {
    fn poll_write_buffered(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_start >= self.write_end {
            return Poll::Ready(Ok(()));
        }
        let written = ready!(
            Pin::new(&mut self.inner)
                .poll_write(cx, &self.write_buf[self.write_start..self.write_end])
        )?;
        if written == 0 {
            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
        }
        self.write_start += written;
        if self.write_start == self.write_end {
            self.write_start = 0;
            self.write_end = 0;
            self.written_frames += 1;
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for NaivePaddingStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !this.pad_reads() {
            if this.read_end > this.read_start {
                this.drain_read_buffer(buf);
                return Poll::Ready(Ok(()));
            }
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        loop {
            if let Some(n) = this.try_decode_to_buf(buf) {
                if n > 0 {
                    return Poll::Ready(Ok(()));
                }
                if !this.pad_reads() {
                    if this.read_end > this.read_start {
                        this.drain_read_buffer(buf);
                        return Poll::Ready(Ok(()));
                    }
                    return Pin::new(&mut this.inner).poll_read(cx, buf);
                }
                continue;
            }
            if this.read_end >= this.read_buf.len() {
                if this.read_start > 0 {
                    let start = this.read_start;
                    let end = this.read_end;
                    this.read_buf.copy_within(start..end, 0);
                    this.read_end -= start;
                    this.read_start = 0;
                } else {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "NaiveProxy frame buffer overflow",
                    )));
                }
            }
            let end = this.read_end;
            let mut tmp = ReadBuf::new(&mut this.read_buf[end..]);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut tmp))?;
            let filled = tmp.filled().len();
            if filled == 0 {
                if this.current_frame.is_some() || this.read_end > this.read_start {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "NaiveProxy peer closed mid-frame",
                    )));
                }
                return Poll::Ready(Ok(()));
            }
            this.read_end += filled;
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for NaivePaddingStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        while self.write_start < self.write_end {
            ready!(self.poll_write_buffered(cx))?;
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !self.pad_writes() {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }
        let payload = &buf[..buf.len().min(MAX_PAYLOAD_PER_FRAME)];
        self.encode_frame(payload)?;
        if let Poll::Ready(Err(error)) = self.poll_write_buffered(cx) {
            self.write_start = 0;
            self.write_end = 0;
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(payload.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_start < self.write_end {
            ready!(self.poll_write_buffered(cx))?;
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_start < self.write_end {
            ready!(self.poll_write_buffered(cx))?;
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
