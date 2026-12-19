//! Shadowsocks TCP stream as an inline codec: `AsyncRead`/`AsyncWrite`
//! implemented directly over the carrier without a relay task or duplex bridge.
//! The control plane's `copy_bidirectional` drives
//! encryption/decryption in the caller's task, removing two task hops and
//! two copies per byte from the old `shadowsocks_relay` data path (single
//! core saturated ~1.15Gbps → target dae's 1.5Gbps+).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use honk_adapter::AsyncReadWrite;
use honk_transport::transport_quality::tcp::TcpPressure;
#[cfg(test)]
use tokio::io::AsyncWriteExt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

#[cfg(test)]
use super::seal_chunks_into;
use super::{
    AeadCipher, CHUNK_MAX_LEN, CHUNK_MAX_LEN_2022, CipherConf, RELAY_BATCH,
    decrypt_chunks_in_place, hkdf_sha1_derive, seal_chunks_append_with_limit,
};
use honk_transport::tx_pipeline::{PIPELINE_BULK_THRESHOLD, PIPELINE_MIN_WRITE, TxPipeline};

/// Send/recv batch buffers (256 KiB aligned batch + chunk/tag overhead), allocated
/// lazily so idle connections keep near-zero staging memory while bulk streams
/// flush 16 full AEAD chunks in a single socket write.
const SEND_BUF_CAP: usize = RELAY_BATCH + 16_384;
const RECV_BUF_CAP: usize = RELAY_BATCH + 16_384;
const RECV_BATCH_READ_LIMIT: usize = RELAY_BATCH + 16 * (2 + 2 * 16);
/// Minimum decrypted chunk size to keep polling for additional ready chunks in one read.
const BULK_COALESCE_MIN: usize = 16_000;
/// Maximum plaintext bytes sealed per `TxPipeline` batch (covers 144 KiB
/// `RELAY_BUF_SIZE` writes without splitting into a tiny tail chunk).
const TX_PIPELINE_MAX_PLAIN: usize = 192 * 1024;

/// Legacy and 2022 response prologues run on the read path because servers may wait for payload.
type PrologueFuture<R> = Pin<
    Box<dyn std::future::Future<Output = io::Result<(R, AeadCipher, Vec<u8>, Vec<u8>)>> + Send>,
>;

/// Carrier an [`SsStream`] runs over. A `TcpStream` splits into owned
/// halves and keeps its pressure sampler; a boxed stream (e.g. an inner
/// proxy hop) splits through `tokio::io::split` and has no physical socket
/// to sample.
pub trait SsTransport: AsyncRead + AsyncWrite + Unpin + Send + 'static {
    type Read: AsyncRead + Unpin + Send + 'static;
    type Write: AsyncWrite + Unpin + Send + 'static;

    fn into_parts(self) -> (Self::Read, Self::Write, TcpPressure);

    /// The physical socket behind the write half, if any.
    fn socket(write: &Self::Write) -> Option<&TcpStream>;
}

impl SsTransport for TcpStream {
    type Read = OwnedReadHalf;
    type Write = OwnedWriteHalf;

    fn into_parts(self) -> (OwnedReadHalf, OwnedWriteHalf, TcpPressure) {
        let pressure = TcpPressure::new(&self);
        let (read_half, write_half) = self.into_split();
        (read_half, write_half, pressure)
    }

    fn socket(write: &OwnedWriteHalf) -> Option<&TcpStream> {
        Some(write.as_ref())
    }
}

impl SsTransport for Box<dyn AsyncReadWrite> {
    type Read = ReadHalf<Self>;
    type Write = WriteHalf<Self>;

    fn into_parts(self) -> (Self::Read, Self::Write, TcpPressure) {
        let (read_half, write_half) = tokio::io::split(self);
        (read_half, write_half, TcpPressure::default())
    }

    fn socket(_: &Self::Write) -> Option<&TcpStream> {
        None
    }
}

/// Inline Shadowsocks codec over a carrier with a deferred response prologue.
pub struct SsStream<T: SsTransport> {
    write_half: T::Write,
    pressure: TcpPressure,
    peer_authenticated: bool,
    /// The response prologue owns the carrier's read half until it completes.
    read_half: Option<T::Read>,
    send_cipher: AeadCipher,
    send_nonce: Vec<u8>,
    /// Sealed output waiting to be flushed (poll_write seals once, then
    /// flushes across polls).
    send_buf: Vec<u8>,
    send_off: usize,
    recv_cipher: Option<AeadCipher>,
    recv_nonce: Vec<u8>,
    /// Pending response salt (legacy) or salt, header, and first chunk (2022).
    recv_prologue: Option<PrologueFuture<T::Read>>,
    recv_pending_len: Option<u16>,
    /// Raw inbound bytes: plaintext at the front (`plain_start..plain_end`),
    /// undecrypted carry right after it (`carry` bytes).
    recv_buf: Vec<u8>,
    plain_start: usize,
    plain_end: usize,
    carry: usize,
    pending_error: Option<io::Error>,
    recv_failed: bool,
    tx_pipeline: Option<TxPipeline>,
    tx_pipeline_tried: bool,
    bulk_tx_bytes: u64,
    is_2022: bool,
}

impl<T: SsTransport> SsStream<T> {
    #[cfg(test)]
    pub fn new(
        inner: T,
        send_cipher: AeadCipher,
        send_nonce: Vec<u8>,
        recv_cipher: AeadCipher,
        recv_nonce: Vec<u8>,
    ) -> Self {
        let (read_half, write_half, pressure) = inner.into_parts();
        Self {
            write_half,
            pressure,
            peer_authenticated: true,
            read_half: Some(read_half),
            send_cipher,
            send_nonce,
            send_buf: Vec::new(),
            send_off: 0,
            recv_cipher: Some(recv_cipher),
            recv_nonce,
            recv_prologue: None,
            recv_pending_len: None,
            recv_buf: Vec::new(),
            plain_start: 0,
            plain_end: 0,
            carry: 0,
            pending_error: None,
            recv_failed: false,
            tx_pipeline: None,
            tx_pipeline_tried: false,
            bulk_tx_bytes: 0,
            is_2022: false,
        }
    }

    /// 2022 constructor: the response prologue is deferred to the read
    /// path (see [`PrologueFuture`]).
    pub fn new_2022(
        inner: T,
        send_cipher: AeadCipher,
        send_nonce: Vec<u8>,
        prologue: Ss2022Prologue,
    ) -> Self {
        let (read_half, write_half, pressure) = inner.into_parts();
        let recv_prologue: PrologueFuture<T::Read> = Box::pin(prologue.run(read_half));
        Self {
            write_half,
            pressure,
            peer_authenticated: false,
            read_half: None,
            send_cipher,
            send_nonce,
            send_buf: Vec::new(),
            send_off: 0,
            recv_cipher: None,
            recv_nonce: vec![0u8; 12],
            recv_prologue: Some(recv_prologue),
            recv_pending_len: None,
            recv_buf: Vec::new(),
            plain_start: 0,
            plain_end: 0,
            carry: 0,
            pending_error: None,
            recv_failed: false,
            tx_pipeline: None,
            tx_pipeline_tried: false,
            bulk_tx_bytes: 0,
            is_2022: true,
        }
    }

    /// Legacy constructor: only the request side (salt + header chunk) is
    /// written in `dial`; the response salt is read from the read path.
    pub fn new_legacy(
        inner: T,
        send_cipher: AeadCipher,
        send_nonce: Vec<u8>,
        prologue: LegacyPrologue,
    ) -> Self {
        let (read_half, write_half, pressure) = inner.into_parts();
        let recv_prologue: PrologueFuture<T::Read> = Box::pin(prologue.run(read_half));
        Self {
            write_half,
            pressure,
            peer_authenticated: false,
            read_half: None,
            send_cipher,
            send_nonce,
            send_buf: Vec::new(),
            send_off: 0,
            recv_cipher: None,
            recv_nonce: vec![0u8; 12],
            recv_prologue: Some(recv_prologue),
            recv_pending_len: None,
            recv_buf: Vec::new(),
            plain_start: 0,
            plain_end: 0,
            carry: 0,
            pending_error: None,
            recv_failed: false,
            tx_pipeline: None,
            tx_pipeline_tried: false,
            bulk_tx_bytes: 0,
            is_2022: false,
        }
    }

    fn tag_len(&self) -> usize {
        16
    }

    fn ensure_recv_buf(&mut self, min_len: usize) {
        const RECV_BUF_INIT: usize = 8 * 1024;
        let target = min_len.max(RECV_BUF_INIT);
        if self.recv_buf.len() < target {
            let grow = target.next_power_of_two().min(RECV_BUF_CAP).max(min_len);
            if self.recv_buf.is_empty() {
                self.recv_buf = vec![0; grow];
            } else {
                self.recv_buf.resize(grow, 0);
            }
        }
    }

    /// Preload decrypted plaintext (the prologue's first response chunk) so
    /// the first `poll_read` serves it before reading from the carrier.
    pub(crate) fn prefill_plaintext(&mut self, data: &[u8]) {
        if !data.is_empty() {
            self.ensure_recv_buf(data.len());
            self.recv_buf[..data.len()].copy_from_slice(data);
        }
        self.plain_start = 0;
        self.plain_end = data.len();
    }

    fn observe_pressure(&mut self) {
        if let Some(socket) = T::socket(&self.write_half) {
            self.pressure.observe(socket);
        }
    }
}

impl<T: SsTransport> std::fmt::Debug for SsStream<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SsStream")
            .field("send_pending", &(self.send_buf.len() - self.send_off))
            .field("plain_pending", &(self.plain_end - self.plain_start))
            .field("carry", &self.carry)
            .finish_non_exhaustive()
    }
}

impl<T: SsTransport> AsyncRead for SsStream<T> {
    #[inline]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        {
            let this = self.as_mut().get_mut();
            if let Some(err) = this.pending_error.take() {
                return Poll::Ready(Err(err));
            }
            if this.recv_failed {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "ss stream read failed",
                )));
            }
        }

        // The response prologue supplies the cipher before payload decryption.
        if self.recv_prologue.is_some() {
            let this = self.as_mut().get_mut();
            let fut = this.recv_prologue.as_mut().expect("checked above");
            match fut.as_mut().poll(cx) {
                Poll::Ready(Ok((read_half, cipher, nonce, first_payload))) => {
                    this.read_half = Some(read_half);
                    this.recv_cipher = Some(cipher);
                    this.recv_nonce = nonce;
                    this.recv_prologue = None;
                    this.prefill_plaintext(&first_payload);
                    if !first_payload.is_empty() {
                        this.peer_authenticated = true;
                        this.observe_pressure();
                    }
                }
                Poll::Ready(Err(e)) => {
                    this.recv_failed = true;
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => return Poll::Pending,
            }
        }

        if self.plain_start == self.plain_end && self.carry < out.remaining() {
            // Fast path (steady state): prepend any carried tail and read
            // batches straight into the caller's buffer, decrypting in place
            // without a full staging-buffer copy.
            let this = self.as_mut().get_mut();
            let tag_len = this.tag_len();
            let min_full_chunk = if this.is_2022 {
                CHUNK_MAX_LEN_2022 + 2 + 2 * tag_len
            } else {
                CHUNK_MAX_LEN + 2 + 2 * tag_len
            };
            let mut initialized = out.initialized().len() - out.filled().len();
            // SAFETY: we only pass uninitialized tail slices to `ReadBuf::uninit`
            // (which never de-initializes bytes) and track exact initialized
            // extents via `initialized`, `total_plain`, and `rest`.
            let dst = unsafe { out.unfilled_mut() };
            let dst_len = dst.len();
            let mut total_plain = 0usize;
            let mut rest = this.carry;
            if rest > 0 {
                // SAFETY: `this.recv_buf[..rest]` is initialized and does not
                // overlap `dst`; the guard above guarantees `rest < dst.len()`.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        this.recv_buf.as_ptr().cast::<std::mem::MaybeUninit<u8>>(),
                        dst.as_mut_ptr(),
                        rest,
                    );
                }
                initialized = initialized.max(rest);
            }
            let mut carry_dirty = false;
            loop {
                let n = {
                    let read_half = this.read_half.as_mut().expect("prologue completed");
                    let offset = total_plain + rest;
                    let mut read_buf = ReadBuf::uninit(&mut dst[offset..]);
                    if initialized > offset {
                        // SAFETY: `dst[offset..initialized]` was initialized by
                        // the carry copy or an earlier `poll_read` on `dst`.
                        unsafe { read_buf.assume_init(initialized - offset) };
                    }
                    let poll = Pin::new(read_half).poll_read(cx, &mut read_buf);
                    let new_init = offset + read_buf.initialized().len();
                    if new_init > initialized {
                        initialized = new_init;
                    }
                    match poll {
                        Poll::Ready(Ok(())) => read_buf.filled().len(),
                        Poll::Ready(Err(e)) => {
                            this.recv_failed = true;
                            if total_plain > 0 {
                                this.pending_error = Some(e);
                                break;
                            }
                            if initialized > 0 {
                                // SAFETY: `dst[..initialized]` was initialized above.
                                unsafe { out.assume_init(initialized) };
                            }
                            return Poll::Ready(Err(e));
                        }
                        Poll::Pending => {
                            if total_plain > 0 {
                                break;
                            }
                            if carry_dirty {
                                if rest > 0 {
                                    this.ensure_recv_buf(rest);
                                    // SAFETY: `dst[..rest]` holds initialized carry bytes.
                                    let tail = unsafe {
                                        std::slice::from_raw_parts(dst.as_ptr().cast::<u8>(), rest)
                                    };
                                    this.recv_buf[..rest].copy_from_slice(tail);
                                }
                                this.carry = rest;
                            }
                            if initialized > 0 {
                                // SAFETY: `dst[..initialized]` was initialized above.
                                unsafe { out.assume_init(initialized) };
                            }
                            return Poll::Pending;
                        }
                    }
                };
                if n == 0 {
                    if rest > 0 || this.recv_pending_len.is_some() {
                        this.recv_failed = true;
                        let err = io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "ss stream closed mid-chunk",
                        );
                        if total_plain > 0 {
                            this.pending_error = Some(err);
                            break;
                        }
                        if initialized > 0 {
                            // SAFETY: `dst[..initialized]` was initialized above.
                            unsafe { out.assume_init(initialized) };
                        }
                        return Poll::Ready(Err(err));
                    }
                    break;
                }
                let total = rest + n;
                // SAFETY: `dst[total_plain..total_plain + rest]` was initialized by
                // carry or the previous decrypt step, and
                // `dst[total_plain + rest..total_plain + total]` was just filled.
                let chunk_slice = unsafe {
                    std::slice::from_raw_parts_mut(
                        dst.as_mut_ptr().add(total_plain).cast::<u8>(),
                        total,
                    )
                };
                let (out_len, next_rest) = match decrypt_chunks_in_place(
                    this.recv_cipher.as_ref().expect("prologue completed"),
                    &mut this.recv_nonce,
                    &mut this.recv_pending_len,
                    chunk_slice,
                    total,
                    tag_len,
                ) {
                    Ok(pair) => pair,
                    Err(e) => {
                        this.recv_failed = true;
                        let err = io::Error::new(
                            io::ErrorKind::InvalidData,
                            honk_transport::error::NodeFailure(e),
                        );
                        if total_plain > 0 {
                            this.pending_error = Some(err);
                            rest = 0;
                            break;
                        }
                        if initialized > 0 {
                            // SAFETY: `dst[..initialized]` was initialized above.
                            unsafe { out.assume_init(initialized) };
                        }
                        return Poll::Ready(Err(err));
                    }
                };
                carry_dirty = true;
                total_plain += out_len;
                rest = next_rest;
                let room = dst_len - (total_plain + rest);
                if out_len == 0 {
                    // Keep reading straight into `dst` when a large SS-2022
                    // chunk spans multiple socket reads and fits in `dst`.
                    let need_wire = match this.recv_pending_len {
                        Some(pending) => pending as usize + 2 + 2 * tag_len,
                        None => min_full_chunk,
                    };
                    if room == 0 || dst_len - total_plain < need_wire {
                        break;
                    }
                    continue;
                }
                if out_len < BULK_COALESCE_MIN || room < min_full_chunk {
                    break;
                }
            }
            if rest > 0 {
                this.ensure_recv_buf(rest);
                // SAFETY: `dst[total_plain..total_plain + rest]` holds initialized carry bytes.
                let tail = unsafe {
                    std::slice::from_raw_parts(dst.as_ptr().add(total_plain).cast::<u8>(), rest)
                };
                this.recv_buf[..rest].copy_from_slice(tail);
            }
            this.carry = rest;
            if initialized > 0 {
                // SAFETY: `dst[..initialized]` was initialized above; propagate
                // the watermark to `out` (always >= `total_plain`).
                unsafe { out.assume_init(initialized) };
            }
            if total_plain > 0 {
                this.peer_authenticated = true;
                this.observe_pressure();
                out.advance(total_plain);
                return Poll::Ready(Ok(()));
            }
            if let Some(err) = this.pending_error.take() {
                return Poll::Ready(Err(err));
            }
            if rest == 0 {
                return Poll::Ready(Ok(()));
            }
            // The caller's buffer was too small for even one chunk
            // (everything landed in carry): fall through to the staging
            // path — advancing 0 bytes here would look like EOF.
        }

        if self.plain_start == self.plain_end {
            // No buffered plaintext: pull and decrypt the next batch.
            // Cap each staging read to the caller's remaining buffer (plus one
            // full chunk's framing) and break once at least one full chunk is
            // guaranteed so multi-stream downloads yield promptly across workers.
            let this = self.as_mut().get_mut();
            let tag_len = this.tag_len();
            let min_full_chunk = if this.is_2022 {
                CHUNK_MAX_LEN_2022 + 2 + 2 * tag_len
            } else {
                CHUNK_MAX_LEN + 2 + 2 * tag_len
            };
            // Max single legacy SS AEAD chunk is 0x3FFF + 34 = 16,417 B; keeping
            // the staging floor at 20 KiB guarantees a legacy chunk completes
            // without extra reallocs, while SS-2022 chunks (up to 0xFFFF + 34 =
            // 65,569 B) expand target_chunk dynamically once pending_len is known.
            const RECV_BUF_STAGE_MIN: usize = 20 * 1024;
            loop {
                let target_chunk = match this.recv_pending_len {
                    Some(pending) => (pending as usize + 2 + 2 * tag_len).max(min_full_chunk),
                    None => min_full_chunk,
                };
                let stage_floor = RECV_BUF_STAGE_MIN.max(target_chunk);
                let stage_need = if out.remaining() >= 32 * 1024 {
                    (out.remaining() + target_chunk).min(RECV_BUF_CAP)
                } else {
                    (this.carry + out.remaining() + 512).max(stage_floor)
                };
                this.ensure_recv_buf(stage_need);
                let mut filled = 0usize;
                let mut eof = false;
                let mut got_pending = false;
                let batch_cap = this.recv_buf.len().min(
                    (out.remaining() + target_chunk).clamp(stage_floor, RECV_BATCH_READ_LIMIT),
                );
                loop {
                    let end = this.carry + filled;
                    if end >= batch_cap {
                        break; // batch full
                    }
                    let read_half = this.read_half.as_mut().expect("prologue completed");
                    let mut read_buf = ReadBuf::new(&mut this.recv_buf[end..batch_cap]);
                    match Pin::new(read_half).poll_read(cx, &mut read_buf) {
                        Poll::Ready(Ok(())) => {
                            let n = read_buf.filled().len();
                            if n == 0 {
                                eof = true;
                                break;
                            }
                            filled += n;
                            if this.carry + filled >= target_chunk {
                                break;
                            }
                        }
                        Poll::Ready(Err(e)) => {
                            this.recv_failed = true;
                            return Poll::Ready(Err(e));
                        }
                        Poll::Pending => {
                            if filled == 0 {
                                return Poll::Pending;
                            }
                            got_pending = true;
                            break;
                        }
                    }
                }
                if filled == 0 && eof {
                    // EOF: a truncated tail (incomplete chunk or a decrypted
                    // length without its payload) is a stream error, not a
                    // clean close.
                    if this.carry > 0 || this.recv_pending_len.is_some() {
                        this.recv_failed = true;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "ss stream closed mid-chunk",
                        )));
                    }
                    return Poll::Ready(Ok(()));
                }
                let total = this.carry + filled;
                let (out_len, rest) = decrypt_chunks_in_place(
                    this.recv_cipher.as_ref().expect("prologue completed"),
                    &mut this.recv_nonce,
                    &mut this.recv_pending_len,
                    &mut this.recv_buf,
                    total,
                    tag_len,
                )
                .map_err(|e| {
                    this.recv_failed = true;
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        honk_transport::error::NodeFailure(e),
                    )
                })?;
                if out_len > 0 {
                    this.peer_authenticated = true;
                    this.observe_pressure();
                }
                this.plain_start = 0;
                this.plain_end = out_len;
                this.carry = rest;
                if out_len > 0 {
                    break;
                }
                if eof {
                    if this.carry > 0 || this.recv_pending_len.is_some() {
                        this.recv_failed = true;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "ss stream closed mid-chunk",
                        )));
                    }
                    return Poll::Ready(Ok(()));
                }
                if got_pending {
                    // Only an incomplete chunk so far: the socket poll above
                    // returned Poll::Pending and registered the waker.
                    return Poll::Pending;
                }
                // Otherwise the inner loop stopped early (e.g. a >16 KiB
                // SS-2022 chunk whose pending_len is now known) without
                // registering a waker — keep reading in the outer loop.
            }
        }
        let avail = self.plain_end - self.plain_start;
        let n = avail.min(out.remaining());
        out.put_slice(&self.recv_buf[self.plain_start..self.plain_start + n]);
        self.plain_start += n;
        if self.plain_start == self.plain_end {
            // Plaintext drained: prepend the carry for the next batch.
            let rest = self.carry;
            let plain_end = self.plain_end;
            if rest > 0 {
                self.recv_buf.copy_within(plain_end..plain_end + rest, 0);
            }
            self.plain_start = 0;
            self.plain_end = 0;
        }
        Poll::Ready(Ok(()))
    }
}

impl<T: SsTransport> AsyncWrite for SsStream<T> {
    #[inline]
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if buf.len() >= PIPELINE_MIN_WRITE {
            this.bulk_tx_bytes = this.bulk_tx_bytes.saturating_add(buf.len() as u64);
            if this.tx_pipeline.is_none()
                && !this.tx_pipeline_tried
                && this.bulk_tx_bytes >= PIPELINE_BULK_THRESHOLD
                && this.send_off == this.send_buf.len()
            {
                this.tx_pipeline_tried = true;
                if let Some(tcp) = T::socket(&this.write_half) {
                    this.tx_pipeline = TxPipeline::try_spawn_from_tcp(tcp);
                }
            }
        }
        let max_chunk_len = if this.is_2022 {
            CHUNK_MAX_LEN_2022
        } else {
            CHUNK_MAX_LEN
        };
        if let Some(pipe) = &this.tx_pipeline {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let mut dst = std::task::ready!(pipe.poll_acquire(cx, TX_PIPELINE_MAX_PLAIN + 1024))?;
            let accepted = buf.len().min(TX_PIPELINE_MAX_PLAIN);
            seal_chunks_append_with_limit(
                &this.send_cipher,
                &mut this.send_nonce,
                &buf[..accepted],
                max_chunk_len,
                &mut dst,
            )
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            pipe.push(dst);
            return Poll::Ready(Ok(accepted));
        }
        // Flush pending ciphertext first; if the carrier blocks before draining
        // completely, compact any sent prefix and continue pipelining up to SEND_BUF_CAP.
        let flush_pending = match this.poll_flush_ciphertext(cx) {
            Poll::Ready(Ok(())) => false,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => {
                if this.send_off > 0 {
                    let remaining = this.send_buf.len() - this.send_off;
                    this.send_buf.copy_within(this.send_off.., 0);
                    this.send_buf.truncate(remaining);
                    this.send_off = 0;
                }
                true
            }
        };
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let room = SEND_BUF_CAP.saturating_sub(this.send_buf.len());
        let chunk_overhead = 2 + 2 * this.tag_len();
        let max_chunks = (room / max_chunk_len).saturating_add(1);
        let max_plain = room.saturating_sub(max_chunks * chunk_overhead);
        if max_plain < 1024 && flush_pending {
            return Poll::Pending;
        }
        let accepted = buf.len().min(max_plain);
        if accepted == 0 {
            return Poll::Pending;
        }
        seal_chunks_append_with_limit(
            &this.send_cipher,
            &mut this.send_nonce,
            &buf[..accepted],
            max_chunk_len,
            &mut this.send_buf,
        )
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        if !flush_pending {
            // Best-effort immediate flush; unwritten ciphertext stays buffered.
            let _ = this.poll_flush_ciphertext(cx);
        }
        Poll::Ready(Ok(accepted))
    }

    #[inline]
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let Some(first) = bufs.iter().find(|b| !b.is_empty()) else {
            return Poll::Ready(Ok(0));
        };
        if bufs.len() == 1 {
            return self.poll_write(cx, first);
        }
        let this = self.as_mut().get_mut();
        let max_chunk_len = if this.is_2022 {
            CHUNK_MAX_LEN_2022
        } else {
            CHUNK_MAX_LEN
        };
        if let Some(pipe) = &this.tx_pipeline {
            let mut dst = std::task::ready!(pipe.poll_acquire(cx, TX_PIPELINE_MAX_PLAIN + 1024))?;
            let mut accepted = 0usize;
            for slice in bufs {
                let rem = TX_PIPELINE_MAX_PLAIN.saturating_sub(accepted);
                if rem == 0 {
                    break;
                }
                let take = slice.len().min(rem);
                if take == 0 {
                    continue;
                }
                seal_chunks_append_with_limit(
                    &this.send_cipher,
                    &mut this.send_nonce,
                    &slice[..take],
                    max_chunk_len,
                    &mut dst,
                )
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                accepted += take;
            }
            pipe.push(dst);
            return Poll::Ready(Ok(accepted));
        }
        let flush_pending = match this.poll_flush_ciphertext(cx) {
            Poll::Ready(Ok(())) => false,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => {
                if this.send_off > 0 {
                    let remaining = this.send_buf.len() - this.send_off;
                    this.send_buf.copy_within(this.send_off.., 0);
                    this.send_buf.truncate(remaining);
                    this.send_off = 0;
                }
                true
            }
        };
        let room = SEND_BUF_CAP.saturating_sub(this.send_buf.len());
        let chunk_overhead = 2 + 2 * this.tag_len();
        let max_chunks = (room / max_chunk_len).saturating_add(bufs.len().max(1));
        let max_plain = room.saturating_sub(max_chunks * chunk_overhead);
        if max_plain < 1024 && flush_pending {
            return Poll::Pending;
        }
        let mut accepted = 0usize;
        for slice in bufs {
            let rem = max_plain.saturating_sub(accepted);
            if rem == 0 {
                break;
            }
            let take = slice.len().min(rem);
            if take == 0 {
                continue;
            }
            seal_chunks_append_with_limit(
                &this.send_cipher,
                &mut this.send_nonce,
                &slice[..take],
                max_chunk_len,
                &mut this.send_buf,
            )
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            accepted += take;
        }
        if accepted == 0 {
            return Poll::Pending;
        }
        if !flush_pending {
            let _ = this.poll_flush_ciphertext(cx);
        }
        Poll::Ready(Ok(accepted))
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        true
    }

    #[inline]
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if let Some(pipe) = &this.tx_pipeline {
            return pipe.poll_flush(cx);
        }
        match this.poll_flush_ciphertext(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.write_half).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if let Some(pipe) = &this.tx_pipeline {
            return pipe.poll_shutdown(cx);
        }
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.write_half).poll_shutdown(cx),
            other => other,
        }
    }
}

impl<T: SsTransport> SsStream<T> {
    /// Drive the sealed buffer toward the carrier. `Ok(())` means fully
    /// drained (buffer reset).
    #[inline]
    fn poll_flush_ciphertext(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.send_off < self.send_buf.len() {
            let n = match Pin::new(&mut self.write_half)
                .poll_write(cx, &self.send_buf[self.send_off..])
            {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ss stream write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            };
            self.send_off += n;
            if self.peer_authenticated {
                self.observe_pressure();
            }
        }
        self.send_buf.clear();
        self.send_off = 0;
        Poll::Ready(Ok(()))
    }
}

/// Legacy response prologue: read the server's salt (may be delayed until
/// the first target payload — hence read from the read path, not `dial`).
pub struct LegacyPrologue {
    pub conf: CipherConf,
    pub master_key: Vec<u8>,
    pub method: String,
}

impl LegacyPrologue {
    async fn run<R: AsyncRead + Unpin>(
        self,
        mut read_half: R,
    ) -> io::Result<(R, AeadCipher, Vec<u8>, Vec<u8>)> {
        let mut recv_salt = vec![0u8; self.conf.salt_len];
        read_half.read_exact(&mut recv_salt).await?;
        let mut recv_subkey = vec![0u8; self.conf.key_len];
        hkdf_sha1_derive(&self.master_key, &recv_salt, &mut recv_subkey);
        let recv_cipher = AeadCipher::new(&self.method, &recv_subkey)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        let recv_nonce = vec![0u8; self.conf.nonce_len];
        Ok((read_half, recv_cipher, recv_nonce, Vec::new()))
    }
}

/// 2022 response prologue: everything needed to read and validate the
/// server's fixed response header once the request is out.
pub struct Ss2022Prologue {
    pub method: super::aead2022::Ss2022Method,
    pub request_salt: Vec<u8>,
}

impl Ss2022Prologue {
    async fn run<R: AsyncRead + Unpin>(
        self,
        mut read_half: R,
    ) -> io::Result<(R, AeadCipher, Vec<u8>, Vec<u8>)> {
        use super::aead2022::{NONCE_LEN, TAG_LEN, unix_timestamp};
        use super::increment_nonce;
        use anyhow::anyhow;
        let method = &self.method;

        let mut recv_salt = vec![0u8; method.key_len];
        read_half.read_exact(&mut recv_salt).await?;
        let recv_subkey = method.session_subkey(&recv_salt);
        let recv_cipher = method
            .aead(&recv_subkey)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        let mut recv_nonce = vec![0u8; NONCE_LEN];

        let fixed_len = 1 + 8 + method.key_len + 2;
        let mut fixed_buf = vec![0u8; fixed_len + TAG_LEN];
        read_half.read_exact(&mut fixed_buf).await?;
        let fixed = recv_cipher.open(&recv_nonce, &fixed_buf).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                honk_transport::error::NodeFailure(anyhow!(e)),
            )
        })?;
        increment_nonce(&mut recv_nonce);
        if fixed[0] != super::aead2022::HEADER_TYPE_SERVER {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                honk_transport::error::NodeFailure(anyhow!(
                    "bad response header type {}",
                    fixed[0]
                )),
            ));
        }
        let ts = u64::from_be_bytes(fixed[1..9].try_into().expect("8-byte timestamp"));
        if unix_timestamp().abs_diff(ts) > 30 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                honk_transport::error::NodeFailure(anyhow!("bad response timestamp")),
            ));
        }
        if fixed[9..9 + method.key_len] != self.request_salt[..] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                honk_transport::error::NodeFailure(anyhow!("response request-salt mismatch")),
            ));
        }
        let first_len = u16::from_be_bytes([fixed[fixed_len - 2], fixed[fixed_len - 1]]) as usize;

        let mut first = vec![0u8; first_len + TAG_LEN];
        read_half.read_exact(&mut first).await?;
        let first_payload = recv_cipher.open(&recv_nonce, &first).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                honk_transport::error::NodeFailure(anyhow!(e)),
            )
        })?;
        increment_nonce(&mut recv_nonce);

        Ok((read_half, recv_cipher, recv_nonce, first_payload))
    }
}

#[cfg(test)]
pub(crate) async fn write_all_sealed<W: AsyncWrite + Unpin + ?Sized>(
    inner: &mut W,
    cipher: &AeadCipher,
    nonce: &mut [u8],
    payload: &[u8],
) -> anyhow::Result<()> {
    let mut out = Vec::with_capacity(payload.len() + 4096);
    seal_chunks_into(cipher, nonce, payload, &mut out)?;
    inner.write_all(&out).await?;
    Ok(())
}

#[cfg(test)]
mod tests;
