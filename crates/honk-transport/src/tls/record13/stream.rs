//! Pure-Rust TLS 1.3 record stream core: AEAD seal/open, rekeying, and
//! post-handshake message handling.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use boring::aead::AeadCtx;
use tokio::io::{AsyncWrite, ReadBuf};

use crate::tx_pipeline::TxPipeline;

use super::bridge::TicketSink;
use super::keylog::{SecretBuf, Tls13Cipher};
use super::{
    CONTENT_ALERT, CONTENT_APPLICATION_DATA, CONTENT_CHANGE_CIPHER_SPEC, CONTENT_HANDSHAKE,
    HANDSHAKE_KEY_UPDATE, HANDSHAKE_NEW_SESSION_TICKET, RECV_BUF_BULK, RECV_BUF_INIT, SEND_BUF_CAP,
    TLS_AEAD_TAG_LEN, TLS_MAX_CIPHERTEXT_LEN, TLS_RECORD_HDR_LEN, TLS_RECORD_MAX_PLAIN,
};

/// Pure-Rust TLS 1.3 record stream over an arbitrary `AsyncRead + AsyncWrite`,
/// using BoringSSL `EVP_AEAD` directly with zero BIO callbacks or `Waker::clone`.
pub struct Tls13RecordStream<S> {
    pub(super) inner: S,
    cipher: Tls13Cipher,
    tx_secret: SecretBuf,
    pub(super) tx_aead: AeadCtx,
    pub(super) tx_iv: [u8; 12],
    pub(super) tx_seq: u64,
    rx_secret: SecretBuf,
    rx_aead: AeadCtx,
    rx_iv: [u8; 12],
    rx_seq: u64,
    pub(super) send_buf: Vec<u8>,
    pub(super) send_off: usize,
    pub(super) recv_buf: Vec<u8>,
    pub(super) rx_off: usize,
    pub(super) rx_len: usize,
    pub(super) plain_off: usize,
    pub(super) plain_end: usize,
    pub(super) eof: bool,
    pub(super) close_notify_queued: bool,
    one_record_per_read: bool,
    pub(super) direct_rx: bool,
    pub(super) direct_tx: bool,
    pub(super) tx_pipeline: Option<TxPipeline>,
    pub(super) tx_pipeline_tried: bool,
    pub(super) bulk_tx_bytes: u64,
    pub(super) tickets: Option<TicketSink<S>>,
}

impl<S> std::fmt::Debug for Tls13RecordStream<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tls13RecordStream")
            .field("cipher", &self.cipher)
            .field("tx_seq", &self.tx_seq)
            .field("rx_seq", &self.rx_seq)
            .finish_non_exhaustive()
    }
}

impl<S> Tls13RecordStream<S> {
    pub(super) fn new(
        inner: S,
        cipher: Tls13Cipher,
        tx_secret: SecretBuf,
        rx_secret: SecretBuf,
    ) -> io::Result<Self> {
        let (tx_aead, tx_iv) = cipher.derive_traffic_keys(&tx_secret)?;
        let (rx_aead, rx_iv) = cipher.derive_traffic_keys(&rx_secret)?;
        Ok(Self {
            inner,
            cipher,
            tx_secret,
            tx_aead,
            tx_iv,
            tx_seq: 0,
            rx_secret,
            rx_aead,
            rx_iv,
            rx_seq: 0,
            send_buf: Vec::new(),
            send_off: 0,
            recv_buf: Vec::new(),
            rx_off: 0,
            rx_len: 0,
            plain_off: 0,
            plain_end: 0,
            eof: false,
            close_notify_queued: false,
            one_record_per_read: false,
            direct_rx: false,
            direct_tx: false,
            tx_pipeline: None,
            tx_pipeline_tried: false,
            bulk_tx_bytes: 0,
            tickets: None,
        })
    }

    pub(super) fn prefill_rx(&mut self, data: Vec<u8>) {
        if !data.is_empty() {
            self.rx_len = data.len();
            self.rx_off = 0;
            self.recv_buf = data;
        }
    }

    #[cfg(any(unix, test))]
    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    pub fn can_direct_inner(&self) -> bool {
        self.tx_pipeline.is_none() && !self.close_notify_queued && !self.eof
    }

    pub fn set_one_record_per_read(&mut self, enabled: bool) {
        self.one_record_per_read = enabled;
    }

    pub fn enable_direct_rx(&mut self) {
        self.direct_rx = true;
        self.one_record_per_read = false;
    }

    pub fn enable_direct_tx(&mut self) -> bool {
        if self.tx_pipeline.is_some()
            || self.send_off < self.send_buf.len()
            || self.close_notify_queued
            || self.eof
        {
            return false;
        }
        self.direct_tx = true;
        self.send_buf = Vec::new();
        self.send_off = 0;
        true
    }

    /// Fail-closed unwrap of the inner transport and any unread post-Direct bytes.
    pub fn try_into_direct_inner(self: Box<Self>) -> Result<(S, Vec<u8>), Box<Self>> {
        if !self.direct_rx
            || !self.direct_tx
            || self.tx_pipeline.is_some()
            || self.send_off < self.send_buf.len()
            || self.close_notify_queued
            || self.eof
        {
            return Err(self);
        }
        let mut prefix = Vec::with_capacity(
            self.plain_end.saturating_sub(self.plain_off) + self.rx_len.saturating_sub(self.rx_off),
        );
        if self.plain_off < self.plain_end {
            prefix.extend_from_slice(&self.recv_buf[self.plain_off..self.plain_end]);
        }
        if self.rx_off < self.rx_len {
            prefix.extend_from_slice(&self.recv_buf[self.rx_off..self.rx_len]);
        }
        Ok((self.inner, prefix))
    }

    #[inline]
    fn make_nonce(iv: &[u8; 12], seq: u64) -> [u8; 12] {
        let mut nonce = *iv;
        let seq_bytes = seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_bytes[i];
        }
        nonce
    }

    pub(super) fn rekey_tx(&mut self) -> io::Result<()> {
        let next = self.cipher.next_traffic_secret(&self.tx_secret)?;
        let (aead, iv) = self.cipher.derive_traffic_keys(&next)?;
        self.tx_secret = next;
        self.tx_aead = aead;
        self.tx_iv = iv;
        self.tx_seq = 0;
        Ok(())
    }

    fn rekey_rx(&mut self) -> io::Result<()> {
        let next = self.cipher.next_traffic_secret(&self.rx_secret)?;
        let (aead, iv) = self.cipher.derive_traffic_keys(&next)?;
        self.rx_secret = next;
        self.rx_aead = aead;
        self.rx_iv = iv;
        self.rx_seq = 0;
        Ok(())
    }

    /// Seal one TLS 1.3 record (`<= TLS_RECORD_MAX_PLAIN`) directly into `dst`
    /// using BoringSSL `EVP_AEAD_CTX_seal_scatter` without copying `payload`
    /// or zero-filling the tail.
    pub(super) fn seal_record_into_buf(
        tx_aead: &AeadCtx,
        tx_iv: &[u8; 12],
        tx_seq: &mut u64,
        content_type: u8,
        payload: &[u8],
        dst: &mut Vec<u8>,
    ) -> io::Result<()> {
        use foreign_types::ForeignTypeRef as _;

        debug_assert!(payload.len() <= TLS_RECORD_MAX_PLAIN);
        let cipher_len = payload.len() + 1 + TLS_AEAD_TAG_LEN;
        let hdr = [
            CONTENT_APPLICATION_DATA,
            0x03,
            0x03,
            (cipher_len >> 8) as u8,
            cipher_len as u8,
        ];
        let nonce = Self::make_nonce(tx_iv, *tx_seq);
        *tx_seq += 1;

        let needed = TLS_RECORD_HDR_LEN + cipher_len;
        if dst.capacity() - dst.len() < needed {
            let target = (dst.len() + needed).max(if payload.len() > 4096 {
                SEND_BUF_CAP
            } else {
                needed.max(512)
            });
            dst.reserve(target - dst.len());
        }
        let start = dst.len();
        dst.extend_from_slice(&hdr);
        let cipher_start = dst.len();
        let out_ptr = dst.spare_capacity_mut().as_mut_ptr().cast::<u8>();
        let max_out_tag_len = 1 + TLS_AEAD_TAG_LEN;
        let mut out_tag_len = max_out_tag_len;
        let content_byte = [content_type];
        // SAFETY: `dst` has at least `cipher_len == payload.len() + max_out_tag_len`
        // spare writable bytes; `payload`, `content_byte`, `nonce`, and `hdr` do
        // not alias `dst`; `set_len` commits only after BoringSSL succeeds.
        let ok = unsafe {
            let out_tag_ptr = out_ptr.add(payload.len());
            boring_sys::EVP_AEAD_CTX_seal_scatter(
                tx_aead.as_ptr(),
                out_ptr,
                out_tag_ptr,
                &mut out_tag_len,
                max_out_tag_len,
                nonce.as_ptr(),
                nonce.len(),
                payload.as_ptr(),
                payload.len(),
                content_byte.as_ptr(),
                content_byte.len(),
                hdr.as_ptr(),
                hdr.len(),
            )
        };
        if ok != 1 || out_tag_len != max_out_tag_len {
            dst.truncate(start);
            return Err(io::Error::other("TLS 1.3 record seal failed"));
        }
        unsafe { dst.set_len(cipher_start + payload.len() + out_tag_len) };
        Ok(())
    }

    /// Seal one TLS 1.3 record (`<= TLS_RECORD_MAX_PLAIN`) directly into `send_buf`.
    pub(super) fn seal_record_into(&mut self, content_type: u8, payload: &[u8]) -> io::Result<()> {
        Self::seal_record_into_buf(
            &self.tx_aead,
            &self.tx_iv,
            &mut self.tx_seq,
            content_type,
            payload,
            &mut self.send_buf,
        )
    }

    pub(super) fn queue_key_update_and_rekey_tx(&mut self) -> io::Result<()> {
        // RFC 8446 §4.6.3: KeyUpdate { update_not_requested(0) }
        if self.tx_pipeline.is_some() {
            let mut ctrl = Vec::with_capacity(64);
            Self::seal_record_into_buf(
                &self.tx_aead,
                &self.tx_iv,
                &mut self.tx_seq,
                CONTENT_HANDSHAKE,
                &[HANDSHAKE_KEY_UPDATE, 0, 0, 1, 0],
                &mut ctrl,
            )?;
            if let Some(pipe) = &self.tx_pipeline {
                pipe.push_control(ctrl)?;
            }
            return self.rekey_tx();
        }
        self.seal_record_into(CONTENT_HANDSHAKE, &[HANDSHAKE_KEY_UPDATE, 0, 0, 1, 0])?;
        self.rekey_tx()
    }

    #[inline]
    pub(super) fn compact_send_buf(&mut self) {
        if self.send_off > 0 {
            let rem = self.send_buf.len() - self.send_off;
            if rem == 0 {
                self.send_buf.clear();
            } else {
                self.send_buf.copy_within(self.send_off.., 0);
                self.send_buf.truncate(rem);
            }
            self.send_off = 0;
        }
    }

    pub(super) fn poll_flush_send(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while self.send_off < self.send_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.send_buf[self.send_off..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS 1.3 underlying write returned 0",
                    )));
                }
                Poll::Ready(Ok(n)) => self.send_off += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.send_buf.clear();
        self.send_off = 0;
        Poll::Ready(Ok(()))
    }

    pub(super) fn ensure_recv_space(&mut self, min_free: usize) {
        if self.rx_off == self.rx_len {
            self.rx_off = 0;
            self.rx_len = 0;
        }
        if self.recv_buf.len() - self.rx_len < min_free && self.rx_off > 0 {
            let rem = self.rx_len - self.rx_off;
            self.recv_buf.copy_within(self.rx_off..self.rx_len, 0);
            self.rx_off = 0;
            self.rx_len = rem;
        }
        let needed_total = self.rx_len + min_free;
        if self.recv_buf.len() < needed_total {
            let new_len = if self.recv_buf.is_empty() && needed_total <= RECV_BUF_INIT {
                RECV_BUF_INIT
            } else {
                needed_total.max(RECV_BUF_BULK)
            };
            self.recv_buf.resize(new_len, 0);
        }
    }

    fn handle_post_handshake(&mut self, mut payload: &[u8]) -> io::Result<()> {
        while !payload.is_empty() {
            if payload.len() < 4 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated TLS 1.3 post-handshake message",
                ));
            }
            let msg_type = payload[0];
            let msg_len = ((payload[1] as usize) << 16)
                | ((payload[2] as usize) << 8)
                | (payload[3] as usize);
            if payload.len() < 4 + msg_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "incomplete TLS 1.3 post-handshake message",
                ));
            }
            let (msg, rest) = payload.split_at(4 + msg_len);
            let body = &msg[4..];
            payload = rest;
            match msg_type {
                HANDSHAKE_NEW_SESSION_TICKET => {
                    if let Some(tickets) = self.tickets.as_mut() {
                        tickets.accept(msg);
                    }
                }
                HANDSHAKE_KEY_UPDATE => {
                    if body.len() != 1 || body[0] > 1 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "malformed TLS 1.3 KeyUpdate",
                        ));
                    }
                    self.rekey_rx()?;
                    if body[0] == 1 && !self.direct_tx {
                        self.queue_key_update_and_rekey_tx()?;
                    }
                }
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected TLS 1.3 post-handshake message type {other}"),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Decrypt as many complete records already in `recv_buf` as fit into `out`.
    /// Returns `Ok(true)` if any application data was delivered or EOF reached.
    pub(super) fn drain_records_into(&mut self, out: &mut ReadBuf<'_>) -> io::Result<bool> {
        let start_filled = out.filled().len();
        loop {
            let avail = self.rx_len - self.rx_off;
            if avail < TLS_RECORD_HDR_LEN {
                break;
            }
            let hdr = [
                self.recv_buf[self.rx_off],
                self.recv_buf[self.rx_off + 1],
                self.recv_buf[self.rx_off + 2],
                self.recv_buf[self.rx_off + 3],
                self.recv_buf[self.rx_off + 4],
            ];
            let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            if rec_len > TLS_MAX_CIPHERTEXT_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("TLS 1.3 record length {rec_len} exceeds RFC limit"),
                ));
            }
            let total = TLS_RECORD_HDR_LEN + rec_len;
            if avail < total {
                break;
            }
            let body_start = self.rx_off + TLS_RECORD_HDR_LEN;
            let body_end = self.rx_off + total;
            self.rx_off = body_end;

            match hdr[0] {
                CONTENT_CHANGE_CIPHER_SPEC => {
                    // RFC 8446 §5 middlebox compatibility dummy CCS.
                    continue;
                }
                CONTENT_ALERT => {
                    // Unencrypted fatal/close alert from peer.
                    if rec_len >= 2 && self.recv_buf[body_start + 1] == 0 {
                        self.eof = true;
                        return Ok(true);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "received unencrypted TLS alert",
                    ));
                }
                CONTENT_APPLICATION_DATA => {}
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected TLS 1.3 outer record type {other}"),
                    ));
                }
            }

            if rec_len < 1 + TLS_AEAD_TAG_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS 1.3 record too short for tag",
                ));
            }
            let nonce = Self::make_nonce(&self.rx_iv, self.rx_seq);
            self.rx_seq += 1;

            let ct_end = body_end - TLS_AEAD_TAG_LEN;
            let ct_len = ct_end - body_start;

            // Fast path: decrypt directly into the caller's ReadBuf via
            // EVP_AEAD_CTX_open_gather to avoid an extra plaintext memcpy.
            if out.remaining() >= ct_len {
                use foreign_types::ForeignTypeRef as _;

                // SAFETY: we only write initialized decrypted bytes into the
                // unfilled prefix via BoringSSL and never de-initialize bytes.
                let dst_ptr = unsafe { out.unfilled_mut() }.as_mut_ptr().cast::<u8>();
                // SAFETY: `dst_ptr` points to at least `ct_len` writable bytes
                // inside `out` and does not alias `self.recv_buf`, `nonce`, or `hdr`.
                let ok = unsafe {
                    boring_sys::EVP_AEAD_CTX_open_gather(
                        self.rx_aead.as_ptr(),
                        dst_ptr,
                        nonce.as_ptr(),
                        nonce.len(),
                        self.recv_buf.as_ptr().add(body_start),
                        ct_len,
                        self.recv_buf.as_ptr().add(ct_end),
                        TLS_AEAD_TAG_LEN,
                        hdr.as_ptr(),
                        hdr.len(),
                    )
                };
                if ok != 1 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "TLS 1.3 record decrypt failed",
                    ));
                }
                // SAFETY: `EVP_AEAD_CTX_open_gather` initialized `ct_len` bytes at `dst_ptr`.
                let plain = unsafe { std::slice::from_raw_parts(dst_ptr, ct_len) };

                // RFC 8446 §5.4: strip zero padding, last non-zero byte is inner content type.
                let mut inner_end = ct_len;
                while inner_end > 0 && plain[inner_end - 1] == 0 {
                    inner_end -= 1;
                }
                if inner_end == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "TLS 1.3 record missing inner content type",
                    ));
                }
                let inner_type = plain[inner_end - 1];
                let plain_len = inner_end - 1;

                match inner_type {
                    CONTENT_APPLICATION_DATA => {
                        if plain_len == 0 {
                            continue;
                        }
                        // SAFETY: `ct_len >= plain_len` bytes at the front of
                        // `out.unfilled_mut()` were initialized above.
                        unsafe {
                            out.assume_init(plain_len);
                        }
                        out.advance(plain_len);
                        if self.one_record_per_read || out.remaining() == 0 {
                            return Ok(true);
                        }
                    }
                    CONTENT_HANDSHAKE => {
                        let msg = plain[..plain_len].to_vec();
                        self.handle_post_handshake(&msg)?;
                    }
                    CONTENT_ALERT => {
                        if plain_len >= 2 && plain[1] == 0 {
                            self.eof = true;
                            return Ok(true);
                        }
                        let desc = if plain_len >= 2 { plain[1] } else { 0 };
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionReset,
                            format!("TLS 1.3 peer alert {desc}"),
                        ));
                    }
                    other => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unexpected TLS 1.3 inner content type {other}"),
                        ));
                    }
                }
                continue;
            }

            let mut tag = [0u8; TLS_AEAD_TAG_LEN];
            tag.copy_from_slice(&self.recv_buf[ct_end..body_end]);
            self.rx_aead
                .open_in_place(&nonce, &mut self.recv_buf[body_start..ct_end], &tag, &hdr)
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "TLS 1.3 record decrypt failed")
                })?;

            // RFC 8446 §5.4: strip zero padding, last non-zero byte is inner content type.
            let mut inner_end = ct_end;
            while inner_end > body_start && self.recv_buf[inner_end - 1] == 0 {
                inner_end -= 1;
            }
            if inner_end == body_start {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TLS 1.3 record missing inner content type",
                ));
            }
            let inner_type = self.recv_buf[inner_end - 1];
            let plain_end = inner_end - 1;

            match inner_type {
                CONTENT_APPLICATION_DATA => {
                    let plain_len = plain_end - body_start;
                    if plain_len == 0 {
                        continue;
                    }
                    let take = plain_len.min(out.remaining());
                    out.put_slice(&self.recv_buf[body_start..body_start + take]);
                    if take < plain_len {
                        self.plain_off = body_start + take;
                        self.plain_end = plain_end;
                        return Ok(true);
                    }
                    if self.one_record_per_read || out.remaining() == 0 {
                        return Ok(true);
                    }
                }
                CONTENT_HANDSHAKE => {
                    let msg = self.recv_buf[body_start..plain_end].to_vec();
                    self.handle_post_handshake(&msg)?;
                }
                CONTENT_ALERT => {
                    if plain_end - body_start >= 2 && self.recv_buf[body_start + 1] == 0 {
                        self.eof = true;
                        return Ok(true);
                    }
                    let desc = if plain_end - body_start >= 2 {
                        self.recv_buf[body_start + 1]
                    } else {
                        0
                    };
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        format!("TLS 1.3 peer alert {desc}"),
                    ));
                }
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected TLS 1.3 inner content type {other}"),
                    ));
                }
            }
        }
        Ok(out.filled().len() > start_filled)
    }
}
