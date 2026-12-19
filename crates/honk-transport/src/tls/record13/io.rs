//! `AsyncRead` and `AsyncWrite` implementations for [`Tls13RecordStream`].

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::tx_pipeline::{PIPELINE_BULK_THRESHOLD, PIPELINE_MIN_WRITE, TxPipeline};

use super::stream::Tls13RecordStream;
use super::{
    CONTENT_ALERT, CONTENT_APPLICATION_DATA, CONTENT_HANDSHAKE, HANDSHAKE_KEY_UPDATE, PipelineTcp,
    SEND_BATCH_PLAIN, SEND_BUF_CAP, TLS_RECORD_HDR_LEN, TLS_RECORD_MAX_PLAIN, TLS_RECORD_OVERHEAD,
    TX_REKEY_RECORD_LIMIT,
};

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Tls13RecordStream<S> {
    #[inline]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.plain_off < this.plain_end {
            let take = (this.plain_end - this.plain_off).min(buf.remaining());
            buf.put_slice(&this.recv_buf[this.plain_off..this.plain_off + take]);
            this.plain_off += take;
            if this.plain_off == this.plain_end {
                this.plain_off = 0;
                this.plain_end = 0;
            }
            return Poll::Ready(Ok(()));
        }
        if this.eof {
            return Poll::Ready(Ok(()));
        }
        if this.direct_rx {
            if this.rx_off < this.rx_len {
                let take = (this.rx_len - this.rx_off).min(buf.remaining());
                buf.put_slice(&this.recv_buf[this.rx_off..this.rx_off + take]);
                this.rx_off += take;
                if this.rx_off == this.rx_len {
                    this.recv_buf = Vec::new();
                    this.rx_off = 0;
                    this.rx_len = 0;
                }
                return Poll::Ready(Ok(()));
            }
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }

        loop {
            let delivered = this.drain_records_into(buf)?;
            if this.send_off < this.send_buf.len() {
                let _ = this.poll_flush_send(cx);
            }
            if delivered {
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            // Determine minimum space needed for the next record so large records
            // never stall on a small initial buffer.
            let avail = this.rx_len - this.rx_off;
            let min_free = if avail >= TLS_RECORD_HDR_LEN {
                let rec_len = u16::from_be_bytes([
                    this.recv_buf[this.rx_off + 3],
                    this.recv_buf[this.rx_off + 4],
                ]) as usize;
                (TLS_RECORD_HDR_LEN + rec_len)
                    .saturating_sub(avail)
                    .max(4096)
            } else {
                4096
            };
            this.ensure_recv_space(min_free);
            let mut rb = ReadBuf::new(&mut this.recv_buf[this.rx_len..]);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.rx_len += n;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncWrite + PipelineTcp + Unpin> AsyncWrite for Tls13RecordStream<S> {
    #[inline]
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if this.direct_tx {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if buf.len() >= PIPELINE_MIN_WRITE {
            this.bulk_tx_bytes = this.bulk_tx_bytes.saturating_add(buf.len() as u64);
            if this.tx_pipeline.is_none()
                && !this.tx_pipeline_tried
                && this.bulk_tx_bytes >= PIPELINE_BULK_THRESHOLD
                && this.send_off == this.send_buf.len()
            {
                this.tx_pipeline_tried = true;
                if let Some(tcp) = this.inner.pipeline_tcp() {
                    this.tx_pipeline = TxPipeline::try_spawn_from_tcp(tcp);
                }
            }
        }

        if this.tx_pipeline.is_some() {
            let mut dst = std::task::ready!(
                this.tx_pipeline
                    .as_ref()
                    .unwrap()
                    .poll_acquire(cx, SEND_BATCH_PLAIN + 512)
            )?;
            let max_plain = SEND_BATCH_PLAIN.min(buf.len());
            let mut written = 0usize;
            while written < max_plain {
                let chunk_len = (max_plain - written).min(TLS_RECORD_MAX_PLAIN);
                if this.tx_seq >= TX_REKEY_RECORD_LIMIT {
                    Self::seal_record_into_buf(
                        &this.tx_aead,
                        &this.tx_iv,
                        &mut this.tx_seq,
                        CONTENT_HANDSHAKE,
                        &[HANDSHAKE_KEY_UPDATE, 0, 0, 1, 0],
                        &mut dst,
                    )?;
                    this.rekey_tx()?;
                }
                Self::seal_record_into_buf(
                    &this.tx_aead,
                    &this.tx_iv,
                    &mut this.tx_seq,
                    CONTENT_APPLICATION_DATA,
                    &buf[written..written + chunk_len],
                    &mut dst,
                )?;
                written += chunk_len;
            }
            this.tx_pipeline.as_ref().unwrap().push(dst);
            return Poll::Ready(Ok(written));
        }

        let mut flush_pending = false;
        if this.send_off < this.send_buf.len() {
            match this.poll_flush_send(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    this.compact_send_buf();
                    flush_pending = true;
                }
            }
        }

        let remaining_cap = SEND_BUF_CAP.saturating_sub(this.send_buf.len());
        if remaining_cap < TLS_RECORD_MAX_PLAIN + TLS_RECORD_OVERHEAD && flush_pending {
            return Poll::Pending;
        }

        let max_plain = SEND_BATCH_PLAIN.min(buf.len());
        let mut written = 0usize;
        while written < max_plain {
            let chunk_len = (max_plain - written).min(TLS_RECORD_MAX_PLAIN);
            if this.send_buf.len() + chunk_len + TLS_RECORD_OVERHEAD > SEND_BUF_CAP && written > 0 {
                break;
            }
            if this.tx_seq >= TX_REKEY_RECORD_LIMIT {
                this.queue_key_update_and_rekey_tx()?;
            }
            this.seal_record_into(CONTENT_APPLICATION_DATA, &buf[written..written + chunk_len])?;
            written += chunk_len;
        }

        if !flush_pending && let Poll::Ready(Err(e)) = this.poll_flush_send(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(written))
    }

    #[inline]
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if this.direct_tx {
            return Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        }
        let first = bufs
            .iter()
            .find(|b| !b.is_empty())
            .map_or(&[][..], |b| &**b);
        Pin::new(this).poll_write(cx, first)
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        self.direct_tx && self.inner.is_write_vectored()
    }

    #[inline]
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.direct_tx {
            return Pin::new(&mut this.inner).poll_flush(cx);
        }
        if let Some(pipe) = &this.tx_pipeline {
            return pipe.poll_flush(cx);
        }
        if this.send_off < this.send_buf.len() {
            std::task::ready!(this.poll_flush_send(cx))?;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.direct_tx {
            return Pin::new(&mut this.inner).poll_shutdown(cx);
        }
        if let Some(pipe) = &this.tx_pipeline {
            if !this.close_notify_queued {
                this.close_notify_queued = true;
                let mut alert = Vec::with_capacity(64);
                Self::seal_record_into_buf(
                    &this.tx_aead,
                    &this.tx_iv,
                    &mut this.tx_seq,
                    CONTENT_ALERT,
                    &[1, 0],
                    &mut alert,
                )?;
                pipe.push_control(alert)?;
            }
            return pipe.poll_shutdown(cx);
        }
        if !this.close_notify_queued {
            this.close_notify_queued = true;
            // RFC 8446 §6.1: Alert { level: warning(1), description: close_notify(0) }
            this.seal_record_into(CONTENT_ALERT, &[1, 0])?;
        }
        if this.send_off < this.send_buf.len() {
            std::task::ready!(this.poll_flush_send(cx))?;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}
