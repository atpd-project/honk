//! Zero-copy headroom buffer contract and stack-allocated `writev` helper.
//!
//! Lets relay loops read plaintext into `[front .. front + cap]` and lets
//! framing protocols prepend headers into `[..front]` and append tags into
//! `[end..]` in place without intermediate `Vec` allocations or copies.

use std::cell::RefCell;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};

use tokio::io::AsyncWrite;

/// Default pooled copy-buffer capacity (32 KiB, matching concord's relay pool).
pub const DEFAULT_COPY_BUFFER_SIZE: usize = 32 * 1024;
/// Matches Linux `UIO_FASTIOV`: keeps vectored `IoSlice` arrays on the stack.
pub const UIO_FASTIOV: usize = 8;
/// Per-worker recycled buffer cap (matches one full `UIO_FASTIOV` batch).
const LOCAL_LIMIT: usize = UIO_FASTIOV;
/// Bounded cross-thread overflow cap so idle bursts never pin unbounded memory.
const SHARED_LIMIT: usize = UIO_FASTIOV * 4;

thread_local! {
    static LOCAL_POOL: RefCell<Vec<Box<[u8]>>> = const { RefCell::new(Vec::new()) };
}

static SHARED_POOL: Mutex<Vec<Box<[u8]>>> = Mutex::new(Vec::new());

fn take_cached(size: usize) -> Option<Box<[u8]>> {
    let take = |pool: &mut Vec<Box<[u8]>>| {
        pool.iter()
            .rposition(|buf| buf.len() == size)
            .map(|idx| pool.swap_remove(idx))
    };
    LOCAL_POOL
        .try_with(|pool| take(&mut pool.borrow_mut()))
        .ok()
        .flatten()
        .or_else(|| {
            let mut shared = SHARED_POOL.lock().unwrap_or_else(|e| e.into_inner());
            take(&mut shared)
        })
}

fn recycle(buf: Box<[u8]>) {
    let overflow = LOCAL_POOL
        .try_with(|pool| {
            let mut pool = pool.borrow_mut();
            if pool.len() < LOCAL_LIMIT {
                pool.push(buf);
                None
            } else {
                Some(buf)
            }
        })
        .unwrap_or(None);
    if let Some(buf) = overflow {
        let mut shared = SHARED_POOL.lock().unwrap_or_else(|e| e.into_inner());
        if shared.len() < SHARED_LIMIT {
            shared.push(buf);
        }
    }
}

/// Framing headroom requested by a protocol layer around each payload chunk.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BufferRequirements {
    /// Optional per-chunk plaintext MTU cap (`0` = unbounded by protocol).
    pub mtu: usize,
    /// Bytes reserved before plaintext for headers (e.g. length field).
    pub front: usize,
    /// Bytes reserved after plaintext for trailers (e.g. AEAD tag).
    pub rear: usize,
}

impl BufferRequirements {
    /// Compose two stacked framing layers (`self` inner, `upstream` outer).
    pub const fn compose_writer(self, upstream: Self) -> Self {
        let mtu = match (self.mtu, upstream.mtu) {
            (0, m) | (m, 0) => m,
            (a, b) if a < b => a,
            (_, b) => b,
        };
        Self {
            mtu,
            front: self.front.saturating_add(upstream.front),
            rear: self.rear.saturating_add(upstream.rear),
        }
    }

    /// Maximum plaintext bytes that fit in a buffer of `total` bytes.
    pub const fn payload_capacity(self, total: usize) -> usize {
        let room = total.saturating_sub(self.front.saturating_add(self.rear));
        if self.mtu > 0 && self.mtu < room {
            self.mtu
        } else {
            room
        }
    }
}

/// Pooled byte buffer with explicit front/rear headroom for in-place framing.
pub struct HeadroomBuffer {
    storage: Option<Box<[u8]>>,
    start: usize,
    end: usize,
}

impl HeadroomBuffer {
    /// Acquire a pooled buffer of `size` bytes (reusing a cached slab when exact size matches).
    pub fn acquire(size: usize) -> Self {
        let storage = take_cached(size).unwrap_or_else(|| vec![0u8; size].into_boxed_slice());
        Self {
            storage: Some(storage),
            start: 0,
            end: 0,
        }
    }

    /// Acquire a buffer sized to [`DEFAULT_COPY_BUFFER_SIZE`].
    pub fn acquire_default() -> Self {
        Self::acquire(DEFAULT_COPY_BUFFER_SIZE)
    }

    fn raw(&self) -> &[u8] {
        self.storage.as_deref().unwrap_or(&[])
    }

    fn raw_mut(&mut self) -> &mut [u8] {
        self.storage.as_deref_mut().unwrap_or(&mut [])
    }

    /// Reset active bounds to an empty window starting at `front`.
    pub fn reset(&mut self, front: usize) -> io::Result<()> {
        if front > self.raw().len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "headroom front exceeds buffer capacity",
            ));
        }
        self.start = front;
        self.end = front;
        Ok(())
    }

    /// Mutable plaintext window starting at `self.start`, capped at `max_len`.
    pub fn payload_mut(&mut self, max_len: usize) -> &mut [u8] {
        let start = self.start;
        let limit = self.raw().len().min(start.saturating_add(max_len));
        &mut self.raw_mut()[start..limit]
    }

    /// Commit `len` plaintext bytes written into [`Self::payload_mut`].
    pub fn set_payload_len(&mut self, len: usize) -> io::Result<()> {
        let end = self
            .start
            .checked_add(len)
            .filter(|&e| e <= self.raw().len())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "payload length exceeds buffer capacity",
                )
            })?;
        self.end = end;
        Ok(())
    }

    /// Prepend `header` directly into the reserved front headroom.
    pub fn prepend_front(&mut self, header: &[u8]) -> io::Result<()> {
        if header.len() > self.start {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "insufficient front headroom",
            ));
        }
        let start = self.start;
        let next_start = start - header.len();
        self.raw_mut()[next_start..start].copy_from_slice(header);
        self.start = next_start;
        Ok(())
    }

    /// Append `trailer` (e.g. AEAD tag) directly into the reserved rear headroom.
    pub fn append_rear(&mut self, trailer: &[u8]) -> io::Result<()> {
        let next_end = self
            .end
            .checked_add(trailer.len())
            .filter(|&e| e <= self.raw().len())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "insufficient rear headroom")
            })?;
        let end = self.end;
        self.raw_mut()[end..next_end].copy_from_slice(trailer);
        self.end = next_end;
        Ok(())
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.raw()[self.start..self.end]
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        let start = self.start;
        let end = self.end;
        &mut self.raw_mut()[start..end]
    }

    pub fn len(&self) -> usize {
        self.end - self.start
    }

    pub fn is_empty(&self) -> bool {
        self.start == self.end
    }

    pub fn capacity(&self) -> usize {
        self.raw().len()
    }

    pub fn front_headroom(&self) -> usize {
        self.start
    }

    pub fn rear_headroom(&self) -> usize {
        self.raw().len().saturating_sub(self.end)
    }

    /// Advance past `written` bytes sent to the underlying writer.
    pub fn consume(&mut self, written: usize) -> io::Result<()> {
        if written > self.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "consumed bytes exceed buffered length",
            ));
        }
        self.start += written;
        Ok(())
    }
}

impl Drop for HeadroomBuffer {
    fn drop(&mut self) {
        if let Some(storage) = self.storage.take() {
            recycle(storage);
        }
    }
}

/// Write up to [`UIO_FASTIOV`] slices using a stack-allocated `IoSlice` array.
///
/// Falls back cleanly to a single `poll_write` when only one slice is passed.
pub fn poll_write_vectored_batch<W: AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    cx: &mut Context<'_>,
    bufs: &[&[u8]],
) -> Poll<io::Result<usize>> {
    match bufs {
        [] => Poll::Ready(Ok(0)),
        [single] => Pin::new(writer).poll_write(cx, single),
        many => {
            let mut iov = [IoSlice::new(&[]); UIO_FASTIOV];
            let count = many.len().min(UIO_FASTIOV);
            for (slot, data) in iov.iter_mut().zip(many.iter().take(count)) {
                *slot = IoSlice::new(data);
            }
            Pin::new(writer).poll_write_vectored(cx, &iov[..count])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compose_writer_sums_headroom_and_takes_min_mtu() {
        let inner = BufferRequirements {
            mtu: 16_366,
            front: 2,
            rear: 16,
        };
        let outer = BufferRequirements {
            mtu: 0,
            front: 18,
            rear: 16,
        };
        let combined = inner.compose_writer(outer);
        assert_eq!(combined.mtu, 16_366);
        assert_eq!(combined.front, 20);
        assert_eq!(combined.rear, 32);
        assert_eq!(combined.payload_capacity(32 * 1024), 16_366);
        assert_eq!(outer.payload_capacity(100), 66);
    }

    #[test]
    fn headroom_buffer_seals_in_place_and_validates_bounds() {
        let req = BufferRequirements {
            mtu: 0,
            front: 2,
            rear: 4,
        };
        let mut buf = HeadroomBuffer::acquire(64);
        buf.reset(req.front).unwrap();
        let payload = buf.payload_mut(req.payload_capacity(buf.capacity()));
        payload[..5].copy_from_slice(b"hello");
        buf.set_payload_len(5).unwrap();
        buf.prepend_front(&[0x00, 0x05]).unwrap();
        buf.append_rear(&[0xaa, 0xbb, 0xcc, 0xdd]).unwrap();

        assert_eq!(buf.as_slice(), b"\x00\x05hello\xaa\xbb\xcc\xdd");
        assert!(buf.prepend_front(&[1]).is_err());
        buf.consume(2).unwrap();
        assert_eq!(buf.as_slice(), b"hello\xaa\xbb\xcc\xdd");
        assert!(buf.consume(100).is_err());
    }

    #[tokio::test]
    async fn vectored_batch_caps_at_uio_fastiov() {
        struct Capture(usize);
        impl AsyncWrite for Capture {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.0 = 1;
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_write_vectored(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                bufs: &[IoSlice<'_>],
            ) -> Poll<io::Result<usize>> {
                self.0 = bufs.len();
                Poll::Ready(Ok(bufs.iter().map(|b| b.len()).sum()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let slices: Vec<&[u8]> = (0..12).map(|_| &b"ab"[..]).collect();
        let mut cap = Capture(0);
        let n = std::future::poll_fn(|cx| poll_write_vectored_batch(&mut cap, cx, &slices))
            .await
            .unwrap();
        assert_eq!(cap.0, UIO_FASTIOV);
        assert_eq!(n, UIO_FASTIOV * 2);
    }
}
