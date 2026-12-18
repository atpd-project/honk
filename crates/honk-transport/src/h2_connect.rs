//! HTTP/2 bidirectional CONNECT / request-body stream with flush tracking.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll, Waker, ready};

use bytes::{Buf, Bytes};
use honk_adapter::AsyncReadWrite;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::tasks::AbortOnDrop;

#[derive(Debug, Default)]
pub struct H2FlushState {
    write_gen: AtomicU64,
    flushed_gen: AtomicU64,
    driver_exited: AtomicBool,
    waiters: parking_lot::Mutex<Vec<Waker>>,
}

impl H2FlushState {
    fn bump(&self) -> u64 {
        self.write_gen.fetch_add(1, Ordering::SeqCst) + 1
    }

    fn poll_flushed(&self, target_gen: u64, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.flushed_gen.load(Ordering::SeqCst) >= target_gen {
            return Poll::Ready(Ok(()));
        }
        if self.driver_exited.load(Ordering::SeqCst) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP/2 connection closed before flush",
            )));
        }
        self.waiters.lock().push(cx.waker().clone());
        if self.flushed_gen.load(Ordering::SeqCst) >= target_gen {
            return Poll::Ready(Ok(()));
        }
        if self.driver_exited.load(Ordering::SeqCst) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP/2 connection closed before flush",
            )));
        }
        Poll::Pending
    }

    fn wake_all(&self) {
        let waiters: Vec<Waker> = std::mem::take(&mut *self.waiters.lock());
        for waker in waiters {
            waker.wake();
        }
    }
}

pub struct H2FlushDriverGuard(pub Arc<H2FlushState>);

impl Drop for H2FlushDriverGuard {
    fn drop(&mut self) {
        self.0.driver_exited.store(true, Ordering::SeqCst);
        self.0.wake_all();
    }
}

pub struct H2FlushTrackIo {
    inner: Box<dyn AsyncReadWrite>,
    state: Arc<H2FlushState>,
    written_gen: u64,
}

impl H2FlushTrackIo {
    pub fn new(inner: Box<dyn AsyncReadWrite>) -> (Self, Arc<H2FlushState>) {
        let state = Arc::new(H2FlushState::default());
        (
            Self {
                inner,
                state: Arc::clone(&state),
                written_gen: 0,
            },
            state,
        )
    }
}

impl AsyncRead for H2FlushTrackIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for H2FlushTrackIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.written_gen = self
            .written_gen
            .max(self.state.write_gen.load(Ordering::SeqCst));
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let target = self.written_gen;
        ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
        self.state.flushed_gen.fetch_max(target, Ordering::SeqCst);
        self.state.wake_all();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let target = self.written_gen;
        ready!(Pin::new(&mut self.inner).poll_shutdown(cx))?;
        self.state.flushed_gen.fetch_max(target, Ordering::SeqCst);
        self.state.wake_all();
        Poll::Ready(Ok(()))
    }
}

#[derive(Debug)]
pub struct H2ConnectStream {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    current: Bytes,
    write_closed: bool,
    target_gen: u64,
    flush: Option<Arc<H2FlushState>>,
    pub _driver: AbortOnDrop,
}

impl H2ConnectStream {
    pub fn new(
        send: h2::SendStream<Bytes>,
        recv: h2::RecvStream,
        flush: Option<Arc<H2FlushState>>,
        driver: Option<tokio::task::AbortHandle>,
    ) -> Self {
        Self {
            send,
            recv,
            current: Bytes::new(),
            write_closed: false,
            target_gen: 0,
            flush,
            _driver: AbortOnDrop(driver),
        }
    }
}

impl Drop for H2ConnectStream {
    fn drop(&mut self) {
        if !self.write_closed {
            self.send.send_reset(h2::Reason::CANCEL);
        }
    }
}

fn h2_io_error(error: h2::Error) -> io::Error {
    if let Some(io) = error.get_io() {
        return io::Error::new(io.kind(), error);
    }
    io::Error::new(io::ErrorKind::BrokenPipe, error)
}

impl AsyncRead for H2ConnectStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if !self.current.is_empty() {
                let n = self.current.len().min(buf.remaining());
                buf.put_slice(&self.current[..n]);
                self.current.advance(n);
                let _ = self.recv.flow_control().release_capacity(n);
                return Poll::Ready(Ok(()));
            }
            match ready!(self.recv.poll_data(cx)) {
                Some(Ok(chunk)) => {
                    if !chunk.is_empty() {
                        self.current = chunk;
                    }
                }
                Some(Err(error)) => return Poll::Ready(Err(h2_io_error(error))),
                None => return Poll::Ready(Ok(())),
            }
        }
    }
}

impl AsyncWrite for H2ConnectStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            self.send.reserve_capacity(buf.len());
            match ready!(self.send.poll_capacity(cx)) {
                None => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
                Some(Err(error)) => return Poll::Ready(Err(h2_io_error(error))),
                Some(Ok(0)) => continue,
                Some(Ok(cap)) => {
                    let n = cap.min(buf.len());
                    let next_gen = self.flush.as_ref().map_or(0, |f| f.bump());
                    self.send
                        .send_data(Bytes::copy_from_slice(&buf[..n]), false)
                        .map_err(h2_io_error)?;
                    self.target_gen = next_gen;
                    return Poll::Ready(Ok(n));
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(flush) = &self.flush
            && self.target_gen != 0
        {
            return flush.poll_flushed(self.target_gen, cx);
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.write_closed {
            let next_gen = self.flush.as_ref().map_or(0, |f| f.bump());
            self.send
                .send_data(Bytes::new(), true)
                .map_err(h2_io_error)?;
            self.target_gen = next_gen;
            self.write_closed = true;
        }
        if let Some(flush) = &self.flush
            && self.target_gen != 0
        {
            return flush.poll_flushed(self.target_gen, cx);
        }
        Poll::Ready(Ok(()))
    }
}
