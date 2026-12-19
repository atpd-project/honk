//! WebSocket background relay task, observed duplex wrapper, and peer-end tracking.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};

use bytes::{Buf, Bytes};
use futures_util::{SinkExt, StreamExt};
#[cfg(feature = "rprx")]
use honk_adapter::AsyncReadWrite;
use honk_adapter::PacketRejection;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};

use super::ws::WsCarrier;
#[cfg(feature = "rprx")]
use super::ws::{EarlyDataWs, FlatVmessWire};
#[cfg(feature = "rprx")]
use super::ws_close_wire;
use super::{ErrorRetainer, relay_upload};

#[derive(Clone)]
struct RelayWork(Arc<parking_lot::Mutex<Option<futures_util::future::BoxFuture<'static, ()>>>>);

impl RelayWork {
    fn poll(&self, cx: &mut Context<'_>) -> Poll<()> {
        match &mut *self.0.lock() {
            Some(relay) => relay.as_mut().poll(cx),
            None => Poll::Ready(()),
        }
    }
}

impl Drop for RelayWork {
    fn drop(&mut self) {
        // Either owner can retire first. Finish destruction under the same lock
        // so the other cannot return while a nested bridge still owns its writer.
        *self.0.lock() = None;
    }
}

pub struct RelayTask {
    _work: RelayWork,
    task: tokio::task::AbortHandle,
}

impl std::fmt::Debug for RelayTask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(&self.task, f)
    }
}

impl RelayTask {
    pub fn spawn(relay: impl Future<Output = ()> + Send + 'static) -> anyhow::Result<Self> {
        let work = RelayWork(Arc::new(parking_lot::Mutex::new(Some(Box::pin(relay)))));
        let worker = work.clone();
        let task = crate::tasks::spawn_owned(std::future::poll_fn(move |cx| worker.poll(cx)))
            .ok_or(PacketRejection::Cancelled)?;
        Ok(Self { _work: work, task })
    }
}

impl Drop for RelayTask {
    fn drop(&mut self) {
        // A queued Tokio abort cannot prevent a nested transport resuming first.
        // Dispose of the lower carrier and any pending send between polls.
        self.task.abort();
    }
}

#[derive(Debug)]
pub enum UploadEnd<T = ()> {
    Waiting(tokio::sync::oneshot::Receiver<io::Result<T>>),
    Finished(Result<T, Arc<io::Error>>),
}

impl<T: Copy> UploadEnd<T> {
    pub fn channel() -> (tokio::sync::oneshot::Sender<io::Result<T>>, Self) {
        let (tx, rx) = tokio::sync::oneshot::channel();
        (tx, Self::Waiting(rx))
    }

    pub fn poll(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<T>> {
        if let Self::Waiting(rx) = self {
            let result = std::task::ready!(Pin::new(rx).poll(cx))
                .unwrap_or_else(|_| Err(io::ErrorKind::BrokenPipe.into()));
            *self = Self::Finished(result.map_err(Arc::new));
        }
        match self {
            Self::Finished(Err(error)) => Poll::Ready(Err(match error.raw_os_error() {
                Some(code) => io::Error::from_raw_os_error(code),
                None => io::Error::new(error.kind(), Arc::clone(error)),
            })),
            Self::Finished(Ok(end)) => Poll::Ready(Ok(*end)),
            Self::Waiting(_) => unreachable!(),
        }
    }
}

type WsRelayResult = Arc<OnceLock<WsRelayFailure>>;

#[derive(Debug)]
struct WsRelayFailure {
    kind: io::ErrorKind,
    cause: crate::SharedError,
    buffered: parking_lot::Mutex<Bytes>,
}

impl WsRelayFailure {
    fn io_error(&self) -> io::Error {
        io::Error::new(self.kind, self.cause.clone())
    }
}

#[cfg(feature = "rprx")]
#[derive(Debug)]
pub struct WsPeerEnd(std::sync::Weak<relay_upload::MarkerSlot>);

#[cfg(feature = "rprx")]
#[derive(Debug, thiserror::Error)]
#[error("WebSocket peer closed with {unforwarded} accepted bytes unsent")]
struct WsOmission {
    owner: WsPeerEnd,
    unforwarded: u64,
}

#[cfg(feature = "rprx")]
impl WsPeerEnd {
    pub fn for_stream(stream: &dyn AsyncReadWrite) -> Option<Self> {
        if let Some(ws) = stream.as_any().downcast_ref::<ObservedWs<FlatVmessWire>>() {
            return Some(Self(ws.pipe.owner()));
        }
        let early = stream
            .as_any()
            .downcast_ref::<EarlyDataWs<FlatVmessWire>>()?;
        Some(Self(std::sync::Weak::clone(&early.pipe_owner)))
    }

    pub fn omitted(&self, error: &io::Error, accepted_terminator_bytes: usize) -> bool {
        // Only this immediate socket can issue the error. Walking the source
        // chain could use a buffered descendant's completion as our own.
        error
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<WsOmission>())
            .is_some_and(|end| {
                self.0.ptr_eq(&end.owner.0)
                    && usize::try_from(end.unforwarded) == Ok(accepted_terminator_bytes)
            })
    }
}

#[derive(Debug)]
pub struct ObservedWs<S: WsCarrier> {
    _relay: RelayTask,
    inner: tokio::io::DuplexStream,
    pipe: relay_upload::Writer,
    failure: Option<WsRelayResult>,
    finished: UploadEnd<S::End>,
}

impl<S: WsCarrier> ObservedWs<S> {
    pub fn bridge_with_retainer(
        ws: tokio_tungstenite::WebSocketStream<S>,
        retain_carrier_failure: bool,
        retainer: ErrorRetainer,
    ) -> anyhow::Result<Self> {
        let (pipe, reader) = relay_upload::pipe();
        Self::bridge_with_pipe(ws, pipe, reader, retain_carrier_failure, retainer)
    }

    pub(super) fn bridge_with_pipe(
        ws: tokio_tungstenite::WebSocketStream<S>,
        pipe: relay_upload::Writer,
        reader: relay_upload::Reader,
        retain_carrier_failure: bool,
        retainer: ErrorRetainer,
    ) -> anyhow::Result<Self> {
        let (inner, server) = tokio::io::duplex(65536);
        let failure = retain_carrier_failure.then(Arc::default);
        let relay = ws_bridge_relay(
            ws,
            server,
            reader,
            failure.as_ref().map(Arc::clone),
            retainer,
        );
        let (done, finished) = UploadEnd::channel();
        let task = RelayTask::spawn(async move {
            let _ = done.send(relay.await);
        })?;
        Ok(Self {
            inner,
            pipe,
            failure,
            _relay: task,
            finished,
        })
    }

    fn relay_failure(&self) -> Option<&WsRelayFailure> {
        self.failure.as_ref()?.get()
    }

    fn poll_upload_error<T>(
        &mut self,
        cx: &mut Context<'_>,
        error: io::Error,
    ) -> Poll<io::Result<T>> {
        let end = std::task::ready!(self.finished.poll(cx))?;
        #[cfg(feature = "rprx")]
        if S::TRACK_PEER_END
            && relay_upload::is_terminator()
            && let Some(unforwarded) = S::forwarded(end).and_then(|n| self.pipe.unforwarded(n))
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                WsOmission {
                    owner: WsPeerEnd(self.pipe.owner()),
                    unforwarded,
                },
            )));
        }
        S::shutdown_result(end)?;
        Poll::Ready(Err(error))
    }

    fn poll_pipe_write(
        &mut self,
        cx: &mut Context<'_>,
        write: impl FnOnce(
            Pin<&mut tokio::io::DuplexStream>,
            &mut Context<'_>,
        ) -> Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        let inner = &mut self.inner;
        match self.pipe.poll_write(cx, |cx| write(Pin::new(inner), cx)) {
            Poll::Ready(Err(error)) => {
                if let Some(failure) = self.relay_failure() {
                    return Poll::Ready(Err(failure.io_error()));
                }
                if S::TRACK_PEER_END && relay_upload::is_terminator() {
                    return self.poll_upload_error(cx, error);
                }
                Poll::Ready(Err(error))
            }
            result => result,
        }
    }
}

impl<S: WsCarrier> tokio::io::AsyncRead for ObservedWs<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.failure.is_none() || buf.remaining() == 0 {
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(())))
            && buf.filled().len() == before
            && let Some(failure) = self.relay_failure()
        {
            let mut buffered = failure.buffered.lock();
            if buffered.is_empty() {
                return Poll::Ready(Err(failure.io_error()));
            }
            let len = buffered.len().min(buf.remaining());
            buf.put_slice(&buffered[..len]);
            if len == buffered.len() {
                *buffered = Bytes::new();
            } else {
                buffered.advance(len);
            }
        }
        result
    }
}

impl<S: WsCarrier> tokio::io::AsyncWrite for ObservedWs<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut()
            .poll_pipe_write(cx, |inner, cx| inner.poll_write(cx, buf))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.get_mut()
            .poll_pipe_write(cx, |inner, cx| inner.poll_write_vectored(cx, bufs))
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(failure) = self.relay_failure() {
            return Poll::Ready(Err(failure.io_error()));
        }
        if let Err(error) = std::task::ready!(self.pipe.poll_flush(cx)) {
            return self.poll_upload_error(cx, error);
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(Pin::new(&mut self.inner).poll_shutdown(cx))?;
        Poll::Ready(std::task::ready!(self.finished.poll(cx)).and_then(S::shutdown_result))
    }
}

/// Background task that bridges a WebSocket stream to a duplex half.
/// Reads binary/text messages from the WebSocket and writes them to
/// the duplex; reads from the duplex and sends as binary WebSocket
/// messages.
async fn ws_bridge_relay<S: WsCarrier>(
    ws: tokio_tungstenite::WebSocketStream<S>,
    server: tokio::io::DuplexStream,
    pipe: relay_upload::Reader,
    failure: Option<WsRelayResult>,
    retainer: ErrorRetainer,
) -> io::Result<S::End> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_tungstenite::tungstenite::error::ProtocolError;

    let (mut ws_sink, mut ws_stream) = ws.split();
    let (mut server_read, mut server_write) = tokio::io::split(server);

    // Keep the unforwarded part of a decoded frame if the upload fails while
    // the download is waiting for space in the duplex.
    let mut buffered = Bytes::new();
    // Shared by two futures in the same Send task, and touched only on close.
    let normal_close = AtomicBool::new(false);
    let download = async {
        loop {
            buffered = match ws_stream.next().await {
                Some(Ok(Message::Binary(data))) => data,
                Some(Ok(Message::Text(data))) => data.into(),
                Some(Ok(Message::Close(frame))) => {
                    if S::TRACK_PEER_END {
                        use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
                        normal_close.store(
                            frame.is_none_or(|frame| frame.code == CloseCode::Normal),
                            Ordering::Relaxed,
                        );
                    }
                    // The peer has finished sending. A flow-controlled Close
                    // reply must not hide EOF from the copy drain supervisor.
                    server_write.shutdown().await?;
                    continue;
                }
                Some(Ok(_)) => continue,
                Some(Err(error)) => {
                    tracing::debug!(%error, "ws bridge recv error");
                    return Err(error);
                }
                // A closed download also interrupts a still-unflushed upload.
                None => return Err(WsError::ConnectionClosed),
            };
            while !buffered.is_empty() {
                let n = server_write.write(&buffered).await?;
                if n == 0 {
                    return Err(io::Error::from(io::ErrorKind::WriteZero).into());
                }
                buffered.advance(n);
            }
            buffered = Bytes::new();
        }
    };

    let mut relayed = 0u64;
    let mut certain = true;
    let mut rejected_terminator = false;
    let result = async {
        let mut download = std::pin::pin!(download);
        let mut buf = vec![0u8; 65536];
        loop {
            let n = tokio::select! {
                result = download.as_mut() => return result,
                n = server_read.read(&mut buf) => n?,
            };
            if n == 0 {
                certain = false;
                return tokio::select! {
                    result = download.as_mut() => result,
                    result = ws_sink.close() => result,
                };
            }
            let through = relayed + n as u64;
            let send = async {
                // Start the frame before a Pong or Close can flush its remainder
                // from a read poll. Both halves then drive the same request.
                tokio::select! {
                    biased;
                    result = ws_sink.send(Message::Binary(buf[..n].to_vec().into())) => {
                        // This direct codec error precedes queuing the Binary. An I/O
                        // error with the same nested source never establishes that.
                        rejected_terminator = S::TRACK_PEER_END
                            && matches!(result, Err(WsError::Protocol(ProtocolError::SendAfterClosing)))
                            && normal_close.load(Ordering::Relaxed)
                            && relay_upload::is_terminator();
                        result
                    },
                    result = download.as_mut() => result,
                }
            };
            if let Err(error) = pipe.forward(through, |_| send).await {
                // The reader can flush part of an interrupted send. Only a
                // direct prequeue rejection leaves its wire extent known.
                certain = rejected_terminator;
                return Err(error);
            }
            relayed = through;
        }
    }
    .await;
    let result = async {
        let peer_closing = match result {
            Ok(()) => false,
            Err(WsError::ConnectionClosed) => true,
            Err(WsError::Protocol(ProtocolError::SendAfterClosing)) if rejected_terminator => true,
            Err(error) => return Err(error),
        };
        let mut ws = ws_sink
            .reunite(ws_stream)
            .expect("both halves of the same websocket");
        if peer_closing {
            // The reciprocal Close can still be buffered when the reader sees FIN.
            ws.flush().await?;
        }
        ws.get_mut().shutdown().await.map_err(WsError::Io)?;
        // A peer can wait for our TCP FIN before sending its own. Its Close
        // already ruled out any further messages, but a reset must still fail.
        if rejected_terminator && ws.next().await.transpose()?.is_some() {
            return Err(WsError::Protocol(ProtocolError::ReceivedAfterClosing));
        }
        Ok(ws.get_ref().completion(
            S::TRACK_PEER_END && peer_closing && certain && normal_close.load(Ordering::Relaxed),
            relayed,
            rejected_terminator,
        ))
    }
    .await;
    let error = match result {
        Ok(end) => return Ok(end),
        Err(WsError::Io(error)) => error,
        Err(error) => return Err(io::Error::other(error)),
    };
    #[cfg(feature = "rprx")]
    let error = if S::TRACK_PEER_END {
        ws_close_wire::restore_reset(error)
    } else {
        error
    };
    if let Some(failure) = failure {
        let error = if (retainer.keep_owned)(&error) {
            // We own the error and can keep provenance outside a shared cause too.
            error
        } else if let Some(error) = (retainer.retain_borrowed)(&error) {
            error
        } else {
            return Err(error);
        };
        // Publish before the duplex halves drop and wake a waiter with EOF or BrokenPipe.
        let failure = failure.get_or_init(|| WsRelayFailure {
            kind: error.kind(),
            cause: crate::SharedError::new(error.into()),
            buffered: parking_lot::Mutex::new(buffered),
        });
        return Err(failure.io_error());
    }
    Err(error)
}
