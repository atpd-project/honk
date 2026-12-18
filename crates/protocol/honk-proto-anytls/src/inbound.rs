//! Inbound payload retention, receive state, and frame-body timeout helpers.

use std::future::Future;
use std::sync::{Arc, Weak};

use bytes::Bytes;
use parking_lot::Mutex;
use tokio::sync::{OwnedSemaphorePermit, mpsc};
use tokio::time::Instant;

use crate::overflow::OVERFLOW_STALL_GRACE;

pub const INBOUND_PAYLOAD_BUDGET: usize = 12 * 1024 * 1024;

/// Peer silence mid-frame after a budget wait. Independent of the overflow
/// reap grace: that one is tuned for reader progress, this one for a peer
/// that stops sending a frame body it announced.
pub const FRAME_BODY_STALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// Inbound events delivered from the session demux to a stream task.
#[derive(Debug)]
pub enum StreamEvent<E> {
    Data(InboundPayload<E>),
    Fin,
    Error(E),
}

#[derive(Debug)]
struct RetentionState {
    bytes: usize,
    last_progress_at: Option<Instant>,
}

pub struct TcpInbound<E> {
    delivery: Mutex<()>,
    retention: Mutex<RetentionState>,
    receive: Weak<Mutex<TcpReceiveState<E>>>,
}

impl<E> TcpInbound<E> {
    pub fn new(receive: &Arc<Mutex<TcpReceiveState<E>>>) -> Arc<Self> {
        Arc::new(Self {
            delivery: Mutex::new(()),
            retention: Mutex::new(RetentionState {
                bytes: 0,
                last_progress_at: None,
            }),
            receive: Arc::downgrade(receive),
        })
    }

    pub fn delivery_guard(&self) -> parking_lot::MutexGuard<'_, ()> {
        self.delivery.lock()
    }

    fn retain(&self, bytes: usize) {
        let mut state = self.retention.lock();
        if state.bytes == 0 {
            state.last_progress_at = Some(Instant::now());
        }
        state.bytes += bytes;
    }

    fn release(&self, bytes: usize) {
        let mut state = self.retention.lock();
        assert!(state.bytes >= bytes, "AnyTLS inbound retention underflow");
        state.bytes -= bytes;
        if state.bytes == 0 {
            state.last_progress_at = None;
        }
    }

    fn note_progress(&self) {
        let mut state = self.retention.lock();
        if state.bytes != 0 {
            state.last_progress_at = Some(Instant::now());
        }
    }

    pub fn stalled_since(&self) -> Option<Instant> {
        let state = self.retention.lock();
        (state.bytes != 0)
            .then_some(state.last_progress_at)
            .flatten()
    }

    pub fn reap_if_stalled<T>(
        &self,
        now: Instant,
        reap: impl FnOnce() -> T,
    ) -> Option<(Instant, usize, T)> {
        let receive = self.receive.upgrade()?;
        let mut receive = receive.lock();
        let (since, bytes) = {
            let state = self.retention.lock();
            (state.last_progress_at?, state.bytes)
        };
        if bytes == 0 || now.saturating_duration_since(since) < OVERFLOW_STALL_GRACE {
            return None;
        }
        let result = reap();
        receive.reset = true;
        receive.discard_payloads();
        Some((since, bytes, result))
    }
}

pub struct TcpReceiveState<E> {
    pub rx: mpsc::Receiver<StreamEvent<E>>,
    pub read_buf: Option<InboundPayload<E>>,
    pub read_pos: usize,
    reset: bool,
}

impl<E> TcpReceiveState<E> {
    pub fn new(rx: mpsc::Receiver<StreamEvent<E>>) -> Self {
        Self {
            rx,
            read_buf: None,
            read_pos: 0,
            reset: false,
        }
    }

    pub fn discard_payloads(&mut self) {
        self.rx.close();
        self.read_buf = None;
        self.read_pos = 0;
        while self.rx.try_recv().is_ok() {}
    }

    pub fn was_reset(&self) -> bool {
        self.reset
    }
}

pub struct InboundPayload<E> {
    data: Bytes,
    credit: Option<OwnedSemaphorePermit>,
    retention: Option<Arc<TcpInbound<E>>>,
}

impl<E> std::fmt::Debug for InboundPayload<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InboundPayload")
            .field("len", &self.data.len())
            .finish()
    }
}

impl<E> InboundPayload<E> {
    pub fn new(data: Bytes, credit: OwnedSemaphorePermit) -> Self {
        debug_assert_eq!(data.len(), credit.num_permits());
        Self {
            data,
            credit: Some(credit),
            retention: None,
        }
    }

    pub fn for_tcp(
        data: Bytes,
        credit: OwnedSemaphorePermit,
        retention: Arc<TcpInbound<E>>,
    ) -> Self {
        retention.retain(data.len());
        Self {
            data,
            credit: Some(credit),
            retention: Some(retention),
        }
    }

    #[cfg(any(test, feature = "test-util"))]
    pub fn for_test(data: Vec<u8>) -> Self {
        let permits = Arc::new(tokio::sync::Semaphore::new(data.len()));
        let credit = permits
            .try_acquire_many_owned(data.len() as u32)
            .expect("test payload budget");
        Self::new(Bytes::from(data), credit)
    }

    pub fn note_progress(&self) {
        if let Some(retention) = &self.retention {
            retention.note_progress();
        }
    }

    pub fn delivery_owner(&self) -> Arc<TcpInbound<E>> {
        Arc::clone(
            self.retention
                .as_ref()
                .expect("TCP inbound payload owns delivery state"),
        )
    }

    pub fn into_parts(mut self) -> (Bytes, OwnedSemaphorePermit) {
        debug_assert!(self.retention.is_none());
        let data = std::mem::take(&mut self.data);
        let credit = self.credit.take().expect("inbound payload owns credit");
        (data, credit)
    }
}

impl<E> Drop for InboundPayload<E> {
    fn drop(&mut self) {
        if let Some(retention) = &self.retention {
            retention.release(self.data.len());
        }
    }
}

impl<E> std::ops::Deref for InboundPayload<E> {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.data
    }
}

#[cfg(any(test, feature = "test-util"))]
impl<E> PartialEq<Vec<u8>> for InboundPayload<E> {
    fn eq(&self, other: &Vec<u8>) -> bool {
        self.data.as_ref() == other.as_slice()
    }
}

pub async fn complete_frame_body<T>(
    budget_waited: bool,
    body: impl Future<Output = std::io::Result<T>>,
) -> std::io::Result<T> {
    if !budget_waited {
        return body.await;
    }
    tokio::time::timeout(FRAME_BODY_STALL_TIMEOUT, body)
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "AnyTLS frame body stalled after inbound budget wait",
            )
        })?
}
