//! Session-bound AnyTLS I/O tasks: demux, writer loop, overflow flushing,
//! pool-wide inbound payload budget, and `AsyncRead` for `AnyTlsStream`.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Weak};

use bytes::Bytes;
use parking_lot::Mutex;
use tokio::io::AsyncWriteExt;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, TryAcquireError, mpsc};
use tokio::time::Instant;
use tracing::{debug, warn};

use honk_proto_anytls::padding::write_padded;
use honk_proto_anytls::writer::write_batch;

use super::{
    AnyTlsSession, AnyTlsStream, BoxedReader, BoxedWriter, CMD_ALERT, CMD_FIN, CMD_HEART_REQUEST,
    CMD_HEART_RESPONSE, CMD_PSH, CMD_SERVER_SETTINGS, CMD_SETTINGS, CMD_SYN, CMD_SYNACK,
    CMD_UPDATE_PADDING_SCHEME, CMD_WASTE, FrameCommand, InboundPayload,
    MAX_STREAM_ERROR_SOURCE_BYTES, OVERFLOW_EMERGENCY_WAIT, OVERFLOW_STALL_GRACE, OverflowAction,
    OverflowUsage, OverflowVictim, StreamEvent, StreamSink, WRITER_BATCH_MAX_BYTES,
    WRITER_BATCH_MAX_FRAMES, WRITER_IO_TIMEOUT, WriterQueue, complete_frame_body, drain_frame_body,
    read_frame_body, read_frame_header, server_synack_setting,
};

pub(super) struct BudgetWait(Arc<AnyTlsSession>);

impl BudgetWait {
    fn new(session: &Arc<AnyTlsSession>) -> Self {
        let previous = session.inbound_budget_epoch.fetch_add(1, Ordering::SeqCst);
        debug_assert_eq!(previous & 1, 0, "only one demux may wait per session");
        Self(Arc::clone(session))
    }
}

impl Drop for BudgetWait {
    fn drop(&mut self) {
        let previous = self.0.inbound_budget_epoch.fetch_add(1, Ordering::SeqCst);
        debug_assert_eq!(previous & 1, 1, "budget wait state must be active");
    }
}

pub(super) struct InboundPayloadBudget {
    tcp_permits: Arc<Semaphore>,
    uot_permits: Arc<Semaphore>,
    sessions: Mutex<Vec<Weak<AnyTlsSession>>>,
}

impl std::fmt::Debug for InboundPayloadBudget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InboundPayloadBudget")
            .field("tcp_available", &self.tcp_permits.available_permits())
            .finish()
    }
}

impl InboundPayloadBudget {
    pub(super) fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            tcp_permits: Arc::new(Semaphore::new(limit)),
            uot_permits: Arc::new(Semaphore::new(limit)),
            sessions: Mutex::new(Vec::new()),
        })
    }

    pub(super) fn register(&self, session: &Arc<AnyTlsSession>) {
        let mut sessions = self.sessions.lock();
        sessions.retain(|session| session.strong_count() != 0);
        sessions.push(Arc::downgrade(session));
    }

    pub(super) async fn acquire(
        &self,
        owner: &Arc<AnyTlsSession>,
        sid: u32,
        len: usize,
    ) -> Result<(Option<OwnedSemaphorePermit>, Option<BudgetWait>), tokio::sync::AcquireError> {
        let count = u32::try_from(len).expect("AnyTLS frame length fits u32");
        let permits = Arc::clone(&self.tcp_permits);
        if let Ok(permit) = Arc::clone(&permits).try_acquire_many_owned(count) {
            return Ok((Some(permit), None));
        }
        if permits.is_closed() {
            return permits
                .acquire_many_owned(count)
                .await
                .map(|permit| (Some(permit), None));
        }

        let waiting = BudgetWait::new(owner);
        let acquire = permits.acquire_many_owned(count);
        tokio::pin!(acquire);
        loop {
            tokio::select! {
                biased;
                result = &mut acquire => {
                    return result.map(|permit| (Some(permit), Some(waiting)));
                }
                _ = tokio::time::sleep(OVERFLOW_EMERGENCY_WAIT) => {
                    if !owner.tcp_sink_is_live(sid) {
                        return Ok((None, Some(waiting)));
                    }
                    self.reap_stalled();
                }
            }
        }
    }

    pub(super) fn try_acquire(&self, len: usize) -> Result<OwnedSemaphorePermit, TryAcquireError> {
        Arc::clone(&self.uot_permits)
            .try_acquire_many_owned(u32::try_from(len).expect("AnyTLS frame length fits u32"))
    }

    #[cfg(test)]
    pub(super) fn available_permits(&self) -> usize {
        self.tcp_permits.available_permits()
    }

    fn reap_stalled(&self) {
        let sessions = {
            let mut registered = self.sessions.lock();
            let mut sessions = Vec::with_capacity(registered.len());
            registered.retain(|session| {
                if let Some(session) = session.upgrade() {
                    sessions.push(session);
                    true
                } else {
                    false
                }
            });
            sessions
        };
        let now = Instant::now();
        let victim = sessions
            .into_iter()
            .filter_map(|session| {
                session
                    .oldest_inbound_stall()
                    .map(|(since, sid)| (since, session.seq, sid, session))
            })
            .min_by_key(|(since, seq, sid, _)| (*since, *seq, *sid));
        if let Some((since, _, sid, session)) = victim
            && now.saturating_duration_since(since) >= OVERFLOW_STALL_GRACE
        {
            session.reap_inbound_stall(sid, now);
        }
    }
}

impl AnyTlsSession {
    fn overflow_sink_is_live(&self, sid: u32) -> bool {
        let closed = match self.streams.lock().unwrap().get(&sid) {
            Some(StreamSink::Tcp(tx)) => tx.is_closed(),
            Some(StreamSink::Uot(_)) | None => return false,
        };
        if closed {
            self.end_stream(sid, false);
            false
        } else {
            true
        }
    }

    pub(super) fn overflow_has(&self, sid: u32) -> bool {
        self.overflow.lock().has(sid)
    }

    pub(super) fn discard_overflow(&self, sid: u32) -> OverflowUsage {
        self.overflow.lock().remove_stream(sid)
    }

    pub(super) fn clear_overflow(&self) -> OverflowUsage {
        self.overflow.lock().clear()
    }

    pub(super) fn kill_overflow_victim(&self, victim: OverflowVictim) {
        let Some(queue_capacity) = self.kill_stream(victim.sid) else {
            return;
        };
        let stall_ms = u64::try_from(victim.stalled_for.as_millis()).unwrap_or(u64::MAX);
        warn!(
            session = self.seq,
            victim_sid = victim.sid,
            session_frames = victim.session.frames,
            session_bytes = victim.session.bytes,
            stream_frames = victim.stream.frames,
            stream_bytes = victim.stream.bytes,
            stall_ms,
            queue_capacity,
            "AnyTLS overflow killed stream"
        );
        if self
            .enqueue_control(CMD_FIN, victim.sid, bytes::Bytes::new())
            .is_err()
        {
            self.fail(anyhow::anyhow!("writer queue unavailable on overflow kill"));
        }
    }

    pub(super) async fn park_overflow(self: &Arc<Self>, sid: u32, mut event: StreamEvent) {
        loop {
            if !self.overflow_sink_is_live(sid) {
                self.discard_overflow(sid);
                return;
            }

            let wait = self.overflow_notify.notified();
            tokio::pin!(wait);
            wait.as_mut().enable();

            let action = self.overflow.lock().admit(sid, event);
            match action {
                OverflowAction::Parked => {
                    self.flush_overflow(sid);
                    if !self.overflow_sink_is_live(sid) {
                        self.discard_overflow(sid);
                    }
                    return;
                }
                OverflowAction::Dropped => return,
                OverflowAction::Kill(victim, returned) => {
                    let own = victim.sid == sid;
                    self.kill_overflow_victim(victim);
                    if own {
                        return;
                    }
                    event = returned;
                }
                OverflowAction::Wait(returned, wait_for) => {
                    event = returned;
                    let _ = tokio::time::timeout(wait_for, wait).await;
                }
            }
        }
    }

    pub(super) fn flush_overflow(&self, sid: u32) {
        if self.drain_overflow(sid) {
            self.overflow_notify.notify_waiters();
        }
    }

    /// Returns whether any parked event reached the stream queue.
    fn drain_overflow(&self, sid: u32) -> bool {
        {
            let mut overflow = self.overflow.lock();
            if !overflow.has(sid) || !overflow.request_flush(sid) {
                return false;
            }
        }

        let mut moved = false;
        loop {
            let tx = match self.streams.lock().unwrap().get(&sid).cloned() {
                Some(StreamSink::Tcp(tx)) => tx,
                _ => {
                    let mut overflow = self.overflow.lock();
                    overflow.remove_stream(sid);
                    overflow.cancel_flush(sid);
                    drop(overflow);
                    return moved;
                }
            };

            let mut overflow = self.overflow.lock();
            let last_progress_at = overflow.last_progress_at(sid);
            let Some(event) = overflow.pop_front(sid) else {
                if overflow.finish_flush(sid) {
                    drop(overflow);
                    continue;
                }
                drop(overflow);
                return moved;
            };
            match tx.try_send(event) {
                Ok(()) => {
                    overflow.note_progress(sid);
                    moved = true;
                }
                Err(mpsc::error::TrySendError::Full(event)) => {
                    overflow.push_front(sid, event);
                    overflow.restore_last_progress_at(sid, last_progress_at);
                    if overflow.finish_flush(sid) {
                        drop(overflow);
                        continue;
                    }
                    drop(overflow);
                    return moved;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    overflow.remove_stream(sid);
                    overflow.cancel_flush(sid);
                    drop(overflow);
                    self.end_stream(sid, false);
                    return moved;
                }
            }
        }
    }
}

pub(super) async fn session_writer(
    session: Arc<AnyTlsSession>,
    mut write: BoxedWriter,
    queue: Arc<WriterQueue>,
) {
    let mut batch: Vec<FrameCommand> = Vec::new();
    let mut buf = bytes::BytesMut::new();
    let mut packet = 0u32;
    let mut send_padding = true;
    loop {
        let Some(first) = queue.pop().await else {
            break;
        };
        let initial = matches!(
            &first,
            FrameCommand::Control {
                cmd: CMD_SETTINGS,
                ..
            }
        );
        batch.push(first);
        let next_packet = packet.wrapping_add(1);
        let padding = send_padding
            .then(|| session.padding_state.snapshot())
            .filter(|padding| next_packet < padding.stop);
        send_padding = padding.is_some();
        let extra_frames = if initial {
            2
        } else if padding.is_some() {
            0
        } else {
            WRITER_BATCH_MAX_FRAMES - 1
        };
        queue.drain_available(&mut batch, extra_frames, WRITER_BATCH_MAX_BYTES);
        packet = next_packet;
        let pre_write_activity = session.rx_frame_seq.load(Ordering::Relaxed);
        let control_only = !batch
            .iter()
            .any(|cmd| matches!(cmd, FrameCommand::Data { .. }));
        let write_op = async {
            if let Some(padding) = &padding {
                buf.clear();
                buf.reserve(batch.iter().map(FrameCommand::wire_len).sum());
                for cmd in &batch {
                    cmd.encode_into(&mut buf);
                }
                write_padded(&mut write, &buf, padding, packet).await?;
            } else {
                write_batch(&mut write, &batch, &mut buf).await?;
            }
            write.flush().await
        };
        let write_result = if control_only {
            tokio::time::timeout(WRITER_IO_TIMEOUT, write_op).await
        } else {
            Ok(write_op.await)
        };
        let write_error = match write_result {
            Ok(Ok(())) => None,
            Ok(Err(error)) => Some(anyhow::Error::new(error)),
            Err(error) => Some(
                anyhow::Error::new(error)
                    .context(format!("write timed out after {WRITER_IO_TIMEOUT:?}")),
            ),
        };
        let succeeded = write_error.is_none();
        if let Some(reason) = write_error {
            debug!(
                "AnyTLS session {} writer failed, closing: {}",
                session.seq, reason
            );
            let _ = session.terminal_error.set(crate::SharedError::fanout(
                crate::proxy::NodeFailure(reason.context("writer task write failed")).into(),
            ));
        }
        for command in &mut batch {
            match command {
                FrameCommand::Control {
                    cmd: CMD_SYN, sid, ..
                } if succeeded => {
                    session.start_synack_deadline(*sid, pre_write_activity);
                }
                FrameCommand::Control {
                    cmd: CMD_PSH, sid, ..
                } if succeeded => {
                    session.observe_request(*sid, false);
                }
                FrameCommand::Data {
                    sid, completion, ..
                } => {
                    if succeeded {
                        session.observe_request(*sid, true);
                    }
                    if let Some(completion) = completion.take() {
                        let _ = completion.send(succeeded);
                    }
                }
                _ => {}
            }
        }

        batch.clear();
        if !succeeded {
            session.close();
            break;
        }
        if session.is_closed() {
            break;
        }
    }
}

pub(super) async fn session_demux(session: Arc<AnyTlsSession>, mut read: BoxedReader) {
    let mut fail_reason: Option<anyhow::Error> = None;
    loop {
        let (cmd, sid, payload_len) = match read_frame_header(&mut read).await {
            Ok(header) => header,
            Err(e) => {
                debug!("AnyTLS session {} demux read failed: {}", session.seq, e);
                fail_reason = Some(anyhow::Error::new(e).context("demux read failed"));
                break;
            }
        };

        if cmd == CMD_PSH && payload_len != 0 {
            let sink = session.streams.lock().unwrap().get(&sid).cloned();
            match sink {
                Some(StreamSink::Tcp(_)) => {
                    let inbound = session.tcp_inbound.lock().get(&sid).cloned();
                    let Some(inbound) = inbound else {
                        session.end_stream(sid, false);
                        if let Err(e) = drain_frame_body(&mut read, payload_len).await {
                            fail_reason = Some(anyhow::Error::new(e).context("demux read failed"));
                            break;
                        }
                        session.rx_frame_seq.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    let (credit, budget_wait) = match session
                        .inbound_payload_budget
                        .acquire(&session, sid, payload_len)
                        .await
                    {
                        Ok(result) => result,
                        Err(e) => {
                            fail_reason = Some(
                                anyhow::Error::new(e).context("inbound payload budget closed"),
                            );
                            break;
                        }
                    };
                    let Some(credit) = credit else {
                        session.end_stream(sid, false);
                        if let Err(e) = complete_frame_body(
                            budget_wait.is_some(),
                            drain_frame_body(&mut read, payload_len),
                        )
                        .await
                        {
                            fail_reason = Some(anyhow::Error::new(e).context("demux read failed"));
                            break;
                        }
                        session.rx_frame_seq.fetch_add(1, Ordering::Relaxed);
                        drop(budget_wait);
                        continue;
                    };
                    if !session.tcp_sink_is_live(sid) {
                        drop(credit);
                        session.end_stream(sid, false);
                        if let Err(e) = complete_frame_body(
                            budget_wait.is_some(),
                            drain_frame_body(&mut read, payload_len),
                        )
                        .await
                        {
                            fail_reason = Some(anyhow::Error::new(e).context("demux read failed"));
                            break;
                        }
                        session.rx_frame_seq.fetch_add(1, Ordering::Relaxed);
                        drop(budget_wait);
                        continue;
                    }
                    let data = match complete_frame_body(
                        budget_wait.is_some(),
                        read_frame_body(&mut read, payload_len),
                    )
                    .await
                    {
                        Ok(data) => data,
                        Err(e) => {
                            fail_reason = Some(anyhow::Error::new(e).context("demux read failed"));
                            break;
                        }
                    };
                    session.rx_frame_seq.fetch_add(1, Ordering::Relaxed);
                    drop(budget_wait);
                    session
                        .dispatch_payload(sid, InboundPayload::for_tcp(data, credit, inbound))
                        .await;
                }
                Some(StreamSink::Uot(tx)) => {
                    let queue = match tx.try_reserve_owned() {
                        Ok(queue) => queue,
                        Err(_) => {
                            session.end_uot_stream(sid, true);
                            if let Err(e) = drain_frame_body(&mut read, payload_len).await {
                                fail_reason =
                                    Some(anyhow::Error::new(e).context("demux read failed"));
                                break;
                            }
                            session.rx_frame_seq.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                    };
                    let credit = match session.inbound_payload_budget.try_acquire(payload_len) {
                        Ok(credit) => credit,
                        Err(_) => {
                            drop(queue);
                            session.end_uot_stream(sid, true);
                            if let Err(e) = drain_frame_body(&mut read, payload_len).await {
                                fail_reason =
                                    Some(anyhow::Error::new(e).context("demux read failed"));
                                break;
                            }
                            session.rx_frame_seq.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                    };
                    let live = matches!(
                        session.streams.lock().unwrap().get(&sid),
                        Some(StreamSink::Uot(tx)) if !tx.is_closed()
                    );
                    if !live {
                        drop(queue);
                        drop(credit);
                        session.end_uot_stream(sid, true);
                        if let Err(e) = drain_frame_body(&mut read, payload_len).await {
                            fail_reason = Some(anyhow::Error::new(e).context("demux read failed"));
                            break;
                        }
                        session.rx_frame_seq.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let data = match read_frame_body(&mut read, payload_len).await {
                        Ok(data) => data,
                        Err(e) => {
                            fail_reason = Some(anyhow::Error::new(e).context("demux read failed"));
                            break;
                        }
                    };
                    session.rx_frame_seq.fetch_add(1, Ordering::Relaxed);
                    queue.send(StreamEvent::Data(InboundPayload::new(data, credit)));
                }
                None => {
                    debug!(
                        "AnyTLS session {} PSH for unknown sid={} ({} bytes)",
                        session.seq, sid, payload_len
                    );
                    if let Err(e) = drain_frame_body(&mut read, payload_len).await {
                        fail_reason = Some(anyhow::Error::new(e).context("demux read failed"));
                        break;
                    }
                    session.rx_frame_seq.fetch_add(1, Ordering::Relaxed);
                }
            }
            continue;
        }

        let retain_body = matches!(
            cmd,
            CMD_SYNACK | CMD_ALERT | CMD_SERVER_SETTINGS | CMD_UPDATE_PADDING_SCHEME
        );
        let data = if retain_body {
            match read_frame_body(&mut read, payload_len).await {
                Ok(data) => data,
                Err(e) => {
                    fail_reason = Some(anyhow::Error::new(e).context("demux read failed"));
                    break;
                }
            }
        } else {
            if let Err(e) = drain_frame_body(&mut read, payload_len).await {
                fail_reason = Some(anyhow::Error::new(e).context("demux read failed"));
                break;
            }
            Bytes::new()
        };

        session.rx_frame_seq.fetch_add(1, Ordering::Relaxed);
        match cmd {
            CMD_FIN => session.dispatch_fin(sid).await,
            CMD_SYNACK => {
                session.settle_syn_pending(sid);
                session.observe_synack(sid, data.is_empty());
                if !data.is_empty() {
                    let shown = &data[..data.len().min(MAX_STREAM_ERROR_SOURCE_BYTES)];
                    let suffix = if shown.len() == data.len() {
                        ""
                    } else {
                        " [truncated]"
                    };
                    let message: Arc<str> = Arc::from(format!(
                        "target refused: {}{suffix}",
                        String::from_utf8_lossy(shown)
                    ));
                    debug!(
                        "AnyTLS session {} sid={} remote dial error: {}",
                        session.seq, sid, message
                    );
                    let error = anyhow::Error::msg(message.to_string());
                    let error = if session.tcp_sink_is_live(sid) {
                        anyhow::Error::new(crate::proxy::TargetFailure(error))
                    } else {
                        anyhow::Error::new(crate::proxy::NodeFailure(error))
                    };
                    session
                        .dispatch_error(sid, crate::SharedError::new(error))
                        .await;
                }
            }
            CMD_HEART_REQUEST => {
                if session
                    .enqueue_control(CMD_HEART_RESPONSE, sid, bytes::Bytes::new())
                    .is_err()
                {
                    break;
                }
            }
            CMD_ALERT if !data.is_empty() => {
                let shown = &data[..data.len().min(MAX_STREAM_ERROR_SOURCE_BYTES)];
                let suffix = if shown.len() == data.len() {
                    ""
                } else {
                    " [truncated]"
                };
                let alert = String::from_utf8_lossy(shown);
                warn!(
                    "AnyTLS session {} alert from server: {}{suffix}",
                    session.seq, alert
                );
                fail_reason = Some(anyhow::anyhow!("server alert: {alert}{suffix}"));
                break;
            }
            CMD_SERVER_SETTINGS => {
                if let Some(supports_synack) = server_synack_setting(&data) {
                    session
                        .peer_supports_synack
                        .store(supports_synack, Ordering::Release);
                }
            }
            CMD_UPDATE_PADDING_SCHEME if !data.is_empty() => {
                if session.padding_state.update(&data) {
                    debug!(
                        session = session.seq,
                        md5 = %session.padding_state.snapshot().md5,
                        "AnyTLS padding scheme updated"
                    );
                } else {
                    debug!(
                        session = session.seq,
                        "AnyTLS server sent an invalid padding scheme"
                    );
                }
            }
            CMD_WASTE
            | CMD_SETTINGS
            | CMD_HEART_RESPONSE
            | CMD_SYN
            | CMD_PSH
            | CMD_ALERT
            | CMD_UPDATE_PADDING_SCHEME => {}
            other => {
                debug!(
                    "AnyTLS session {} ignoring unknown cmd {}",
                    session.seq, other
                );
            }
        }
    }
    match fail_reason {
        Some(e) => session.fail(e),
        None => session.close(),
    }
}

impl tokio::io::AsyncRead for AnyTlsStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        out: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.read_eof {
            return std::task::Poll::Ready(Ok(()));
        }
        if let Some(e) = this.read_err.take() {
            this.read_eof = true;
            this._permit.take();
            return std::task::Poll::Ready(Err(e));
        }

        let mut receive = this.receive.lock();
        let mut got_any = receive
            .read_buf
            .as_ref()
            .is_some_and(|data| receive.read_pos < data.len());
        loop {
            let n = receive.read_buf.as_ref().map_or(0, |data| {
                (data.len() - receive.read_pos).min(out.remaining())
            });
            if n > 0 {
                let data = receive.read_buf.as_ref().expect("read payload present");
                out.put_slice(&data[receive.read_pos..receive.read_pos + n]);
                data.note_progress();
                receive.read_pos += n;
            }
            if receive
                .read_buf
                .as_ref()
                .is_some_and(|data| receive.read_pos == data.len())
            {
                receive.read_buf = None;
                receive.read_pos = 0;
            }
            if out.remaining() == 0 {
                return std::task::Poll::Ready(Ok(()));
            }

            let next = if got_any {
                match receive.rx.try_recv() {
                    Ok(ev) => std::task::Poll::Ready(Some(ev)),
                    Err(tokio::sync::mpsc::error::TryRecvError::Empty) => std::task::Poll::Pending,
                    Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                        std::task::Poll::Ready(None)
                    }
                }
            } else {
                receive.rx.poll_recv(cx)
            };

            if matches!(next, std::task::Poll::Ready(Some(_))) {
                this.session.flush_overflow(this.sid);
            }
            match next {
                std::task::Poll::Ready(Some(StreamEvent::Data(data))) => {
                    receive.read_buf = Some(data);
                    got_any = true;
                }
                std::task::Poll::Ready(Some(StreamEvent::Error(e))) => {
                    receive.discard_payloads();
                    let killed = this.session.end_stream(this.sid, true);
                    let err = if killed {
                        std::io::Error::new(
                            std::io::ErrorKind::ConnectionReset,
                            "stream killed: slow consumer (HOL)",
                        )
                    } else {
                        std::io::Error::new(std::io::ErrorKind::ConnectionReset, e)
                    };

                    if got_any {
                        this.read_err = Some(err);
                        return std::task::Poll::Ready(Ok(()));
                    }
                    this.read_eof = true;
                    this._permit.take();
                    return std::task::Poll::Ready(Err(err));
                }
                std::task::Poll::Ready(Some(StreamEvent::Fin)) => {
                    receive.discard_payloads();
                    let killed = this.session.end_stream(this.sid, false);
                    if killed {
                        let err = std::io::Error::new(
                            std::io::ErrorKind::ConnectionReset,
                            "stream killed: slow consumer (HOL)",
                        );
                        if got_any {
                            this.read_err = Some(err);
                            return std::task::Poll::Ready(Ok(()));
                        }
                        this.read_eof = true;
                        this._permit.take();
                        return std::task::Poll::Ready(Err(err));
                    }
                    this.read_eof = true;
                    this._permit.take();
                    return std::task::Poll::Ready(Ok(()));
                }
                std::task::Poll::Ready(None) => {
                    receive.discard_payloads();
                    let killed = this.session.end_stream(this.sid, false);
                    let pending: Option<std::io::Error> =
                        if let Some(e) = this.session.terminal_error.get() {
                            Some(std::io::Error::new(
                                std::io::ErrorKind::ConnectionAborted,
                                e.clone(),
                            ))
                        } else if killed || receive.was_reset() {
                            Some(std::io::Error::new(
                                std::io::ErrorKind::ConnectionReset,
                                "stream reset: inbound payload budget",
                            ))
                        } else {
                            None
                        };
                    if let Some(err) = pending {
                        if got_any {
                            this.read_err = Some(err);
                            return std::task::Poll::Ready(Ok(()));
                        }
                        this.read_eof = true;
                        this._permit.take();
                        return std::task::Poll::Ready(Err(err));
                    }
                    this.read_eof = true;
                    this._permit.take();
                    return std::task::Poll::Ready(Ok(()));
                }
                std::task::Poll::Pending => {
                    return if got_any {
                        std::task::Poll::Ready(Ok(()))
                    } else {
                        std::task::Poll::Pending
                    };
                }
            }
        }
    }
}
