use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use bytes::{BufMut, Bytes, BytesMut};
use futures_util::task::AtomicWaker;
use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Notify, mpsc};

use crate::proxy::AsyncReadWrite;

const MAX_DATA_CHUNK: usize = 32 * 1024;
const YAMUX_INITIAL_WINDOW: u32 = 256 * 1024;
const YAMUX_WINDOW_REFRESH: u32 = YAMUX_INITIAL_WINDOW / 2;

const SMUX_VERSION: u8 = 1;
const SMUX_CMD_SYN: u8 = 0;
const SMUX_CMD_FIN: u8 = 1;
const SMUX_CMD_PSH: u8 = 2;
const SMUX_CMD_NOP: u8 = 3;

const YAMUX_VERSION: u8 = 0;
const YAMUX_TYPE_DATA: u8 = 0;
const YAMUX_TYPE_WINDOW_UPDATE: u8 = 1;
const YAMUX_TYPE_PING: u8 = 2;
const YAMUX_TYPE_GOAWAY: u8 = 3;

const YAMUX_FLAG_SYN: u16 = 1;
const YAMUX_FLAG_ACK: u16 = 2;
const YAMUX_FLAG_FIN: u16 = 4;
const YAMUX_FLAG_RST: u16 = 8;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum FrameProto {
    Smux,
    Yamux,
}

enum OutboundCmd {
    OpenStream { sid: u32 },
    Data { sid: u32, data: Bytes },
    WindowUpdate { sid: u32, delta: u32 },
    PingAck { opaque: u32 },
    Close { sid: u32, reset: bool },
}

struct StreamState {
    rx_tx: Mutex<Option<mpsc::Sender<io::Result<Bytes>>>>,
    send_window: AtomicU32,
    window_notify: Arc<Notify>,
    write_waker: AtomicWaker,
    peer_reset: AtomicBool,
}

pub(super) struct FrameMuxCore {
    proto: FrameProto,
    next_sid: AtomicU32,
    streams: Mutex<HashMap<u32, Arc<StreamState>>>,
    writer_tx: mpsc::UnboundedSender<OutboundCmd>,
    closed: AtomicBool,
    failure: crate::proxy::mux::CarrierFailure,
    driver: Mutex<Vec<tokio::task::AbortHandle>>,
    on_drain: Box<dyn Fn() + Send + Sync>,
    on_close: Box<dyn Fn() + Send + Sync>,
}

impl std::fmt::Debug for FrameMuxCore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FrameMuxCore")
            .field("proto", &self.proto)
            .finish_non_exhaustive()
    }
}

impl Drop for FrameMuxCore {
    fn drop(&mut self) {
        for handle in self.driver.get_mut().drain(..) {
            handle.abort();
        }
    }
}

impl FrameMuxCore {
    pub(super) fn spawn(
        proto: FrameProto,
        carrier: Box<dyn AsyncReadWrite>,
        failure: crate::proxy::mux::CarrierFailure,
        on_drain: impl Fn() + Send + Sync + 'static,
        on_close: impl Fn() + Send + Sync + 'static,
    ) -> Arc<Self> {
        let (writer_tx, writer_rx) = mpsc::unbounded_channel();
        let core = Arc::new(Self {
            proto,
            next_sid: AtomicU32::new(1),
            streams: Mutex::new(HashMap::new()),
            writer_tx,
            closed: AtomicBool::new(false),
            failure,
            driver: Mutex::new(Vec::new()),
            on_drain: Box::new(on_drain),
            on_close: Box::new(on_close),
        });
        let (rd, wr) = tokio::io::split(carrier);
        let core_r = Arc::clone(&core);
        let core_w = Arc::clone(&core);
        let r_handle = crate::runtime::spawn_owned(async move {
            core_r.read_loop(rd).await;
        });
        let w_handle = crate::runtime::spawn_owned(async move {
            core_w.write_loop(wr, writer_rx).await;
        });
        let mut handles = core.driver.lock();
        handles.extend(r_handle);
        handles.extend(w_handle);
        drop(handles);
        core
    }

    pub(super) fn abort_tasks(&self) {
        self.closed.store(true, Ordering::Release);
        for handle in self.driver.lock().drain(..) {
            handle.abort();
        }
        let mut streams = self.streams.lock();
        for (_, stream) in streams.drain() {
            stream.peer_reset.store(true, Ordering::Release);
            stream.window_notify.notify_waiters();
            stream.write_waker.wake();
        }
    }

    pub(super) fn open_stream(
        self: &Arc<Self>,
    ) -> io::Result<(
        FrameSendHalf,
        mpsc::Receiver<io::Result<Bytes>>,
        FrameRecvCredit,
    )> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mux session closed",
            ));
        }
        let sid = self.next_sid.fetch_add(2, Ordering::AcqRel);
        let (tx, rx) = mpsc::channel(64);
        let window_notify = Arc::new(Notify::new());
        let state = Arc::new(StreamState {
            rx_tx: Mutex::new(Some(tx)),
            send_window: AtomicU32::new(YAMUX_INITIAL_WINDOW),
            window_notify: Arc::clone(&window_notify),
            write_waker: AtomicWaker::new(),
            peer_reset: AtomicBool::new(false),
        });
        self.streams.lock().insert(sid, Arc::clone(&state));
        if self
            .writer_tx
            .send(OutboundCmd::OpenStream { sid })
            .is_err()
        {
            self.streams.lock().remove(&sid);
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mux writer closed",
            ));
        }
        let send = FrameSendHalf {
            core: Arc::clone(self),
            sid,
            state,
            closed: false,
        };
        let credit = FrameRecvCredit {
            core: Arc::clone(self),
            sid,
            consumed: 0,
        };
        Ok((send, rx, credit))
    }

    fn fail_carrier(&self, error: io::Error) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        let shared = self.failure.get_or_init(|| {
            crate::SharedError::fanout(crate::proxy::NodeFailure(error.into()).into())
        });
        let mut streams = self.streams.lock();
        for (_, stream) in streams.drain() {
            stream.peer_reset.store(true, Ordering::Release);
            stream.window_notify.notify_waiters();
            stream.write_waker.wake();
            if let Some(tx) = stream.rx_tx.lock().take() {
                let _ = tx.try_send(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    shared.clone(),
                )));
            }
        }
        drop(streams);
        (self.on_close)();
    }

    async fn write_loop(
        self: Arc<Self>,
        mut wr: tokio::io::WriteHalf<Box<dyn AsyncReadWrite>>,
        mut rx: mpsc::UnboundedReceiver<OutboundCmd>,
    ) {
        while let Some(cmd) = rx.recv().await {
            let mut batch = BytesMut::with_capacity(256);
            self.encode_cmd(&mut batch, cmd);
            while batch.len() < MAX_DATA_CHUNK
                && let Ok(next) = rx.try_recv()
            {
                self.encode_cmd(&mut batch, next);
            }
            if let Err(error) = wr.write_all(&batch).await {
                self.fail_carrier(error);
                return;
            }
            if let Err(error) = wr.flush().await {
                self.fail_carrier(error);
                return;
            }
        }
    }

    fn encode_cmd(&self, out: &mut BytesMut, cmd: OutboundCmd) {
        match (self.proto, cmd) {
            (FrameProto::Smux, OutboundCmd::OpenStream { sid }) => {
                push_smux_header(out, SMUX_CMD_SYN, 0, sid);
            }
            (FrameProto::Smux, OutboundCmd::Data { sid, data }) => {
                push_smux_header(out, SMUX_CMD_PSH, data.len() as u16, sid);
                out.extend_from_slice(&data);
            }
            (FrameProto::Smux, OutboundCmd::Close { sid, .. }) => {
                push_smux_header(out, SMUX_CMD_FIN, 0, sid);
            }
            (FrameProto::Smux, OutboundCmd::WindowUpdate { .. } | OutboundCmd::PingAck { .. }) => {}
            (FrameProto::Yamux, OutboundCmd::OpenStream { sid }) => {
                push_yamux_header(out, YAMUX_TYPE_WINDOW_UPDATE, YAMUX_FLAG_SYN, sid, 0);
            }
            (FrameProto::Yamux, OutboundCmd::Data { sid, data }) => {
                push_yamux_header(out, YAMUX_TYPE_DATA, 0, sid, data.len() as u32);
                out.extend_from_slice(&data);
            }
            (FrameProto::Yamux, OutboundCmd::WindowUpdate { sid, delta }) => {
                push_yamux_header(out, YAMUX_TYPE_WINDOW_UPDATE, 0, sid, delta);
            }
            (FrameProto::Yamux, OutboundCmd::PingAck { opaque }) => {
                push_yamux_header(out, YAMUX_TYPE_PING, YAMUX_FLAG_ACK, 0, opaque);
            }
            (FrameProto::Yamux, OutboundCmd::Close { sid, reset }) => {
                let flag = if reset {
                    YAMUX_FLAG_RST
                } else {
                    YAMUX_FLAG_FIN
                };
                push_yamux_header(out, YAMUX_TYPE_WINDOW_UPDATE, flag, sid, 0);
            }
        }
    }

    async fn read_loop(self: Arc<Self>, mut rd: tokio::io::ReadHalf<Box<dyn AsyncReadWrite>>) {
        let res = match self.proto {
            FrameProto::Smux => self.read_smux_loop(&mut rd).await,
            FrameProto::Yamux => self.read_yamux_loop(&mut rd).await,
        };
        if let Err(error) = res {
            self.fail_carrier(error);
        } else {
            self.closed.store(true, Ordering::Release);
            let mut streams = self.streams.lock();
            for (_, stream) in streams.drain() {
                stream.rx_tx.lock().take();
                stream.window_notify.notify_waiters();
                stream.write_waker.wake();
            }
            drop(streams);
            (self.on_close)();
        }
    }

    async fn read_smux_loop(
        &self,
        rd: &mut tokio::io::ReadHalf<Box<dyn AsyncReadWrite>>,
    ) -> io::Result<()> {
        let mut hdr = [0u8; 8];
        loop {
            match rd.read_exact(&mut hdr).await {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(e) => return Err(e),
            }
            if hdr[0] != SMUX_VERSION {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported smux version {}", hdr[0]),
                ));
            }
            let cmd = hdr[1];
            let len = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
            let sid = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
            let mut payload = vec![0u8; len];
            if len > 0 {
                rd.read_exact(&mut payload).await?;
            }
            match cmd {
                SMUX_CMD_NOP => {}
                SMUX_CMD_SYN => {}
                SMUX_CMD_PSH => {
                    if !payload.is_empty() {
                        let tx = self
                            .streams
                            .lock()
                            .get(&sid)
                            .and_then(|s| s.rx_tx.lock().clone());
                        if let Some(tx) = tx {
                            let _ = tx.send(Ok(Bytes::from(payload))).await;
                        }
                    }
                }
                SMUX_CMD_FIN => {
                    if let Some(stream) = self.streams.lock().get(&sid).cloned() {
                        stream.rx_tx.lock().take();
                        stream.window_notify.notify_waiters();
                        stream.write_waker.wake();
                    }
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unknown smux cmd {cmd}"),
                    ));
                }
            }
        }
    }

    async fn read_yamux_loop(
        &self,
        rd: &mut tokio::io::ReadHalf<Box<dyn AsyncReadWrite>>,
    ) -> io::Result<()> {
        let mut hdr = [0u8; 12];
        loop {
            match rd.read_exact(&mut hdr).await {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(e) => return Err(e),
            }
            if hdr[0] != YAMUX_VERSION {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported yamux version {}", hdr[0]),
                ));
            }
            let frame_type = hdr[1];
            let flags = u16::from_be_bytes([hdr[2], hdr[3]]);
            let sid = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
            let length = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);

            let payload = if frame_type == YAMUX_TYPE_DATA && length > 0 {
                let len = length as usize;
                if len > YAMUX_INITIAL_WINDOW as usize {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "yamux frame exceeds max window",
                    ));
                }
                let mut buf = vec![0u8; len];
                rd.read_exact(&mut buf).await?;
                Some(Bytes::from(buf))
            } else {
                None
            };

            match frame_type {
                YAMUX_TYPE_PING => {
                    if flags & YAMUX_FLAG_SYN != 0 {
                        let _ = self.writer_tx.send(OutboundCmd::PingAck { opaque: length });
                    }
                }
                YAMUX_TYPE_GOAWAY => {
                    if length != 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionReset,
                            format!("yamux GOAWAY error code {length}"),
                        ));
                    }
                    (self.on_drain)();
                    return Ok(());
                }
                YAMUX_TYPE_DATA => {
                    let tx = self
                        .streams
                        .lock()
                        .get(&sid)
                        .and_then(|s| s.rx_tx.lock().clone());
                    if let Some(data) = payload
                        && !data.is_empty()
                        && let Some(tx) = tx
                    {
                        let _ = tx.send(Ok(data)).await;
                    }
                }
                YAMUX_TYPE_WINDOW_UPDATE => {
                    if length > 0
                        && let Some(stream) = self.streams.lock().get(&sid).cloned()
                    {
                        stream.send_window.fetch_add(length, Ordering::AcqRel);
                        stream.window_notify.notify_waiters();
                        stream.write_waker.wake();
                    }
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unknown yamux frame type {frame_type}"),
                    ));
                }
            }

            if flags & YAMUX_FLAG_RST != 0 {
                if let Some(stream) = self.streams.lock().remove(&sid) {
                    stream.peer_reset.store(true, Ordering::Release);
                    stream.window_notify.notify_waiters();
                    stream.write_waker.wake();
                    if let Some(tx) = stream.rx_tx.lock().take() {
                        let _ = tx.try_send(Err(io::Error::new(
                            io::ErrorKind::ConnectionReset,
                            "yamux stream reset by peer",
                        )));
                    }
                }
            } else if flags & YAMUX_FLAG_FIN != 0
                && let Some(stream) = self.streams.lock().get(&sid).cloned()
            {
                stream.rx_tx.lock().take();
                stream.window_notify.notify_waiters();
                stream.write_waker.wake();
            }
        }
    }
}

fn push_smux_header(out: &mut BytesMut, cmd: u8, len: u16, sid: u32) {
    out.put_u8(SMUX_VERSION);
    out.put_u8(cmd);
    out.put_u16_le(len);
    out.put_u32_le(sid);
}

fn push_yamux_header(out: &mut BytesMut, frame_type: u8, flags: u16, sid: u32, length: u32) {
    out.put_u8(YAMUX_VERSION);
    out.put_u8(frame_type);
    out.put_u16(flags);
    out.put_u32(sid);
    out.put_u32(length);
}

pub(super) struct FrameRecvCredit {
    core: Arc<FrameMuxCore>,
    sid: u32,
    consumed: u32,
}

impl FrameRecvCredit {
    pub(super) fn release(&mut self, bytes: usize) {
        if self.core.proto != FrameProto::Yamux {
            return;
        }
        self.consumed = self.consumed.saturating_add(bytes as u32);
        if self.consumed >= YAMUX_WINDOW_REFRESH {
            let delta = self.consumed;
            self.consumed = 0;
            let _ = self.core.writer_tx.send(OutboundCmd::WindowUpdate {
                sid: self.sid,
                delta,
            });
        }
    }
}

pub(super) struct FrameSendHalf {
    core: Arc<FrameMuxCore>,
    sid: u32,
    state: Arc<StreamState>,
    closed: bool,
}

impl FrameSendHalf {
    pub(super) async fn send_all(&mut self, mut data: Bytes) -> io::Result<()> {
        while !data.is_empty() {
            if self.closed || self.state.peer_reset.load(Ordering::Acquire) {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "mux stream closed",
                ));
            }
            if let Some(shared) = self.core.failure.get() {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    shared.clone(),
                ));
            }
            let max_chunk = if self.core.proto == FrameProto::Yamux {
                loop {
                    let cur = self.state.send_window.load(Ordering::Acquire);
                    if cur > 0 {
                        let take = (data.len() as u32).min(MAX_DATA_CHUNK as u32).min(cur);
                        if self
                            .state
                            .send_window
                            .compare_exchange(cur, cur - take, Ordering::AcqRel, Ordering::Acquire)
                            .is_ok()
                        {
                            break take as usize;
                        }
                    } else {
                        if self.state.peer_reset.load(Ordering::Acquire)
                            || self.core.closed.load(Ordering::Acquire)
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "mux stream closed",
                            ));
                        }
                        self.state.window_notify.notified().await;
                    }
                }
            } else {
                data.len().min(MAX_DATA_CHUNK)
            };
            let chunk = data.split_to(max_chunk);
            self.core
                .writer_tx
                .send(OutboundCmd::Data {
                    sid: self.sid,
                    data: chunk,
                })
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "mux writer closed"))?;
        }
        Ok(())
    }

    pub(super) fn try_write(
        &mut self,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> Option<io::Result<usize>> {
        if self.closed || self.state.peer_reset.load(Ordering::Acquire) {
            return Some(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mux stream closed",
            )));
        }
        if let Some(shared) = self.core.failure.get() {
            return Some(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                shared.clone(),
            )));
        }
        if data.is_empty() {
            return Some(Ok(0));
        }
        let take = if self.core.proto == FrameProto::Yamux {
            let mut available = self.state.send_window.load(Ordering::Acquire);
            if available == 0 {
                self.state.write_waker.register(cx.waker());
                available = self.state.send_window.load(Ordering::Acquire);
                if available == 0 {
                    if self.state.peer_reset.load(Ordering::Acquire)
                        || self.core.closed.load(Ordering::Acquire)
                    {
                        return Some(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "mux stream closed",
                        )));
                    }
                    return None;
                }
            }
            let want = (data.len() as u32)
                .min(MAX_DATA_CHUNK as u32)
                .min(available);
            if self
                .state
                .send_window
                .compare_exchange(
                    available,
                    available - want,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_err()
            {
                cx.waker().wake_by_ref();
                return None;
            }
            want as usize
        } else {
            data.len().min(MAX_DATA_CHUNK)
        };
        let chunk = Bytes::copy_from_slice(&data[..take]);
        if self
            .core
            .writer_tx
            .send(OutboundCmd::Data {
                sid: self.sid,
                data: chunk,
            })
            .is_err()
        {
            return Some(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mux writer closed",
            )));
        }
        Some(Ok(take))
    }

    pub(super) fn finish(&mut self) {
        if !self.closed {
            self.closed = true;
            if self.state.rx_tx.lock().is_none() {
                self.core.streams.lock().remove(&self.sid);
            }
            let _ = self.core.writer_tx.send(OutboundCmd::Close {
                sid: self.sid,
                reset: false,
            });
        }
    }
}

impl Drop for FrameSendHalf {
    fn drop(&mut self) {
        if !self.closed {
            self.core.streams.lock().remove(&self.sid);
            let _ = self.core.writer_tx.send(OutboundCmd::Close {
                sid: self.sid,
                reset: true,
            });
        }
    }
}
