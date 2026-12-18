use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::io::{AsyncWrite, AsyncWriteExt};

use crate::{CMD_PSH, FRAME_HEADER_LEN};

/// What one queued data frame holds until the writer has flushed it: a
/// frame slot and its payload's bytes. Dropped together with the command,
/// so a batch in flight still counts against both caps.
pub struct DataPermit {
    pub _frame: tokio::sync::OwnedSemaphorePermit,
    pub _bytes: tokio::sync::OwnedSemaphorePermit,
}

impl DataPermit {
    pub fn new(
        frame: tokio::sync::OwnedSemaphorePermit,
        bytes: tokio::sync::OwnedSemaphorePermit,
    ) -> Self {
        Self {
            _frame: frame,
            _bytes: bytes,
        }
    }
}

/// One ordered writer command. Data commands hold their frame and byte
/// permits until the writer has flushed the batch they rode in (bounded →
/// backpressure); control commands ride the reserved headroom so SYN/FIN
/// can never be starved by payload.
pub enum FrameCommand {
    /// A PSH frame, header included, serialized by [`data_frame`].
    Data {
        sid: u32,
        frame: bytes::Bytes,
        _permit: DataPermit,
        completion: Option<tokio::sync::oneshot::Sender<bool>>,
    },
    Control {
        cmd: u8,
        sid: u32,
        payload: bytes::Bytes,
    },
}

/// Serialize a PSH frame in the payload's one copy, so the writer can send
/// it without copying it again.
pub fn data_frame(sid: u32, payload: &[u8]) -> bytes::Bytes {
    let mut frame = bytes::BytesMut::with_capacity(FRAME_HEADER_LEN + payload.len());
    frame.extend_from_slice(&[0; FRAME_HEADER_LEN]);
    frame.extend_from_slice(payload);
    seal_data_frame(sid, frame)
}

/// Write the PSH header into the `FRAME_HEADER_LEN` bytes reserved at the
/// front of `frame`; the rest is the payload.
pub fn seal_data_frame(sid: u32, mut frame: bytes::BytesMut) -> bytes::Bytes {
    let len = frame.len() - FRAME_HEADER_LEN;
    frame[..FRAME_HEADER_LEN].copy_from_slice(&header(CMD_PSH, sid, len));
    frame.freeze()
}

fn header(cmd: u8, sid: u32, len: usize) -> [u8; FRAME_HEADER_LEN] {
    let len = u16::try_from(len).expect("AnyTLS frame payload fits u16");
    let mut header = [0; FRAME_HEADER_LEN];
    header[0] = cmd;
    header[1..5].copy_from_slice(&sid.to_be_bytes());
    header[5..].copy_from_slice(&len.to_be_bytes());
    header
}

impl FrameCommand {
    /// Serialized size (header + payload).
    pub fn wire_len(&self) -> usize {
        match self {
            FrameCommand::Data { frame, .. } => frame.len(),
            FrameCommand::Control { payload, .. } => FRAME_HEADER_LEN + payload.len(),
        }
    }

    /// Append the serialized frame to `buf`.
    pub fn encode_into(&self, buf: &mut bytes::BytesMut) {
        match self {
            FrameCommand::Data { frame, .. } => buf.extend_from_slice(frame),
            FrameCommand::Control { cmd, sid, payload } => {
                buf.extend_from_slice(&header(*cmd, *sid, payload.len()));
                buf.extend_from_slice(payload);
            }
        }
    }
}

/// TLS plaintext per record. Every `write_all` starts a new record.
const TLS_RECORD: usize = 16 * 1024;

/// Write `batch` in order with the TLS records one contiguous write would
/// produce. Unpadded, whole records of a data frame go out from the frame's
/// own buffer; `buf` only gathers control frames and the bytes of data
/// frames that do not fill a record of their own.
pub async fn write_batch<W: AsyncWrite + Unpin + ?Sized>(
    write: &mut W,
    batch: &[FrameCommand],
    buf: &mut bytes::BytesMut,
) -> std::io::Result<()> {
    buf.clear();
    for cmd in batch {
        let FrameCommand::Data { frame, .. } = cmd else {
            cmd.encode_into(buf);
            continue;
        };
        let head = (TLS_RECORD - buf.len() % TLS_RECORD) % TLS_RECORD;
        let direct = frame.len().saturating_sub(head) / TLS_RECORD * TLS_RECORD;
        if direct == 0 {
            buf.extend_from_slice(frame);
            continue;
        }
        buf.extend_from_slice(&frame[..head]);
        if !buf.is_empty() {
            write.write_all(buf).await?;
            buf.clear();
        }
        write.write_all(&frame[head..head + direct]).await?;
        buf.extend_from_slice(&frame[head + direct..]);
    }
    if !buf.is_empty() {
        write.write_all(buf).await?;
    }
    Ok(())
}

/// Total writer-queue depth (data + control headroom).
pub const WRITER_QUEUE_CAP: usize = 1024;
/// Slots reserved for control frames (SYN/FIN/HEART) — data can never
/// fill the queue past `WRITER_QUEUE_CAP - WRITER_CONTROL_RESERVED`.
pub const WRITER_CONTROL_RESERVED: usize = 128;
/// Payload bytes queued ahead of the TLS writer, per session.
pub const WRITER_DATA_BYTES_CAP: usize = 1024 * 1024;
/// sing-anytls bounds control writes at five seconds.
pub const WRITER_IO_TIMEOUT: Duration = Duration::from_secs(5);
/// Batch caps for the writer's opportunistic gather.
pub const WRITER_BATCH_MAX_FRAMES: usize = 64;
pub const WRITER_BATCH_MAX_BYTES: usize = 256 * 1024;

/// Session writer queue: every frame goes out in enqueue order through a
/// single task — no cross-stream mutex, and a cancelled caller can never
/// truncate a queued frame.
pub struct WriterQueue {
    pub queue: parking_lot::Mutex<VecDeque<FrameCommand>>,
    notify: tokio::sync::Notify,
    pub data_permits: Arc<tokio::sync::Semaphore>,
    pub data_bytes: Arc<tokio::sync::Semaphore>,
    closed: AtomicBool,
}

impl Default for WriterQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl WriterQueue {
    pub fn new() -> Self {
        Self {
            queue: parking_lot::Mutex::new(VecDeque::new()),
            notify: tokio::sync::Notify::new(),
            data_permits: Arc::new(tokio::sync::Semaphore::new(
                WRITER_QUEUE_CAP - WRITER_CONTROL_RESERVED,
            )),
            data_bytes: Arc::new(tokio::sync::Semaphore::new(WRITER_DATA_BYTES_CAP)),
            closed: AtomicBool::new(false),
        }
    }

    /// Push commands atomically as one batch (the SYN+PSH opening pair is
    /// never interleaved with another stream's frame).
    pub fn push_batch<const N: usize>(
        &self,
        cmds: [FrameCommand; N],
    ) -> Result<(), [FrameCommand; N]> {
        let mut queue = self.queue.lock();
        if self.closed.load(Ordering::Acquire) || queue.len().saturating_add(N) > WRITER_QUEUE_CAP {
            return Err(cmds);
        }
        queue.extend(cmds);
        drop(queue);
        self.notify.notify_one();
        Ok(())
    }

    pub async fn pop(&self) -> Option<FrameCommand> {
        loop {
            if let Some(cmd) = self.queue.lock().pop_front() {
                return Some(cmd);
            }
            if self.closed.load(Ordering::Acquire) {
                return None;
            }
            self.notify.notified().await;
        }
    }

    /// Move up to `max_frames` already-queued commands (staying under
    /// `max_bytes` of serialized payload) to the end of `out` without
    /// blocking.
    pub fn drain_available(
        &self,
        out: &mut Vec<FrameCommand>,
        max_frames: usize,
        max_bytes: usize,
    ) {
        let mut queue = self.queue.lock();
        let mut bytes = 0usize;
        let mut taken = 0usize;
        while taken < max_frames {
            let Some(front) = queue.front() else { break };
            let next = bytes + front.wire_len();
            if next > max_bytes {
                break;
            }
            bytes = next;
            out.push(queue.pop_front().expect("front checked"));
            taken += 1;
        }
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn close(&self) {
        let mut queue = self.queue.lock();
        self.closed.store(true, Ordering::Release);
        queue.clear();
        self.data_permits.close();
        self.data_bytes.close();
        drop(queue);
        self.notify.notify_one();
    }
}
