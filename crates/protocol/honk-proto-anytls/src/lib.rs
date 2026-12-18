//! Pure AnyTLS wire framing, padding scheme, overflow state machine, writer queue,
//! and inbound payload retention primitives.

use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub mod inbound;
pub mod overflow;
pub mod padding;
pub mod writer;

pub use inbound::{
    FRAME_BODY_STALL_TIMEOUT, INBOUND_PAYLOAD_BUDGET, InboundPayload, StreamEvent, TcpInbound,
    TcpReceiveState, complete_frame_body,
};
pub use overflow::{
    OVERFLOW_EMERGENCY_WAIT, OVERFLOW_STALL_GRACE, OverflowAction, OverflowState, OverflowUsage,
    OverflowVictim, SESSION_OVERFLOW_HARD_CAP, StreamOverflow,
};
pub use padding::{PaddingInstruction, PaddingScheme, PaddingState, write_padded};
pub use writer::{
    DataPermit, FrameCommand, WRITER_BATCH_MAX_BYTES, WRITER_BATCH_MAX_FRAMES,
    WRITER_CONTROL_RESERVED, WRITER_DATA_BYTES_CAP, WRITER_IO_TIMEOUT, WRITER_QUEUE_CAP,
    WriterQueue, data_frame, seal_data_frame, write_batch,
};

pub const CMD_WASTE: u8 = 0;
pub const CMD_SYN: u8 = 1;
pub const CMD_PSH: u8 = 2;
pub const CMD_FIN: u8 = 3;
pub const CMD_SETTINGS: u8 = 4;
pub const CMD_ALERT: u8 = 5;
pub const CMD_UPDATE_PADDING_SCHEME: u8 = 6;
pub const CMD_SYNACK: u8 = 7;
pub const CMD_HEART_REQUEST: u8 = 8;
pub const CMD_HEART_RESPONSE: u8 = 9;
pub const CMD_SERVER_SETTINGS: u8 = 10;

pub const FRAME_HEADER_LEN: usize = 7;

/// sing-anytls defaults (`session/client.go`). honk applies a configured timeout as given, with no clamp.
pub const DEFAULT_IDLE_CHECK_INTERVAL_SECS: u64 = 30;
pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 30;
pub const CLIENT_NAME: &str = concat!("honk/", env!("CARGO_PKG_VERSION"));
pub const DEFAULT_PADDING_SCHEME: &[u8] = b"stop=8\n\
0=30-30\n\
1=100-400\n\
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n\
3=9-9,500-1000\n\
4=500-1000\n\
5=500-1000\n\
6=500-1000\n\
7=500-1000";

/// Reused v2 sessions must prove that a newly opened target is still live.
pub const SYNACK_TIMEOUT: Duration = Duration::from_secs(3);
/// A session that stays fully silent this long after a missed SYNACK is
/// retired together with its streams.
pub const SILENT_SESSION_GRACE: Duration = Duration::from_secs(10);

/// Per-stream demux queue depth (frames). A full queue parks frames in
/// the session overflow instead of blocking the demux.
pub const STREAM_QUEUE_CAP: usize = 64;
pub const MAX_STREAM_ERROR_SOURCE_BYTES: usize = 1024;
/// Per-session stream capacity: the semaphore is the single capacity truth.
pub const MAX_STREAMS_PER_SESSION: usize = 128;

pub fn authentication_payload(password: &str, padding: &PaddingScheme) -> Vec<u8> {
    let auth_key: [u8; 32] = Sha256::digest(password.as_bytes()).into();
    let padding_len = padding.auth_padding_len();
    let mut auth = vec![0u8; 34 + padding_len];
    auth[..32].copy_from_slice(&auth_key);
    auth[32..34].copy_from_slice(&(padding_len as u16).to_be_bytes());
    auth
}

pub fn server_synack_setting(data: &[u8]) -> Option<bool> {
    let mut value = None;
    for line in data.split(|byte| *byte == b'\n') {
        if let Some(version) = line.strip_prefix(b"v=") {
            value = Some(version);
        }
    }
    let version = std::str::from_utf8(value?).ok()?.parse::<i64>().ok()?;
    let version = u8::try_from(version).ok()?;
    Some(version >= 2)
}

/// Write a single AnyTLS frame.
pub async fn write_frame<W>(writer: &mut W, cmd: u8, sid: u32, data: &[u8]) -> std::io::Result<()>
where
    W: AsyncWriteExt + Unpin,
{
    let len = u16::try_from(data.len()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "AnyTLS frame payload exceeds 65535 bytes",
        )
    })?;
    let mut header = [0u8; FRAME_HEADER_LEN];
    header[0] = cmd;
    header[1..5].copy_from_slice(&sid.to_be_bytes());
    header[5..7].copy_from_slice(&len.to_be_bytes());
    writer.write_all(&header).await?;
    if !data.is_empty() {
        writer.write_all(data).await?;
    }
    Ok(())
}

pub async fn read_frame_header<R>(reader: &mut R) -> std::io::Result<(u8, u32, usize)>
where
    R: AsyncReadExt + Unpin,
{
    let mut header = [0u8; FRAME_HEADER_LEN];
    reader.read_exact(&mut header).await?;
    Ok((
        header[0],
        u32::from_be_bytes([header[1], header[2], header[3], header[4]]),
        u16::from_be_bytes([header[5], header[6]]) as usize,
    ))
}

/// Read `len` body bytes into a buffer of exactly that size and hand it out
/// frozen. `read_buf` fills spare capacity, so the body is not zeroed before
/// the read, and a full buffer freezes without a second allocation.
pub async fn read_frame_body<R>(reader: &mut R, len: usize) -> std::io::Result<bytes::Bytes>
where
    R: AsyncReadExt + Unpin,
{
    use bytes::BufMut;
    let mut body = bytes::BytesMut::with_capacity(len);
    while body.len() < len {
        let remaining = len - body.len();
        let n = reader.read_buf(&mut (&mut body).limit(remaining)).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "AnyTLS frame body ended early",
            ));
        }
    }
    Ok(body.freeze())
}

pub async fn drain_frame_body<R>(reader: &mut R, mut len: usize) -> std::io::Result<()>
where
    R: AsyncReadExt + Unpin,
{
    let mut scratch = [0u8; 4096];
    while len != 0 {
        let chunk = len.min(scratch.len());
        reader.read_exact(&mut scratch[..chunk]).await?;
        len -= chunk;
    }
    Ok(())
}

/// Read a single AnyTLS frame.
pub async fn read_frame<R>(reader: &mut R) -> std::io::Result<(u8, u32, Vec<u8>)>
where
    R: AsyncReadExt + Unpin,
{
    let (cmd, sid, len) = read_frame_header(reader).await?;
    let data = read_frame_body(reader, len).await?;
    Ok((cmd, sid, data.to_vec()))
}
