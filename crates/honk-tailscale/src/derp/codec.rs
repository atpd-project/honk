//! DERP v2 binary framing codec.

use std::io;

use bytes::{BufMut as _, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

/// Frame type identifiers defined by the DERP protocol.
pub const FRAME_SERVER_KEY: u8 = 0x01;
pub const FRAME_CLIENT_INFO: u8 = 0x02;
pub const FRAME_SERVER_INFO: u8 = 0x03;
pub const FRAME_SEND_PACKET: u8 = 0x04;
pub const FRAME_RECV_PACKET: u8 = 0x05;
pub const FRAME_KEEP_ALIVE: u8 = 0x06;
pub const FRAME_NOTE_PREFERRED: u8 = 0x07;
pub const FRAME_PEER_GONE: u8 = 0x08;
pub const FRAME_PING: u8 = 0x12;
pub const FRAME_PONG: u8 = 0x13;

pub const SERVER_KEY_MAGIC: [u8; 8] = [0x44, 0x45, 0x52, 0x50, 0xf0, 0x9f, 0x94, 0x91];
pub const MAX_DERP_FRAME_SIZE: usize = 1024 * 1024;

/// Decoded DERP wire frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DerpFrame {
    ServerKey([u8; 32]),
    ClientInfo {
        client_key: [u8; 32],
        payload: Bytes,
    },
    ServerInfo(Bytes),
    SendPacket {
        dst_key: [u8; 32],
        packet: Bytes,
    },
    RecvPacket {
        src_key: [u8; 32],
        packet: Bytes,
    },
    KeepAlive,
    NotePreferred(bool),
    PeerGone([u8; 32]),
    Ping([u8; 8]),
    Pong([u8; 8]),
    Unknown(u8, Bytes),
}

/// Encode a [`DerpFrame`] into wire format `[type: u8][len: u32 BE][payload]`.
pub fn encode_frame(frame: &DerpFrame) -> Vec<u8> {
    let mut out = BytesMut::with_capacity(64);
    match frame {
        DerpFrame::ServerKey(key) => {
            out.put_u8(FRAME_SERVER_KEY);
            out.put_u32((SERVER_KEY_MAGIC.len() + 32) as u32);
            out.put_slice(&SERVER_KEY_MAGIC);
            out.put_slice(key);
        }
        DerpFrame::ClientInfo {
            client_key,
            payload,
        } => {
            out.put_u8(FRAME_CLIENT_INFO);
            out.put_u32((32 + payload.len()) as u32);
            out.put_slice(client_key);
            out.put_slice(payload);
        }
        DerpFrame::ServerInfo(payload) => {
            out.put_u8(FRAME_SERVER_INFO);
            out.put_u32(payload.len() as u32);
            out.put_slice(payload);
        }
        DerpFrame::SendPacket { dst_key, packet } => {
            out.put_u8(FRAME_SEND_PACKET);
            out.put_u32((32 + packet.len()) as u32);
            out.put_slice(dst_key);
            out.put_slice(packet);
        }
        DerpFrame::RecvPacket { src_key, packet } => {
            out.put_u8(FRAME_RECV_PACKET);
            out.put_u32((32 + packet.len()) as u32);
            out.put_slice(src_key);
            out.put_slice(packet);
        }
        DerpFrame::KeepAlive => {
            out.put_u8(FRAME_KEEP_ALIVE);
            out.put_u32(0);
        }
        DerpFrame::NotePreferred(preferred) => {
            out.put_u8(FRAME_NOTE_PREFERRED);
            out.put_u32(1);
            out.put_u8(u8::from(*preferred));
        }
        DerpFrame::PeerGone(key) => {
            out.put_u8(FRAME_PEER_GONE);
            out.put_u32(32);
            out.put_slice(key);
        }
        DerpFrame::Ping(data) => {
            out.put_u8(FRAME_PING);
            out.put_u32(8);
            out.put_slice(data);
        }
        DerpFrame::Pong(data) => {
            out.put_u8(FRAME_PONG);
            out.put_u32(8);
            out.put_slice(data);
        }
        DerpFrame::Unknown(ty, payload) => {
            out.put_u8(*ty);
            out.put_u32(payload.len() as u32);
            out.put_slice(payload);
        }
    }
    out.to_vec()
}

/// Decode a single [`DerpFrame`] from type byte and payload slice.
pub fn decode_frame(frame_type: u8, payload: &[u8]) -> io::Result<DerpFrame> {
    match frame_type {
        FRAME_SERVER_KEY => {
            if payload.len() < 40 || payload[..8] != SERVER_KEY_MAGIC {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid DERP ServerKey frame",
                ));
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&payload[8..40]);
            Ok(DerpFrame::ServerKey(key))
        }
        FRAME_CLIENT_INFO => {
            if payload.len() < 32 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated DERP ClientInfo frame",
                ));
            }
            let mut client_key = [0u8; 32];
            client_key.copy_from_slice(&payload[..32]);
            Ok(DerpFrame::ClientInfo {
                client_key,
                payload: Bytes::copy_from_slice(&payload[32..]),
            })
        }
        FRAME_SERVER_INFO => Ok(DerpFrame::ServerInfo(Bytes::copy_from_slice(payload))),
        FRAME_SEND_PACKET => {
            if payload.len() < 32 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated DERP SendPacket frame",
                ));
            }
            let mut dst_key = [0u8; 32];
            dst_key.copy_from_slice(&payload[..32]);
            Ok(DerpFrame::SendPacket {
                dst_key,
                packet: Bytes::copy_from_slice(&payload[32..]),
            })
        }
        FRAME_RECV_PACKET => {
            if payload.len() < 32 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated DERP RecvPacket frame",
                ));
            }
            let mut src_key = [0u8; 32];
            src_key.copy_from_slice(&payload[..32]);
            Ok(DerpFrame::RecvPacket {
                src_key,
                packet: Bytes::copy_from_slice(&payload[32..]),
            })
        }
        FRAME_KEEP_ALIVE => Ok(DerpFrame::KeepAlive),
        FRAME_NOTE_PREFERRED => {
            if payload.len() != 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid DERP NotePreferred frame",
                ));
            }
            Ok(DerpFrame::NotePreferred(payload[0] != 0))
        }
        FRAME_PEER_GONE => {
            // Servers append a reason byte after the key; Go clients accept any length >= 32.
            let Some(key) = payload.first_chunk::<32>() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid DERP PeerGone frame",
                ));
            };
            let key = *key;
            Ok(DerpFrame::PeerGone(key))
        }
        FRAME_PING => {
            if payload.len() != 8 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid DERP Ping frame",
                ));
            }
            let mut ping = [0u8; 8];
            ping.copy_from_slice(payload);
            Ok(DerpFrame::Ping(ping))
        }
        FRAME_PONG => {
            if payload.len() != 8 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid DERP Pong frame",
                ));
            }
            let mut pong = [0u8; 8];
            pong.copy_from_slice(payload);
            Ok(DerpFrame::Pong(pong))
        }
        other => Ok(DerpFrame::Unknown(other, Bytes::copy_from_slice(payload))),
    }
}

/// Write a single encoded DERP frame to `stream`.
pub async fn write_frame<W: AsyncWrite + Unpin + ?Sized>(
    stream: &mut W,
    frame: &DerpFrame,
) -> io::Result<()> {
    let encoded = encode_frame(frame);
    stream.write_all(&encoded).await?;
    stream.flush().await
}

/// Read and decode a single DERP frame from `stream`.
pub async fn read_frame<R: AsyncRead + Unpin + ?Sized>(stream: &mut R) -> io::Result<DerpFrame> {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).await?;
    let frame_type = hdr[0];
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if len > MAX_DERP_FRAME_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("DERP frame length {len} exceeds maximum"),
        ));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await?;
    decode_frame(frame_type, &payload)
}
