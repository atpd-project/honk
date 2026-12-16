use async_trait::async_trait;
use std::io;
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};

use super::{BodyChunks, CHUNK_MAX_LEN, GCM_TAG_LEN, Session, VmessSecurity, read_response_header};
use crate::proxy::{AsyncReadWrite, FramePoison, PacketRejection, PacketTransport};

struct VmessUdpWriter {
    stream: WriteHalf<Box<dyn AsyncReadWrite>>,
    pending_header: Option<Vec<u8>>,
    chunks: BodyChunks,
    tls_handoff: Option<bool>,
}

struct VmessUdpReader {
    stream: ReadHalf<Box<dyn AsyncReadWrite>>,
    session: Option<Session>,
    chunks: BodyChunks,
}

/// Native VMess `CMD_UDP=2` packet transport: one VMess chunk per UDP datagram.
pub(super) struct VmessPacketTransport {
    writer: tokio::sync::Mutex<VmessUdpWriter>,
    reader: tokio::sync::Mutex<VmessUdpReader>,
    poison: FramePoison,
    target: SocketAddr,
}

impl std::fmt::Debug for VmessPacketTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmessPacketTransport")
            .field("target", &self.target)
            .finish_non_exhaustive()
    }
}

impl VmessPacketTransport {
    pub(super) fn new(
        stream: Box<dyn AsyncReadWrite>,
        header_wire: Vec<u8>,
        session: Session,
        target: SocketAddr,
        tls_handoff: Option<bool>,
    ) -> anyhow::Result<Self> {
        let tx_chunks = BodyChunks::for_session(&session, true)?;
        let rx_chunks = BodyChunks::for_session(&session, false)?;
        let (read_half, write_half) = tokio::io::split(stream);
        Ok(Self {
            writer: tokio::sync::Mutex::new(VmessUdpWriter {
                stream: write_half,
                pending_header: Some(header_wire),
                chunks: tx_chunks,
                tls_handoff,
            }),
            reader: tokio::sync::Mutex::new(VmessUdpReader {
                stream: read_half,
                session: Some(session),
                chunks: rx_chunks,
            }),
            poison: FramePoison::default(),
            target,
        })
    }

    async fn send(
        &self,
        data: &[u8],
        current: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> io::Result<()> {
        if data.is_empty() || data.len() > CHUNK_MAX_LEN {
            return Err(PacketRejection::InvalidSize.into());
        }
        let mut writer = self.writer.lock().await;
        let framed = writer.chunks.seal_chunk(data)?;
        let combined;
        let frame: &[u8] = if let Some(header) = writer.pending_header.as_deref() {
            let mut buf = Vec::with_capacity(header.len() + framed.len());
            buf.extend_from_slice(header);
            buf.extend_from_slice(&framed);
            combined = buf;
            &combined
        } else {
            &framed
        };

        if let Some(current) = current {
            let tls_handoff = writer.tls_handoff.ok_or(PacketRejection::Policy)?;
            let VmessUdpWriter { stream, .. } = &mut *writer;
            self.poison
                .write_checked(stream, frame, None, tls_handoff, current)
                .await?;
            writer.pending_header = None;
            return Ok(());
        }
        let write = self.poison.begin(None)?;
        writer.stream.write_all(frame).await?;
        writer.stream.flush().await?;
        write.complete();
        writer.pending_header = None;
        Ok(())
    }
}

pub(super) fn packet_security(security: VmessSecurity) -> VmessSecurity {
    match security {
        // Native CMD_UDP=2 relies on chunk boundaries per datagram.
        VmessSecurity::Zero => VmessSecurity::None,
        other => other,
    }
}

#[async_trait]
impl PacketTransport for VmessPacketTransport {
    fn relay_addr(&self) -> SocketAddr {
        self.target
    }

    async fn send_packet(&self, data: &[u8]) -> io::Result<()> {
        self.send(data, None).await
    }

    async fn send_packet_confirmed(&self, data: &[u8]) -> io::Result<()> {
        self.send(data, None).await
    }

    async fn send_packet_checked(
        &self,
        data: &[u8],
        current: &(dyn Fn() -> bool + Send + Sync),
    ) -> io::Result<()> {
        self.send(data, Some(current)).await
    }

    async fn recv_packet(&self, output: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut reader = self.reader.lock().await;
        if let Some(session) = reader.session.take() {
            let VmessUdpReader { stream, .. } = &mut *reader;
            read_response_header(stream, &session)
                .await
                .map_err(io::Error::other)?;
        }
        let len_size = reader.chunks.len_field_size();
        let mut len_buf = [0u8; 2 + GCM_TAG_LEN];
        let len_slice = &mut len_buf[..len_size];
        reader.stream.read_exact(len_slice).await?;
        let (chunk_len, padding_len) = reader.chunks.decode_len_and_padding(len_slice)?;
        let tag_len = reader.chunks.tag_len();
        if chunk_len == tag_len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "VMess UDP stream closed",
            ));
        }
        if !(chunk_len > tag_len && chunk_len <= CHUNK_MAX_LEN + tag_len) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid VMess UDP chunk size {chunk_len}"),
            ));
        }
        let VmessUdpReader { stream, chunks, .. } = &mut *reader;
        let payload = chunks
            .read_chunk_padded(stream, chunk_len, padding_len)
            .await
            .map_err(io::Error::other)?;
        if payload.len() > output.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "VMess UDP datagram {} exceeds buffer {}",
                    payload.len(),
                    output.len()
                ),
            ));
        }
        output[..payload.len()].copy_from_slice(&payload);
        Ok((payload.len(), self.target))
    }
}
