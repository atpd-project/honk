use super::{
    BodyChunks, CHUNK_MAX_LEN, GCM_TAG_LEN, RelayFence, Session, VmessSecurity,
    read_response_header,
};
use crate::proxy::{AsyncReadWrite, transport};
use futures_util::FutureExt;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub(super) async fn run(
    server: Box<dyn AsyncReadWrite>,
    client: &mut tokio::io::DuplexStream,
    (header_wire, session): (Vec<u8>, Session),
    pipe: &transport::relay_upload::Reader,
    uploaded: &mut Option<tokio::sync::oneshot::Sender<std::io::Result<()>>>,
    tail: &mut Vec<u8>,
    fence: Option<&RelayFence>,
) -> anyhow::Result<()> {
    let peer_end = transport::WsPeerEnd::for_stream(server.as_ref());
    let omitted = AtomicBool::new(false);
    let (mut server_read, mut server_write) = tokio::io::split(server);
    let (mut client_read, mut client_write) = tokio::io::split(client);

    let upload = async {
        if fence.is_some() {
            server_write.write_all(&header_wire).await?;
            server_write.flush().await?;
        } else {
            transport::write_request(&mut server_write, &header_wire).await?;
        }

        let security = session.security;
        let mut body = (security != VmessSecurity::Zero)
            .then(|| BodyChunks::for_session(&session, true))
            .transpose()?;
        const RELAY_PLAIN_CAP: usize = 4 * CHUNK_MAX_LEN;
        const RELAY_WIRE_CAP: usize = 4 * (CHUNK_MAX_LEN + 2 + GCM_TAG_LEN + 64);
        let mut buf = honk_transport::headroom::HeadroomBuffer::acquire(RELAY_PLAIN_CAP);
        let mut wire_buf = Vec::with_capacity(RELAY_WIRE_CAP);
        let mut relayed = 0u64;
        loop {
            let read_cap = if fence.is_some() || pipe.has_pending_request() {
                CHUNK_MAX_LEN
            } else {
                RELAY_PLAIN_CAP
            };
            buf.reset(0)?;
            let plain = buf.payload_mut(read_cap);
            let n = match client_read.read(plain).now_or_never() {
                Some(read) => read?,
                None => {
                    server_write.flush().await?;
                    if let Some(fence) = fence {
                        fence.advance(relayed);
                    }
                    // Wake with CHUNK_MAX_LEN so spans queued after parking are never batched across a gate.
                    client_read.read(buf.payload_mut(CHUNK_MAX_LEN)).await?
                }
            };
            if n == 0 {
                break;
            }
            buf.set_payload_len(n)?;
            relayed += n as u64;
            let bytes: &[u8] = if let Some(body) = &mut body {
                wire_buf.clear();
                for part in buf.as_slice().chunks(CHUNK_MAX_LEN) {
                    body.seal_chunk_into(part, &mut wire_buf)?;
                }
                &wire_buf
            } else {
                buf.as_slice()
            };
            let writer = &mut server_write;
            pipe.forward(relayed, |flush| async move {
                writer.write_all(bytes).await?;
                if flush {
                    writer.flush().await?;
                    if let Some(fence) = fence {
                        fence.advance(relayed);
                    }
                }
                Ok::<_, std::io::Error>(())
            })
            .await?;
        }
        if let Some(mut body) = body {
            let term = body.seal_chunk(&[])?;
            let mut remaining = term.as_slice();
            let result = transport::relay_upload::scope(async {
                server_write.write_all_buf(&mut remaining).await?;
                server_write.flush().await
            })
            .await;
            if let Err(error) = result {
                if peer_end
                    .as_ref()
                    .is_some_and(|proof| proof.omitted(&error, term.len() - remaining.len()))
                {
                    return Ok(true);
                }
                return Err(error.into());
            }
        } else {
            let _ = server_write.shutdown().await;
        }
        if let Some(fence) = fence {
            fence.advance(relayed);
        }
        if let Some(uploaded) = uploaded.take() {
            let _ = uploaded.send(Ok(()));
        }
        Ok::<bool, anyhow::Error>(false)
    };

    let download = async {
        let complete_header = read_response_header(&mut server_read, &session).await?;

        let mut body = (session.security != VmessSecurity::Zero)
            .then(|| BodyChunks::for_session(&session, false))
            .transpose()?;
        let mut raw_buf = vec![0u8; CHUNK_MAX_LEN];
        let marker = loop {
            let chunk = if let Some(chunks) = &mut body {
                let len_size = chunks.len_field_size();
                let mut len_buf = [0u8; 2 + GCM_TAG_LEN];
                let len_slice = &mut len_buf[..len_size];
                match server_read.read(len_slice).await? {
                    0 => break None,
                    n if n < len_size => {
                        server_read.read_exact(&mut len_slice[n..]).await?;
                    }
                    _ => {}
                }
                let tag_len = chunks.tag_len();
                let (chunk_len, padding_len) = chunks.decode_len_and_padding(len_slice)?;
                // size == AEAD overhead (or 0 for `none`) is the server's termination chunk
                // (AuthenticationReader.readInternal).
                if chunk_len == tag_len {
                    break peer_end
                        .is_some()
                        .then(|| (body.take().unwrap(), padding_len));
                }
                if !(chunk_len > tag_len && chunk_len <= CHUNK_MAX_LEN + tag_len) {
                    return Err(crate::proxy::NodeFailure(
                        anyhow::anyhow!("invalid VMess chunk size {chunk_len}")
                            .context("VMess response body"),
                    )
                    .into());
                }
                chunks
                    .read_chunk_padded(&mut server_read, chunk_len, padding_len)
                    .await?
            } else {
                let n = server_read.read(&mut raw_buf).await?;
                if n == 0 {
                    break None;
                }
                raw_buf[..n].to_vec()
            };
            let mut remaining = chunk.as_slice();
            while tail.is_empty() && !remaining.is_empty() {
                let write = std::future::poll_fn(|cx| {
                    match Pin::new(&mut client_write).poll_write(cx, remaining) {
                        Poll::Pending if omitted.load(Ordering::Relaxed) => Poll::Ready(None),
                        result => result.map(Some),
                    }
                })
                .await;
                let Some(write) = write else {
                    // Only the current record and the closed WS duplex can remain.
                    tail.reserve_exact(remaining.len() + 65536);
                    break;
                };
                let written = write?;
                if written == 0 {
                    return Err(std::io::Error::from(std::io::ErrorKind::WriteZero).into());
                }
                remaining = &remaining[written..];
            }
            tail.extend_from_slice(remaining);
        };
        if !omitted.load(Ordering::Relaxed) {
            client_write.shutdown().await?;
        }
        Ok::<_, anyhow::Error>((complete_header, marker))
    };

    let (peer_ended, (complete_header, marker)) = {
        let mut upload = std::pin::pin!(upload);
        let mut download = std::pin::pin!(download);
        tokio::select! {
            result = &mut upload => {
                let peer_ended = result?;
                if peer_ended {
                    omitted.store(true, Ordering::Relaxed);
                }
                // Repoll even if download last waited for space in the application duplex.
                (peer_ended, download.await?)
            }
            result = &mut download => {
                let response = result?;
                (upload.await?, response)
            }
        }
    };
    if peer_ended {
        if !complete_header {
            return Err(crate::proxy::NodeFailure(anyhow::anyhow!(
                "invalid VMess response header command length"
            ))
            .into());
        }
        if let Some((body, term_padding_len)) = marker
            && let Some((nonce, cipher)) = body.into_terminator()?
        {
            // Ordinary VMess readers accept the length alone as EOF. Only the
            // peer-close exception needs proof of the entire empty record.
            let mut tag = [0u8; GCM_TAG_LEN];
            server_read.read_exact(&mut tag).await?;
            cipher
                .open_in_place(&nonce, &mut [], &tag, b"")
                .map_err(|error| {
                    crate::proxy::NodeFailure(anyhow::anyhow!(
                        "VMess response terminator decrypt failed: {error}"
                    ))
                })?;
            if term_padding_len > 0 {
                let mut pad = [0u8; 64];
                server_read.read_exact(&mut pad[..term_padding_len]).await?;
            }
        }
    }
    Ok(())
}
