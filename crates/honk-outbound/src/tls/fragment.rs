//! TLS ClientHello & record fragmentation matching `sing-box` `tlsfragment`.
//!
//! Splits outbound TLS ClientHello packets across multiple TCP writes (and/or
//! multiple TLS handshake records when `record_fragment` is enabled) before
//! delegating to normal encrypted I/O. Zero-allocation pass-through whenever
//! disabled.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::record13::PipelineTcp;

const RECORD_HEADER_LEN: usize = 5;
const HANDSHAKE_HEADER_LEN: usize = 6;
const RANDOM_DATA_LEN: usize = 32;
const SESSION_ID_HEADER_LEN: usize = 1;
const CIPHER_SUITE_HEADER_LEN: usize = 2;
const COMPRESS_METHOD_HEADER_LEN: usize = 1;
const EXTENSIONS_HEADER_LEN: usize = 2;
const EXTENSION_HEADER_LEN: usize = 4;
const SNI_EXTENSION_HEADER_LEN: usize = 5;
const DUMMY_CCS_RECORD_LEN: usize = 6;

const CONTENT_CHANGE_CIPHER_SPEC: u8 = 20;
const CONTENT_HANDSHAKE: u8 = 22;
const HANDSHAKE_CLIENT_HELLO: u8 = 1;
const EXT_SERVER_NAME: u16 = 0;
const SNI_DNS_HOSTNAME: u8 = 0;

static GLOBAL_FRAGMENT_ENABLED: AtomicBool = AtomicBool::new(false);
// Packed [min_len: u16 | max_len: u16 | min_ms: u16 | max_ms: u16].
static GLOBAL_FRAGMENT_PARAMS: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct NodeFragmentPolicy {
    pub fragment: bool,
    pub fallback_delay_ms: Option<u64>,
    pub record_fragment: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct FragmentPolicy {
    pub packet_fragment: bool,
    pub record_fragment: bool,
    pub length_range: Option<(usize, usize)>,
    pub interval_ms: (u64, u64),
}

impl FragmentPolicy {
    pub(crate) fn is_active(self) -> bool {
        self.packet_fragment || self.record_fragment
    }
}

impl NodeFragmentPolicy {
    pub(crate) fn merge(self, global: FragmentPolicy) -> FragmentPolicy {
        let packet_fragment = self.fragment || (!self.record_fragment && global.packet_fragment);
        let record_fragment = self.record_fragment || global.record_fragment;
        let interval_ms = match self.fallback_delay_ms {
            Some(ms) => (ms.min(30_000), ms.min(30_000)),
            None => global.interval_ms,
        };
        FragmentPolicy {
            packet_fragment,
            record_fragment,
            length_range: if self.fragment {
                None
            } else {
                global.length_range
            },
            interval_ms,
        }
    }

    pub(crate) fn from_tls_options(tls: &honk_config::node::TlsOptions) -> Self {
        let fallback_delay_ms = tls.fragment_fallback_delay.as_deref().and_then(|raw| {
            honk_config::node::parse_tls_fragment_fallback_delay_ms(raw)
                .ok()
                .flatten()
        });
        Self {
            fragment: tls.fragment,
            fallback_delay_ms,
            record_fragment: tls.record_fragment,
        }
    }
}

fn pack_params(length: Option<(usize, usize)>, interval: Option<(u64, u64)>) -> u64 {
    let (min_l, max_l) = length.unwrap_or((0, 0));
    let (min_ms, max_ms) = interval.unwrap_or((0, 0));
    ((min_l.min(u16::MAX as usize) as u64) << 48)
        | ((max_l.min(u16::MAX as usize) as u64) << 32)
        | ((min_ms.min(u16::MAX as u64) & 0xffff) << 16)
        | (max_ms.min(u16::MAX as u64) & 0xffff)
}

fn unpack_params(packed: u64) -> (Option<(usize, usize)>, (u64, u64)) {
    let min_l = ((packed >> 48) & 0xffff) as usize;
    let max_l = ((packed >> 32) & 0xffff) as usize;
    let min_ms = (packed >> 16) & 0xffff;
    let max_ms = packed & 0xffff;
    let len = (min_l > 0 && min_l <= max_l).then_some((min_l, max_l));
    let interval = if min_ms <= max_ms {
        (min_ms, max_ms)
    } else {
        (max_ms, min_ms)
    };
    (len, interval)
}

/// Update global TLS ClientHello fragmentation policy from `ExperimentalRuntimeConfig`.
pub fn set_tls_fragment(enabled: bool, length: &str, interval: &str) {
    let parsed_len = honk_config::node::parse_tls_fragment_length(length)
        .ok()
        .flatten();
    let parsed_interval = honk_config::node::parse_tls_fragment_interval_ms(interval)
        .ok()
        .flatten();
    GLOBAL_FRAGMENT_PARAMS.store(pack_params(parsed_len, parsed_interval), Ordering::Release);
    GLOBAL_FRAGMENT_ENABLED.store(enabled, Ordering::Release);
    tracing::debug!(
        enabled,
        ?parsed_len,
        ?parsed_interval,
        "Updated global TLS fragment policy"
    );
}

pub(crate) fn global_fragment_policy() -> FragmentPolicy {
    let enabled = GLOBAL_FRAGMENT_ENABLED.load(Ordering::Acquire);
    let (length_range, interval_ms) = unpack_params(GLOBAL_FRAGMENT_PARAMS.load(Ordering::Acquire));
    FragmentPolicy {
        packet_fragment: enabled,
        record_fragment: false,
        length_range,
        interval_ms,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ServerNameSpan {
    pub index: usize,
    pub len: usize,
    pub server_name: String,
}

/// Locate the SNI host_name span inside a TLS ClientHello record (`content_type == 22`, `handshake == 1`).
pub(crate) fn index_tls_server_name(payload: &[u8]) -> Option<ServerNameSpan> {
    if payload.len() < RECORD_HEADER_LEN || payload[0] != CONTENT_HANDSHAKE {
        return None;
    }
    let segment_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    if payload.len() < RECORD_HEADER_LEN + segment_len {
        return None;
    }
    let mut span =
        index_sni_from_handshake(&payload[RECORD_HEADER_LEN..RECORD_HEADER_LEN + segment_len])?;
    span.index += RECORD_HEADER_LEN;
    Some(span)
}

fn index_sni_from_handshake(hs: &[u8]) -> Option<ServerNameSpan> {
    if hs.len() < HANDSHAKE_HEADER_LEN + RANDOM_DATA_LEN + SESSION_ID_HEADER_LEN {
        return None;
    }
    if hs[0] != HANDSHAKE_CLIENT_HELLO {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    if hs[4..].len() != hs_len {
        return None;
    }
    let tls_ver = u16::from_be_bytes([hs[4], hs[5]]);
    if (tls_ver & 0xfffc) != 0x0300 && tls_ver != 0x0304 {
        return None;
    }
    let session_id_len = hs[38] as usize;
    let mut cur = HANDSHAKE_HEADER_LEN + RANDOM_DATA_LEN + SESSION_ID_HEADER_LEN + session_id_len;
    if hs.len() < cur + CIPHER_SUITE_HEADER_LEN {
        return None;
    }
    let cs_len = u16::from_be_bytes([hs[cur], hs[cur + 1]]) as usize;
    cur += CIPHER_SUITE_HEADER_LEN + cs_len;
    if hs.len() < cur + COMPRESS_METHOD_HEADER_LEN {
        return None;
    }
    let comp_len = hs[cur] as usize;
    cur += COMPRESS_METHOD_HEADER_LEN + comp_len;
    if hs.len() < cur {
        return None;
    }
    let mut span = index_sni_from_extensions(&hs[cur..])?;
    span.index += cur;
    Some(span)
}

fn index_sni_from_extensions(mut exs: &[u8]) -> Option<ServerNameSpan> {
    if exs.len() < EXTENSIONS_HEADER_LEN {
        return None;
    }
    let exs_len = u16::from_be_bytes([exs[0], exs[1]]) as usize;
    exs = &exs[EXTENSIONS_HEADER_LEN..];
    if exs.len() < exs_len {
        return None;
    }
    exs = &exs[..exs_len];
    let mut cur = EXTENSIONS_HEADER_LEN;
    while !exs.is_empty() {
        if exs.len() < EXTENSION_HEADER_LEN {
            return None;
        }
        let ex_type = u16::from_be_bytes([exs[0], exs[1]]);
        let ex_len = u16::from_be_bytes([exs[2], exs[3]]) as usize;
        if exs.len() < EXTENSION_HEADER_LEN + ex_len {
            return None;
        }
        let sex = &exs[EXTENSION_HEADER_LEN..EXTENSION_HEADER_LEN + ex_len];
        if ex_type == EXT_SERVER_NAME {
            if sex.len() < SNI_EXTENSION_HEADER_LEN || sex[2] != SNI_DNS_HOSTNAME {
                return None;
            }
            let sni_len = u16::from_be_bytes([sex[3], sex[4]]) as usize;
            let name_bytes = &sex[SNI_EXTENSION_HEADER_LEN..];
            if name_bytes.len() < sni_len {
                return None;
            }
            let server_name = std::str::from_utf8(&name_bytes[..sni_len]).ok()?.to_owned();
            return Some(ServerNameSpan {
                index: cur + EXTENSION_HEADER_LEN + SNI_EXTENSION_HEADER_LEN,
                len: sni_len,
                server_name,
            });
        }
        exs = &exs[EXTENSION_HEADER_LEN + ex_len..];
        cur += EXTENSION_HEADER_LEN + ex_len;
    }
    None
}

pub(crate) fn is_dummy_ccs(payload: &[u8]) -> bool {
    if payload.len() < DUMMY_CCS_RECORD_LEN || payload[0] != CONTENT_CHANGE_CIPHER_SPEC {
        return false;
    }
    let tls_ver = u16::from_be_bytes([payload[1], payload[2]]);
    ((tls_ver & 0xfffc) == 0x0300 || tls_ver == 0x0304)
        && payload[3] == 0x00
        && payload[4] == 0x01
        && payload[5] == 0x01
}

fn random_in_range(min: usize, max: usize) -> usize {
    if min >= max {
        min
    } else {
        rand::random_range(min..=max)
    }
}

fn sni_split_indices(record_len: usize, sni: &ServerNameSpan) -> Vec<usize> {
    let mut points = Vec::new();
    let mut cur = sni.index;
    for label in sni.server_name.split('.') {
        if !label.is_empty() {
            let cut = cur + random_in_range(0, label.len() - 1);
            if cut > RECORD_HEADER_LEN && cut < record_len && points.last().copied() != Some(cut) {
                points.push(cut);
            }
        }
        cur += label.len() + 1;
    }
    if points.is_empty() && sni.len > 1 {
        let mid = sni.index + sni.len / 2;
        if mid > RECORD_HEADER_LEN && mid < record_len {
            points.push(mid);
        }
    }
    points
}

fn length_split_indices(
    start: usize,
    end: usize,
    (min_len, max_len): (usize, usize),
) -> Vec<usize> {
    let mut points = Vec::new();
    let mut cur = start;
    while cur < end {
        let step = random_in_range(min_len, max_len).max(1);
        let next = cur.saturating_add(step);
        if next >= end {
            break;
        }
        points.push(next);
        cur = next;
    }
    points
}

fn build_client_hello_chunks(
    payload: &[u8],
    prefix_len: usize,
    sni: &ServerNameSpan,
    policy: FragmentPolicy,
) -> Vec<Vec<u8>> {
    let hello = &payload[prefix_len..];
    let record_len = RECORD_HEADER_LEN + u16::from_be_bytes([hello[3], hello[4]]) as usize;
    let record = &hello[..record_len];
    let trailing = &hello[record_len..];

    let splits = match policy.length_range {
        Some(range) => length_split_indices(RECORD_HEADER_LEN, record_len, range),
        None => sni_split_indices(record_len, sni),
    };
    if splits.is_empty() {
        return vec![payload.to_vec()];
    }

    let mut chunks = Vec::with_capacity(splits.len() + 1);
    let mut coalesced = Vec::new();
    for i in 0..=splits.len() {
        let mut chunk = if policy.record_fragment {
            let frag = if i == 0 {
                &record[RECORD_HEADER_LEN..splits[0]]
            } else if i == splits.len() {
                &record[splits[i - 1]..]
            } else {
                &record[splits[i - 1]..splits[i]]
            };
            let mut framed = Vec::with_capacity(
                if i == 0 { prefix_len } else { 0 }
                    + RECORD_HEADER_LEN
                    + frag.len()
                    + if i == splits.len() { trailing.len() } else { 0 },
            );
            if i == 0 && prefix_len > 0 {
                framed.extend_from_slice(&payload[..prefix_len]);
            }
            framed.extend_from_slice(&record[..3]);
            framed.extend_from_slice(&(frag.len() as u16).to_be_bytes());
            framed.extend_from_slice(frag);
            if i == splits.len() && !trailing.is_empty() {
                framed.extend_from_slice(trailing);
            }
            framed
        } else if i == 0 {
            payload[..prefix_len + splits[0]].to_vec()
        } else if i == splits.len() {
            payload[prefix_len + splits[i - 1]..].to_vec()
        } else {
            record[splits[i - 1]..splits[i]].to_vec()
        };

        if policy.packet_fragment {
            chunks.push(chunk);
        } else {
            coalesced.append(&mut chunk);
        }
    }
    if !policy.packet_fragment && !coalesced.is_empty() {
        chunks.push(coalesced);
    }
    chunks
}

pub(crate) struct FragmentWriter {
    policy: FragmentPolicy,
    first_hello_written: bool,
    dummy_ccs_written: bool,
    finished: bool,
    queue: VecDeque<Vec<u8>>,
    chunk_offset: usize,
    pending_flush: bool,
    delay: Option<Pin<Box<tokio::time::Sleep>>>,
    orig_len: usize,
}

impl std::fmt::Debug for FragmentWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FragmentWriter")
            .field("active", &self.policy.is_active())
            .field("finished", &self.finished)
            .finish()
    }
}

impl FragmentWriter {
    pub(crate) fn new(policy: FragmentPolicy) -> Self {
        Self {
            policy,
            first_hello_written: false,
            dummy_ccs_written: false,
            finished: !policy.is_active(),
            queue: VecDeque::new(),
            chunk_offset: 0,
            pending_flush: false,
            delay: None,
            orig_len: 0,
        }
    }

    fn enqueue_next_delay(&mut self) {
        let (min_ms, max_ms) = self.policy.interval_ms;
        let ms = if max_ms > 0 {
            random_in_range(min_ms as usize, max_ms as usize) as u64
        } else {
            0
        };
        if ms > 0 {
            self.delay = Some(Box::pin(tokio::time::sleep(Duration::from_millis(ms))));
        }
    }

    pub(crate) fn drain_queue<S: AsyncWrite + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        inner: &mut S,
    ) -> Poll<io::Result<()>> {
        while !self.queue.is_empty() || self.pending_flush || self.delay.is_some() {
            if let Some(delay) = self.delay.as_mut() {
                match delay.as_mut().poll(cx) {
                    Poll::Ready(()) => self.delay = None,
                    Poll::Pending => return Poll::Pending,
                }
            }
            if self.pending_flush {
                match Pin::new(&mut *inner).poll_flush(cx) {
                    Poll::Ready(Ok(())) => {
                        self.pending_flush = false;
                        if !self.queue.is_empty() {
                            self.enqueue_next_delay();
                        }
                        continue;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            let Some(front) = self.queue.front() else {
                break;
            };
            match Pin::new(&mut *inner).poll_write(cx, &front[self.chunk_offset..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write TLS fragment",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.chunk_offset += n;
                    if self.chunk_offset >= front.len() {
                        self.queue.pop_front();
                        self.chunk_offset = 0;
                        if !self.queue.is_empty() {
                            self.pending_flush = true;
                        }
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }

    pub(crate) fn poll_write<S: AsyncWrite + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        inner: &mut S,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.queue.is_empty() || self.pending_flush || self.delay.is_some() {
            match self.drain_queue(cx, inner) {
                Poll::Ready(Ok(())) => return Poll::Ready(Ok(self.orig_len)),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }

        if self.finished || buf.is_empty() {
            return Pin::new(inner).poll_write(cx, buf);
        }

        let mut prefix_len = 0usize;
        if !self.first_hello_written {
            let Some(sni) = index_tls_server_name(buf) else {
                self.finished = true;
                return Pin::new(inner).poll_write(cx, buf);
            };
            self.first_hello_written = true;
            let chunks = build_client_hello_chunks(buf, 0, &sni, self.policy);
            self.queue = chunks.into();
            self.orig_len = buf.len();
        } else {
            if !self.dummy_ccs_written && is_dummy_ccs(buf) {
                self.dummy_ccs_written = true;
                if buf.len() == DUMMY_CCS_RECORD_LEN {
                    return Pin::new(inner).poll_write(cx, buf);
                }
                prefix_len = DUMMY_CCS_RECORD_LEN;
            }
            self.finished = true;
            let Some(sni) = index_tls_server_name(&buf[prefix_len..]) else {
                return Pin::new(inner).poll_write(cx, buf);
            };
            let chunks = build_client_hello_chunks(buf, prefix_len, &sni, self.policy);
            self.queue = chunks.into();
            self.orig_len = buf.len();
        }

        match self.drain_queue(cx, inner) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(self.orig_len)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Async stream wrapper that applies TLS ClientHello fragmentation while active.
#[derive(Debug)]
pub struct FragmentStream<S> {
    inner: S,
    writer: FragmentWriter,
}

impl<S> FragmentStream<S> {
    pub(crate) fn new(inner: S, policy: FragmentPolicy) -> Self {
        Self {
            inner,
            writer: FragmentWriter::new(policy),
        }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S> Deref for FragmentStream<S> {
    type Target = S;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl<S> DerefMut for FragmentStream<S> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

impl<S: PipelineTcp> PipelineTcp for FragmentStream<S> {
    fn pipeline_tcp(&self) -> Option<&tokio::net::TcpStream> {
        self.inner.pipeline_tcp()
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for FragmentStream<S> {
    #[inline]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for FragmentStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        this.writer.poll_write(cx, &mut this.inner, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match this.writer.drain_queue(cx, &mut this.inner) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        match this.writer.drain_queue(cx, &mut this.inner) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn sample_client_hello(sni: &str) -> Vec<u8> {
        let host = sni.as_bytes();
        let sni_list_len = (1 + 2 + host.len()) as u16;
        let sni_ext_len = 2 + sni_list_len;
        let exts_len = 4 + sni_ext_len;
        let mut hs_body = Vec::new();
        hs_body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        hs_body.extend_from_slice(&[0xaa; 32]); // random
        hs_body.push(0); // session_id len
        hs_body.extend_from_slice(&2u16.to_be_bytes());
        hs_body.extend_from_slice(&[0x13, 0x01]);
        hs_body.push(1); // compression len
        hs_body.push(0); // null compression
        hs_body.extend_from_slice(&exts_len.to_be_bytes());
        hs_body.extend_from_slice(&0u16.to_be_bytes());
        hs_body.extend_from_slice(&sni_ext_len.to_be_bytes());
        hs_body.extend_from_slice(&sni_list_len.to_be_bytes());
        hs_body.push(0);
        hs_body.extend_from_slice(&(host.len() as u16).to_be_bytes());
        hs_body.extend_from_slice(host);

        let hs_len = hs_body.len();
        let mut rec = Vec::new();
        rec.push(CONTENT_HANDSHAKE);
        rec.extend_from_slice(&[0x03, 0x01]);
        rec.extend_from_slice(&((4 + hs_len) as u16).to_be_bytes());
        rec.push(HANDSHAKE_CLIENT_HELLO);
        rec.extend_from_slice(&((hs_len as u32).to_be_bytes())[1..]);
        rec.extend_from_slice(&hs_body);
        rec
    }

    #[test]
    fn indexes_sni_and_splits_records_preserving_bytes() {
        let hello = sample_client_hello("api.example.com");
        let span = index_tls_server_name(&hello).unwrap();
        assert_eq!(span.server_name, "api.example.com");
        assert_eq!(
            &hello[span.index..span.index + span.len],
            b"api.example.com"
        );

        // Record fragment only: coalesces multiple TLS 22 records into one write.
        let policy = FragmentPolicy {
            packet_fragment: false,
            record_fragment: true,
            length_range: Some((8, 12)),
            interval_ms: (0, 0),
        };
        let chunks = build_client_hello_chunks(&hello, 0, &span, policy);
        assert_eq!(chunks.len(), 1);
        let framed = &chunks[0];
        let mut cursor = 0;
        let mut reassembled = Vec::new();
        let mut count = 0;
        while cursor < framed.len() {
            assert_eq!(framed[cursor], CONTENT_HANDSHAKE);
            let len = u16::from_be_bytes([framed[cursor + 3], framed[cursor + 4]]) as usize;
            assert!((1..=12).contains(&len));
            reassembled.extend_from_slice(&framed[cursor + 5..cursor + 5 + len]);
            cursor += 5 + len;
            count += 1;
        }
        assert!(count > 3);
        assert_eq!(reassembled, &hello[5..]);
    }

    #[tokio::test]
    async fn fragment_stream_writes_multiple_tcp_chunks_and_passes_subsequent_io() {
        let hello = sample_client_hello("cdn.sub.example.com");
        let (client, mut server) = tokio::io::duplex(4096);
        let policy = FragmentPolicy {
            packet_fragment: true,
            record_fragment: false,
            length_range: Some((10, 14)),
            interval_ms: (1, 1),
        };
        let mut frag = FragmentStream::new(client, policy);

        let reader = tokio::spawn(async move {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 64];
            while buf.len() < 100 {
                let n = server.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            buf
        });

        frag.write_all(&hello).await.unwrap();
        frag.write_all(b"app-data-after-hello").await.unwrap();
        frag.flush().await.unwrap();
        drop(frag);

        let received = reader.await.unwrap();
        let mut expected = hello.clone();
        expected.extend_from_slice(b"app-data-after-hello");
        assert_eq!(received, expected);
    }
}
