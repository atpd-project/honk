use std::collections::HashMap;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Endpoint, UdpPoller};
use rand::{Rng, RngExt};
#[cfg(target_os = "linux")]
use tokio::io::Interest;
use tokio::io::ReadBuf;

use honk_transport::dialer::{Dialer as _, OutboundDialer};
use honk_transport::quic::MAX_QUIC_GSO_SEGMENTS;

mod cipher;
#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
use linux::BatchIo;

use cipher::Cipher;
pub use cipher::SALAMANDER_SALT_LEN;
#[cfg(any(test, feature = "test-util"))]
pub use cipher::blake2b256;

pub const SALAMANDER_MIN_PSK_LEN: usize = 4;

const GECKO_FRAGMENT_FLAG: u8 = 0x80;
const GECKO_HEADER_LEN: usize = 5;
const GECKO_MIN_CHUNKS: usize = 2;
const GECKO_MAX_CHUNKS: usize = 8;
const GECKO_MAX_ON_WIRE_SIZE: usize = 2048;
const GECKO_REASSEMBLY_TTL: Duration = Duration::from_secs(8);
const GECKO_MAX_REASSEMBLY: usize = 4096;
const GECKO_MAX_PER_SOURCE: usize = 8;

/// Hysteria2 QUIC UDP obfuscation mode (`salamander` or `gecko`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hy2ObfsMode<'a> {
    Salamander(&'a [u8]),
    Gecko {
        password: &'a [u8],
        min_packet_size: u16,
        max_packet_size: u16,
    },
}

#[derive(Debug)]
struct GeckoReassemblyEntry {
    chunks: Vec<Option<Vec<u8>>>,
    received: usize,
    total: u8,
    deadline: Instant,
}

#[derive(Debug)]
struct GeckoReassembly {
    entries: HashMap<(SocketAddr, u8), GeckoReassemblyEntry>,
    per_source: HashMap<SocketAddr, usize>,
    last_sweep: Instant,
}

impl GeckoReassembly {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            per_source: HashMap::new(),
            last_sweep: Instant::now(),
        }
    }

    fn sweep_expired(&mut self, now: Instant) {
        let expired: Vec<(SocketAddr, u8)> = self
            .entries
            .iter()
            .filter_map(|(k, e)| (now >= e.deadline).then_some(*k))
            .collect();
        for key in expired {
            self.drop_entry(key);
        }
        self.last_sweep = now;
    }

    fn drop_entry(&mut self, key: (SocketAddr, u8)) {
        if self.entries.remove(&key).is_some()
            && let Some(count) = self.per_source.get_mut(&key.0)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.per_source.remove(&key.0);
            }
        }
    }

    fn evict_oldest(&mut self) {
        if let Some(oldest) = self
            .entries
            .iter()
            .min_by_key(|(_, e)| e.deadline)
            .map(|(k, _)| *k)
        {
            self.drop_entry(oldest);
        }
    }

    fn accept(&mut self, addr: SocketAddr, wire: &[u8]) -> Option<Vec<u8>> {
        if wire.len() < GECKO_HEADER_LEN {
            return None;
        }
        let msg_id = wire[1];
        let chunk_idx = wire[2] >> 4;
        let total_chunks = wire[2] & 0x0f;
        let pad_len = usize::from(u16::from_be_bytes([wire[3], wire[4]]));
        if !(GECKO_MIN_CHUNKS..=GECKO_MAX_CHUNKS).contains(&usize::from(total_chunks))
            || chunk_idx >= total_chunks
        {
            return None;
        }
        let payload_start = GECKO_HEADER_LEN + pad_len;
        if payload_start > wire.len() {
            return None;
        }
        let payload = &wire[payload_start..];
        let key = (addr, msg_id);
        let now = Instant::now();
        if now.duration_since(self.last_sweep) >= GECKO_REASSEMBLY_TTL / 2 {
            self.sweep_expired(now);
        }
        if !self.entries.contains_key(&key) {
            if self.per_source.get(&addr).copied().unwrap_or(0) >= GECKO_MAX_PER_SOURCE {
                return None;
            }
            if self.entries.len() >= GECKO_MAX_REASSEMBLY {
                self.evict_oldest();
            }
            self.entries.insert(
                key,
                GeckoReassemblyEntry {
                    chunks: vec![None; usize::from(total_chunks)],
                    received: 0,
                    total: total_chunks,
                    deadline: now + GECKO_REASSEMBLY_TTL,
                },
            );
            *self.per_source.entry(addr).or_default() += 1;
        }
        let entry = self.entries.get_mut(&key)?;
        if entry.total != total_chunks {
            return None;
        }
        let slot = entry.chunks.get_mut(usize::from(chunk_idx))?;
        if slot.is_some() {
            return None;
        }
        *slot = Some(payload.to_vec());
        entry.received += 1;
        if entry.received < usize::from(entry.total) {
            return None;
        }
        let total_len: usize = entry
            .chunks
            .iter()
            .map(|c| c.as_ref().map_or(0, Vec::len))
            .sum();
        let mut out = Vec::with_capacity(total_len);
        for chunk in &entry.chunks {
            out.extend_from_slice(chunk.as_deref().unwrap_or(&[]));
        }
        self.drop_entry(key);
        Some(out)
    }
}

#[derive(Debug)]
struct GeckoState {
    min_packet_size: usize,
    max_packet_size: usize,
    msg_id: AtomicU32,
    reassembly: Mutex<GeckoReassembly>,
}

impl GeckoState {
    fn new(min_packet_size: u16, max_packet_size: u16) -> Self {
        let max_sz = usize::from(max_packet_size).clamp(1, GECKO_MAX_ON_WIRE_SIZE);
        let min_sz = usize::from(min_packet_size).clamp(1, max_sz);
        Self {
            min_packet_size: min_sz,
            max_packet_size: max_sz,
            msg_id: AtomicU32::new(0),
            reassembly: Mutex::new(GeckoReassembly::new()),
        }
    }

    fn random_pad_len(&self, chunk_len: usize) -> usize {
        let base = SALAMANDER_SALT_LEN + GECKO_HEADER_LEN + chunk_len;
        let lo = self.min_packet_size.max(base);
        if lo > self.max_packet_size {
            return 0;
        }
        let span = self.max_packet_size - lo;
        let extra = if span == 0 {
            0
        } else {
            rand::rng().random_range(0..=span)
        };
        lo - base + extra
    }
}

#[cfg(any(test, feature = "test-util"))]
pub fn salamander_seal(password: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = vec![0; SALAMANDER_SALT_LEN + data.len()];
    Cipher::new(password).seal(rand::rng().random::<u64>().to_ne_bytes(), data, &mut out);
    out
}

#[cfg(any(test, feature = "test-util"))]
pub fn salamander_open(password: &[u8], buf: &mut [u8]) -> Option<usize> {
    Cipher::new(password).open(buf)
}

#[derive(Debug)]
struct Obfuscation {
    cipher: Arc<Cipher>,
    gecko: Option<Arc<GeckoState>>,
    send: Mutex<Vec<u8>>,
}

/// Quinn socket with optional Salamander obfuscation and port hopping.
/// Receive buffers still carry one datagram each; GSO changes only the send path.
#[derive(Debug)]
pub struct Hy2UdpSocket {
    socket: Arc<tokio::net::UdpSocket>,
    obfs: Option<Obfuscation>,
    hop: Option<Mutex<HopState>>,
    #[cfg(target_os = "linux")]
    batch: Option<BatchIo>,
}

impl Hy2UdpSocket {
    #[cfg(test)]
    fn new(
        ipv6: bool,
        obfs: Option<Arc<Cipher>>,
        hop: Option<(Arc<[u16]>, Duration, Duration)>,
        mtu: u16,
        dialer: &OutboundDialer,
    ) -> io::Result<Self> {
        Self::new_with_mode(ipv6, obfs.map(|c| (c, None)), hop, mtu, dialer)
    }

    fn new_with_mode(
        ipv6: bool,
        obfs: Option<(Arc<Cipher>, Option<Arc<GeckoState>>)>,
        hop: Option<(Arc<[u16]>, Duration, Duration)>,
        mtu: u16,
        dialer: &OutboundDialer,
    ) -> io::Result<Self> {
        let socket = tokio::net::UdpSocket::from_std(dialer.bind_udp_std(ipv6)?)?;
        let use_gso = obfs.as_ref().is_none_or(|(_, gecko)| gecko.is_none())
            && honk_transport::quic::quic_gso_enabled(mtu);
        #[cfg(target_os = "linux")]
        let batch = match BatchIo::new(ipv6, use_gso, mtu, obfs.is_some()) {
            Ok(batch) => Some(batch),
            Err(error) => {
                tracing::warn!(
                    %error,
                    ipv6,
                    mtu,
                    "Hysteria2 UDP batch I/O init failed; falling back to single-packet socket"
                );
                None
            }
        };
        #[cfg(not(target_os = "linux"))]
        let _ = (mtu, use_gso);
        Ok(Self::with_socket_mode(
            socket,
            obfs,
            hop,
            #[cfg(target_os = "linux")]
            batch,
        ))
    }

    /// Wrap a bound UDP socket for server-side QUIC with optional Salamander obfuscation.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn wrap_bound(
        socket: tokio::net::UdpSocket,
        password: Option<&[u8]>,
        mtu: u16,
    ) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
        Self::wrap_bound_with_obfs(socket, password.map(Hy2ObfsMode::Salamander), mtu)
    }

    /// Wrap a bound UDP socket for server-side QUIC with optional Salamander or Gecko obfuscation.
    pub fn wrap_bound_with_obfs(
        socket: tokio::net::UdpSocket,
        mode: Option<Hy2ObfsMode<'_>>,
        mtu: u16,
    ) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
        let ipv6 = socket.local_addr()?.is_ipv6();
        let obfs = mode.map(|m| match m {
            Hy2ObfsMode::Salamander(pw) => (Arc::new(Cipher::new(pw)), None),
            Hy2ObfsMode::Gecko {
                password,
                min_packet_size,
                max_packet_size,
            } => (
                Arc::new(Cipher::new(password)),
                Some(Arc::new(GeckoState::new(min_packet_size, max_packet_size))),
            ),
        });
        #[cfg(target_os = "linux")]
        let batch = match BatchIo::new(ipv6, false, mtu, obfs.is_some()) {
            Ok(batch) => Some(batch),
            Err(error) => {
                tracing::warn!(
                    %error,
                    "Hysteria2 server UDP batch I/O init failed; falling back to single-packet socket"
                );
                None
            }
        };
        #[cfg(not(target_os = "linux"))]
        let _ = (ipv6, mtu);
        Ok(Arc::new(Self::with_socket_mode(
            socket,
            obfs,
            None,
            #[cfg(target_os = "linux")]
            batch,
        )))
    }

    #[cfg(any(test, feature = "test-util"))]
    pub fn from_socket(
        socket: tokio::net::UdpSocket,
        password: Option<Arc<[u8]>>,
        hop: Option<(Arc<[u16]>, Duration)>,
        gso: bool,
    ) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        let batch = match BatchIo::new(
            socket.local_addr()?.is_ipv6(),
            gso,
            1252,
            password.is_some(),
        ) {
            Ok(batch) => Some(batch),
            Err(error) => {
                tracing::warn!(
                    %error,
                    "Hysteria2 UDP batch I/O init failed; falling back to single-packet socket"
                );
                None
            }
        };
        #[cfg(not(target_os = "linux"))]
        let _ = gso;
        Ok(Self::with_socket_mode(
            socket,
            password.map(|p| (Arc::new(Cipher::new(&p)), None)),
            hop.map(|(ports, interval)| (ports, interval, interval)),
            #[cfg(target_os = "linux")]
            batch,
        ))
    }

    fn with_socket_mode(
        socket: tokio::net::UdpSocket,
        obfs: Option<(Arc<Cipher>, Option<Arc<GeckoState>>)>,
        hop: Option<(Arc<[u16]>, Duration, Duration)>,
        #[cfg(target_os = "linux")] batch: Option<BatchIo>,
    ) -> Self {
        Self {
            socket: Arc::new(socket),
            obfs: obfs.map(|(cipher, gecko)| Obfuscation {
                cipher,
                gecko,
                send: Mutex::new(Vec::with_capacity(2048)),
            }),
            hop: hop.map(|(ports, min, max)| {
                Mutex::new(HopState::with_interval_range(ports, min, max))
            }),
            #[cfg(target_os = "linux")]
            batch,
        }
    }

    fn send(&self, transmit: &Transmit<'_>) -> io::Result<bool> {
        let len = transmit.contents.len();
        let (stride, segments) = match transmit.segment_size {
            Some(0) => return Ok(false),
            Some(stride) if stride < len => (stride, len.div_ceil(stride)),
            _ => (len, 1),
        };
        if segments > 1 && segments > self.max_transmit_segments() {
            return Ok(false);
        }

        let mut wire = transmit.clone();
        if let Some(hop) = &self.hop {
            wire.destination
                .set_port(hop.lock().port(wire.destination.port()));
        }

        let Some(obfs) = &self.obfs else {
            wire.segment_size = (segments > 1).then_some(stride);
            return self.send_wire(wire);
        };
        if let Some(gecko) = &obfs.gecko {
            for pkt in transmit.contents.chunks(stride) {
                if !pkt.is_empty() && (pkt[0] & GECKO_FRAGMENT_FLAG) != 0 {
                    let chunks = rand::rng().random_range(GECKO_MIN_CHUNKS..=GECKO_MAX_CHUNKS);
                    let chunk_size = pkt.len() / chunks;
                    let msg_id = gecko.msg_id.fetch_add(1, Ordering::Relaxed).wrapping_add(1) as u8;
                    for i in 0..chunks {
                        let start = i * chunk_size;
                        let end = if i + 1 == chunks {
                            pkt.len()
                        } else {
                            start + chunk_size
                        };
                        let chunk = &pkt[start..end];
                        let pad_len = gecko.random_pad_len(chunk.len());
                        let mut frame = vec![0u8; GECKO_HEADER_LEN + pad_len + chunk.len()];
                        frame[0] = GECKO_FRAGMENT_FLAG;
                        frame[1] = msg_id;
                        frame[2] = ((i as u8) << 4) | ((chunks as u8) & 0x0f);
                        frame[3..5].copy_from_slice(&(pad_len as u16).to_be_bytes());
                        if pad_len > 0 {
                            rand::rng().fill_bytes(
                                &mut frame[GECKO_HEADER_LEN..GECKO_HEADER_LEN + pad_len],
                            );
                        }
                        frame[GECKO_HEADER_LEN + pad_len..].copy_from_slice(chunk);
                        let mut sealed = vec![0u8; SALAMANDER_SALT_LEN + frame.len()];
                        let salt = rand::rng().random::<u64>().to_ne_bytes();
                        obfs.cipher.seal(salt, &frame, &mut sealed);
                        self.send_wire(Transmit {
                            segment_size: None,
                            contents: &sealed,
                            ..wire.clone()
                        })?;
                    }
                } else {
                    let mut sealed = vec![0u8; SALAMANDER_SALT_LEN + pkt.len()];
                    let salt = rand::rng().random::<u64>().to_ne_bytes();
                    obfs.cipher.seal(salt, pkt, &mut sealed);
                    self.send_wire(Transmit {
                        segment_size: None,
                        contents: &sealed,
                        ..wire.clone()
                    })?;
                }
            }
            return Ok(true);
        }
        let wire_stride = stride + SALAMANDER_SALT_LEN;
        let wire_len = len + segments * SALAMANDER_SALT_LEN;
        let mut buffer = obfs.send.lock();
        if buffer.len() < wire_len {
            buffer.resize(wire_len, 0);
        }
        let buffer = &mut buffer[..wire_len];
        if segments == 1 {
            let salt = rand::rng().random::<u64>().to_ne_bytes();
            obfs.cipher.seal(salt, transmit.contents, buffer);
        } else {
            let mut salts = [[0; SALAMANDER_SALT_LEN]; MAX_QUIC_GSO_SEGMENTS];
            rand::rng().fill_bytes(salts[..segments].as_flattened_mut());
            for ((src, dst), salt) in transmit
                .contents
                .chunks(stride)
                .zip(buffer.chunks_mut(wire_stride))
                .zip(salts)
            {
                obfs.cipher.seal(salt, src, dst);
            }
        }
        self.send_wire(Transmit {
            segment_size: (segments > 1).then_some(wire_stride),
            contents: buffer,
            ..wire
        })
    }

    fn send_wire(&self, transmit: Transmit<'_>) -> io::Result<bool> {
        #[cfg(target_os = "linux")]
        if transmit.segment_size.is_some()
            && let Some(batch) = &self.batch
        {
            return batch.send(&self.socket, transmit);
        }
        match self
            .socket
            .try_send_to(transmit.contents, transmit.destination)
        {
            Ok(sent) => Ok(sent == transmit.contents.len()),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Err(error),
            // Align single-packet Linux send errors (e.g. EMSGSIZE, ENOBUFS)
            // with `UdpSocketState::send_with_status` so transient UDP errors
            // do not tear down the QUIC connection.
            #[cfg(target_os = "linux")]
            Err(_) => Ok(false),
            #[cfg(not(target_os = "linux"))]
            Err(error) => Err(error),
        }
    }

    fn decode_wire(
        &self,
        buf: &mut [u8],
        wire_len: usize,
        mut addr: SocketAddr,
        base_port: Option<u16>,
    ) -> Option<RecvMeta> {
        let len = match &self.obfs {
            Some(obfs) => {
                let opened = obfs.cipher.open(&mut buf[..wire_len])?;
                if opened == 0 {
                    return None;
                }
                if let Some(gecko) = &obfs.gecko
                    && (buf[0] & GECKO_FRAGMENT_FLAG) != 0
                {
                    let reassembled = gecko.reassembly.lock().accept(addr, &buf[..opened])?;
                    if reassembled.len() > buf.len() {
                        return None;
                    }
                    buf[..reassembled.len()].copy_from_slice(&reassembled);
                    reassembled.len()
                } else {
                    opened
                }
            }
            None => wire_len,
        };
        // QUIC has no valid 0-byte datagrams; drop empty packets on plain
        // port-hopping sockets as well as obfuscated ones.
        if len == 0 {
            return None;
        }
        if let Some(port) = base_port {
            addr.set_port(port);
        }
        Some(RecvMeta {
            addr,
            len,
            stride: len,
            ecn: None,
            dst_ip: None,
        })
    }

    #[cfg(target_os = "linux")]
    fn poll_recv_batch(
        &self,
        cx: &mut Context<'_>,
        batch: &BatchIo,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
        base_port: Option<u16>,
    ) -> Option<Poll<io::Result<usize>>> {
        self.poll_recv_batch_with(cx, batch, bufs, meta, base_port, |socket, bufs, meta| {
            batch.recv(socket, bufs, meta)
        })
    }

    #[cfg(target_os = "linux")]
    fn poll_recv_batch_with(
        &self,
        cx: &mut Context<'_>,
        batch: &BatchIo,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
        base_port: Option<u16>,
        mut recv: impl FnMut(
            &tokio::net::UdpSocket,
            &mut [IoSliceMut<'_>],
            &mut [RecvMeta],
        ) -> io::Result<usize>,
    ) -> Option<Poll<io::Result<usize>>> {
        if !batch.recv_batch_enabled() {
            return None;
        }
        loop {
            match self.socket.poll_recv_ready(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Some(Poll::Ready(Err(error))),
                Poll::Pending => return Some(Poll::Pending),
            }
            match self
                .socket
                .try_io(Interest::READABLE, || recv(&self.socket, bufs, meta))
            {
                Ok(received) => {
                    let mut count = 0;
                    for i in 0..received {
                        let wire = meta[i];
                        let (prior, current) = bufs.split_at_mut(i);
                        if wire.len > current[0].len() || wire.stride != wire.len {
                            continue;
                        }
                        if let Some(decoded) =
                            self.decode_wire(&mut current[0], wire.len, wire.addr, base_port)
                        {
                            if count != i {
                                let Some(dst) = prior[count].get_mut(..decoded.len) else {
                                    continue;
                                };
                                dst.copy_from_slice(&current[0][..decoded.len]);
                            }
                            meta[count] = decoded;
                            count += 1;
                        }
                    }
                    return Some(Poll::Ready(Ok(count)));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Unsupported | io::ErrorKind::PermissionDenied
                    ) =>
                {
                    batch.disable_recv_batch(&error);
                    return None;
                }
                Err(error) => return Some(Poll::Ready(Err(error))),
            }
        }
    }

    fn poll_recv_single(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
        base_port: Option<u16>,
    ) -> Poll<io::Result<usize>> {
        let mut count = 0;
        for _ in 0..bufs.len() {
            let mut read_buf = ReadBuf::new(&mut bufs[count]);
            match self.socket.poll_recv_from(cx, &mut read_buf) {
                Poll::Ready(Ok(addr)) => {
                    let wire_len = read_buf.filled().len();
                    if let Some(decoded) =
                        self.decode_wire(&mut bufs[count], wire_len, addr, base_port)
                    {
                        meta[count] = decoded;
                        count += 1;
                    }
                }
                Poll::Ready(Err(_)) | Poll::Pending if count != 0 => break,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(count))
    }
}

/// Client-side port hopping state: every `interval` the next outbound
/// batch goes to a random different port from the hopping list (the
/// official client's `hopLoop`; the server side is expected to DNAT the
/// whole range onto its listen port).
#[derive(Debug)]
pub struct HopState {
    ports: Arc<[u16]>,
    min_interval: Duration,
    max_interval: Duration,
    pub next_interval: Duration,
    pub last_hop: Instant,
    current: Option<u16>,
    /// The connection's nominal remote port (learned from the first send).
    /// Received packets have their source port rewritten to it: with
    /// server-side DNAT, reply sources are rewritten to the hop port by
    /// conntrack, and QUIC must see a stable peer address (sing-quic's
    /// hopping conn does the same substitution).
    base: Option<u16>,
}

impl HopState {
    #[cfg(any(test, feature = "test-util"))]
    pub fn new(ports: Arc<[u16]>, interval: Duration) -> Self {
        Self::with_interval_range(ports, interval, interval)
    }

    pub fn with_interval_range(
        ports: Arc<[u16]>,
        min_interval: Duration,
        max_interval: Duration,
    ) -> Self {
        let max_interval = max_interval.max(min_interval);
        Self {
            ports,
            min_interval,
            max_interval,
            next_interval: sample_hop_interval(min_interval, max_interval),
            last_hop: Instant::now(),
            current: None,
            base: None,
        }
    }

    /// Destination port for the next outbound batch. The very first call
    /// already hops, so the connection never mixes the base port with the
    /// redirected range.
    pub fn port(&mut self, base: u16) -> u16 {
        if self.ports.is_empty() {
            return base;
        }
        self.base.get_or_insert(base);
        if let Some(current) = self.current
            && self.last_hop.elapsed() < self.next_interval
        {
            return current;
        }
        let next = if self.ports.len() == 1 {
            self.ports[0]
        } else {
            let mut rng = rand::rng();
            loop {
                let port = self.ports[rng.random_range(0..self.ports.len())];
                if Some(port) != self.current {
                    break port;
                }
            }
        };
        self.current = Some(next);
        self.next_interval = sample_hop_interval(self.min_interval, self.max_interval);
        self.last_hop = Instant::now();
        next
    }

    /// Nominal remote port for receive-side source rewriting (see above).
    pub fn base_port(&self) -> Option<u16> {
        self.base
    }
}

fn sample_hop_interval(min: Duration, max: Duration) -> Duration {
    if max <= min {
        return min;
    }
    let min_ms = u64::try_from(min.as_millis()).unwrap_or(u64::MAX);
    let max_ms = u64::try_from(max.as_millis()).unwrap_or(u64::MAX);
    Duration::from_millis(rand::rng().random_range(min_ms..=max_ms))
}

#[derive(Debug)]
pub(super) struct Hy2UdpPoller {
    socket: Arc<tokio::net::UdpSocket>,
}

impl UdpPoller for Hy2UdpPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.socket.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for Hy2UdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Hy2UdpPoller {
            socket: Arc::clone(&self.socket),
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.send(transmit).map(|_| ())
    }

    fn try_send_with_status(&self, transmit: &Transmit<'_>) -> io::Result<bool> {
        self.send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let budget = bufs.len().min(meta.len());
        if budget == 0 {
            return Poll::Ready(Ok(0));
        }
        let bufs = &mut bufs[..budget];
        let meta = &mut meta[..budget];
        let base_port = self.hop.as_ref().and_then(|hop| hop.lock().base_port());

        #[cfg(target_os = "linux")]
        if let Some(batch) = &self.batch
            && let Some(poll) = self.poll_recv_batch(cx, batch, bufs, meta, base_port)
        {
            return poll;
        }
        self.poll_recv_single(cx, bufs, meta, base_port)
    }

    fn max_transmit_segments(&self) -> usize {
        #[cfg(target_os = "linux")]
        if let Some(batch) = &self.batch {
            return batch.max_segments().min(MAX_QUIC_GSO_SEGMENTS);
        }
        1
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
    /// Salamander adds eight wire bytes, and quic-go can send 1280-byte
    /// handshake packets despite a smaller advertised peer maximum. Giving
    /// Quinn two receive segments enlarges its buffer without raising that
    /// advertised steady-state MTU; each `RecvMeta` still describes one packet.
    fn max_receive_segments(&self) -> usize {
        2
    }

    /// The traffic socket retains its fragmentation settings; reporting `true`
    /// also keeps QUIC MTU discovery off the obfuscated path, where the salt
    /// would skew probe sizes.
    fn may_fragment(&self) -> bool {
        true
    }
}

/// Endpoint factory for hysteria2 QUIC connections with optional salamander
/// or gecko obfuscation and/or port hopping.
pub fn hy2_endpoint_factory_with_mode(
    obfs: Option<Hy2ObfsMode<'_>>,
    hop: Option<(Arc<[u16]>, Duration, Duration)>,
    mtu: u16,
    dialer: OutboundDialer,
) -> impl Fn(bool) -> io::Result<Endpoint> + Send + Sync + use<> {
    let obfs = obfs.map(|mode| match mode {
        Hy2ObfsMode::Salamander(pw) => (Arc::new(Cipher::new(pw)), None),
        Hy2ObfsMode::Gecko {
            password,
            min_packet_size,
            max_packet_size,
        } => (
            Arc::new(Cipher::new(password)),
            Some(Arc::new(GeckoState::new(min_packet_size, max_packet_size))),
        ),
    });
    move |ipv6| {
        let build = |runtime| {
            let socket = Arc::new(Hy2UdpSocket::new_with_mode(
                ipv6,
                obfs.clone(),
                hop.clone(),
                mtu,
                &dialer,
            )?);
            Endpoint::new_with_abstract_socket(
                honk_transport::quic::endpoint_config_with_mtu(mtu)?,
                None,
                socket,
                runtime,
            )
        };
        #[cfg(windows)]
        return honk_transport::quic::on_quic_thread(build);
        #[cfg(not(windows))]
        build(
            quinn::default_runtime()
                .ok_or_else(|| io::Error::other("no async runtime available for QUIC"))?,
        )
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_tests {
    use super::*;

    #[tokio::test]
    async fn recvmmsg_unsupported_and_permission_denied_latch_to_single_recv() {
        for kind in [io::ErrorKind::Unsupported, io::ErrorKind::PermissionDenied] {
            let raw = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let socket = Hy2UdpSocket::from_socket(raw, None, None, false).unwrap();
            let batch = socket.batch.as_ref().expect("Linux BatchIo initialized");
            assert!(batch.recv_batch_enabled());

            let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            sender
                .send_to(b"after-latch", socket.local_addr().unwrap())
                .await
                .unwrap();

            let mut buf = [0u8; 64];
            let mut meta = [RecvMeta::default()];
            let mut calls = 0usize;
            {
                let mut bufs = [IoSliceMut::new(&mut buf)];
                let result = std::future::poll_fn(|cx| {
                    match socket.poll_recv_batch_with(
                        cx,
                        batch,
                        &mut bufs,
                        &mut meta,
                        None,
                        |_, _, _| {
                            calls += 1;
                            Err(io::Error::from(kind))
                        },
                    ) {
                        Some(Poll::Pending) => Poll::Pending,
                        other => Poll::Ready(other),
                    }
                })
                .await;
                assert!(result.is_none(), "{kind:?} must fall back to single recv");
            }
            assert_eq!(calls, 1);
            assert!(!batch.recv_batch_enabled(), "{kind:?} must latch batch off");

            {
                let mut bufs = [IoSliceMut::new(&mut buf)];
                let result = std::future::poll_fn(|cx| {
                    Poll::Ready(socket.poll_recv_batch_with(
                        cx,
                        batch,
                        &mut bufs,
                        &mut meta,
                        None,
                        |_, _, _| panic!("latched recvmmsg must not be called again"),
                    ))
                })
                .await;
                assert!(result.is_none());
            }

            let count = {
                let mut bufs = [IoSliceMut::new(&mut buf)];
                std::future::poll_fn(|cx| socket.poll_recv(cx, &mut bufs, &mut meta))
                    .await
                    .unwrap()
            };
            assert_eq!(count, 1);
            assert_eq!(&buf[..meta[0].len], b"after-latch");
        }
    }

    #[tokio::test]
    async fn hy2_udp_socket_new_respects_mtu_gso_thresholds() {
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let kernel_max = quinn::udp::UdpSocketState::new((&probe).into())
            .unwrap()
            .max_gso_segments();
        let cipher = Arc::new(Cipher::new(b"threshold-test-password"));
        let env_override = std::env::var_os("HONK_QUIC_GSO").is_some();

        for (mtu, obfs, full_gso_expected) in [
            (1252u16, false, 16usize),
            (1252, true, 16),
            (1253, false, 16),
            (1253, true, 16),
            (4086, false, 16),
            (4086, true, 16),
            (4087, false, 16),
            (4087, true, 15),
            (32746, false, 2),
            (32746, true, 1),
        ] {
            let gso = honk_transport::quic::quic_gso_enabled(mtu);
            if !env_override {
                assert!(gso, "unexpected default GSO policy for mtu {mtu}");
            }
            let socket = Hy2UdpSocket::new(
                false,
                obfs.then(|| Arc::clone(&cipher)),
                None,
                mtu,
                &OutboundDialer::default(),
            )
            .unwrap();
            let expected = if !env_override && kernel_max >= MAX_QUIC_GSO_SEGMENTS {
                full_gso_expected
            } else {
                let wire_mtu = usize::from(honk_transport::quic::clamp_quic_payload_size(mtu))
                    + usize::from(obfs) * SALAMANDER_SALT_LEN;
                honk_transport::quic::gso_transmit_segments(gso, kernel_max)
                    .min((65507 / wire_mtu).max(1))
                    .min(MAX_QUIC_GSO_SEGMENTS)
            };
            assert_eq!(
                socket.max_transmit_segments(),
                expected,
                "mtu={mtu}, obfs={obfs}"
            );
        }
    }
}

#[cfg(test)]
mod gecko_tests {
    use super::*;

    #[test]
    fn gecko_fragments_reassemble_and_bound_sizes() {
        let state = GeckoState::new(400, 1000);
        let addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
        let payload = vec![0xc3u8; 1200];
        let chunks = 3usize;
        let chunk_size = payload.len() / chunks;
        let msg_id = 42u8;
        let mut frames = Vec::new();
        for i in 0..chunks {
            let start = i * chunk_size;
            let end = if i + 1 == chunks {
                payload.len()
            } else {
                start + chunk_size
            };
            let chunk = &payload[start..end];
            let pad_len = state.random_pad_len(chunk.len());
            let total_wire = SALAMANDER_SALT_LEN + GECKO_HEADER_LEN + pad_len + chunk.len();
            assert!((400..=1000).contains(&total_wire));
            let mut frame = vec![0u8; GECKO_HEADER_LEN + pad_len + chunk.len()];
            frame[0] = GECKO_FRAGMENT_FLAG;
            frame[1] = msg_id;
            frame[2] = ((i as u8) << 4) | ((chunks as u8) & 0x0f);
            frame[3..5].copy_from_slice(&(pad_len as u16).to_be_bytes());
            frame[GECKO_HEADER_LEN + pad_len..].copy_from_slice(chunk);
            frames.push(frame);
        }
        let mut reassembly = GeckoReassembly::new();
        assert!(reassembly.accept(addr, &frames[2]).is_none());
        assert!(reassembly.accept(addr, &frames[0]).is_none());
        let out = reassembly.accept(addr, &frames[1]).unwrap();
        assert_eq!(out, payload);
    }
}
