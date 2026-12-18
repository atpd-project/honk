//! Snell v5+ QUIC UDP proxy framing and transport.
//!
//! Initial / QUIC-Initial packets travel inside an Argon2id + AES-128-GCM
//! authenticated `Init` datagram so the server binds the UDP association;
//! subsequent QUIC short-header packets traverse raw UDP without re-encryption.
//! Non-QUIC UDP packets on a QUIC-proxy node fall back lazily to TCP UoT.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use honk_config::node::Node;
use parking_lot::Mutex as SyncMutex;
use rand::Rng as _;
use tokio::sync::{Mutex, mpsc};

use super::aead::{Aead, NONCE_LEN, TAG_LEN};
use super::cipher::snell_kdf;
use super::dial::open_tcp_udp_stream;
use super::udp::SnellUdpTransport;
use super::v4::increment_nonce;
use honk_adapter::{MultiTargetTransport, PacketTransport};
use honk_transport::FramePoison;

const HEADER_VERSION: u8 = 4;
const REQUEST_VERSION: u8 = 1;
const SALT_LEN: usize = 16;
const HEADER_PLAIN_LEN: usize = 7;
const HEADER_CIPHER_LEN: usize = HEADER_PLAIN_LEN + TAG_LEN;
const MAX_PLAINTEXT_PER_FRAME: usize = 1417;
const RECV_CHANNEL_CAP: usize = 256;
const MAX_DATAGRAM_BYTES: usize = 65_535;
const MAX_QUIC_PROXY_TARGETS: usize = 256;

/// True when the first byte has a QUIC long-header (`>= 0xc0`) or short-header
/// fixed bit set (`0x40..=0x7f`).
#[inline]
pub fn is_quic_looking(first: u8) -> bool {
    first >= 0xc0 || (0x40..=0x7f).contains(&first)
}

/// True when `packet` carries a QUIC v1 or v2 Initial header.
pub fn is_quic_initial(packet: &[u8]) -> bool {
    if packet.len() < 5 || (packet[0] & 0xc0) != 0xc0 {
        return false;
    }
    let version = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
    if version == 0 {
        return false;
    }
    let packet_type = packet[0] & 0x30;
    if version == 0x6b33_43cf {
        packet_type == 0x10
    } else {
        packet_type == 0x00
    }
}

pub fn encode_quic_proxy_frame(psk: &[u8], mut plain: &[u8]) -> io::Result<Vec<u8>> {
    if plain.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "snell quic proxy: empty init payload",
        ));
    }

    let mut salt = [0u8; SALT_LEN];
    loop {
        rand::rng().fill_bytes(&mut salt);
        if !is_quic_looking(salt[0]) {
            break;
        }
    }

    let key = snell_kdf(psk, &salt, 16);
    let aead = Aead::aes_128_gcm(&key);
    let mut nonce = [0u8; NONCE_LEN];

    let mut frame = Vec::with_capacity(SALT_LEN + plain.len() + 64);
    frame.extend_from_slice(&salt);

    while !plain.is_empty() {
        let chunk_len = plain.len().min(MAX_PLAINTEXT_PER_FRAME);
        let mut header = [0u8; HEADER_PLAIN_LEN];
        header[0] = HEADER_VERSION;
        header[5..7].copy_from_slice(&(chunk_len as u16).to_be_bytes());

        let mut header_tag = [0u8; TAG_LEN];
        aead.seal_detached(&nonce, &[], &mut header, &mut header_tag)
            .map_err(|_| io::Error::other("snell quic proxy: header seal failed"))?;
        increment_nonce(&mut nonce);

        frame.extend_from_slice(&header);
        frame.extend_from_slice(&header_tag);

        let mut body = plain[..chunk_len].to_vec();
        let mut body_tag = [0u8; TAG_LEN];
        aead.seal_detached(&nonce, &[], &mut body, &mut body_tag)
            .map_err(|_| io::Error::other("snell quic proxy: body seal failed"))?;
        increment_nonce(&mut nonce);

        frame.extend_from_slice(&body);
        frame.extend_from_slice(&body_tag);
        plain = &plain[chunk_len..];
    }

    Ok(frame)
}

pub fn decode_quic_proxy_frame(psk: &[u8], mut data: &[u8]) -> io::Result<Vec<u8>> {
    if data.len() < SALT_LEN + HEADER_CIPHER_LEN {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "snell quic proxy: datagram too short",
        ));
    }
    if is_quic_looking(data[0]) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snell quic proxy: salt looks like QUIC",
        ));
    }

    let salt = &data[..SALT_LEN];
    let key = snell_kdf(psk, salt, 16);
    let aead = Aead::aes_128_gcm(&key);
    let mut nonce = [0u8; NONCE_LEN];
    data = &data[SALT_LEN..];

    let mut plain = Vec::new();
    while !data.is_empty() {
        if data.len() < HEADER_CIPHER_LEN {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "snell quic proxy: truncated frame header",
            ));
        }
        let mut header = [0u8; HEADER_PLAIN_LEN];
        header.copy_from_slice(&data[..HEADER_PLAIN_LEN]);
        let header_tag = &data[HEADER_PLAIN_LEN..HEADER_CIPHER_LEN];
        aead.open_detached(&nonce, &[], &mut header, header_tag)
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "snell quic proxy: header authentication failed",
                )
            })?;
        increment_nonce(&mut nonce);

        if header[0] != HEADER_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "snell quic proxy: unexpected header version",
            ));
        }
        if u16::from_be_bytes([header[3], header[4]]) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "snell quic proxy: unexpected padding",
            ));
        }
        let payload_len = u16::from_be_bytes([header[5], header[6]]) as usize;
        let frame_len = HEADER_CIPHER_LEN + payload_len + TAG_LEN;
        if payload_len == 0 || data.len() < frame_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "snell quic proxy: invalid payload length",
            ));
        }

        let mut body = data[HEADER_CIPHER_LEN..HEADER_CIPHER_LEN + payload_len].to_vec();
        let body_tag = &data[HEADER_CIPHER_LEN + payload_len..frame_len];
        aead.open_detached(&nonce, &[], &mut body, body_tag)
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "snell quic proxy: payload authentication failed",
                )
            })?;
        increment_nonce(&mut nonce);

        plain.extend_from_slice(&body);
        data = &data[frame_len..];
    }

    Ok(plain)
}

pub fn encode_quic_proxy_init(
    psk: &[u8],
    user_key: &[u8],
    host: &str,
    port: u16,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    if user_key.len() > 255 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "snell quic proxy: user key too long",
        ));
    }
    if host.is_empty() || host.len() > 255 || port == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "snell quic proxy: invalid target host or port",
        ));
    }

    let mut plain = Vec::with_capacity(2 + user_key.len() + 1 + host.len() + 2 + payload.len());
    plain.push(REQUEST_VERSION);
    plain.push(user_key.len() as u8);
    plain.extend_from_slice(user_key);
    plain.push(host.len() as u8);
    plain.extend_from_slice(host.as_bytes());
    plain.extend_from_slice(&port.to_be_bytes());
    plain.extend_from_slice(payload);
    encode_quic_proxy_frame(psk, &plain)
}

pub fn decode_quic_proxy_init(
    psk: &[u8],
    data: &[u8],
) -> io::Result<(String, u16, Vec<u8>, Vec<u8>)> {
    let plain = decode_quic_proxy_frame(psk, data)?;
    if plain.len() < 5 || plain[0] != REQUEST_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snell quic proxy: invalid init request version",
        ));
    }
    let user_key_len = plain[1] as usize;
    let mut index = 2;
    if index + user_key_len + 3 > plain.len() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "snell quic proxy: truncated user key",
        ));
    }
    let user_key = plain[index..index + user_key_len].to_vec();
    index += user_key_len;
    let host_len = plain[index] as usize;
    index += 1;
    if index + host_len + 2 > plain.len() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "snell quic proxy: truncated target host",
        ));
    }
    let host = std::str::from_utf8(&plain[index..index + host_len])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 target host"))?
        .to_owned();
    index += host_len;
    let port = u16::from_be_bytes([plain[index], plain[index + 1]]);
    index += 2;
    if host.is_empty() || port == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snell quic proxy: invalid target host or port",
        ));
    }
    let payload = plain[index..].to_vec();
    if payload.is_empty() || !is_quic_looking(payload[0]) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snell quic proxy: initial payload must be QUIC-looking",
        ));
    }
    Ok((host, port, user_key, payload))
}

struct QuicTargetSocket {
    socket: Arc<tokio::net::UdpSocket>,
    initialized: bool,
    last_used_seq: u64,
    reader: tokio::task::AbortHandle,
}

impl Drop for QuicTargetSocket {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

#[derive(Default)]
struct ProxyState {
    quic_sockets: HashMap<(SocketAddr, Option<String>), QuicTargetSocket>,
    next_seq: u64,
    tcp_fallback: Option<Arc<SnellUdpTransport>>,
}

/// Snell v5+ QUIC-proxy UDP transport with automatic TCP UoT fallback for
/// non-QUIC UDP flows sharing the source association.
pub struct SnellQuicProxyTransport {
    node: Node,
    relay_addr: SocketAddr,
    domain: Option<String>,
    psk: Arc<[u8]>,
    userkey: Vec<u8>,
    server_addr: SocketAddr,
    connect_timeout: Duration,
    state: Mutex<ProxyState>,
    fallback_init: Mutex<()>,
    recv_rx: Mutex<mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
    recv_tx: mpsc::Sender<(Vec<u8>, SocketAddr)>,
    readers: SyncMutex<Vec<tokio::task::AbortHandle>>,
    poison: FramePoison,
}

impl std::fmt::Debug for SnellQuicProxyTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnellQuicProxyTransport")
            .field("relay_addr", &self.relay_addr)
            .field("server_addr", &self.server_addr)
            .finish_non_exhaustive()
    }
}

impl Drop for SnellQuicProxyTransport {
    fn drop(&mut self) {
        for handle in self.readers.lock().drain(..) {
            handle.abort();
        }
    }
}

impl SnellQuicProxyTransport {
    pub fn new(
        node: Node,
        relay_addr: SocketAddr,
        domain: Option<&str>,
        psk: Arc<[u8]>,
        userkey: Vec<u8>,
        server_addr: SocketAddr,
        connect_timeout: Duration,
    ) -> Self {
        let (recv_tx, recv_rx) = mpsc::channel(RECV_CHANNEL_CAP);
        Self {
            node,
            relay_addr,
            domain: domain.map(str::to_owned),
            psk,
            userkey,
            server_addr,
            connect_timeout,
            state: Mutex::new(ProxyState::default()),
            fallback_init: Mutex::new(()),
            recv_rx: Mutex::new(recv_rx),
            recv_tx,
            readers: SyncMutex::new(Vec::new()),
            poison: FramePoison::default(),
        }
    }

    fn spawn_udp_reader(
        &self,
        socket: Arc<tokio::net::UdpSocket>,
        target: SocketAddr,
    ) -> io::Result<tokio::task::AbortHandle> {
        let tx = self.recv_tx.clone();
        honk_transport::tasks::spawn_owned(async move {
            let mut buf = vec![0u8; MAX_DATAGRAM_BYTES];
            while let Ok(n) = socket.recv(&mut buf).await {
                if n == 0 {
                    continue;
                }
                if tx.send((buf[..n].to_vec(), target)).await.is_err() {
                    break;
                }
            }
        })
        .ok_or_else(|| io::Error::other("snell quic proxy: task owner closed"))
    }

    fn spawn_tcp_reader(
        &self,
        transport: Arc<SnellUdpTransport>,
    ) -> io::Result<tokio::task::AbortHandle> {
        let tx = self.recv_tx.clone();
        honk_transport::tasks::spawn_owned(async move {
            let mut buf = vec![0u8; MAX_DATAGRAM_BYTES];
            while let Ok((n, from)) = transport.recv_packet(&mut buf).await {
                if tx.send((buf[..n].to_vec(), from)).await.is_err() {
                    break;
                }
            }
        })
        .ok_or_else(|| io::Error::other("snell quic proxy: task owner closed"))
    }
}

#[async_trait]
impl PacketTransport for SnellQuicProxyTransport {
    fn relay_addr(&self) -> SocketAddr {
        self.relay_addr
    }

    fn allows_full_cone_replies(&self) -> bool {
        true
    }

    async fn send_packet(&self, data: &[u8]) -> io::Result<()> {
        self.send_to(self.relay_addr, self.domain.as_deref(), data, true, None)
            .await
    }

    async fn recv_packet(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut rx = self.recv_rx.lock().await;
        let Some((pkt, from)) = rx.recv().await else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "snell quic proxy: transport closed",
            ));
        };
        if pkt.len() > buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "snell quic proxy: incoming packet exceeds buffer",
            ));
        }
        buf[..pkt.len()].copy_from_slice(&pkt);
        Ok((pkt.len(), from))
    }
}

#[async_trait]
impl MultiTargetTransport for SnellQuicProxyTransport {
    async fn send_to(
        &self,
        target: SocketAddr,
        domain: Option<&str>,
        data: &[u8],
        confirmed: bool,
        admitted: Option<&std::sync::atomic::AtomicBool>,
    ) -> io::Result<()> {
        self.poison.check()?;
        if data.is_empty() {
            return Ok(());
        }
        let effective_domain = honk_transport::addr::dialed_name(self.domain.as_deref(), domain);
        if effective_domain.is_some_and(|name| name.len() > 255) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "snell: domain name too long",
            ));
        }

        let key = (target, effective_domain.map(str::to_owned));
        let quic_route = {
            let mut state = self.state.lock().await;
            let next_seq = state.next_seq + 1;
            if let Some(entry) = state.quic_sockets.get_mut(&key) {
                entry.last_used_seq = next_seq;
                let need_init = !entry.initialized || is_quic_initial(data);
                entry.initialized = true;
                let socket = Arc::clone(&entry.socket);
                state.next_seq = next_seq;
                Some((socket, need_init))
            } else if is_quic_initial(data) {
                if state.quic_sockets.len() >= MAX_QUIC_PROXY_TARGETS
                    && let Some(oldest_key) = state
                        .quic_sockets
                        .iter()
                        .min_by_key(|(_, entry)| entry.last_used_seq)
                        .map(|(k, _)| k.clone())
                {
                    state.quic_sockets.remove(&oldest_key);
                }
                use honk_transport::dialer::Dialer as _;
                let std_sock = honk_transport::dialer::OutboundDialer::from_node(
                    &self.node,
                    self.connect_timeout,
                )
                .bind_udp_std(self.server_addr.is_ipv6())?;
                std_sock.connect(self.server_addr)?;
                std_sock.set_nonblocking(true)?;
                let socket = Arc::new(tokio::net::UdpSocket::from_std(std_sock)?);
                let reader = self.spawn_udp_reader(Arc::clone(&socket), target)?;
                state.next_seq += 1;
                let seq = state.next_seq;
                state.quic_sockets.insert(
                    key,
                    QuicTargetSocket {
                        socket: Arc::clone(&socket),
                        initialized: true,
                        last_used_seq: seq,
                        reader,
                    },
                );
                Some((socket, true))
            } else {
                None
            }
        };

        if let Some((socket, need_init)) = quic_route {
            let host_str = effective_domain
                .map(str::to_owned)
                .unwrap_or_else(|| target.ip().to_string());
            let payload: Vec<u8>;
            let wire = if need_init {
                payload = encode_quic_proxy_init(
                    &self.psk,
                    &self.userkey,
                    &host_str,
                    target.port(),
                    data,
                )?;
                payload.as_slice()
            } else {
                data
            };
            let sent = socket.send(wire).await?;
            if sent < wire.len() {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "snell quic proxy: short UDP send",
                ));
            }
            if let Some(admitted) = admitted {
                admitted.store(true, std::sync::atomic::Ordering::Release);
            }
            return Ok(());
        }

        let transport = if let Some(existing) = self.state.lock().await.tcp_fallback.clone() {
            existing
        } else {
            let _init_guard = self.fallback_init.lock().await;
            if let Some(existing) = self.state.lock().await.tcp_fallback.clone() {
                existing
            } else {
                let opened =
                    open_tcp_udp_stream(&self.node, target, effective_domain, self.connect_timeout)
                        .await
                        .map_err(|e| io::Error::other(format!("snell quic proxy fallback: {e}")))?;
                let reader = self.spawn_tcp_reader(Arc::clone(&opened))?;
                let mut state = self.state.lock().await;
                state.tcp_fallback = Some(Arc::clone(&opened));
                self.readers.lock().push(reader);
                opened
            }
        };
        transport
            .send_to(target, effective_domain, data, confirmed, admitted)
            .await
    }

    fn frame_stream_torn(&self) -> bool {
        self.poison.is_set()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quic_header_predicates_match_long_initial_and_short() {
        // QUIC v1 Initial: 0xc0 | long bit, version 0x00000001
        let v1_initial = [0xc3, 0x00, 0x00, 0x00, 0x01, 0x00];
        assert!(is_quic_looking(v1_initial[0]));
        assert!(is_quic_initial(&v1_initial));

        // QUIC v2 Initial: type 0x10, version 0x6b3343cf
        let v2_initial = [0xd3, 0x6b, 0x33, 0x43, 0xcf, 0x00];
        assert!(is_quic_initial(&v2_initial));

        // Short header (1-RTT): bit 6 set, bit 7 clear
        assert!(is_quic_looking(0x41));
        assert!(!is_quic_initial(&[0x41, 0x00, 0x00, 0x00, 0x01]));
        assert!(!is_quic_looking(0x00));
    }

    #[test]
    fn quic_proxy_init_encode_decode_multi_chunk_round_trip() {
        let psk = b"test-psk-12345";
        let user_key = b"alice";
        let mut payload = vec![0xc3, 0x00, 0x00, 0x00, 0x01];
        payload.resize(3000, 0xab);

        let encoded = encode_quic_proxy_init(psk, user_key, "quic.example", 443, &payload).unwrap();
        let (host, port, got_user, got_payload) = decode_quic_proxy_init(psk, &encoded).unwrap();
        assert_eq!(host, "quic.example");
        assert_eq!(port, 443);
        assert_eq!(got_user, user_key);
        assert_eq!(got_payload, payload);

        let err = decode_quic_proxy_init(b"wrong-psk", &encoded).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn quic_proxy_transport_sends_init_then_raw_short_headers() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let psk: Arc<[u8]> = Arc::from(b"snell-qp-psk".as_slice());
        let psk_srv = Arc::clone(&psk);

        let target: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let node = Node {
            name: "snell-qp".into(),
            address: server_addr.to_string(),
            host: "127.0.0.1".into(),
            port: server_addr.port(),
            outbound: honk_config::node::OutboundConfig::Snell(honk_config::node::SnellConfig {
                psk: Some("snell-qp-psk".into()),
                version: Some(5),
                userkey: Some("u1".into()),
                quic_proxy: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        let transport = SnellQuicProxyTransport::new(
            node,
            target,
            Some("quic.example"),
            psk,
            b"u1".to_vec(),
            server_addr,
            Duration::from_secs(5),
        );

        let initial_pkt = vec![0xc3, 0x00, 0x00, 0x00, 0x01, 0xaa, 0xbb];
        let short_pkt = vec![0x42, 0x11, 0x22, 0x33];

        transport.send_packet(&initial_pkt).await.unwrap();
        let mut recv_buf = [0u8; 2048];
        let (n1, peer) = server.recv_from(&mut recv_buf).await.unwrap();
        let (host, port, ukey, decoded_init) =
            decode_quic_proxy_init(&psk_srv, &recv_buf[..n1]).unwrap();
        assert_eq!(host, "quic.example");
        assert_eq!(port, 443);
        assert_eq!(ukey, b"u1");
        assert_eq!(decoded_init, initial_pkt);

        transport.send_packet(&short_pkt).await.unwrap();
        let (n2, _) = server.recv_from(&mut recv_buf).await.unwrap();
        assert_eq!(&recv_buf[..n2], short_pkt.as_slice());

        let reply = [0x45, 0x99, 0x88];
        server.send_to(&reply, peer).await.unwrap();
        let mut out = [0u8; 64];
        let (rn, from) = transport.recv_packet(&mut out).await.unwrap();
        assert_eq!(&out[..rn], &reply);
        assert_eq!(from, target);

        let admitted = std::sync::atomic::AtomicBool::new(false);
        transport
            .send_to(
                target,
                Some("quic.example"),
                &short_pkt,
                true,
                Some(&admitted),
            )
            .await
            .unwrap();
        assert!(admitted.load(std::sync::atomic::Ordering::Acquire));

        // Non-QUIC-Initial packet (even with 0x45 / 0xc5 first byte) must NOT create
        // a QUIC UDP socket entry; it falls back to TCP UoT instead.
        let unassociated: SocketAddr = "93.184.216.35:53".parse().unwrap();
        let fake_short = [0x45, 0x01, 0x00, 0x01];
        assert!(
            transport
                .send_to(unassociated, None, &fake_short, false, None)
                .await
                .is_err()
        );
        assert_eq!(transport.state.lock().await.quic_sockets.len(), 1);

        // Exceeding MAX_QUIC_PROXY_TARGETS evicts the oldest QUIC target socket.
        for idx in 0..(MAX_QUIC_PROXY_TARGETS + 5) {
            let dst = SocketAddr::from(([198, 51, 100, (idx & 0xff) as u8], 1000 + idx as u16));
            transport
                .send_to(dst, None, &initial_pkt, true, None)
                .await
                .unwrap();
        }
        assert_eq!(
            transport.state.lock().await.quic_sockets.len(),
            MAX_QUIC_PROXY_TARGETS
        );
    }
}
