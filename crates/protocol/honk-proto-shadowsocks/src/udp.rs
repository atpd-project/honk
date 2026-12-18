use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use honk_adapter::{MultiTargetTransport, PacketTransport};
use honk_config::node::Node;
use honk_transport::addr;
use honk_transport::dialer::{Dialer as _, OutboundDialer};
use honk_transport::error::{send_size_refusal, send_with_admission_check};
use honk_transport::network_allows_udp;
use rand::Rng;
use tracing::debug;

use crate::aead2022::{Ss2022Method, Ss2022UdpSession};
use crate::{AeadCipher, CipherConf, hkdf_sha1_derive, is_2022_method, master_key};

// The UDP wire-length bound includes address headers, padding, and AEAD tags.
const UDP_PACKET_BUFFER_SIZE: usize = u16::MAX as usize + 1;
/// Longest SOCKS address: ATYP, length, 255-byte domain, port.
const MAX_SOCKS_ADDR_LEN: usize = 1 + 1 + u8::MAX as usize + 2;

pub async fn dial_udp_transport(
    node: &Node,
    target: SocketAddr,
    target_domain: Option<&str>,
    connect_timeout: Duration,
) -> anyhow::Result<SsUdpTransport> {
    if !network_allows_udp(node) {
        anyhow::bail!("Shadowsocks UDP disabled by node network setting");
    }
    let config = node.shadowsocks().unwrap();
    let method = config.encryption.as_deref().unwrap_or("aes-128-gcm");
    let password = config.password.as_deref().unwrap_or("");
    let socks = addr::encode_address(target, target_domain)?;

    let crypto = if is_2022_method(method) {
        SsUdpCrypto::V2022(tokio::sync::Mutex::new(Box::new(Ss2022UdpSession::new(
            Ss2022Method::new(method, password)?,
        )?)))
    } else {
        SsUdpCrypto::Legacy(LegacyUdpCrypto::new(method, password)?)
    };

    let lookup = format!("{}:{}", node.host(), node.port);
    let server_addr = tokio::time::timeout(connect_timeout, async {
        let resolution = honk_transport::bootstrap::resolve(node.host());
        let (resolution, selection) =
            honk_transport::flow_observation::observe_resolution(resolution).await;
        let ip = resolution?.into_iter().next().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, "no address for host")
        })?;
        if let Some(selection) = selection {
            selection.selected_ip(ip);
        }
        Ok::<_, std::io::Error>(SocketAddr::new(ip, node.port))
    })
    .await
    .map_err(|_| anyhow::anyhow!("Shadowsocks UDP: resolve {} timed out", lookup))??;

    let bind_addr: SocketAddr = if server_addr.is_ipv4() {
        "0.0.0.0:0".parse().expect("hardcoded IPv4 bind address")
    } else {
        "[::]:0".parse().expect("hardcoded IPv6 bind address")
    };
    let outbound = OutboundDialer::from_node(node, connect_timeout).bind_udp(bind_addr)?;
    outbound.connect(server_addr).await?;
    honk_transport::flow_observation::milestone(
        honk_transport::flow_observation::Milestone::TransportReady,
    );
    debug!(
        "Shadowsocks UDP: session to {} for target {}",
        server_addr, target
    );
    Ok(SsUdpTransport {
        socket: outbound,
        crypto,
        send_buf: tokio::sync::Mutex::new(Vec::new()),
        recv_buf: tokio::sync::Mutex::new(None),
        socks,
        target,
        target_domain: target_domain.map(Box::from),
        server_addr,
    })
}

/// Framed Shadowsocks UDP transport.
pub struct SsUdpTransport {
    pub socket: tokio::net::UdpSocket,
    pub crypto: SsUdpCrypto,
    pub send_buf: tokio::sync::Mutex<Vec<u8>>,
    pub recv_buf: tokio::sync::Mutex<Option<Vec<u8>>>,
    /// Pre-encoded address of the default `target`.
    pub socks: Vec<u8>,
    pub target: SocketAddr,
    pub target_domain: Option<Box<str>>,
    pub server_addr: SocketAddr,
}

impl fmt::Debug for SsUdpTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SsUdpTransport")
            .field("target", &self.target)
            .finish()
    }
}

/// Encode `target` (or its dialed `domain`) into `out`, returning the length.
fn encode_socks_addr(
    target: SocketAddr,
    domain: Option<&str>,
    out: &mut [u8; MAX_SOCKS_ADDR_LEN],
) -> std::io::Result<usize> {
    let port = target.port().to_be_bytes();
    let len = match (domain, target) {
        (Some(domain), _) => {
            if domain.is_empty() || domain.len() > u8::MAX as usize {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "proxy target domain must contain 1..=255 bytes",
                ));
            }
            out[0] = addr::ATYP_DOMAIN;
            out[1] = domain.len() as u8;
            out[2..2 + domain.len()].copy_from_slice(domain.as_bytes());
            out[2 + domain.len()..4 + domain.len()].copy_from_slice(&port);
            4 + domain.len()
        }
        (None, SocketAddr::V4(v4)) => {
            out[0] = addr::ATYP_IPV4;
            out[1..5].copy_from_slice(&v4.ip().octets());
            out[5..7].copy_from_slice(&port);
            7
        }
        (None, SocketAddr::V6(v6)) => {
            out[0] = addr::ATYP_IPV6;
            out[1..17].copy_from_slice(&v6.ip().octets());
            out[17..19].copy_from_slice(&port);
            19
        }
    };
    Ok(len)
}

impl SsUdpTransport {
    async fn send_sealed(
        &self,
        socks: &[u8],
        target_port: u16,
        data: &[u8],
        admitted: Option<&AtomicBool>,
    ) -> std::io::Result<()> {
        let mut buf = self.send_buf.lock().await;
        buf.clear();
        self.crypto
            .seal_into(socks, target_port, data, &mut buf)
            .await
            .map_err(std::io::Error::other)?;
        let sent = self.socket.send(&buf).await.map_err(send_size_refusal)?;
        if sent != buf.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "partial Shadowsocks UDP datagram send",
            ));
        }
        if let Some(admitted) = admitted {
            admitted.store(true, Ordering::Release);
        }
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn send_sealed_batch(
        &self,
        socks: &[u8],
        target_port: u16,
        datagrams: &[&[u8]],
    ) -> std::io::Result<usize> {
        use std::os::fd::AsRawFd as _;

        const MAX_BATCH: usize = 16;
        let count = datagrams.len().min(MAX_BATCH);
        if count == 0 {
            return Ok(0);
        }
        let mut buf = self.send_buf.lock().await;
        buf.clear();
        let mut spans = [(0usize, 0usize); MAX_BATCH];
        for (i, data) in datagrams[..count].iter().enumerate() {
            let start = buf.len();
            self.crypto
                .seal_into(socks, target_port, data, &mut buf)
                .await
                .map_err(std::io::Error::other)?;
            spans[i] = (start, buf.len() - start);
        }

        let mut sent_total = 0usize;
        while sent_total < count {
            self.socket.writable().await?;
            let remaining = count - sent_total;
            match self.socket.try_io(tokio::io::Interest::WRITABLE, || {
                let mut iovs: [libc::iovec; MAX_BATCH] = unsafe { std::mem::zeroed() };
                let mut msgs: [libc::mmsghdr; MAX_BATCH] = unsafe { std::mem::zeroed() };
                let base = buf.as_ptr();
                for i in 0..remaining {
                    let (off, len) = spans[sent_total + i];
                    iovs[i].iov_base = unsafe { base.add(off) as *mut libc::c_void };
                    iovs[i].iov_len = len;
                    msgs[i].msg_hdr.msg_iov = &mut iovs[i];
                    msgs[i].msg_hdr.msg_iovlen = 1 as _;
                }
                let n = unsafe {
                    libc::sendmmsg(
                        self.socket.as_raw_fd(),
                        msgs.as_mut_ptr(),
                        remaining as _,
                        libc::MSG_DONTWAIT as _,
                    )
                };
                if n < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(0) => {
                    return if sent_total > 0 {
                        Ok(sent_total)
                    } else {
                        Err(std::io::Error::new(
                            std::io::ErrorKind::WriteZero,
                            "Shadowsocks UDP sendmmsg returned 0",
                        ))
                    };
                }
                Ok(n) => sent_total += n,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(err) => {
                    return if sent_total > 0 {
                        Ok(sent_total)
                    } else {
                        Err(send_size_refusal(err))
                    };
                }
            }
        }
        Ok(sent_total)
    }

    async fn send(
        &self,
        target: SocketAddr,
        domain: Option<&str>,
        data: &[u8],
        admitted: Option<&AtomicBool>,
    ) -> std::io::Result<()> {
        let domain = addr::dialed_name(self.target_domain.as_deref(), domain);
        if target == self.target && domain == self.target_domain.as_deref() {
            return self
                .send_sealed(&self.socks, target.port(), data, admitted)
                .await;
        }
        let mut socks = [0u8; MAX_SOCKS_ADDR_LEN];
        let len = encode_socks_addr(target, domain, &mut socks)?;
        self.send_sealed(&socks[..len], target.port(), data, admitted)
            .await
    }

    fn reply_peer(&self, peer: &addr::SocksAddr) -> Option<SocketAddr> {
        match peer {
            addr::SocksAddr::V4(peer) => Some(SocketAddr::V4(*peer)),
            addr::SocksAddr::V6(peer) => Some(match peer.ip().to_ipv4_mapped() {
                Some(ip) => SocketAddr::new(ip.into(), peer.port()),
                None => SocketAddr::V6(*peer),
            }),
            addr::SocksAddr::Domain(domain, port) => {
                addr::dialed_domain_peer(self.target_domain.as_deref(), self.target, domain, *port)
            }
        }
    }
}

#[async_trait]
impl PacketTransport for SsUdpTransport {
    fn relay_addr(&self) -> SocketAddr {
        self.target
    }
    fn allows_full_cone_replies(&self) -> bool {
        true
    }
    fn send_timeout_is_congestion(&self) -> bool {
        true
    }

    async fn send_packet(&self, data: &[u8]) -> std::io::Result<()> {
        self.send_sealed(&self.socks, self.target.port(), data, None)
            .await
    }

    async fn recv_packet(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        let mut recv_buf = self.recv_buf.lock().await;
        let mut scratch = if buf.len() >= UDP_PACKET_BUFFER_SIZE {
            None
        } else {
            Some(recv_buf.get_or_insert_with(|| vec![0u8; UDP_PACKET_BUFFER_SIZE]))
        };
        loop {
            let wire = match scratch.as_deref_mut() {
                Some(scratch) => scratch.as_mut_slice(),
                None => &mut *buf,
            };
            let n = self.socket.recv(wire).await?;
            let opened = self.crypto.open(&wire[..n]).await;
            let datagram = match opened {
                Ok(datagram) => datagram,
                Err(error) => {
                    debug!(
                        "Shadowsocks UDP: dropping {} byte datagram for {}: {}",
                        n, self.target, error
                    );
                    continue;
                }
            };
            let Some(peer) = self.reply_peer(&datagram.peer) else {
                debug!(
                    "Shadowsocks UDP: dropping datagram from unmapped source {:?} for {}",
                    datagram.peer, self.target
                );
                continue;
            };
            let payload = datagram.payload();
            if payload.len() > buf.len() {
                debug!(
                    "Shadowsocks UDP: dropping {} byte payload for {} that exceeds the {} byte buffer",
                    payload.len(),
                    self.target,
                    buf.len()
                );
                continue;
            }
            buf[..payload.len()].copy_from_slice(payload);
            return Ok((payload.len(), peer));
        }
    }
}

#[async_trait]
impl MultiTargetTransport for SsUdpTransport {
    async fn send_to(
        &self,
        target: SocketAddr,
        domain: Option<&str>,
        data: &[u8],
        _confirmed: bool,
        admitted: Option<&AtomicBool>,
    ) -> std::io::Result<()> {
        self.send(target, domain, data, admitted).await
    }

    async fn send_to_checked(
        &self,
        target: SocketAddr,
        domain: Option<&str>,
        data: &[u8],
        admitted: Option<&AtomicBool>,
        current: &(dyn Fn() -> bool + Send + Sync),
    ) -> std::io::Result<()> {
        let local_admitted = AtomicBool::new(false);
        let admitted = admitted.unwrap_or(&local_admitted);
        send_with_admission_check(
            self.send(target, domain, data, Some(admitted)),
            admitted,
            current,
        )
        .await
    }

    fn supports_send_batch(&self) -> bool {
        cfg!(any(target_os = "linux", target_os = "android"))
    }

    async fn send_to_batch(
        &self,
        target: SocketAddr,
        domain: Option<&str>,
        datagrams: &[&[u8]],
    ) -> std::io::Result<usize> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let domain = addr::dialed_name(self.target_domain.as_deref(), domain);
            if target == self.target && domain == self.target_domain.as_deref() {
                return self
                    .send_sealed_batch(&self.socks, target.port(), datagrams)
                    .await;
            }
            let mut socks = [0u8; MAX_SOCKS_ADDR_LEN];
            let len = encode_socks_addr(target, domain, &mut socks)?;
            self.send_sealed_batch(&socks[..len], target.port(), datagrams)
                .await
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            for (idx, data) in datagrams.iter().enumerate() {
                if let Err(err) = self.send_to(target, domain, data, false, None).await {
                    return if idx > 0 { Ok(idx) } else { Err(err) };
                }
            }
            Ok(datagrams.len())
        }
    }

    fn carrier_addr(&self) -> Option<SocketAddr> {
        Some(self.server_addr)
    }
}

/// Legacy AEAD UDP encapsulation: `salt | AEAD(subkey)(addr | payload)`
/// with a fresh random salt and an all-zero nonce per datagram.
pub struct LegacyUdpCrypto {
    method: String,
    master_key: Vec<u8>,
    conf: CipherConf,
}

impl LegacyUdpCrypto {
    pub fn new(method: &str, password: &str) -> anyhow::Result<Self> {
        let conf = CipherConf::for_method(method)?;
        Ok(Self {
            method: method.to_owned(),
            master_key: master_key(password, conf.key_len),
            conf,
        })
    }

    pub fn seal_into(&self, socks: &[u8], payload: &[u8], out: &mut Vec<u8>) -> anyhow::Result<()> {
        let salt_len = self.conf.salt_len;
        let tag_len = self.conf.tag_len;
        let body_len = socks.len() + payload.len();
        let start = out.len();
        out.reserve(salt_len + body_len + tag_len);

        let mut salt = [0u8; 32];
        let salt = &mut salt[..salt_len];
        rand::rng().fill_bytes(salt);

        let mut subkey = [0u8; 32];
        let subkey = &mut subkey[..self.conf.key_len];
        hkdf_sha1_derive(&self.master_key, salt, subkey);

        let cipher = AeadCipher::new(&self.method, subkey)?;
        out.extend_from_slice(salt);
        out.extend_from_slice(socks);
        out.extend_from_slice(payload);
        out.resize(start + salt_len + body_len + tag_len, 0);

        let (body, tag) = out[start + salt_len..].split_at_mut(body_len);
        const ZERO_NONCE: [u8; 24] = [0u8; 24];
        cipher
            .seal_in_place(&ZERO_NONCE[..self.conf.nonce_len], body, tag)
            .map_err(|e| anyhow::anyhow!("seal UDP packet failed: {:?}", e))?;
        Ok(())
    }

    pub fn seal(&self, socks: &[u8], payload: &[u8]) -> anyhow::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(
            self.conf.salt_len + socks.len() + payload.len() + self.conf.tag_len,
        );
        self.seal_into(socks, payload, &mut out)?;
        Ok(out)
    }

    pub fn open(&self, packet: &[u8]) -> anyhow::Result<UdpDatagram> {
        if packet.len() < self.conf.salt_len + self.conf.tag_len {
            anyhow::bail!("UDP packet too short");
        }
        let (salt, ciphertext) = packet.split_at(self.conf.salt_len);
        let mut subkey = [0u8; 32];
        let subkey = &mut subkey[..self.conf.key_len];
        hkdf_sha1_derive(&self.master_key, salt, subkey);

        let cipher = AeadCipher::new(&self.method, subkey)?;
        let mut body = ciphertext.to_vec();
        let ct_len = cipher
            .open_in_place(&[0u8; 24][..self.conf.nonce_len], &mut body)
            .map_err(|e| anyhow::anyhow!("open UDP packet failed: {:?}", e))?;
        body.truncate(ct_len);
        UdpDatagram::new(body, 0)
    }
}

/// One authenticated datagram: the remote peer the server names and the
/// payload behind that address.
pub struct UdpDatagram {
    pub peer: addr::SocksAddr,
    body: Vec<u8>,
    payload_at: usize,
}

impl UdpDatagram {
    /// Decode the address at `body[address_at..]`. Callers that commit state
    /// on success must build this first, so a bad address changes nothing.
    pub fn new(body: Vec<u8>, address_at: usize) -> anyhow::Result<Self> {
        let mut rest = &body[address_at..];
        let peer = addr::SocksAddr::decode_with(&mut rest, addr::ATYP_SOCKS5)?;
        let payload_at = body.len() - rest.len();
        Ok(Self {
            peer,
            body,
            payload_at,
        })
    }

    pub fn payload(&self) -> &[u8] {
        &self.body[self.payload_at..]
    }
}

/// UDP encapsulation for the two Shadowsocks cipher families.
pub enum SsUdpCrypto {
    Legacy(LegacyUdpCrypto),
    V2022(tokio::sync::Mutex<Box<Ss2022UdpSession>>),
}

impl SsUdpCrypto {
    pub async fn seal_into(
        &self,
        socks: &[u8],
        target_port: u16,
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> anyhow::Result<()> {
        match self {
            SsUdpCrypto::Legacy(c) => c.seal_into(socks, payload, out),
            SsUdpCrypto::V2022(s) => {
                let packet = s.lock().await.seal_packet(socks, target_port, payload)?;
                out.extend_from_slice(&packet);
                Ok(())
            }
        }
    }

    pub async fn open(&self, packet: &[u8]) -> anyhow::Result<UdpDatagram> {
        match self {
            SsUdpCrypto::Legacy(c) => c.open(packet),
            SsUdpCrypto::V2022(s) => s.lock().await.open_packet(packet),
        }
    }
}
