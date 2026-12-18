//! Trojan protocol framing, SHA224 password hash, TCP/Trojan-SS handshake,
//! and framed UDP-associate transport.

use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use honk_adapter::{AsyncReadWrite, MultiTargetTransport, PacketRejection, PacketTransport};
use honk_config::node::Node;
use honk_transport::{FramePoison, ProxyStream, addr, stream::write_request};
use sha2::{Digest, Sha224};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};

pub const CRLF: &[u8] = b"\r\n";
pub const CMD_TCP: u8 = 0x01;
pub const CMD_UDP: u8 = 0x03;

/// Callback invoked when UDP exit framing encounters an I/O error on a chained hop.
pub type ExitFramingCallback = fn(usize, std::io::Error) -> std::io::Error;
/// Exit-hop index paired with its framing error mapper.
pub type ExitFraming = (usize, ExitFramingCallback);

/// Compute the lowercase hex encoding of SHA224(password).
pub fn hex_sha224(password: &str) -> String {
    let hash = Sha224::digest(password.as_bytes());
    let mut out = String::with_capacity(hash.len() * 2);
    for byte in hash {
        out.push(hex_digit(byte >> 4));
        out.push(hex_digit(byte & 0x0f));
    }
    out
}

fn hex_digit(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        10..=15 => (b'a' + (n - 10)) as char,
        _ => unreachable!(),
    }
}

/// Format: `hex(sha224(password)) CRLF cmd address CRLF`.
pub fn build_request_header(
    password: &str,
    target: SocketAddr,
    target_domain: Option<&str>,
) -> std::io::Result<Vec<u8>> {
    let mut header = Vec::with_capacity(56 + 2 + 1 + 19 + 2);
    header.extend_from_slice(hex_sha224(password).as_bytes());
    header.extend_from_slice(CRLF);
    header.push(CMD_TCP);
    header.extend_from_slice(&addr::encode_address(target, target_domain)?);
    header.extend_from_slice(CRLF);
    Ok(header)
}

/// Sends a request header built before the transport was opened, so an
/// unencodable target fails without dialing.
pub async fn send_tcp_request(
    node: &Node,
    mut stream: Box<dyn AsyncReadWrite>,
    header: &[u8],
    target: SocketAddr,
    target_domain: Option<&str>,
) -> anyhow::Result<ProxyStream> {
    if let Some(ss) = &node.trojan().unwrap().shadowsocks {
        let wrap = honk_proto_shadowsocks::start_legacy_aead_stream(
            &ss.method,
            &ss.password,
            stream,
            header,
        );
        let wrapped = honk_transport::flow_observation::request_write(std::pin::pin!(wrap)).await?;
        stream = Box::new(wrapped);
    } else {
        write_request(&mut stream, header).await?;
    }
    Ok(ProxyStream {
        stream,
        target_addr: target,
        target_domain: target_domain.map(str::to_string),
    })
}

/// Perform the Trojan UDP-associate handshake over `control` and wrap it in a
/// [`TrojanUdpTransport`].
pub async fn finish_udp_stream(
    node: &Node,
    target: SocketAddr,
    target_domain: Option<&str>,
    mut control: Box<dyn AsyncReadWrite>,
    tls_handoff: Option<bool>,
    exit_framing: Option<ExitFraming>,
) -> anyhow::Result<Arc<TrojanUdpTransport>> {
    let trojan = node.trojan().unwrap();
    let password = trojan.password.as_deref().unwrap_or("");
    let addr_header = addr::encode_address(target, target_domain)?;
    let mut header = Vec::with_capacity(56 + 2 + 1 + 19 + 2);
    header.extend_from_slice(hex_sha224(password).as_bytes());
    header.extend_from_slice(CRLF);
    header.push(CMD_UDP);
    header.extend_from_slice(&addr_header);
    header.extend_from_slice(CRLF);
    if let Some(ss) = &trojan.shadowsocks {
        let wrap = honk_proto_shadowsocks::start_legacy_aead_stream(
            &ss.method,
            &ss.password,
            control,
            &header,
        );
        let wrapped = honk_transport::flow_observation::request_write(std::pin::pin!(wrap)).await?;
        control = Box::new(wrapped);
    } else {
        write_request(&mut control, &header).await?;
    }

    let (rd, wr) = tokio::io::split(control);
    Ok(Arc::new(TrojanUdpTransport {
        writer: tokio::sync::Mutex::new(wr),
        poison: FramePoison::default(),
        reader: tokio::sync::Mutex::new(rd),
        addr_header,
        domain: target_domain.map(Box::from),
        relay_addr: target,
        tls_handoff,
        exit_framing,
    }))
}

/// Framed UDP-associate transport over the Trojan control stream: packets
/// are framed directly onto the associate stream
/// (`addr | u16 len | CRLF | payload`), each frame naming its own peer.
pub struct TrojanUdpTransport {
    writer: tokio::sync::Mutex<WriteHalf<Box<dyn AsyncReadWrite>>>,
    /// Poisoned by a write cancelled halfway, so no sibling destination can
    /// append a frame to a torn one.
    poison: FramePoison,
    reader: tokio::sync::Mutex<ReadHalf<Box<dyn AsyncReadWrite>>>,
    /// Encoded `relay_addr`/`domain`: the destination of `send_packet`.
    addr_header: Vec<u8>,
    domain: Option<Box<str>>,
    relay_addr: SocketAddr,
    pub tls_handoff: Option<bool>,
    exit_framing: Option<ExitFraming>,
}

impl std::fmt::Debug for TrojanUdpTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrojanUdpTransport")
            .field("relay_addr", &self.relay_addr)
            .finish()
    }
}

impl TrojanUdpTransport {
    pub fn from_stream(
        stream: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        domain: Option<&str>,
        tls_handoff: Option<bool>,
    ) -> std::io::Result<Self> {
        let addr_header = addr::encode_address(target, domain)?;
        let (rd, wr) = tokio::io::split(stream);
        Ok(Self {
            writer: tokio::sync::Mutex::new(wr),
            poison: FramePoison::default(),
            reader: tokio::sync::Mutex::new(rd),
            addr_header,
            domain: domain.map(Box::from),
            relay_addr: target,
            tls_handoff,
            exit_framing: None,
        })
    }

    async fn send_frame(
        &self,
        target: SocketAddr,
        domain: Option<&str>,
        data: &[u8],
        admitted: Option<&std::sync::atomic::AtomicBool>,
        current: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> std::io::Result<()> {
        if data.len() > u16::MAX as usize {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "trojan udp frame too large",
            ));
        }
        let Ok(mut writer) = self.writer.try_lock() else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "trojan UDP writer is busy",
            ));
        };
        let mut frame;
        if target == self.relay_addr && domain == self.domain.as_deref() {
            frame = Vec::with_capacity(self.addr_header.len() + 4 + data.len());
            frame.extend_from_slice(&self.addr_header);
        } else {
            let address = addr::SocksAddr::new(target, domain)?;
            frame = Vec::with_capacity(address.encoded_len() + 4 + data.len());
            address.encode(&mut frame);
        }
        frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
        frame.extend_from_slice(CRLF);
        frame.extend_from_slice(data);
        if let Some(current) = current {
            let tls_handoff = self.tls_handoff.ok_or(PacketRejection::Policy)?;
            return self
                .poison
                .write_checked(&mut *writer, &frame, admitted, tls_handoff, current)
                .await;
        }
        let write = self.poison.begin(admitted)?;
        writer.write_all(&frame).await?;
        writer.flush().await?;
        write.complete();
        Ok(())
    }
}

#[async_trait]
impl PacketTransport for TrojanUdpTransport {
    fn relay_addr(&self) -> SocketAddr {
        self.relay_addr
    }

    fn allows_full_cone_replies(&self) -> bool {
        true
    }

    async fn send_packet(&self, data: &[u8]) -> std::io::Result<()> {
        self.send_frame(self.relay_addr, self.domain.as_deref(), data, None, None)
            .await
    }

    async fn send_packet_checked(
        &self,
        data: &[u8],
        current: &(dyn Fn() -> bool + Send + Sync),
    ) -> std::io::Result<()> {
        self.send_frame(
            self.relay_addr,
            self.domain.as_deref(),
            data,
            None,
            Some(current),
        )
        .await
    }

    async fn recv_packet(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        let mut rd = self.reader.lock().await;
        let framing_error = |error: std::io::Error| match self.exit_framing {
            Some((index, wrap)) => wrap(index, error),
            None => error,
        };
        loop {
            let peer = addr::read_reply_source(&mut *rd, self.domain.as_deref(), self.relay_addr)
                .await
                .map_err(|error| {
                    if error
                        .get_ref()
                        .is_some_and(|cause| cause.is::<addr::UnknownReplyAddressType>())
                    {
                        framing_error(error)
                    } else {
                        error
                    }
                })?;
            let mut head = [0u8; 4];
            rd.read_exact(&mut head).await?;
            if &head[2..] != CRLF {
                return Err(framing_error(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "invalid trojan udp frame delimiter",
                )));
            }
            let len = u16::from_be_bytes([head[0], head[1]]) as usize;
            if let Some(peer) = peer {
                if len > buf.len() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "trojan udp frame exceeds buffer",
                    ));
                }
                rd.read_exact(&mut buf[..len]).await?;
                return Ok((len, peer));
            }
            let mut left = len;
            let mut discard = [0u8; 512];
            while left > 0 {
                let chunk = left.min(discard.len());
                rd.read_exact(&mut discard[..chunk]).await?;
                left -= chunk;
            }
        }
    }
}

#[async_trait]
impl MultiTargetTransport for TrojanUdpTransport {
    async fn send_to(
        &self,
        target: SocketAddr,
        domain: Option<&str>,
        data: &[u8],
        _confirmed: bool,
        admitted: Option<&std::sync::atomic::AtomicBool>,
    ) -> std::io::Result<()> {
        let domain = addr::dialed_name(self.domain.as_deref(), domain);
        self.send_frame(target, domain, data, admitted, None).await
    }

    async fn send_to_checked(
        &self,
        target: SocketAddr,
        domain: Option<&str>,
        data: &[u8],
        admitted: Option<&std::sync::atomic::AtomicBool>,
        current: &(dyn Fn() -> bool + Send + Sync),
    ) -> std::io::Result<()> {
        let domain = addr::dialed_name(self.domain.as_deref(), domain);
        self.send_frame(target, domain, data, admitted, Some(current))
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
    fn test_trojan_request_header_encoding() {
        let password = "password123";
        let target: SocketAddr = "93.184.216.34:80".parse().unwrap();

        let header = build_request_header(password, target, None).unwrap();

        let expected_hash = hex_sha224(password);
        assert_eq!(&header[..56], expected_hash.as_bytes());
        assert_eq!(&header[56..58], CRLF);
        assert_eq!(header[58], CMD_TCP);
        assert_eq!(header[59], addr::ATYP_IPV4);
        assert_eq!(&header[60..64], &[93, 184, 216, 34]);
        assert_eq!(&header[64..66], &[0x00, 0x50]);
        assert_eq!(&header[66..68], CRLF);
    }

    #[test]
    fn test_trojan_domain_header_encoding() {
        let password = "secret";
        let target: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let domain = "example.com";

        let header = build_request_header(password, target, Some(domain)).unwrap();

        let expected_hash = hex_sha224(password);
        assert_eq!(&header[..56], expected_hash.as_bytes());
        assert_eq!(&header[56..58], CRLF);
        assert_eq!(header[58], CMD_TCP);
        assert_eq!(header[59], addr::ATYP_DOMAIN);
        assert_eq!(header[60], domain.len() as u8);
        assert_eq!(&header[61..72], domain.as_bytes());
        assert_eq!(&header[72..74], &[0x01, 0xbb]);
        assert_eq!(&header[74..76], CRLF);
    }

    #[test]
    fn test_hex_sha224_known_value() {
        let hash = hex_sha224("");
        assert_eq!(
            hash,
            "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f"
        );
    }
}
