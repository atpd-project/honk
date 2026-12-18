use std::io;
use std::net::SocketAddr;

use bytes::Bytes;

use super::addr;

#[cfg(any(feature = "rprx", test))]
pub(crate) use honk_transport::uot::MAX_ADDR_LEN;
use honk_transport::uot::UotFramingError;
pub(crate) use honk_transport::uot::{
    AddrDecoder, AddrFraming, MAGIC_ADDRESS, MAX_PACKET_SIZE, request, validate_packet_len,
};
#[cfg(feature = "rprx")]
pub(crate) use honk_transport::uot::{Decoder, PACKETADDR_MAGIC_ADDRESS, encode_packet};

pub(in crate::proxy) use stream::StreamUotTransport;

mod stream {
    use super::*;
    use crate::proxy::chain::UdpExit;
    use crate::proxy::error::HopIoFailure;
    use crate::proxy::{
        AsyncReadWrite, FramePoison, MultiTargetTransport, NodeFailure, PacketRejection,
        PacketTransport,
    };
    use crate::runtime::flow_observation::request_write;
    use async_trait::async_trait;
    use std::sync::atomic::AtomicBool;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
    use tokio::sync::Mutex;

    type Stream = Box<dyn AsyncReadWrite>;

    /// A non-connect UoT v2 association. The request precedes the first datagram;
    /// all datagrams carry their own address, including replies from other peers.
    pub(in crate::proxy) struct StreamUotTransport {
        reader: Mutex<(ReadHalf<Stream>, AddrDecoder)>,
        writer: Mutex<(WriteHalf<Stream>, Bytes)>,
        poison: FramePoison,
        target: SocketAddr,
        target_domain: Option<Box<str>>,
        tls_handoff: Option<bool>,
        exit: Option<UdpExit>,
    }

    impl StreamUotTransport {
        pub(in crate::proxy) fn new(
            stream: Stream,
            target: SocketAddr,
            target_domain: Option<Box<str>>,
            request: Bytes,
            native_tls_handoff: Option<bool>,
            exit: Option<UdpExit>,
        ) -> Self {
            let (reader, writer) = tokio::io::split(stream);
            Self {
                reader: Mutex::new((reader, AddrDecoder::new(AddrFraming::UOT_V1))),
                writer: Mutex::new((writer, request)),
                poison: FramePoison::default(),
                target,
                target_domain,
                tls_handoff: exit.map(|exit| exit.tls_handoff).or(native_tls_handoff),
                exit,
            }
        }

        async fn send_inner(
            &self,
            target: SocketAddr,
            domain: Option<&str>,
            data: &[u8],
            confirmed: bool,
            admitted: Option<&AtomicBool>,
            current: Option<&(dyn Fn() -> bool + Send + Sync)>,
        ) -> io::Result<()> {
            let mut writer = self.writer.lock().await;
            let (stream, setup) = &mut *writer;
            let frame = AddrFraming::UOT_V1.encode(setup, target, domain, data, MAX_PACKET_SIZE)?;
            let write = async {
                if let Some(current) = current {
                    let tls_handoff = self.tls_handoff.ok_or(PacketRejection::Policy)?;
                    return self
                        .poison
                        .write_checked(stream, &frame, admitted, tls_handoff, current)
                        .await;
                }
                let guard = self.poison.begin(admitted)?;
                stream.write_all(&frame).await?;
                stream.flush().await?;
                guard.complete();
                Ok(())
            };
            if confirmed {
                request_write(std::pin::pin!(write)).await?;
            } else {
                write.await?;
            }
            // A withdrawn first send leaves the request available to the next view.
            *setup = Bytes::new();
            Ok(())
        }

        fn framing_error(&self, error: io::Error) -> io::Error {
            if let Some(exit) = self.exit
                && error
                    .get_ref()
                    .is_some_and(|cause| cause.is::<UotFramingError>())
            {
                let error = io::Error::new(error.kind(), NodeFailure(error.into()));
                return HopIoFailure::io(exit.index, error, false);
            }
            error
        }
    }

    impl std::fmt::Debug for StreamUotTransport {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("StreamUotTransport")
                .field("target", &self.target)
                .finish_non_exhaustive()
        }
    }

    #[async_trait]
    impl PacketTransport for StreamUotTransport {
        fn relay_addr(&self) -> SocketAddr {
            self.target
        }

        fn allows_full_cone_replies(&self) -> bool {
            true
        }

        async fn send_packet(&self, data: &[u8]) -> io::Result<()> {
            self.send_inner(
                self.target,
                self.target_domain.as_deref(),
                data,
                false,
                None,
                None,
            )
            .await
        }

        async fn send_packet_confirmed(&self, data: &[u8]) -> io::Result<()> {
            self.send_inner(
                self.target,
                self.target_domain.as_deref(),
                data,
                true,
                None,
                None,
            )
            .await
        }

        async fn send_packet_checked(
            &self,
            data: &[u8],
            current: &(dyn Fn() -> bool + Send + Sync),
        ) -> io::Result<()> {
            self.send_inner(
                self.target,
                self.target_domain.as_deref(),
                data,
                true,
                None,
                Some(current),
            )
            .await
        }

        async fn recv_packet(&self, output: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            let mut reader = self.reader.lock().await;
            let (stream, decoder) = &mut *reader;
            loop {
                if let Some(frame) = decoder
                    .next_packet(output, self.target, self.target_domain.as_deref())
                    .map_err(|e| self.framing_error(e))?
                {
                    if let Some(packet) = frame.packet {
                        return Ok(packet);
                    }
                    continue;
                }
                let mut chunk = [0; 16 * 1024];
                let size = stream.read(&mut chunk).await?;
                if size == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                decoder
                    .push(&chunk[..size])
                    .map_err(|e| self.framing_error(e))?;
            }
        }
    }

    #[async_trait]
    impl MultiTargetTransport for StreamUotTransport {
        async fn send_to(
            &self,
            target: SocketAddr,
            domain: Option<&str>,
            data: &[u8],
            confirmed: bool,
            admitted: Option<&AtomicBool>,
        ) -> io::Result<()> {
            let domain = addr::dialed_name(self.target_domain.as_deref(), domain);
            self.send_inner(target, domain, data, confirmed, admitted, None)
                .await
        }

        async fn send_to_checked(
            &self,
            target: SocketAddr,
            domain: Option<&str>,
            data: &[u8],
            admitted: Option<&AtomicBool>,
            current: &(dyn Fn() -> bool + Send + Sync),
        ) -> io::Result<()> {
            let domain = addr::dialed_name(self.target_domain.as_deref(), domain);
            self.send_inner(target, domain, data, true, admitted, Some(current))
                .await
        }

        fn frame_stream_torn(&self) -> bool {
            self.poison.is_set()
        }
    }
}

#[cfg(feature = "rprx")]
pub(in crate::proxy) use packetaddr::PacketAddrTransport;

#[cfg(any(feature = "rprx", test))]
mod packetaddr {
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use async_trait::async_trait;

    use crate::proxy::{MultiTargetTransport, PacketTransport};

    const ATYP_IPV4: u8 = 0x01;
    const ATYP_IPV6: u8 = 0x02;

    pub(crate) fn encode_packetaddr_datagram(
        target: SocketAddr,
        target_domain: Option<&str>,
        data: &[u8],
    ) -> io::Result<Vec<u8>> {
        if target_domain.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "packetaddr: domain destination is not supported",
            ));
        }
        let mut out = Vec::with_capacity(19 + data.len());
        match target.ip() {
            IpAddr::V4(ip) => {
                out.push(ATYP_IPV4);
                out.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                out.push(ATYP_IPV6);
                out.extend_from_slice(&ip.octets());
            }
        }
        out.extend_from_slice(&target.port().to_be_bytes());
        out.extend_from_slice(data);
        Ok(out)
    }

    pub(crate) fn decode_packetaddr_datagram(frame: &[u8]) -> io::Result<(SocketAddr, &[u8])> {
        let (&atyp, rest) = frame
            .split_first()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty packetaddr frame"))?;
        let (ip, after_ip) = match atyp {
            ATYP_IPV4 => {
                if rest.len() < 4 + 2 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated packetaddr IPv4 frame",
                    ));
                }
                let octets: [u8; 4] = rest[..4].try_into().expect("4 bytes");
                (IpAddr::V4(Ipv4Addr::from(octets)), &rest[4..])
            }
            ATYP_IPV6 => {
                if rest.len() < 16 + 2 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "truncated packetaddr IPv6 frame",
                    ));
                }
                let octets: [u8; 16] = rest[..16].try_into().expect("16 bytes");
                (IpAddr::V6(Ipv6Addr::from(octets)), &rest[16..])
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unsupported packetaddr address type",
                ));
            }
        };
        let port = u16::from_be_bytes([after_ip[0], after_ip[1]]);
        Ok((SocketAddr::new(ip, port), &after_ip[2..]))
    }

    /// Full-cone `sp.packet-addr.v2fly.arpa` PacketAddr wrapper over a native
    /// packet stream transport (VLESS or VMess `CMD_UDP`).
    #[derive(Debug)]
    #[cfg(any(feature = "rprx", test))]
    #[cfg_attr(not(feature = "rprx"), allow(dead_code))]
    pub(in crate::proxy) struct PacketAddrTransport {
        inner: Arc<dyn PacketTransport>,
        target: SocketAddr,
    }

    #[cfg(any(feature = "rprx", test))]
    #[cfg_attr(not(feature = "rprx"), allow(dead_code))]
    impl PacketAddrTransport {
        pub(in crate::proxy) fn new(inner: Arc<dyn PacketTransport>, target: SocketAddr) -> Self {
            Self { inner, target }
        }
    }

    #[cfg(any(feature = "rprx", test))]
    #[async_trait]
    impl PacketTransport for PacketAddrTransport {
        fn relay_addr(&self) -> SocketAddr {
            self.target
        }

        fn allows_full_cone_replies(&self) -> bool {
            true
        }

        async fn send_packet(&self, data: &[u8]) -> io::Result<()> {
            let framed = encode_packetaddr_datagram(self.target, None, data)?;
            self.inner.send_packet(&framed).await
        }

        async fn send_packet_confirmed(&self, data: &[u8]) -> io::Result<()> {
            let framed = encode_packetaddr_datagram(self.target, None, data)?;
            self.inner.send_packet_confirmed(&framed).await
        }

        async fn send_packet_checked(
            &self,
            data: &[u8],
            current: &(dyn Fn() -> bool + Send + Sync),
        ) -> io::Result<()> {
            let framed = encode_packetaddr_datagram(self.target, None, data)?;
            self.inner.send_packet_checked(&framed, current).await
        }

        async fn recv_packet(&self, output: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            let mut scratch = vec![0u8; 19 + output.len().min(crate::proxy::uot::MAX_PACKET_SIZE)];
            let (n, _) = self.inner.recv_packet(&mut scratch).await?;
            let (src, payload) = decode_packetaddr_datagram(&scratch[..n])?;
            if payload.len() > output.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "packetaddr datagram exceeds buffer",
                ));
            }
            output[..payload.len()].copy_from_slice(payload);
            Ok((payload.len(), src))
        }
    }

    #[async_trait]
    impl MultiTargetTransport for PacketAddrTransport {
        async fn send_to(
            &self,
            target: SocketAddr,
            target_domain: Option<&str>,
            data: &[u8],
            confirmed: bool,
            _admitted: Option<&AtomicBool>,
        ) -> io::Result<()> {
            let framed = encode_packetaddr_datagram(target, target_domain, data)?;
            if confirmed {
                self.inner.send_packet_confirmed(&framed).await
            } else {
                self.inner.send_packet(&framed).await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::chain::UdpExit;
    use crate::proxy::error::{HopIoFailure, io_node_failure};
    use crate::proxy::{
        AsyncReadWrite, DialFailureScope, NodeFailure, PacketRejection, PacketTransport,
        dial_failure_scope, io_packet_rejection, is_frame_interrupted,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn exit_transport(stream: impl AsyncReadWrite + 'static) -> StreamUotTransport {
        let target = SocketAddr::from(([192, 0, 2, 1], 53));
        StreamUotTransport::new(
            Box::new(stream),
            target,
            None,
            request(false, target, None).unwrap(),
            None,
            Some(UdpExit {
                index: 1,
                tls_handoff: false,
            }),
        )
    }

    #[tokio::test]
    async fn checked_packet_preserves_setup_and_fences_partial_writes() {
        use std::sync::atomic::{AtomicBool, Ordering};

        const FIRST: &[u8] = &[
            0, 1, 192, 0, 2, 1, 0, 53, 0, 192, 0, 2, 1, 0, 53, 0, 1, b'x',
        ];
        for (free, interrupt) in [(0, false), (1, false), (1, true)] {
            let (mut stream, mut peer) = tokio::io::duplex(32);
            stream.write_all(&[0; 32][free..]).await.unwrap();
            let transport = exit_transport(stream);
            let current = AtomicBool::new(true);
            let allowed = || current.load(Ordering::Relaxed);
            let mut send = transport.send_packet_checked(b"x", &allowed);
            assert!(futures_util::poll!(send.as_mut()).is_pending());
            current.store(false, Ordering::Relaxed);
            if interrupt {
                drop(send);
                let error = transport.send_packet(b"y").await.unwrap_err();
                assert!(is_frame_interrupted(&error));
                continue;
            }
            peer.read_exact(&mut [0; 32][free..]).await.unwrap();
            if free == 0 {
                assert_eq!(
                    io_packet_rejection(&send.await.unwrap_err()),
                    Some(PacketRejection::Cancelled)
                );
                transport.send_packet_checked(b"x", &|| true).await.unwrap();
            } else {
                send.await.unwrap();
            }
            let mut frame = [0; FIRST.len()];
            peer.read_exact(&mut frame).await.unwrap();
            assert_eq!(frame, FIRST);
        }
    }

    #[tokio::test]
    async fn only_wire_framing_faults_belong_to_the_exit() {
        let (stream, mut peer) = tokio::io::duplex(32);
        let transport = exit_transport(stream);
        peer.write_all(&[0, 192, 0, 2, 7, 0, 53, 0, 1, b'x', 0xff])
            .await
            .unwrap();
        let short = transport.recv_packet(&mut []).await.unwrap_err();
        assert_eq!(short.kind(), io::ErrorKind::InvalidData);
        assert_eq!(dial_failure_scope(&short), DialFailureScope::Unattributed);
        assert!(!io_node_failure(&short));
        let mut data = [0];
        assert_eq!(
            transport.recv_packet(&mut data).await.unwrap(),
            (1, SocketAddr::from(([192, 0, 2, 7], 53)))
        );
        assert_eq!(&data, b"x");
        let invalid = transport.recv_packet(&mut data).await.unwrap_err();
        assert_eq!(dial_failure_scope(&invalid), DialFailureScope::Hop(1));
        assert!(io_node_failure(&invalid));
    }

    #[tokio::test]
    async fn carrier_read_failure_keeps_its_original_hop() {
        #[derive(Debug)]
        struct FailedRead;
        impl tokio::io::AsyncRead for FailedRead {
            fn poll_read(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
                _: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<io::Result<()>> {
                let cause = io::Error::other(NodeFailure(anyhow::anyhow!("entry failure")));
                std::task::Poll::Ready(Err(HopIoFailure::io(0, cause, false)))
            }
        }
        let transport = exit_transport(tokio::io::join(FailedRead, tokio::io::sink()));
        let error = transport.recv_packet(&mut [0]).await.unwrap_err();
        assert_eq!(dial_failure_scope(&error), DialFailureScope::Hop(0));
        assert!(io_node_failure(&error));
    }

    #[test]
    fn packetaddr_roundtrip_v4_v6_and_rejects_domain() {
        let v4: SocketAddr = "198.51.100.7:5353".parse().unwrap();
        let enc4 = packetaddr::encode_packetaddr_datagram(v4, None, b"dns-q").unwrap();
        assert_eq!(enc4[0], 0x01);
        assert_eq!(
            packetaddr::decode_packetaddr_datagram(&enc4).unwrap(),
            (v4, b"dns-q".as_slice())
        );

        let v6: SocketAddr = "[2001:db8::9]:8443".parse().unwrap();
        let enc6 = packetaddr::encode_packetaddr_datagram(v6, None, b"quic-d").unwrap();
        assert_eq!(enc6[0], 0x02);
        assert_eq!(
            packetaddr::decode_packetaddr_datagram(&enc6).unwrap(),
            (v6, b"quic-d".as_slice())
        );

        assert!(packetaddr::encode_packetaddr_datagram(v4, Some("example.com"), b"x").is_err());
    }
}
