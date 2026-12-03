use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use boring::pkey::PKey;
use boring::ssl::{SslAcceptor, SslMethod};
use boring::x509::X509;
use bytes::Bytes;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, UdpSocket};

use super::codec::{DerpFrame, decode_frame, encode_frame, read_frame, write_frame};
use super::*;
use crate::control::{DerpMap, DerpNode, DerpRegion};
use crate::keys::{KeyPair32, NodeIdentity};
use crate::transport::{AsyncReadWrite, MarkedDirectTransport, TailscaleTransport};

struct CountingTransport {
    tcp_calls: AtomicUsize,
    inner: MarkedDirectTransport,
}

#[async_trait::async_trait]
impl TailscaleTransport for CountingTransport {
    async fn connect_tcp(
        &self,
        addr: SocketAddr,
        timeout: Duration,
    ) -> io::Result<Box<dyn AsyncReadWrite>> {
        self.tcp_calls.fetch_add(1, Ordering::Relaxed);
        self.inner.connect_tcp(addr, timeout).await
    }

    async fn bind_udp(&self, ipv6: bool) -> io::Result<Arc<UdpSocket>> {
        self.inner.bind_udp(ipv6).await
    }
}

#[tokio::test]
async fn derp_frame_roundtrip_and_relay() {
    let key = [0x7au8; 32];
    let frame = DerpFrame::SendPacket {
        dst_key: key,
        packet: Bytes::from_static(b"wg-pkt"),
    };
    let encoded = encode_frame(&frame);
    let decoded = decode_frame(encoded[0], &encoded[5..]).unwrap();
    assert_eq!(decoded, frame);

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert_der = cert.cert.der().to_vec();
    let key_der = cert.signing_key.serialize_der();

    let mut acceptor_builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor_builder
        .set_certificate(&X509::from_der(&cert_der).unwrap())
        .unwrap();
    acceptor_builder
        .set_private_key(&PKey::private_key_from_der(&key_der).unwrap())
        .unwrap();
    let acceptor = Arc::new(acceptor_builder.build());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_key = KeyPair32::generate();
    let server_pub = server_key.public;

    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = tokio_boring::accept(&acceptor, tcp).await.unwrap();
        let mut req = Vec::new();
        let mut tmp = [0u8; 1];
        while !req.ends_with(b"\r\n\r\n") {
            let n = tls.read(&mut tmp).await.unwrap();
            assert!(n > 0);
            req.push(tmp[0]);
        }
        tls.write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n",
        )
        .await
        .unwrap();
        tls.flush().await.unwrap();

        write_frame(&mut tls, &DerpFrame::ServerKey(server_pub))
            .await
            .unwrap();
        let client_info = read_frame(&mut tls).await.unwrap();
        let DerpFrame::ClientInfo {
            client_key,
            payload,
        } = client_info
        else {
            panic!("expected ClientInfo, got {client_info:?}");
        };
        // The Go server opens this with nacl box.Open(nonce || box, clientKey, serverPrivate).
        use crypto_box::aead::Aead as _;
        let opened = crypto_box::SalsaBox::new(
            &crypto_box::PublicKey::from(client_key),
            &crypto_box::SecretKey::from(server_key.private),
        )
        .decrypt(
            crypto_box::Nonce::from_slice(&payload[..24]),
            &payload[24..],
        )
        .expect("ClientInfo must be a NaCl box");
        let info: serde_json::Value = serde_json::from_slice(&opened).unwrap();
        assert_eq!(info["version"], 2);
        write_frame(&mut tls, &DerpFrame::ServerInfo(Bytes::from_static(b"{}")))
            .await
            .unwrap();

        // Send a KeepAlive + Ping, then echo SendPacket back as RecvPacket.
        write_frame(&mut tls, &DerpFrame::KeepAlive).await.unwrap();
        write_frame(&mut tls, &DerpFrame::Ping(*b"12345678"))
            .await
            .unwrap();

        let mut saw_pong = false;
        let mut saw_pkt = false;
        while !(saw_pong && saw_pkt) {
            match read_frame(&mut tls).await.unwrap() {
                DerpFrame::Pong(p) if &p == b"12345678" => saw_pong = true,
                DerpFrame::SendPacket { dst_key, packet } => {
                    saw_pkt = true;
                    write_frame(
                        &mut tls,
                        &DerpFrame::RecvPacket {
                            src_key: dst_key,
                            packet,
                        },
                    )
                    .await
                    .unwrap();
                }
                other => panic!("unexpected DERP frame from client: {other:?}"),
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    });

    let transport = Arc::new(CountingTransport {
        tcp_calls: AtomicUsize::new(0),
        inner: MarkedDirectTransport::new(0x100, None),
    });
    let pool = DerpPool::new(NodeIdentity::generate(), transport.clone());
    pool.add_extra_ca_der(cert_der);

    let map = DerpMap {
        regions: [(
            1u16,
            DerpRegion {
                region_id: 1,
                region_code: "test".into(),
                region_name: "Test".into(),
                nodes: vec![DerpNode {
                    name: "1a".into(),
                    region_id: 1,
                    host_name: "localhost".into(),
                    stun_port: 3478,
                    derp_port: addr.port(),
                    ipv4: Some("127.0.0.1".into()),
                    ipv6: None,
                    insecure_for_tests: false,
                }],
            },
        )]
        .into_iter()
        .collect(),
    };
    pool.update_map(&map).await;

    let peer_key = [0x44u8; 32];
    // Retry briefly while region handshake completes
    for _ in 0..20 {
        if pool.send_packet(1, peer_key, b"hello-derp").await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let (region_id, src_key, relayed) =
        tokio::time::timeout(Duration::from_secs(3), pool.recv_packet())
            .await
            .expect("timed out waiting for relayed DERP packet")
            .expect("DERP inbound closed");
    assert_eq!(region_id, 1);
    assert_eq!(src_key, peer_key);
    assert_eq!(&relayed[..], b"hello-derp");
    assert_eq!(transport.tcp_calls.load(Ordering::Relaxed), 1);
    pool.shutdown().await;
}

#[test]
fn peer_gone_accepts_trailing_reason_byte() {
    let mut payload = vec![0x5au8; 32];
    payload.push(1);
    assert_eq!(
        decode_frame(super::codec::FRAME_PEER_GONE, &payload).unwrap(),
        DerpFrame::PeerGone([0x5a; 32])
    );
    assert!(decode_frame(super::codec::FRAME_PEER_GONE, &payload[..31]).is_err());
}
