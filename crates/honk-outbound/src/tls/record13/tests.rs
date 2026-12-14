use std::io::{Read as _, Write as _};

use boring::pkey::PKey;
use boring::ssl::{SslAcceptor, SslMethod, SslVersion};
use boring::x509::X509;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use crate::tls::build_connector;
use crate::transport_quality::tcp::ObservedTcp;

fn test_acceptor(max_version: SslVersion) -> SslAcceptor {
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params.distinguished_name = rcgen::DistinguishedName::new();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();

    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor
        .set_certificate(&X509::from_pem(cert.pem().as_bytes()).unwrap())
        .unwrap();
    acceptor
        .set_private_key(&PKey::private_key_from_pem(key.serialize_pem().as_bytes()).unwrap())
        .unwrap();
    acceptor.set_max_proto_version(Some(max_version)).unwrap();
    acceptor.build()
}

fn test_node() -> honk_config::node::Node {
    let node = honk_config::node::Node {
        outbound: honk_config::node::OutboundConfig::Trojan(honk_config::node::TrojanConfig {
            tls: honk_config::node::TlsOptions {
                skip_cert_verify: true,
                ..Default::default()
            },
            ..Default::default()
        }),
        ..Default::default()
    };
    node.validate_protocol().unwrap();
    node
}

#[tokio::test]
async fn tls13_record_stream_roundtrips_short_and_bulk_traffic() {
    let acceptor = test_acceptor(SslVersion::TLS1_3);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let bulk_up: Vec<u8> = (0..256 * 1024usize).map(|i| (i % 251) as u8).collect();
    let bulk_down: Vec<u8> = (0..256 * 1024usize)
        .map(|i| ((i * 7 + 3) % 251) as u8)
        .collect();
    let expected_up = bulk_up.clone();
    let server_down = bulk_down.clone();

    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut tls = acceptor.accept(stream).unwrap();

        // Short HTTP-style ping-pong (triggers BoringSSL NewSessionTicket on TLS 1.3).
        for round in 0..8u8 {
            let mut req = [0u8; 64];
            tls.read_exact(&mut req).unwrap();
            assert!(req.iter().all(|&b| b == round));
            tls.write_all(&[round.wrapping_add(100); 64]).unwrap();
            tls.flush().unwrap();
        }

        // 256 KiB bulk upload then 256 KiB bulk download.
        let mut got_up = vec![0u8; expected_up.len()];
        tls.read_exact(&mut got_up).unwrap();
        assert_eq!(got_up, expected_up);
        tls.write_all(&server_down).unwrap();
        tls.flush().unwrap();
        let _ = tls.shutdown();
    });

    let connector = build_connector(&test_node()).unwrap();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (mut fast, _alpn) = connector
        .connect_fast("localhost", ObservedTcp::new(tcp))
        .await
        .unwrap();
    assert!(
        fast.is_record13(),
        "expected TLS 1.3 connection to promote to Tls13RecordStream"
    );

    for round in 0..8u8 {
        fast.write_all(&[round; 64]).await.unwrap();
        fast.flush().await.unwrap();
        let mut resp = [0u8; 64];
        fast.read_exact(&mut resp).await.unwrap();
        assert!(resp.iter().all(|&b| b == round.wrapping_add(100)));
    }

    fast.write_all(&bulk_up).await.unwrap();
    fast.flush().await.unwrap();
    let mut got_down = vec![0u8; bulk_down.len()];
    fast.read_exact(&mut got_down).await.unwrap();
    assert_eq!(got_down, bulk_down);

    // Clean EOF after server close_notify.
    let mut eof_buf = [0u8; 16];
    let n = fast.read(&mut eof_buf).await.unwrap();
    assert_eq!(n, 0);
    fast.shutdown().await.unwrap();
    server.join().unwrap();
}

#[tokio::test]
async fn tls13_record_stream_caches_tickets_so_the_next_handshake_resumes() {
    let acceptor = test_acceptor(SslVersion::TLS1_3);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        (0..2)
            .map(|_| {
                let (stream, _) = listener.accept().unwrap();
                let mut tls = acceptor.accept(stream).unwrap();
                let reused = tls.ssl().session_reused();
                tls.write_all(b"pong").unwrap();
                tls.flush().unwrap();
                let _ = tls.shutdown();
                reused
            })
            .collect::<Vec<_>>()
    });

    let connector = build_connector(&test_node()).unwrap();
    for _ in 0..2 {
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let (mut fast, _alpn) = connector
            .connect_fast("record13-resume.localhost", ObservedTcp::new(tcp))
            .await
            .unwrap();
        assert!(fast.is_record13());
        // The server's NewSessionTicket records arrive ahead of this reply.
        let mut reply = [0u8; 4];
        fast.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong");
    }
    assert_eq!(server.join().unwrap(), [false, true]);
}

#[tokio::test]
async fn tls12_connection_falls_back_to_boring_stream() {
    let acceptor = test_acceptor(SslVersion::TLS1_2);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut tls = acceptor.accept(stream).unwrap();
        let mut req = [0u8; 5];
        tls.read_exact(&mut req).unwrap();
        assert_eq!(&req, b"hello");
        tls.write_all(b"world").unwrap();
        tls.flush().unwrap();
        let _ = tls.shutdown();
    });

    let connector = build_connector(&test_node()).unwrap();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (mut fast, _alpn) = connector
        .connect_fast("localhost", ObservedTcp::new(tcp))
        .await
        .unwrap();
    assert!(
        !fast.is_record13(),
        "TLS 1.2 must fall back to BoringSSL stream"
    );

    fast.write_all(b"hello").await.unwrap();
    fast.flush().await.unwrap();
    let mut resp = [0u8; 5];
    fast.read_exact(&mut resp).await.unwrap();
    assert_eq!(&resp, b"world");
    server.join().unwrap();
}

async fn direct_read_chunk(fast: &mut super::FastTlsStream, cap: usize) -> Vec<u8> {
    let mut raw = vec![0u8; cap];
    let mut rb = tokio::io::ReadBuf::new(&mut raw);
    std::future::poll_fn(|cx| {
        std::pin::Pin::new(&mut *fast)
            .poll_direct_read(cx, &mut rb)
            .unwrap()
    })
    .await
    .unwrap();
    rb.filled().to_vec()
}

async fn direct_read_all(fast: &mut super::FastTlsStream, step: usize) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let chunk = direct_read_chunk(fast, step).await;
        if chunk.is_empty() {
            return out;
        }
        out.extend_from_slice(&chunk);
    }
}

#[test]
fn exact_record_bridge_drain_buffered_into_handles_partial_and_empty_reads() {
    let mut bridge = super::ExactRecordBridge::new(());
    bridge.rx_buf = b"01234567".to_vec();
    bridge.rx_off = 2;
    assert!(bridge.has_buffered());

    let mut zero = [0u8; 0];
    let mut zero_rb = tokio::io::ReadBuf::new(&mut zero);
    assert_eq!(bridge.drain_buffered_into(&mut zero_rb), 0);
    assert!(bridge.has_buffered());

    let mut part1 = [0u8; 3];
    let mut rb1 = tokio::io::ReadBuf::new(&mut part1);
    assert_eq!(bridge.drain_buffered_into(&mut rb1), 3);
    assert_eq!(rb1.filled(), b"234");
    assert!(bridge.has_buffered());

    let mut part2 = [0u8; 8];
    let mut rb2 = tokio::io::ReadBuf::new(&mut part2);
    assert_eq!(bridge.drain_buffered_into(&mut rb2), 3);
    assert_eq!(rb2.filled(), b"567");
    assert!(!bridge.has_buffered());
    assert!(bridge.rx_buf.is_empty());

    let mut empty = [0u8; 4];
    let mut rb3 = tokio::io::ReadBuf::new(&mut empty);
    assert_eq!(bridge.drain_buffered_into(&mut rb3), 0);
}

#[tokio::test]
async fn tls13_record_stream_direct_drains_plain_then_rx_then_live_socket() {
    let acceptor = test_acceptor(SslVersion::TLS1_3);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (live_tx, live_rx) = std::sync::mpsc::channel();

    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut tls = acceptor.accept(stream).unwrap();
        tls.write_all(b"PLAINTEXT").unwrap();
        tls.flush().unwrap();
        live_rx.recv().unwrap();

        let tcp = tls.get_mut();
        let mut up = [0u8; 8];
        tcp.read_exact(&mut up).unwrap();
        assert_eq!(&up, b"RAW-PING");
        tcp.write_all(b"-LIVE").unwrap();
        tcp.shutdown(std::net::Shutdown::Write).unwrap();
        let mut tail = Vec::new();
        tcp.read_to_end(&mut tail).unwrap();
        assert!(tail.is_empty());
    });

    let connector = build_connector(&test_node()).unwrap();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (mut fast, _alpn) = connector
        .connect_fast("localhost", ObservedTcp::new(tcp))
        .await
        .unwrap();
    assert!(fast.is_record13());

    let mut head4 = [0u8; 4];
    fast.read_exact(&mut head4).await.unwrap();
    assert_eq!(&head4, b"PLAI");

    {
        let super::FastTlsStream::Record13(s) = &mut fast else {
            unreachable!();
        };
        let rx_start = s.rx_len;
        let rx_end = rx_start + 8;
        if s.recv_buf.len() < rx_end {
            s.recv_buf.resize(rx_end, 0);
        }
        s.rx_off = rx_start;
        s.recv_buf[rx_start..rx_end].copy_from_slice(b"-RX-TAIL");
        s.rx_len = rx_end;
    }

    fast.seal_outer_write();
    assert!(fast.has_buffered_input());
    assert!(direct_read_chunk(&mut fast, 0).await.is_empty());
    assert!(fast.has_buffered_input());

    let err = fast.write_all(b"no").await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);

    live_tx.send(()).unwrap();
    let n =
        std::future::poll_fn(|cx| std::pin::Pin::new(&mut fast).poll_direct_write(cx, b"RAW-PING"))
            .await
            .unwrap();
    assert_eq!(n, 8);

    let got = direct_read_all(&mut fast, 3).await;
    assert_eq!(got, b"NTEXT-RX-TAIL-LIVE");
    assert!(!fast.has_buffered_input());

    std::future::poll_fn(|cx| std::pin::Pin::new(&mut fast).poll_direct_shutdown(cx))
        .await
        .unwrap();
    server.join().unwrap();
}

#[tokio::test]
async fn tls13_record_stream_seal_outer_write_ignores_key_update_ack_and_keeps_rx_rekey() {
    use foreign_types::ForeignTypeRef as _;

    let acceptor = test_acceptor(SslVersion::TLS1_3);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (sealed_tx, sealed_rx) = std::sync::mpsc::channel();

    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut tls = acceptor.accept(stream).unwrap();
        tls.write_all(b"before").unwrap();
        tls.flush().unwrap();
        sealed_rx.recv().unwrap();

        unsafe {
            assert_eq!(
                boring_sys::SSL_key_update(
                    tls.ssl().as_ptr(),
                    boring_sys::SSL_KEY_UPDATE_REQUESTED,
                ),
                1
            );
        }
        tls.write_all(b"after-rekey").unwrap();
        tls.flush().unwrap();

        let mut raw = [0u8; 8];
        tls.get_mut().read_exact(&mut raw).unwrap();
        assert_eq!(&raw, b"raw-ping");
        tls.write_all(b"second-rekey").unwrap();
        tls.flush().unwrap();
    });

    let connector = build_connector(&test_node()).unwrap();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (mut fast, _alpn) = connector
        .connect_fast("localhost", ObservedTcp::new(tcp))
        .await
        .unwrap();
    assert!(fast.is_record13());

    let mut before = [0u8; 6];
    fast.read_exact(&mut before).await.unwrap();
    assert_eq!(&before, b"before");

    fast.seal_outer_write();
    sealed_tx.send(()).unwrap();

    let mut after = [0u8; 11];
    fast.read_exact(&mut after).await.unwrap();
    assert_eq!(&after, b"after-rekey");

    let n =
        std::future::poll_fn(|cx| std::pin::Pin::new(&mut fast).poll_direct_write(cx, b"raw-ping"))
            .await
            .unwrap();
    assert_eq!(n, 8);

    let mut second = [0u8; 12];
    fast.read_exact(&mut second).await.unwrap();
    assert_eq!(&second, b"second-rekey");
    server.join().unwrap();
}

#[tokio::test]
async fn fallback_boring_stream_direct_drains_ssl_pending_then_bridge_then_live_tcp() {
    let acceptor = test_acceptor(SslVersion::TLS1_2);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (direct_tx, direct_rx) = std::sync::mpsc::channel();

    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut tls = acceptor.accept(stream).unwrap();
        tls.write_all(b"first").unwrap();
        tls.flush().unwrap();
        tls.write_all(b"second").unwrap();
        tls.flush().unwrap();
        direct_rx.recv().unwrap();

        let tcp = tls.get_mut();
        let mut up = [0u8; 2];
        tcp.read_exact(&mut up).unwrap();
        assert_eq!(&up, b"up");
        tcp.write_all(b"-live").unwrap();
        tcp.shutdown(std::net::Shutdown::Write).unwrap();
        let mut tail = Vec::new();
        tcp.read_to_end(&mut tail).unwrap();
        assert!(tail.is_empty());
    });

    let connector = build_connector(&test_node()).unwrap();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let (mut fast, _alpn) = connector
        .connect_fast("localhost", ObservedTcp::new(tcp))
        .await
        .unwrap();
    assert!(!fast.is_record13());
    fast.set_single_record_reads(true);

    let mut first = [0u8; 16];
    let n1 = fast.read(&mut first).await.unwrap();
    assert_eq!(&first[..n1], b"first");

    let mut second_head = [0u8; 2];
    fast.read_exact(&mut second_head).await.unwrap();
    assert_eq!(&second_head, b"se");

    {
        let super::FastTlsStream::Boring(b) = &mut fast else {
            unreachable!();
        };
        let bridge = b.0.get_mut();
        bridge.rx_buf = b"-bridge".to_vec();
        bridge.rx_off = 0;
    }

    fast.seal_outer_write();
    assert!(fast.has_buffered_input());
    direct_tx.send(()).unwrap();

    let n = std::future::poll_fn(|cx| std::pin::Pin::new(&mut fast).poll_direct_write(cx, b"up"))
        .await
        .unwrap();
    assert_eq!(n, 2);

    let got = direct_read_all(&mut fast, 3).await;
    assert_eq!(got, b"cond-bridge-live");
    assert!(!fast.has_buffered_input());

    std::future::poll_fn(|cx| std::pin::Pin::new(&mut fast).poll_direct_shutdown(cx))
        .await
        .unwrap();
    server.join().unwrap();
}
