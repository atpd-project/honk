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
