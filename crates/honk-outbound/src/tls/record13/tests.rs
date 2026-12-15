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

fn test_server_acceptor_with_keylog(max_version: SslVersion) -> SslAcceptor {
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params.distinguished_name = rcgen::DistinguishedName::new();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();

    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor.set_keylog_callback(super::capture_tls13_keylog);
    acceptor
        .set_certificate(&X509::from_pem(cert.pem().as_bytes()).unwrap())
        .unwrap();
    acceptor
        .set_private_key(&PKey::private_key_from_pem(key.serialize_pem().as_bytes()).unwrap())
        .unwrap();
    acceptor.set_max_proto_version(Some(max_version)).unwrap();
    acceptor.build()
}

#[tokio::test]
async fn accept_fast_tcp_promotes_tls13_roundtrips_bulk_and_handles_key_update_and_eof() {
    use foreign_types::ForeignTypeRef as _;

    let acceptor = test_server_acceptor_with_keylog(SslVersion::TLS1_3);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let bulk_up: Vec<u8> = (0..256 * 1024usize).map(|i| (i % 251) as u8).collect();
    let bulk_down: Vec<u8> = (0..256 * 1024usize)
        .map(|i| ((i * 7 + 3) % 251) as u8)
        .collect();
    let expected_up = bulk_up.clone();
    let server_down = bulk_down.clone();

    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut fast = super::accept_fast_tcp(&acceptor, tcp).await.unwrap();
        assert!(
            fast.is_record13(),
            "expected TLS 1.3 inbound connection to promote to Tls13RecordStream"
        );

        let mut req = [0u8; 8];
        fast.read_exact(&mut req).await.unwrap();
        assert_eq!(&req, b"pipeline");
        fast.write_all(b"ack-pong").await.unwrap();
        fast.flush().await.unwrap();

        let mut got_up = vec![0u8; expected_up.len()];
        fast.read_exact(&mut got_up).await.unwrap();
        assert_eq!(got_up, expected_up);

        // Post-rekey small exchange verifies server handles client KeyUpdate cleanly.
        let mut rekey_msg = [0u8; 6];
        fast.read_exact(&mut rekey_msg).await.unwrap();
        assert_eq!(&rekey_msg, b"rekey!");

        fast.write_all(&server_down).await.unwrap();
        fast.shutdown().await.unwrap();

        let mut eof = [0u8; 8];
        assert_eq!(fast.read(&mut eof).await.unwrap(), 0);
    });

    let connector = build_connector(&test_node()).unwrap();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let mut tls_client =
        tokio_boring::connect(connector.configuration(None).unwrap(), "localhost", tcp)
            .await
            .unwrap();

    tls_client.write_all(b"pipeline").await.unwrap();
    tls_client.flush().await.unwrap();
    let mut ack = [0u8; 8];
    tls_client.read_exact(&mut ack).await.unwrap();
    assert_eq!(&ack, b"ack-pong");

    tls_client.write_all(&bulk_up).await.unwrap();
    tls_client.flush().await.unwrap();

    unsafe {
        assert_eq!(
            boring_sys::SSL_key_update(
                tls_client.ssl().as_ptr(),
                boring_sys::SSL_KEY_UPDATE_REQUESTED,
            ),
            1
        );
    }
    tls_client.write_all(b"rekey!").await.unwrap();
    tls_client.flush().await.unwrap();

    let mut got_down = vec![0u8; bulk_down.len()];
    tls_client.read_exact(&mut got_down).await.unwrap();
    assert_eq!(got_down, bulk_down);
    tls_client.shutdown().await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn accept_fast_tcp_falls_back_cleanly_on_tls12() {
    let acceptor = test_server_acceptor_with_keylog(SslVersion::TLS1_2);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut fast = super::accept_fast_tcp(&acceptor, tcp).await.unwrap();
        assert!(
            !fast.is_record13(),
            "TLS 1.2 inbound connection must fall back cleanly"
        );
        let mut req = [0u8; 5];
        fast.read_exact(&mut req).await.unwrap();
        assert_eq!(&req, b"tls12");
        fast.write_all(b"ok-12").await.unwrap();
        fast.shutdown().await.unwrap();
    });

    let connector = build_connector(&test_node()).unwrap();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let mut tls_client =
        tokio_boring::connect(connector.configuration(None).unwrap(), "localhost", tcp)
            .await
            .unwrap();
    tls_client.write_all(b"tls12").await.unwrap();
    tls_client.flush().await.unwrap();
    let mut resp = [0u8; 5];
    tls_client.read_exact(&mut resp).await.unwrap();
    assert_eq!(&resp, b"ok-12");
    tls_client.shutdown().await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn try_into_direct_inner_fails_closed_until_both_halves_are_direct_and_flushed() {
    let acceptor = test_server_acceptor_with_keylog(SslVersion::TLS1_3);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut fast = super::accept_fast_tcp(&acceptor, tcp).await.unwrap();
        fast.set_one_record_per_read(true);

        let mut hdr = [0u8; 6];
        fast.read_exact(&mut hdr).await.unwrap();
        assert_eq!(&hdr, b"direct");

        // Fail closed before both rx and tx switch to direct.
        assert!(fast.can_direct_tcp());
        fast.enable_direct_rx();
        fast = match fast.try_into_direct_tcp() {
            Err(s) => s,
            Ok(_) => panic!("try_into_direct_tcp must fail closed before enable_direct_tx"),
        };

        fast.write_all(b"ack").await.unwrap();
        fast.flush().await.unwrap();
        assert!(fast.enable_direct_tx());

        let (mut raw_tcp, prefix) = fast
            .try_into_direct_tcp()
            .expect("flushed rx+tx direct stream should unwrap cleanly");
        let mut raw_msg = prefix;
        let mut tail = vec![0u8; 16 - raw_msg.len()];
        if !tail.is_empty() {
            raw_tcp.read_exact(&mut tail).await.unwrap();
            raw_msg.extend_from_slice(&tail);
        }
        assert_eq!(&raw_msg, b"raw-pipelined-16");
        raw_tcp.write_all(b"raw-down").await.unwrap();
        raw_tcp.shutdown().await.unwrap();
    });

    let connector = build_connector(&test_node()).unwrap();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let mut tls_client =
        tokio_boring::connect(connector.configuration(None).unwrap(), "localhost", tcp)
            .await
            .unwrap();
    tls_client.write_all(b"direct").await.unwrap();
    tls_client.flush().await.unwrap();
    // Send raw post-Direct bytes right behind the TLS 1.3 record before switching read.
    tls_client
        .get_mut()
        .write_all(b"raw-pipelined-16")
        .await
        .unwrap();
    tls_client.get_mut().flush().await.unwrap();

    let mut ack = [0u8; 3];
    tls_client.read_exact(&mut ack).await.unwrap();
    assert_eq!(&ack, b"ack");

    let mut down = [0u8; 8];
    tls_client.get_mut().read_exact(&mut down).await.unwrap();
    assert_eq!(&down, b"raw-down");
    server.await.unwrap();
}
