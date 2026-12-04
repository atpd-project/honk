use super::*;
use std::io::{Read as _, Write as _};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::rustls;

/// Kernel TLS needs the `tls` module; CI loads it and sets this so a missing
/// module fails instead of skipping.
fn require_ktls() -> bool {
    std::env::var_os("HONK_REQUIRE_KTLS").is_some()
}

fn rustls_server(
    suite: rustls::SupportedCipherSuite,
) -> (std::net::TcpListener, std::sync::Arc<rustls::ServerConfig>) {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let mut provider = rustls::crypto::ring::default_provider();
    provider.cipher_suites = vec![suite];
    let config = rustls::ServerConfig::builder_with_provider(provider.into())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(signing_key.serialize_der().into()),
        )
        .unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    (listener, std::sync::Arc::new(config))
}

async fn client(port: u16) -> TlsBatchStream {
    client_with_sndbuf(port, None).await
}

async fn client_with_sndbuf(port: u16, sndbuf: Option<u32>) -> TlsBatchStream {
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
    let connector = build_connector(&node).unwrap();
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    if let Some(size) = sndbuf {
        socket.set_send_buffer_size(size).unwrap();
    }
    let tcp = socket
        .connect(std::net::SocketAddr::from(([127, 0, 0, 1], port)))
        .await
        .unwrap();
    let observed = crate::transport_quality::tcp::ObservedTcp::new(tcp);
    TlsBatchStream::new(connector.connect("localhost", observed).await.unwrap())
}

fn payload() -> Vec<u8> {
    (0..1_048_576 + 4093usize)
        .map(|i| (i % 251) as u8)
        .collect()
}

/// Writes in mixed sizes so records both below and above 16 KiB are sealed.
async fn write_mixed(stream: &mut TlsBatchStream, data: &[u8]) {
    let mut sizes = [1usize, 700, 16_384, 16_385, 65_532, 131_072]
        .iter()
        .cycle();
    let mut off = 0;
    while off < data.len() {
        let end = (off + sizes.next().unwrap()).min(data.len());
        stream.write_all(&data[off..end]).await.unwrap();
        off = end;
    }
    stream.flush().await.unwrap();
}

#[tokio::test]
async fn ktls_tx_round_trips_each_tls13_cipher_and_closes_cleanly() {
    use rustls::crypto::ring::cipher_suite::*;
    for suite in [
        TLS13_AES_128_GCM_SHA256,
        TLS13_AES_256_GCM_SHA384,
        TLS13_CHACHA20_POLY1305_SHA256,
    ] {
        let (listener, config) = rustls_server(suite);
        let port = listener.local_addr().unwrap().port();
        let expected = payload();
        let server = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let conn = rustls::ServerConnection::new(config).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            let mut got = vec![0u8; expected.len()];
            tls.read_exact(&mut got).unwrap();
            assert!(got == expected, "{suite:?}: plaintext mismatch");
            tls.write_all(b"pong").unwrap();
            tls.flush().unwrap();
            // Clean close_notify reads as Ok(0); a bare FIN is UnexpectedEof.
            let mut rest = Vec::new();
            tls.read_to_end(&mut rest).unwrap();
            assert!(rest.is_empty());
        });

        let mut stream = client(port).await;
        if !stream.ktls_tx() {
            assert!(!require_ktls(), "{suite:?}: kernel TLS was not enabled");
            eprintln!("skipping {suite:?}: kernel TLS unavailable");
            drop(stream);
            server.join().ok();
            return;
        }
        write_mixed(&mut stream, &payload()).await;
        let mut reply = [0u8; 8];
        let n = stream.read(&mut reply).await.unwrap();
        assert_eq!(&reply[..n], b"pong");
        stream.shutdown().await.unwrap();
        server.join().unwrap();
    }
}

#[tokio::test]
async fn ktls_tx_survives_a_peer_key_update_request() {
    let (listener, config) =
        rustls_server(rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256);
    let port = listener.local_addr().unwrap().port();
    let expected = payload();
    let server = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let conn = rustls::ServerConnection::new(config).unwrap();
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        let half = expected.len() / 2;
        let mut got = vec![0u8; expected.len()];
        tls.read_exact(&mut got[..half]).unwrap();
        // KeyUpdate(update_requested), then data under the new server key.
        tls.conn.refresh_traffic_keys().unwrap();
        tls.write_all(b"rekeyed").unwrap();
        tls.flush().unwrap();
        tls.read_exact(&mut got[half..]).unwrap();
        assert!(got == expected, "plaintext mismatch after KeyUpdate");
        tls.write_all(b"done").unwrap();
        tls.flush().unwrap();
    });

    let mut stream = client(port).await;
    if !stream.ktls_tx() {
        assert!(!require_ktls(), "kernel TLS was not enabled");
        drop(stream);
        server.join().ok();
        return;
    }
    let data = payload();
    let half = data.len() / 2;
    write_mixed(&mut stream, &data[..half]).await;
    let mut reply = [0u8; 7];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"rekeyed");
    write_mixed(&mut stream, &data[half..]).await;
    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"done");
    server.join().unwrap();
}

#[tokio::test]
async fn ktls_tx_keeps_boringssl_alerts_off_the_wire() {
    let (listener, config) =
        rustls_server(rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256);
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let conn = rustls::ServerConnection::new(config).unwrap();
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        let mut hello = [0u8; 5];
        tls.read_exact(&mut hello).unwrap();
        // A forged application_data record fails the client's AEAD check,
        // which makes BoringSSL send a bad_record_mac alert.
        let mut forged = vec![0x17, 0x03, 0x03, 0x00, 0x20];
        forged.extend_from_slice(&[0xAA; 0x20]);
        tls.sock.write_all(&forged).unwrap();
        // Without the guard the kernel seals that alert as application data.
        let mut after = [0u8; 64];
        let leaked = matches!(tls.read(&mut after), Ok(n) if n > 0);
        assert!(
            !leaked,
            "BoringSSL write reached the wire as application data"
        );
    });

    let mut stream = client(port).await;
    if !stream.ktls_tx() {
        assert!(!require_ktls(), "kernel TLS was not enabled");
        drop(stream);
        server.join().ok();
        return;
    }
    stream.write_all(b"hello").await.unwrap();
    stream.flush().await.unwrap();
    let mut buf = [0u8; 64];
    assert!(stream.read(&mut buf).await.is_err());
    drop(stream);
    server.join().unwrap();
}

#[tokio::test]
async fn ktls_tx_shutdown_under_backpressure_keeps_the_tail() {
    let (listener, config) =
        rustls_server(rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256);
    let port = listener.local_addr().unwrap().port();
    let (accepted_tx, accepted_rx) = std::sync::mpsc::channel::<usize>();
    let server = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let conn = rustls::ServerConnection::new(config).unwrap();
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        let mut hello = [0u8; 1];
        tls.read_exact(&mut hello).unwrap();
        // Stall until the client has filled every buffer and begun shutting down.
        let accepted = accepted_rx.recv().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
        let mut got = hello.to_vec();
        let mut chunk = [0u8; 16_384];
        loop {
            match tls.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => got.extend_from_slice(&chunk[..n]),
                Err(e) => panic!("after {} of {accepted} bytes: {e}", got.len()),
            }
        }
        assert_eq!(got.len(), accepted);
        assert!(got.iter().enumerate().all(|(i, &b)| b == (i % 253) as u8));
    });

    let mut stream = client_with_sndbuf(port, Some(4096)).await;
    if !stream.ktls_tx() {
        assert!(!require_ktls(), "kernel TLS was not enabled");
        drop(stream);
        server.join().ok();
        return;
    }
    // Write until the kernel stops accepting: the last accepted write may sit
    // in kTLS as a partly sent record that TCP has not taken yet.
    let pattern: Vec<u8> = (0..65_536usize).map(|i| (i % 253) as u8).collect();
    let mut accepted = 0usize;
    loop {
        let offset = accepted % 253;
        let chunk = &pattern[offset..offset + 16_000];
        let write = stream.write(chunk);
        match tokio::time::timeout(std::time::Duration::from_millis(100), write).await {
            Ok(n) => accepted += n.unwrap(),
            Err(_) => break,
        }
    }
    accepted_tx.send(accepted).unwrap();
    stream.shutdown().await.unwrap();
    drop(stream);
    server.join().unwrap();
}
