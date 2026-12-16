use super::*;
use honk_config::node::{HttpConfig, OutboundConfig, TlsOptions};
use honk_config::types::NodeProtocol;
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

fn http_node(port: u16, config: HttpConfig) -> Node {
    let mut node = Node {
        name: "http-test".into(),
        address: format!("127.0.0.1:{port}"),
        host: "127.0.0.1".into(),
        port,
        outbound: OutboundConfig::Http(config),
        ..Default::default()
    };
    node.id = node.derive_id();
    node
}

fn tls_acceptor(alpn: Vec<Vec<u8>>) -> tokio_rustls::TlsAcceptor {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
    let mut cfg = tokio_rustls::rustls::ServerConfig::builder_with_provider(
        tokio_rustls::rustls::crypto::ring::default_provider().into(),
    )
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.cert.der().clone()], key)
    .unwrap();
    cfg.alpn_protocols = alpn;
    tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
}

#[tokio::test]
async fn http1_connect_sends_auth_headers_respects_resolve_and_preserves_trailing_bytes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let expected_auth = format!("Basic {}", BASE64.encode(b"alice:s3cr3t"));
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 512];
        loop {
            let n = sock.read(&mut tmp).await.unwrap();
            assert!(n > 0);
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let req = String::from_utf8(buf).unwrap();
        assert!(req.starts_with("CONNECT example.com:8443 HTTP/1.1\r\n"));
        assert!(req.contains("Host: example.com:8443\r\n"));
        assert!(req.contains(&format!("Proxy-Authorization: {expected_auth}\r\n")));
        assert!(req.contains("x-proxy-tag: honk\r\n"));
        sock.write_all(b"HTTP/1.1 200 Connection established\r\n\r\nhello-")
            .await
            .unwrap();
        let mut echo = [0u8; 4];
        sock.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");
        sock.write_all(b"world").await.unwrap();
        sock.shutdown().await.unwrap();
    });

    let mut headers = BTreeMap::new();
    headers.insert("x-proxy-tag".into(), "honk".into());
    let mut node = http_node(
        addr.port(),
        HttpConfig {
            username: Some("alice".into()),
            password: Some("s3cr3t".into()),
            headers,
            ..Default::default()
        },
    );
    node.normalize_stream_transport().unwrap();
    let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 8443);
    let mut stream = HttpProxyHandler::new()
        .dial(&node, target, Some("example.com"), Duration::from_secs(3))
        .await
        .unwrap();

    let mut first = [0u8; 6];
    stream.stream.read_exact(&mut first).await.unwrap();
    assert_eq!(&first, b"hello-");
    stream.stream.write_all(b"ping").await.unwrap();
    stream.stream.flush().await.unwrap();
    let mut rest = Vec::new();
    stream.stream.read_to_end(&mut rest).await.unwrap();
    assert_eq!(&rest, b"world");
    server.await.unwrap();
}

#[tokio::test]
async fn http1_connect_resolve_hostname_sends_resolved_ip_and_rejects_407() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 512];
        let n = sock.read(&mut buf).await.unwrap();
        let req = std::str::from_utf8(&buf[..n]).unwrap();
        assert!(req.starts_with("CONNECT 198.51.100.42:443 HTTP/1.1\r\n"));
        sock.write_all(
            b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n",
        )
        .await
        .unwrap();
    });

    let node = http_node(
        addr.port(),
        HttpConfig {
            resolve_hostname: true,
            ..Default::default()
        },
    );
    let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)), 443);
    let err = HttpProxyHandler::new()
        .dial(
            &node,
            target,
            Some("blocked.example"),
            Duration::from_secs(3),
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("407"));
    server.await.unwrap();
}

#[tokio::test]
async fn https_h1_and_h2_connect_with_large_flow_control_payload() {
    for (version, alpn, payload_len) in [
        ("http/1.1", b"http/1.1".to_vec(), 4096usize),
        ("h2", b"h2".to_vec(), 128 * 1024usize),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = tls_acceptor(vec![alpn]);
        let payload: Vec<u8> = (0..payload_len).map(|i| (i % 251) as u8).collect();
        let expected_payload = payload.clone();

        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(tcp).await.unwrap();
            if version == "h2" {
                let mut h2 = h2::server::handshake(tls).await.unwrap();
                let (req, mut respond) = h2.accept().await.unwrap().unwrap();
                assert_eq!(req.method(), http::Method::CONNECT);
                assert_eq!(req.uri().authority().unwrap().as_str(), "target.test:443");
                assert_eq!(
                    req.headers()[http::header::PROXY_AUTHORIZATION],
                    format!("Basic {}", BASE64.encode(b"u:p"))
                );
                let mut recv = req.into_body();
                let mut send = respond
                    .send_response(
                        http::Response::builder().status(200).body(()).unwrap(),
                        false,
                    )
                    .unwrap();
                let stream_task = tokio::spawn(async move {
                    let mut received = Vec::new();
                    while let Some(chunk) = recv.data().await {
                        let chunk = chunk.unwrap();
                        received.extend_from_slice(&chunk);
                        recv.flow_control().release_capacity(chunk.len()).unwrap();
                    }
                    assert_eq!(received, expected_payload);
                    let mut offset = 0;
                    while offset < received.len() {
                        let end = (offset + 16384).min(received.len());
                        send.send_data(
                            Bytes::copy_from_slice(&received[offset..end]),
                            end == received.len(),
                        )
                        .unwrap();
                        offset = end;
                    }
                });
                while let Some(res) = h2.accept().await {
                    let _ = res;
                }
                stream_task.await.unwrap();
            } else {
                let mut tls = tls;
                let mut buf = Vec::new();
                let mut tmp = [0u8; 512];
                loop {
                    let n = tls.read(&mut tmp).await.unwrap();
                    assert!(n > 0);
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let req = std::str::from_utf8(&buf).unwrap();
                assert!(req.starts_with("CONNECT target.test:443 HTTP/1.1\r\n"));
                tls.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .unwrap();
                let mut received = vec![0u8; expected_payload.len()];
                tls.read_exact(&mut received).await.unwrap();
                assert_eq!(received, expected_payload);
                tls.write_all(&received).await.unwrap();
                tls.shutdown().await.unwrap();
            }
        });

        let node = http_node(
            addr.port(),
            HttpConfig {
                username: Some("u".into()),
                password: Some("p".into()),
                http_version: Some(version.into()),
                tls: TlsOptions {
                    enabled: true,
                    sni: Some("localhost".into()),
                    skip_cert_verify: true,
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        let mut stream = HttpProxyHandler::new()
            .dial(&node, target, Some("target.test"), Duration::from_secs(5))
            .await
            .unwrap();
        stream.stream.write_all(&payload).await.unwrap();
        stream.stream.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        stream.stream.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, payload);
        drop(stream);
        server.await.unwrap();
    }
}

#[tokio::test]
async fn https_alpn_mismatch_fails_closed() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = tls_acceptor(vec![b"http/1.1".to_vec()]);
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let _ = acceptor.accept(tcp).await;
    });

    let node = http_node(
        addr.port(),
        HttpConfig {
            http_version: Some("h2".into()),
            tls: TlsOptions {
                enabled: true,
                sni: Some("localhost".into()),
                skip_cert_verify: true,
                alpn: vec!["h2".into(), "http/1.1".into()],
                ..Default::default()
            },
            ..Default::default()
        },
    );
    let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
    let err = HttpProxyHandler::new()
        .dial(&node, target, Some("target.test"), Duration::from_secs(3))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("non-h2 ALPN"));
    server.await.unwrap();
}

#[tokio::test]
async fn http_dial_over_carrier_chains_connect() {
    let (client, mut server) = tokio::io::duplex(4096);
    let server_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let n = server.read(&mut buf).await.unwrap();
        let req = std::str::from_utf8(&buf[..n]).unwrap();
        assert!(req.starts_with("CONNECT dest.internal:80 HTTP/1.1\r\n"));
        server
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
        let mut msg = [0u8; 2];
        server.read_exact(&mut msg).await.unwrap();
        assert_eq!(&msg, b"ok");
    });

    let node = http_node(8080, HttpConfig::default());
    assert_eq!(node.protocol(), NodeProtocol::Http);
    assert!(node.supports_tunneled_dial());
    let owner = crate::runtime::NodeRuntime::try_ephemeral_guarded(&node).unwrap();
    let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 80);
    let mut stream = HttpProxyHandler::new()
        .dial_over(
            owner.runtime(),
            Box::new(client),
            target,
            Some("dest.internal"),
            TunnelDialOptions {
                connect_timeout: Duration::from_secs(3),
                reality_key_shares: false,
            },
        )
        .await
        .unwrap();
    stream.stream.write_all(b"ok").await.unwrap();
    stream.stream.flush().await.unwrap();
    server_task.await.unwrap();
}

#[tokio::test]
async fn h2_connect_shutdown_flushes_end_stream_before_immediate_drop() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut h2_conn = h2::server::handshake(tcp).await.unwrap();
        let (request, mut respond) = h2_conn.accept().await.unwrap().unwrap();
        assert_eq!(request.method(), http::Method::CONNECT);
        let (_, mut recv) = request.into_parts();
        let _send = respond
            .send_response(http::Response::new(()), false)
            .unwrap();
        let recv_task = tokio::spawn(async move {
            let mut got = Vec::new();
            while let Some(chunk) = recv.data().await {
                let bytes = chunk.unwrap();
                let len = bytes.len();
                got.extend_from_slice(&bytes);
                let _ = recv.flow_control().release_capacity(len);
            }
            got
        });
        while let Some(res) = h2_conn.accept().await {
            res.unwrap();
        }
        recv_task.await.unwrap()
    });

    let node = http_node(
        addr.port(),
        HttpConfig {
            http_version: Some("h2".into()),
            ..Default::default()
        },
    );
    let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 80);
    let mut stream = HttpProxyHandler::new()
        .dial(&node, target, Some("flush.test"), Duration::from_secs(3))
        .await
        .unwrap();
    stream
        .stream
        .write_all(b"payload-before-drop")
        .await
        .unwrap();
    stream.stream.shutdown().await.unwrap();
    drop(stream);

    let received = server.await.unwrap();
    assert_eq!(received, b"payload-before-drop");
}

#[tokio::test]
async fn http3_connect_roundtrip_and_disable_version_fallback() {
    use crate::proxy::hysteria2::h3::{
        H3_FRAME_SETTINGS, H3_STREAM_CONTROL, qpack_decode_field_section,
    };
    use crate::proxy::hysteria2::wire::read_varint_stream;

    let (endpoint, addr) = crate::quic::testutil::server_endpoint(&[b"h3"], false).unwrap();
    let server = tokio::spawn(async move {
        let conn = endpoint.accept().await.unwrap().await.unwrap();
        let mut ctrl = conn.open_uni().await.unwrap();
        let mut settings = Vec::new();
        write_varint(&mut settings, H3_STREAM_CONTROL);
        write_varint(&mut settings, H3_FRAME_SETTINGS);
        write_varint(&mut settings, 0);
        ctrl.write_all(&settings).await.unwrap();

        let (mut send, mut recv) = conn.accept_bi().await.unwrap();
        assert_eq!(read_varint_stream(&mut recv).await.unwrap(), 0x01);
        let len = read_varint_stream(&mut recv).await.unwrap();
        let mut raw = vec![0u8; len as usize];
        recv.read_exact(&mut raw).await.unwrap();
        let fields = qpack_decode_field_section(&raw).unwrap();
        assert!(fields.iter().any(|(k, v)| k == ":method" && v == "CONNECT"));
        assert!(
            fields
                .iter()
                .any(|(k, v)| k == ":authority" && v == "h3.example:443")
        );

        let resp_sec = qpack_encode_request_fields(&[(":status", "200")]);
        send.write_all(&h3_headers_frame(&resp_sec)).await.unwrap();

        let mut h3_stream = H3ConnectStream::new(send, recv, None);
        let mut got = [0u8; 7];
        h3_stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"h3-ping");
        h3_stream.write_all(b"h3-pong").await.unwrap();
        h3_stream.flush().await.unwrap();
        h3_stream.shutdown().await.unwrap();
        drop(ctrl);
        conn.closed().await;
    });

    let node = http_node(
        addr.port(),
        HttpConfig {
            http_version: Some("h3".into()),
            h3_congestion_control: Some("bbr".into()),
            disable_version_fallback: true,
            tls: TlsOptions {
                enabled: true,
                sni: Some("localhost".into()),
                skip_cert_verify: true,
                ..Default::default()
            },
            ..Default::default()
        },
    );
    let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
    let mut stream = HttpProxyHandler::new()
        .dial(&node, target, Some("h3.example"), Duration::from_secs(5))
        .await
        .unwrap();
    stream.stream.write_all(b"h3-ping").await.unwrap();
    stream.stream.flush().await.unwrap();
    let mut reply = [0u8; 7];
    stream.stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"h3-pong");
    drop(stream);
    server.await.unwrap();

    // When UDP/QUIC is closed on a TCP listener port, disable_version_fallback rejects fallback
    // while fallback-enabled dials succeed via TCP HTTP/1.1.
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_port = tcp_listener.local_addr().unwrap().port();
    let acceptor = tls_acceptor(vec![b"http/1.1".to_vec()]);
    let tcp_server = tokio::spawn(async move {
        let (tcp, _) = tcp_listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let mut buf = [0u8; 512];
        let _ = tls.read(&mut buf).await.unwrap();
        tls.write_all(b"HTTP/1.1 200 Connection established\r\n\r\nh1-fallback")
            .await
            .unwrap();
    });

    let locked_node = http_node(
        tcp_port,
        HttpConfig {
            http_version: Some("h3".into()),
            disable_version_fallback: true,
            tls: TlsOptions {
                enabled: true,
                sni: Some("localhost".into()),
                skip_cert_verify: true,
                ..Default::default()
            },
            ..Default::default()
        },
    );
    assert!(
        HttpProxyHandler::new()
            .dial(
                &locked_node,
                target,
                Some("fallback.test"),
                Duration::from_millis(350)
            )
            .await
            .is_err()
    );

    let fallback_node = http_node(
        tcp_port,
        HttpConfig {
            http_version: Some("h3".into()),
            disable_version_fallback: false,
            tls: TlsOptions {
                enabled: true,
                sni: Some("localhost".into()),
                skip_cert_verify: true,
                ..Default::default()
            },
            ..Default::default()
        },
    );
    let mut fallback_stream = HttpProxyHandler::new()
        .dial(
            &fallback_node,
            target,
            Some("fallback.test"),
            Duration::from_millis(350),
        )
        .await
        .unwrap();
    let mut fb = [0u8; 11];
    fallback_stream.stream.read_exact(&mut fb).await.unwrap();
    assert_eq!(&fb, b"h1-fallback");
    tcp_server.await.unwrap();
}
