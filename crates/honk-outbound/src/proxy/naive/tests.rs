use super::*;
use bytes::Bytes;
use honk_config::node::{NaiveConfig, OutboundConfig, TlsOptions};
use honk_config::types::NodeProtocol;
use honk_proto_http::H2ConnectStream;
use honk_proto_naive::padding::{NUM_FIRST_PADDINGS, NaivePaddingStream, PaddingType};
use honk_proto_naive::{NaivePoolEntry, establish_h2_session};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

fn naive_node(port: u16, config: NaiveConfig) -> Node {
    let mut node = Node {
        name: "naive-test".into(),
        address: format!("127.0.0.1:{port}"),
        host: "127.0.0.1".into(),
        port,
        outbound: OutboundConfig::Naive(config),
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
async fn padding_stream_round_trip_first_8_frames_and_passthrough_after() {
    let (a, b) = tokio::io::duplex(64 * 1024);
    let mut client = NaivePaddingStream::new(a, PaddingType::Variant1);
    let mut server = NaivePaddingStream::new(b, PaddingType::Variant1);

    let server_task = tokio::spawn(async move {
        for i in 0..=(NUM_FIRST_PADDINGS + 3) {
            let expected = format!("msg-{i:02}");
            let mut buf = vec![0u8; expected.len()];
            server.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, expected.as_bytes());
            server.write_all(&buf).await.unwrap();
            server.flush().await.unwrap();
        }
        server.shutdown().await.unwrap();
    });

    for i in 0..=(NUM_FIRST_PADDINGS + 3) {
        let msg = format!("msg-{i:02}");
        client.write_all(msg.as_bytes()).await.unwrap();
        client.flush().await.unwrap();
        let mut reply = vec![0u8; msg.len()];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, msg.as_bytes());
    }
    server_task.await.unwrap();
}

#[tokio::test]
async fn naive_tls_h2_connect_with_variant1_padding_negotiation() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = tls_acceptor(vec![b"h2".to_vec()]);

    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(tcp).await.unwrap();
        let mut h2 = h2::server::handshake(tls).await.unwrap();
        let (req, mut respond) = h2.accept().await.unwrap().unwrap();
        assert_eq!(req.method(), http::Method::CONNECT);
        assert_eq!(req.uri().authority().unwrap().as_str(), "target.test:443");
        assert!(
            req.headers()
                .contains_key(http::header::PROXY_AUTHORIZATION)
        );
        let pad_hdr = req.headers()["padding"].to_str().unwrap();
        assert!((16..=32).contains(&pad_hdr.len()));
        assert_eq!(req.headers()["padding-type-request"], "1, 0");

        let recv = req.into_body();
        let send = respond
            .send_response(
                http::Response::builder()
                    .status(200)
                    .header("padding-type-reply", "1")
                    .body(())
                    .unwrap(),
                false,
            )
            .unwrap();
        let h2_stream = H2ConnectStream::new(send, recv, None, None);
        let mut padded = NaivePaddingStream::new(h2_stream, PaddingType::Variant1);
        let stream_task = tokio::spawn(async move {
            let mut buf = [0u8; 11];
            padded.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello naive");
            padded.write_all(b"reply naive").await.unwrap();
            padded.flush().await.unwrap();
            padded.shutdown().await.unwrap();
        });
        while let Some(res) = h2.accept().await {
            let _ = res;
        }
        stream_task.await.unwrap();
    });

    let node = naive_node(
        addr.port(),
        NaiveConfig {
            username: Some("alice".into()),
            password: Some("secret".into()),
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
    let mut stream = NaiveProxyHandler::new()
        .dial(&node, target, Some("target.test"), Duration::from_secs(5))
        .await
        .unwrap();
    stream.stream.write_all(b"hello naive").await.unwrap();
    stream.stream.flush().await.unwrap();
    let mut out = [0u8; 11];
    stream.stream.read_exact(&mut out).await.unwrap();
    assert_eq!(&out, b"reply naive");
    drop(stream);
    server.await.unwrap();
}

#[tokio::test]
async fn naive_padding_disabled_omits_padding_headers_and_sends_custom_headers() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = tls_acceptor(vec![b"h2".to_vec()]);

    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(tcp).await.unwrap();
        let mut h2 = h2::server::handshake(tls).await.unwrap();
        let (req, mut respond) = h2.accept().await.unwrap().unwrap();
        assert!(!req.headers().contains_key("padding"));
        assert!(!req.headers().contains_key("padding-type-request"));
        assert_eq!(req.headers()["x-naive-extra"], "yes");
        let mut recv = req.into_body();
        let mut send = respond
            .send_response(
                http::Response::builder().status(200).body(()).unwrap(),
                false,
            )
            .unwrap();
        let stream_task = tokio::spawn(async move {
            let chunk = recv.data().await.unwrap().unwrap();
            assert_eq!(&chunk[..], b"raw");
            recv.flow_control().release_capacity(chunk.len()).unwrap();
            send.send_data(Bytes::from_static(b"ok"), true).unwrap();
        });
        while let Some(res) = h2.accept().await {
            let _ = res;
        }
        stream_task.await.unwrap();
    });

    let mut headers = BTreeMap::new();
    headers.insert("x-naive-extra".into(), "yes".into());
    let mut node = naive_node(
        addr.port(),
        NaiveConfig {
            headers,
            padding: Some(false),
            tls: TlsOptions {
                enabled: true,
                sni: Some("localhost".into()),
                skip_cert_verify: true,
                ..Default::default()
            },
            ..Default::default()
        },
    );
    node.normalize_stream_transport().unwrap();
    let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
    let mut stream = NaiveProxyHandler::new()
        .dial(&node, target, Some("plain.test"), Duration::from_secs(5))
        .await
        .unwrap();
    stream.stream.write_all(b"raw").await.unwrap();
    stream.stream.shutdown().await.unwrap();
    let mut reply = Vec::new();
    stream.stream.read_to_end(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ok");
    drop(stream);
    server.await.unwrap();
}

#[tokio::test]
async fn naive_runtime_warms_and_reuses_persistent_h2_session() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = tls_acceptor(vec![b"h2".to_vec()]);
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_server = Arc::clone(&accepts);

    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        accepts_server.fetch_add(1, Ordering::Relaxed);
        let tls = acceptor.accept(tcp).await.unwrap();
        let mut h2 = h2::server::handshake(tls).await.unwrap();
        let mut expected = [b"one".as_slice(), b"two".as_slice()].into_iter();
        let mut tasks = Vec::new();
        while let Some(res) = h2.accept().await {
            let (req, mut respond) = res.unwrap();
            let want = expected.next().expect("unexpected extra H2 stream");
            let mut recv = req.into_body();
            let mut send = respond
                .send_response(
                    http::Response::builder().status(200).body(()).unwrap(),
                    false,
                )
                .unwrap();
            tasks.push(tokio::spawn(async move {
                let data = recv.data().await.unwrap().unwrap();
                assert_eq!(&data[..], want);
                recv.flow_control().release_capacity(data.len()).unwrap();
                send.send_data(data, true).unwrap();
            }));
        }
        assert!(expected.next().is_none());
        for task in tasks {
            task.await.unwrap();
        }
    });

    let node = naive_node(
        addr.port(),
        NaiveConfig {
            padding: Some(false),
            insecure_concurrency: Some(1),
            tls: TlsOptions {
                enabled: true,
                sni: Some("localhost".into()),
                skip_cert_verify: true,
                ..Default::default()
            },
            ..Default::default()
        },
    );
    assert_eq!(node.protocol(), NodeProtocol::Naive);
    let owner = crate::runtime::NodeRuntime::try_ephemeral_guarded(&node).unwrap();
    let runtime = owner.runtime();
    let handler = NaiveProxyHandler::new();
    handler
        .warm(
            runtime.clone(),
            Duration::from_secs(5),
            WarmRequirement::Session,
        )
        .await
        .unwrap();

    let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
    for msg in [b"one".as_slice(), b"two".as_slice()] {
        let mut stream = handler
            .dial_runtime(
                runtime.clone(),
                target,
                Some("pool.test"),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        stream.stream.write_all(msg).await.unwrap();
        stream.stream.shutdown().await.unwrap();
        let mut reply = Vec::new();
        stream.stream.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, msg);
    }
    assert_eq!(accepts.load(Ordering::Relaxed), 1);
    if let crate::runtime::ProtocolRuntime::Naive(pool) = &runtime.runtime {
        pool.retire();
    }
    drop(runtime);
    drop(owner);
    server.await.unwrap();
}

#[tokio::test]
async fn naive_padding_empty_write_and_runtime_reaps_unretained_idle() {
    let (client, mut server) = tokio::io::duplex(256);
    let mut padded = NaivePaddingStream::new(Box::new(client), PaddingType::Variant1);
    assert_eq!(padded.write(&[]).await.unwrap(), 0);
    drop(padded);
    let mut buf = [0u8; 16];
    assert_eq!(server.read(&mut buf).await.unwrap(), 0);

    let (a, b) = tokio::io::duplex(8192);
    let server_h2 = tokio::spawn(async move {
        let mut h2_conn = h2::server::handshake(b).await.unwrap();
        while let Some(res) = h2_conn.accept().await {
            let _ = res;
        }
    });
    let mut node = Node {
        name: "naive-reap".into(),
        address: "127.0.0.1:443".into(),
        host: "127.0.0.1".into(),
        port: 443,
        outbound: OutboundConfig::Naive(NaiveConfig {
            insecure_concurrency: Some(1),
            tls: TlsOptions {
                enabled: true,
                ..Default::default()
            },
            ..Default::default()
        }),
        ..Default::default()
    };
    node.id = node.derive_id();
    let rt = NaiveRuntime::from_node(&node);
    let session = establish_h2_session(Box::new(a)).await.unwrap();
    rt.insert(NaivePoolEntry::H2(session));
    assert_eq!(rt.live_session_count(), 1);
    rt.set_warm_retained(true);
    assert_eq!(rt.reap_unretained_idle(), 0);
    assert_eq!(rt.live_session_count(), 1);
    rt.set_warm_retained(false);
    assert_eq!(rt.reap_unretained_idle(), 1);
    assert_eq!(rt.live_session_count(), 0);
    let _ = server_h2.await;
}

#[tokio::test]
async fn naive_uot_v2_round_trips_and_fails_closed_when_disabled() {
    use crate::proxy::uot::{AddrDecoder, AddrFraming};

    let disabled_node = naive_node(
        1,
        NaiveConfig {
            tls: TlsOptions {
                enabled: true,
                sni: Some("localhost".into()),
                skip_cert_verify: true,
                ..Default::default()
            },
            ..Default::default()
        },
    );
    let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53);
    assert!(
        NaiveProxyHandler::new()
            .dial_udp_transport(&disabled_node, target, None, Duration::from_secs(2))
            .await
            .is_err()
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = tls_acceptor(vec![b"h2".to_vec()]);
    let alt_target = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 5353);

    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(tcp).await.unwrap();
        let mut h2 = h2::server::handshake(tls).await.unwrap();
        let (req, mut respond) = h2.accept().await.unwrap().unwrap();
        assert_eq!(req.method(), http::Method::CONNECT);
        assert_eq!(
            req.uri().authority().unwrap().as_str(),
            format!("{}:0", crate::proxy::uot::MAGIC_ADDRESS)
        );
        let recv = req.into_body();
        let send = respond
            .send_response(
                http::Response::builder()
                    .status(200)
                    .header("padding-type-reply", "1")
                    .body(())
                    .unwrap(),
                false,
            )
            .unwrap();
        let h2_stream = H2ConnectStream::new(send, recv, None, None);
        let mut padded = NaivePaddingStream::new(h2_stream, PaddingType::Variant1);
        let stream_task = tokio::spawn(async move {
            let mut is_connect = [0u8; 1];
            padded.read_exact(&mut is_connect).await.unwrap();
            assert_eq!(is_connect[0], 0);
            let mut atyp = [0u8; 1];
            padded.read_exact(&mut atyp).await.unwrap();
            assert_eq!(atyp[0], 0x01); // SOCKS5 IPv4
            let mut dst = [0u8; 6];
            padded.read_exact(&mut dst).await.unwrap();

            let mut decoder = AddrDecoder::new(AddrFraming::UOT_V1);
            let mut chunk = [0u8; 512];
            let mut packet_out = [0u8; 256];
            let (len, peer) = loop {
                let n = padded.read(&mut chunk).await.unwrap();
                assert!(n > 0);
                decoder.push(&chunk[..n]).unwrap();
                if let Some(frame) = decoder
                    .next_packet(&mut packet_out, alt_target, None)
                    .unwrap()
                {
                    break frame.packet.unwrap();
                }
            };
            assert_eq!(peer, alt_target);
            assert_eq!(&packet_out[..len], b"dns-query");

            let reply = AddrFraming::UOT_V1
                .encode(&[], alt_target, None, b"dns-reply", 1500)
                .unwrap();
            padded.write_all(&reply).await.unwrap();
            padded.flush().await.unwrap();
            padded.shutdown().await.unwrap();
        });
        while let Some(res) = h2.accept().await {
            let _ = res;
        }
        stream_task.await.unwrap();
    });

    let uot_node = naive_node(
        addr.port(),
        NaiveConfig {
            username: Some("alice".into()),
            password: Some("secret".into()),
            udp_over_tcp: true,
            tls: TlsOptions {
                enabled: true,
                sni: Some("localhost".into()),
                skip_cert_verify: true,
                ..Default::default()
            },
            ..Default::default()
        },
    );
    let owner = crate::runtime::NodeRuntime::try_ephemeral_guarded(&uot_node).unwrap();
    let runtime = owner.runtime();
    let prepared = NaiveProxyHandler::new()
        .prepare_shared_source(runtime.clone(), target, None, Duration::from_secs(5), false)
        .await
        .unwrap();
    let transport = prepared.commit().await.unwrap();
    transport
        .send_to(alt_target, None, b"dns-query", true, None)
        .await
        .unwrap();
    let mut reply_buf = [0u8; 128];
    let (n, reply_peer) = transport.recv_packet(&mut reply_buf).await.unwrap();
    assert_eq!(reply_peer, alt_target);
    assert_eq!(&reply_buf[..n], b"dns-reply");
    drop(transport);
    if let crate::runtime::ProtocolRuntime::Naive(pool) = &runtime.runtime {
        pool.retire();
    }
    drop(runtime);
    drop(owner);
    server.await.unwrap();
}

#[tokio::test]
async fn naive_quic_h3_connect_and_padding_roundtrip() {
    use honk_proto_http::H3ConnectStream;
    use honk_transport::h3_wire::h3::{
        H3_FRAME_SETTINGS, H3_STREAM_CONTROL, h3_headers_frame, qpack_decode_field_section,
        qpack_encode_request_fields,
    };
    use honk_transport::h3_wire::varint::{read_varint_stream, write_varint};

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
                .any(|(k, v)| k == "proxy-authorization" && v.starts_with("Basic "))
        );
        assert!(
            fields
                .iter()
                .any(|(k, v)| k == "padding-type-request" && v == "1, 0")
        );

        let resp_sec = qpack_encode_request_fields(&[
            (":status", "200"),
            ("padding-type-reply", "1"),
            ("padding", "padded"),
        ]);
        send.write_all(&h3_headers_frame(&resp_sec)).await.unwrap();

        let h3_stream = H3ConnectStream::new(send, recv, None);
        let mut padded = NaivePaddingStream::new(h3_stream, PaddingType::Variant1);
        let mut buf = [0u8; 10];
        padded.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"quic-hello");
        padded.write_all(b"quic-reply").await.unwrap();
        padded.flush().await.unwrap();
        padded.shutdown().await.unwrap();
        drop(ctrl);
        conn.closed().await;
    });

    let node = naive_node(
        addr.port(),
        NaiveConfig {
            username: Some("alice".into()),
            password: Some("secret".into()),
            quic: true,
            quic_congestion_control: Some("bbr".into()),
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
    let mut stream = NaiveProxyHandler::new()
        .dial(&node, target, Some("quic.test"), Duration::from_secs(5))
        .await
        .unwrap();
    stream.stream.write_all(b"quic-hello").await.unwrap();
    stream.stream.flush().await.unwrap();
    let mut out = [0u8; 10];
    stream.stream.read_exact(&mut out).await.unwrap();
    assert_eq!(&out, b"quic-reply");
    drop(stream);
    server.await.unwrap();
}
