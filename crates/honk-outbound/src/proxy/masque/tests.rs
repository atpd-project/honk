use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use honk_config::node::{MasqueConfig, Node, OutboundConfig, TlsOptions};
use honk_tailscale::netstack::{L3PacketSink, NetstackError, ShardedNetstack};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

use super::MasqueHandler;
use super::wire::{
    CAPSULE_ADDRESS_ASSIGN, Capsule, CapsuleDecoder, H3_FRAME_DATA, decode_h3_datagram,
    encode_capsule, encode_datagram_capsule, encode_datagram_capsule_with_context_id,
    encode_h3_datagram, read_varint_slice,
};
use crate::proxy::hysteria2::h3::{
    H3_FRAME_SETTINGS, H3_SETTINGS_ENABLE_CONNECT_PROTOCOL, H3_SETTINGS_QPACK_BLOCKED_STREAMS,
    H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY, H3_STREAM_CONTROL, h3_headers_frame,
    qpack_decode_field_section, qpack_encode_request_fields,
};
use crate::proxy::hysteria2::wire::{MAX_FIELD_SECTION, read_varint_stream, write_varint};
use crate::proxy::{PacketOutbound, TcpOutbound};

struct MockServerSink(mpsc::UnboundedSender<Vec<u8>>);

impl L3PacketSink for MockServerSink {
    fn send_packets(&self, pkts: &[Bytes]) -> Result<(), NetstackError> {
        for pkt in pkts {
            let _ = self.0.send(pkt.to_vec());
        }
        Ok(())
    }
}

fn spawn_mock_netstack() -> (
    Arc<ShardedNetstack>,
    mpsc::UnboundedReceiver<Vec<u8>>,
    tokio::task::JoinHandle<()>,
) {
    let (srv_pkt_tx, srv_pkt_rx) = mpsc::unbounded_channel();
    let (tcp_tx, mut tcp_rx) = mpsc::channel(16);
    let (udp_tx, mut udp_rx) = mpsc::channel(16);
    let server_ns = ShardedNetstack::new_with_inbound(
        1400,
        2,
        Arc::new(MockServerSink(srv_pkt_tx)),
        tcp_tx,
        udp_tx,
    );
    let echo_ns = Arc::clone(&server_ns);
    let echo_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                Some(mut conn) = tcp_rx.recv() => {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 64];
                        if let Ok(n) = conn.stream.read(&mut buf).await
                            && n > 0
                        {
                            let _ = conn.stream.write_all(&buf[..n]).await;
                            let _ = conn.stream.shutdown().await;
                        }
                    });
                }
                Some(pkt) = udp_rx.recv() => {
                    let _ = echo_ns.send_udp_packet(pkt.dst, pkt.src, &pkt.payload);
                }
            }
        }
    });
    (server_ns, srv_pkt_rx, echo_task)
}

fn make_masque_node(addr: SocketAddr, cfg: MasqueConfig) -> Node {
    Node {
        name: "masque-test".into(),
        address: addr.to_string(),
        host: addr.ip().to_string(),
        port: addr.port(),
        outbound: OutboundConfig::Masque(cfg),
        ..Default::default()
    }
}

fn encode_address_assign_capsule(ip: Ipv4Addr, prefix: u8) -> Vec<u8> {
    let mut payload = vec![0u8, 4]; // request_id=0, ip_version=4
    payload.extend_from_slice(&ip.octets());
    payload.push(prefix);
    encode_capsule(CAPSULE_ADDRESS_ASSIGN, &payload)
}

fn build_tls_acceptor(alpn: &[&[u8]]) -> tokio_rustls::TlsAcceptor {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    let provider = tokio_rustls::rustls::crypto::ring::default_provider();
    let mut tls_cfg = tokio_rustls::rustls::ServerConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            tokio_rustls::rustls::pki_types::PrivateKeyDer::Pkcs8(
                signing_key.serialize_der().into(),
            ),
        )
        .unwrap();
    tls_cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    tokio_rustls::TlsAcceptor::from(Arc::new(tls_cfg))
}

#[tokio::test]
async fn masque_h1_plain_upgrade_tcp_and_udp_roundtrip() {
    let (owner, runtime_scope) = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (server_ns, mut srv_pkt_rx, echo_task) = spawn_mock_netstack();

        let srv_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap();
            let req = std::str::from_utf8(&buf[..n]).unwrap();
            assert!(req.contains("GET /.well-known/masque/ip/*/*/ HTTP/1.1"));
            assert!(req.contains("Upgrade: connect-ip"));
            assert!(req.contains("Authorization: Basic YWxpY2U6c2VjcmV0"));

            let mut resp = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-ip\r\nCapsule-Protocol: ?1\r\n\r\n".to_vec();
            resp.extend_from_slice(&encode_address_assign_capsule(
                Ipv4Addr::new(10, 40, 0, 2),
                24,
            ));
            stream.write_all(&resp).await.unwrap();

            let mut dec = CapsuleDecoder::new();
            let mut rbuf = [0u8; 8192];
            loop {
                tokio::select! {
                    read_res = stream.read(&mut rbuf) => {
                        let n = read_res.unwrap();
                        if n == 0 { break; }
                        dec.feed(&rbuf[..n]).unwrap();
                        while let Some(cap) = dec.next_capsule().unwrap() {
                            if let Capsule::Datagram(pkt) = cap {
                                server_ns.deliver_inbound(&pkt);
                            }
                        }
                    }
                    Some(pkt) = srv_pkt_rx.recv() => {
                        let cap = encode_datagram_capsule(&pkt);
                        if stream.write_all(&cap).await.is_err() { break; }
                    }
                }
            }
            server_ns.shutdown().await;
            echo_task.abort();
        });

        let mut node = make_masque_node(
            addr,
            MasqueConfig {
                username: Some("alice".into()),
                password: Some("secret".into()),
                version: Some(1),
                tls: TlsOptions::default(),
                ..Default::default()
            },
        );
        node.id = node.derive_id();
        let owner = crate::runtime::NodeRuntime::try_ephemeral_guarded(&node).unwrap();
        let runtime = owner.runtime();

        let handler = MasqueHandler::new();
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 8080);

        let mut proxied = handler
            .dial_runtime(Arc::clone(&runtime), dst, None, Duration::from_secs(5))
            .await
            .unwrap();
        proxied.stream.write_all(b"masque-h1").await.unwrap();
        let mut reply = [0u8; 9];
        proxied.stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"masque-h1");

        let udp = handler
            .dial_udp_transport_runtime(Arc::clone(&runtime), dst, None, Duration::from_secs(5))
            .await
            .unwrap();
        udp.send_packet(b"udp-h1").await.unwrap();
        let mut ubuf = [0u8; 64];
        let (un, ufrom) = udp.recv_packet(&mut ubuf).await.unwrap();
        assert_eq!(ufrom, dst);
        assert_eq!(&ubuf[..un], b"udp-h1");

        if let crate::runtime::ProtocolRuntime::Masque(masque_rt) = &runtime.runtime {
            masque_rt.close().await;
        }
        drop(runtime);
        (owner, srv_task)
    };
    drop(owner);
    runtime_scope.abort();
}

#[tokio::test]
async fn masque_h2_extended_connect_and_fallback_from_v3() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = build_tls_acceptor(&[b"h2"]);
    let (server_ns, mut srv_pkt_rx, echo_task) = spawn_mock_netstack();

    let srv_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(tcp).await.unwrap();
        let mut h2_conn = h2::server::Builder::new()
            .enable_connect_protocol()
            .handshake(tls)
            .await
            .unwrap();

        let (req, mut respond) = h2_conn.accept().await.unwrap().unwrap();
        assert_eq!(req.method(), http::Method::CONNECT);
        assert_eq!(
            req.extensions()
                .get::<h2::ext::Protocol>()
                .map(|p| p.as_str()),
            Some("connect-ip")
        );

        let resp = http::Response::builder()
            .status(200)
            .header("capsule-protocol", "?1")
            .body(())
            .unwrap();
        let mut send_stream = respond.send_response(resp, false).unwrap();
        send_stream
            .send_data(
                Bytes::from(encode_address_assign_capsule(
                    Ipv4Addr::new(10, 41, 0, 2),
                    24,
                )),
                false,
            )
            .unwrap();

        let mut recv_stream = req.into_body();
        let driver = tokio::spawn(async move { while let Some(Ok(_)) = h2_conn.accept().await {} });
        let mut dec = CapsuleDecoder::new();
        loop {
            tokio::select! {
                chunk = recv_stream.data() => {
                    let Some(Ok(bytes)) = chunk else { break };
                    let _ = recv_stream.flow_control().release_capacity(bytes.len());
                    dec.feed(&bytes).unwrap();
                    while let Some(cap) = dec.next_capsule().unwrap() {
                        if let Capsule::Datagram(pkt) = cap {
                            server_ns.deliver_inbound(&pkt);
                        }
                    }
                }
                Some(pkt) = srv_pkt_rx.recv() => {
                    let cap = Bytes::from(encode_datagram_capsule(&pkt));
                    if send_stream.send_data(cap, false).is_err() { break; }
                }
            }
        }
        driver.abort();
        server_ns.shutdown().await;
        echo_task.abort();
    });

    // Version=3 with closed QUIC port on same loopback port fails quickly and falls back to H2.
    let node = make_masque_node(
        addr,
        MasqueConfig {
            tls: TlsOptions {
                enabled: true,
                skip_cert_verify: true,
                ..Default::default()
            },
            ..Default::default()
        },
    );
    let handler = MasqueHandler::new();
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), 443);
    let mut proxied = handler
        .dial(&node, dst, None, Duration::from_secs(3))
        .await
        .unwrap();
    proxied.stream.write_all(b"masque-h2").await.unwrap();
    let mut reply = [0u8; 9];
    proxied.stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"masque-h2");
    drop(proxied);
    srv_task.abort();
}

#[tokio::test]
async fn masque_h3_datagram_and_capsule_fallback() {
    for advertise_dgram in [true, false] {
        let (endpoint, addr) =
            crate::quic::testutil::server_endpoint(&[b"h3"], advertise_dgram).unwrap();
        let (server_ns, mut srv_pkt_rx, echo_task) = spawn_mock_netstack();

        let srv_task = tokio::spawn(async move {
            let connecting = endpoint.accept().await.unwrap();
            let conn = connecting.await.unwrap();

            // Send server SETTINGS with/without SETTINGS_H3_DATAGRAM.
            let mut settings_payload = Vec::new();
            for (id, val) in [
                (H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY, 0u64),
                (H3_SETTINGS_QPACK_BLOCKED_STREAMS, 0),
                (H3_SETTINGS_ENABLE_CONNECT_PROTOCOL, 1),
                (
                    super::wire::H3_SETTINGS_H3_DATAGRAM,
                    u64::from(advertise_dgram),
                ),
            ] {
                write_varint(&mut settings_payload, id);
                write_varint(&mut settings_payload, val);
            }
            let mut ctrl_bytes = Vec::new();
            write_varint(&mut ctrl_bytes, H3_STREAM_CONTROL);
            write_varint(&mut ctrl_bytes, H3_FRAME_SETTINGS);
            write_varint(&mut ctrl_bytes, settings_payload.len() as u64);
            ctrl_bytes.extend_from_slice(&settings_payload);
            let mut ctrl = conn.open_uni().await.unwrap();
            ctrl.write_all(&ctrl_bytes).await.unwrap();

            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let req_qsid = u64::from(send.id()) / 4;
            let frame_type = read_varint_stream(&mut recv).await.unwrap();
            assert_eq!(frame_type, 0x01);
            let len = read_varint_stream(&mut recv).await.unwrap();
            let mut raw = vec![0u8; len as usize];
            recv.read_exact(&mut raw).await.unwrap();
            let fields = qpack_decode_field_section(&raw).unwrap();
            assert!(fields.iter().any(|(k, v)| k == ":method" && v == "CONNECT"));
            assert!(
                fields
                    .iter()
                    .any(|(k, v)| k == ":protocol" && v == "connect-ip")
            );

            let resp_sec =
                qpack_encode_request_fields(&[(":status", "200"), ("capsule-protocol", "?1")]);
            send.write_all(&h3_headers_frame(&resp_sec)).await.unwrap();

            let assign_cap = encode_address_assign_capsule(Ipv4Addr::new(10, 42, 0, 2), 24);
            let mut data_frame = Vec::new();
            write_varint(&mut data_frame, H3_FRAME_DATA);
            write_varint(&mut data_frame, assign_cap.len() as u64);
            data_frame.extend_from_slice(&assign_cap);
            send.write_all(&data_frame).await.unwrap();

            let mut dec = CapsuleDecoder::new();
            let mut h3_buf = BytesMut::new();
            loop {
                tokio::select! {
                    dgram = conn.read_datagram(), if advertise_dgram => {
                        let Ok(bytes) = dgram else { break };
                        if let Some((qsid, ctx, pkt)) = decode_h3_datagram(&bytes)
                            && qsid == req_qsid
                            && ctx == 0
                        {
                            server_ns.deliver_inbound(pkt);
                        }
                    }
                    chunk = recv.read_chunk(16_384, true) => {
                        let Ok(Some(c)) = chunk else { break };
                        h3_buf.extend_from_slice(&c.bytes);
                        while !h3_buf.is_empty() {
                            let mut cur: &[u8] = &h3_buf;
                            let Some((ft, _)) = read_varint_slice(&mut cur) else { break };
                            let Some((flen, _)) = read_varint_slice(&mut cur) else { break };
                            let flen = flen as usize;
                            if cur.len() < flen || flen > MAX_FIELD_SECTION as usize { break; }
                            let hl = h3_buf.len() - cur.len();
                            bytes::Buf::advance(&mut h3_buf, hl);
                            let payload = h3_buf.split_to(flen);
                            if ft == H3_FRAME_DATA {
                                dec.feed(&payload).unwrap();
                                while let Some(cap) = dec.next_capsule().unwrap() {
                                    if let Capsule::Datagram(pkt) = cap {
                                        server_ns.deliver_inbound(&pkt);
                                    }
                                }
                            }
                        }
                    }
                    Some(pkt) = srv_pkt_rx.recv() => {
                        if advertise_dgram {
                            let dg = encode_h3_datagram(req_qsid, &pkt);
                            if conn.send_datagram(Bytes::from(dg)).is_err() { break; }
                        } else {
                            let cap = encode_datagram_capsule(&pkt);
                            let mut frame = Vec::new();
                            write_varint(&mut frame, H3_FRAME_DATA);
                            write_varint(&mut frame, cap.len() as u64);
                            frame.extend_from_slice(&cap);
                            if send.write_all(&frame).await.is_err() { break; }
                        }
                    }
                }
            }
            drop(ctrl);
            server_ns.shutdown().await;
            echo_task.abort();
        });

        let node = make_masque_node(
            addr,
            MasqueConfig {
                version: Some(3),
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
        let handler = MasqueHandler::new();
        let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)), 9000);
        let mut proxied = handler
            .dial(&node, dst, None, Duration::from_secs(5))
            .await
            .unwrap();
        proxied.stream.write_all(b"masque-h3").await.unwrap();
        let mut reply = [0u8; 9];
        proxied.stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"masque-h3");
        drop(proxied);
        srv_task.abort();
    }
}

#[tokio::test]
async fn masque_auth_401_does_not_fallback() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let _ = stream.read(&mut buf).await.unwrap();
        let _ = stream
            .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
            .await;
    });
    let node = make_masque_node(
        addr,
        MasqueConfig {
            version: Some(1),
            tls: TlsOptions::default(),
            ..Default::default()
        },
    );
    let err = MasqueHandler::new()
        .dial(
            &node,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 80),
            None,
            Duration::from_secs(3),
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("401"), "unexpected error: {err}");
    srv_task.abort();
}

#[tokio::test]
async fn masque_h2_plain_connect_omit_context_id_and_advertise_routes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = build_tls_acceptor(&[b"h2"]);
    let (server_ns, mut srv_pkt_rx, echo_task) = spawn_mock_netstack();

    let srv_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(tcp).await.unwrap();
        let mut h2_conn = h2::server::handshake(tls).await.unwrap();

        let (req, mut respond) = h2_conn.accept().await.unwrap().unwrap();
        assert_eq!(req.method(), http::Method::CONNECT);
        assert!(req.extensions().get::<h2::ext::Protocol>().is_none());
        assert!(req.uri().scheme().is_none());
        assert!(req.uri().path_and_query().is_none());
        assert!(!req.headers().contains_key("capsule-protocol"));

        let resp = http::Response::builder().status(200).body(()).unwrap();
        let mut send_stream = respond.send_response(resp, false).unwrap();
        send_stream
            .send_data(
                Bytes::from(encode_address_assign_capsule(
                    Ipv4Addr::new(10, 44, 0, 2),
                    24,
                )),
                false,
            )
            .unwrap();

        let mut recv_stream = req.into_body();
        let driver = tokio::spawn(async move { while let Some(Ok(_)) = h2_conn.accept().await {} });
        let mut dec = CapsuleDecoder::with_context_id(false);
        let mut saw_route_adv = false;
        loop {
            tokio::select! {
                chunk = recv_stream.data() => {
                    let Some(Ok(bytes)) = chunk else { break };
                    let _ = recv_stream.flow_control().release_capacity(bytes.len());
                    dec.feed(&bytes).unwrap();
                    while let Some(cap) = dec.next_capsule().unwrap() {
                        match cap {
                            Capsule::RouteAdvertisement(routes) => {
                                assert_eq!(routes.len(), 1);
                                assert_eq!(routes[0].start, IpAddr::V4(Ipv4Addr::new(10, 99, 0, 0)));
                                assert_eq!(routes[0].end, IpAddr::V4(Ipv4Addr::new(10, 99, 0, 255)));
                                saw_route_adv = true;
                            }
                            Capsule::Datagram(pkt) => {
                                assert!(saw_route_adv, "expected ROUTE_ADVERTISEMENT before DATAGRAM");
                                server_ns.deliver_inbound(&pkt);
                            }
                            other => panic!("unexpected capsule: {other:?}"),
                        }
                    }
                }
                Some(pkt) = srv_pkt_rx.recv() => {
                    let cap = Bytes::from(encode_datagram_capsule_with_context_id(&pkt, false));
                    if send_stream.send_data(cap, false).is_err() { break; }
                }
            }
        }
        driver.abort();
        server_ns.shutdown().await;
        echo_task.abort();
    });

    let node = make_masque_node(
        addr,
        MasqueConfig {
            version: Some(2),
            http2_connect_mode: Some("plain".into()),
            capsule_include_context_id: Some(false),
            advertise_routes: vec!["10.99.0.0/24".into()],
            tls: TlsOptions {
                enabled: true,
                skip_cert_verify: true,
                ..Default::default()
            },
            ..Default::default()
        },
    );
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)), 443);
    let mut proxied = MasqueHandler::new()
        .dial(&node, dst, None, Duration::from_secs(3))
        .await
        .unwrap();
    proxied.stream.write_all(b"plain-ctx").await.unwrap();
    let mut reply = [0u8; 9];
    proxied.stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"plain-ctx");
    drop(proxied);
    srv_task.abort();
}

#[tokio::test]
async fn masque_address_mode_static_skips_request_and_assign_wait() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (server_ns, mut srv_pkt_rx, echo_task) = spawn_mock_netstack();

    let srv_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 2048];
        let _ = stream.read(&mut buf).await.unwrap();
        // Deliberately send NO ADDRESS_ASSIGN capsule.
        stream
            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: connect-ip\r\nCapsule-Protocol: ?1\r\n\r\n")
            .await
            .unwrap();

        let mut dec = CapsuleDecoder::new();
        let mut rbuf = [0u8; 8192];
        loop {
            tokio::select! {
                read_res = stream.read(&mut rbuf) => {
                    let n = read_res.unwrap();
                    if n == 0 { break; }
                    dec.feed(&rbuf[..n]).unwrap();
                    while let Some(cap) = dec.next_capsule().unwrap() {
                        match cap {
                            Capsule::AddressRequest(_) => panic!("static address_mode must skip ADDRESS_REQUEST"),
                            Capsule::Datagram(pkt) => server_ns.deliver_inbound(&pkt),
                            _ => {}
                        }
                    }
                }
                Some(pkt) = srv_pkt_rx.recv() => {
                    let cap = encode_datagram_capsule(&pkt);
                    if stream.write_all(&cap).await.is_err() { break; }
                }
            }
        }
        server_ns.shutdown().await;
        echo_task.abort();
    });

    let node = make_masque_node(
        addr,
        MasqueConfig {
            version: Some(1),
            local_address: vec!["10.45.0.2/24".into()],
            address_mode: Some("static".into()),
            tls: TlsOptions::default(),
            ..Default::default()
        },
    );
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 25)), 80);
    let mut proxied = MasqueHandler::new()
        .dial(&node, dst, None, Duration::from_secs(3))
        .await
        .unwrap();
    proxied.stream.write_all(b"static-ip").await.unwrap();
    let mut reply = [0u8; 9];
    proxied.stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"static-ip");
    drop(proxied);
    srv_task.abort();
}
