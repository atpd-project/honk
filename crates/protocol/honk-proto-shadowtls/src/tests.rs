use super::test_support::{
    accept_shadow_tls_server, accept_shadow_tls_server_with_config,
    accept_shadow_tls_server_with_mode, shadow_tls_node, tls13_server_config,
    tls13_server_config_with_pin,
};
use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn no_retain(_: &io::Error) -> Option<io::Error> {
    None
}

#[test]
fn hmac_sha1_tag_and_auth_checks() {
    let mut a = ShadowTlsHmac::new(b"secret-key");
    a.update(b"hello world");
    let tag = a.digest();

    let mut b = ShadowTlsHmac::new(b"secret-key");
    b.update(b"hello world");
    assert!(ShadowTlsHmac::authenticates_tag(&b.digest(), &tag));

    let mut flipped = tag;
    flipped[3] ^= 0x01;
    assert!(!ShadowTlsHmac::authenticates_tag(&flipped, &tag));
    assert!(!ShadowTlsHmac::authenticates_tag(&tag[..3], &tag));
}

#[test]
fn server_hello_parser_validates_tls13_and_session_id() {
    fn build_server_hello(random: [u8; 32], sid_len: u8, ext: Option<&[u8]>) -> Vec<u8> {
        let mut hs = Vec::new();
        hs.push(TLS_HANDSHAKE_SERVER_HELLO);
        hs.extend_from_slice(&[0, 0, 0]);
        hs.extend_from_slice(&[0x03, 0x03]);
        hs.extend_from_slice(&random);
        hs.push(sid_len);
        hs.extend(std::iter::repeat_n(0xaa, usize::from(sid_len)));
        hs.extend_from_slice(&[0x13, 0x01, 0x00]);
        if let Some(ext) = ext {
            hs.extend_from_slice(&(ext.len() as u16).to_be_bytes());
            hs.extend_from_slice(ext);
        }
        let body_len = hs.len() - 4;
        hs[1..4].copy_from_slice(&(body_len as u32).to_be_bytes()[1..4]);

        let mut frame = vec![TLS_CONTENT_HANDSHAKE, 0x03, 0x03];
        frame.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        frame.extend_from_slice(&hs);
        frame
    }

    let valid_ext = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
    let random = [0x42u8; 32];
    let parsed = parse_validated_server_hello(&build_server_hello(random, 32, Some(&valid_ext)))
        .expect("valid TLS 1.3 ServerHello");
    assert_eq!(parsed.server_random, random);

    assert!(
        parse_validated_server_hello(&build_server_hello(
            RETRY_REQUEST_RANDOM_BYTES,
            32,
            Some(&valid_ext),
        ))
        .is_err()
    );
    assert!(
        parse_validated_server_hello(&build_server_hello(random, 16, Some(&valid_ext))).is_err()
    );
    let tls12_ext = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x03];
    assert!(
        parse_validated_server_hello(&build_server_hello(random, 32, Some(&tls12_ext))).is_err()
    );
    assert!(parse_validated_server_hello(&build_server_hello(random, 32, None)).is_err());
}

#[tokio::test]
async fn shadow_tls_stream_round_trips_and_skips_handshake_frames() {
    let (a, b) = tokio::io::duplex(64 * 1024);
    let mut sr = ShadowTlsHmac::new(b"pw");
    sr.update(&[0x11u8; 32]);
    let mut cd = sr.clone();
    cd.update(b"C");
    let mut sd = sr.clone();
    sd.update(b"S");

    let mut client = ShadowTlsStream::new(Box::new(a), sd.clone(), cd.clone(), Some(sr.clone()));
    let mut server = ShadowTlsStream::new(Box::new(b), cd, sd.clone(), Some(sr.clone()));

    // Pre-feed an extra handshake 0x17 frame followed by an app-data frame.
    let extra_hs = b"server-finished-record";
    let mut hs_mac = sr.clone();
    hs_mac.update(extra_hs);
    let mut initial = vec![TLS_CONTENT_APPLICATION_DATA, 0x03, 0x03];
    initial.extend_from_slice(&((extra_hs.len() + 4) as u16).to_be_bytes());
    initial.extend_from_slice(&hs_mac.digest());
    initial.extend_from_slice(extra_hs);

    let greeting = b"hello-from-server";
    let mut app_mac = sd.clone();
    app_mac.update(greeting);
    initial.extend_from_slice(&[TLS_CONTENT_APPLICATION_DATA, 0x03, 0x03]);
    initial.extend_from_slice(&((greeting.len() + 4) as u16).to_be_bytes());
    initial.extend_from_slice(&app_mac.digest());
    initial.extend_from_slice(greeting);
    client.feed_initial_read_data(&initial).unwrap();

    let mut got = vec![0u8; greeting.len()];
    client.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, greeting);

    let payload = vec![0x5a; 20_000];
    let write_task = tokio::spawn(async move {
        client.write_all(&payload).await.unwrap();
        client.flush().await.unwrap();
    });
    let mut recv = vec![0u8; 20_000];
    server.read_exact(&mut recv).await.unwrap();
    assert!(recv.iter().all(|&b| b == 0x5a));
    write_task.await.unwrap();
}

#[tokio::test]
async fn shadow_tls_stream_rejects_tampered_mac() {
    let (a, mut b) = tokio::io::duplex(4096);
    let mut sr = ShadowTlsHmac::new(b"pw");
    sr.update(&[0x22u8; 32]);
    let mut cd = sr.clone();
    cd.update(b"C");
    let mut sd = sr.clone();
    sd.update(b"S");

    let mut client = ShadowTlsStream::new(Box::new(a), sd, cd, None);
    let body = b"tampered-data";
    let mut bad_frame = vec![TLS_CONTENT_APPLICATION_DATA, 0x03, 0x03];
    bad_frame.extend_from_slice(&((body.len() + 4) as u16).to_be_bytes());
    bad_frame.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    bad_frame.extend_from_slice(body);
    b.write_all(&bad_frame).await.unwrap();
    b.shutdown().await.unwrap();

    let mut out = [0u8; 32];
    let err = client.read(&mut out).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn shadow_tls_handler_round_trips_and_rejects_wrong_password() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut st = accept_shadow_tls_server(tcp, "good-secret").await.unwrap();
        let mut buf = [0u8; 5];
        st.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping!");
        st.write_all(b"pong!").await.unwrap();
        st.flush().await.unwrap();
    });

    let node = shadow_tls_node(addr.port(), "good-secret", "localhost", true);
    let target = SocketAddr::from(([127, 0, 0, 1], 443));
    let mut proxied = dial_tcp(
        &node,
        target,
        Some("example.com"),
        Duration::from_secs(5),
        no_retain,
    )
    .await
    .unwrap();
    proxied.stream.write_all(b"ping!").await.unwrap();
    proxied.stream.flush().await.unwrap();
    let mut reply = [0u8; 5];
    proxied.stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"pong!");
    server_task.await.unwrap();

    let bad_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bad_addr = bad_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((tcp, _)) = bad_listener.accept().await {
            let _ = accept_shadow_tls_server(tcp, "server-secret").await;
        }
    });
    let bad_node = shadow_tls_node(bad_addr.port(), "wrong-secret", "localhost", true);
    let err = dial_tcp(&bad_node, target, None, Duration::from_secs(5), no_retain)
        .await
        .expect_err("wrong ShadowTLS password must fail closed");
    assert!(
        err.to_string().contains("ShadowTLS"),
        "unexpected error message: {err:#}"
    );
}

#[tokio::test]
async fn shadow_tls_rejects_untrusted_cert_and_wrong_pin_even_with_valid_password() {
    let (server_cfg, cert_pin) = tls13_server_config_with_pin();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let cfg_clone = Arc::clone(&server_cfg);
    let untrusted_server = tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            let _ = accept_shadow_tls_server_with_config(tcp, "good-secret", cfg_clone).await;
        }
    });
    let strict_node = shadow_tls_node(addr.port(), "good-secret", "localhost", false);
    let target = SocketAddr::from(([127, 0, 0, 1], 443));
    assert!(
        dial_tcp(
            &strict_node,
            target,
            None,
            Duration::from_secs(5),
            no_retain,
        )
        .await
        .is_err(),
        "ShadowTLS must reject untrusted self-signed cert even when password HMAC matches"
    );
    let _ = untrusted_server.await;

    let pin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pin_addr = pin_listener.local_addr().unwrap();
    let cfg_clone = Arc::clone(&server_cfg);
    let bad_pin_server = tokio::spawn(async move {
        if let Ok((tcp, _)) = pin_listener.accept().await {
            let _ = accept_shadow_tls_server_with_config(tcp, "good-secret", cfg_clone).await;
        }
    });
    let mut bad_pin_node = shadow_tls_node(pin_addr.port(), "good-secret", "localhost", true);
    bad_pin_node.tls_mut().unwrap().pin_sha256 = Some("00".repeat(32));
    assert!(
        dial_tcp(
            &bad_pin_node,
            target,
            None,
            Duration::from_secs(5),
            no_retain,
        )
        .await
        .is_err(),
        "ShadowTLS must reject wrong tls_pin_sha256 even when password HMAC matches"
    );
    let _ = bad_pin_server.await;

    let good_pin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let good_pin_addr = good_pin_listener.local_addr().unwrap();
    let good_pin_server = tokio::spawn(async move {
        let (tcp, _) = good_pin_listener.accept().await.unwrap();
        let mut st = accept_shadow_tls_server_with_config(tcp, "good-secret", server_cfg)
            .await
            .unwrap();
        let mut ping = [0u8; 4];
        st.read_exact(&mut ping).await.unwrap();
        assert_eq!(&ping, b"pin!");
        st.write_all(b"good").await.unwrap();
        st.flush().await.unwrap();
    });
    let mut good_pin_node = shadow_tls_node(good_pin_addr.port(), "good-secret", "localhost", true);
    good_pin_node.tls_mut().unwrap().pin_sha256 = Some(cert_pin);
    let mut proxied = dial_tcp(
        &good_pin_node,
        target,
        None,
        Duration::from_secs(5),
        no_retain,
    )
    .await
    .unwrap();
    proxied.stream.write_all(b"pin!").await.unwrap();
    proxied.stream.flush().await.unwrap();
    let mut pong = [0u8; 4];
    proxied.stream.read_exact(&mut pong).await.unwrap();
    assert_eq!(&pong, b"good");
    good_pin_server.await.unwrap();
}

#[tokio::test]
async fn shadow_tls_rejects_unxored_server_handshake_app_data() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            let _ = accept_shadow_tls_server_with_mode(
                tcp,
                "good-secret",
                tls13_server_config(),
                false,
            )
            .await;
        }
    });

    let node = shadow_tls_node(addr.port(), "good-secret", "localhost", true);
    let target = SocketAddr::from(([127, 0, 0, 1], 443));
    assert!(
        dial_tcp(&node, target, None, Duration::from_secs(5), no_retain)
            .await
            .is_err(),
        "ShadowTLS client must fail TLS decryption when server 0x17 handshake records are not XORed"
    );
    let _ = server.await;
}
