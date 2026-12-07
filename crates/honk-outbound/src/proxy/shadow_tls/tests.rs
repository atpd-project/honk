use super::*;
use honk_config::node::{
    HttpConfig, Node, OutboundConfig, ShadowTlsConfig, ShadowsocksConfig, TlsOptions,
};
use honk_config::types::NodeProtocol;
use std::io::Cursor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

fn tls13_server_config_with_pin() -> (Arc<tokio_rustls::rustls::ServerConfig>, String) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let pin: String = boring::x509::X509::from_der(cert.cert.der())
        .unwrap()
        .digest(boring::hash::MessageDigest::sha256())
        .unwrap()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
    let cfg = tokio_rustls::rustls::ServerConfig::builder_with_provider(
        tokio_rustls::rustls::crypto::ring::default_provider().into(),
    )
    .with_protocol_versions(&[&tokio_rustls::rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.cert.der().clone()], key)
    .unwrap();
    (Arc::new(cfg), pin)
}

fn tls13_server_config() -> Arc<tokio_rustls::rustls::ServerConfig> {
    tls13_server_config_with_pin().0
}

fn shadow_tls_node(port: u16, password: &str, sni: &str, skip_cert_verify: bool) -> Node {
    let mut node = Node {
        name: "shadowtls-test".into(),
        address: format!("127.0.0.1:{port}"),
        host: "127.0.0.1".into(),
        port,
        outbound: OutboundConfig::ShadowTls(ShadowTlsConfig {
            version: Some(3),
            password: Some(password.to_owned()),
            tls: TlsOptions {
                enabled: true,
                sni: Some(sni.to_owned()),
                skip_cert_verify,
                ..Default::default()
            },
            strict_mode: false,
        }),
        ..Default::default()
    };
    node.id = node.derive_id();
    node
}

async fn accept_shadow_tls_server(
    stream: tokio::net::TcpStream,
    server_password: &str,
) -> io::Result<ShadowTlsStream> {
    accept_shadow_tls_server_with_config(stream, server_password, tls13_server_config()).await
}

async fn accept_shadow_tls_server_with_config(
    stream: tokio::net::TcpStream,
    server_password: &str,
    server_config: Arc<tokio_rustls::rustls::ServerConfig>,
) -> io::Result<ShadowTlsStream> {
    accept_shadow_tls_server_with_mode(stream, server_password, server_config, true).await
}

fn encode_server_handshake_app_data(
    hmac_sr: &mut ShadowTlsHmac,
    xor_mask: Option<&[u8; 32]>,
    payload: &[u8],
    auth_ok: bool,
    out: &mut Vec<u8>,
) {
    let mut wire_payload = payload.to_vec();
    if let Some(mask) = xor_mask {
        apply_handshake_xor_mask(mask, &mut wire_payload);
    }
    hmac_sr.update(&wire_payload);
    let mut tag = hmac_sr.digest();
    if !auth_ok {
        tag[0] ^= 0xff;
    }
    let tagged_len = (wire_payload.len() + 4) as u16;
    out.extend_from_slice(&[TLS_CONTENT_APPLICATION_DATA, 0x03, 0x03]);
    out.extend_from_slice(&tagged_len.to_be_bytes());
    out.extend_from_slice(&tag);
    out.extend_from_slice(&wire_payload);
}

async fn accept_shadow_tls_server_with_mode(
    mut stream: tokio::net::TcpStream,
    server_password: &str,
    server_config: Arc<tokio_rustls::rustls::ServerConfig>,
    xor_handshake: bool,
) -> io::Result<ShadowTlsStream> {
    let mut header = [0u8; 5];
    stream.read_exact(&mut header).await?;
    if header[0] != TLS_CONTENT_HANDSHAKE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected ClientHello record",
        ));
    }
    let body_len = u16::from_be_bytes([header[3], header[4]]) as usize;
    let mut body = vec![0u8; body_len];
    stream.read_exact(&mut body).await?;

    let mut frame = Vec::with_capacity(5 + body_len);
    frame.extend_from_slice(&header);
    frame.extend_from_slice(&body);

    let initial_hmac = ShadowTlsHmac::new(server_password.as_bytes());
    let auth_ok = if body.len() >= SESSION_ID_OFFSET + SESSION_ID_LEN
        && body[0] == TLS_HANDSHAKE_CLIENT_HELLO
        && body[38] == SESSION_ID_LEN as u8
    {
        let received = body[67..71].to_vec();
        let mut zeroed = body.clone();
        zeroed[67..71].fill(0);
        let mut check = initial_hmac.clone();
        check.update(&zeroed);
        ShadowTlsHmac::authenticates_tag(&received, &check.digest())
    } else {
        false
    };

    let mut tls = tokio_rustls::rustls::ServerConnection::new(server_config)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    tls.read_tls(&mut Cursor::new(&frame))?;
    tls.process_new_packets()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut resp = Vec::new();
    while tls.wants_write() {
        tls.write_tls(&mut resp)?;
    }

    let mut pos = 0usize;
    let mut hmac_sr = initial_hmac.clone();
    let mut hmac_cd = None;
    let mut hmac_sd = None;
    let mut server_app_data_xor: Option<[u8; 32]> = None;
    let mut out = Vec::new();
    while pos + 5 <= resp.len() {
        let rec_len = u16::from_be_bytes([resp[pos + 3], resp[pos + 4]]) as usize;
        let rec_end = pos + 5 + rec_len;
        let rec = &resp[pos..rec_end];
        if rec[0] == TLS_CONTENT_HANDSHAKE && rec.len() > 43 && rec[5] == TLS_HANDSHAKE_SERVER_HELLO
        {
            hmac_sr.update(&rec[11..43]);
            let mut cd = hmac_sr.clone();
            cd.update(b"C");
            let mut sd = hmac_sr.clone();
            sd.update(b"S");
            hmac_cd = Some(cd);
            hmac_sd = Some(sd);
            if xor_handshake {
                let mut xor_hasher = Sha256::new();
                xor_hasher.update(server_password.as_bytes());
                xor_hasher.update(&rec[11..43]);
                server_app_data_xor = Some(xor_hasher.finalize().into());
            }
            out.extend_from_slice(rec);
        } else if rec[0] == TLS_CONTENT_APPLICATION_DATA {
            encode_server_handshake_app_data(
                &mut hmac_sr,
                server_app_data_xor.as_ref(),
                &rec[5..],
                auth_ok,
                &mut out,
            );
        } else {
            out.extend_from_slice(rec);
        }
        pos = rec_end;
    }

    stream.write_all(&out).await?;
    stream.flush().await?;
    if !auth_ok {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "ClientHello HMAC mismatch",
        ));
    }

    while tls.is_handshaking() {
        let mut rec_hdr = [0u8; 5];
        stream.read_exact(&mut rec_hdr).await?;
        let rec_len = u16::from_be_bytes([rec_hdr[3], rec_hdr[4]]) as usize;
        let mut rec_body = vec![0u8; rec_len];
        stream.read_exact(&mut rec_body).await?;
        if rec_hdr[0] == TLS_CONTENT_ALERT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "client sent TLS alert during ShadowTLS handshake",
            ));
        }
        let mut rec = Vec::with_capacity(5 + rec_len);
        rec.extend_from_slice(&rec_hdr);
        rec.extend_from_slice(&rec_body);
        tls.read_tls(&mut Cursor::new(&rec))?;
        tls.process_new_packets()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    }
    assert!(!tls.is_handshaking());

    let mut ticket_raw = Vec::new();
    while tls.wants_write() {
        tls.write_tls(&mut ticket_raw)?;
    }
    if !ticket_raw.is_empty() {
        let mut ticket_pos = 0usize;
        let mut ticket_out = Vec::new();
        while ticket_pos + 5 <= ticket_raw.len() {
            let rec_len =
                u16::from_be_bytes([ticket_raw[ticket_pos + 3], ticket_raw[ticket_pos + 4]])
                    as usize;
            let rec_end = ticket_pos + 5 + rec_len;
            let rec = &ticket_raw[ticket_pos..rec_end];
            if rec[0] == TLS_CONTENT_APPLICATION_DATA {
                encode_server_handshake_app_data(
                    &mut hmac_sr,
                    server_app_data_xor.as_ref(),
                    &rec[5..],
                    true,
                    &mut ticket_out,
                );
            } else {
                ticket_out.extend_from_slice(rec);
            }
            ticket_pos = rec_end;
        }
        stream.write_all(&ticket_out).await?;
        stream.flush().await?;
    }

    Ok(ShadowTlsStream::new(
        Box::new(stream),
        hmac_cd.expect("ServerHello sets client data HMAC"),
        hmac_sd.expect("ServerHello sets server data HMAC"),
        Some(hmac_sr),
    ))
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
    let mut proxied = ShadowTlsHandler::new()
        .dial(&node, target, Some("example.com"), Duration::from_secs(5))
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
    let err = ShadowTlsHandler::new()
        .dial(&bad_node, target, None, Duration::from_secs(5))
        .await
        .expect_err("wrong ShadowTLS password must fail closed");
    assert!(
        err.to_string().contains("ShadowTLS"),
        "unexpected error message: {err:#}"
    );
}

#[tokio::test]
async fn shadow_tls_chain_and_shadowsocks_plugin_round_trip() {
    // Verify Chain([ShadowTls, Http]) end-to-end tunnel handoff.
    let chain_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let chain_addr = chain_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (tcp, _) = chain_listener.accept().await.unwrap();
        let mut st = accept_shadow_tls_server(tcp, "chain-secret").await.unwrap();
        let mut req = [0u8; 64];
        let n = st.read(&mut req).await.unwrap();
        let req_str = std::str::from_utf8(&req[..n]).unwrap();
        assert!(req_str.starts_with("CONNECT 127.0.0.1:8080 HTTP/1.1\r\n"));
        st.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
        st.flush().await.unwrap();
        let mut msg = [0u8; 4];
        st.read_exact(&mut msg).await.unwrap();
        assert_eq!(&msg, b"echo");
        st.write_all(b"back").await.unwrap();
        st.flush().await.unwrap();
    });

    let hop0 = shadow_tls_node(chain_addr.port(), "chain-secret", "localhost", true);
    let mut hop1 = Node {
        name: "http-over-st".into(),
        address: "127.0.0.1:80".into(),
        host: "127.0.0.1".into(),
        port: 80,
        outbound: OutboundConfig::Http(HttpConfig::default()),
        ..Default::default()
    };
    hop1.id = hop1.derive_id();
    let chain = Node::chain_from_nodes("st-http", &[&hop0, &hop1]).unwrap();
    let generation = Arc::new(
        crate::runtime::OutboundRuntimeRegistry::build(&[chain.clone(), hop0, hop1]).unwrap(),
    );
    let registry = crate::proxy::registry::ProxyRegistry::default_resolver().unwrap();
    let target = SocketAddr::from(([127, 0, 0, 1], 8080));
    let mut tunneled = registry
        .dial_runtime(generation, chain.id, target, None, Duration::from_secs(5))
        .await
        .unwrap();
    tunneled.stream.write_all(b"echo").await.unwrap();
    tunneled.stream.flush().await.unwrap();
    let mut res = [0u8; 4];
    tunneled.stream.read_exact(&mut res).await.unwrap();
    assert_eq!(&res, b"back");

    // Verify Shadowsocks plugin=shadow-tls carries SS ciphertext over ShadowTLS v3.
    let ss_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ss_addr = ss_listener.local_addr().unwrap();
    let ss_server = tokio::spawn(async move {
        let (tcp, _) = ss_listener.accept().await.unwrap();
        let _ = accept_shadow_tls_server(tcp, "plugin-secret").await;
    });
    let mut ss_node = Node {
        name: "ss-st-plugin".into(),
        address: ss_addr.to_string(),
        host: "127.0.0.1".into(),
        port: ss_addr.port(),
        outbound: OutboundConfig::Shadowsocks(ShadowsocksConfig {
            encryption: Some("aes-128-gcm".into()),
            password: Some("ss-secret".into()),
            plugin: Some("shadow-tls".into()),
            plugin_opts: Some("password=plugin-secret;host=localhost".into()),
            ..Default::default()
        }),
        ..Default::default()
    };
    ss_node.id = ss_node.derive_id();
    assert_eq!(ss_node.protocol(), NodeProtocol::SS);
    assert!(
        crate::proxy::shadowsocks::ShadowsocksHandler::new()
            .dial(&ss_node, target, None, Duration::from_secs(5))
            .await
            .is_err(),
        "shadow-tls plugin must reject untrusted self-signed certificate"
    );
    let _ = ss_server.await;

    let plugin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let plugin_addr = plugin_listener.local_addr().unwrap();
    let plugin_server = tokio::spawn(async move {
        let (tcp, _) = plugin_listener.accept().await.unwrap();
        let mut st = accept_shadow_tls_server(tcp, "plugin-secret")
            .await
            .unwrap();
        let mut msg = [0u8; 6];
        st.read_exact(&mut msg).await.unwrap();
        assert_eq!(&msg, b"plugin");
        st.write_all(b"ok").await.unwrap();
        st.flush().await.unwrap();
    });
    let tcp = tokio::net::TcpStream::connect(plugin_addr).await.unwrap();
    let tls_opts = TlsOptions {
        enabled: true,
        sni: Some("localhost".into()),
        skip_cert_verify: true,
        ..Default::default()
    };
    let mut wrapped = wrap_shadow_tls_plugin_with_tls(
        "ss-st-plugin",
        Box::new(tcp),
        &tls_opts,
        "localhost",
        "plugin-secret",
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    wrapped.write_all(b"plugin").await.unwrap();
    wrapped.flush().await.unwrap();
    let mut reply = [0u8; 2];
    wrapped.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ok");
    plugin_server.await.unwrap();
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
        ShadowTlsHandler::new()
            .dial(&strict_node, target, None, Duration::from_secs(5))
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
        ShadowTlsHandler::new()
            .dial(&bad_pin_node, target, None, Duration::from_secs(5))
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
    let mut proxied = ShadowTlsHandler::new()
        .dial(&good_pin_node, target, None, Duration::from_secs(5))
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
        ShadowTlsHandler::new()
            .dial(&node, target, None, Duration::from_secs(5))
            .await
            .is_err(),
        "ShadowTLS client must fail TLS decryption when server 0x17 handshake records are not XORed"
    );
    let _ = server.await;
}
