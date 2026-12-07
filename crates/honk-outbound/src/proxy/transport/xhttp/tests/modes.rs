use super::*;

#[tokio::test]
async fn all_modes_are_writable_before_headers_and_half_close_preserves_raw_download() {
    for mode in [
        XhttpMode::Auto,
        XhttpMode::PacketUp,
        XhttpMode::StreamUp,
        XhttpMode::StreamOne,
    ] {
        tokio::time::timeout(DEADLINE, async {
            let mut peer = Peer::new(32).await;
            let owner = peer.runtime(mode, 97);
            let runtime = owner.runtime();
            let mut stream = open(&runtime).await;
            let mut download = peer.next().await;
            let path = if mode == XhttpMode::StreamOne {
                assert_headers(&download.request);
                assert_eq!(download.request.method(), http::Method::POST);
                assert_eq!(download.request.uri().path(), WIRE_PREFIX);
                assert_eq!(
                    download.request.headers()["content-type"],
                    "application/grpc"
                );
                WIRE_PREFIX.to_owned()
            } else {
                assert_eq!(download.request.method(), http::Method::GET);
                session_path(&download.request)
            };
            let payload: Vec<u8> = (0..513).map(|i| (i % 251) as u8).collect();
            let expected = payload.clone();
            let server = async {
                if mode == XhttpMode::StreamOne {
                    let body = download.request.body_mut();
                    assert_eq!(receive(body, expected.len()).await, expected);
                    eof(body).await;
                } else if mode == XhttpMode::StreamUp {
                    let mut upload = peer.next().await;
                    assert_eq!(upload.request.method(), http::Method::POST);
                    assert_eq!(session_path(&upload.request), path);
                    assert_eq!(upload.request.headers()["content-type"], "application/grpc");
                    assert_eq!(
                        receive(upload.request.body_mut(), expected.len()).await,
                        expected
                    );
                    eof(upload.request.body_mut()).await;
                    response(&mut upload.respond, 200, true);
                } else {
                    let mut received = Vec::new();
                    let mut seq = 0;
                    // Packet-up has no session EOF request: the application length closes this fixture.
                    while received.len() < expected.len() {
                        let mut upload = peer.next().await;
                        assert_headers(&upload.request);
                        assert_eq!(upload.request.method(), http::Method::POST);
                        assert_eq!(upload.request.uri().path(), format!("{path}/{seq}"));
                        assert!(!upload.request.headers().contains_key("content-type"));
                        let length: usize = upload.request.headers()["content-length"]
                            .to_str()
                            .unwrap()
                            .parse()
                            .unwrap();
                        assert!((1..=97).contains(&length));
                        received.extend(receive(upload.request.body_mut(), length).await);
                        eof(upload.request.body_mut()).await;
                        response(&mut upload.respond, 200, true);
                        seq += 1;
                    }
                    assert_eq!(received, expected);
                }
                let mut reply = response(&mut download.respond, 200, false);
                send(&mut reply, Bytes::from_static(b"\0raw-reply\xff"), true).await;
            };
            let client = async {
                stream.write_all(&payload).await.unwrap();
                stream.flush().await.unwrap();
                stream.shutdown().await.unwrap();
                assert_eq!(
                    stream.write(b"after-close").await.unwrap_err().kind(),
                    io::ErrorKind::BrokenPipe
                );
                let mut reply = Vec::new();
                stream.read_to_end(&mut reply).await.unwrap();
                assert_eq!(reply, b"\0raw-reply\xff");
            };
            tokio::join!(server, client);
        })
        .await
        .unwrap_or_else(|_| panic!("raw/half-close exchange stalled for {mode:?}"));
    }
}

#[tokio::test]
async fn stream_up_drains_large_upload_response_padding_without_exposing_it() {
    tokio::time::timeout(DEADLINE, async {
        let mut peer = Peer::new(64).await;
        let owner = peer.runtime(XhttpMode::StreamUp, 128);
        let runtime = owner.runtime();
        let mut stream = open(&runtime).await;
        let mut download = peer.next().await;
        let mut upload = peer.next().await;
        assert_eq!(download.request.method(), http::Method::GET);
        assert_eq!(upload.request.method(), http::Method::POST);
        let mut padding = response(&mut upload.respond, 200, false);
        let server = async {
            let drain_upload = async {
                assert_eq!(
                    receive(upload.request.body_mut(), 1024).await,
                    vec![0x91; 1024]
                );
                eof(upload.request.body_mut()).await;
            };
            let send_padding = send(
                &mut padding,
                Bytes::from(vec![0xee; RECEIVE_WINDOW as usize * 2 + 1]),
                true,
            );
            tokio::join!(drain_upload, send_padding);
            let mut reply = response(&mut download.respond, 200, false);
            send(&mut reply, Bytes::from_static(b"download-only"), true).await;
        };
        let client = async {
            stream.write_all(&[0x91; 1024]).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut received = Vec::new();
            stream.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, b"download-only");
        };
        tokio::join!(server, client);
    })
    .await
    .expect("upload response padding was not concurrently drained");
}

#[test]
fn xhttp_ipv6_authority_preserves_configured_spelling_and_port() {
    let mut node = node(XhttpMode::StreamUp, 32);
    node.host = "2001:0DB8:0:0::1".into();
    node.tls_mut().unwrap().sni = None;
    for (host, expected) in [
        (None, "[2001:0DB8:0:0::1]"),
        (Some("[::1]:8443"), "[::1]:8443"),
        (Some("CDN.example:8443"), "CDN.example:8443"),
    ] {
        node.transport_mut().unwrap().xhttp.as_mut().unwrap().host = host.map(str::to_owned);
        let template = super::super::request::RequestTemplate::new(&node).unwrap();
        let request = template.request("session", None, false, None).unwrap();
        assert_eq!(request.uri().authority().unwrap().as_str(), expected);
    }
}

#[test]
fn referer_replaces_configured_padding_query_with_sampled_padding() {
    let mut node = node(XhttpMode::StreamUp, 32);
    let options = node.transport_mut().unwrap().xhttp.as_mut().unwrap();
    options.path = "/p/?x_padding=old&token=retained".into();
    options.x_padding_bytes = XhttpRange { min: 5, max: 9 };
    let template = super::super::request::RequestTemplate::new(&node).unwrap();
    for _ in 0..16 {
        let request = template.request("session", None, false, None).unwrap();
        assert_eq!(request.uri().query(), Some("x_padding=old&token=retained"));
        let referer = request.headers()["referer"].to_str().unwrap();
        let padding = referer
            .strip_prefix("http://peer.example/p/?x_padding=")
            .expect("Referer must replace the configured query");
        assert!((5..=9).contains(&padding.len()));
        assert!(padding.bytes().all(|byte| byte == b'X'));
    }
}

#[test]
fn request_escapes_literal_path_without_reencoding_the_query() {
    let mut node = node(XhttpMode::StreamUp, 32);
    for (path, expected) in [
        ("/xhttp/Az09-_.~/", "/xhttp/Az09-_.~/"),
        ("/a%2Fb/", "/a%252Fb/"),
        ("/a b/", "/a%20b/"),
        ("/雪/é/", "/%E9%9B%AA/%C3%A9/"),
        ("/!'()*/", "/%21%27%28%29%2A/"),
        ("/$&+,:;=@/", "/$&+,:;=@/"),
        ("/a#b/", "/a%23b/"),
    ] {
        node.transport_mut().unwrap().xhttp.as_mut().unwrap().path =
            format!("{path}?token=a%2Fb&empty=");
        let template = super::super::request::RequestTemplate::new(&node).unwrap();
        let request = template.request("session", None, false, None).unwrap();
        assert_eq!(
            request.uri().path_and_query().unwrap().as_str(),
            format!("{expected}session?token=a%2Fb&empty=")
        );
        assert_eq!(
            request.headers()["referer"],
            format!("http://peer.example{expected}?x_padding=XXXXXXX")
        );
    }
}

#[test]
fn chrome_major_matches_xrays_random_delay_estimate() {
    use super::super::browser::chrome_major_at;

    let max_r = f64::from_bits(1.0_f64.to_bits() - 1);
    // Xray 836a6fed `common/utils/browser.go`: 144 + trunc((days - 20466 - 35
    // - floor(r² * 105)) / 35); r ∈ [0, 1), so the extreme delays are 0 and 104.
    for (secs, earliest, latest) in [
        (1_768_262_400, 143, 141), // 2026-01-13 UTC
        (1_791_504_000, 150, 147), // 2026-10-09 UTC
        (1_799_798_400, 153, 150), // 2027-01-13 UTC
    ] {
        assert_eq!(chrome_major_at(secs, 0.0), earliest);
        assert_eq!(chrome_major_at(secs, max_r), latest);
    }
    let first_step = 1_768_262_400 + 70 * 86_400;
    assert_eq!(chrome_major_at(first_step - 1, 0.0), 144);
    assert_eq!(chrome_major_at(first_step, 0.0), 145);
}

#[test]
fn absent_user_agent_sends_xrays_chrome_fetch_headers() {
    use super::super::browser::sec_ch_ua;
    // Reference strings from Xray v26.3.27 `getGreasedChUa(major, "chrome")`.
    for (major, expected) in [
        (
            144,
            r#""Not(A:Brand";v="8", "Chromium";v="144", "Google Chrome";v="144""#,
        ),
        (
            145,
            r#""Not:A-Brand";v="99", "Google Chrome";v="145", "Chromium";v="145""#,
        ),
        (
            151,
            r#""Not=A?Brand";v="99", "Google Chrome";v="151", "Chromium";v="151""#,
        ),
        (
            152,
            r#""Chromium";v="152", "Not?A_Brand";v="24", "Google Chrome";v="152""#,
        ),
    ] {
        assert_eq!(sec_ch_ua(major), expected);
    }

    let mut node = node(XhttpMode::PacketUp, 32);
    let headers = &mut node
        .transport_mut()
        .unwrap()
        .xhttp
        .as_mut()
        .unwrap()
        .headers;
    headers.insert("accept".into(), "text/plain".into());
    headers.insert("sec-fetch-mode".into(), "navigate".into());
    let template = super::super::request::RequestTemplate::new(&node).unwrap();
    let request = template.request("session", Some(0), true, Some(1)).unwrap();
    let headers = request.headers();
    let user_agent = headers["user-agent"].to_str().unwrap();
    assert!(user_agent.starts_with("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit"));
    let major = user_agent
        .split("Chrome/")
        .nth(1)
        .unwrap()
        .split('.')
        .next()
        .unwrap();
    assert!(
        headers["sec-ch-ua"]
            .to_str()
            .unwrap()
            .contains(&format!("\"Chromium\";v=\"{major}\""))
    );
    for (name, value) in [
        ("sec-ch-ua-mobile", "?0"),
        ("sec-ch-ua-platform", "\"Windows\""),
        ("dnt", "1"),
        ("accept-language", "en-US,en;q=0.9"),
        ("sec-fetch-mode", "cors"),
        ("sec-fetch-dest", "empty"),
        ("sec-fetch-site", "same-origin"),
        ("priority", "u=1, i"),
        ("cache-control", "no-cache"),
        ("pragma", "no-cache"),
        ("accept", "text/plain"),
        ("x-peer-test", "raw"),
    ] {
        assert_eq!(headers[name], value, "{name}");
    }

    node.transport_mut()
        .unwrap()
        .xhttp
        .as_mut()
        .unwrap()
        .headers = [("user-agent".into(), "custom/1".into())].into();
    let template = super::super::request::RequestTemplate::new(&node).unwrap();
    let headers = template
        .request("session", None, false, None)
        .unwrap()
        .headers()
        .clone();
    assert_eq!(headers["user-agent"], "custom/1");
    assert!(!headers.contains_key("sec-ch-ua") && !headers.contains_key("accept"));
}

#[test]
fn x_padding_obfs_mode_uses_x_padding_header_instead_of_referer() {
    let mut node = Node::from_share_link(
        "vless://11111111-1111-1111-1111-111111111111@peer.example:443?type=xhttp",
    )
    .unwrap();
    node.transport_mut()
        .unwrap()
        .xhttp
        .as_mut()
        .unwrap()
        .x_padding_obfs_mode = true;
    let template = super::super::request::RequestTemplate::new(&node).unwrap();
    let request = template.request("sess", Some(0), true, Some(4)).unwrap();
    let headers = request.headers();
    assert!(!headers.contains_key(http::header::REFERER));
    assert!(headers.contains_key("x-padding"));
    let padding_len = headers["x-padding"].to_str().unwrap().len();
    assert!((100..=1000).contains(&padding_len));
}

#[tokio::test]
async fn xhttp_xmux_max_request_times_drains_session() {
    tokio::time::timeout(DEADLINE, async {
        let mut peer = Peer::new(32).await;
        let tcp = TcpStream::connect(peer.address).await.unwrap();
        let session = super::super::session::connect_h2_with_settings(
            Box::new(tcp),
            super::super::session::CarrierSettings {
                max_requests: Some(2),
                keep_alive_period: None,
            },
        )
        .await
        .unwrap();
        peer.settings.recv().await.unwrap();
        while !session.has_capacity() {
            tokio::task::yield_now().await;
        }
        let p1 = session.try_reserve().unwrap();
        let mut req1 = Some(http::Request::get("http://peer/1").body(()).unwrap());
        let r1 = session
            .clone()
            .request(RequestOwner::Pool { _permit: p1 }, &mut req1, true)
            .await
            .unwrap_or_else(|_| panic!("first request failed"));
        assert_eq!(session.state(), SessionState::Active);
        assert!(session.admits_more());
        let p2 = session.try_reserve().unwrap();
        let mut req2 = Some(http::Request::get("http://peer/2").body(()).unwrap());
        let r2 = session
            .clone()
            .request(RequestOwner::Pool { _permit: p2 }, &mut req2, true)
            .await
            .unwrap_or_else(|_| panic!("second request failed"));
        assert_eq!(session.state(), SessionState::Draining);
        assert!(session.try_reserve().is_none());
        let mut peer1 = peer.next().await;
        response(&mut peer1.respond, 200, true);
        let mut peer2 = peer.next().await;
        response(&mut peer2.respond, 200, true);
        drop((r1, r2));
        tokio::task::yield_now().await;
        assert_eq!(session.state(), SessionState::Closed);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn xhttp_h1_stream_one_loopback_round_trip() {
    use bytes::Buf;
    use hyper::body::Body as _;
    use std::pin::Pin;

    struct EchoBody(Option<Bytes>);
    impl hyper::body::Body for EchoBody {
        type Data = Bytes;
        type Error = std::convert::Infallible;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
            Poll::Ready(self.0.take().map(|b| Ok(hyper::body::Frame::data(b))))
        }
    }

    tokio::time::timeout(DEADLINE, async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let service = hyper::service::service_fn(
                |mut req: http::Request<hyper::body::Incoming>| async move {
                    assert_eq!(req.method(), http::Method::POST);
                    assert!(req.headers().contains_key(http::header::HOST));
                    let mut received = Vec::new();
                    while let Some(frame) =
                        poll_fn(|cx| Pin::new(req.body_mut()).poll_frame(cx)).await
                    {
                        let frame = frame.unwrap();
                        if let Ok(mut data) = frame.into_data() {
                            received.extend_from_slice(&data.copy_to_bytes(data.remaining()));
                        }
                    }
                    Ok::<_, std::convert::Infallible>(http::Response::new(EchoBody(Some(
                        Bytes::from(received),
                    ))))
                },
            );
            let conn = hyper::server::conn::http1::Builder::new()
                .serve_connection(hyper_util::rt::TokioIo::new(tcp), service);
            tokio::select! {
                result = conn => result.unwrap(),
                _ = done_rx => {}
            }
        });
        let mut node = Node::from_share_link(&format!(
            "vless://11111111-1111-1111-1111-111111111111@127.0.0.1:{}?type=xhttp&mode=stream-one&security=none&alpn=http/1.1",
            addr.port()
        ))
        .unwrap();
        node.name = "xhttp-h1".into();
        node.id = node.derive_id();
        let owner = NodeRuntime::try_ephemeral_guarded(&node).unwrap();
        let runtime = owner.runtime();
        let (mut stream, prep) = runtime
            .xhttp
            .as_ref()
            .unwrap()
            .prepare(&runtime, None, Duration::from_secs(2))
            .await
            .unwrap();
        prep.commit().unwrap();
        stream.write_all(b"hello h1").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"hello h1");
        drop(stream);
        let _ = done_tx.send(());
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn xhttp_h3_stream_one_loopback_round_trip() {
    use bytes::Buf;

    tokio::time::timeout(DEADLINE, async {
        let (endpoint, addr) = crate::quic::testutil::server_endpoint(&[b"h3"], false).unwrap();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let incoming = endpoint.accept().await.unwrap();
            let conn = incoming.await.unwrap();
            let mut h3 = h3::server::builder()
                .build::<_, Bytes>(h3_quinn::Connection::new(conn))
                .await
                .unwrap();
            let resolver = h3.accept().await.unwrap().unwrap();
            let (req, mut stream) = resolver.resolve_request().await.unwrap();
            assert_eq!(req.method(), http::Method::POST);
            let mut received = Vec::new();
            while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                received.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
            }
            stream
                .send_response(http::Response::builder().status(200).body(()).unwrap())
                .await
                .unwrap();
            stream.send_data(Bytes::from(received)).await.unwrap();
            stream.finish().await.unwrap();
            let _ = done_rx.await;
            drop(h3);
        });
        let mut node = Node::from_share_link(&format!(
            "vless://11111111-1111-1111-1111-111111111111@127.0.0.1:{}?type=xhttp&mode=stream-one&security=tls&sni=localhost&alpn=h3&allowInsecure=1",
            addr.port()
        ))
        .unwrap();
        node.name = "xhttp-h3".into();
        node.id = node.derive_id();
        let owner = NodeRuntime::try_ephemeral_guarded(&node).unwrap();
        let runtime = owner.runtime();
        let (mut stream, prep) = runtime
            .xhttp
            .as_ref()
            .unwrap()
            .prepare(&runtime, None, Duration::from_secs(2))
            .await
            .unwrap();
        prep.commit().unwrap();
        stream.write_all(b"hello h3").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"hello h3");
        drop(stream);
        let _ = done_tx.send(());
        server.await.unwrap();
    })
    .await
    .unwrap();
}
