use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::{Response, StatusCode};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;

use super::noise::{TS2021_HANDSHAKE_HEADER, TS2021_UPGRADE_PROTOCOL, accept_server};
use super::types::{
    DerpMap, DerpNode, DerpRegion, MapAccumulator, WireDnsConfig, WireMapRequest, WireMapResponse,
    WireNode, WireRegisterRequest, WireRegisterResponse, encode_prefixed_hex_key,
};
use super::*;
use crate::keys::{KeyPair32, NodeIdentity};
use crate::transport::{AsyncReadWrite, MarkedDirectTransport, TailscaleTransport};

#[derive(Clone)]
struct RecordingTransport {
    tcp_calls: Arc<AtomicUsize>,
    inner: MarkedDirectTransport,
}

impl RecordingTransport {
    fn new() -> Self {
        Self {
            tcp_calls: Arc::new(AtomicUsize::new(0)),
            inner: MarkedDirectTransport::new(0x100, None),
        }
    }
}

#[async_trait::async_trait]
impl TailscaleTransport for RecordingTransport {
    async fn connect_tcp(
        &self,
        addr: SocketAddr,
        timeout: Duration,
    ) -> io::Result<Box<dyn AsyncReadWrite>> {
        self.tcp_calls.fetch_add(1, Ordering::Relaxed);
        self.inner.connect_tcp(addr, timeout).await
    }

    async fn bind_udp(&self, ipv6: bool) -> io::Result<Arc<UdpSocket>> {
        self.inner.bind_udp(ipv6).await
    }
}

async fn read_http_head(stream: &mut TcpStream) -> io::Result<String> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "eof before headers",
            ));
        }
        buf.push(tmp[0]);
        if buf.len() > 16 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "header too large",
            ));
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn encode_map_frame(msg: &WireMapResponse) -> Bytes {
    let json = serde_json::to_vec(msg).unwrap();
    let mut out = Vec::with_capacity(4 + json.len());
    out.extend_from_slice(&(json.len() as u32).to_le_bytes());
    out.extend_from_slice(&json);
    Bytes::from(out)
}

#[derive(Default)]
struct MockControlConfig {
    prefix: &'static str,
    require_auth_url: bool,
    emit_delta: bool,
    expire_first_key: bool,
    self_key_expiry: Option<&'static str>,
    keep_stream_open: bool,
    reg_tx: Option<mpsc::UnboundedSender<WireRegisterRequest>>,
    map_tx: Option<mpsc::UnboundedSender<WireMapRequest>>,
}

async fn spawn_mock_ts2021_server(cfg: MockControlConfig) -> (SocketAddr, [u8; 32]) {
    let server_key = KeyPair32::generate();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let priv_bytes = server_key.private;
    let pub_bytes = server_key.public;
    let cfg = Arc::new(cfg);

    tokio::spawn(async move {
        let auth_polls = Arc::new(AtomicUsize::new(0));
        let map_streams = Arc::new(AtomicUsize::new(0));
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let cfg = Arc::clone(&cfg);
            let auth_polls = auth_polls.clone();
            let map_streams = map_streams.clone();
            tokio::spawn(async move {
                let Ok(req) = read_http_head(&mut stream).await else {
                    return;
                };
                let prefix = cfg.prefix;
                let first_line = req.lines().next().unwrap_or("");
                if first_line.starts_with(&format!("GET {prefix}/key?")) {
                    let body = format!(
                        r#"{{"publicKey":"{}"}}"#,
                        encode_prefixed_hex_key("mkey:", &pub_bytes)
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return;
                }
                if first_line.starts_with(&format!("POST {prefix}/ts2021"))
                    && req
                        .to_ascii_lowercase()
                        .contains(&format!("upgrade: {TS2021_UPGRADE_PROTOCOL}"))
                {
                    let resp = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: {TS2021_UPGRADE_PROTOCOL}\r\n\r\n"
                    );
                    if stream.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                    let _ = stream.flush().await;
                    let header = format!("{}:", TS2021_HANDSHAKE_HEADER.to_ascii_lowercase());
                    let Some(init) = req.lines().find_map(|line| {
                        let lower = line.to_ascii_lowercase();
                        lower.starts_with(&header).then(|| {
                            base64::Engine::decode(
                                &base64::engine::general_purpose::STANDARD,
                                line[header.len()..].trim(),
                            )
                        })
                    }) else {
                        return;
                    };
                    let Ok(init) = init else { return };
                    let Ok(mut noise) = accept_server(stream, &priv_bytes, &init).await else {
                        return;
                    };
                    // Like the Go control server: EarlyNoise precedes the HTTP/2 preface.
                    let early = br#"{"NodeKeyChallenge":"chalpub:00"}"#;
                    let mut framed = b"\xff\xff\xffTS".to_vec();
                    framed.extend_from_slice(&(early.len() as u32).to_be_bytes());
                    framed.extend_from_slice(early);
                    if noise.write_all(&framed).await.is_err() {
                        return;
                    }
                    let Ok(mut conn) = h2::server::handshake(noise).await else {
                        return;
                    };
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        let req_path = req.uri().path().to_owned();
                        let mut req_body = req.into_body();
                        let mut payload = Vec::new();
                        while let Some(Ok(chunk)) = req_body.data().await {
                            let _ = req_body.flow_control().release_capacity(chunk.len());
                            payload.extend_from_slice(&chunk);
                        }
                        if req_path == format!("{prefix}/machine/register") {
                            let reg: WireRegisterRequest =
                                serde_json::from_slice(&payload).unwrap();
                            if let Some(tx) = &cfg.reg_tx {
                                let _ = tx.send(reg.clone());
                            }
                            let poll_num = auth_polls.fetch_add(1, Ordering::SeqCst);
                            let resp_json = if cfg.expire_first_key && poll_num == 0 {
                                WireRegisterResponse {
                                    machine_authorized: false,
                                    node_key_expired: true,
                                    auth_url: None,
                                }
                            } else if cfg.require_auth_url
                                && reg.followup.is_none()
                                && poll_num == 0
                            {
                                WireRegisterResponse {
                                    machine_authorized: false,
                                    node_key_expired: false,
                                    auth_url: Some("https://login.tailscale.com/a/mock-123".into()),
                                }
                            } else {
                                WireRegisterResponse {
                                    machine_authorized: true,
                                    node_key_expired: false,
                                    auth_url: None,
                                }
                            };
                            let resp_bytes = Bytes::from(serde_json::to_vec(&resp_json).unwrap());
                            let http_resp =
                                Response::builder().status(StatusCode::OK).body(()).unwrap();
                            let mut send = respond.send_response(http_resp, false).unwrap();
                            let _ = send.send_data(resp_bytes, true);
                        } else if req_path == format!("{prefix}/machine/map") {
                            let map_req: WireMapRequest = serde_json::from_slice(&payload).unwrap();
                            if let Some(tx) = &cfg.map_tx {
                                let _ = tx.send(map_req.clone());
                            }
                            if !map_req.stream {
                                let http_resp =
                                    Response::builder().status(StatusCode::OK).body(()).unwrap();
                                let _ = respond.send_response(http_resp, true);
                                continue;
                            }
                            let stream_idx = map_streams.fetch_add(1, Ordering::SeqCst);
                            let peer1 = WireNode {
                                id: 101,
                                name: "nas.tailnet.ts.net.".into(),
                                key: encode_prefixed_hex_key(
                                    "nodekey:",
                                    &KeyPair32::generate().public,
                                ),
                                disco_key: Some(encode_prefixed_hex_key(
                                    "discokey:",
                                    &KeyPair32::generate().public,
                                )),
                                addresses: vec!["100.64.0.2/32".into()],
                                allowed_ips: vec!["100.64.0.2/32".into()],
                                endpoints: vec!["198.51.100.2:41641".into()],
                                derp: Some("127.3.3.40:1".into()),
                                online: Some(true),
                                ..Default::default()
                            };
                            let key_expiry = if stream_idx == 0 {
                                cfg.self_key_expiry.map(str::to_owned)
                            } else {
                                None
                            };
                            let initial = WireMapResponse {
                                keep_alive: false,
                                node: Some(WireNode {
                                    id: 100,
                                    name: "honk.tailnet.ts.net.".into(),
                                    key: encode_prefixed_hex_key(
                                        "nodekey:",
                                        &KeyPair32::generate().public,
                                    ),
                                    addresses: vec![
                                        "100.64.0.1/32".into(),
                                        "fd7a:115c:a1e0::1/128".into(),
                                    ],
                                    key_expiry,
                                    ..Default::default()
                                }),
                                peers: Some(vec![peer1]),
                                derp_map: Some(DerpMap {
                                    regions: [(
                                        1u16,
                                        DerpRegion {
                                            region_id: 1,
                                            region_code: "mock".into(),
                                            region_name: "Mock".into(),
                                            nodes: vec![DerpNode {
                                                name: "1a".into(),
                                                region_id: 1,
                                                host_name: "127.0.0.1".into(),
                                                stun_port: 3478,
                                                derp_port: 443,
                                                ipv4: Some("127.0.0.1".into()),
                                                ipv6: None,
                                                insecure_for_tests: true,
                                            }],
                                        },
                                    )]
                                    .into_iter()
                                    .collect(),
                                }),
                                dns_config: Some(WireDnsConfig {
                                    domains: vec!["tailnet.ts.net".into()],
                                    magic_dns_suffix: Some("tailnet.ts.net".into()),
                                }),
                                domain: Some("tailnet.ts.net".into()),
                                ..Default::default()
                            };

                            let http_resp =
                                Response::builder().status(StatusCode::OK).body(()).unwrap();
                            let mut send = respond.send_response(http_resp, false).unwrap();
                            let end_stream = !cfg.emit_delta && !cfg.keep_stream_open;
                            let _ = send.send_data(encode_map_frame(&initial), end_stream);

                            if cfg.emit_delta {
                                tokio::time::sleep(Duration::from_millis(25)).await;
                                let peer2 = WireNode {
                                    id: 102,
                                    name: "db.tailnet.ts.net.".into(),
                                    key: encode_prefixed_hex_key(
                                        "nodekey:",
                                        &KeyPair32::generate().public,
                                    ),
                                    addresses: vec!["100.64.0.3/32".into()],
                                    allowed_ips: vec!["100.64.0.3/32".into()],
                                    ..Default::default()
                                };
                                let delta = WireMapResponse {
                                    peers_changed: Some(vec![peer2]),
                                    ..Default::default()
                                };
                                let _ =
                                    send.send_data(encode_map_frame(&delta), !cfg.keep_stream_open);
                            }
                            if cfg.keep_stream_open {
                                tokio::spawn(async move {
                                    tokio::time::sleep(Duration::from_secs(30)).await;
                                    drop(send);
                                });
                            }
                        } else {
                            let http_resp = Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(())
                                .unwrap();
                            let _ = respond.send_response(http_resp, true);
                        }
                    }
                }
            });
        }
    });
    (addr, server_key.public)
}

#[tokio::test]
async fn ts2021_noise_upgrade_and_register_with_auth_key() {
    let (addr, _) = spawn_mock_ts2021_server(MockControlConfig {
        prefix: "",
        require_auth_url: false,
        emit_delta: false,
        ..Default::default()
    })
    .await;
    let transport = Arc::new(RecordingTransport::new());
    let mut session = ControlSession::new(
        ControlConfig {
            control_url: format!("http://{addr}"),
            hostname: "honk-node".into(),
            auth_key: Some("tskey-auth-test".into()),
            ephemeral: false,
            accept_routes: false,
            exit_node: None,
            advertise_exit_node: false,
            advertise_routes: Vec::new(),
            ..Default::default()
        },
        NodeIdentity::generate(),
        transport.clone(),
    );
    let (tx, mut rx) = mpsc::channel(16);
    tokio::spawn(async move {
        let _ = session.run(tx).await;
    });
    let mut saw_auth = false;
    let mut saw_map = false;
    for _ in 0..4 {
        let ev = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("control event timeout")
            .expect("channel closed");
        match ev {
            ControlEvent::Auth(AuthEvent::Authenticated) => saw_auth = true,
            ControlEvent::Map(snap) if !snap.self_addresses.is_empty() => saw_map = true,
            _ => {}
        }
        if saw_auth && saw_map {
            break;
        }
    }
    assert!(saw_auth && saw_map, "expected Authenticated + MapSnapshot");
    assert!(transport.tcp_calls.load(Ordering::Relaxed) >= 2);
}

#[tokio::test]
async fn ts2021_emits_auth_url_and_waits_for_completion() {
    let (addr, _) = spawn_mock_ts2021_server(MockControlConfig {
        prefix: "",
        require_auth_url: true,
        emit_delta: false,
        ..Default::default()
    })
    .await;
    let transport = Arc::new(RecordingTransport::new());
    let mut session = ControlSession::new(
        ControlConfig {
            control_url: format!("http://{addr}"),
            hostname: "honk-node".into(),
            auth_key: None,
            ephemeral: false,
            accept_routes: false,
            exit_node: None,
            advertise_exit_node: false,
            advertise_routes: Vec::new(),
            ..Default::default()
        },
        NodeIdentity::generate(),
        transport,
    );
    let (tx, mut rx) = mpsc::channel(16);
    tokio::spawn(async move {
        let _ = session.run(tx).await;
    });

    let ev = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("AuthURL event timeout")
        .expect("channel closed");
    assert!(matches!(
        ev,
        ControlEvent::Auth(AuthEvent::NeedsInteractiveAuth { .. })
    ));

    let ev2 = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("follow-up Authenticated timeout")
        .expect("channel closed");
    assert!(matches!(ev2, ControlEvent::Auth(AuthEvent::Authenticated)));
}

#[tokio::test]
async fn ts2021_headscale_custom_control_url_and_map_delta() {
    let (addr, _) = spawn_mock_ts2021_server(MockControlConfig {
        prefix: "/hs",
        require_auth_url: false,
        emit_delta: true,
        ..Default::default()
    })
    .await;
    let transport = Arc::new(RecordingTransport::new());
    let mut session = ControlSession::new(
        ControlConfig {
            control_url: format!("http://{addr}/hs"),
            hostname: "honk-hs".into(),
            auth_key: Some("tskey-headscale".into()),
            ephemeral: true,
            accept_routes: false,
            exit_node: None,
            advertise_exit_node: false,
            advertise_routes: Vec::new(),
            ..Default::default()
        },
        NodeIdentity::generate(),
        transport,
    );
    let (tx, mut rx) = mpsc::channel(16);
    tokio::spawn(async move {
        let _ = session.run(tx).await;
    });

    let mut peer_counts = Vec::new();
    for _ in 0..5 {
        let ev = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("delta timeout")
            .expect("channel closed");
        if let ControlEvent::Map(snap) = ev {
            peer_counts.push(snap.peers.len());
            if peer_counts.len() >= 2 {
                break;
            }
        }
    }
    assert!(
        peer_counts.len() >= 2,
        "expected initial + delta map snapshots"
    );
    assert_eq!(peer_counts[0], 1);
    assert_eq!(peer_counts[1], 2);
}

#[test]
fn map_accumulator_applies_peer_patches_and_online_changes() {
    let peer_key = KeyPair32::generate().public;
    let mut acc = MapAccumulator::default();
    acc.apply(
        serde_json::from_value(serde_json::json!({
            "Peers": [{
                "ID": 7,
                "Key": encode_prefixed_hex_key("nodekey:", &peer_key),
                "Addresses": ["100.64.0.7/32"],
                "Endpoints": ["198.51.100.7:41641"],
                "DERP": "127.3.3.40:1",
                "Online": true
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    let patched = acc
        .apply(
            serde_json::from_value(serde_json::json!({
                "PeersChangedPatch": [{
                    "NodeID": 7,
                    "DERPRegion": 2,
                    "Endpoints": ["203.0.113.7:1234"]
                }],
                "OnlineChange": {"7": false}
            }))
            .unwrap(),
        )
        .expect("patch-only MapResponse must produce a snapshot");
    let peer = &patched.peers[0];
    assert_eq!(peer.home_derp, Some(2));
    assert_eq!(peer.endpoints, vec!["203.0.113.7:1234".parse().unwrap()]);
    assert!(!peer.online);
    assert_eq!(peer.node_key, peer_key);
}

#[test]
fn map_accumulator_adds_self_node_to_magic_dns_hosts() {
    let mut acc = MapAccumulator::default();
    let snap = acc
        .apply(
            serde_json::from_value(serde_json::json!({
                "Node": {
                    "ID": 1,
                    "Name": "honk-router.tailnet.ts.net.",
                    "Key": encode_prefixed_hex_key("nodekey:", &KeyPair32::generate().public),
                    "Addresses": ["100.64.0.1/32"]
                },
                "DNSConfig": {"Domains": ["tailnet.ts.net"]}
            }))
            .unwrap(),
        )
        .unwrap();
    let hosts = &snap.dns_config.expect("dns config").hosts;
    let own = vec!["100.64.0.1".parse::<std::net::IpAddr>().unwrap()];
    assert_eq!(hosts.get("honk-router.tailnet.ts.net"), Some(&own));
    assert_eq!(hosts.get("honk-router"), Some(&own));
}

#[tokio::test]
async fn ts2021_rotates_expired_node_key_with_old_node_key_and_request_tags() {
    let (reg_tx, mut reg_rx) = mpsc::unbounded_channel();
    let (map_tx, mut map_rx) = mpsc::unbounded_channel();
    let (addr, _) = spawn_mock_ts2021_server(MockControlConfig {
        expire_first_key: true,
        reg_tx: Some(reg_tx),
        map_tx: Some(map_tx),
        ..Default::default()
    })
    .await;

    let identity = NodeIdentity::generate();
    let initial_node_key = encode_prefixed_hex_key("nodekey:", &identity.node.public);
    let mut session = ControlSession::new(
        ControlConfig {
            control_url: format!("http://{addr}"),
            auth_key: Some("tskey-auth-mock".into()),
            hostname: "honk-router".into(),
            advertise_tags: vec!["tag:router".into(), "tag:exit".into()],
            client_version: Some("0.1.0-deadbeef".into()),
            ..Default::default()
        },
        identity,
        Arc::new(MarkedDirectTransport::new(0x100, None)),
    );
    let (tx, mut rx) = mpsc::channel(16);
    let task = tokio::spawn(async move {
        let _ = session.run(tx).await;
    });

    let mut rotated_ev = None;
    let mut mapped = false;
    while let Some(ev) = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("timed out")
    {
        match ev {
            ControlEvent::IdentityRotated(next) => rotated_ev = Some(next),
            ControlEvent::Map(_) => {
                mapped = true;
                break;
            }
            _ => {}
        }
    }
    task.abort();
    assert!(mapped);
    let rotated = rotated_ev.expect("NodeKeyExpired must emit IdentityRotated");
    let rotated_key = encode_prefixed_hex_key("nodekey:", &rotated.node.public);
    assert_ne!(rotated_key, initial_node_key);

    let first_reg = reg_rx.recv().await.expect("first register");
    assert_eq!(first_reg.node_key, initial_node_key);
    assert!(first_reg.old_node_key.is_none());
    assert_eq!(
        first_reg.hostinfo.ipn_version.as_deref(),
        Some("1.106.4-0-(honk 0.1.0-deadbeef)")
    );
    assert_eq!(first_reg.hostinfo.backend_log_id.len(), 64);
    assert!(
        first_reg
            .hostinfo
            .backend_log_id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    );
    assert_eq!(first_reg.hostinfo.machine, std::env::consts::ARCH);
    assert!(!first_reg.hostinfo.go_arch.is_empty());
    assert_eq!(first_reg.hostinfo.userspace, Some(true));
    assert_eq!(first_reg.hostinfo.userspace_router, Some(true));
    assert_eq!(
        first_reg.hostinfo.request_tags,
        vec!["tag:router".to_owned(), "tag:exit".to_owned()]
    );

    let second_reg = reg_rx.recv().await.expect("second register");
    assert_eq!(second_reg.node_key, rotated_key);
    assert_eq!(
        second_reg.old_node_key.as_deref(),
        Some(initial_node_key.as_str())
    );
    assert_eq!(
        second_reg.hostinfo.backend_log_id,
        first_reg.hostinfo.backend_log_id
    );

    let init_map_req = map_rx.recv().await.expect("initial hostinfo map update");
    assert_eq!(init_map_req.version, 152);
    assert_eq!(init_map_req.node_key, rotated_key);
    assert!(!init_map_req.stream);
    assert!(init_map_req.omit_peers);
    assert_eq!(
        init_map_req.hostinfo.backend_log_id,
        first_reg.hostinfo.backend_log_id
    );
    assert_eq!(
        init_map_req.hostinfo.ipn_version.as_deref(),
        Some("1.106.4-0-(honk 0.1.0-deadbeef)")
    );
    assert_eq!(
        init_map_req.hostinfo.request_tags,
        vec!["tag:router".to_owned(), "tag:exit".to_owned()]
    );

    let map_req = map_rx.recv().await.expect("streaming map request");
    assert_eq!(map_req.version, 152);
    assert_eq!(map_req.node_key, rotated_key);
    assert!(map_req.stream);
    assert!(!map_req.omit_peers);
    assert_eq!(
        map_req.hostinfo.ipn_version.as_deref(),
        Some("1.106.4-0-(honk 0.1.0-deadbeef)")
    );
    assert_eq!(
        map_req.hostinfo.request_tags,
        vec!["tag:router".to_owned(), "tag:exit".to_owned()]
    );
}

#[tokio::test]
async fn ts2021_proactively_rotates_on_imminent_key_expiry_and_reauth_cmd() {
    let (reg_tx, mut reg_rx) = mpsc::unbounded_channel();
    let (addr, _) = spawn_mock_ts2021_server(MockControlConfig {
        self_key_expiry: Some("1970-01-01T00:00:01Z"),
        keep_stream_open: true,
        reg_tx: Some(reg_tx),
        ..Default::default()
    })
    .await;

    let (cmd_tx, cmd_rx) = mpsc::channel(4);
    let identity = NodeIdentity::generate();
    let initial_node_key = encode_prefixed_hex_key("nodekey:", &identity.node.public);
    let mut session = ControlSession::new(
        ControlConfig {
            control_url: format!("http://{addr}"),
            auth_key: Some("tskey-auth-mock".into()),
            hostname: "honk-router".into(),
            ..Default::default()
        },
        identity,
        Arc::new(MarkedDirectTransport::new(0x100, None)),
    )
    .with_command_rx(cmd_rx);

    let (tx, mut rx) = mpsc::channel(32);
    let task = tokio::spawn(async move {
        let _ = session.run(tx).await;
    });

    // Imminent KeyExpiry triggers automatic rotation and re-registration once.
    let mut rotated_once = None;
    let mut maps_after_rotate = 0usize;
    while let Some(ev) = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("timed out waiting for expiry rotation")
    {
        match ev {
            ControlEvent::IdentityRotated(next) => rotated_once = Some(next),
            ControlEvent::Map(_) if rotated_once.is_some() => {
                maps_after_rotate += 1;
                if maps_after_rotate == 1 {
                    break;
                }
            }
            _ => {}
        }
    }
    let key1 = encode_prefixed_hex_key("nodekey:", &rotated_once.unwrap().node.public);
    assert_ne!(key1, initial_node_key);

    // Explicit ControlCommand::Reauth forces a fresh rotation even when the second map has no expiry.
    cmd_tx.send(ControlCommand::Reauth).await.unwrap();
    let mut rotated_twice = None;
    while let Some(ev) = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("timed out waiting for Reauth rotation")
    {
        if let ControlEvent::IdentityRotated(next) = ev {
            rotated_twice = Some(next);
            break;
        }
    }
    let key2 = encode_prefixed_hex_key("nodekey:", &rotated_twice.unwrap().node.public);
    assert_ne!(key2, key1);

    let r1 = reg_rx.recv().await.unwrap();
    let r2 = reg_rx.recv().await.unwrap();
    let r3 = reg_rx.recv().await.unwrap();
    task.abort();
    assert_eq!(r1.node_key, initial_node_key);
    assert_eq!(r2.node_key, key1);
    assert_eq!(r2.old_node_key.as_deref(), Some(initial_node_key.as_str()));
    assert_eq!(r3.node_key, key2);
    assert_eq!(r3.old_node_key.as_deref(), Some(key1.as_str()));
}

#[tokio::test]
async fn ts2021_sends_non_streaming_hostinfo_update_without_key_rotation() {
    let (map_tx, mut map_rx) = mpsc::unbounded_channel();
    let (addr, _) = spawn_mock_ts2021_server(MockControlConfig {
        keep_stream_open: true,
        map_tx: Some(map_tx),
        ..Default::default()
    })
    .await;

    let identity = NodeIdentity::generate();
    let expected_node_key = encode_prefixed_hex_key("nodekey:", &identity.node.public);
    let mut session = ControlSession::new(
        ControlConfig {
            control_url: format!("http://{addr}"),
            auth_key: Some("tskey-auth-mock".into()),
            hostname: "honk-pixel".into(),
            client_version: Some("0.1.0-deadbeef".into()),
            ..Default::default()
        },
        identity,
        Arc::new(MarkedDirectTransport::new(0x100, None)),
    );
    let (tx, mut rx) = mpsc::channel(16);
    let task = tokio::spawn(async move {
        let _ = session.run(tx).await;
    });

    while let Some(ev) = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("timed out waiting for MapSnapshot")
    {
        if matches!(ev, ControlEvent::Map(_)) {
            break;
        }
    }
    task.abort();

    let init_req = map_rx
        .recv()
        .await
        .expect("initial non-streaming map update");
    assert_eq!(init_req.node_key, expected_node_key);
    assert!(!init_req.stream);
    assert!(init_req.omit_peers);
    assert_eq!(init_req.hostinfo.backend_log_id.len(), 64);
    assert_eq!(
        init_req.hostinfo.ipn_version.as_deref(),
        Some("1.106.4-0-(honk 0.1.0-deadbeef)")
    );
    assert_eq!(init_req.hostinfo.os, std::env::consts::OS);
    assert_eq!(init_req.hostinfo.machine, std::env::consts::ARCH);
    assert!(!init_req.hostinfo.go_arch.is_empty());
    assert_eq!(init_req.hostinfo.userspace, Some(true));
    assert_eq!(init_req.hostinfo.userspace_router, Some(true));

    let stream_req = map_rx.recv().await.expect("streaming map request");
    assert_eq!(stream_req.node_key, expected_node_key);
    assert!(stream_req.stream);
    assert!(!stream_req.omit_peers);
}

#[tokio::test]
async fn http1_body_is_capped() {
    let mut empty: &[u8] = &[];
    assert!(
        read_http1_body(&mut empty, "Content-Length: 70000", &mut Vec::new())
            .await
            .is_err()
    );
    let big = vec![b'x'; 70_000];
    let mut src: &[u8] = &big;
    assert!(
        read_http1_body(&mut src, "", &mut Vec::new())
            .await
            .is_err()
    );
    let small: &[u8] = br#"{"publicKey":"k"}"#;
    let mut src = small;
    assert_eq!(
        read_http1_body(&mut src, "", &mut Vec::new())
            .await
            .unwrap(),
        small
    );
}
