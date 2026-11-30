use std::sync::atomic::{AtomicUsize, Ordering};

use honk_config::parser::parse_dae_config;
use honk_outbound::proxy::ProxyRegistry;
use tempfile::tempdir;

use super::*;
use crate::control::reload::restart_required_fields;
use crate::state::StateDb;

#[tokio::test]
async fn tailscale_manager_preserves_instance_across_routing_reload() {
    let dir = tempdir().unwrap();
    let state = StateDb::open(dir.path()).unwrap();

    let cfg_v1_str = r#"
        tailscale {
            ts-home {
                control_url: 'http://127.0.0.1:9'
                hostname: 'honk-test'
            }
        }
        routing {
            fallback: ts-home
        }
    "#;
    let mut cfg_v1 = parse_dae_config(cfg_v1_str).unwrap();
    cfg_v1.ensure_builtin_nodes();

    let liveness_ticks = Arc::new(AtomicUsize::new(0));
    let liveness_counter = Arc::clone(&liveness_ticks);
    let manager = TailscaleManager::start_all_with_transport(
        &cfg_v1,
        Some(&state),
        Arc::new(move |_| {
            liveness_counter.fetch_add(1, Ordering::Relaxed);
        }),
        Arc::new(|ts| Arc::new(CoreTailscaleTransport::new(ts.detour.clone()))),
    )
    .await
    .unwrap();

    let id1 = manager.identity("ts-home").unwrap().clone();
    let handle1 = manager.get("ts-home").unwrap();
    assert!(!handle1.is_ready(), "unready before control handshake");

    let registry = ProxyRegistry::default_resolver().unwrap();
    manager.register_outbounds(&registry);
    let ts_node = cfg_v1.builtin_node("ts-home").unwrap();
    let handler = registry
        .find(honk_config::types::NodeProtocol::Tailscale)
        .unwrap();
    assert!(
        !handler
            .probeable
            .as_ref()
            .unwrap()
            .test_connectivity(&ts_node)
            .await
    );
    assert!(
        registry
            .dial(
                &ts_node,
                "100.64.0.2:80".parse().unwrap(),
                None,
                Duration::from_millis(500)
            )
            .await
            .is_err(),
        "tailscale outbound must fail closed while unready"
    );

    // Simulate a routing-only reload: `tailscales` is unchanged so restart_required_changes is empty,
    // and the process-owned TailscaleManager keeps the exact same instance handle and NodeIdentity.
    let cfg_v2_str = r#"
        tailscale {
            ts-home {
                control_url: 'http://127.0.0.1:9'
                hostname: 'honk-test'
            }
        }
        routing {
            domain(suffix: ts.net) -> ts-home
            fallback: direct
        }
    "#;
    let mut cfg_v2 = parse_dae_config(cfg_v2_str).unwrap();
    cfg_v2.ensure_builtin_nodes();
    assert!(
        restart_required_fields(&cfg_v1, &cfg_v2, &Default::default(), &Default::default())
            .is_empty()
    );

    let handle2 = manager.get("ts-home").unwrap();
    assert_eq!(
        handle1.wg_router().as_ref() as *const _,
        handle2.wg_router().as_ref() as *const _
    );

    // Reopening honk.db / restarting TailscaleManager reloads the exact persisted identity.
    manager.shutdown().await;
    drop(state);
    let reopened = StateDb::open(dir.path()).unwrap();
    let manager2 = TailscaleManager::start_all_with_transport(
        &cfg_v2,
        Some(&reopened),
        Arc::new(|_| {}),
        Arc::new(|ts| Arc::new(CoreTailscaleTransport::new(ts.detour.clone()))),
    )
    .await
    .unwrap();
    let id2 = manager2.identity("ts-home").unwrap();
    assert_eq!(&id1, id2, "persisted NodeIdentity must survive restart");
    let snaps = manager2.snapshots();
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0].name, "ts-home");
    assert_eq!(snaps[0].control_url, "http://127.0.0.1:9");
    assert!(!snaps[0].ready);
    manager2.shutdown().await;
}

#[tokio::test]
async fn core_tailscale_transport_routes_tcp_via_detour_and_blocks_direct_udp() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let socks_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_port = socks_listener.local_addr().unwrap().port();
    let recorded_target = Arc::new(parking_lot::Mutex::new(None::<SocketAddr>));
    let recorded_target_srv = Arc::clone(&recorded_target);
    let server = tokio::spawn(async move {
        let (mut stream, _) = socks_listener.accept().await.unwrap();
        let mut greeting = [0u8; 3];
        stream.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting[0], 0x05);
        stream.write_all(&[0x05, 0x00]).await.unwrap();

        let mut req_head = [0u8; 4];
        stream.read_exact(&mut req_head).await.unwrap();
        assert_eq!(req_head[0..2], [0x05, 0x01]);
        assert_eq!(req_head[3], 0x01); // IPv4 target
        let mut ip_port = [0u8; 6];
        stream.read_exact(&mut ip_port).await.unwrap();
        let ip = Ipv4Addr::new(ip_port[0], ip_port[1], ip_port[2], ip_port[3]);
        let port = u16::from_be_bytes([ip_port[4], ip_port[5]]);
        *recorded_target_srv.lock() = Some(SocketAddr::new(IpAddr::V4(ip), port));

        stream
            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();

        let mut payload = [0u8; 4];
        stream.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"ping");
        stream.write_all(b"pong").await.unwrap();
    });

    let cfg_str = format!(
        r#"
        node {{
            upstream: 'socks5://127.0.0.1:{socks_port}'
        }}
        tailscale {{
            ts-home {{
                control_url: 'http://127.0.0.1:9'
                detour: 'upstream'
                accept_routes: true
            }}
        }}
        routing {{
            fallback: direct
        }}
        "#
    );
    let cfg = parse_dae_config(&cfg_str).unwrap();
    let router = Arc::new(tokio::sync::RwLock::new(
        crate::routing::Router::from_config(&cfg.routing).unwrap(),
    ));
    let config = Arc::new(tokio::sync::RwLock::new(Arc::new(cfg.clone())));
    let group_manager =
        honk_outbound::group::GroupManager::new(&cfg.groups, &cfg.nodes).into_shared();
    let proxy_registry = Arc::new(ProxyRegistry::default_resolver().unwrap());
    let (runtime_registry, _) =
        honk_outbound::runtime::OutboundRuntimeRegistry::build_reusing_with_dial_ceiling(
            &cfg.nodes, 64, 64, 16, false, None,
        )
        .unwrap();
    let runtime_registry = runtime_registry.into_shared();

    let outbounds = crate::download_route::SharedOutbounds {
        router,
        config,
        group_manager,
        proxy_registry,
        runtime_registry,
    };

    let transport = CoreTailscaleTransport::with_outbounds(Some("upstream".into()), outbounds);
    let udp_err = transport.bind_udp(false).await.unwrap_err();
    assert_eq!(udp_err.kind(), io::ErrorKind::Unsupported);

    let dst: SocketAddr = "192.0.2.10:443".parse().unwrap();
    let mut stream = transport
        .connect_tcp(dst, Duration::from_secs(2))
        .await
        .unwrap();
    stream.write_all(b"ping").await.unwrap();
    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"pong");
    assert_eq!(*recorded_target.lock(), Some(dst));
    server.await.unwrap();
}

#[tokio::test]
async fn core_inbound_forwarder_enforces_route_permission_and_relays_tcp_udp() {
    use honk_tailscale::netstack::{L3PacketSink, NetstackError};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let tcp_echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_dst = tcp_echo.local_addr().unwrap();
    let tcp_task = tokio::spawn(async move {
        let (mut s, _) = tcp_echo.accept().await.unwrap();
        let mut buf = [0u8; 6];
        s.read_exact(&mut buf).await.unwrap();
        s.write_all(&buf).await.unwrap();
    });

    let udp_echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_dst = udp_echo.local_addr().unwrap();
    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 128];
        if let Ok((n, from)) = udp_echo.recv_from(&mut buf).await {
            let _ = udp_echo.send_to(&buf[..n], from).await;
        }
    });

    // Enforce strict CIDR whitelist: only 127.0.0.1/32 permitted, 8.8.8.8 blocked
    let forwarder = Arc::new(CoreInboundForwarder::new(
        "ts-home".into(),
        false,
        vec!["127.0.0.1/32".parse().unwrap()],
    ));
    assert!(!forwarder.is_permitted(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
    assert!(forwarder.is_permitted(IpAddr::V4(Ipv4Addr::LOCALHOST)));

    struct PipeSink {
        peer: Mutex<Option<Arc<ShardedNetstack>>>,
    }
    impl L3PacketSink for PipeSink {
        fn send_packets(&self, pkts: &[Bytes]) -> Result<(), NetstackError> {
            if let Some(ns) = self.peer.lock().as_ref() {
                for p in pkts {
                    ns.deliver_inbound(p);
                }
            }
            Ok(())
        }
    }

    let client_sink = Arc::new(PipeSink {
        peer: Mutex::new(None),
    });
    let server_sink = Arc::new(PipeSink {
        peer: Mutex::new(None),
    });
    let (tcp_tx, mut tcp_rx) = tokio::sync::mpsc::channel(8);
    let (udp_tx, mut udp_rx) = tokio::sync::mpsc::channel(8);
    let ns_client = ShardedNetstack::new(1280, 2, client_sink.clone());
    let ns_server = ShardedNetstack::new_with_inbound(1280, 2, server_sink.clone(), tcp_tx, udp_tx);
    *client_sink.peer.lock() = Some(ns_server.clone());
    *server_sink.peer.lock() = Some(ns_client.clone());

    let client_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10));
    let fwd_tcp = Arc::clone(&forwarder);
    let accept_loop = tokio::spawn(async move {
        if let Some(conn) = tcp_rx.recv().await {
            fwd_tcp.handle_tcp(conn.src, conn.dst, conn.stream).await;
        }
    });
    let fwd_udp = Arc::clone(&forwarder);
    let ns_srv_udp = Arc::clone(&ns_server);
    let udp_loop = tokio::spawn(async move {
        if let Some(pkt) = udp_rx.recv().await {
            fwd_udp
                .handle_udp(pkt.src, pkt.dst, pkt.payload, ns_srv_udp)
                .await;
        }
    });

    let mut client_stream = ns_client
        .dial_tcp(client_ip, tcp_dst, Duration::from_secs(2))
        .await
        .unwrap();
    client_stream.write_all(b"ex-tcp").await.unwrap();
    let mut tcp_reply = [0u8; 6];
    client_stream.read_exact(&mut tcp_reply).await.unwrap();
    assert_eq!(&tcp_reply, b"ex-tcp");
    let _ = client_stream.shutdown().await;
    drop(client_stream);

    let client_udp = ns_client.open_udp(client_ip, udp_dst).unwrap();
    client_udp.send(b"ex-udp").await.unwrap();
    let udp_reply = tokio::time::timeout(Duration::from_secs(2), client_udp.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&udp_reply[..], b"ex-udp");

    accept_loop.await.unwrap();
    udp_loop.await.unwrap();
    tcp_task.await.unwrap();
    udp_task.await.unwrap();
    ns_client.shutdown().await;
    ns_server.shutdown().await;
}
