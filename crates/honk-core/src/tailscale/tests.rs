use std::sync::atomic::{AtomicUsize, Ordering};

use honk_config::Config;
use honk_outbound::proxy::ProxyRegistry;
use tempfile::tempdir;

use super::*;
use crate::control::reload::restart_required_fields;
use honk_provider::state::StateDb;

#[tokio::test]
async fn tailscale_manager_preserves_instance_across_routing_reload() {
    let dir = tempdir().unwrap();
    let state = Arc::new(StateDb::open(dir.path()).unwrap());

    let cfg_v1_str = r#"{
        "endpoints": [{
            "type": "tailscale",
            "tag": "ts-home",
            "control_url": "http://127.0.0.1:9",
            "hostname": "honk-test",
            "advertise_tags": ["tag:honk", "tag:exit"]
        }],
        "route": { "final": "ts-home" }
    }"#;
    let mut cfg_v1 = Config::from_json_str(cfg_v1_str).unwrap();
    cfg_v1.ensure_builtin_nodes();

    let liveness_ticks = Arc::new(AtomicUsize::new(0));
    let liveness_counter = Arc::clone(&liveness_ticks);
    let manager = TailscaleManager::start_all_with_transport(
        &cfg_v1,
        Some(Arc::clone(&state)),
        None,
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

    // Simulate a routing-only reload: `endpoints` is unchanged so restart_required_changes is empty,
    // and the process-owned TailscaleManager keeps the exact same instance handle and NodeIdentity.
    let cfg_v2_str = r#"{
        "endpoints": [{
            "type": "tailscale",
            "tag": "ts-home",
            "control_url": "http://127.0.0.1:9",
            "hostname": "honk-test",
            "advertise_tags": ["tag:honk", "tag:exit"]
        }],
        "route": {
            "rules": [{ "domain_suffix": ["ts.net"], "outbound": "ts-home" }],
            "final": "direct"
        }
    }"#;
    let mut cfg_v2 = Config::from_json_str(cfg_v2_str).unwrap();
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
    let reopened = Arc::new(StateDb::open(dir.path()).unwrap());
    let manager2 = TailscaleManager::start_all_with_transport(
        &cfg_v2,
        Some(Arc::clone(&reopened)),
        None,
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
    drop(reopened);

    let inspected = honk_provider::state::inspect_tailscale_state(dir.path()).unwrap();
    assert_eq!(inspected.len(), 1);
    assert_eq!(inspected[0].name, "ts-home");
    assert!(
        inspected[0]
            .machine_public
            .as_deref()
            .is_some_and(|k| k.starts_with("mkey:") && k.len() == 69)
    );
    assert!(
        inspected[0]
            .node_public
            .as_deref()
            .is_some_and(|k| k.starts_with("nodekey:") && k.len() == 72)
    );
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
        r#"{{
            "outbounds": [{{ "type": "socks", "tag": "upstream", "server": "127.0.0.1", "server_port": {socks_port} }}],
            "endpoints": [{{ "type": "tailscale", "tag": "ts-home", "control_url": "http://127.0.0.1:9", "detour": "upstream", "accept_routes": true }}],
            "route": {{ "final": "direct" }}
        }}"#
    );
    let cfg = Config::from_json_str(&cfg_str).unwrap();
    let router = Arc::new(tokio::sync::RwLock::new(
        honk_router::Router::from_config(&cfg.routing).unwrap(),
    ));
    let config = Arc::new(tokio::sync::RwLock::new(Arc::new(cfg.clone())));
    let cfg_nodes = cfg.nodes_vec();
    let group_manager =
        honk_group::group::GroupManager::new(&cfg.groups_vec(), &cfg_nodes).into_shared();
    let proxy_registry = Arc::new(ProxyRegistry::default_resolver().unwrap());
    let (runtime_registry, _) =
        honk_outbound::runtime::OutboundRuntimeRegistry::build_reusing_with_dial_ceiling(
            &cfg_nodes, 64, 64, 16, false, None,
        )
        .unwrap();
    let runtime_registry = runtime_registry.into_shared();

    let outbounds = honk_provider::download_route::SharedOutbounds {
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

fn outbounds_for(cfg: &honk_config::Config) -> honk_provider::download_route::SharedOutbounds {
    let cfg_nodes = cfg.nodes_vec();
    let (runtime_registry, _) =
        honk_outbound::runtime::OutboundRuntimeRegistry::build_reusing_with_dial_ceiling(
            &cfg_nodes, 64, 64, 16, false, None,
        )
        .unwrap();
    honk_provider::download_route::SharedOutbounds {
        router: Arc::new(tokio::sync::RwLock::new(
            honk_router::Router::from_config(&cfg.routing).unwrap(),
        )),
        config: Arc::new(tokio::sync::RwLock::new(Arc::new(cfg.clone()))),
        group_manager: honk_group::group::GroupManager::new(&cfg.groups_vec(), &cfg_nodes)
            .into_shared(),
        proxy_registry: Arc::new(ProxyRegistry::default_resolver().unwrap()),
        runtime_registry: runtime_registry.into_shared(),
    }
}

#[test]
fn core_inbound_forwarder_never_reaches_host_local_targets() {
    let forwarder = CoreInboundForwarder::new(
        "ts-home".into(),
        true,
        vec![
            "127.0.0.0/8".parse().unwrap(),
            "192.168.1.0/24".parse().unwrap(),
        ],
        None,
    );
    for forbidden in [
        "127.0.0.1",
        "0.0.0.0",
        "169.254.0.2",
        "224.0.0.251",
        "255.255.255.255",
        "::1",
        "::",
        "fe80::1",
        "ff02::1",
        "::ffff:127.0.0.1",
        "fd00:686f:6e6b::1",
    ] {
        assert!(
            !forwarder.is_permitted(forbidden.parse().unwrap()),
            "{forbidden} must not be forwardable"
        );
    }
    assert!(forwarder.is_permitted("192.168.1.5".parse().unwrap()));
    assert!(forwarder.is_permitted("8.8.8.8".parse().unwrap()));

    let subnet_only = CoreInboundForwarder::new(
        "ts-home".into(),
        false,
        vec!["192.168.1.0/24".parse().unwrap()],
        None,
    );
    assert!(subnet_only.is_permitted("192.168.1.5".parse().unwrap()));
    assert!(!subnet_only.is_permitted("8.8.8.8".parse().unwrap()));
}

#[tokio::test]
async fn core_inbound_forwarder_follows_routing_rules() {
    use honk_tailscale::netstack::{L3PacketSink, NetstackError};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let socks_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_port = socks_listener.local_addr().unwrap().port();
    let recorded_target = Arc::new(parking_lot::Mutex::new(None::<SocketAddr>));
    let recorded_target_srv = Arc::clone(&recorded_target);
    let server = tokio::spawn(async move {
        let (mut stream, _) = socks_listener.accept().await.unwrap();
        let mut greeting = [0u8; 3];
        stream.read_exact(&mut greeting).await.unwrap();
        stream.write_all(&[0x05, 0x00]).await.unwrap();
        let mut req = [0u8; 10];
        stream.read_exact(&mut req).await.unwrap();
        let ip = Ipv4Addr::new(req[4], req[5], req[6], req[7]);
        let port = u16::from_be_bytes([req[8], req[9]]);
        *recorded_target_srv.lock() = Some(SocketAddr::new(IpAddr::V4(ip), port));
        stream
            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut payload = [0u8; 6];
        stream.read_exact(&mut payload).await.unwrap();
        stream.write_all(&payload).await.unwrap();
    });

    let cfg = Config::from_json_str(&format!(
        r#"{{
            "outbounds": [{{ "type": "socks", "tag": "upstream", "server": "127.0.0.1", "server_port": {socks_port} }}],
            "route": {{
                "rules": [{{ "ip_cidr": ["192.0.2.66"], "outbound": "block" }}],
                "final": "upstream"
            }}
        }}"#
    ))
    .unwrap();
    let forwarder = Arc::new(CoreInboundForwarder::new(
        "ts-home".into(),
        false,
        vec!["192.0.2.0/24".parse().unwrap()],
        Some(outbounds_for(&cfg)),
    ));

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

    let fwd = Arc::clone(&forwarder);
    let accept_loop = tokio::spawn(async move {
        while let Some(conn) = tcp_rx.recv().await {
            let fwd = Arc::clone(&fwd);
            tokio::spawn(async move { fwd.handle_tcp(conn.src, conn.dst, conn.stream).await });
        }
    });

    // Blocked by a routing rule: the peer's connection is closed without reaching the proxy.
    let mut blocked = ns_client
        .dial_tcp(
            client_ip,
            "192.0.2.66:443".parse().unwrap(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    let mut buf = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(2), blocked.read(&mut buf))
        .await
        .unwrap()
        .unwrap_or(0);
    assert_eq!(n, 0);

    // Fallback routes through the proxy, not straight out of the host.
    let dst: SocketAddr = "192.0.2.10:443".parse().unwrap();
    let mut stream = ns_client
        .dial_tcp(client_ip, dst, Duration::from_secs(2))
        .await
        .unwrap();
    stream.write_all(b"ex-tcp").await.unwrap();
    let mut reply = [0u8; 6];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ex-tcp");
    assert_eq!(*recorded_target.lock(), Some(dst));
    server.await.unwrap();

    // UDP routed to a proxy has no relay here, so it is dropped rather than sent direct.
    let client_udp = ns_client
        .open_udp(client_ip, "192.0.2.10:53".parse().unwrap())
        .unwrap();
    client_udp.send(b"ex-udp").await.unwrap();
    let pkt = udp_rx.recv().await.unwrap();
    forwarder
        .handle_udp(pkt.src, pkt.dst, pkt.payload, Arc::clone(&ns_server))
        .await;
    assert!(forwarder.udp_nat.lock().is_empty());

    accept_loop.abort();
    ns_client.shutdown().await;
    ns_server.shutdown().await;
}

#[tokio::test]
async fn detour_never_rides_a_tailscale_outbound() {
    let mut cfg = Config::from_json_str(
        r#"{
            "endpoints": [{ "type": "tailscale", "tag": "ts0", "auth_key": "tskey-a" }],
            "route": { "final": "direct" }
        }"#,
    )
    .unwrap();
    cfg.ensure_builtin_nodes();
    let transport = CoreTailscaleTransport::with_outbounds(Some("ts0".into()), outbounds_for(&cfg));
    let err = transport
        .connect_tcp("192.0.2.1:443".parse().unwrap(), Duration::from_secs(1))
        .await
        .err()
        .expect("a detour through a tailnet must be refused");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
}

#[tokio::test]
async fn tailscale_manager_runtime_exit_node_and_missing_instance_errors() {
    let mut cfg = Config::from_json_str(
        r#"{
            "endpoints": [
                {
                    "type": "tailscale",
                    "tag": "ts-work",
                    "control_url": "http://127.0.0.1:9",
                    "advertise_tags": ["tag:laptop", "tag:dns"],
                    "advertise_exit_node": true
                },
                {
                    "type": "tailscale",
                    "tag": "ts-client",
                    "control_url": "http://127.0.0.1:9",
                    "exit_node": "old-exit"
                }
            ],
            "route": { "final": "direct" }
        }"#,
    )
    .unwrap();
    cfg.ensure_builtin_nodes();
    let manager = TailscaleManager::start_all_with_transport(
        &cfg,
        None,
        None,
        Arc::new(|_| {}),
        Arc::new(|ts| Arc::new(CoreTailscaleTransport::new(ts.detour.clone()))),
    )
    .await
    .unwrap();

    assert_eq!(
        manager.snapshot("ts-work").unwrap().advertise_tags,
        vec!["tag:laptop".to_owned(), "tag:dns".to_owned()]
    );
    assert!(matches!(
        manager.set_exit_node("missing", Some("x".into())),
        Err(TailscaleControlError::NotFound(_))
    ));
    assert!(matches!(
        manager.set_exit_node("ts-work", Some("exit-a".into())),
        Err(TailscaleControlError::Conflict(_))
    ));
    let updated = manager.set_exit_node("ts-client", None).unwrap();
    assert_eq!(updated.exit_node, None);
    let updated = manager
        .set_exit_node("ts-client", Some("exit-b".into()))
        .unwrap();
    assert_eq!(updated.exit_node.as_deref(), Some("exit-b"));
    assert!(matches!(
        manager.trigger_reauth("missing").await,
        Err(TailscaleControlError::NotFound(_))
    ));
    manager.shutdown().await;
}

#[test]
fn routing_rules_naming_a_tailscale_instance_compile() {
    let mut cfg = Config::from_json_str(
        r#"{
            "endpoints": [{ "type": "tailscale", "tag": "ts-home", "control_url": "http://127.0.0.1:9" }],
            "route": {
                "rules": [{ "domain_suffix": ["ts.net"], "outbound": "ts-home" }],
                "final": "ts-home"
            }
        }"#,
    )
    .unwrap();
    cfg.ensure_builtin_nodes();
    cfg.validate().unwrap();
    let router = honk_router::Router::from_config(&cfg.routing).unwrap();
    let plan = crate::control::ControlPlane::compile_routing_plan(&cfg, &router).unwrap();
    assert_eq!(
        plan.fallback.outbound,
        honk_ebpf_common::OutboundIndex::ControlPlaneRouting as u8
    );
}
