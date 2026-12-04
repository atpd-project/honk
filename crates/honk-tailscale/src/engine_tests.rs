use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use tokio::io::AsyncWriteExt as _;
use tokio::sync::mpsc;

use super::*;
use crate::control::{AuthEvent, ControlEvent, DerpMap, DnsMapConfig, MapSnapshot, PeerInfo};
use crate::keys::NodeIdentity;
use crate::netstack::wire::{
    DecodedPacket, TCP_ACK, TCP_FIN, TCP_PSH, TCP_SYN, TcpOptions, TcpPacketSpec,
    encode_tcp_packet, parse_ip_packet, seq_gt, seq_le,
};
use crate::netstack::{L3PacketSink, NetstackError, ShardedNetstack};
use crate::transport::MarkedDirectTransport;
use crate::wg::{UdpAdmission, WgInboundAction, WgRouter};

#[tokio::test]
async fn dial_before_ready_fails_closed() {
    let transport = Arc::new(MarkedDirectTransport::new(0x100, None));
    let (engine, handle, tx) =
        TailscaleEngine::from_manual_snapshot_for_tests(NodeIdentity::generate(), transport, None);
    assert!(!handle.is_ready());
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)), 80);
    assert!(handle.dial_tcp(dst, Duration::from_secs(1)).await.is_err());
    assert!(handle.open_udp(dst).await.is_err());

    // Even when AuthURL is emitted, dials must fail closed without falling back to direct
    tx.send(ControlEvent::Auth(AuthEvent::NeedsInteractiveAuth {
        url: "https://login.tailscale.com/a/pending".into(),
    }))
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(
        handle.auth_url().as_deref(),
        Some("https://login.tailscale.com/a/pending")
    );
    assert!(!handle.is_ready());
    assert!(handle.dial_tcp(dst, Duration::from_secs(1)).await.is_err());

    // Install MapSnapshot -> ready flips true and MagicDNS resolves immediately
    let peer_id = NodeIdentity::generate();
    tx.send(ControlEvent::Map(MapSnapshot {
        packet_filter: allow_all_filter(),
        self_addresses: vec!["100.64.0.1/32".parse().unwrap()],
        peers: vec![PeerInfo {
            id: 1,
            node_key: peer_id.node.public,
            disco_key: None,
            name: "nas.tailnet.ts.net.".into(),
            addresses: vec!["100.64.0.2/32".parse().unwrap()],
            allowed_ips: vec!["100.64.0.2/32".parse().unwrap()],
            endpoints: Vec::new(),
            home_derp: Some(1),
            online: true,
            hybrid: false,
        }],
        derp_map: DerpMap::default(),
        dns_config: Some(DnsMapConfig {
            magic_dns_suffix: Some("tailnet.ts.net".into()),
            domains: vec!["tailnet.ts.net".into()],
            hosts: [(
                "nas.tailnet.ts.net".into(),
                vec![IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2))],
            )]
            .into_iter()
            .collect(),
        }),
        ..Default::default()
    }))
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(handle.is_ready());
    assert_eq!(
        handle.self_ips(),
        vec![IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))]
    );
    assert_eq!(
        handle.resolve_magic_dns("nas", 1),
        Some(MagicDnsAnswer::Records {
            ips: vec![IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2))],
            ptr_names: Vec::new(),
        })
    );
    engine.shutdown().await;
}

#[tokio::test]
async fn two_peers_tcp_and_udp_over_gotatun_and_stack_go() {
    let id_a = NodeIdentity::generate();
    let id_b = NodeIdentity::generate();
    let ip_a: IpAddr = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1));
    let ip_b: IpAddr = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2));

    let wg_a = Arc::new(WgRouter::new(id_a.node.private, 1280));
    let wg_b = Arc::new(WgRouter::new(id_b.node.private, 1280));

    wg_a.sync_peers(&[PeerInfo {
        id: 2,
        node_key: id_b.node.public,
        disco_key: None,
        name: "b.ts.net.".into(),
        addresses: vec!["100.64.0.2/32".parse().unwrap()],
        allowed_ips: vec!["100.64.0.2/32".parse().unwrap()],
        endpoints: Vec::new(),
        home_derp: Some(1),
        online: true,
        hybrid: false,
    }]);
    wg_b.sync_peers(&[PeerInfo {
        id: 1,
        node_key: id_a.node.public,
        disco_key: None,
        name: "a.ts.net.".into(),
        addresses: vec!["100.64.0.1/32".parse().unwrap()],
        allowed_ips: vec!["100.64.0.1/32".parse().unwrap()],
        endpoints: Vec::new(),
        home_derp: Some(1),
        online: true,
        hybrid: false,
    }]);

    let (bus_a_to_b_tx, mut bus_a_to_b_rx) = mpsc::unbounded_channel::<Bytes>();
    let (bus_b_to_a_tx, mut bus_b_to_a_rx) = mpsc::unbounded_channel::<Bytes>();

    struct RouterSink {
        wg: Arc<WgRouter>,
        tx: mpsc::UnboundedSender<Bytes>,
    }
    impl L3PacketSink for RouterSink {
        fn send_packets(&self, pkts: &[Bytes]) -> Result<(), NetstackError> {
            for (_peer, wg_pkt) in self.wg.encapsulate_batch(pkts) {
                let _ = self.tx.send(wg_pkt);
            }
            Ok(())
        }
    }

    let ns_a = ShardedNetstack::new(
        1280,
        4,
        Arc::new(RouterSink {
            wg: wg_a.clone(),
            tx: bus_a_to_b_tx.clone(),
        }),
    );

    // Peer B echo responder sitting behind Peer B's gotatun::noise::Tunn!
    let peer_b_received_tcp = Arc::new(Mutex::new(Vec::<u8>::new()));
    let peer_b_received_udp = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let tcp_state = Arc::new(Mutex::new((
        0x2000_0000u32,
        0u32,
        BTreeMap::<u32, Vec<u8>>::new(),
    )));
    let drop_ctr = Arc::new(AtomicUsize::new(0));
    let drop_enabled = Arc::new(AtomicBool::new(true));

    let wg_b_task = wg_b.clone();
    let b_to_a = bus_b_to_a_tx.clone();
    let b_tcp_rec = peer_b_received_tcp.clone();
    let b_udp_rec = peer_b_received_udp.clone();
    let tcp_st = tcp_state.clone();
    let drop_flag = drop_enabled.clone();
    let key_a_pub = id_a.node.public;
    let task_b = tokio::spawn(async move {
        let mut reorder_slot: Option<Bytes> = None;
        while let Some(wg_pkt) = bus_a_to_b_rx.recv().await {
            let n = drop_ctr.fetch_add(1, Ordering::Relaxed);
            // Impair WireGuard TCP data packets (drop 1 out of 25 + reorder pairs)
            if drop_flag.load(Ordering::Relaxed) && wg_pkt.first() == Some(&4) && n % 25 == 7 {
                continue;
            }
            let batch = if drop_flag.load(Ordering::Relaxed)
                && wg_pkt.first() == Some(&4)
                && n % 25 == 11
                && reorder_slot.is_none()
            {
                reorder_slot = Some(wg_pkt);
                continue;
            } else if let Some(prev) = reorder_slot.take() {
                vec![wg_pkt, prev]
            } else {
                vec![wg_pkt]
            };

            for pkt in batch {
                for action in wg_b_task.decapsulate_incoming(Some(key_a_pub), &pkt) {
                    match action {
                        WgInboundAction::ReplyToPeer { packet, .. } => {
                            let _ = b_to_a.send(packet);
                        }
                        WgInboundAction::DeliverToNetstack(plain) => {
                            match parse_ip_packet(&plain) {
                                Some(DecodedPacket::Udp { src, dst, udp }) => {
                                    b_udp_rec.lock().push(udp.payload.to_vec());
                                    if let Ok(reply_l3) =
                                        crate::netstack::udp::UdpFrameCodec::encode(
                                            dst,
                                            udp.dst_port,
                                            SocketAddr::new(src, udp.src_port),
                                            1280,
                                            udp.payload,
                                        )
                                    {
                                        for (_, wg_out) in wg_b_task.encapsulate_batch(&[reply_l3])
                                        {
                                            let _ = b_to_a.send(wg_out);
                                        }
                                    }
                                }
                                Some(DecodedPacket::Tcp { src, dst, tcp }) => {
                                    let mut st = tcp_st.lock();
                                    let mut replies = Vec::new();
                                    if (tcp.flags & TCP_SYN) != 0 {
                                        st.0 = 0x2000_0001;
                                        st.1 = tcp.seq.wrapping_add(1);
                                        if let Some(synack) = encode_tcp_packet(&TcpPacketSpec {
                                            src_ip: dst,
                                            dst_ip: src,
                                            src_port: tcp.dst_port,
                                            dst_port: tcp.src_port,
                                            seq: 0x2000_0000,
                                            ack: st.1,
                                            flags: TCP_SYN | TCP_ACK,
                                            window: 65535,
                                            options: &TcpOptions {
                                                mss: Some(1220),
                                                sack_permitted: true,
                                                ..Default::default()
                                            },
                                            payload: &[],
                                        }) {
                                            replies.push(Bytes::from(synack));
                                        }
                                    } else {
                                        let mut ack_needed = false;
                                        if !tcp.payload.is_empty() {
                                            ack_needed = true;
                                            if tcp.seq == st.1 {
                                                let mut rec = b_tcp_rec.lock();
                                                rec.extend_from_slice(tcp.payload);
                                                st.1 = st.1.wrapping_add(tcp.payload.len() as u32);
                                                loop {
                                                    let nk =
                                                        st.2.keys()
                                                            .copied()
                                                            .find(|&k| seq_le(k, st.1));
                                                    let Some(k) = nk else { break };
                                                    let seg = st.2.remove(&k).unwrap();
                                                    let skip = st.1.wrapping_sub(k) as usize;
                                                    if skip < seg.len() {
                                                        rec.extend_from_slice(&seg[skip..]);
                                                        st.1 = st.1.wrapping_add(
                                                            (seg.len() - skip) as u32,
                                                        );
                                                    }
                                                }
                                            } else if seq_gt(tcp.seq, st.1) {
                                                st.2.insert(tcp.seq, tcp.payload.to_vec());
                                            }
                                        }
                                        let mut resp_flags = TCP_ACK;
                                        if (tcp.flags & TCP_FIN) != 0
                                            && st.1
                                                == tcp.seq.wrapping_add(tcp.payload.len() as u32)
                                        {
                                            st.1 = st.1.wrapping_add(1);
                                            resp_flags |= TCP_FIN;
                                            ack_needed = true;
                                        }
                                        if ack_needed {
                                            let seq = st.0;
                                            if (resp_flags & TCP_FIN) != 0 {
                                                st.0 = st.0.wrapping_add(1);
                                            }
                                            if let Some(ack_pkt) =
                                                encode_tcp_packet(&TcpPacketSpec {
                                                    src_ip: dst,
                                                    dst_ip: src,
                                                    src_port: tcp.dst_port,
                                                    dst_port: tcp.src_port,
                                                    seq,
                                                    ack: st.1,
                                                    flags: resp_flags,
                                                    window: 65535,
                                                    options: &TcpOptions::default(),
                                                    payload: &[],
                                                })
                                            {
                                                replies.push(Bytes::from(ack_pkt));
                                            }
                                        }
                                    }
                                    for (_, wg_out) in wg_b_task.encapsulate_batch(&replies) {
                                        let _ = b_to_a.send(wg_out);
                                    }
                                }
                                None => {}
                            }
                        }
                    }
                }
            }
        }
    });

    let wg_a_task = wg_a.clone();
    let ns_a_task = ns_a.clone();
    let a_to_b = bus_a_to_b_tx.clone();
    let key_b_pub = id_b.node.public;
    let task_a = tokio::spawn(async move {
        while let Some(wg_pkt) = bus_b_to_a_rx.recv().await {
            for action in wg_a_task.decapsulate_incoming(Some(key_b_pub), pkt_slice(&wg_pkt)) {
                match action {
                    WgInboundAction::ReplyToPeer { packet, .. } => {
                        let _ = a_to_b.send(packet);
                    }
                    WgInboundAction::DeliverToNetstack(plain) => {
                        ns_a_task.deliver_inbound(&plain);
                    }
                }
            }
        }
    });

    // 1. Transfer 512 KiB TCP over gotatun + stack_go
    let mut tcp_stream = ns_a
        .dial_tcp(ip_a, SocketAddr::new(ip_b, 9000), Duration::from_secs(5))
        .await
        .unwrap();
    let tcp_payload: Vec<u8> = (0..(512 * 1024)).map(|i| (i % 241) as u8).collect();
    tcp_stream.write_all(&tcp_payload).await.unwrap();
    tcp_stream.shutdown().await.unwrap();
    assert_eq!(*peer_b_received_tcp.lock(), tcp_payload);

    // 2. Transfer 64 UDP datagrams over gotatun + stack_go direct UDP (disable loss so 64/64 complete)
    drop_enabled.store(false, Ordering::Relaxed);
    let udp_sock = ns_a.open_udp(ip_a, SocketAddr::new(ip_b, 5353)).unwrap();
    for i in 0..64u8 {
        let msg = vec![i; 128];
        udp_sock.send(&msg).await.unwrap();
        let echoed = tokio::time::timeout(Duration::from_secs(2), udp_sock.recv())
            .await
            .expect("UDP echo timeout")
            .unwrap();
        assert_eq!(&echoed[..], &msg[..]);
    }
    assert_eq!(peer_b_received_udp.lock().len(), 64);

    // 3. Anti-spoof verification: Peer B sends an encrypted packet with spoofed src IP 100.64.99.99
    let spoofed_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 99, 99));
    let spoofed_l3 = crate::netstack::udp::UdpFrameCodec::encode(
        spoofed_ip,
        1234,
        SocketAddr::new(ip_a, udp_sock.local_port()),
        1280,
        b"spoofed",
    )
    .unwrap();
    // Temporarily allowPeer B to encapsulate spoofed src for ip_a dst
    let encrypted = wg_b.encapsulate_batch(&[spoofed_l3]);
    assert_eq!(encrypted.len(), 1);
    let actions = wg_a.decapsulate_incoming(Some(id_b.node.public), &encrypted[0].1);
    assert!(
        actions.is_empty(),
        "spoofed L3 packet must not reach netstack"
    );
    assert_eq!(wg_a.anti_spoof_drops(), 1);
    let _ = (TCP_PSH, b"keep-import-used");

    ns_a.shutdown().await;
    task_a.abort();
    task_b.abort();
}

fn pkt_slice(b: &Bytes) -> &[u8] {
    b.as_ref()
}

#[tokio::test]
async fn accept_routes_filters_subnet_and_exit_routes() {
    let peer_id = NodeIdentity::generate();
    let advertised = vec![
        "100.64.0.2/32".parse().unwrap(),
        "192.168.50.0/24".parse().unwrap(),
        "0.0.0.0/0".parse().unwrap(),
        "::/0".parse().unwrap(),
    ];
    let make_snap = || MapSnapshot {
        packet_filter: allow_all_filter(),
        self_addresses: vec!["100.64.0.1/32".parse().unwrap()],
        peers: vec![PeerInfo {
            id: 7,
            node_key: peer_id.node.public,
            disco_key: None,
            name: "gw.tailnet.ts.net.".into(),
            addresses: vec!["100.64.0.2/32".parse().unwrap()],
            allowed_ips: advertised.clone(),
            endpoints: Vec::new(),
            home_derp: Some(1),
            online: true,
            hybrid: false,
        }],
        derp_map: DerpMap::default(),
        dns_config: None,
        ..Default::default()
    };

    let transport_no = Arc::new(MarkedDirectTransport::new(0x100, None));
    let (eng_no, handle_no, _) = TailscaleEngine::from_manual_snapshot_for_tests_with_accept_routes(
        NodeIdentity::generate(),
        false,
        transport_no,
        Some(make_snap()),
    );
    let allowed_no = handle_no
        .wg_router()
        .peer_allowed_ips(&peer_id.node.public)
        .unwrap();
    assert_eq!(allowed_no, vec!["100.64.0.2/32".parse().unwrap()]);
    eng_no.shutdown().await;

    let transport_yes = Arc::new(MarkedDirectTransport::new(0x100, None));
    let (eng_yes, handle_yes, _) =
        TailscaleEngine::from_manual_snapshot_for_tests_with_accept_routes(
            NodeIdentity::generate(),
            true,
            transport_yes,
            Some(make_snap()),
        );
    let allowed_yes = handle_yes
        .wg_router()
        .peer_allowed_ips(&peer_id.node.public)
        .unwrap();
    assert_eq!(
        allowed_yes,
        vec![
            "100.64.0.2/32".parse().unwrap(),
            "192.168.50.0/24".parse().unwrap(),
        ]
    );
    eng_yes.shutdown().await;
}

#[tokio::test]
async fn engine_promotes_direct_path_via_disco_ping_pong_over_udp() {
    let local_id = NodeIdentity::generate();
    let peer_id = NodeIdentity::generate();
    let responder_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let responder_addr = responder_sock.local_addr().unwrap();

    let peer_priv = peer_id.disco.private;
    let peer_pub = peer_id.disco.public;
    let responder = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((len, from)) = responder_sock.recv_from(&mut buf).await {
            if let Some((sender_disco, crate::disco::DiscoMessage::Ping { tx_id, .. })) =
                crate::disco::open_disco_message(&peer_priv, &buf[..len])
            {
                let pong = crate::disco::DiscoMessage::Pong { tx_id, src: from };
                if let Some(sealed) =
                    crate::disco::seal_disco_message(&peer_priv, &peer_pub, &sender_disco, &pong)
                {
                    let _ = responder_sock.send_to(&sealed, from).await;
                }
            }
        }
    });

    let transport = Arc::new(MarkedDirectTransport::new(0, None));
    let snap = MapSnapshot {
        packet_filter: allow_all_filter(),
        self_addresses: vec!["100.64.0.1/32".parse().unwrap()],
        peers: vec![PeerInfo {
            id: 9,
            node_key: peer_id.node.public,
            disco_key: Some(peer_id.disco.public),
            name: "p2p.tailnet.ts.net.".into(),
            addresses: vec!["100.64.0.9/32".parse().unwrap()],
            allowed_ips: vec!["100.64.0.9/32".parse().unwrap()],
            endpoints: vec![responder_addr],
            home_derp: Some(1),
            online: true,
            hybrid: false,
        }],
        derp_map: DerpMap::default(),
        dns_config: None,
        ..Default::default()
    };

    let (engine, handle, _) = TailscaleEngine::from_manual_snapshot_for_tests_with_accept_routes(
        local_id,
        false,
        transport,
        Some(snap),
    );
    engine.inner.probe_notify.notify_one();

    let mut promoted = false;
    for _ in 0..40 {
        let summaries = handle.peer_summaries();
        if summaries.first().and_then(|s| s.route) == Some(PeerRoute::Direct(responder_addr)) {
            promoted = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        promoted,
        "Disco Ping/Pong should promote peer route to Direct"
    );

    responder.abort();
    engine.shutdown().await;
}

#[tokio::test]
async fn exit_node_selection_admits_selected_peer_default_routes_and_rejects_others() {
    let peer_exit = NodeIdentity::generate();
    let peer_other = NodeIdentity::generate();
    let snap = MapSnapshot {
        packet_filter: allow_all_filter(),
        self_addresses: vec!["100.64.0.1/32".parse().unwrap()],
        peers: vec![
            PeerInfo {
                id: 11,
                node_key: peer_exit.node.public,
                disco_key: None,
                name: "exit-jp.tailnet.ts.net.".into(),
                addresses: vec!["100.64.0.11/32".parse().unwrap()],
                allowed_ips: vec![
                    "100.64.0.11/32".parse().unwrap(),
                    "0.0.0.0/0".parse().unwrap(),
                    "::/0".parse().unwrap(),
                ],
                endpoints: Vec::new(),
                home_derp: Some(1),
                online: true,
                hybrid: false,
            },
            PeerInfo {
                id: 12,
                node_key: peer_other.node.public,
                disco_key: None,
                name: "rogue.tailnet.ts.net.".into(),
                addresses: vec!["100.64.0.12/32".parse().unwrap()],
                allowed_ips: vec![
                    "100.64.0.12/32".parse().unwrap(),
                    "0.0.0.0/0".parse().unwrap(),
                ],
                endpoints: Vec::new(),
                home_derp: Some(1),
                online: true,
                hybrid: false,
            },
        ],
        derp_map: DerpMap::default(),
        dns_config: None,
        ..Default::default()
    };

    let transport = Arc::new(MarkedDirectTransport::new(0x100, None));
    let (engine, handle, _) = TailscaleEngine::from_manual_snapshot_for_tests_with_options(
        NodeIdentity::generate(),
        EngineOptions {
            exit_node: Some("exit-jp".into()),
            ..Default::default()
        },
        transport,
        Some(snap.clone()),
    );
    assert!(handle.exit_node_active());
    assert_eq!(
        handle
            .wg_router()
            .peer_allowed_ips(&peer_exit.node.public)
            .unwrap(),
        vec![
            "100.64.0.11/32".parse().unwrap(),
            "0.0.0.0/0".parse().unwrap(),
            "::/0".parse().unwrap(),
        ]
    );
    assert_eq!(
        handle
            .wg_router()
            .peer_allowed_ips(&peer_other.node.public)
            .unwrap(),
        vec!["100.64.0.12/32".parse().unwrap()]
    );
    assert_eq!(
        handle
            .wg_router()
            .peer_for_dst(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
        Some(peer_exit.node.public)
    );
    // Specific tailnet peer IP still takes longest-prefix precedence over Exit Node /0
    assert_eq!(
        handle
            .wg_router()
            .peer_for_dst(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 12))),
        Some(peer_other.node.public)
    );
    engine.shutdown().await;

    // Missing exit_node must fail closed when dialing public internet
    let transport2 = Arc::new(MarkedDirectTransport::new(0x100, None));
    let (engine2, handle2, _) = TailscaleEngine::from_manual_snapshot_for_tests_with_options(
        NodeIdentity::generate(),
        EngineOptions {
            exit_node: Some("missing-exit".into()),
            ..Default::default()
        },
        transport2,
        Some(snap),
    );
    assert!(!handle2.exit_node_active());
    let err = handle2
        .dial_tcp("1.1.1.1:443".parse().unwrap(), Duration::from_secs(1))
        .await
        .err()
        .expect("missing exit_node must fail closed");
    assert!(err.to_string().contains("exit_node"));
    engine2.shutdown().await;
}

#[tokio::test]
async fn stun_response_publishes_endpoint_updates_and_inbound_gate_drops_unauthorized_dst() {
    let local_id = NodeIdentity::generate();
    let transport = Arc::new(MarkedDirectTransport::new(0, None));
    let stun_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stun_addr = stun_sock.local_addr().unwrap();
    let stun_task = tokio::spawn(async move {
        let mut buf = [0u8; 256];
        if let Ok((len, from)) = stun_sock.recv_from(&mut buf).await
            && len >= 20
        {
            let mut tx = [0u8; 12];
            tx.copy_from_slice(&buf[8..20]);
            let mapped: SocketAddr = "203.0.113.42:51820".parse().unwrap();
            let resp = crate::disco::stun::encode_binding_response(tx, mapped);
            let _ = stun_sock.send_to(&resp, from).await;
        }
    });

    let snap = MapSnapshot {
        packet_filter: allow_all_filter(),
        self_addresses: vec!["100.64.0.1/32".parse().unwrap()],
        peers: Vec::new(),
        derp_map: DerpMap {
            regions: [(
                1u16,
                crate::control::DerpRegion {
                    region_id: 1,
                    region_code: "mock".into(),
                    region_name: "Mock".into(),
                    nodes: vec![crate::control::DerpNode {
                        name: "1a".into(),
                        region_id: 1,
                        host_name: "127.0.0.1".into(),
                        stun_port: stun_addr.port(),
                        derp_port: 443,
                        ipv4: Some("127.0.0.1".into()),
                        ipv6: None,
                        insecure_for_tests: true,
                    }],
                },
            )]
            .into_iter()
            .collect(),
        },
        dns_config: None,
        ..Default::default()
    };

    let (engine, handle, _) =
        TailscaleEngine::from_manual_snapshot_for_tests(local_id, transport, None);
    apply_map_snapshot(&engine.inner, snap.clone());
    engine.inner.derp.update_map(&snap.derp_map).await;
    engine.inner.probe_notify.notify_one();

    let mut seen_ep = false;
    for _ in 0..40 {
        if handle
            .observed_endpoints()
            .contains(&"203.0.113.42:51820".parse().unwrap())
        {
            seen_ep = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        seen_ep,
        "STUN Binding Response should populate observed_endpoints"
    );
    assert!(
        engine
            .inner
            .endpoints_rx
            .borrow()
            .contains(&"203.0.113.42:51820".parse().unwrap())
    );
    assert!(!inbound_dst_permitted(
        &engine.inner,
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))
    ));
    assert!(inbound_dst_permitted(
        &engine.inner,
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))
    ));

    stun_task.abort();
    engine.shutdown().await;
}

fn allow_all_filter() -> crate::filter::PacketFilter {
    crate::filter::PacketFilter::from_json(
        r#"[{"SrcIPs":["*"],"DstPorts":[{"IP":"*","Ports":{"First":0,"Last":65535}}]}]"#,
    )
    .unwrap()
}

#[tokio::test]
async fn inbound_flows_follow_tailnet_packet_filter() {
    use crate::netstack::udp::UdpFrameCodec;
    use crate::netstack::wire::{TCP_ACK, TCP_SYN, TcpOptions, TcpPacketSpec, encode_tcp_packet};

    let me: IpAddr = "100.64.0.1".parse().unwrap();
    let friend: IpAddr = "100.64.0.2".parse().unwrap();
    let stranger: IpAddr = "100.64.0.3".parse().unwrap();
    let transport = Arc::new(MarkedDirectTransport::new(0, None));
    let (engine, _handle, _) =
        TailscaleEngine::from_manual_snapshot_for_tests(NodeIdentity::generate(), transport, None);
    let tcp = |src: IpAddr, port: u16, flags: u8| {
        encode_tcp_packet(&TcpPacketSpec {
            src_ip: src,
            dst_ip: me,
            src_port: 40000,
            dst_port: port,
            seq: 1,
            ack: 0,
            flags,
            window: 1000,
            options: &TcpOptions::default(),
            payload: &[],
        })
        .unwrap()
    };

    let mut snap = MapSnapshot {
        self_addresses: vec!["100.64.0.1/32".parse().unwrap()],
        ..Default::default()
    };
    apply_map_snapshot(&engine.inner, snap.clone());
    assert!(
        !inbound_flow_permitted(&engine.inner, &tcp(friend, 22, TCP_SYN)),
        "no filter from control yet: deny"
    );

    snap.packet_filter = crate::filter::PacketFilter::from_json(
        r#"[{"SrcIPs":["100.64.0.2"],"DstPorts":[{"IP":"100.64.0.1","Ports":{"First":22,"Last":22}}]}]"#,
    )
    .unwrap();
    apply_map_snapshot(&engine.inner, snap);
    assert!(inbound_flow_permitted(
        &engine.inner,
        &tcp(friend, 22, TCP_SYN)
    ));
    assert!(!inbound_flow_permitted(
        &engine.inner,
        &tcp(friend, 80, TCP_SYN)
    ));
    assert!(!inbound_flow_permitted(
        &engine.inner,
        &tcp(stranger, 22, TCP_SYN)
    ));
    assert!(
        inbound_flow_permitted(&engine.inner, &tcp(stranger, 22, TCP_ACK)),
        "non-opening segments only reach existing tuples"
    );

    let peer = SocketAddr::new(stranger, 53);
    let sock = engine.inner.netstack.open_udp(me, peer).unwrap();
    let local = SocketAddr::new(me, sock.local_port());
    let reply = UdpFrameCodec::encode(stranger, 53, local, 1280, b"r").unwrap();
    assert!(inbound_flow_permitted(&engine.inner, &reply));
    let unsolicited = UdpFrameCodec::encode(stranger, 54, local, 1280, b"u").unwrap();
    assert!(!inbound_flow_permitted(&engine.inner, &unsolicited));
    engine.shutdown().await;
}

#[tokio::test]
async fn ambiguous_or_offline_exit_node_fails_closed() {
    let exit_peer = |id: u64, name: &str, online: bool| {
        let key = NodeIdentity::generate().node.public;
        let addr: IpNet = format!("100.64.0.{id}/32").parse().unwrap();
        PeerInfo {
            id,
            node_key: key,
            disco_key: None,
            name: name.into(),
            addresses: vec![addr],
            allowed_ips: vec![addr, "0.0.0.0/0".parse().unwrap()],
            endpoints: Vec::new(),
            home_derp: Some(1),
            online,
            hybrid: false,
        }
    };
    let a = exit_peer(21, "exit.a.ts.net.", true);
    let b = exit_peer(22, "exit.b.ts.net.", true);
    let snap = MapSnapshot {
        self_addresses: vec!["100.64.0.1/32".parse().unwrap()],
        peers: vec![a.clone(), b.clone()],
        ..Default::default()
    };
    let start = |selector: &str, snap: MapSnapshot| {
        TailscaleEngine::from_manual_snapshot_for_tests_with_options(
            NodeIdentity::generate(),
            EngineOptions {
                exit_node: Some(selector.into()),
                ..Default::default()
            },
            Arc::new(MarkedDirectTransport::new(0x100, None)),
            Some(snap),
        )
    };

    let (engine, handle, _) = start("exit", snap.clone());
    assert!(!handle.exit_node_active(), "short name shared by two peers");
    for peer in [&a, &b] {
        assert!(
            handle
                .wg_router()
                .peer_allowed_ips(&peer.node_key)
                .unwrap()
                .iter()
                .all(|net| net.prefix_len() > 0)
        );
    }
    engine.shutdown().await;

    let (engine, handle, _) = start("exit.b.ts.net", snap);
    assert!(handle.exit_node_active());
    assert_eq!(
        handle.wg_router().peer_for_dst("1.1.1.1".parse().unwrap()),
        Some(b.node_key)
    );
    engine.shutdown().await;

    let offline = exit_peer(23, "exit.c.ts.net.", false);
    let (engine, handle, _) = start(
        "exit.c.ts.net",
        MapSnapshot {
            self_addresses: vec!["100.64.0.1/32".parse().unwrap()],
            peers: vec![offline],
            ..Default::default()
        },
    );
    let err = handle
        .dial_tcp("1.1.1.1:443".parse().unwrap(), Duration::from_secs(5))
        .await
        .err()
        .expect("offline exit node must fail fast");
    assert!(err.to_string().contains("offline"), "{err}");
    engine.shutdown().await;
}

#[test]
fn observed_endpoints_refresh_and_replace_stalest() {
    let t0 = std::time::Instant::now();
    let addr = |port: u16| SocketAddr::from(([203, 0, 113, 1], port));
    let mut observed = Vec::new();
    for port in 0..MAX_OBSERVED_ENDPOINTS as u16 {
        assert!(record_observed_endpoint(
            &mut observed,
            addr(port),
            t0 + Duration::from_secs(u64::from(port))
        ));
    }
    // Re-confirming the oldest mapping refreshes it instead of adding a duplicate.
    assert!(!record_observed_endpoint(
        &mut observed,
        addr(0),
        t0 + Duration::from_secs(100)
    ));
    assert!(record_observed_endpoint(
        &mut observed,
        addr(999),
        t0 + Duration::from_secs(101)
    ));
    assert_eq!(observed.len(), MAX_OBSERVED_ENDPOINTS);
    assert!(
        observed.iter().any(|(a, _)| *a == addr(999)),
        "a full set must admit a new mapping"
    );
    assert!(observed.iter().any(|(a, _)| *a == addr(0)));
    assert!(
        !observed.iter().any(|(a, _)| *a == addr(1)),
        "stalest mapping is replaced"
    );
}

#[tokio::test]
async fn set_exit_node_switches_peers_clears_and_rejects_invalid_atomically() {
    let make_peer = |id: u64, name: &str, v4: &str| PeerInfo {
        id,
        name: name.into(),
        node_key: NodeIdentity::generate().node.public,
        disco_key: None,
        addresses: vec![v4.parse().unwrap()],
        allowed_ips: vec![v4.parse().unwrap(), "0.0.0.0/0".parse().unwrap()],
        endpoints: Vec::new(),
        home_derp: Some(1),
        online: true,
        hybrid: false,
    };
    let peer_a = make_peer(1, "exit-a.tailnet.ts.net.", "100.64.0.2/32");
    let peer_b = make_peer(2, "exit-b.tailnet.ts.net.", "100.64.0.3/32");
    let snap = MapSnapshot {
        self_addresses: vec!["100.64.0.1/32".parse().unwrap()],
        peers: vec![peer_a.clone(), peer_b.clone()],
        ..Default::default()
    };

    let (engine, handle, tx) = TailscaleEngine::from_manual_snapshot_for_tests_with_options(
        NodeIdentity::generate(),
        EngineOptions {
            exit_node: Some("exit-a".into()),
            ..Default::default()
        },
        Arc::new(MarkedDirectTransport::new(0x100, None)),
        Some(snap),
    );
    assert_eq!(handle.exit_node().as_deref(), Some("exit-a"));
    assert_eq!(
        handle.wg_router().peer_for_dst("1.1.1.1".parse().unwrap()),
        Some(peer_a.node_key)
    );

    // Switching to peer_b must re-admit 0.0.0.0/0 on peer_b from the unfiltered snapshot.
    handle.set_exit_node(Some("exit-b".into())).unwrap();
    assert_eq!(handle.exit_node().as_deref(), Some("exit-b"));
    assert!(handle.exit_node_active());
    assert_eq!(
        handle.wg_router().peer_for_dst("1.1.1.1".parse().unwrap()),
        Some(peer_b.node_key)
    );
    assert!(
        handle
            .wg_router()
            .peer_allowed_ips(&peer_a.node_key)
            .unwrap()
            .iter()
            .all(|net| net.prefix_len() > 0)
    );

    // Unknown peer is rejected atomically without disturbing peer_b.
    let err = handle
        .set_exit_node(Some("does-not-exist".into()))
        .unwrap_err();
    assert!(matches!(err, ExitNodeUpdateError::PeerNotAvailable(_)));
    assert_eq!(handle.exit_node().as_deref(), Some("exit-b"));
    assert_eq!(
        handle.wg_router().peer_for_dst("1.1.1.1".parse().unwrap()),
        Some(peer_b.node_key)
    );

    // Clearing exit_node strips all default routes.
    handle.set_exit_node(None).unwrap();
    assert!(handle.exit_node().is_none());
    assert!(handle.exit_node_active());
    assert_eq!(
        handle.wg_router().peer_for_dst("1.1.1.1".parse().unwrap()),
        None
    );

    // IdentityRotated updates the WireGuard local key immediately.
    let next = NodeIdentity::generate();
    let expected_pub = next.node.public;
    tx.send(ControlEvent::IdentityRotated(next)).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while handle.wg_router().local_public_bytes() != expected_pub {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("WgRouter local key must update after IdentityRotated");
    engine.shutdown().await;

    // advertise_exit_node rejects selecting an exit_node at runtime.
    let (adv_engine, adv_handle, _) = TailscaleEngine::from_manual_snapshot_for_tests_with_options(
        NodeIdentity::generate(),
        EngineOptions {
            advertise_exit_node: true,
            ..Default::default()
        },
        Arc::new(MarkedDirectTransport::new(0x100, None)),
        None,
    );
    let conflict = adv_handle.set_exit_node(Some("exit-a".into())).unwrap_err();
    assert!(matches!(conflict, ExitNodeUpdateError::Conflict(_)));
    adv_engine.shutdown().await;
}

#[tokio::test]
async fn control_disconnect_keeps_data_plane_ready_until_rejection() {
    let transport = Arc::new(MarkedDirectTransport::new(0x100, None));
    let (_engine, handle, tx) =
        TailscaleEngine::from_manual_snapshot_for_tests(NodeIdentity::generate(), transport, None);
    tx.send(ControlEvent::Map(MapSnapshot {
        packet_filter: allow_all_filter(),
        self_addresses: vec!["100.64.0.1/32".parse().unwrap()],
        ..Default::default()
    }))
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(handle.is_ready());

    tx.send(ControlEvent::Auth(AuthEvent::Disconnected("reset".into())))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        handle.is_ready(),
        "a control reconnect must not stop the tailnet"
    );

    tx.send(ControlEvent::Auth(AuthEvent::Rejected("denied".into())))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(!handle.is_ready());
}

fn admission_pair() -> (WgRouter, WgRouter, Bytes) {
    let id_a = NodeIdentity::generate();
    let id_b = NodeIdentity::generate();
    let wg_a = WgRouter::new(id_a.node.private, 1280);
    let wg_b = WgRouter::new(id_b.node.private, 1280);
    let peer = |id: u64, key: [u8; 32], ip: &str| PeerInfo {
        id,
        node_key: key,
        disco_key: None,
        name: format!("{id}.ts.net."),
        addresses: vec![ip.parse().unwrap()],
        allowed_ips: vec![ip.parse().unwrap()],
        endpoints: Vec::new(),
        home_derp: Some(1),
        online: true,
        hybrid: false,
    };
    wg_a.sync_peers(&[peer(2, id_b.node.public, "100.64.0.2/32")]);
    wg_b.sync_peers(&[peer(1, id_a.node.public, "100.64.0.1/32")]);
    let l3 = crate::netstack::udp::UdpFrameCodec::encode(
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
        1234,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)), 53),
        1280,
        b"x",
    )
    .unwrap();
    let init = wg_a.encapsulate_batch(&[l3]).remove(0).1;
    (wg_a, wg_b, init)
}

#[test]
fn idle_peers_get_no_keepalive_handshake() {
    let (_wg_a, wg_b, _) = admission_pair();
    assert!(wg_b.update_timers().is_empty());
}

#[test]
fn udp_handshake_admission_checks_mac1_and_rate() {
    let (_wg_a, wg_b, init) = admission_pair();
    assert_eq!(init[0], 1);
    let src: SocketAddr = "198.51.100.7:41641".parse().unwrap();
    assert!(matches!(wg_b.admit_udp(src, &init), UdpAdmission::Accept));

    // mac1 occupies bytes 116..132 of a handshake initiation.
    let mut forged = init.to_vec();
    forged[116] ^= 1;
    assert!(matches!(wg_b.admit_udp(src, &forged), UdpAdmission::Drop));

    let flooded = (0..200).any(|_| matches!(wg_b.admit_udp(src, &init), UdpAdmission::Reply(_)));
    assert!(flooded, "a flooding source must get a cookie reply");
}
