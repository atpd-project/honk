use super::*;

#[test]
fn test_outbound_tracker() {
    let tracker = OutboundTracker::new();

    tracker.increment_connections();
    tracker.increment_connections();
    assert_eq!(tracker.total_connections.load(Ordering::Relaxed), 2);
    assert_eq!(tracker.active_connections.load(Ordering::Relaxed), 2);

    tracker.decrement_connections();
    assert_eq!(tracker.active_connections.load(Ordering::Relaxed), 1);

    tracker.add_bytes(100, 200);
    assert_eq!(tracker.tx_bytes.load_total(), 100);
    assert_eq!(tracker.rx_bytes.load_total(), 200);
    tracker.add_bytes(0, 50);
    tracker.add_bytes(25, 0);
    assert_eq!(tracker.tx_bytes.load_total(), 125);
    assert_eq!(tracker.rx_bytes.load_total(), 250);

    let snap = tracker.snapshot();
    assert_eq!(snap.total_conns, 2);
    assert_eq!(snap.active_conns, 1);

    let shared = Arc::new(ShardedCounter::default());
    let workers: Vec<_> = (0..4)
        .map(|_| {
            let counter = Arc::clone(&shared);
            std::thread::spawn(move || counter.add(11))
        })
        .collect();
    for w in workers {
        w.join().unwrap();
    }
    assert_eq!(shared.load_total(), 44);
}

#[test]
fn test_stats_manager() {
    let mgr = Arc::new(StatsManager::new());

    let _first = mgr.track_connection("proxy1", crate::stats::OutboundKind::Node);
    let _second = mgr.track_connection("proxy1", crate::stats::OutboundKind::Node);
    let _third = mgr.track_connection("proxy2", crate::stats::OutboundKind::Node);
    mgr.record_bytes("proxy1", crate::stats::OutboundKind::Node, 1000, 2000);
    mgr.record_error("proxy2", crate::stats::OutboundKind::Node);

    let snap = mgr.snapshot();
    assert_eq!(snap.len(), 2);
    assert_eq!(snap.get("proxy1").unwrap().total_conns, 2);
    assert_eq!(snap.get("proxy2").unwrap().total_conns, 1);
    assert_eq!(snap.get("proxy2").unwrap().errors, 1);
}

#[test]
fn warmed_stats_methods_reuse_one_tracker() {
    let manager = Arc::new(StatsManager::new());
    let first = manager.track_connection("proxy", crate::stats::OutboundKind::Node);
    let guard = manager.track_connection("proxy", crate::stats::OutboundKind::Node);
    manager.record_bytes("proxy", crate::stats::OutboundKind::Node, 100, 200);
    manager.record_error("proxy", crate::stats::OutboundKind::Node);

    let snapshot = manager.snapshot();
    let tracker = snapshot.get("proxy").unwrap();
    assert_eq!(tracker.total_conns, 2);
    assert_eq!(tracker.active_conns, 2);
    assert_eq!(tracker.tx_bytes, 100);
    assert_eq!(tracker.rx_bytes, 200);
    assert_eq!(tracker.errors, 1);

    drop(guard);
    drop(first);
    assert_eq!(manager.snapshot()["proxy"].active_conns, 0);
}

#[test]
fn active_connection_guard_decrements_active_exactly_once() {
    let manager = Arc::new(StatsManager::new());
    let guard = manager.track_connection("udp-test", crate::stats::OutboundKind::Node);

    let snapshot = manager.snapshot();
    let tracker = snapshot.get("udp-test").unwrap();
    assert_eq!(tracker.total_conns, 1);
    assert_eq!(tracker.active_conns, 1);
    assert_eq!(tracker.errors, 0);

    drop(guard);
    let snapshot = manager.snapshot();
    let tracker = snapshot.get("udp-test").unwrap();
    assert_eq!(tracker.total_conns, 1);
    assert_eq!(tracker.active_conns, 0);
    assert_eq!(tracker.errors, 0);
}

#[test]
fn tcp_admission_stats_track_active_flows_and_capacity_waits() {
    let manager = Arc::new(StatsManager::with_tcp_flow_limit(3));
    manager.record_tcp_capacity_rejection();
    let guard = manager.track_tcp_flow();

    assert_eq!(
        manager.tcp_snapshot(),
        TcpStatsSnapshot {
            limit: 3,
            active_flows: 1,
            capacity_rejections: 1,
        }
    );

    drop(guard);
    assert_eq!(manager.tcp_snapshot().active_flows, 0);
}

#[test]
fn udp_latency_histogram_uses_fixed_log2_bounds_and_quantiles() {
    let manager = StatsManager::new();
    manager.record_udp_route_latency(std::time::Duration::from_nanos(1));
    manager.record_udp_route_latency(std::time::Duration::from_nanos(3));
    manager.record_udp_route_latency(std::time::Duration::from_nanos(4));

    let route = manager.udp_snapshot().route_latency;
    assert_eq!(route.count, 3);
    assert_eq!(route.sum_nanos, 8);
    assert_eq!(route.buckets[0], 1);
    assert_eq!(route.buckets[1], 1);
    assert_eq!(route.buckets[2], 1);
    assert_eq!(UdpLatencyHistogramSnapshot::bucket_upper_bound_ns(0), 1);
    assert_eq!(UdpLatencyHistogramSnapshot::bucket_upper_bound_ns(1), 3);
    assert_eq!(route.quantile_upper_bound_ns(0.5), Some(3));
}

#[test]
fn udp_nfqueue_counters_and_verdict_latency_are_fixed_and_aggregate() {
    let manager = StatsManager::new();
    manager.record_udp_nfqueue_received();
    manager.increment_udp_nfqueue_active_flows();
    manager.increment_udp_nfqueue_active_flows();
    manager.decrement_udp_nfqueue_active_flows();
    manager.record_udp_nfqueue_direct_accepted(std::time::Duration::from_nanos(1));
    manager.record_udp_nfqueue_proxy_copied();
    manager.record_udp_nfqueue_proxy_dropped(std::time::Duration::from_nanos(2));
    manager.record_udp_nfqueue_block(std::time::Duration::from_nanos(4));
    manager.record_udp_nfqueue_cancel(std::time::Duration::from_nanos(8));
    manager.record_udp_nfqueue_drop(std::time::Duration::from_nanos(16));
    manager.record_udp_nfqueue_token_mismatch();
    manager.record_udp_nfqueue_token_exhaustion();
    manager.record_udp_nfqueue_token_rollover();
    manager.record_udp_nfqueue_verdict_error();

    let nfqueue = manager.udp_snapshot().nfqueue;
    assert_eq!(nfqueue.received, 1);
    assert_eq!(nfqueue.active_flows, 1);
    assert_eq!(nfqueue.direct_accepted, 1);
    assert_eq!(nfqueue.proxy_copied, 1);
    assert_eq!(nfqueue.proxy_dropped, 1);
    assert_eq!(nfqueue.block, 1);
    assert_eq!(nfqueue.cancel, 1);
    assert_eq!(nfqueue.drop, 1);
    assert_eq!(nfqueue.token_mismatch, 1);
    assert_eq!(nfqueue.token_exhaustion, 1);
    assert_eq!(nfqueue.token_rollovers, 1);
    assert_eq!(nfqueue.kernel_queue_depth, 0);
    assert_eq!(nfqueue.kernel_dropped, 0);
    assert_eq!(nfqueue.kernel_user_dropped, 0);
    assert_eq!(nfqueue.held_packets, 0);
    assert_eq!(nfqueue.held_peak, 0);
    assert_eq!(nfqueue.socket_receive_buffer_bytes, 0);
    assert_eq!(nfqueue.actor_queue_full, 0);
    assert_eq!(nfqueue.correlator_full, 0);
    assert_eq!(nfqueue.verdict_errors, 1);
    assert_eq!(nfqueue.receipt_to_verdict_latency.count, 5);
    assert_eq!(nfqueue.receipt_to_verdict_latency.sum_nanos, 31);
}

#[test]
fn config_reserved_mark_mask_matches_the_datapath() {
    assert_eq!(
        honk_config::routing::DATAPATH_RESERVED_MARK_MASK,
        honk_ebpf_common::SKB_MARK_RESERVED_MASK
    );
}

#[test]
fn warm_snapshot_routes_vless_sessions() {
    let mut snapshot = WarmSnapshot::default();
    snapshot.add_protocol_counts(
        honk_config::types::NodeProtocol::VLess,
        honk_outbound::runtime::WarmCounts {
            sessions: 2,
            clients: Some(0),
        },
    );
    assert_eq!(snapshot.vless_sessions, 2);
}

#[tokio::test]
async fn warm_snapshot_attributes_reasons_and_prunes_cold_nodes() {
    let stats = StatsManager::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut node = honk_config::node::Node {
        name: "ss".into(),
        address: addr.to_string(),
        port: addr.port(),
        outbound: honk_config::node::OutboundConfig::Shadowsocks(Default::default()),
        ..Default::default()
    };
    node.id = node.derive_id();
    let generation =
        honk_outbound::runtime::OutboundRuntimeRegistry::build(std::slice::from_ref(&node))
            .unwrap();
    let pool = crate::pool::ConnectionPool::new();

    let cold = stats.warm_snapshot(&generation, &pool);
    assert_eq!(cold, WarmSnapshot::default());

    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let _accepted = listener.accept().await.unwrap();
    pool.deposit_tcp(&addr.to_string(), stream).await;

    let unmarked = stats.warm_snapshot(&generation, &pool);
    assert_eq!(unmarked.traffic_nodes, 1);
    assert_eq!(unmarked.preconnect_nodes, 0);

    stats.mark_warm(node.id, WarmReason::Preconnect);
    let marked = stats.warm_snapshot(&generation, &pool);
    assert_eq!(marked.preconnect_nodes, 1);
    assert_eq!(marked.traffic_nodes, 0);

    // Once the resource is gone, its marks go with it: re-warming
    // without a mark counts as traffic again.
    let pool = crate::pool::ConnectionPool::new();
    assert_eq!(
        stats.warm_snapshot(&generation, &pool),
        WarmSnapshot::default()
    );
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    pool.deposit_tcp(&addr.to_string(), stream).await;
    let rewarmed = stats.warm_snapshot(&generation, &pool);
    assert_eq!(rewarmed.traffic_nodes, 1);
    assert_eq!(rewarmed.preconnect_nodes, 0);
}

#[tokio::test]
async fn warm_snapshot_keeps_marks_while_quic_client_count_is_unknown() {
    use honk_outbound::runtime::{ProtocolRuntime, QuicRuntimeClient};

    struct ParkedClient;
    #[async_trait::async_trait]
    impl QuicRuntimeClient for ParkedClient {
        fn into_erased(self: Arc<Self>) -> Arc<dyn std::any::Any + Send + Sync> {
            self
        }
        async fn force_close(&self) {}
        async fn release_warm(&self) {}
    }

    let stats = StatsManager::new();
    let mut node = honk_config::node::Node {
        name: "tuic".into(),
        address: "127.0.0.1:443".into(),
        port: 443,
        outbound: honk_config::node::OutboundConfig::Tuic(honk_config::node::TuicConfig {
            uuid: Some("00000000-0000-4000-8000-000000000001".into()),
            ..Default::default()
        }),
        ..Default::default()
    };
    node.id = node.derive_id();
    let generation =
        honk_outbound::runtime::OutboundRuntimeRegistry::build(std::slice::from_ref(&node))
            .unwrap();
    let runtime = generation.get(&node.id).unwrap();
    let pool = crate::pool::ConnectionPool::new();

    // Cold node: the mark is pruned with the missing resource.
    stats.mark_warm(node.id, WarmReason::Udp);
    assert_eq!(
        stats.warm_snapshot(&generation, &pool),
        WarmSnapshot::default()
    );

    // Hold the client map with an in-flight build: the count is
    // unknown, which must read as warm — the mark and its attribution
    // survive the contended snapshot.
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let build = tokio::spawn({
        let runtime = Arc::clone(&runtime);
        async move {
            let ProtocolRuntime::Quic(quic) = &runtime.runtime else {
                panic!("tuic runtime expected")
            };
            quic.client::<ParkedClient, _, _>(|| async move {
                let _ = entered_tx.send(());
                let _ = release_rx.await;
                Ok(Arc::new(ParkedClient))
            })
            .await
        }
    });
    entered_rx.await.unwrap();
    stats.mark_warm(node.id, WarmReason::Udp);
    let contended = stats.warm_snapshot(&generation, &pool);
    assert_eq!(contended.udp_nodes, 1);
    assert_eq!(contended.traffic_nodes, 0);
    assert_eq!(
        contended.tuic_clients, 0,
        "an unknown count adds nothing to the gauge"
    );

    drop(release_tx);
    build.await.unwrap().unwrap();
    let settled = stats.warm_snapshot(&generation, &pool);
    assert_eq!(settled.udp_nodes, 1);
    assert_eq!(settled.tuic_clients, 1);
    generation.shutdown().await;
}

#[cfg(feature = "ebpf")]
#[test]
fn nfqueue_kernel_stats_failures_are_visible() {
    let stats = StatsManager::new();
    stats.update_udp_nfqueue_service_stats(honk_nfqueue::QueueStats {
        kernel_queue_depth: 7,
        kernel_dropped: 2,
        kernel_user_dropped: 3,
        held_packets: 4,
        held_peak: 5,
        socket_receive_buffer_bytes: 6,
    });
    let available = stats.udp_snapshot().nfqueue;
    assert!(available.kernel_stats_available);
    assert_eq!(available.kernel_queue_depth, 7);
    assert_eq!(available.kernel_stats_read_errors, 0);

    stats.update_udp_nfqueue_local_stats(honk_nfqueue::QueueLocalStats {
        held_packets: 1,
        held_peak: 6,
        socket_receive_buffer_bytes: 8192,
    });
    stats.record_udp_nfqueue_service_stats_error();
    let unavailable = stats.udp_snapshot().nfqueue;
    assert!(!unavailable.kernel_stats_available);
    assert_eq!(unavailable.kernel_stats_read_errors, 1);
    assert_eq!(unavailable.kernel_queue_depth, 7);
    assert_eq!(unavailable.held_packets, 1);
    assert_eq!(unavailable.held_peak, 6);
    assert_eq!(unavailable.socket_receive_buffer_bytes, 8192);
}

#[cfg(feature = "native-api")]
#[test]
fn native_traffic_overflow_is_unknown_not_wrapped() {
    let stats = StatsManager::new();
    stats.record_bytes("first", crate::stats::OutboundKind::Node, u64::MAX, 1);
    assert_eq!(stats.traffic_totals(), Some((u64::MAX, 1)));
    stats.record_bytes("second", crate::stats::OutboundKind::Node, 1, 0);
    assert_eq!(stats.traffic_totals(), None);
}

#[cfg(feature = "native-api")]
#[test]
fn native_counters_retain_kind_and_full_width_across_config_changes() {
    let stats = StatsManager::new();
    let old_groups = honk_group::group::GroupManager::new(
        &[honk_config::group::Group {
            name: "shared".into(),
            ..Default::default()
        }],
        &[],
    );
    let old_kind = OutboundKind::routed(&old_groups, "shared");
    assert_eq!(old_kind, OutboundKind::Group);
    let old = stats.outbound_tracker("shared", old_kind);
    let wide = u32::MAX as u64 + 17;
    old.total_connections.store(wide, Ordering::Relaxed);
    old.active_connections.store(wide, Ordering::Relaxed);
    old.errors.store(wide, Ordering::Relaxed);
    old.add_bytes(wide, wide + 1);
    let new_groups = honk_group::group::GroupManager::new(
        &[],
        &[honk_config::node::Node {
            name: "shared".into(),
            ..Default::default()
        }],
    );
    let new_kind = OutboundKind::routed(&new_groups, "shared");
    assert_eq!(new_kind, OutboundKind::Node);
    let guard = stats.track_outbound(stats.outbound_tracker("shared", new_kind));
    stats.record_bytes("shared", new_kind, 3, 5);
    old.add_bytes(7, 11);
    drop(guard);
    let snapshot = stats.native_snapshot();
    assert_eq!(snapshot.len(), 2);
    let group = snapshot
        .iter()
        .find(|row| row.kind == OutboundKind::Group)
        .unwrap();
    assert_eq!(
        (
            group.active_connections,
            group.total_connections,
            group.errors
        ),
        (wide, wide, wide)
    );
    assert_eq!(
        (group.upload_bytes, group.download_bytes),
        (wide + 7, wide + 12)
    );
    let node = snapshot
        .iter()
        .find(|row| row.kind == OutboundKind::Node)
        .unwrap();
    assert_eq!(
        (
            node.active_connections,
            node.total_connections,
            node.upload_bytes,
            node.download_bytes
        ),
        (0, 1, 3, 5)
    );
    assert_eq!(stats.traffic_totals(), Some((wide + 10, wide + 17)));
    let legacy = stats.snapshot();
    assert_eq!(legacy["shared"].total_conns, u32::MAX);
    assert_eq!(legacy["shared"].tx_bytes, wide + 10);
    assert_eq!(
        OutboundKind::routed(&new_groups, "direct"),
        OutboundKind::Builtin
    );
    assert_eq!(
        OutboundKind::routed(&new_groups, "must_rules"),
        OutboundKind::Group
    );
}
