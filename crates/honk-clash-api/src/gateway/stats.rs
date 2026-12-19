use super::{ClashState, score};
use axum::{extract::State, response::Json};
use honk_group::group::SelectionNetwork;
use std::sync::Arc;

fn udp_histogram_json(
    histogram: &honk_core::stats::UdpLatencyHistogramSnapshot,
) -> serde_json::Value {
    // The source histogram is a fixed 64-element atomic array. Snapshot
    // serialization allocates only this response array; it does not create
    // labels or unbounded metric state on the packet path.
    serde_json::json!({
        "count": histogram.count,
        "sumNanos": histogram.sum_nanos,
        "buckets": histogram.buckets.to_vec(),
    })
}

/// Per-outbound counters from the userspace stats manager (the datum the
/// retired debug API exposed at `/debug/stats`). Not part of the clash API
/// standard; handy for headless ops.
pub(super) async fn get_outbound_stats(
    State(s): State<Arc<ClashState>>,
) -> Json<serde_json::Value> {
    let snap = s.stats.snapshot();
    let group_manager = s.group_manager.read().clone();
    let score_cache = group_manager.score_cache_snapshot();
    let score_groups: Vec<_> = group_manager
        .score_reason_snapshot()
        .into_iter()
        .map(|group| {
            let counters = |counters: honk_group::group::ScoreReasonCounters| {
                serde_json::json!({
                    "coldExplore": counters.cold_explore,
                    "periodicExplore": counters.periodic_explore,
                    "reliabilityWinner": counters.reliability_winner,
                    "performanceWinner": counters.performance_winner,
                    "incumbentHeld": counters.incumbent_held,
                    "insufficientEvidenceHeld": counters.insufficient_evidence_held,
                    "directionalTradeoffHeld": counters.directional_tradeoff_held,
                    "incumbentIneligible": counters.incumbent_ineligible,
                    "freshFailureBypass": counters.fresh_failure_bypass,
                    "deadFiltered": counters.dead_filtered,
                    "ordinarySwitch": counters.ordinary_switch,
                    "switchFlap": counters.switch_flap,
                    "failStreakExcluded": counters.fail_streak_excluded,
                    "exploreBackedOff": counters.explore_backed_off,
                    "carrierPressure": counters.carrier_pressure,
                    "carrierRttPressure": counters.carrier_rtt_pressure,
                    "carrierLossPressure": counters.carrier_loss_pressure,
                    "carrierValidation": counters.carrier_validation,
                })
            };
            serde_json::json!({
                "name": group.name,
                "tcp": counters(group.tcp),
                "udp": counters(group.udp),
                "verification": {
                    "tcp": score::counters(group_manager.score_verification_counters(&group.name, SelectionNetwork::Tcp)),
                    "udp": score::counters(group_manager.score_verification_counters(&group.name, SelectionNetwork::Udp)),
                },
                "budget": {
                    "tcp": score::budget(group_manager.score_budget_counters(&group.name, SelectionNetwork::Tcp)),
                    "udp": score::budget(group_manager.score_budget_counters(&group.name, SelectionNetwork::Udp)),
                },
            })
        })
        .collect();
    let per_outbound: Vec<serde_json::Value> = snap
        .iter()
        .map(|(name, v)| {
            serde_json::json!({
                "name": name,
                "totalConns": v.total_conns,
                "activeConns": v.active_conns,
                "upload": v.tx_bytes,
                "download": v.rx_bytes,
                "errors": v.errors,
            })
        })
        .collect();
    let pool = s.connection_pool.ready_metrics();
    let tcp = s.stats.tcp_snapshot();
    let udp = s.stats.udp_snapshot();
    let dns = honk_core::stats::dns::dns_snapshot();
    let warm = s
        .stats
        .warm_snapshot(&s.runtime_registry.read().clone(), &s.connection_pool);
    let quic = honk_outbound::quic::quic_stats_snapshot();
    Json(serde_json::json!({
        "outbounds": per_outbound,
        "dns": {
            "socketAdmission": {
                "refused": dns.socket_admission_refused,
                "timeouts": dns.socket_admission_timeout,
            },
            "proxyAdmission": {
                "timeouts": dns.proxy_admission_timeout,
            },
            "pressure": {
                "retiredUdpPools": dns.pressure_retired_udp_pool,
                "retiredTransports": dns.pressure_retired_transport,
            },
        },
        "score": {
            "groups": score_groups,
            "businessStarts": group_manager.score_state().root_business_starts(),
            "cache": {
                "exactCells": score_cache.exact_cells,
                "aggregateCells": score_cache.aggregate_cells,
                "exactEvictions": score_cache.exact_evictions,
                "aggregateEvictions": score_cache.aggregate_evictions,
                "comparisonCells": score_cache.comparison_cells,
                "comparisonLogicalBytes": score_cache.comparison_logical_bytes,
                "comparisonLogicalCapacity": score_cache.comparison_logical_capacity,
                "comparisonEvictions": score_cache.comparison_evictions,
                "comparisonExpired": score_cache.comparison_expired,
                "comparisonRejected": score_cache.comparison_rejected,
            },
        },
        "pool": {
            "readyHits": pool.hits,
            "readyMisses": pool.misses,
            "entries": pool.entries,
        },
        "quic": {
            "activeConnections": quic.active_connections,
            "srttUs": quic.srtt_us,
            "cwndBytes": quic.cwnd_bytes,
            "flowReceivedBytes": quic.flow_received_bytes,
            "flowSentBytes": quic.flow_sent_bytes,
            "receiveWindowBytes": quic.receive_window_bytes,
            "receiveWindowAvailableBytes": quic.receive_window_available_bytes,
            "streamReceiveWindowBytes": quic.stream_receive_window_bytes,
            "sendWindowBytes": quic.send_window_bytes,
            "sendWindowAvailableBytes": quic.send_window_available_bytes,
            "lossRatePpm": quic.loss_rate_ppm,
            "sentPackets": quic.sent_packets,
            "ackFrames": quic.ack_frames,
            "lostPackets": quic.lost_packets,
            "sentPlpmtudProbes": quic.sent_plpmtud_probes,
            "lostPlpmtudProbes": quic.lost_plpmtud_probes,
            "currentMtu": quic.current_mtu,
            "blackHoles": quic.black_holes,
            "congestionEvents": quic.congestion_events,
            "txBytes": quic.tx_bytes,
            "rxBytes": quic.rx_bytes,
            "txDatagrams": quic.tx_datagrams,
            "rxDatagrams": quic.rx_datagrams,
            "txIos": quic.tx_ios,
            "rxIos": quic.rx_ios,
            "transportTxWouldBlock": quic.transport_tx_would_block,
            "transportTxDrops": quic.transport_tx_drops,
            "transportRxDrops": quic.transport_rx_drops,
            "sessionRxDrops": quic.session_rx_drops,
            "sendTimeouts": quic.send_timeouts,
            "pathStalls": quic.path_stalls,
        },
        "warm": {
            "nodes": {
                "preconnect": warm.preconnect_nodes,
                "health": warm.health_nodes,
                "udp": warm.udp_nodes,
                "selector": warm.selector_nodes,
                "traffic": warm.traffic_nodes,
            },
            "sessions": {
                "anytls": warm.anytls_sessions,
                "vless": warm.vless_sessions,
                "tuic": warm.tuic_clients,
                "hysteria2": warm.hysteria2_clients,
            },
        },
        "tcp": {
            "activeFlows": tcp.active_flows,
            "limit": tcp.limit,
            "capacity": {
                "rejected": tcp.capacity_rejections,
            },
        },
        "udp": {
            "endpoint": {
                "hits": udp.endpoint_hits,
                "misses": udp.endpoint_misses,
            },
            "latency": {
                "route": udp_histogram_json(&udp.route_latency),
                "dial": udp_histogram_json(&udp.dial_latency),
                "replyReady": udp_histogram_json(&udp.reply_ready_latency),
                "firstSend": udp_histogram_json(&udp.first_send_latency),
                "firstReply": udp_histogram_json(&udp.first_reply_latency),
            },
            "capacity": {
                "rejected": udp.capacity_rejections,
            },
            "slowPermit": {
                "accepted": udp.slow_permit_accepted,
                "rejected": udp.slow_permit_rejected,
                "closed": udp.slow_permit_closed,
            },
            "queue": {
                "accepted": udp.queue_accepted,
                "full": udp.queue_full,
                "flowFull": udp.flow_queue_full,
                "globalPayloadFull": udp.global_payload_full,
                "closed": udp.queue_closed,
            },
            "firstSend": {
                "failures": udp.first_send_failures,
            },
            "stagger": {
                "attempts": udp.stagger_attempts,
                "winners": udp.stagger_winners,
                "cancellations": udp.stagger_cancellations,
            },
            "warm": {
                "attempts": udp.warm_attempts,
                "successes": udp.warm_successes,
                "failures": udp.warm_failures,
            },
            "nfqueue": {
                "received": udp.nfqueue.received,
                "activeFlows": udp.nfqueue.active_flows,
                "kernelQueueDepth": udp.nfqueue.kernel_queue_depth,
                "kernelStatsAvailable": udp.nfqueue.kernel_stats_available,
                "kernelStatsReadErrors": udp.nfqueue.kernel_stats_read_errors,
                "kernelDropped": udp.nfqueue.kernel_dropped,
                "kernelUserDropped": udp.nfqueue.kernel_user_dropped,
                "heldPackets": udp.nfqueue.held_packets,
                "heldPeak": udp.nfqueue.held_peak,
                "socketReceiveBufferBytes": udp.nfqueue.socket_receive_buffer_bytes,
                "actorQueueFull": udp.nfqueue.actor_queue_full,
                "correlatorFull": udp.nfqueue.correlator_full,
                "actorQueueDepth": udp.nfqueue.actor_queue_depth,
                "actorQueuedBytes": udp.nfqueue.actor_queued_bytes,
                "actorOldestAgeNanos": udp.nfqueue.actor_oldest_age_nanos,
                "directAccepted": udp.nfqueue.direct_accepted,
                "proxyCopied": udp.nfqueue.proxy_copied,
                "proxyDropped": udp.nfqueue.proxy_dropped,
                "block": udp.nfqueue.block,
                "cancel": udp.nfqueue.cancel,
                "drop": udp.nfqueue.drop,
                "tokenMismatch": udp.nfqueue.token_mismatch,
                "tokenExhaustion": udp.nfqueue.token_exhaustion,
                "tokenRollovers": udp.nfqueue.token_rollovers,
                "verdictErrors": udp.nfqueue.verdict_errors,
                "receiptToVerdict": udp_histogram_json(&udp.nfqueue.receipt_to_verdict_latency),
            },
        },
    }))
}
