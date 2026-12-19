//! Fixed, allocation-free UDP and NFQUEUE pipeline metrics.

use super::StatsManager;
use std::sync::atomic::{AtomicU64, Ordering};

/// Fixed number of log2 latency buckets for UDP metrics. Bucket `n` covers
/// values from `2^n` through `2^(n+1)-1` nanoseconds (except bucket 0,
/// which also includes zero); the final bucket saturates at `u64::MAX`.
pub const UDP_LOG2_BUCKETS: usize = 64;

#[derive(Debug)]
struct Log2Histogram {
    count: AtomicU64,
    sum_nanos: AtomicU64,
    buckets: [AtomicU64; UDP_LOG2_BUCKETS],
}

impl Default for Log2Histogram {
    fn default() -> Self {
        Self {
            count: AtomicU64::new(0),
            sum_nanos: AtomicU64::new(0),
            buckets: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }
}

impl Log2Histogram {
    fn record(&self, elapsed: std::time::Duration) {
        let nanos = elapsed.as_nanos().min(u64::MAX as u128) as u64;
        let bucket = nanos.max(1).ilog2() as usize;
        self.count.fetch_add(1, Ordering::Relaxed);
        self.sum_nanos.fetch_add(nanos, Ordering::Relaxed);
        self.buckets[bucket].fetch_add(1, Ordering::Relaxed);
    }

    fn snapshot(&self) -> UdpLatencyHistogramSnapshot {
        UdpLatencyHistogramSnapshot {
            count: self.count.load(Ordering::Relaxed),
            sum_nanos: self.sum_nanos.load(Ordering::Relaxed),
            buckets: std::array::from_fn(|index| self.buckets[index].load(Ordering::Relaxed)),
        }
    }
}

/// Immutable copy of one fixed-size UDP latency histogram.
#[derive(Debug, Clone)]
pub struct UdpLatencyHistogramSnapshot {
    pub count: u64,
    pub sum_nanos: u64,
    pub buckets: [u64; UDP_LOG2_BUCKETS],
}

impl UdpLatencyHistogramSnapshot {
    /// Inclusive upper bound, in nanoseconds, of a log2 bucket.
    pub const fn bucket_upper_bound_ns(bucket: usize) -> u64 {
        if bucket >= UDP_LOG2_BUCKETS - 1 {
            u64::MAX
        } else {
            (1u64 << (bucket + 1)) - 1
        }
    }

    /// Return the inclusive bucket upper bound containing the requested
    /// quantile. This remains bounded and needs no labels or dynamic storage.
    pub fn quantile_upper_bound_ns(&self, quantile: f64) -> Option<u64> {
        if self.count == 0 || !(0.0..=1.0).contains(&quantile) {
            return None;
        }
        let target = ((self.count as f64 * quantile).ceil() as u64).max(1);
        let mut seen: u64 = 0;
        for (index, count) in self.buckets.iter().enumerate() {
            seen = seen.saturating_add(*count);
            if seen >= target {
                return Some(Self::bucket_upper_bound_ns(index));
            }
        }
        Some(Self::bucket_upper_bound_ns(UDP_LOG2_BUCKETS - 1))
    }
}

#[derive(Debug, Default)]
struct UdpNfqueueStats {
    received: AtomicU64,
    active_flows: AtomicU64,
    kernel_queue_depth: AtomicU64,
    kernel_stats_available: AtomicU64,
    kernel_stats_read_errors: AtomicU64,
    kernel_dropped: AtomicU64,
    kernel_user_dropped: AtomicU64,
    held_packets: AtomicU64,
    held_peak: AtomicU64,
    socket_receive_buffer_bytes: AtomicU64,
    actor_queue_full: AtomicU64,
    correlator_full: AtomicU64,
    actor_queue_depth: AtomicU64,
    actor_queued_bytes: AtomicU64,
    actor_oldest_age_nanos: AtomicU64,
    direct_accepted: AtomicU64,
    proxy_copied: AtomicU64,
    proxy_dropped: AtomicU64,
    block: AtomicU64,
    cancel: AtomicU64,
    drop: AtomicU64,
    token_mismatch: AtomicU64,
    token_exhaustion: AtomicU64,
    token_rollovers: AtomicU64,
    verdict_errors: AtomicU64,
    receipt_to_verdict_latency: Log2Histogram,
}

impl UdpNfqueueStats {
    fn record_verdict(&self, counter: &AtomicU64, elapsed: std::time::Duration) {
        counter.fetch_add(1, Ordering::Relaxed);
        self.receipt_to_verdict_latency.record(elapsed);
    }

    fn snapshot(&self) -> UdpNfqueueStatsSnapshot {
        UdpNfqueueStatsSnapshot {
            received: self.received.load(Ordering::Relaxed),
            active_flows: self.active_flows.load(Ordering::Relaxed),
            kernel_queue_depth: self.kernel_queue_depth.load(Ordering::Relaxed),
            kernel_stats_available: self.kernel_stats_available.load(Ordering::Relaxed) != 0,
            kernel_stats_read_errors: self.kernel_stats_read_errors.load(Ordering::Relaxed),
            kernel_dropped: self.kernel_dropped.load(Ordering::Relaxed),
            kernel_user_dropped: self.kernel_user_dropped.load(Ordering::Relaxed),
            held_packets: self.held_packets.load(Ordering::Relaxed),
            held_peak: self.held_peak.load(Ordering::Relaxed),
            socket_receive_buffer_bytes: self.socket_receive_buffer_bytes.load(Ordering::Relaxed),
            actor_queue_full: self.actor_queue_full.load(Ordering::Relaxed),
            correlator_full: self.correlator_full.load(Ordering::Relaxed),
            actor_queue_depth: self.actor_queue_depth.load(Ordering::Relaxed),
            actor_queued_bytes: self.actor_queued_bytes.load(Ordering::Relaxed),
            actor_oldest_age_nanos: self.actor_oldest_age_nanos.load(Ordering::Relaxed),
            direct_accepted: self.direct_accepted.load(Ordering::Relaxed),
            proxy_copied: self.proxy_copied.load(Ordering::Relaxed),
            proxy_dropped: self.proxy_dropped.load(Ordering::Relaxed),
            block: self.block.load(Ordering::Relaxed),
            cancel: self.cancel.load(Ordering::Relaxed),
            drop: self.drop.load(Ordering::Relaxed),
            token_mismatch: self.token_mismatch.load(Ordering::Relaxed),
            token_exhaustion: self.token_exhaustion.load(Ordering::Relaxed),
            token_rollovers: self.token_rollovers.load(Ordering::Relaxed),
            verdict_errors: self.verdict_errors.load(Ordering::Relaxed),
            receipt_to_verdict_latency: self.receipt_to_verdict_latency.snapshot(),
        }
    }
}

/// Immutable snapshot of the fixed NFQUEUE UDP metrics schema.
#[derive(Debug, Clone)]
pub struct UdpNfqueueStatsSnapshot {
    pub received: u64,
    pub active_flows: u64,
    pub kernel_queue_depth: u64,
    pub kernel_stats_available: bool,
    pub kernel_stats_read_errors: u64,
    pub kernel_dropped: u64,
    pub kernel_user_dropped: u64,
    pub held_packets: u64,
    pub held_peak: u64,
    pub socket_receive_buffer_bytes: u64,
    pub actor_queue_full: u64,
    pub correlator_full: u64,
    pub actor_queue_depth: u64,
    pub actor_queued_bytes: u64,
    pub actor_oldest_age_nanos: u64,
    pub direct_accepted: u64,
    pub proxy_copied: u64,
    pub proxy_dropped: u64,
    pub block: u64,
    pub cancel: u64,
    pub drop: u64,
    pub token_mismatch: u64,
    pub token_exhaustion: u64,
    pub token_rollovers: u64,
    pub verdict_errors: u64,
    pub receipt_to_verdict_latency: UdpLatencyHistogramSnapshot,
}

/// Fixed, allocation-free UDP pipeline metrics for the current control-plane
/// path. The schema is intentionally stable while each recorder is wired to
/// its corresponding production event.
#[derive(Debug, Default)]
pub(super) struct UdpStats {
    endpoint_hits: AtomicU64,
    endpoint_misses: AtomicU64,
    route_latency: Log2Histogram,
    dial_latency: Log2Histogram,
    reply_ready_latency: Log2Histogram,
    first_send_latency: Log2Histogram,
    first_reply_latency: Log2Histogram,
    capacity_rejections: AtomicU64,
    slow_permit_accepted: AtomicU64,
    slow_permit_rejected: AtomicU64,
    slow_permit_closed: AtomicU64,
    queue_accepted: AtomicU64,
    /// Drop-newest because this flow's packet-slot bound was exhausted.
    flow_queue_full: AtomicU64,
    /// Drop-newest because the global retained-payload-byte bound was exhausted.
    global_payload_full: AtomicU64,
    /// Aggregate retained-queue drops retained for the stable API schema.
    queue_full: AtomicU64,
    queue_closed: AtomicU64,
    first_send_failures: AtomicU64,
    stagger_attempts: AtomicU64,
    stagger_winners: AtomicU64,
    stagger_cancellations: AtomicU64,
    warm_attempts: AtomicU64,
    warm_successes: AtomicU64,
    warm_failures: AtomicU64,
    nfqueue: UdpNfqueueStats,
}

/// Immutable snapshot of the fixed UDP metrics schema exposed by `/stats`.
#[derive(Debug, Clone)]
pub struct UdpStatsSnapshot {
    pub endpoint_hits: u64,
    pub endpoint_misses: u64,
    pub route_latency: UdpLatencyHistogramSnapshot,
    pub dial_latency: UdpLatencyHistogramSnapshot,
    pub reply_ready_latency: UdpLatencyHistogramSnapshot,
    pub first_send_latency: UdpLatencyHistogramSnapshot,
    pub first_reply_latency: UdpLatencyHistogramSnapshot,
    pub capacity_rejections: u64,
    pub slow_permit_accepted: u64,
    pub slow_permit_rejected: u64,
    pub slow_permit_closed: u64,
    pub queue_accepted: u64,
    pub flow_queue_full: u64,
    pub global_payload_full: u64,
    pub queue_full: u64,
    pub queue_closed: u64,
    pub first_send_failures: u64,
    pub stagger_attempts: u64,
    pub stagger_winners: u64,
    pub stagger_cancellations: u64,
    pub warm_attempts: u64,
    pub warm_successes: u64,
    pub warm_failures: u64,
    pub nfqueue: UdpNfqueueStatsSnapshot,
}

impl UdpStats {
    fn snapshot(&self) -> UdpStatsSnapshot {
        UdpStatsSnapshot {
            endpoint_hits: self.endpoint_hits.load(Ordering::Relaxed),
            endpoint_misses: self.endpoint_misses.load(Ordering::Relaxed),
            route_latency: self.route_latency.snapshot(),
            dial_latency: self.dial_latency.snapshot(),
            reply_ready_latency: self.reply_ready_latency.snapshot(),
            first_send_latency: self.first_send_latency.snapshot(),
            first_reply_latency: self.first_reply_latency.snapshot(),
            capacity_rejections: self.capacity_rejections.load(Ordering::Relaxed),
            slow_permit_accepted: self.slow_permit_accepted.load(Ordering::Relaxed),
            slow_permit_rejected: self.slow_permit_rejected.load(Ordering::Relaxed),
            slow_permit_closed: self.slow_permit_closed.load(Ordering::Relaxed),
            queue_accepted: self.queue_accepted.load(Ordering::Relaxed),
            flow_queue_full: self.flow_queue_full.load(Ordering::Relaxed),
            global_payload_full: self.global_payload_full.load(Ordering::Relaxed),
            queue_closed: self.queue_closed.load(Ordering::Relaxed),
            queue_full: self.queue_full.load(Ordering::Relaxed),
            first_send_failures: self.first_send_failures.load(Ordering::Relaxed),
            stagger_attempts: self.stagger_attempts.load(Ordering::Relaxed),
            stagger_winners: self.stagger_winners.load(Ordering::Relaxed),
            stagger_cancellations: self.stagger_cancellations.load(Ordering::Relaxed),
            warm_attempts: self.warm_attempts.load(Ordering::Relaxed),
            warm_successes: self.warm_successes.load(Ordering::Relaxed),
            warm_failures: self.warm_failures.load(Ordering::Relaxed),
            nfqueue: self.nfqueue.snapshot(),
        }
    }
}

impl StatsManager {
    /// Record a real established-endpoint fast-path hit. This is deliberately
    /// separate from the slow-path endpoint lookup so one receive event is
    /// never counted twice.
    pub fn record_udp_endpoint_hit(&self) {
        self.udp.endpoint_hits.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a real cold-flow endpoint lookup miss.
    pub fn record_udp_endpoint_miss(&self) {
        self.udp.endpoint_misses.fetch_add(1, Ordering::Relaxed);
    }

    /// Record cold route selection latency.
    pub fn record_udp_route_latency(&self, elapsed: std::time::Duration) {
        self.udp.route_latency.record(elapsed);
    }

    /// Record one cold UDP dial attempt latency.
    pub fn record_udp_dial_latency(&self, elapsed: std::time::Duration) {
        self.udp.dial_latency.record(elapsed);
    }

    /// Record a transport-preparation attempt from the fixed cold URLTest
    /// stagger scheduler. The schema is fixed; callers never attach labels.
    pub fn record_udp_stagger_attempt(&self) {
        self.udp.stagger_attempts.fetch_add(1, Ordering::Relaxed);
    }

    /// Record one started generation-owned UDP warm dispatch. These counters
    /// remain fixed, aggregate-only recorder fields: no per-node labels or
    /// outbound health/error state is created for warm-up work.
    pub fn record_udp_warm_attempt(&self) {
        self.udp.warm_attempts.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a warm dispatch that found or established a usable session.
    pub fn record_udp_warm_success(&self) {
        self.udp.warm_successes.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a true warm failure while its generation remains live.
    pub fn record_udp_warm_failure(&self) {
        self.udp.warm_failures.fetch_add(1, Ordering::Relaxed);
    }

    /// Record the first eligible successful staggered preparation.
    pub fn record_udp_stagger_winner(&self) {
        self.udp.stagger_winners.fetch_add(1, Ordering::Relaxed);
    }

    /// Record one started speculative preparation aborted after a winner.
    pub fn record_udp_stagger_cancellation(&self) {
        self.udp
            .stagger_cancellations
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record admission into the active UDP slow path.
    pub fn record_udp_slow_permit_accepted(&self) {
        self.udp
            .slow_permit_accepted
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record rejection of a UDP slow-path admission because the shared
    /// connection semaphore is full.
    pub fn record_udp_slow_permit_rejected(&self) {
        self.udp
            .slow_permit_rejected
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record an exact endpoint-capacity reservation rejection.
    pub fn record_udp_capacity_rejection(&self) {
        self.udp.capacity_rejections.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a bounded endpoint-driver queue admission.
    pub fn record_udp_queue_accepted(&self) {
        self.udp.queue_accepted.fetch_add(1, Ordering::Relaxed);
    }

    /// Record drop-newest because a per-flow queue bound was full.
    pub fn record_udp_flow_queue_full(&self) {
        self.udp.flow_queue_full.fetch_add(1, Ordering::Relaxed);
        self.udp.queue_full.fetch_add(1, Ordering::Relaxed);
    }

    /// Record drop-newest because the global retained-payload-byte bound was full.
    pub fn record_udp_global_payload_full(&self) {
        self.udp.global_payload_full.fetch_add(1, Ordering::Relaxed);
        self.udp.queue_full.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a queue attempt against a closing/closed endpoint driver.
    pub fn record_udp_queue_closed(&self) {
        self.udp.queue_closed.fetch_add(1, Ordering::Relaxed);
    }

    /// Record synchronous anyfrom preparation latency before driver commit.
    pub fn record_udp_reply_ready_latency(&self, elapsed: std::time::Duration) {
        self.udp.reply_ready_latency.record(elapsed);
    }

    /// Record latency for a first-send transport attempt.
    pub fn record_udp_first_send_latency(&self, elapsed: std::time::Duration) {
        self.udp.first_send_latency.record(elapsed);
    }

    /// Record a first-send failure; the packet is never replayed.
    pub fn record_udp_first_send_failure(&self) {
        self.udp.first_send_failures.fetch_add(1, Ordering::Relaxed);
    }

    /// Record the first reply successfully reinjected to the client.
    pub fn record_udp_first_reply_latency(&self, elapsed: std::time::Duration) {
        self.udp.first_reply_latency.record(elapsed);
    }

    /// Record rejection of a UDP slow-path admission while draining.
    pub fn record_udp_slow_permit_closed(&self) {
        self.udp.slow_permit_closed.fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(feature = "ebpf")]
    pub fn update_udp_nfqueue_local_stats(&self, stats: honk_nfqueue::QueueLocalStats) {
        self.udp
            .nfqueue
            .held_packets
            .store(stats.held_packets as u64, Ordering::Relaxed);
        self.udp
            .nfqueue
            .held_peak
            .store(stats.held_peak as u64, Ordering::Relaxed);
        self.udp
            .nfqueue
            .socket_receive_buffer_bytes
            .store(stats.socket_receive_buffer_bytes as u64, Ordering::Relaxed);
    }

    #[cfg(feature = "ebpf")]
    pub fn update_udp_nfqueue_service_stats(&self, stats: honk_nfqueue::QueueStats) {
        self.udp
            .nfqueue
            .kernel_stats_available
            .store(1, Ordering::Relaxed);
        self.udp
            .nfqueue
            .kernel_queue_depth
            .store(stats.kernel_queue_depth, Ordering::Relaxed);
        self.udp
            .nfqueue
            .kernel_dropped
            .store(stats.kernel_dropped, Ordering::Relaxed);
        self.udp
            .nfqueue
            .kernel_user_dropped
            .store(stats.kernel_user_dropped, Ordering::Relaxed);
        self.update_udp_nfqueue_local_stats(honk_nfqueue::QueueLocalStats {
            held_packets: stats.held_packets,
            held_peak: stats.held_peak,
            socket_receive_buffer_bytes: stats.socket_receive_buffer_bytes,
        });
    }

    #[cfg(feature = "ebpf")]
    pub fn record_udp_nfqueue_service_stats_error(&self) {
        self.udp
            .nfqueue
            .kernel_stats_available
            .store(0, Ordering::Relaxed);
        self.udp
            .nfqueue
            .kernel_stats_read_errors
            .fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(feature = "ebpf")]
    pub fn update_udp_nfqueue_actor_queue(
        &self,
        depth: usize,
        queued_bytes: usize,
        oldest_age: std::time::Duration,
    ) {
        self.udp
            .nfqueue
            .actor_queue_depth
            .store(depth as u64, Ordering::Relaxed);
        self.udp
            .nfqueue
            .actor_queued_bytes
            .store(queued_bytes as u64, Ordering::Relaxed);
        self.udp.nfqueue.actor_oldest_age_nanos.store(
            oldest_age.as_nanos().min(u64::MAX as u128) as u64,
            Ordering::Relaxed,
        );
    }

    #[cfg(feature = "ebpf")]
    pub fn record_udp_nfqueue_actor_queue_full(&self) {
        self.udp
            .nfqueue
            .actor_queue_full
            .fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(feature = "ebpf")]
    pub fn record_udp_nfqueue_correlator_full(&self) {
        self.udp
            .nfqueue
            .correlator_full
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record one packet delivered by the NFQUEUE listener.
    pub fn record_udp_nfqueue_received(&self) {
        self.udp.nfqueue.received.fetch_add(1, Ordering::Relaxed);
    }

    /// Add one flow owned by the pending-verdict correlator.
    pub fn increment_udp_nfqueue_active_flows(&self) {
        self.udp
            .nfqueue
            .active_flows
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Remove one flow from the pending-verdict correlator.
    pub fn decrement_udp_nfqueue_active_flows(&self) {
        let _ = self.udp.nfqueue.active_flows.try_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |active| Some(active.saturating_sub(1)),
        );
    }

    /// Record a successful direct accept and its receipt-to-verdict latency.
    pub fn record_udp_nfqueue_direct_accepted(&self, elapsed: std::time::Duration) {
        self.udp
            .nfqueue
            .record_verdict(&self.udp.nfqueue.direct_accepted, elapsed);
    }

    /// Record one NFQUEUE payload transferred to the canonical UDP pool.
    pub fn record_udp_nfqueue_proxy_copied(&self) {
        self.udp
            .nfqueue
            .proxy_copied
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record a successful original-skb drop and its receipt-to-verdict latency.
    pub fn record_udp_nfqueue_proxy_dropped(&self, elapsed: std::time::Duration) {
        self.udp
            .nfqueue
            .record_verdict(&self.udp.nfqueue.proxy_dropped, elapsed);
    }

    /// Record a successful policy-block drop verdict.
    pub fn record_udp_nfqueue_block(&self, elapsed: std::time::Duration) {
        self.udp
            .nfqueue
            .record_verdict(&self.udp.nfqueue.block, elapsed);
    }

    /// Record a successful cancellation drop verdict.
    pub fn record_udp_nfqueue_cancel(&self, elapsed: std::time::Duration) {
        self.udp
            .nfqueue
            .record_verdict(&self.udp.nfqueue.cancel, elapsed);
    }

    pub fn record_udp_nfqueue_token_rollover(&self) {
        self.udp
            .nfqueue
            .token_rollovers
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record another successful fail-closed drop verdict.
    pub fn record_udp_nfqueue_drop(&self, elapsed: std::time::Duration) {
        self.udp
            .nfqueue
            .record_verdict(&self.udp.nfqueue.drop, elapsed);
    }

    pub fn record_udp_nfqueue_token_mismatch(&self) {
        self.udp
            .nfqueue
            .token_mismatch
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_udp_nfqueue_token_exhaustion(&self) {
        self.udp
            .nfqueue
            .token_exhaustion
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_udp_nfqueue_verdict_error(&self) {
        self.udp
            .nfqueue
            .verdict_errors
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Get the complete fixed UDP metrics schema.
    pub fn udp_snapshot(&self) -> UdpStatsSnapshot {
        self.udp.snapshot()
    }
}
