//! Statistics tracking for honk-core.

mod outbound;
mod udp;
mod warm;

#[cfg(all(unix, test))]
mod tests;

use dashmap::DashMap;
use honk_ebpf_common::OutboundStats;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

#[cfg(unix)]
pub(crate) use dns::{DnsStatEvent, record_dns_event};
pub use honk_dns::stats as dns;

#[cfg(feature = "native-api")]
pub use outbound::NativeOutboundCounters;
pub use outbound::{ActiveConnectionGuard, OutboundKind, OutboundTracker, ShardedCounter};
use udp::UdpStats;
pub use udp::{
    UDP_LOG2_BUCKETS, UdpLatencyHistogramSnapshot, UdpNfqueueStatsSnapshot, UdpStatsSnapshot,
};
pub use warm::{WarmReason, WarmSnapshot};

#[derive(Debug, Default)]
struct TcpStats {
    limit: AtomicU64,
    active_flows: AtomicU64,
    /// Admission-loop attempts that found all TCP permits occupied.
    capacity_rejections: AtomicU64,
}

#[cfg(any(feature = "clash-api", test))]
/// Fixed TCP admission metrics exposed by `/stats`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TcpStatsSnapshot {
    pub limit: u64,
    pub active_flows: u64,
    pub capacity_rejections: u64,
}

pub(crate) struct TcpFlowGuard {
    stats: Arc<StatsManager>,
}

impl Drop for TcpFlowGuard {
    fn drop(&mut self) {
        let _ = self.stats.tcp.active_flows.try_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |active| Some(active.saturating_sub(1)),
        );
    }
}

/// Statistics manager that tracks per-outbound metrics.
#[derive(Debug)]
pub struct StatsManager {
    trackers: [DashMap<String, OutboundTracker>; 3],
    udp: UdpStats,
    tcp: TcpStats,
    #[cfg(feature = "native-api")]
    counter_since: std::time::SystemTime,
    /// Warm-reason attribution bits per node id, pruned at snapshot time to
    /// nodes that still hold warm resources.
    warm_marks: DashMap<uuid::Uuid, AtomicU8>,
}

impl StatsManager {
    pub fn new() -> Self {
        Self {
            trackers: std::array::from_fn(|_| DashMap::new()),
            udp: UdpStats::default(),
            tcp: TcpStats::default(),
            #[cfg(feature = "native-api")]
            counter_since: std::time::SystemTime::now(),
            warm_marks: DashMap::new(),
        }
    }

    pub(crate) fn with_tcp_flow_limit(limit: usize) -> Self {
        let stats = Self::new();
        stats.set_tcp_flow_limit(limit);
        stats
    }

    pub(crate) fn set_tcp_flow_limit(&self, limit: usize) {
        self.tcp.limit.store(limit as u64, Ordering::Relaxed);
    }

    pub(crate) fn track_tcp_flow(self: &Arc<Self>) -> TcpFlowGuard {
        self.tcp.active_flows.fetch_add(1, Ordering::Relaxed);
        TcpFlowGuard {
            stats: Arc::clone(self),
        }
    }

    pub(crate) fn record_tcp_capacity_rejection(&self) {
        self.tcp.capacity_rejections.fetch_add(1, Ordering::Relaxed);
    }

    /// Track one connection with an exactly-once active counter balance.
    pub fn track_connection(
        self: &Arc<Self>,
        outbound: &str,
        kind: OutboundKind,
    ) -> ActiveConnectionGuard {
        self.track_outbound(self.outbound_tracker(outbound, kind))
    }

    /// Resolve an outbound tracker once for a long-lived data path. Callers
    /// that already retain the returned value avoid allocating an outbound
    /// name and taking a DashMap shard lock for every packet.
    pub fn outbound_tracker(&self, outbound: &str, kind: OutboundKind) -> OutboundTracker {
        let trackers = &self.trackers[kind as usize];
        if let Some(tracker) = trackers.get(outbound) {
            return tracker.clone();
        }
        trackers.entry(outbound.to_owned()).or_default().clone()
    }

    /// Track one connection using an already-resolved tracker.
    pub fn track_outbound(&self, tracker: OutboundTracker) -> ActiveConnectionGuard {
        tracker.increment_connections();
        ActiveConnectionGuard { tracker }
    }

    /// Record bytes transferred through an outbound.
    pub fn record_bytes(&self, outbound: &str, kind: OutboundKind, tx: u64, rx: u64) {
        let trackers = &self.trackers[kind as usize];
        if let Some(tracker) = trackers.get(outbound) {
            tracker.add_bytes(tx, rx);
            return;
        }
        trackers
            .entry(outbound.to_owned())
            .or_default()
            .add_bytes(tx, rx);
    }

    pub fn byte_counters(
        &self,
        outbound: &str,
        kind: OutboundKind,
    ) -> (Arc<ShardedCounter>, Arc<ShardedCounter>) {
        let trackers = &self.trackers[kind as usize];
        if let Some(tracker) = trackers.get(outbound) {
            return (Arc::clone(&tracker.tx_bytes), Arc::clone(&tracker.rx_bytes));
        }
        let tracker = trackers.entry(outbound.to_owned()).or_default();
        (Arc::clone(&tracker.tx_bytes), Arc::clone(&tracker.rx_bytes))
    }

    #[cfg(feature = "native-api")]
    pub fn traffic_totals(&self) -> Option<(u64, u64)> {
        self.trackers
            .iter()
            .flat_map(|trackers| trackers.iter())
            .try_fold((0u64, 0u64), |(tx, rx), tracker| {
                Some((
                    tx.checked_add(tracker.tx_bytes.checked_sum()?)?,
                    rx.checked_add(tracker.rx_bytes.checked_sum()?)?,
                ))
            })
    }

    #[cfg(feature = "native-api")]
    pub fn counter_since(&self) -> std::time::SystemTime {
        self.counter_since
    }

    /// Record an error on an outbound.
    pub fn record_error(&self, outbound: &str, kind: OutboundKind) {
        let trackers = &self.trackers[kind as usize];
        if let Some(tracker) = trackers.get(outbound) {
            tracker.increment_errors();
            return;
        }
        trackers
            .entry(outbound.to_owned())
            .or_default()
            .increment_errors();
    }

    /// Get a snapshot of all per-outbound statistics.
    pub fn snapshot(&self) -> std::collections::HashMap<String, OutboundStats> {
        let mut snapshot = std::collections::HashMap::<String, OutboundStats>::new();
        for entry in self.trackers.iter().flat_map(|trackers| trackers.iter()) {
            let value = entry.value().snapshot();
            let merged = snapshot.entry(entry.key().clone()).or_default();
            merged.tx_bytes = merged.tx_bytes.saturating_add(value.tx_bytes);
            merged.rx_bytes = merged.rx_bytes.saturating_add(value.rx_bytes);
            merged.active_conns = merged.active_conns.saturating_add(value.active_conns);
            merged.total_conns = merged.total_conns.saturating_add(value.total_conns);
            merged.errors = merged.errors.saturating_add(value.errors);
        }
        snapshot
    }

    #[cfg(feature = "native-api")]
    pub fn native_snapshot(&self) -> Vec<NativeOutboundCounters> {
        let mut snapshot = Vec::new();
        for kind in [
            OutboundKind::Builtin,
            OutboundKind::Node,
            OutboundKind::Group,
        ] {
            for entry in &self.trackers[kind as usize] {
                snapshot.push(NativeOutboundCounters {
                    name: entry.key().clone(),
                    kind,
                    active_connections: entry.active_connections.load(Ordering::Relaxed),
                    total_connections: entry.total_connections.load(Ordering::Relaxed),
                    upload_bytes: entry.tx_bytes.load_total(),
                    download_bytes: entry.rx_bytes.load_total(),
                    errors: entry.errors.load(Ordering::Relaxed),
                });
            }
        }
        snapshot.sort_unstable_by(|a, b| {
            a.name
                .cmp(&b.name)
                .then_with(|| a.kind.as_str().cmp(b.kind.as_str()))
        });
        snapshot
    }

    #[cfg(any(feature = "clash-api", test))]
    pub fn tcp_snapshot(&self) -> TcpStatsSnapshot {
        TcpStatsSnapshot {
            limit: self.tcp.limit.load(Ordering::Relaxed),
            active_flows: self.tcp.active_flows.load(Ordering::Relaxed),
            capacity_rejections: self.tcp.capacity_rejections.load(Ordering::Relaxed),
        }
    }
}

impl Default for StatsManager {
    fn default() -> Self {
        Self::new()
    }
}
