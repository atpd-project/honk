//! Per-outbound counters and active-connection tracking.

use honk_ebpf_common::OutboundStats;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundKind {
    Builtin,
    Node,
    Group,
}

impl OutboundKind {
    /// Validated configs reject unknown outbounds and group/node name clashes,
    /// so a routed name that is neither builtin nor group is a node.
    pub(crate) fn routed(groups: &honk_group::group::GroupManager, name: &str) -> Self {
        match name {
            "direct" | "block" => Self::Builtin,
            // Internal handoff verdicts are neither node nor group; stats file them under groups.
            "must_rules" | "control_plane_routing" => Self::Group,
            _ if groups.get_group_policy(name).is_some() => Self::Group,
            _ => Self::Node,
        }
    }

    #[cfg(feature = "native-api")]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Builtin => "builtin",
            Self::Node => "node",
            Self::Group => "group",
        }
    }
}

#[cfg(feature = "native-api")]
pub struct NativeOutboundCounters {
    pub name: String,
    pub kind: OutboundKind,
    pub active_connections: u64,
    pub total_connections: u64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub errors: u64,
}

const BYTE_COUNTER_SHARDS: usize = 8;

#[repr(align(64))]
#[derive(Debug, Default)]
struct CachePaddedAtomicU64(AtomicU64);

/// Cache-line-sharded byte counter avoiding cross-core `fetch_add` contention
/// across concurrent connections sharing an outbound.
#[derive(Debug)]
pub struct ShardedCounter {
    shards: [CachePaddedAtomicU64; BYTE_COUNTER_SHARDS],
}

impl Default for ShardedCounter {
    fn default() -> Self {
        Self {
            shards: std::array::from_fn(|_| CachePaddedAtomicU64(AtomicU64::new(0))),
        }
    }
}

fn current_shard_index() -> usize {
    static NEXT_SHARD: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    thread_local! {
        static SHARD_INDEX: usize =
            NEXT_SHARD.fetch_add(1, Ordering::Relaxed) & (BYTE_COUNTER_SHARDS - 1);
    }
    SHARD_INDEX.try_with(|&idx| idx).unwrap_or(0)
}

impl ShardedCounter {
    #[inline]
    pub fn add(&self, bytes: u64) {
        self.shards[current_shard_index()]
            .0
            .fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn load_total(&self) -> u64 {
        self.shards.iter().fold(0u64, |acc, s| {
            acc.saturating_add(s.0.load(Ordering::Relaxed))
        })
    }

    #[cfg(feature = "native-api")]
    pub fn checked_sum(&self) -> Option<u64> {
        self.shards
            .iter()
            .try_fold(0u64, |acc, s| acc.checked_add(s.0.load(Ordering::Relaxed)))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn store_for_test(&self, bytes: u64) {
        self.shards[0].0.store(bytes, Ordering::Relaxed);
        for shard in &self.shards[1..] {
            shard.0.store(0, Ordering::Relaxed);
        }
    }
}

/// Per-outbound statistics tracked in user-space.
#[derive(Debug, Clone, Default)]
pub struct OutboundTracker {
    /// Total connections through this outbound
    pub total_connections: Arc<AtomicU64>,
    /// Active connections currently open
    pub active_connections: Arc<AtomicU64>,
    /// Total bytes transferred (client → proxy)
    pub tx_bytes: Arc<ShardedCounter>,
    /// Total bytes transferred (proxy → client)
    pub rx_bytes: Arc<ShardedCounter>,
    /// Failed connection attempts
    pub errors: Arc<AtomicU64>,
}

impl OutboundTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn increment_connections(&self) {
        self.total_connections.fetch_add(1, Ordering::Relaxed);
        self.active_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn decrement_connections(&self) {
        self.active_connections.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn add_bytes(&self, tx: u64, rx: u64) {
        if tx != 0 {
            self.tx_bytes.add(tx);
        }
        if rx != 0 {
            self.rx_bytes.add(rx);
        }
    }

    pub fn increment_errors(&self) {
        self.errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> OutboundStats {
        OutboundStats {
            tx_bytes: self.tx_bytes.load_total(),
            rx_bytes: self.rx_bytes.load_total(),
            tx_packets: 0, // Not tracked at user-space level
            rx_packets: 0,
            active_conns: self
                .active_connections
                .load(Ordering::Relaxed)
                .min(u32::MAX as u64) as u32,
            total_conns: self
                .total_connections
                .load(Ordering::Relaxed)
                .min(u32::MAX as u64) as u32,
            errors: self.errors.load(Ordering::Relaxed).min(u32::MAX as u64) as u32,
            _pad: 0,
        }
    }
}

/// Keeps exactly one per-outbound active-connection increment live. Dropping
/// the guard only balances `active_connections`; explicit error paths remain
/// responsible for recording errors themselves.
pub struct ActiveConnectionGuard {
    pub(super) tracker: OutboundTracker,
}

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        self.tracker.decrement_connections();
    }
}
