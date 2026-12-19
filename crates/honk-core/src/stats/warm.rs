//! Warm-resource attribution reasons and snapshot gauges.

use super::StatsManager;
use std::sync::atomic::Ordering;

/// Why a node's warm resources were established. Several reasons can mark
/// the same node; a warm node with no marks is reported as traffic-warmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WarmReason {
    /// Startup bare-TCP preconnect deposit.
    Preconnect,
    /// A health probe reused an already-warm generation resource. Throwaway
    /// probe warm-up is closed after measurement and is never attributed.
    Health,
    /// The UDP warm coordinator established the session/client.
    Udp,
    /// The node is the configured leaf of at least one Selector group.
    Selector,
}

impl WarmReason {
    fn bit(self) -> u8 {
        match self {
            WarmReason::Preconnect => 1,
            WarmReason::Health => 1 << 1,
            WarmReason::Udp => 1 << 2,
            WarmReason::Selector => 1 << 3,
        }
    }
}

/// Point-in-time warm-resource gauges behind `/stats`: warm nodes by reason
/// and retained sessions/clients per session protocol.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct WarmSnapshot {
    pub preconnect_nodes: u64,
    pub health_nodes: u64,
    pub udp_nodes: u64,
    pub selector_nodes: u64,
    pub traffic_nodes: u64,
    pub anytls_sessions: u64,
    pub vless_sessions: u64,
    pub tuic_clients: u64,
    pub hysteria2_clients: u64,
}

impl WarmSnapshot {
    pub(super) fn add_protocol_counts(
        &mut self,
        protocol: honk_config::types::NodeProtocol,
        counts: honk_outbound::runtime::WarmCounts,
    ) {
        use honk_config::types::NodeProtocol;
        match protocol {
            NodeProtocol::AnyTLS => self.anytls_sessions += counts.sessions as u64,
            NodeProtocol::VLess => self.vless_sessions += counts.sessions as u64,
            NodeProtocol::Tuic => self.tuic_clients += counts.clients.unwrap_or(0) as u64,
            NodeProtocol::Hysteria2 => {
                self.hysteria2_clients += counts.clients.unwrap_or(0) as u64;
            }
            _ => {}
        }
    }
}

impl StatsManager {
    /// Attribute a node's current warm resources to a reason.
    pub fn mark_warm(&self, node: uuid::Uuid, reason: WarmReason) {
        self.warm_marks
            .entry(node)
            .or_default()
            .fetch_or(reason.bit(), Ordering::Relaxed);
    }

    /// Remove one attribution without disturbing other owners of the same
    /// live resource. Zero-valued entries are pruned by the next snapshot.
    pub fn clear_warm(&self, node: uuid::Uuid, reason: WarmReason) {
        if let Some(mark) = self.warm_marks.get(&node) {
            mark.fetch_and(!reason.bit(), Ordering::Relaxed);
        }
    }

    /// Current warm-resource gauges: warm nodes counted per reason (an
    /// unmarked warm node counts as traffic-warmed) plus retained
    /// sessions/clients per session protocol. Marks of nodes that went
    /// cold are dropped here, so attribution never outlives the resource.
    #[cfg(unix)]
    pub fn warm_snapshot(
        &self,
        generation: &honk_outbound::runtime::OutboundRuntimeRegistry,
        pool: &crate::pool::ConnectionPool,
    ) -> WarmSnapshot {
        let mut snap = WarmSnapshot::default();
        let mut warm_ids = std::collections::HashSet::new();
        for runtime in generation.values() {
            let counts = runtime.warm_counts();
            snap.add_protocol_counts(runtime.node.protocol(), counts);
            let bare =
                pool.has_live_bare_entry(&format!("{}:{}", runtime.node.host(), runtime.node.port));
            // An unknown QUIC client count (map locked by an in-flight
            // build) is warm, not cold: pruning here would drop the node's
            // attribution and re-report it as traffic next sample.
            let session_warm = counts.sessions > 0 || counts.clients.unwrap_or(1) > 0;
            if !session_warm && !bare {
                continue;
            }
            warm_ids.insert(runtime.node.id);
            let marks = self
                .warm_marks
                .get(&runtime.node.id)
                .map(|m| m.load(Ordering::Relaxed))
                .unwrap_or(0);
            if marks == 0 {
                snap.traffic_nodes += 1;
                continue;
            }
            if marks & WarmReason::Preconnect.bit() != 0 {
                snap.preconnect_nodes += 1;
            }
            if marks & WarmReason::Health.bit() != 0 {
                snap.health_nodes += 1;
            }
            if marks & WarmReason::Udp.bit() != 0 {
                snap.udp_nodes += 1;
            }
            if marks & WarmReason::Selector.bit() != 0 {
                snap.selector_nodes += 1;
            }
        }
        self.warm_marks.retain(|id, _| warm_ids.contains(id));
        snap
    }
}
