//! Managed Shadowsocks user & traffic accounting registry (hooks for `ssmapi`).

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use parking_lot::RwLock;

/// Per-user traffic counters for Shadowsocks Server Management API (`GET /stats`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ManagedUserTraffic {
    pub uplink_bytes: u64,
    pub downlink_bytes: u64,
    pub tcp_sessions: u64,
    pub udp_sessions: u64,
}

#[derive(Default)]
struct ManagedState {
    users: Vec<(String, String)>,
    traffic: HashMap<String, ManagedUserTraffic>,
}

/// Live handle attached to a `managed: true` Shadowsocks inbound.
///
/// Allows `service/ssmapi` to hot-update user credentials without restarting
/// the listener and to read/reset per-user byte & session counters.
#[derive(Default)]
pub struct ManagedShadowsocksHandle {
    state: RwLock<ManagedState>,
}

impl ManagedShadowsocksHandle {
    pub fn new(initial_users: Vec<(String, String)>) -> Self {
        Self {
            state: RwLock::new(ManagedState {
                users: initial_users,
                traffic: HashMap::new(),
            }),
        }
    }

    /// Atomically replace the active `(username, password)` list.
    pub fn update_users(&self, users: Vec<(String, String)>) {
        self.state.write().users = users;
    }

    /// Snapshot the current `(username, password)` list.
    pub fn users(&self) -> Vec<(String, String)> {
        self.state.read().users.clone()
    }

    /// Record transferred bytes for `user`.
    pub fn record_traffic(&self, user: &str, uplink_bytes: u64, downlink_bytes: u64) {
        let mut guard = self.state.write();
        let entry = guard.traffic.entry(user.to_owned()).or_default();
        entry.uplink_bytes = entry.uplink_bytes.saturating_add(uplink_bytes);
        entry.downlink_bytes = entry.downlink_bytes.saturating_add(downlink_bytes);
    }

    /// Increment the TCP session counter for `user`.
    pub fn record_tcp_session(&self, user: &str) {
        let mut guard = self.state.write();
        let entry = guard.traffic.entry(user.to_owned()).or_default();
        entry.tcp_sessions = entry.tcp_sessions.saturating_add(1);
    }

    /// Increment the UDP session counter for `user`.
    pub fn record_udp_session(&self, user: &str) {
        let mut guard = self.state.write();
        let entry = guard.traffic.entry(user.to_owned()).or_default();
        entry.udp_sessions = entry.udp_sessions.saturating_add(1);
    }

    /// Snapshot per-user traffic stats, optionally clearing counters (`?clear=true`).
    pub fn snapshot_traffic(&self, clear: bool) -> HashMap<String, ManagedUserTraffic> {
        let mut guard = self.state.write();
        if clear {
            std::mem::take(&mut guard.traffic)
        } else {
            guard.traffic.clone()
        }
    }
}

/// Process-wide registry mapping managed Shadowsocks inbound tags to their live handles.
#[derive(Default)]
pub struct ManagedShadowsocksRegistry {
    handles: RwLock<HashMap<String, Arc<ManagedShadowsocksHandle>>>,
}

impl ManagedShadowsocksRegistry {
    pub fn register(&self, tag: impl Into<String>, handle: Arc<ManagedShadowsocksHandle>) {
        self.handles.write().insert(tag.into(), handle);
    }

    pub fn get(&self, tag: &str) -> Option<Arc<ManagedShadowsocksHandle>> {
        self.handles.read().get(tag).cloned()
    }

    pub fn unregister(&self, tag: &str) -> Option<Arc<ManagedShadowsocksHandle>> {
        self.handles.write().remove(tag)
    }

    pub fn list_tags(&self) -> Vec<String> {
        let mut tags: Vec<String> = self.handles.read().keys().cloned().collect();
        tags.sort();
        tags
    }
}

pub fn managed_registry() -> &'static ManagedShadowsocksRegistry {
    static REGISTRY: OnceLock<ManagedShadowsocksRegistry> = OnceLock::new();
    REGISTRY.get_or_init(ManagedShadowsocksRegistry::default)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_handle_hot_updates_users_and_tracks_traffic() {
        let handle = Arc::new(ManagedShadowsocksHandle::new(vec![(
            "alice".into(),
            "pw1".into(),
        )]));
        assert_eq!(handle.users(), vec![("alice".into(), "pw1".into())]);

        handle.update_users(vec![
            ("alice".into(), "pw2".into()),
            ("bob".into(), "pw3".into()),
        ]);
        assert_eq!(handle.users().len(), 2);

        handle.record_tcp_session("alice");
        handle.record_traffic("alice", 1024, 4096);
        handle.record_udp_session("bob");

        let snap = handle.snapshot_traffic(false);
        assert_eq!(
            snap.get("alice"),
            Some(&ManagedUserTraffic {
                uplink_bytes: 1024,
                downlink_bytes: 4096,
                tcp_sessions: 1,
                udp_sessions: 0,
            })
        );
        assert_eq!(snap.get("bob").unwrap().udp_sessions, 1);

        let drained = handle.snapshot_traffic(true);
        assert_eq!(drained.len(), 2);
        assert!(handle.snapshot_traffic(false).is_empty());

        managed_registry().register("ss-managed-test", Arc::clone(&handle));
        assert!(managed_registry().get("ss-managed-test").is_some());
        managed_registry().unregister("ss-managed-test");
        assert!(managed_registry().get("ss-managed-test").is_none());
    }
}
