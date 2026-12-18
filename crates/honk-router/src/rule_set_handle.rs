//! Thread-safe runtime handle for a compiled [`SrsRuleSet`] with atomic hot-swap,
//! update callbacks, summary metadata, and reference-counted lifecycle cleanup
//! (mirroring `sing-box` `route/rule/rule_set*.go`).

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::SystemTime;

use parking_lot::{Mutex, RwLock};

use crate::srs::{RuleSetMetadata, SrsMatchInput, SrsRuleSet};

/// Source kind of a managed rule-set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleSetKind {
    Inline,
    Local,
    Remote,
}

impl RuleSetKind {
    /// Parse a `RuleSetConfig::kind` string (`"inline"`, `"local"`, `"remote"`).
    pub fn from_config_str(raw: &str) -> anyhow::Result<Self> {
        if raw.eq_ignore_ascii_case("inline") {
            Ok(Self::Inline)
        } else if raw.eq_ignore_ascii_case("local") {
            Ok(Self::Local)
        } else if raw.eq_ignore_ascii_case("remote") {
            Ok(Self::Remote)
        } else {
            anyhow::bail!(
                "unsupported rule_set type '{raw}' (expected 'inline', 'local', or 'remote')"
            )
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inline => "inline",
            Self::Local => "local",
            Self::Remote => "remote",
        }
    }
}

/// Wire format of a file-backed or remote rule-set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleSetFormat {
    Binary,
    Source,
}

impl RuleSetFormat {
    /// Parse a `RuleSetConfig::format` string (`"binary"` or `"source"`).
    pub fn from_config_str(raw: &str) -> anyhow::Result<Self> {
        if raw.eq_ignore_ascii_case("binary") {
            Ok(Self::Binary)
        } else if raw.eq_ignore_ascii_case("source") {
            Ok(Self::Source)
        } else {
            anyhow::bail!("unsupported rule_set format '{raw}' (expected 'binary' or 'source')")
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Binary => "binary",
            Self::Source => "source",
        }
    }
}

/// Callback invoked whenever a [`RuleSetHandle`] atomically publishes a new [`SrsRuleSet`].
pub type RuleSetUpdateCallback = Arc<dyn Fn(&RuleSetHandle) + Send + Sync>;

/// Thread-safe runtime handle wrapping an atomically swappable [`SrsRuleSet`].
pub struct RuleSetHandle {
    tag: String,
    kind: RuleSetKind,
    format: RuleSetFormat,
    active: RwLock<Arc<SrsRuleSet>>,
    refs: Arc<AtomicUsize>,
    last_updated: RwLock<Option<SystemTime>>,
    next_callback_id: AtomicU64,
    callbacks: Mutex<Vec<(u64, RuleSetUpdateCallback)>>,
}

impl fmt::Debug for RuleSetHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuleSetHandle")
            .field("tag", &self.tag)
            .field("kind", &self.kind)
            .field("format", &self.format)
            .field("refs", &self.refs.load(Ordering::Relaxed))
            .field("last_updated", &*self.last_updated.read())
            .field("metadata", &self.metadata())
            .finish()
    }
}

impl RuleSetHandle {
    /// Create a new handle with default `Inline` / `Binary` classification.
    pub fn new(tag: impl Into<String>, initial: Arc<SrsRuleSet>) -> Self {
        Self::with_meta(tag, RuleSetKind::Inline, RuleSetFormat::Binary, initial)
    }

    /// Create a new handle with explicit [`RuleSetKind`] and [`RuleSetFormat`].
    pub fn with_meta(
        tag: impl Into<String>,
        kind: RuleSetKind,
        format: RuleSetFormat,
        initial: Arc<SrsRuleSet>,
    ) -> Self {
        Self {
            tag: tag.into(),
            kind,
            format,
            active: RwLock::new(initial),
            refs: Arc::new(AtomicUsize::new(0)),
            last_updated: RwLock::new(Some(SystemTime::now())),
            next_callback_id: AtomicU64::new(1),
            callbacks: Mutex::new(Vec::new()),
        }
    }

    pub fn tag(&self) -> &str {
        &self.tag
    }

    pub fn kind(&self) -> RuleSetKind {
        self.kind
    }

    pub fn format(&self) -> RuleSetFormat {
        self.format
    }

    /// Return a cheap atomic snapshot of the currently active [`SrsRuleSet`].
    pub fn snapshot(&self) -> Arc<SrsRuleSet> {
        Arc::clone(&*self.active.read())
    }

    /// Compute [`RuleSetMetadata`] from the currently active [`SrsRuleSet`].
    pub fn metadata(&self) -> RuleSetMetadata {
        self.active.read().metadata()
    }

    /// Timestamp of the last successful publish (or initial load).
    pub fn last_updated(&self) -> Option<SystemTime> {
        *self.last_updated.read()
    }

    /// Evaluate `input` against the currently active [`SrsRuleSet`].
    pub fn matches(&self, input: &SrsMatchInput<'_>) -> bool {
        self.active.read().matches(input)
    }

    /// Atomically swap in `new_set`, record `last_updated`, and invoke all
    /// registered callbacks **outside** any internal locks.
    pub fn publish(&self, new_set: Arc<SrsRuleSet>) {
        {
            let mut active = self.active.write();
            *active = new_set;
        }
        {
            let mut updated = self.last_updated.write();
            *updated = Some(SystemTime::now());
        }
        let listeners: Vec<RuleSetUpdateCallback> = {
            let guard = self.callbacks.lock();
            guard.iter().map(|(_, cb)| Arc::clone(cb)).collect()
        };
        for cb in listeners {
            cb(self);
        }
    }

    /// Register a callback invoked on every subsequent [`Self::publish`].
    /// Returns a unique callback ID that can be passed to [`Self::unregister_callback`].
    pub fn register_callback(&self, callback: RuleSetUpdateCallback) -> u64 {
        let id = self.next_callback_id.fetch_add(1, Ordering::Relaxed);
        self.callbacks.lock().push((id, callback));
        id
    }

    /// Remove a previously registered callback by ID. Returns `true` if found.
    pub fn unregister_callback(&self, id: u64) -> bool {
        let mut guard = self.callbacks.lock();
        let before = guard.len();
        guard.retain(|(entry_id, _)| *entry_id != id);
        guard.len() != before
    }

    /// Increment the router/DNS reference count and return the new count.
    pub fn inc_ref(&self) -> usize {
        self.refs.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Saturating decrement of the reference count; returns the new count.
    pub fn dec_ref(&self) -> usize {
        let prev = self
            .refs
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                Some(cur.saturating_sub(1))
            })
            .unwrap_or(0);
        prev.saturating_sub(1)
    }

    /// Current active reference count.
    pub fn ref_count(&self) -> usize {
        self.refs.load(Ordering::Acquire)
    }

    /// Release the active rule-set payload when no router or DNS consumer holds a
    /// reference (`ref_count() == 0`). Returns `true` if memory was released.
    pub fn cleanup_if_unused(&self) -> bool {
        if self.refs.load(Ordering::Acquire) != 0 {
            return false;
        }
        let mut active = self.active.write();
        // Re-check under the write lock in case a consumer incremented concurrently.
        if self.refs.load(Ordering::Acquire) != 0 {
            return false;
        }
        *active = Arc::new(SrsRuleSet {
            version: 3,
            rules: Vec::new(),
        });
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::AtomicUsize;

    fn sample_source_set(json: &str) -> Arc<SrsRuleSet> {
        Arc::new(SrsRuleSet::from_source_json(json).expect("valid source rule-set"))
    }

    #[test]
    fn metadata_detects_ip_domain_process_and_wifi_rules() {
        let set = sample_source_set(
            r#"{
                "version": 3,
                "rules": [
                    { "domain_suffix": ["example.com"], "ip_cidr": ["10.0.0.0/8"] },
                    {
                        "type": "logical",
                        "mode": "or",
                        "rules": [
                            { "process_name": ["curl"] },
                            { "wifi_ssid": ["OfficeWiFi"] }
                        ]
                    }
                ]
            }"#,
        );
        let handle = RuleSetHandle::new("mixed", set);
        let meta = handle.metadata();
        assert!(meta.contains_ip_rule);
        assert!(meta.contains_domain_rule);
        assert!(meta.contains_process_rule);
        assert!(meta.contains_wifi_rule);
        assert_eq!(meta.rule_count, 2);

        let domain_only =
            sample_source_set(r#"{ "version": 3, "rules": [ { "domain": ["exact.test"] } ] }"#);
        let meta2 = domain_only.metadata();
        assert!(!meta2.contains_ip_rule);
        assert!(meta2.contains_domain_rule);
        assert!(!meta2.contains_process_rule);
        assert!(!meta2.contains_wifi_rule);
        assert_eq!(meta2.rule_count, 1);
    }

    #[test]
    fn publish_swaps_atomically_and_invokes_callbacks_outside_lock() {
        let initial =
            sample_source_set(r#"{ "version": 3, "rules": [ { "domain": ["old.example"] } ] }"#);
        let handle = RuleSetHandle::with_meta(
            "geo-site",
            RuleSetKind::Remote,
            RuleSetFormat::Source,
            initial,
        );
        assert_eq!(handle.tag(), "geo-site");
        assert_eq!(handle.kind(), RuleSetKind::Remote);
        assert_eq!(handle.format(), RuleSetFormat::Source);
        assert!(handle.matches(&SrsMatchInput {
            domain: Some("old.example"),
            ..Default::default()
        }));
        assert!(!handle.matches(&SrsMatchInput {
            domain: Some("new.example"),
            ..Default::default()
        }));

        let calls = Arc::new(AtomicUsize::new(0));
        let observed_ip_rule = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&calls);
        let observed_clone = Arc::clone(&observed_ip_rule);
        let cb_id = handle.register_callback(Arc::new(move |h| {
            // Reading snapshot & metadata inside callback verifies no lock is held.
            let snap = h.snapshot();
            if snap.metadata().contains_ip_rule {
                observed_clone.fetch_add(1, Ordering::SeqCst);
            }
            calls_clone.fetch_add(1, Ordering::SeqCst);
        }));

        let updated = sample_source_set(
            r#"{ "version": 3, "rules": [ { "domain": ["new.example"] }, { "ip_cidr": ["192.0.2.0/24"] } ] }"#,
        );
        handle.publish(updated);

        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(observed_ip_rule.load(Ordering::SeqCst), 1);
        assert!(!handle.matches(&SrsMatchInput {
            domain: Some("old.example"),
            ..Default::default()
        }));
        assert!(handle.matches(&SrsMatchInput {
            domain: Some("new.example"),
            ..Default::default()
        }));
        assert!(handle.matches(&SrsMatchInput {
            dst_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42))),
            ..Default::default()
        }));
        assert!(handle.last_updated().is_some());

        assert!(handle.unregister_callback(cb_id));
        assert!(!handle.unregister_callback(cb_id));
        handle.publish(sample_source_set(r#"{ "version": 3, "rules": [] }"#));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn refcount_and_cleanup_if_unused() {
        let initial =
            sample_source_set(r#"{ "version": 3, "rules": [ { "domain": ["keep.example"] } ] }"#);
        let handle = RuleSetHandle::new("rc-test", initial);
        assert_eq!(handle.ref_count(), 0);
        assert_eq!(handle.inc_ref(), 1);
        assert_eq!(handle.inc_ref(), 2);
        assert!(!handle.cleanup_if_unused());
        assert_eq!(handle.metadata().rule_count, 1);

        assert_eq!(handle.dec_ref(), 1);
        assert!(!handle.cleanup_if_unused());
        assert_eq!(handle.dec_ref(), 0);
        // Saturating decrement never underflows.
        assert_eq!(handle.dec_ref(), 0);

        assert!(handle.cleanup_if_unused());
        assert_eq!(handle.metadata().rule_count, 0);
        assert!(!handle.matches(&SrsMatchInput {
            domain: Some("keep.example"),
            ..Default::default()
        }));
    }
}
