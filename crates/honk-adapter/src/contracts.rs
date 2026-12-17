//! Zero-internal-dependency L0 runtime contracts mirroring `sing-box/adapter/{dns,ebpf,experimental}.go`.
//!
//! These traits allow `honk-dns` and `honk-native-api` to consume cache persistence,
//! routing mode state, and datapath health without depending on `honk-core` internals.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

/// Error returned by a [`DnsCacheStore`] implementation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheStoreError(pub String);

impl fmt::Display for CacheStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CacheStoreError {}

/// Outcome of a batched DNS cache persistence write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsWriteOutcome {
    Written,
    Skipped,
}

/// Persisted FakeIP pool metadata exchanged across `honk-dns` and state storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeIpMetaRow {
    pub inet4_range: String,
    pub inet6_range: String,
    pub inet4_current: String,
    pub inet6_current: String,
}

/// Raw persisted DNS response row `(key_suffix, expire_at_unix, encoded_bytes)`.
pub type DnsCacheRow = (String, u64, Vec<u8>);

/// Raw persisted FakeIP mapping row `(ip_str, domain, is_v6)`.
pub type FakeIpMappingRow = (String, String, bool);

/// Persistence contract for DNS response cache and FakeIP mappings
/// (mirroring `sing-box` `adapter.DNSCacheStore` / `adapter.FakeIPStorage`).
pub trait DnsCacheStore: Send + Sync {
    fn load_fakeip(
        &self,
    ) -> Result<(Option<FakeIpMetaRow>, Vec<FakeIpMappingRow>), CacheStoreError>;

    fn save_fakeip_mapping(
        &self,
        meta: FakeIpMetaRow,
        ip: String,
        domain: String,
        is_v6: bool,
        updated_unix: u64,
    );

    fn flush_fakeip(&self) -> Result<(), CacheStoreError>;

    fn reset_fakeip_with_meta(&self, meta: FakeIpMetaRow) -> Result<(), CacheStoreError>;

    fn for_each_dns(&self, visitor: &mut dyn FnMut(&str, &[u8])) -> Result<(), CacheStoreError>;

    fn write_dns(
        &self,
        entries: Vec<DnsCacheRow>,
    ) -> Result<DnsWriteOutcome, (CacheStoreError, Vec<DnsCacheRow>)>;

    fn flush_dns(&self) -> Result<(), CacheStoreError>;

    fn delete_dns_entries(&self, suffixes: &[String]) -> Result<(), CacheStoreError>;
}

static PUBLISHED_MODE_ID: AtomicModeProvider = AtomicModeProvider::new(0);

/// Returns the process-wide atomic [`ModeProvider`] updated by the control plane.
#[inline]
pub fn global_mode_provider() -> &'static dyn ModeProvider {
    &PUBLISHED_MODE_ID
}

/// Lock-free read of the currently published routing mode ID (`u8`).
#[inline]
pub fn published_mode_id() -> u8 {
    PUBLISHED_MODE_ID.get() as u8
}

/// Publishes the active routing mode ID (`u8`) for DNS and routing hot paths.
#[inline]
pub fn publish_mode_id(id: u8) {
    PUBLISHED_MODE_ID.set(u64::from(id));
}

/// Lock-free provider of the active published routing mode ID, decoupling
/// `honk-dns` planning from `honk-core::mode`.
pub trait ModeProvider: Send + Sync {
    fn published_mode_id(&self) -> u64;
}

/// Atomic implementation of [`ModeProvider`] for hot-path zero-allocation reads.
#[derive(Debug, Default)]
pub struct AtomicModeProvider {
    id: AtomicU64,
}

impl AtomicModeProvider {
    pub const fn new(initial: u64) -> Self {
        Self {
            id: AtomicU64::new(initial),
        }
    }

    #[inline]
    pub fn set(&self, id: u64) {
        self.id.store(id, Ordering::Release);
    }

    #[inline]
    pub fn get(&self) -> u64 {
        self.id.load(Ordering::Acquire)
    }
}

impl ModeProvider for AtomicModeProvider {
    #[inline]
    fn published_mode_id(&self) -> u64 {
        self.get()
    }
}

/// Outcome of a control-plane configuration reload or subscription merge.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReloadOutcome {
    Rejected,
    Noop { generation: u64 },
    Committed { generation: u64 },
    CommittedDegraded { generation: u64 },
}

impl ReloadOutcome {
    pub fn accepted(self) -> bool {
        self.generation().is_some()
    }

    pub fn generation(self) -> Option<u64> {
        match self {
            Self::Rejected => None,
            Self::Noop { generation }
            | Self::Committed { generation }
            | Self::CommittedDegraded { generation } => Some(generation),
        }
    }
}

/// Datapath runtime health & identity summary exposed to API crates without
/// coupling them to optional eBPF / kernel backend internals
/// (mirroring `sing-box` `adapter.EBPFDiagnosticsProvider`).
pub trait DatapathDiagnosticsProvider: Send + Sync {
    fn datapath_kind(&self) -> &'static str;
    fn is_healthy(&self) -> bool;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_mode_provider_round_trips_mode_id() {
        let provider = AtomicModeProvider::new(1);
        assert_eq!(provider.published_mode_id(), 1);
        provider.set(42);
        assert_eq!(provider.published_mode_id(), 42);
    }
}
