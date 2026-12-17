//! Zero-internal-dependency L0 runtime contracts mirroring `sing-box/adapter/{dns,ebpf,experimental}.go`.
//!
//! These traits allow `honk-dns` and `honk-native-api` to consume cache persistence,
//! routing mode state, and datapath health without depending on `honk-core` internals.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};

/// Persisted DNS response cache row exchanged across `honk-dns` and state storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsCacheRecord {
    pub key: String,
    pub expires_unix: u64,
    pub wire: Vec<u8>,
}

/// Persisted FakeIP mapping entry exchanged across `honk-dns` and state storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeIpEntryRecord {
    pub ip: IpAddr,
    pub domain: String,
    pub updated_unix: u64,
}

/// Persistence contract for DNS response cache and FakeIP mappings
/// (mirroring `sing-box` `adapter.DNSCacheStore` / `adapter.FakeIPStorage`).
pub trait DnsCacheStore: Send + Sync {
    fn load_dns(&self) -> anyhow::Result<Vec<DnsCacheRecord>>;
    fn write_dns(&self, rows: Vec<DnsCacheRecord>) -> anyhow::Result<()>;
    fn flush_dns(&self) -> anyhow::Result<()>;

    fn load_fakeip(&self) -> anyhow::Result<Vec<FakeIpEntryRecord>>;
    fn write_fakeip(&self, rows: Vec<FakeIpEntryRecord>) -> anyhow::Result<()>;
    fn flush_fakeip(&self) -> anyhow::Result<()>;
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
