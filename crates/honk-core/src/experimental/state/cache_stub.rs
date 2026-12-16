//! Non-Unix stub for `crate::state::cache` types.
//!
//! Keeps `dns::fakeip`, `dns::persist`, and `experimental::mode` 100%
//! cross-platform without compiling bundled SQLite C sources on Windows.
//! `CacheDb` is uninhabited on non-Unix, so `Option<Arc<CacheDb>>` is always
//! `None` (pure in-memory FakeIP & DNS cache).

#[derive(Debug, thiserror::Error)]
pub enum CacheDbError {
    #[error("state cache writer is closed")]
    Closed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeIpMetaRow {
    pub inet4_range: String,
    pub inet6_range: String,
    pub inet4_current: String,
    pub inet6_current: String,
}

pub type LoadedFakeIpState = (Option<FakeIpMetaRow>, Vec<(String, String, bool)>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsWrite {
    Written,
    Skipped,
}

/// Uninhabited cache handle on non-Unix platforms.
#[derive(Debug)]
pub enum CacheDb {}

#[allow(dead_code)]
impl CacheDb {
    pub fn save_clash_mode(&self, _mode: &str) {
        match *self {}
    }

    pub fn save_clash_global(&self, _selection: &str) {
        match *self {}
    }

    pub(crate) fn for_each_dns(&self, _visit: impl FnMut(&str, &[u8])) -> Result<(), CacheDbError> {
        match *self {}
    }

    #[allow(clippy::type_complexity)]
    pub(crate) fn write_dns(
        &self,
        _entries: Vec<(String, u64, Vec<u8>)>,
    ) -> Result<DnsWrite, (CacheDbError, Vec<(String, u64, Vec<u8>)>)> {
        match *self {}
    }

    pub(crate) fn flush_dns(&self) -> Result<(), CacheDbError> {
        match *self {}
    }

    pub(crate) fn load_fakeip(&self) -> Result<LoadedFakeIpState, CacheDbError> {
        match *self {}
    }

    pub(crate) fn save_fakeip_mapping(
        &self,
        _meta: FakeIpMetaRow,
        _ip: String,
        _domain: String,
        _is_v6: bool,
        _updated_at: u64,
    ) {
        match *self {}
    }

    pub(crate) fn reset_fakeip_with_meta(&self, _meta: FakeIpMetaRow) -> Result<(), CacheDbError> {
        match *self {}
    }

    pub(crate) fn flush_fakeip(&self) -> Result<(), CacheDbError> {
        match *self {}
    }

    #[cfg(any(feature = "native-api", test))]
    pub(crate) fn delete_dns_entries(&self, _keys: &[String]) -> Result<(), CacheDbError> {
        match *self {}
    }
}
