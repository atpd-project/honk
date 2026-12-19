//! Shared SSL_CTX cache and TLS session ticket cache.

use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};

use boring::ex_data::Index;
use boring::ssl::{Ssl, SslConnector, SslContextBuilder, SslRef, SslSession, SslSessionCacheMode};
use foreign_types::ForeignTypeRef;

use super::UtlsProfile;

/// Everything that shapes an `SslConnector` context. Building one costs the
/// OS CA bundle parse (several ms of CPU, transient C heap), so dials share
/// contexts per shape instead of building one per connection.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) struct ConnectorKey {
    pub(super) reality: bool,
    pub(super) skip_verify: bool,
    pub(super) read_ahead: bool,
    pub(super) pin: Option<[u8; 32]>,
    pub(super) alpn: Option<Vec<u8>>,
    pub(super) curves: Option<String>,
    pub(super) min_version: Option<u8>,
    pub(super) max_version: Option<u8>,
    pub(super) cipher_list: Option<String>,
    pub(super) ca_hash: Option<[u8; 32]>,
    pub(super) client_identity_hash: Option<[u8; 32]>,
    pub(super) utls: UtlsProfile,
}

/// Shapes only multiply with distinct pins or ALPN overrides; past this the
/// cache restarts empty. Handshakes in flight keep their own context clone.
// ponytail: restart-on-full instead of an LRU; add one if pinned fleets thrash it.
const MAX_SHARED_CONNECTORS: usize = 128;
const SESSION_TICKETS_CAP: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct SessionTicketKey {
    pub(super) ctx_id: u64,
    pub(super) server_name: String,
}

pub(super) struct SessionAttempt {
    pub(super) key: SessionTicketKey,
    pub(super) offered_ptr: Option<usize>,
}

#[derive(Clone)]
struct CachedConnector {
    connector: SslConnector,
    ctx_id: u64,
}

pub(super) static SESSION_KEY_INDEX: LazyLock<Index<Ssl, SessionTicketKey>> = LazyLock::new(|| {
    Ssl::new_ex_index::<SessionTicketKey>().expect("alloc BoringSSL session ticket ex_data index")
});

pub(super) fn session_tickets()
-> &'static parking_lot::Mutex<lru::LruCache<SessionTicketKey, SslSession>> {
    static CACHE: LazyLock<parking_lot::Mutex<lru::LruCache<SessionTicketKey, SslSession>>> =
        LazyLock::new(|| {
            parking_lot::Mutex::new(lru::LruCache::new(
                std::num::NonZeroUsize::new(SESSION_TICKETS_CAP).expect("non-zero capacity"),
            ))
        });
    &CACHE
}

fn store_session_ticket(key: SessionTicketKey, session: SslSession) {
    session_tickets().lock().put(key, session);
}

pub(super) fn take_session_ticket(key: &SessionTicketKey) -> Option<SslSession> {
    session_tickets().lock().get(key).cloned()
}

fn evict_session_ticket_if_current(key: &SessionTicketKey, offered_ptr: usize) {
    let mut cache = session_tickets().lock();
    let matches = cache
        .peek(key)
        .is_some_and(|current| ForeignTypeRef::as_ptr(&**current) as usize == offered_ptr);
    if matches {
        cache.pop(key);
    }
}

pub(super) fn evict_session_attempt(attempt: Option<SessionAttempt>) {
    if let Some(attempt) = attempt
        && let Some(offered_ptr) = attempt.offered_ptr
    {
        evict_session_ticket_if_current(&attempt.key, offered_ptr);
    }
}

pub(super) fn enable_client_session_cache(builder: &mut SslContextBuilder) {
    builder.set_session_cache_mode(SslSessionCacheMode::CLIENT);
    builder.set_new_session_callback(|ssl, session| store_session_for(ssl, session));
}

/// Caches `session` under the ticket key `attach_session_ticket` put on `ssl`.
pub(super) fn store_session_for(ssl: &SslRef, session: SslSession) {
    if let Some(key) = ssl.ex_data(*SESSION_KEY_INDEX) {
        store_session_ticket(key.clone(), session);
    }
}

/// Whether `ssl` was set up to cache the session tickets it receives.
pub(super) fn caches_session_tickets(ssl: &SslRef) -> bool {
    ssl.ex_data(*SESSION_KEY_INDEX).is_some()
}

pub(super) fn shared_connector(
    key: ConnectorKey,
    build: impl FnOnce() -> anyhow::Result<SslConnector>,
) -> anyhow::Result<(SslConnector, u64)> {
    static NEXT_CTX_ID: AtomicU64 = AtomicU64::new(1);
    static CACHE: LazyLock<
        parking_lot::Mutex<std::collections::HashMap<ConnectorKey, CachedConnector>>,
    > = LazyLock::new(Default::default);
    let mut cache = CACHE.lock();
    if let Some(entry) = cache.get(&key) {
        return Ok((entry.connector.clone(), entry.ctx_id));
    }
    let connector = build()?;
    let ctx_id = NEXT_CTX_ID.fetch_add(1, Ordering::Relaxed);
    if cache.len() >= MAX_SHARED_CONNECTORS {
        cache.clear();
    }
    cache.insert(
        key,
        CachedConnector {
            connector: connector.clone(),
            ctx_id,
        },
    );
    Ok((connector, ctx_id))
}
