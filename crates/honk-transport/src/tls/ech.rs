//! ECH config loading and RFC 9460 HTTPS-RR discovery cache.

use std::sync::LazyLock;

use anyhow::Context as _;
use honk_config::node::{
    Node, decode_and_validate_ech_config_list, ech_discovery_name, validate_ech_config_list,
};

/// Resolve the node's ECHConfigList, if any. Explicit `ech_config` wins over
/// `ech_config_path`. `ech_enabled` without configs is handled separately at
/// connect time via DNS HTTPS-RR discovery ([`discover_ech_config`]).
pub fn load_ech_config_list(node: &Node) -> anyhow::Result<Option<Vec<u8>>> {
    load_ech_config_list_with_reader(node, |path| read_dependency(node, path))
}

pub(super) fn read_dependency(node: &Node, path: &str) -> anyhow::Result<String> {
    let path = honk_config::paths::resolve_dependency_path(path);
    std::fs::read_to_string(&path)
        .with_context(|| format!("node {}: read {}", node.name, path.display()))
}

pub(super) fn load_ech_config_list_with_reader(
    node: &Node,
    read: impl FnOnce(&str) -> anyhow::Result<String>,
) -> anyhow::Result<Option<Vec<u8>>> {
    let Some(tls) = node.tls() else {
        return Ok(None);
    };
    if let Some(encoded) = &tls.ech_config {
        return decode_and_validate_ech_config_list(encoded)
            .map_err(anyhow::Error::msg)
            .map(Some)
            .with_context(|| format!("node {}: ech_config", node.name));
    }
    if let Some(path) = &tls.ech_config_path {
        let contents = read(path)?;
        return decode_and_validate_ech_config_list(&contents)
            .map_err(anyhow::Error::msg)
            .map(Some)
            .with_context(|| format!("node {}: ech_config_path", node.name));
    }
    Ok(None)
}

/// Process-wide cache for DNS-discovered ECHConfigLists (RFC 9460 HTTPS RR).
pub(super) struct EchCacheEntry {
    pub(super) config: Option<Vec<u8>>,
    pub(super) expires: std::time::Instant,
}

pub(super) const MAX_ECH_CACHE_ENTRIES: usize = 256;

pub(super) static ECH_DISCOVERY_CACHE: LazyLock<
    parking_lot::Mutex<std::collections::HashMap<String, EchCacheEntry>>,
> = LazyLock::new(Default::default);

pub(super) fn insert_ech_cache_entry(
    cache: &mut std::collections::HashMap<String, EchCacheEntry>,
    key: String,
    entry: EchCacheEntry,
    now: std::time::Instant,
) {
    if !cache.contains_key(&key) && cache.len() >= MAX_ECH_CACHE_ENTRIES {
        cache.retain(|_, existing| existing.expires > now);
        while cache.len() >= MAX_ECH_CACHE_ENTRIES {
            let Some(evict) = cache
                .iter()
                .min_by(|(k1, e1), (k2, e2)| e1.expires.cmp(&e2.expires).then_with(|| k1.cmp(k2)))
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            cache.remove(&evict);
        }
    }
    cache.insert(key, entry);
}

/// Discover a domain's ECHConfigList via DNS HTTPS records (RFC 9460),
/// cached per domain (positive: record TTL clamped to 60s..1d; negative:
/// 5 min). Best-effort and fail-open: any failure yields `None`, unlike
/// explicit `ech_config` which is fail-closed.
pub async fn discover_ech_config(domain: &str) -> Option<Vec<u8>> {
    let key = ech_discovery_name(domain)?.to_ascii_lowercase();
    if let Some(hit) = ECH_DISCOVERY_CACHE.lock().get(&key)
        && hit.expires > std::time::Instant::now()
    {
        return hit.config.clone();
    }
    let (config, ttl) = match tokio::time::timeout(
        std::time::Duration::from_secs(3),
        crate::bootstrap::query_ech_config(&key),
    )
    .await
    {
        Ok(Ok(Some((ech, ttl)))) => match validate_ech_config_list(&ech) {
            Ok(()) => (Some(ech), ttl.clamp(60, 86400)),
            Err(_) => {
                tracing::debug!(
                    domain = %key,
                    "ignoring malformed ECHConfigList from DNS HTTPS RR"
                );
                (None, 300)
            }
        },
        _ => (None, 300),
    };
    if config.is_some() {
        tracing::debug!(domain = %key, "discovered ECH config via DNS HTTPS RR");
    }
    let now = std::time::Instant::now();
    insert_ech_cache_entry(
        &mut ECH_DISCOVERY_CACHE.lock(),
        key,
        EchCacheEntry {
            config: config.clone(),
            expires: now + std::time::Duration::from_secs(ttl as u64),
        },
        now,
    );
    config
}
