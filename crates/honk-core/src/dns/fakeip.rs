//! Persistent FakeIP pool, reverse domain lookup, and ICMP echo responder.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use honk_config::dns::DnsFakeIpConfig;
use ipnet::{Ipv4Net, Ipv6Net};
use parking_lot::RwLock;

use crate::state::cache::{CacheDb, CacheDbError, FakeIpMetaRow};

const FAKEIP_TTL_SECS: u32 = 60;

#[derive(Debug, Clone)]
struct V4Pool {
    first: u32,
    last: u32,
    cursor: u32,
}

impl V4Pool {
    fn new(net: Ipv4Net) -> Self {
        let base = u32::from(net.network());
        let bcast = u32::from(net.broadcast());
        // Skip network (.0) and broadcast when >= /30.
        let (first, last) = if bcast.saturating_sub(base) >= 3 {
            (base + 1, bcast - 1)
        } else {
            (base, bcast)
        };
        Self {
            first,
            last,
            cursor: first,
        }
    }

    fn next(&mut self) -> Ipv4Addr {
        let ip = Ipv4Addr::from(self.cursor);
        self.cursor = if self.cursor >= self.last {
            self.first
        } else {
            self.cursor + 1
        };
        ip
    }

    fn reset(&mut self) {
        self.cursor = self.first;
    }
}

#[derive(Debug, Clone)]
struct V6Pool {
    first: u128,
    last: u128,
    cursor: u128,
}

impl V6Pool {
    fn new(net: Ipv6Net) -> Self {
        let base = u128::from(net.network());
        let bcast = u128::from(net.broadcast());
        let first = base.saturating_add(1).min(bcast);
        Self {
            first,
            last: bcast,
            cursor: first,
        }
    }

    fn next(&mut self) -> Ipv6Addr {
        let ip = Ipv6Addr::from(self.cursor);
        self.cursor = if self.cursor >= self.last {
            self.first
        } else {
            self.cursor + 1
        };
        ip
    }

    fn reset(&mut self) {
        self.cursor = self.first;
    }
}

struct StoreInner {
    v4_pool: Option<V4Pool>,
    v6_pool: Option<V6Pool>,
    ip_to_domain: HashMap<IpAddr, Arc<str>>,
    v4_domain_to_ip: HashMap<Arc<str>, Ipv4Addr>,
    v6_domain_to_ip: HashMap<Arc<str>, Ipv6Addr>,
}

/// Thread-safe bidirectional FakeIP allocator backed optionally by SQLite (`honk.db`).
pub struct FakeIpStore {
    config: DnsFakeIpConfig,
    inner: RwLock<StoreInner>,
    cache_db: Option<Arc<CacheDb>>,
}

impl FakeIpStore {
    pub const fn default_ttl_secs() -> u32 {
        FAKEIP_TTL_SECS
    }

    /// Build or hydrate a store for `config`. If persisted metadata in `cache_db`
    /// belongs to different CIDRs, the stored mappings are reset cleanly.
    pub(crate) fn open(config: DnsFakeIpConfig, cache_db: Option<Arc<CacheDb>>) -> Arc<Self> {
        let mut inner = StoreInner {
            v4_pool: config.inet4_range.map(V4Pool::new),
            v6_pool: config.inet6_range.map(V6Pool::new),
            ip_to_domain: HashMap::new(),
            v4_domain_to_ip: HashMap::new(),
            v6_domain_to_ip: HashMap::new(),
        };

        if let Some(db) = &cache_db {
            let expected_v4 = range_str_v4(config.inet4_range);
            let expected_v6 = range_str_v6(config.inet6_range);
            match db.load_fakeip() {
                Ok((Some(meta), entries))
                    if meta.inet4_range == expected_v4 && meta.inet6_range == expected_v6 =>
                {
                    if let (Some(pool), Ok(cur)) =
                        (&mut inner.v4_pool, meta.inet4_current.parse::<Ipv4Addr>())
                    {
                        let n = u32::from(cur);
                        if n >= pool.first && n <= pool.last {
                            pool.cursor = n;
                        }
                    }
                    if let (Some(pool), Ok(cur)) =
                        (&mut inner.v6_pool, meta.inet6_current.parse::<Ipv6Addr>())
                    {
                        let n = u128::from(cur);
                        if n >= pool.first && n <= pool.last {
                            pool.cursor = n;
                        }
                    }
                    for (ip_str, domain_str, is_v6) in entries {
                        let Ok(ip) = ip_str.parse::<IpAddr>() else {
                            continue;
                        };
                        if !config.contains_ip(ip) {
                            continue;
                        }
                        let domain: Arc<str> = Arc::from(normalize_domain(&domain_str));
                        match (is_v6, ip) {
                            (false, IpAddr::V4(v4)) => {
                                inner.v4_domain_to_ip.insert(Arc::clone(&domain), v4);
                                inner.ip_to_domain.insert(ip, domain);
                            }
                            (true, IpAddr::V6(v6)) => {
                                inner.v6_domain_to_ip.insert(Arc::clone(&domain), v6);
                                inner.ip_to_domain.insert(ip, domain);
                            }
                            _ => {}
                        }
                    }
                }
                Ok(_) => {
                    let meta = meta_from_inner(&config, &inner);
                    if let Err(err) = db.reset_fakeip_with_meta(meta) {
                        tracing::warn!(%err, "failed to reset stale fakeip state");
                    }
                }
                Err(err) => {
                    tracing::warn!(%err, "failed to load fakeip state; continuing in memory");
                }
            }
        }

        Arc::new(Self {
            config,
            inner: RwLock::new(inner),
            cache_db,
        })
    }

    pub fn config(&self) -> &DnsFakeIpConfig {
        &self.config
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.config.contains_ip(ip)
    }

    /// Lock-free CIDR check followed by O(1) reverse map lookup.
    pub fn lookup_domain(&self, ip: IpAddr) -> Option<String> {
        if !self.contains(ip) {
            return None;
        }
        self.inner
            .read()
            .ip_to_domain
            .get(&ip)
            .map(|d| d.to_string())
    }

    /// Return an existing or freshly allocated FakeIP for `domain` in the requested family.
    /// Returns `None` if that IP family is not configured on this FakeIP server.
    pub fn allocate(&self, domain: &str, is_v6: bool) -> Option<IpAddr> {
        let normalized = normalize_domain(domain);
        if normalized.is_empty() {
            return None;
        }
        {
            let guard = self.inner.read();
            if is_v6 {
                if let Some(ip) = guard.v6_domain_to_ip.get(normalized.as_str()) {
                    return Some(IpAddr::V6(*ip));
                }
                guard.v6_pool.as_ref()?;
            } else {
                if let Some(ip) = guard.v4_domain_to_ip.get(normalized.as_str()) {
                    return Some(IpAddr::V4(*ip));
                }
                guard.v4_pool.as_ref()?;
            }
        }

        let mut guard = self.inner.write();
        let allocated = if is_v6 {
            if let Some(ip) = guard.v6_domain_to_ip.get(normalized.as_str()) {
                return Some(IpAddr::V6(*ip));
            }
            let ip = guard.v6_pool.as_mut()?.next();
            let key: Arc<str> = Arc::from(normalized.as_str());
            if let Some(evicted) = guard.ip_to_domain.insert(IpAddr::V6(ip), Arc::clone(&key))
                && evicted != key
            {
                guard.v6_domain_to_ip.remove(&evicted);
            }
            guard.v6_domain_to_ip.insert(key, ip);
            IpAddr::V6(ip)
        } else {
            if let Some(ip) = guard.v4_domain_to_ip.get(normalized.as_str()) {
                return Some(IpAddr::V4(*ip));
            }
            let ip = guard.v4_pool.as_mut()?.next();
            let key: Arc<str> = Arc::from(normalized.as_str());
            if let Some(evicted) = guard.ip_to_domain.insert(IpAddr::V4(ip), Arc::clone(&key))
                && evicted != key
            {
                guard.v4_domain_to_ip.remove(&evicted);
            }
            guard.v4_domain_to_ip.insert(key, ip);
            IpAddr::V4(ip)
        };
        let meta = meta_from_inner(&self.config, &guard);
        drop(guard);

        if let Some(db) = &self.cache_db {
            db.save_fakeip_mapping(meta, allocated.to_string(), normalized, is_v6, unix_now());
        }
        Some(allocated)
    }

    /// Clear all in-memory FakeIP mappings, reset cursors, and purge `honk.db`.
    pub fn flush(&self) -> Result<(), CacheDbError> {
        let mut guard = self.inner.write();
        guard.ip_to_domain.clear();
        guard.v4_domain_to_ip.clear();
        guard.v6_domain_to_ip.clear();
        if let Some(pool) = &mut guard.v4_pool {
            pool.reset();
        }
        if let Some(pool) = &mut guard.v6_pool {
            pool.reset();
        }
        drop(guard);
        if let Some(db) = &self.cache_db {
            db.flush_fakeip()?;
        }
        Ok(())
    }

    /// Respond locally to ICMP/ICMPv6 Echo Requests addressed to a FakeIP in this store.
    pub fn build_icmp_echo_reply(&self, packet: &[u8]) -> Option<Vec<u8>> {
        build_fakeip_icmp_echo_reply(packet, |ip| self.contains(ip))
    }
}

trait FakeIpContainsExt {
    fn contains_ip(&self, ip: IpAddr) -> bool;
}

impl FakeIpContainsExt for DnsFakeIpConfig {
    fn contains_ip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.inet4_range.is_some_and(|n| n.contains(&v4)),
            IpAddr::V6(v6) => self.inet6_range.is_some_and(|n| n.contains(&v6)),
        }
    }
}

fn normalize_domain(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn range_str_v4(net: Option<Ipv4Net>) -> String {
    net.map_or_else(String::new, |n| n.to_string())
}

fn range_str_v6(net: Option<Ipv6Net>) -> String {
    net.map_or_else(String::new, |n| n.to_string())
}

fn meta_from_inner(config: &DnsFakeIpConfig, inner: &StoreInner) -> FakeIpMetaRow {
    FakeIpMetaRow {
        inet4_range: range_str_v4(config.inet4_range),
        inet6_range: range_str_v6(config.inet6_range),
        inet4_current: inner
            .v4_pool
            .as_ref()
            .map_or_else(String::new, |p| Ipv4Addr::from(p.cursor).to_string()),
        inet6_current: inner
            .v6_pool
            .as_ref()
            .map_or_else(String::new, |p| Ipv6Addr::from(p.cursor).to_string()),
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// If `packet` is an IPv4 ICMP Echo Request (`type=8`) or IPv6 ICMPv6 Echo
/// Request (`type=128`) whose destination satisfies `is_fakeip(dst)`, craft the
/// corresponding Echo Reply L3 packet with updated source/destination & checksums.
pub(crate) fn build_fakeip_icmp_echo_reply(
    packet: &[u8],
    is_fakeip: impl FnOnce(IpAddr) -> bool,
) -> Option<Vec<u8>> {
    let version = packet.first()? >> 4;
    match version {
        4 => {
            let ihl = usize::from(packet[0] & 0x0f) * 4;
            if ihl < 20 || packet.len() < ihl + 8 || packet[9] != 1 {
                return None;
            }
            let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if total_len < ihl + 8 || total_len > packet.len() {
                return None;
            }
            // Do not handle fragmented packets cleanly? Skip non-zero frag offset.
            let frag = u16::from_be_bytes([packet[6], packet[7]]) & 0x1fff;
            if frag != 0 {
                return None;
            }
            if packet[ihl] != 8 || packet[ihl + 1] != 0 {
                return None;
            }
            let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
            if !is_fakeip(IpAddr::V4(dst)) {
                return None;
            }
            let mut reply = packet[..total_len].to_vec();
            reply[12..16].copy_from_slice(&packet[16..20]);
            reply[16..20].copy_from_slice(&packet[12..16]);
            reply[8] = 64; // TTL
            reply[10..12].fill(0);
            let ip_csum = internet_checksum(&reply[..ihl], 0);
            reply[10..12].copy_from_slice(&ip_csum.to_be_bytes());

            reply[ihl] = 0; // Echo Reply
            reply[ihl + 2..ihl + 4].fill(0);
            let icmp_csum = internet_checksum(&reply[ihl..total_len], 0);
            reply[ihl + 2..ihl + 4].copy_from_slice(&icmp_csum.to_be_bytes());
            Some(reply)
        }
        6 => {
            if packet.len() < 48 || packet[6] != 58 {
                return None;
            }
            let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            let total_len = 40usize.checked_add(payload_len)?;
            if payload_len < 8 || total_len > packet.len() {
                return None;
            }
            if packet[40] != 128 || packet[41] != 0 {
                return None;
            }
            let dst_bytes: [u8; 16] = packet[24..40].try_into().ok()?;
            let dst = Ipv6Addr::from(dst_bytes);
            if !is_fakeip(IpAddr::V6(dst)) {
                return None;
            }
            let mut reply = packet[..total_len].to_vec();
            reply[8..24].copy_from_slice(&packet[24..40]);
            reply[24..40].copy_from_slice(&packet[8..24]);
            reply[7] = 64; // Hop Limit
            reply[40] = 129; // ICMPv6 Echo Reply
            reply[42..44].fill(0);
            let mut pseudo = [0u8; 40];
            pseudo[..16].copy_from_slice(&reply[8..24]);
            pseudo[16..32].copy_from_slice(&reply[24..40]);
            pseudo[32..36].copy_from_slice(&(payload_len as u32).to_be_bytes());
            pseudo[39] = 58;
            let acc = sum_words(&pseudo);
            let csum = internet_checksum(&reply[40..total_len], acc);
            reply[42..44].copy_from_slice(&csum.to_be_bytes());
            Some(reply)
        }
        _ => None,
    }
}

fn sum_words(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    let (chunks, remainder) = data.as_chunks::<2>();
    for pair in chunks {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes(*pair)));
    }
    if let [odd] = remainder {
        sum = sum.wrapping_add(u32::from(*odd) << 8);
    }
    sum
}

fn internet_checksum(data: &[u8], initial: u32) -> u16 {
    let mut sum = initial.wrapping_add(sum_words(data));
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> DnsFakeIpConfig {
        DnsFakeIpConfig {
            tag: "fakeip".into(),
            inet4_range: Some("198.18.0.0/29".parse().unwrap()),
            inet6_range: Some("fc00::/126".parse().unwrap()),
        }
    }

    #[cfg(unix)]
    #[test]
    fn allocates_persists_wraps_and_flushes() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(CacheDb::in_dir(dir.path()));
        let store = FakeIpStore::open(test_config(), Some(Arc::clone(&db)));

        let ip1 = store.allocate("Example.COM.", false).unwrap();
        assert_eq!(ip1, store.allocate("example.com", false).unwrap());
        assert_eq!(store.lookup_domain(ip1).as_deref(), Some("example.com"));

        let ip6 = store.allocate("example.com", true).unwrap();
        assert!(ip6.is_ipv6());
        assert_eq!(store.lookup_domain(ip6).as_deref(), Some("example.com"));

        // Flush barrier ensures SQLite writer committed entries before reopen.
        db.flush_pending().unwrap();
        drop(store);
        drop(db);

        let db2 = Arc::new(CacheDb::in_dir(dir.path()));
        let reopened = FakeIpStore::open(test_config(), Some(Arc::clone(&db2)));
        assert_eq!(reopened.lookup_domain(ip1).as_deref(), Some("example.com"));
        assert_eq!(reopened.allocate("example.com", false), Some(ip1));

        // Exhaust /29 (6 usable addresses: .1 .. .6) and wrap onto .1
        for i in 0..6 {
            let _ = reopened.allocate(&format!("d{i}.test"), false).unwrap();
        }
        assert!(reopened.lookup_domain(ip1).as_deref() != Some("example.com"));

        reopened.flush().unwrap();
        assert!(reopened.lookup_domain(ip1).is_none());

        // Range change auto-resets persisted entries.
        let _ = reopened.allocate("keep.test", false).unwrap();
        db2.flush_pending().unwrap();
        drop(reopened);
        drop(db2);

        let db3 = Arc::new(CacheDb::in_dir(dir.path()));
        let mut changed_cfg = test_config();
        changed_cfg.inet4_range = Some("198.19.0.0/29".parse().unwrap());
        let reset_store = FakeIpStore::open(changed_cfg, Some(db3));
        assert!(reset_store.lookup_domain(ip1).is_none());
    }

    #[test]
    fn icmp_echo_replies_to_fakeip_only() {
        let mut v4_req = vec![
            0x45, 0x00, 0x00, 28, 0, 1, 0, 0, 64, 1, 0, 0, 10, 0, 0, 2, 198, 18, 0, 1, 8, 0, 0, 0,
            0x12, 0x34, 0x00, 0x01,
        ];
        let ip_c = internet_checksum(&v4_req[..20], 0);
        v4_req[10..12].copy_from_slice(&ip_c.to_be_bytes());
        let icmp_c = internet_checksum(&v4_req[20..28], 0);
        v4_req[22..24].copy_from_slice(&icmp_c.to_be_bytes());

        let is_fake = |ip: IpAddr| ip == "198.18.0.1".parse::<IpAddr>().unwrap();
        let reply = build_fakeip_icmp_echo_reply(&v4_req, is_fake).expect("fakeip ICMPv4 reply");
        assert_eq!(reply[20], 0);
        assert_eq!(&reply[12..16], &[198, 18, 0, 1]);
        assert_eq!(&reply[16..20], &[10, 0, 0, 2]);
        assert_eq!(internet_checksum(&reply[20..28], 0), 0);

        assert!(build_fakeip_icmp_echo_reply(&v4_req, |_| false).is_none());
    }
}
