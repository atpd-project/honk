use std::hash::BuildHasher as _;
use std::net::IpAddr;
use std::sync::Arc;

use ipnet::IpNet;

use super::{
    BinaryLpmTrie,
    domain::{GeositeDomain, GeositeMatcher},
};

/// One canonical condition in a compiled routing rule.
#[derive(Debug, Clone)]
pub struct CompiledCondition {
    pub not: bool,
    pub predicate: CompiledPredicate,
}

/// Canonical routing predicates shared by the userspace evaluator and native compiler.
#[derive(Debug, Clone)]
pub enum CompiledPredicate {
    Domain(u32),
    DestinationIp(std::sync::Arc<IpMatcher>),
    SourceIp(std::sync::Arc<IpMatcher>),
    DestinationPort(Vec<PortRange>),
    SourcePort(Vec<PortRange>),
    Protocol(u8),
    IpVersion(u8),
    Dscp(Vec<u8>),
    ProcessName(Vec<String>),
    Mac(Vec<[u8; 6]>),
    /// Clash mode ids (indices in the effective mode list).
    ClashMode(Vec<u8>),
    /// Inbound listener tags (userspace inbound traffic only).
    Inbound(Vec<String>),
    /// Normalized inbound listener types (userspace inbound traffic only).
    InboundType(Vec<String>),
    /// Authenticated inbound user names (userspace inbound traffic only).
    AuthUser(Vec<String>),
    /// Process numeric user IDs (`user_id` / `uid`).
    UserId(Vec<u32>),
    /// Android multi-user profile IDs (`android_user`, or `user_id / 100_000`).
    AndroidUser(Vec<u32>),
    /// Android application package names (`package_name`).
    PackageName(Vec<String>),
    /// Native `sing-box` binary `.srs` rule-set matchers `(tag, compiled_srs)` plus
    /// `ip_cidr_match_source` modifier.
    RuleSet {
        sets: Vec<(String, Arc<crate::srs::SrsRuleSet>)>,
        ip_cidr_match_source: bool,
    },
}

/// Immutable IP matcher retaining the source nets for compiler lowering and a trie for lookup.
#[derive(Debug, Clone)]
pub struct IpMatcher {
    nets: Vec<IpNet>,
    trie: Arc<BinaryLpmTrie>,
}

impl IpMatcher {
    pub fn new(nets: Vec<IpNet>) -> Self {
        let trie = Arc::new(BinaryLpmTrie::from_nets(&nets));
        Self { nets, trie }
    }

    pub fn nets(&self) -> &[IpNet] {
        &self.nets
    }

    pub fn matches(&self, ip: &IpAddr) -> bool {
        self.trie.matches(ip)
    }

    pub fn trie(&self) -> &Arc<BinaryLpmTrie> {
        &self.trie
    }
}

/// Hands out one matcher per exact ordered network list. Equal lists build
/// identical tries, so any holder's matcher is interchangeable.
#[derive(Default)]
pub struct SharedMatchers {
    hasher: std::hash::RandomState,
    /// Buckets by list hash: the interned lists stay in their matchers.
    ip: std::collections::HashMap<u64, Vec<Arc<IpMatcher>>>,
    /// Keyed by selector name, which pins content only within one build's
    /// assets, so these are never offered across builds.
    geosite: std::collections::HashMap<String, Arc<GeositeMatcher>>,
    /// Decoded `sing-box` `.srs` / inline / source rule-sets keyed by tag,
    /// shared across traffic and DNS routers built in the same compilation.
    rule_sets: std::collections::HashMap<String, Arc<crate::srs::SrsRuleSet>>,
}

impl SharedMatchers {
    pub fn ip(&mut self, nets: Vec<IpNet>) -> Arc<IpMatcher> {
        let known = self
            .ip
            .entry(self.hasher.hash_one(nets.as_slice()))
            .or_default();
        if let Some(matcher) = known.iter().find(|matcher| matcher.nets() == nets) {
            return Arc::clone(matcher);
        }
        let matcher = Arc::new(IpMatcher::new(nets));
        known.push(Arc::clone(&matcher));
        matcher
    }

    /// One matcher per selector (a category plus its attribute filter).
    pub fn geosite<'a: 'b, 'b>(
        &mut self,
        code: &str,
        expand: impl FnOnce() -> Vec<&'b GeositeDomain<'a>>,
    ) -> Arc<GeositeMatcher> {
        let matcher = self
            .geosite
            .entry(super::geo::normalize_geosite_selector(code));
        Arc::clone(matcher.or_insert_with(|| Arc::new(GeositeMatcher::build(expand()))))
    }

    pub fn has_geosite(&self, code: &str) -> bool {
        self.geosite
            .contains_key(&super::geo::normalize_geosite_selector(code))
    }

    /// DNS answer matching needs only the trie; the nets stay in this build-local registry.
    pub fn trie(&mut self, nets: Vec<IpNet>) -> Arc<BinaryLpmTrie> {
        Arc::clone(self.ip(nets).trie())
    }

    /// Load and cache `route.rule_set` entries once per build so traffic and
    /// DNS routers share the same `Arc<SrsRuleSet>` allocations.
    pub fn load_rule_sets(
        &mut self,
        configs: &[honk_config::routing::RuleSetConfig],
    ) -> anyhow::Result<std::collections::HashMap<String, Arc<crate::srs::SrsRuleSet>>> {
        if configs.is_empty() {
            return Ok(std::collections::HashMap::new());
        }
        if self.rule_sets.is_empty() {
            self.rule_sets = crate::load_srs_rule_sets(configs)?;
        }
        Ok(self.rule_sets.clone())
    }

    /// Look up a previously loaded `route.rule_set` by tag.
    pub fn rule_set(&self, tag: &str) -> Option<Arc<crate::srs::SrsRuleSet>> {
        self.rule_sets.get(tag).cloned()
    }

    /// Offers live matchers so a rebuild keeps them for unchanged network lists.
    pub fn offer<'a>(&mut self, matchers: impl IntoIterator<Item = &'a Arc<IpMatcher>>) {
        for matcher in matchers {
            let known = self
                .ip
                .entry(self.hasher.hash_one(matcher.nets()))
                .or_default();
            if !known.iter().any(|known| known.nets() == matcher.nets()) {
                known.push(Arc::clone(matcher));
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub fn contains(&self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }
}
