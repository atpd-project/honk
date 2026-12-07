//! Domain predicate matchers, geosite expansion matcher, and their build-local interner.

use super::bounded_any;
use honk_ebpf_common::ROUTING_FACT_CAPACITY;
use regex::Regex;
use std::borrow::Cow;
use std::sync::Arc;

/// A decoded geosite entry, borrowing its text from the asset when it is
/// valid UTF-8.
#[derive(Debug, Clone)]
pub(crate) enum GeositeDomain<'a> {
    Full(Cow<'a, str>),
    Domain(Cow<'a, str>),
    Keyword(Cow<'a, str>),
    /// Pattern text, compiled only into the matcher's shared `RegexSet`.
    Regex(Cow<'a, str>),
}

/// Sorted, deduplicated UTF-8 byte arena for exact/suffix domain lookup.
///
/// Packs all unique domains into two heap allocations (`bytes` + `ends`) rather
/// than one heap-allocated `String` and hash slot per domain.
#[derive(Debug, Clone, Default)]
pub(crate) struct CompactDomainSet {
    bytes: Box<[u8]>,
    ends: Box<[u32]>,
}

impl CompactDomainSet {
    pub(crate) fn from_vec<S: AsRef<str> + Ord>(mut items: Vec<S>) -> Self {
        if items.is_empty() {
            return Self::default();
        }
        items.sort_unstable();
        items.dedup();
        let total_bytes: usize = items.iter().map(|item| item.as_ref().len()).sum();
        assert!(
            u32::try_from(total_bytes).is_ok(),
            "domain arena exceeds 4 GiB"
        );
        let mut bytes = Vec::with_capacity(total_bytes);
        let mut ends = Vec::with_capacity(items.len());
        for item in items {
            bytes.extend_from_slice(item.as_ref().as_bytes());
            ends.push(bytes.len() as u32);
        }
        Self {
            bytes: bytes.into_boxed_slice(),
            ends: ends.into_boxed_slice(),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    pub(crate) fn contains(&self, domain: &str) -> bool {
        let needle = domain.as_bytes();
        let mut lo = 0usize;
        let mut hi = self.ends.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let start = if mid == 0 {
                0
            } else {
                self.ends[mid - 1] as usize
            };
            let end = self.ends[mid] as usize;
            match self.bytes[start..end].cmp(needle) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return true,
            }
        }
        false
    }

    /// Dot-boundary suffix walk: check the host itself, then each parent label.
    pub(crate) fn contains_dot_suffix(&self, domain: &str) -> bool {
        if self.is_empty() {
            return false;
        }
        let mut d = domain;
        loop {
            if self.contains(d) {
                return true;
            }
            match d.find('.') {
                Some(i) => d = &d[i + 1..],
                None => break,
            }
        }
        false
    }
}

/// Many regex predicates combined into one `RegexSet` automaton so per-pattern
/// engine and thread-cache overhead is paid once instead of per entry.
#[derive(Debug, Clone, Default)]
pub(crate) struct CompiledRegexSet {
    set: Option<regex::RegexSet>,
    overflow: Box<[Regex]>,
}

impl CompiledRegexSet {
    pub(crate) fn build<'a>(patterns: impl IntoIterator<Item = &'a str>) -> anyhow::Result<Self> {
        let collected: Vec<&'a str> = patterns.into_iter().collect();
        if collected.is_empty() {
            return Ok(Self::default());
        }
        if let Ok(set) = regex::RegexSet::new(&collected) {
            return Ok(Self {
                set: Some(set),
                overflow: Box::new([]),
            });
        }
        // Fallback if combined RegexSet exceeds size limits: compile individually.
        let overflow = collected
            .into_iter()
            .map(|p| {
                Regex::new(p).map_err(|error| anyhow::anyhow!("Invalid regex '{}': {}", p, error))
            })
            .collect::<anyhow::Result<Vec<_>>>()?
            .into_boxed_slice();
        Ok(Self {
            set: None,
            overflow,
        })
    }

    /// Geosite assets may carry patterns this engine rejects; like any other
    /// malformed entry they are skipped with a warning.
    fn build_skipping_invalid(patterns: Vec<&str>) -> Self {
        if let Ok(set) = Self::build(patterns.iter().copied()) {
            return set;
        }
        let valid: Vec<&str> = patterns
            .into_iter()
            .filter(|pattern| match Regex::new(pattern) {
                Ok(_) => true,
                Err(error) => {
                    tracing::warn!("skipping invalid geosite regex '{}': {}", pattern, error);
                    false
                }
            })
            .collect();
        Self::build(valid).unwrap_or_default()
    }

    pub(crate) fn is_match_bounded<const BOUNDED: bool>(
        &self,
        domain: &str,
        deadline: Option<std::time::Instant>,
    ) -> bool {
        if BOUNDED && deadline.is_some_and(|end| std::time::Instant::now() >= end) {
            return false;
        }
        self.set.as_ref().is_some_and(|set| set.is_match(domain))
            || bounded_any::<BOUNDED, _>(&self.overflow, deadline, |re| re.is_match(domain))
    }

    pub(crate) fn is_match(&self, domain: &str) -> bool {
        self.is_match_bounded::<false>(domain, None)
    }
}

/// Fast matcher over a compiled geosite domain list.
///
/// Lookup semantics mirror the historical per-entry `match_geosite_domain`:
/// `Full` is a case-insensitive exact match, `Domain` matches the host itself
/// or any dot-boundary sub-domain (case-insensitive), `Keyword` is a
/// case-sensitive substring match, and `Regex` runs against the original
/// (non-lowercased) domain.
#[derive(Debug, Clone, Default)]
pub(crate) struct GeositeMatcher {
    /// Exact host names, stored lowercased.
    full: CompactDomainSet,
    /// Dot-boundary suffixes, stored lowercased.
    suffix: CompactDomainSet,
    /// Case-sensitive substring automaton for keywords.
    keyword_ac: Option<aho_corasick::AhoCorasick>,
    /// Combined regular expressions (matched against the original domain).
    regex: CompiledRegexSet,
}

impl GeositeMatcher {
    pub(crate) fn build<'a: 'b, 'b>(
        domains: impl IntoIterator<Item = &'b GeositeDomain<'a>>,
    ) -> Self {
        let mut full = Vec::new();
        let mut suffix = Vec::new();
        let mut keywords: Vec<&str> = Vec::new();
        let mut regex_patterns: Vec<&str> = Vec::new();
        for d in domains {
            match d {
                GeositeDomain::Full(v) => full.push(lowercase(v)),
                GeositeDomain::Domain(v) => suffix.push(lowercase(v)),
                GeositeDomain::Keyword(v) => keywords.push(v),
                GeositeDomain::Regex(pattern) => regex_patterns.push(pattern),
            }
        }
        let regex = CompiledRegexSet::build_skipping_invalid(regex_patterns);
        Self {
            full: CompactDomainSet::from_vec(full),
            suffix: CompactDomainSet::from_vec(suffix),
            keyword_ac: (!keywords.is_empty())
                .then(|| aho_corasick::AhoCorasick::new(&keywords).ok())
                .flatten(),
            regex,
        }
    }

    pub(crate) fn matches(&self, domain: &str) -> bool {
        self.matches_bounded::<false>(domain, &lowercase(domain), None)
    }

    fn matches_bounded<const BOUNDED: bool>(
        &self,
        domain: &str,
        lower: &str,
        deadline: Option<std::time::Instant>,
    ) -> bool {
        if self.full.contains(lower) || self.suffix.contains_dot_suffix(lower) {
            return true;
        }
        if let Some(ac) = &self.keyword_ac
            && ac.is_match(domain)
        {
            return true;
        }
        self.regex.is_match_bounded::<BOUNDED>(domain, deadline)
    }
}

pub(super) type DomainMatcherKey = Vec<(u8, String)>;

/// One `domain(...)` call. Every entry, including expanded geosite codes, is
/// an alternative: dae ORs the arguments of a single call.
#[derive(Debug, Clone)]
pub(super) struct DomainMatcher {
    exact: CompactDomainSet,
    patterns: CompiledRegexSet,
    suffixes: Box<[Box<str>]>,
    keywords: Box<[Box<str>]>,
    /// One matcher per configured selector, matched as their union.
    pub(super) geosite: Box<[Arc<GeositeMatcher>]>,
}

impl DomainMatcher {
    pub(super) fn new(
        domains: &[String],
        suffixes: &[String],
        keywords: &[String],
        regexes: &[String],
        geosite_selectors: &[String],
        matchers: Vec<Arc<GeositeMatcher>>,
    ) -> anyhow::Result<(DomainMatcherKey, Self)> {
        let mut exact = Vec::with_capacity(domains.len());
        let mut pattern_strings = Vec::with_capacity(regexes.len() + domains.len());
        let mut pattern_keys = Vec::with_capacity(regexes.len() + domains.len());
        for pattern in regexes {
            // Validate individually so invalid regexes keep their exact error diagnostic.
            let compiled = Regex::new(pattern)
                .map_err(|error| anyhow::anyhow!("Invalid regex '{}': {}", pattern, error))?;
            pattern_keys.push((0, compiled.as_str().to_owned()));
            pattern_strings.push(pattern.clone());
        }
        for wildcard in domains {
            if wildcard.contains(['*', '?']) {
                let re_str = glob_to_regex(wildcard);
                let compiled = Regex::new(&re_str).map_err(|error| {
                    anyhow::anyhow!("Invalid pattern '{}': {}", wildcard, error)
                })?;
                pattern_keys.push((0, compiled.as_str().to_owned()));
                pattern_strings.push(re_str);
            } else {
                // Keep exact fingerprint key compatibility while avoiding a Regex DFA per literal.
                pattern_keys.push((0, glob_to_regex(wildcard)));
                exact.push(wildcard.to_owned());
            }
        }
        let patterns = CompiledRegexSet::build(pattern_strings.iter().map(String::as_str))?;
        let mut key = pattern_keys
            .into_iter()
            .chain(suffixes.iter().cloned().map(|value| (1, value)))
            .chain(keywords.iter().cloned().map(|value| (2, value)))
            .chain(
                geosite_selectors
                    .iter()
                    .map(|selector| (7, super::geo::normalize_geosite_selector(selector))),
            )
            .collect::<Vec<_>>();
        key.sort();
        key.dedup();
        Ok((
            key,
            Self {
                exact: CompactDomainSet::from_vec(exact),
                patterns,
                suffixes: suffixes.iter().map(|s| s.as_str().into()).collect(),
                keywords: keywords.iter().map(|s| s.as_str().into()).collect(),
                geosite: matchers.into_boxed_slice(),
            },
        ))
    }

    pub(super) fn matches(&self, domain: &str) -> bool {
        self.matches_bounded::<false>(domain, None)
    }

    pub(super) fn matches_bounded<const BOUNDED: bool>(
        &self,
        domain: &str,
        deadline: Option<std::time::Instant>,
    ) -> bool {
        (!self.exact.is_empty() && self.exact.contains(domain))
            || self.patterns.is_match_bounded::<BOUNDED>(domain, deadline)
            || bounded_any::<BOUNDED, _>(&self.suffixes, deadline, |suffix| {
                domain.ends_with(suffix.as_ref())
            })
            || bounded_any::<BOUNDED, _>(&self.keywords, deadline, |keyword| {
                domain.contains(keyword.as_ref())
            })
            || (!self.geosite.is_empty() && {
                let lower = lowercase(domain);
                bounded_any::<BOUNDED, _>(&self.geosite, deadline, |matcher| {
                    matcher.matches_bounded::<BOUNDED>(domain, &lower, deadline)
                })
            })
    }
}

/// Geosite sets are stored lowercased; query names almost always already are.
pub(super) fn lowercase(domain: &str) -> std::borrow::Cow<'_, str> {
    if domain
        .bytes()
        .any(|b| b.is_ascii_uppercase() || !b.is_ascii())
    {
        std::borrow::Cow::Owned(domain.to_lowercase())
    } else {
        std::borrow::Cow::Borrowed(domain)
    }
}

/// Keys are read only by interning and the policy fingerprint, so the built
/// router keeps just `matchers`.
#[derive(Debug, Default)]
pub(super) struct DomainRegistry {
    pub(super) keys: Vec<DomainMatcherKey>,
    pub(super) matchers: Vec<DomainMatcher>,
}

impl DomainRegistry {
    pub(super) fn intern(
        &mut self,
        (key, matcher): (DomainMatcherKey, DomainMatcher),
    ) -> anyhow::Result<u32> {
        if let Some(id) = self.keys.iter().position(|candidate| *candidate == key) {
            return Ok(id as u32);
        }
        anyhow::ensure!(
            self.matchers.len() < ROUTING_FACT_CAPACITY,
            "routing policy has more than {ROUTING_FACT_CAPACITY} domain predicates"
        );
        let id = self.matchers.len() as u32;
        self.keys.push(key);
        self.matchers.push(matcher);
        Ok(id)
    }
}

pub(super) fn glob_to_regex(pattern: &str) -> String {
    let mut re = String::from("^");
    for ch in pattern.chars() {
        match ch {
            '*' => re.push_str(".*"),
            '?' => re.push('.'),
            '.' | '+' | '(' | ')' | '|' | '^' | '$' | '{' | '}' | '[' | ']' | '\\' => {
                re.push('\\');
                re.push(ch);
            }
            c => re.push(c),
        }
    }
    re.push('$');
    re
}
