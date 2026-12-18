//! Domain predicate matchers and their build-local interner.

use super::bounded_any;
use honk_ebpf_common::ROUTING_FACT_CAPACITY;
use regex::Regex;

/// Sorted, deduplicated UTF-8 byte arena for exact/suffix domain lookup.
///
/// Packs all unique domains into two heap allocations (`bytes` + `ends`) rather
/// than one heap-allocated `String` and hash slot per domain.
#[derive(Debug, Clone, Default)]
pub struct CompactDomainSet {
    bytes: Box<[u8]>,
    ends: Box<[u32]>,
}

impl CompactDomainSet {
    pub fn from_vec<S: AsRef<str> + Ord>(mut items: Vec<S>) -> Self {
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

    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    pub fn contains(&self, domain: &str) -> bool {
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
    pub fn contains_dot_suffix(&self, domain: &str) -> bool {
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
pub struct CompiledRegexSet {
    set: Option<regex::RegexSet>,
    overflow: Box<[Regex]>,
}

impl CompiledRegexSet {
    pub fn build<'a>(patterns: impl IntoIterator<Item = &'a str>) -> anyhow::Result<Self> {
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

    pub fn is_match_bounded<const BOUNDED: bool>(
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

    pub fn is_match(&self, domain: &str) -> bool {
        self.is_match_bounded::<false>(domain, None)
    }
}

pub(super) type DomainMatcherKey = Vec<(u8, String)>;

/// One `domain(...)` call. Every entry is an alternative.
#[derive(Debug, Clone)]
pub(super) struct DomainMatcher {
    exact: CompactDomainSet,
    patterns: CompiledRegexSet,
    suffixes: Box<[Box<str>]>,
    keywords: Box<[Box<str>]>,
}

impl DomainMatcher {
    pub(super) fn new(
        domains: &[String],
        suffixes: &[String],
        keywords: &[String],
        regexes: &[String],
    ) -> anyhow::Result<(DomainMatcherKey, Self)> {
        let mut exact = Vec::with_capacity(domains.len());
        let mut pattern_strings = Vec::with_capacity(regexes.len() + domains.len());
        let mut pattern_keys = Vec::with_capacity(regexes.len() + domains.len());
        // The set build names an invalid pattern, so nothing is compiled twice.
        for pattern in regexes {
            pattern_keys.push((0, pattern.clone()));
            pattern_strings.push(pattern.clone());
        }
        for wildcard in domains {
            let re_str = glob_to_regex(wildcard);
            if wildcard.contains(['*', '?']) {
                pattern_strings.push(re_str.clone());
            } else {
                // Keep exact fingerprint key compatibility while avoiding a Regex DFA per literal.
                exact.push(wildcard.to_owned());
            }
            pattern_keys.push((0, re_str));
        }
        let patterns = CompiledRegexSet::build(pattern_strings.iter().map(String::as_str))?;
        let mut key = pattern_keys
            .into_iter()
            .chain(suffixes.iter().cloned().map(|value| (1, value)))
            .chain(keywords.iter().cloned().map(|value| (2, value)))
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
