//! Native `sing-box` binary rule-set (`.srs` v1–v4) decoder, encoder, and
//! runtime matcher.
//!
//! Wire format matches `github.com/sagernet/sing-box/common/srs` and
//! `github.com/sagernet/sing/common/domain` bit-for-bit:
//! - 3-byte magic `SRS` (`[0x53, 0x52, 0x53]`) + 1-byte version (`1..=4`)
//! - zlib stream containing `uvarint` rule count + headless Default/Logical rules
//! - Succinct LOUDS trie for domain / domain_suffix / AdGuard domain matching
//! - Sorted inclusive IPv4/IPv6 range sets for O(log N) CIDR matching

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use anyhow::{Context, Result, bail};
use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use regex::Regex;

/// Magic header for `sing-box` binary `.srs` files (`"SRS"`).
pub const SRS_MAGIC: [u8; 3] = *b"SRS";
/// Latest supported `.srs` format version.
pub const SRS_MAX_VERSION: u8 = 4;
/// Upper bound on decompressed `.srs` payload size (64 MiB) to prevent zip bombs.
const MAX_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;
/// Maximum logical rule nesting depth (matches `sing-box` `maxLogicalRuleDepth`).
const MAX_LOGICAL_DEPTH: usize = 100;
/// Maximum AdGuard wildcard recursion depth (matches `sing` `maxDepth`).
const MAX_ADGUARD_DEPTH: usize = 100;

const PREFIX_LABEL: u8 = b'\r';
const ROOT_LABEL: u8 = b'\n';
const ANY_LABEL: u8 = b'*';
const SUFFIX_LABEL: u8 = 0x08; // '\b'

const ITEM_QUERY_TYPE: u8 = 0;
const ITEM_NETWORK: u8 = 1;
const ITEM_DOMAIN: u8 = 2;
const ITEM_DOMAIN_KEYWORD: u8 = 3;
const ITEM_DOMAIN_REGEX: u8 = 4;
const ITEM_SOURCE_IP_CIDR: u8 = 5;
const ITEM_IP_CIDR: u8 = 6;
const ITEM_SOURCE_PORT: u8 = 7;
const ITEM_SOURCE_PORT_RANGE: u8 = 8;
const ITEM_PORT: u8 = 9;
const ITEM_PORT_RANGE: u8 = 10;
const ITEM_PROCESS_NAME: u8 = 11;
const ITEM_PROCESS_PATH: u8 = 12;
const ITEM_PACKAGE_NAME: u8 = 13;
const ITEM_WIFI_SSID: u8 = 14;
const ITEM_WIFI_BSSID: u8 = 15;
const ITEM_ADGUARD_DOMAIN: u8 = 16;
const ITEM_PROCESS_PATH_REGEX: u8 = 17;
const ITEM_NETWORK_TYPE: u8 = 18;
const ITEM_NETWORK_IS_EXPENSIVE: u8 = 19;
const ITEM_NETWORK_IS_CONSTRAINED: u8 = 20;
const ITEM_NETWORK_INTERFACE_ADDRESS: u8 = 21;
const ITEM_DEFAULT_INTERFACE_ADDRESS: u8 = 22;
const ITEM_PACKAGE_NAME_REGEX: u8 = 23;
const ITEM_FINAL: u8 = 0xFF;

/// Summary metadata describing which matcher classes are present in a rule-set
/// (mirroring `sing-box` `adapter.RuleSetMetadata`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RuleSetMetadata {
    pub contains_ip_rule: bool,
    pub contains_domain_rule: bool,
    pub contains_process_rule: bool,
    pub contains_wifi_rule: bool,
    pub rule_count: usize,
}

/// Decoded `sing-box` binary rule-set ready for zero-copy runtime matching.
#[derive(Debug, Clone)]
pub struct SrsRuleSet {
    pub version: u8,
    pub rules: Vec<SrsHeadlessRule>,
}

/// Logical combinator for [`SrsLogicalRule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SrsLogicalMode {
    And,
    Or,
}

/// One headless rule inside an `.srs` rule-set.
#[derive(Debug, Clone)]
pub enum SrsHeadlessRule {
    Default(Box<SrsDefaultRule>),
    Logical(SrsLogicalRule),
}

/// Logical rule combining child headless rules.
#[derive(Debug, Clone)]
pub struct SrsLogicalRule {
    pub mode: SrsLogicalMode,
    pub rules: Vec<SrsHeadlessRule>,
    pub invert: bool,
}

/// Inclusive port range (`start..=end`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

/// Default headless rule containing orthogonal matcher items (ANDed together).
#[derive(Debug, Clone, Default)]
pub struct SrsDefaultRule {
    pub query_type: Vec<u16>,
    pub network: Vec<String>,
    pub domain: Option<SuccinctDomainMatcher>,
    pub domain_keyword: Vec<String>,
    pub domain_regex_raw: Vec<String>,
    pub domain_regex: Vec<Regex>,
    pub source_ip_set: Option<SrsIpSet>,
    pub ip_set: Option<SrsIpSet>,
    pub source_port: Vec<u16>,
    pub source_port_range_raw: Vec<String>,
    pub source_port_range: Vec<PortRange>,
    pub port: Vec<u16>,
    pub port_range_raw: Vec<String>,
    pub port_range: Vec<PortRange>,
    pub process_name: Vec<String>,
    pub process_path: Vec<String>,
    pub process_path_regex_raw: Vec<String>,
    pub process_path_regex: Vec<Regex>,
    pub package_name: Vec<String>,
    pub package_name_regex_raw: Vec<String>,
    pub package_name_regex: Vec<Regex>,
    pub wifi_ssid: Vec<String>,
    pub wifi_bssid: Vec<String>,
    pub adguard_domain: Option<AdGuardDomainMatcher>,
    pub network_type: Vec<u8>,
    pub network_is_expensive: bool,
    pub network_is_constrained: bool,
    pub network_interface_address: BTreeMap<u8, Vec<IpNet>>,
    pub default_interface_address: Vec<IpNet>,
    pub invert: bool,
}

/// Flow/request attributes evaluated against an [`SrsRuleSet`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SrsMatchInput<'a> {
    pub query_type: Option<u16>,
    pub network: Option<&'a str>,
    pub domain: Option<&'a str>,
    pub src_ip: Option<IpAddr>,
    pub dst_ip: Option<IpAddr>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub process_name: Option<&'a str>,
    pub process_path: Option<&'a str>,
    pub package_name: Option<&'a str>,
}

impl SrsRuleSet {
    /// Load and decode a binary `.srs` file from disk.
    pub fn from_file(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path)
            .with_context(|| format!("failed to read .srs rule-set {}", path.display()))?;
        Self::from_bytes(&bytes)
            .with_context(|| format!("failed to decode .srs rule-set {}", path.display()))
    }

    /// Decode a binary `.srs` rule-set from raw bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 4 {
            bail!("truncated .srs header ({} bytes)", bytes.len());
        }
        if bytes[..3] != SRS_MAGIC {
            bail!("invalid sing-box .srs magic header");
        }
        let version = bytes[3];
        if version == 0 || version > SRS_MAX_VERSION {
            bail!("unsupported sing-box .srs version: {version}");
        }

        let mut decoder = ZlibDecoder::new(&bytes[4..]).take((MAX_DECOMPRESSED_BYTES + 1) as u64);
        let mut decompressed = Vec::new();
        decoder
            .read_to_end(&mut decompressed)
            .context("failed to decompress .srs zlib payload")?;
        if decompressed.len() > MAX_DECOMPRESSED_BYTES {
            bail!(".srs decompressed payload exceeds {MAX_DECOMPRESSED_BYTES} bytes");
        }

        let mut cursor = BinCursor::new(&decompressed);
        let rules = decode_rules_with_blobs(&mut cursor, &mut InlineBlobSource)?;
        Ok(Self { version, rules })
    }

    /// Encode this rule-set into `sing-box`-compatible binary `.srs` bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        if self.version == 0 || self.version > SRS_MAX_VERSION {
            bail!("unsupported sing-box .srs version: {}", self.version);
        }
        let mut payload = Vec::new();
        encode_rules_with_blobs(&mut payload, &self.rules, &mut InlineBlobSink)?;

        let mut out = Vec::with_capacity(payload.len() / 2 + 16);
        out.extend_from_slice(&SRS_MAGIC);
        out.push(self.version);
        let mut encoder = ZlibEncoder::new(out, Compression::best());
        encoder.write_all(&payload)?;
        Ok(encoder.finish()?)
    }

    /// Compute summary metadata across all headless rules (including nested logical rules).
    pub fn metadata(&self) -> RuleSetMetadata {
        let mut meta = RuleSetMetadata {
            rule_count: self.rules.len(),
            ..Default::default()
        };
        for rule in &self.rules {
            rule.collect_metadata(&mut meta);
        }
        meta
    }

    /// Return `true` if any headless rule in the rule-set matches `input`.
    pub fn matches(&self, input: &SrsMatchInput<'_>) -> bool {
        self.rules.iter().any(|rule| rule.matches(input))
    }

    /// Collect all destination IP CIDRs present across non-inverted default rules.
    pub fn collect_dst_cidrs(&self) -> Vec<IpNet> {
        let mut out = Vec::new();
        for rule in &self.rules {
            rule.collect_dst_cidrs(&mut out);
        }
        out
    }

    /// If every rule in this rule-set is a non-inverted pure destination-IP CIDR
    /// rule (e.g. `geoip-cn.srs`), return the combined CIDRs so the router can
    /// lower it directly to `CompiledPredicate::DestinationIp` (kernel eBPF LPM).
    pub fn pure_dst_ip_cidrs(&self) -> Option<Vec<IpNet>> {
        if self.rules.is_empty() {
            return None;
        }
        let mut out = Vec::new();
        for rule in &self.rules {
            let SrsHeadlessRule::Default(r) = rule else {
                return None;
            };
            if !r.is_pure_dst_ip() {
                return None;
            }
            if let Some(ip_set) = &r.ip_set {
                out.extend(ip_set.to_cidrs());
            }
        }
        if out.is_empty() { None } else { Some(out) }
    }

    /// Parse a `sing-box` plain JSON source rule-set (`format: "source"`).
    pub fn from_source_json(json_str: &str) -> Result<Self> {
        let root: serde_json::Value =
            serde_json::from_str(json_str).context("failed to parse source rule-set JSON")?;
        let obj = root
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("source rule-set must be a JSON object"))?;
        let version = obj
            .get("version")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(3);
        if version == 0 || version > u64::from(SRS_MAX_VERSION) {
            bail!("unsupported source rule-set version: {version}");
        }
        let raw_rules = obj
            .get("rules")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| anyhow::anyhow!("source rule-set missing 'rules' array"))?;
        let mut rules = Vec::with_capacity(raw_rules.len());
        for (idx, raw) in raw_rules.iter().enumerate() {
            rules.push(
                parse_json_headless_rule(raw, 0)
                    .with_context(|| format!("parse source rule[{idx}]"))?,
            );
        }
        Ok(Self {
            version: version as u8,
            rules,
        })
    }

    /// Compile inline headless rules (`type: "inline"`, `rules: [...]`).
    pub fn from_inline_rules(raw_rules: &[serde_json::Value]) -> Result<Self> {
        let mut rules = Vec::with_capacity(raw_rules.len());
        for (idx, raw) in raw_rules.iter().enumerate() {
            rules.push(
                parse_json_headless_rule(raw, 0)
                    .with_context(|| format!("parse inline rule[{idx}]"))?,
            );
        }
        Ok(Self { version: 3, rules })
    }
}

impl SrsHeadlessRule {
    pub fn matches(&self, input: &SrsMatchInput<'_>) -> bool {
        match self {
            Self::Default(rule) => rule.matches(input),
            Self::Logical(rule) => rule.matches(input),
        }
    }

    fn collect_metadata(&self, meta: &mut RuleSetMetadata) {
        match self {
            Self::Default(rule) => {
                if rule.ip_set.is_some() || rule.source_ip_set.is_some() {
                    meta.contains_ip_rule = true;
                }
                if rule.domain.is_some()
                    || !rule.domain_keyword.is_empty()
                    || !rule.domain_regex.is_empty()
                    || rule.adguard_domain.is_some()
                {
                    meta.contains_domain_rule = true;
                }
                if !rule.process_name.is_empty()
                    || !rule.process_path.is_empty()
                    || !rule.process_path_regex.is_empty()
                    || !rule.package_name.is_empty()
                    || !rule.package_name_regex.is_empty()
                {
                    meta.contains_process_rule = true;
                }
                if !rule.wifi_ssid.is_empty() || !rule.wifi_bssid.is_empty() {
                    meta.contains_wifi_rule = true;
                }
            }
            Self::Logical(rule) => {
                for child in &rule.rules {
                    child.collect_metadata(meta);
                }
            }
        }
    }

    fn collect_dst_cidrs(&self, out: &mut Vec<IpNet>) {
        match self {
            Self::Default(rule) if !rule.invert => {
                if let Some(ip_set) = &rule.ip_set {
                    out.extend(ip_set.to_cidrs());
                }
            }
            Self::Default(_) => {}
            Self::Logical(rule) if !rule.invert => {
                for child in &rule.rules {
                    child.collect_dst_cidrs(out);
                }
            }
            Self::Logical(_) => {}
        }
    }
}

impl SrsLogicalRule {
    pub fn matches(&self, input: &SrsMatchInput<'_>) -> bool {
        let matched = match self.mode {
            SrsLogicalMode::And => {
                !self.rules.is_empty() && self.rules.iter().all(|r| r.matches(input))
            }
            SrsLogicalMode::Or => self.rules.iter().any(|r| r.matches(input)),
        };
        if self.invert { !matched } else { matched }
    }
}

impl SrsDefaultRule {
    fn is_pure_dst_ip(&self) -> bool {
        !self.invert
            && self.ip_set.is_some()
            && self.query_type.is_empty()
            && self.network.is_empty()
            && self.domain.is_none()
            && self.domain_keyword.is_empty()
            && self.domain_regex.is_empty()
            && self.source_ip_set.is_none()
            && self.source_port.is_empty()
            && self.source_port_range.is_empty()
            && self.port.is_empty()
            && self.port_range.is_empty()
            && self.process_name.is_empty()
            && self.process_path.is_empty()
            && self.process_path_regex.is_empty()
            && self.package_name.is_empty()
            && self.package_name_regex.is_empty()
            && self.wifi_ssid.is_empty()
            && self.wifi_bssid.is_empty()
            && self.adguard_domain.is_none()
            && self.network_type.is_empty()
            && !self.network_is_expensive
            && !self.network_is_constrained
            && self.network_interface_address.is_empty()
            && self.default_interface_address.is_empty()
    }

    pub fn matches(&self, input: &SrsMatchInput<'_>) -> bool {
        let matched = self.matches_raw(input);
        if self.invert { !matched } else { matched }
    }

    fn matches_raw(&self, input: &SrsMatchInput<'_>) -> bool {
        let mut has_any = false;

        if !self.query_type.is_empty() {
            has_any = true;
            if !input
                .query_type
                .is_some_and(|qt| self.query_type.contains(&qt))
            {
                return false;
            }
        }

        if !self.network.is_empty() {
            has_any = true;
            if !input
                .network
                .is_some_and(|net| self.network.iter().any(|n| n.eq_ignore_ascii_case(net)))
            {
                return false;
            }
        }

        let has_domain_pred = self.domain.is_some()
            || !self.domain_keyword.is_empty()
            || !self.domain_regex.is_empty()
            || self.adguard_domain.is_some();
        if has_domain_pred {
            has_any = true;
            let Some(raw_domain) = input.domain else {
                return false;
            };
            let trimmed = raw_domain.trim_end_matches('.');
            let normalized: Cow<'_, str> = if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
                Cow::Owned(trimmed.to_ascii_lowercase())
            } else {
                Cow::Borrowed(trimmed)
            };
            let mut domain_ok = false;
            if let Some(matcher) = &self.domain
                && matcher.matches(normalized.as_ref())
            {
                domain_ok = true;
            }
            if !domain_ok
                && self
                    .domain_keyword
                    .iter()
                    .any(|kw| normalized.contains(kw.as_str()))
            {
                domain_ok = true;
            }
            if !domain_ok && self.domain_regex.iter().any(|re| re.is_match(&normalized)) {
                domain_ok = true;
            }
            if !domain_ok
                && let Some(ag) = &self.adguard_domain
                && ag.matches(normalized.as_ref())
            {
                domain_ok = true;
            }
            if !domain_ok {
                return false;
            }
        }

        if let Some(src_ips) = &self.source_ip_set {
            has_any = true;
            if !input.src_ip.is_some_and(|ip| src_ips.contains(ip)) {
                return false;
            }
        }

        if let Some(dst_ips) = &self.ip_set {
            has_any = true;
            if !input.dst_ip.is_some_and(|ip| dst_ips.contains(ip)) {
                return false;
            }
        }

        if !self.source_port.is_empty() || !self.source_port_range.is_empty() {
            has_any = true;
            let Some(p) = input.src_port else {
                return false;
            };
            let ok = self.source_port.contains(&p)
                || self
                    .source_port_range
                    .iter()
                    .any(|r| p >= r.start && p <= r.end);
            if !ok {
                return false;
            }
        }

        if !self.port.is_empty() || !self.port_range.is_empty() {
            has_any = true;
            let Some(p) = input.dst_port else {
                return false;
            };
            let ok = self.port.contains(&p)
                || self.port_range.iter().any(|r| p >= r.start && p <= r.end);
            if !ok {
                return false;
            }
        }

        if !self.process_name.is_empty() {
            has_any = true;
            if !input
                .process_name
                .is_some_and(|pn| self.process_name.iter().any(|p| p == pn))
            {
                return false;
            }
        }

        if !self.process_path.is_empty() || !self.process_path_regex.is_empty() {
            has_any = true;
            let Some(pp) = input.process_path else {
                return false;
            };
            let ok = self.process_path.iter().any(|p| p == pp)
                || self.process_path_regex.iter().any(|re| re.is_match(pp));
            if !ok {
                return false;
            }
        }

        if !self.package_name.is_empty() || !self.package_name_regex.is_empty() {
            has_any = true;
            let Some(pkg) = input.package_name else {
                return false;
            };
            let ok = self.package_name.iter().any(|p| p == pkg)
                || self.package_name_regex.iter().any(|re| re.is_match(pkg));
            if !ok {
                return false;
            }
        }

        has_any
    }
}

// ---------------------------------------------------------------------------
// Succinct LOUDS Trie (bit-exact with `github.com/sagernet/sing/common/domain`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub(crate) struct SuccinctSet {
    pub(crate) leaves: Vec<u64>,
    pub(crate) label_bitmap: Vec<u64>,
    pub(crate) labels: Vec<u8>,
    pub(crate) ranks: Vec<u32>,
    pub(crate) selects: Vec<u32>,
}

impl SuccinctSet {
    pub(crate) fn from_validated_parts(
        leaves: Vec<u64>,
        label_bitmap: Vec<u64>,
        labels: Vec<u8>,
        ranks: Vec<u32>,
        selects: Vec<u32>,
    ) -> Result<Self> {
        let (ones_count, zeros_count) = count_label_bitmap(&label_bitmap);
        if ones_count != zeros_count + 1 || labels.len() != zeros_count {
            bail!(
                "malformed succinct set (ones={ones_count}, zeros={zeros_count}, labels={})",
                labels.len()
            );
        }
        let leaves_words = (ones_count + 63) >> 6;
        if leaves.len() < leaves_words {
            bail!(
                "truncated succinct leaves (have {}, need {leaves_words})",
                leaves.len()
            );
        }
        let (expected_selects, expected_ranks) = build_select_rank(&label_bitmap);
        if ranks != expected_ranks || selects != expected_selects {
            bail!("corrupted succinct rank/select index tables");
        }
        Ok(Self {
            leaves,
            label_bitmap,
            labels,
            ranks,
            selects,
        })
    }
    fn from_sorted_keys(keys: &[String]) -> Self {
        let mut leaves = Vec::new();
        let mut label_bitmap = Vec::new();
        let mut labels = Vec::new();
        let mut l_idx = 0usize;

        let mut queue = vec![(0usize, keys.len(), 0usize)];
        let mut i = 0usize;
        while i < queue.len() {
            let (mut s, e, col) = queue[i];
            if s < e && col == keys[s].len() {
                s += 1;
                set_bit(&mut leaves, i);
            }
            let mut j = s;
            while j < e {
                let frm = j;
                let ch = keys[frm].as_bytes()[col];
                while j < e && keys[j].as_bytes()[col] == ch {
                    j += 1;
                }
                queue.push((frm, j, col + 1));
                labels.push(ch);
                ensure_bit_word(&mut label_bitmap, l_idx);
                l_idx += 1;
            }
            set_bit(&mut label_bitmap, l_idx);
            l_idx += 1;
            i += 1;
        }

        let (selects, ranks) = build_select_rank(&label_bitmap);
        let ones_count = ranks.last().copied().unwrap_or(0) as usize;
        let leaves_words = (ones_count + 63) >> 6;
        if leaves.len() < leaves_words {
            leaves.resize(leaves_words, 0);
        }
        Self {
            leaves,
            label_bitmap,
            labels,
            ranks,
            selects,
        }
    }

    fn read(cursor: &mut BinCursor<'_>) -> Result<Self> {
        let _version = cursor.read_u8("succinct version")?;
        let leaves_len = cursor.read_uvarint_usize("succinct leaves len")?;
        let mut leaves = cursor.read_u64_be_vec(leaves_len, "succinct leaves")?;
        let bm_len = cursor.read_uvarint_usize("succinct bitmap len")?;
        let label_bitmap = cursor.read_u64_be_vec(bm_len, "succinct bitmap")?;
        let labels_len = cursor.read_uvarint_usize("succinct labels len")?;
        let labels = cursor.read_bytes(labels_len, "succinct labels")?.to_vec();

        let (ones_count, zeros_count) = count_label_bitmap(&label_bitmap);
        if ones_count != zeros_count + 1 || labels.len() != zeros_count {
            bail!(
                "malformed succinct set (ones={ones_count}, zeros={zeros_count}, labels={})",
                labels.len()
            );
        }
        let leaves_words = (ones_count + 63) >> 6;
        if leaves.len() < leaves_words {
            leaves.resize(leaves_words, 0);
        }
        let (selects, ranks) = build_select_rank(&label_bitmap);
        Ok(Self {
            leaves,
            label_bitmap,
            labels,
            ranks,
            selects,
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        out.push(0);
        write_uvarint(out, self.leaves.len() as u64);
        for &w in &self.leaves {
            out.extend_from_slice(&w.to_be_bytes());
        }
        write_uvarint(out, self.label_bitmap.len() as u64);
        for &w in &self.label_bitmap {
            out.extend_from_slice(&w.to_be_bytes());
        }
        write_uvarint(out, self.labels.len() as u64);
        out.extend_from_slice(&self.labels);
    }

    #[inline]
    fn get_label_bit(&self, idx: usize) -> bool {
        let word = idx >> 6;
        word >= self.label_bitmap.len() || (self.label_bitmap[word] & (1u64 << (idx & 63))) != 0
    }

    #[inline]
    fn get_leaf_bit(&self, idx: usize) -> bool {
        let word = idx >> 6;
        word < self.leaves.len() && (self.leaves[word] & (1u64 << (idx & 63))) != 0
    }

    #[inline]
    fn count_zeros(&self, i: usize) -> usize {
        let word_i = i >> 6;
        let bit_j = i & 63;
        let ones = if word_i < self.label_bitmap.len() {
            let mask = if bit_j == 0 { 0 } else { (1u64 << bit_j) - 1 };
            self.ranks[word_i] as usize + (self.label_bitmap[word_i] & mask).count_ones() as usize
        } else {
            *self.ranks.last().unwrap_or(&0) as usize
        };
        i.saturating_sub(ones)
    }

    #[inline]
    fn select_ith_one(&self, i: usize) -> usize {
        let mut word_i = (self.selects[i >> 5] as usize) >> 6;
        while word_i + 1 < self.ranks.len() && (self.ranks[word_i + 1] as usize) <= i {
            word_i += 1;
        }
        let mut rem = i - self.ranks[word_i] as usize;
        let mut w = self.label_bitmap[word_i];
        while rem > 0 {
            w &= w - 1;
            rem -= 1;
        }
        (word_i << 6) + w.trailing_zeros() as usize
    }

    fn keys(&self) -> Vec<String> {
        let mut result = Vec::new();
        let mut current = Vec::new();
        if self.get_leaf_bit(0) {
            result.push(String::new());
        }
        let mut stack = vec![(0usize, 0usize)];
        while let Some((node_id, bm_idx)) = stack.last_mut() {
            if self.get_label_bit(*bm_idx) {
                stack.pop();
                if let Some(parent) = stack.last_mut() {
                    current.pop();
                    parent.1 += 1;
                }
                continue;
            }
            let label = self.labels[*bm_idx - *node_id];
            current.push(label);
            let next_node_id = self.count_zeros(*bm_idx + 1);
            let next_bm_idx = self.select_ith_one(next_node_id - 1) + 1;
            if self.get_leaf_bit(next_node_id) {
                result.push(String::from_utf8_lossy(&current).into_owned());
            }
            stack.push((next_node_id, next_bm_idx));
        }
        result
    }
}

/// Native `sing-box` succinct domain & suffix matcher.
#[derive(Debug, Clone)]
pub struct SuccinctDomainMatcher {
    set: SuccinctSet,
}

impl SuccinctDomainMatcher {
    /// Build a matcher from exact `domains` and `domain_suffix` lists.
    pub fn new(domains: &[String], domain_suffix: &[String], legacy_v1: bool) -> Self {
        let mut list = Vec::with_capacity(domains.len() + domain_suffix.len() * 2);
        let mut seen = BTreeSet::new();
        for d in domain_suffix {
            if d.is_empty() || !seen.insert(d.clone()) {
                continue;
            }
            if d.starts_with('.') {
                let mut s = String::with_capacity(d.len() + 1);
                s.push(PREFIX_LABEL as char);
                s.push_str(d);
                list.push(reverse_domain(&s));
            } else if legacy_v1 {
                list.push(reverse_domain(d));
                let dot = format!(".{d}");
                if seen.insert(dot.clone()) {
                    let mut s = String::with_capacity(dot.len() + 1);
                    s.push(PREFIX_LABEL as char);
                    s.push_str(&dot);
                    list.push(reverse_domain(&s));
                }
            } else {
                let mut s = String::with_capacity(d.len() + 1);
                s.push(ROOT_LABEL as char);
                s.push_str(d);
                list.push(reverse_domain(&s));
            }
        }
        for d in domains {
            if d.is_empty() || !seen.insert(d.clone()) {
                continue;
            }
            list.push(reverse_domain(d));
        }
        list.sort();
        list.dedup();
        Self {
            set: SuccinctSet::from_sorted_keys(&list),
        }
    }

    pub(crate) fn succinct_set(&self) -> &SuccinctSet {
        &self.set
    }

    pub(crate) fn from_succinct_set(set: SuccinctSet) -> Self {
        Self { set }
    }

    fn read(cursor: &mut BinCursor<'_>) -> Result<Self> {
        Ok(Self {
            set: SuccinctSet::read(cursor)?,
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        self.set.write(out);
    }

    /// Match a lowercased domain name (without trailing dot) directly on the succinct trie.
    /// Zero heap allocations on the ASCII hot path.
    pub fn matches(&self, domain: &str) -> bool {
        if domain.is_ascii() {
            self.matches_reversed_bytes(domain.as_bytes().iter().rev().copied())
        } else {
            let rev = reverse_domain(domain);
            self.matches_reversed_bytes(rev.as_bytes().iter().copied())
        }
    }

    #[inline]
    fn matches_reversed_bytes(&self, bytes: impl Iterator<Item = u8>) -> bool {
        let mut node_id = 0usize;
        let mut bm_idx = 0usize;
        for ch in bytes {
            loop {
                if self.set.get_label_bit(bm_idx) {
                    return false;
                }
                let next_label = self.set.labels[bm_idx - node_id];
                if next_label == PREFIX_LABEL {
                    return true;
                }
                if next_label == ROOT_LABEL {
                    let next_node_id = self.set.count_zeros(bm_idx + 1);
                    if ch == b'.' && self.set.get_leaf_bit(next_node_id) {
                        return true;
                    }
                }
                if next_label == ch {
                    break;
                }
                bm_idx += 1;
            }
            node_id = self.set.count_zeros(bm_idx + 1);
            bm_idx = self.set.select_ith_one(node_id - 1) + 1;
        }
        if self.set.get_leaf_bit(node_id) {
            return true;
        }
        loop {
            if self.set.get_label_bit(bm_idx) {
                return false;
            }
            let next_label = self.set.labels[bm_idx - node_id];
            if next_label == PREFIX_LABEL || next_label == ROOT_LABEL {
                return true;
            }
            bm_idx += 1;
        }
    }

    /// Recover `(exact_domains, domain_suffixes)` from the succinct trie.
    pub fn dump(&self) -> (Vec<String>, Vec<String>) {
        let mut domain_set = BTreeSet::new();
        let mut prefix_set = BTreeSet::new();
        let mut suffix_list = Vec::new();
        for raw_key in self.set.keys() {
            let key = reverse_domain(&raw_key);
            let bytes = key.as_bytes();
            if bytes.is_empty() {
                continue;
            }
            match bytes[0] {
                PREFIX_LABEL => {
                    prefix_set.insert(key[1..].to_owned());
                }
                ROOT_LABEL => {
                    suffix_list.push(key[1..].to_owned());
                }
                _ => {
                    domain_set.insert(key);
                }
            }
        }
        for raw_prefix in prefix_set {
            if let Some(root) = raw_prefix.strip_prefix('.')
                && domain_set.remove(root)
            {
                suffix_list.push(root.to_owned());
                continue;
            }
            suffix_list.push(raw_prefix);
        }
        suffix_list.sort();
        suffix_list.dedup();
        (domain_set.into_iter().collect(), suffix_list)
    }
}

/// Native `sing-box` AdGuard domain succinct matcher.
#[derive(Debug, Clone)]
pub struct AdGuardDomainMatcher {
    set: SuccinctSet,
}

impl AdGuardDomainMatcher {
    pub(crate) fn succinct_set(&self) -> &SuccinctSet {
        &self.set
    }

    pub(crate) fn from_succinct_set(set: SuccinctSet) -> Self {
        Self { set }
    }

    fn read(cursor: &mut BinCursor<'_>) -> Result<Self> {
        Ok(Self {
            set: SuccinctSet::read(cursor)?,
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        self.set.write(out);
    }

    pub fn matches(&self, domain: &str) -> bool {
        let rev = reverse_domain(domain);
        let mut key = rev.as_str();
        if self.has(key.as_bytes(), 0, 0, 0) {
            return true;
        }
        loop {
            let mut probe = Vec::with_capacity(key.len() + 1);
            probe.push(SUFFIX_LABEL);
            probe.extend_from_slice(key.as_bytes());
            if self.has(&probe, 0, 0, 0) {
                return true;
            }
            let Some(idx) = key.find('.') else {
                return false;
            };
            key = &key[idx + 1..];
        }
    }

    fn has(&self, key: &[u8], mut node_id: usize, mut bm_idx: usize, depth: usize) -> bool {
        if depth > MAX_ADGUARD_DEPTH {
            return false;
        }
        for (i, &ch) in key.iter().enumerate() {
            loop {
                if self.set.get_label_bit(bm_idx) {
                    return false;
                }
                let next_label = self.set.labels[bm_idx - node_id];
                if next_label == PREFIX_LABEL {
                    return true;
                }
                if next_label == ROOT_LABEL {
                    let next_node_id = self.set.count_zeros(bm_idx + 1);
                    if ch == b'.' && self.set.get_leaf_bit(next_node_id) {
                        return true;
                    }
                }
                if next_label == ANY_LABEL {
                    let next_node_id = self.set.count_zeros(bm_idx + 1);
                    let next_bm_idx = self.set.select_ith_one(next_node_id - 1) + 1;
                    for skip in i..=key.len() {
                        if self.has(&key[skip..], next_node_id, next_bm_idx, depth + 1) {
                            return true;
                        }
                    }
                }
                if next_label == ch {
                    break;
                }
                bm_idx += 1;
            }
            node_id = self.set.count_zeros(bm_idx + 1);
            bm_idx = self.set.select_ith_one(node_id - 1) + 1;
        }
        if self.set.get_leaf_bit(node_id) {
            return true;
        }
        loop {
            if self.set.get_label_bit(bm_idx) {
                return false;
            }
            let next_label = self.set.labels[bm_idx - node_id];
            if next_label == PREFIX_LABEL || next_label == ROOT_LABEL {
                return true;
            }
            if next_label == ANY_LABEL {
                let next_node_id = self.set.count_zeros(bm_idx + 1);
                let next_bm_idx = self.set.select_ith_one(next_node_id - 1) + 1;
                if self.has(&[], next_node_id, next_bm_idx, depth + 1) {
                    return true;
                }
            }
            bm_idx += 1;
        }
    }
}

// ---------------------------------------------------------------------------
// IPSet (sorted inclusive ranges, O(log N) binary search + CIDR conversion)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SrsIpSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl SrsIpSet {
    pub(crate) fn ranges_v4(&self) -> &[(u32, u32)] {
        &self.v4
    }

    pub(crate) fn ranges_v6(&self) -> &[(u128, u128)] {
        &self.v6
    }

    pub(crate) fn from_validated_ranges(
        v4: Vec<(u32, u32)>,
        v6: Vec<(u128, u128)>,
    ) -> Result<Self> {
        let mut prev_v4: Option<u32> = None;
        for &(from, to) in &v4 {
            if from > to {
                bail!("malformed IPv4 range {from}..{to}");
            }
            if prev_v4.is_some_and(|prev| from <= prev) {
                bail!("unsorted or overlapping IPv4 range in SRSM blob");
            }
            prev_v4 = Some(to);
        }
        let mut prev_v6: Option<u128> = None;
        for &(from, to) in &v6 {
            if from > to {
                bail!("malformed IPv6 range");
            }
            if prev_v6.is_some_and(|prev| from <= prev) {
                bail!("unsorted or overlapping IPv6 range in SRSM blob");
            }
            prev_v6 = Some(to);
        }
        Ok(Self { v4, v6 })
    }

    pub fn from_cidrs(cidrs: &[IpNet]) -> Self {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for net in cidrs {
            match net {
                IpNet::V4(n) => v4.push((u32::from(n.network()), u32::from(n.broadcast()))),
                IpNet::V6(n) => v6.push((u128::from(n.network()), u128::from(n.broadcast()))),
            }
        }
        Self {
            v4: merge_ranges_u32(v4),
            v6: merge_ranges_u128(v6),
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(addr) => {
                let x = u32::from(addr);
                let idx = self.v4.partition_point(|&(from, _)| from <= x);
                idx > 0 && x <= self.v4[idx - 1].1
            }
            IpAddr::V6(addr) => {
                let x = u128::from(addr);
                let idx = self.v6.partition_point(|&(from, _)| from <= x);
                idx > 0 && x <= self.v6[idx - 1].1
            }
        }
    }

    /// Decompose all IPv4/IPv6 ranges into minimal exact CIDR prefixes.
    pub fn to_cidrs(&self) -> Vec<IpNet> {
        let mut out = Vec::with_capacity(self.v4.len() + self.v6.len());
        for &(mut start, end) in &self.v4 {
            loop {
                let max_align = if start == 0 {
                    32
                } else {
                    start.trailing_zeros()
                };
                let rem = end - start;
                let max_span = if rem == u32::MAX {
                    32
                } else {
                    (rem + 1).ilog2()
                };
                let bits = max_align.min(max_span);
                let prefix_len = (32 - bits) as u8;
                if let Ok(net) = Ipv4Net::new(Ipv4Addr::from(start), prefix_len) {
                    out.push(IpNet::V4(net));
                }
                let step = if bits == 32 {
                    break;
                } else {
                    1u32 << bits
                };
                match start.checked_add(step) {
                    Some(next) if next <= end => start = next,
                    _ => break,
                }
            }
        }
        for &(mut start, end) in &self.v6 {
            loop {
                let max_align = if start == 0 {
                    128
                } else {
                    start.trailing_zeros()
                };
                let rem = end - start;
                let max_span = if rem == u128::MAX {
                    128
                } else {
                    (rem + 1).ilog2()
                };
                let bits = max_align.min(max_span);
                let prefix_len = (128 - bits) as u8;
                if let Ok(net) = Ipv6Net::new(Ipv6Addr::from(start), prefix_len) {
                    out.push(IpNet::V6(net));
                }
                let step = if bits == 128 {
                    break;
                } else {
                    1u128 << bits
                };
                match start.checked_add(step) {
                    Some(next) if next <= end => start = next,
                    _ => break,
                }
            }
        }
        out
    }

    fn read(cursor: &mut BinCursor<'_>) -> Result<Self> {
        let version = cursor.read_u8("ipset version")?;
        if version != 1 {
            bail!("unsupported .srs IPSet version: {version}");
        }
        let count = cursor.read_u64_be("ipset length")? as usize;
        if count > cursor.remaining() / 10 {
            bail!("malformed .srs IPSet length {count}");
        }
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for _ in 0..count {
            let from = read_ipset_addr(cursor)?;
            let to = read_ipset_addr(cursor)?;
            match (from, to) {
                (IpAddr::V4(a), IpAddr::V4(b)) => {
                    let (a, b) = (u32::from(a), u32::from(b));
                    if a > b {
                        bail!("malformed IPv4 range {a}..{b}");
                    }
                    v4.push((a, b));
                }
                (IpAddr::V6(a), IpAddr::V6(b)) => {
                    let (a, b) = (u128::from(a), u128::from(b));
                    if a > b {
                        bail!("malformed IPv6 range");
                    }
                    v6.push((a, b));
                }
                _ => bail!("mismatched IP family in .srs IPSet range"),
            }
        }
        Ok(Self {
            v4: merge_ranges_u32(v4),
            v6: merge_ranges_u128(v6),
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        out.push(1);
        let total = (self.v4.len() + self.v6.len()) as u64;
        out.extend_from_slice(&total.to_be_bytes());
        for &(from, to) in &self.v4 {
            write_uvarint(out, 4);
            out.extend_from_slice(&from.to_be_bytes());
            write_uvarint(out, 4);
            out.extend_from_slice(&to.to_be_bytes());
        }
        for &(from, to) in &self.v6 {
            write_uvarint(out, 16);
            out.extend_from_slice(&from.to_be_bytes());
            write_uvarint(out, 16);
            out.extend_from_slice(&to.to_be_bytes());
        }
    }
}

// ---------------------------------------------------------------------------
// Wire readers / writers (shared between zlib .srs and mmap .srsm)
// ---------------------------------------------------------------------------

pub(crate) trait SrsBlobSink {
    fn write_domain_matcher(&mut self, out: &mut Vec<u8>, matcher: &SuccinctDomainMatcher);
    fn write_adguard_matcher(&mut self, out: &mut Vec<u8>, matcher: &AdGuardDomainMatcher);
    fn write_ip_set(&mut self, out: &mut Vec<u8>, set: &SrsIpSet);
}

pub(crate) trait SrsBlobSource {
    fn read_domain_matcher(&mut self, cursor: &mut BinCursor<'_>) -> Result<SuccinctDomainMatcher>;
    fn read_adguard_matcher(&mut self, cursor: &mut BinCursor<'_>) -> Result<AdGuardDomainMatcher>;
    fn read_ip_set(&mut self, cursor: &mut BinCursor<'_>) -> Result<SrsIpSet>;
}

struct InlineBlobSink;

impl SrsBlobSink for InlineBlobSink {
    fn write_domain_matcher(&mut self, out: &mut Vec<u8>, matcher: &SuccinctDomainMatcher) {
        matcher.write(out);
    }

    fn write_adguard_matcher(&mut self, out: &mut Vec<u8>, matcher: &AdGuardDomainMatcher) {
        matcher.write(out);
    }

    fn write_ip_set(&mut self, out: &mut Vec<u8>, set: &SrsIpSet) {
        set.write(out);
    }
}

struct InlineBlobSource;

impl SrsBlobSource for InlineBlobSource {
    fn read_domain_matcher(&mut self, cursor: &mut BinCursor<'_>) -> Result<SuccinctDomainMatcher> {
        SuccinctDomainMatcher::read(cursor)
    }

    fn read_adguard_matcher(&mut self, cursor: &mut BinCursor<'_>) -> Result<AdGuardDomainMatcher> {
        AdGuardDomainMatcher::read(cursor)
    }

    fn read_ip_set(&mut self, cursor: &mut BinCursor<'_>) -> Result<SrsIpSet> {
        SrsIpSet::read(cursor)
    }
}

pub(crate) fn decode_rules_with_blobs(
    cursor: &mut BinCursor<'_>,
    blobs: &mut dyn SrsBlobSource,
) -> Result<Vec<SrsHeadlessRule>> {
    let count = cursor.read_uvarint_usize("rule count")?;
    if count > cursor.remaining() {
        bail!("malformed .srs rule count {count} exceeds remaining payload");
    }
    let mut rules = Vec::with_capacity(count.min(4096));
    for idx in 0..count {
        let rule = read_rule(cursor, 0, blobs).with_context(|| format!("read rule[{idx}]"))?;
        rules.push(rule);
    }
    Ok(rules)
}

pub(crate) fn encode_rules_with_blobs(
    out: &mut Vec<u8>,
    rules: &[SrsHeadlessRule],
    blobs: &mut dyn SrsBlobSink,
) -> Result<()> {
    write_uvarint(out, rules.len() as u64);
    for rule in rules {
        write_rule(out, rule, blobs)?;
    }
    Ok(())
}

fn read_rule(
    cursor: &mut BinCursor<'_>,
    depth: usize,
    blobs: &mut dyn SrsBlobSource,
) -> Result<SrsHeadlessRule> {
    if depth > MAX_LOGICAL_DEPTH {
        bail!("logical rule nested deeper than {MAX_LOGICAL_DEPTH}");
    }
    let rule_type = cursor.read_u8("rule type")?;
    match rule_type {
        0 => Ok(SrsHeadlessRule::Default(Box::new(read_default_rule(
            cursor, blobs,
        )?))),
        1 => Ok(SrsHeadlessRule::Logical(read_logical_rule(
            cursor, depth, blobs,
        )?)),
        other => bail!("unknown .srs rule type: {other}"),
    }
}

fn read_logical_rule(
    cursor: &mut BinCursor<'_>,
    depth: usize,
    blobs: &mut dyn SrsBlobSource,
) -> Result<SrsLogicalRule> {
    let mode = match cursor.read_u8("logical mode")? {
        0 => SrsLogicalMode::And,
        1 => SrsLogicalMode::Or,
        other => bail!("unknown .srs logical mode: {other}"),
    };
    let count = cursor.read_uvarint_usize("logical rule count")?;
    if count > cursor.remaining() {
        bail!("malformed logical rule count {count}");
    }
    let mut rules = Vec::with_capacity(count.min(1024));
    for idx in 0..count {
        rules.push(
            read_rule(cursor, depth + 1, blobs)
                .with_context(|| format!("read logical rule[{idx}]"))?,
        );
    }
    let invert = cursor.read_bool("logical invert")?;
    Ok(SrsLogicalRule {
        mode,
        rules,
        invert,
    })
}

fn read_default_rule(
    cursor: &mut BinCursor<'_>,
    blobs: &mut dyn SrsBlobSource,
) -> Result<SrsDefaultRule> {
    let mut rule = SrsDefaultRule::default();
    let mut last_item = 0u8;
    loop {
        let item_type = cursor.read_u8("rule item type")?;
        match item_type {
            ITEM_QUERY_TYPE => {
                let len = cursor.read_uvarint_usize("query_type len")?;
                rule.query_type = cursor.read_u16_be_vec(len, "query_type")?;
            }
            ITEM_NETWORK => rule.network = read_string_slice(cursor, "network")?,
            ITEM_DOMAIN => rule.domain = Some(blobs.read_domain_matcher(cursor)?),
            ITEM_DOMAIN_KEYWORD => {
                rule.domain_keyword = read_string_slice(cursor, "domain_keyword")?
                    .into_iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect();
            }
            ITEM_DOMAIN_REGEX => {
                let raw = read_string_slice(cursor, "domain_regex")?;
                rule.domain_regex = compile_regexes(&raw)?;
                rule.domain_regex_raw = raw;
            }
            ITEM_SOURCE_IP_CIDR => rule.source_ip_set = Some(blobs.read_ip_set(cursor)?),
            ITEM_IP_CIDR => rule.ip_set = Some(blobs.read_ip_set(cursor)?),
            ITEM_SOURCE_PORT => {
                let len = cursor.read_uvarint_usize("source_port len")?;
                rule.source_port = cursor.read_u16_be_vec(len, "source_port")?;
            }
            ITEM_SOURCE_PORT_RANGE => {
                let raw = read_string_slice(cursor, "source_port_range")?;
                rule.source_port_range = parse_port_ranges(&raw)?;
                rule.source_port_range_raw = raw;
            }
            ITEM_PORT => {
                let len = cursor.read_uvarint_usize("port len")?;
                rule.port = cursor.read_u16_be_vec(len, "port")?;
            }
            ITEM_PORT_RANGE => {
                let raw = read_string_slice(cursor, "port_range")?;
                rule.port_range = parse_port_ranges(&raw)?;
                rule.port_range_raw = raw;
            }
            ITEM_PROCESS_NAME => rule.process_name = read_string_slice(cursor, "process_name")?,
            ITEM_PROCESS_PATH => rule.process_path = read_string_slice(cursor, "process_path")?,
            ITEM_PROCESS_PATH_REGEX => {
                let raw = read_string_slice(cursor, "process_path_regex")?;
                rule.process_path_regex = compile_regexes(&raw)?;
                rule.process_path_regex_raw = raw;
            }
            ITEM_PACKAGE_NAME => rule.package_name = read_string_slice(cursor, "package_name")?,
            ITEM_PACKAGE_NAME_REGEX => {
                let raw = read_string_slice(cursor, "package_name_regex")?;
                rule.package_name_regex = compile_regexes(&raw)?;
                rule.package_name_regex_raw = raw;
            }
            ITEM_WIFI_SSID => rule.wifi_ssid = read_string_slice(cursor, "wifi_ssid")?,
            ITEM_WIFI_BSSID => rule.wifi_bssid = read_string_slice(cursor, "wifi_bssid")?,
            ITEM_ADGUARD_DOMAIN => rule.adguard_domain = Some(blobs.read_adguard_matcher(cursor)?),
            ITEM_NETWORK_TYPE => {
                let len = cursor.read_uvarint_usize("network_type len")?;
                rule.network_type = cursor.read_bytes(len, "network_type")?.to_vec();
            }
            ITEM_NETWORK_IS_EXPENSIVE => rule.network_is_expensive = true,
            ITEM_NETWORK_IS_CONSTRAINED => rule.network_is_constrained = true,
            ITEM_NETWORK_INTERFACE_ADDRESS => {
                let map_len = cursor.read_uvarint_usize("network_interface_address len")?;
                if map_len > cursor.remaining() {
                    bail!("malformed network_interface_address length {map_len}");
                }
                for _ in 0..map_len {
                    let key = cursor.read_u8("interface type")?;
                    let prefix_count = cursor.read_uvarint_usize("interface prefix count")?;
                    if prefix_count > cursor.remaining() / 5 {
                        bail!("malformed interface prefix count {prefix_count}");
                    }
                    let mut prefixes = Vec::with_capacity(prefix_count);
                    for _ in 0..prefix_count {
                        prefixes.push(read_prefix(cursor)?);
                    }
                    rule.network_interface_address.insert(key, prefixes);
                }
            }
            ITEM_DEFAULT_INTERFACE_ADDRESS => {
                let prefix_count = cursor.read_uvarint_usize("default_interface_address count")?;
                if prefix_count > cursor.remaining() / 5 {
                    bail!("malformed default_interface_address count {prefix_count}");
                }
                let mut prefixes = Vec::with_capacity(prefix_count);
                for _ in 0..prefix_count {
                    prefixes.push(read_prefix(cursor)?);
                }
                rule.default_interface_address = prefixes;
            }
            ITEM_FINAL => {
                rule.invert = cursor.read_bool("default rule invert")?;
                return Ok(rule);
            }
            other => bail!("unknown .srs rule item type {other} (last item {last_item})"),
        }
        last_item = item_type;
    }
}

fn write_rule(
    out: &mut Vec<u8>,
    rule: &SrsHeadlessRule,
    blobs: &mut dyn SrsBlobSink,
) -> Result<()> {
    match rule {
        SrsHeadlessRule::Default(r) => {
            out.push(0);
            if !r.query_type.is_empty() {
                write_u16_item(out, ITEM_QUERY_TYPE, &r.query_type);
            }
            if !r.network.is_empty() {
                write_string_item(out, ITEM_NETWORK, &r.network);
            }
            if let Some(domain) = &r.domain {
                out.push(ITEM_DOMAIN);
                blobs.write_domain_matcher(out, domain);
            }
            if !r.domain_keyword.is_empty() {
                write_string_item(out, ITEM_DOMAIN_KEYWORD, &r.domain_keyword);
            }
            if !r.domain_regex_raw.is_empty() {
                write_string_item(out, ITEM_DOMAIN_REGEX, &r.domain_regex_raw);
            }
            if let Some(src) = &r.source_ip_set {
                out.push(ITEM_SOURCE_IP_CIDR);
                blobs.write_ip_set(out, src);
            }
            if let Some(dst) = &r.ip_set {
                out.push(ITEM_IP_CIDR);
                blobs.write_ip_set(out, dst);
            }
            if !r.source_port.is_empty() {
                write_u16_item(out, ITEM_SOURCE_PORT, &r.source_port);
            }
            if !r.source_port_range_raw.is_empty() {
                write_string_item(out, ITEM_SOURCE_PORT_RANGE, &r.source_port_range_raw);
            }
            if !r.port.is_empty() {
                write_u16_item(out, ITEM_PORT, &r.port);
            }
            if !r.port_range_raw.is_empty() {
                write_string_item(out, ITEM_PORT_RANGE, &r.port_range_raw);
            }
            if !r.process_name.is_empty() {
                write_string_item(out, ITEM_PROCESS_NAME, &r.process_name);
            }
            if !r.process_path.is_empty() {
                write_string_item(out, ITEM_PROCESS_PATH, &r.process_path);
            }
            if !r.process_path_regex_raw.is_empty() {
                write_string_item(out, ITEM_PROCESS_PATH_REGEX, &r.process_path_regex_raw);
            }
            if !r.package_name.is_empty() {
                write_string_item(out, ITEM_PACKAGE_NAME, &r.package_name);
            }
            if !r.package_name_regex_raw.is_empty() {
                write_string_item(out, ITEM_PACKAGE_NAME_REGEX, &r.package_name_regex_raw);
            }
            if !r.wifi_ssid.is_empty() {
                write_string_item(out, ITEM_WIFI_SSID, &r.wifi_ssid);
            }
            if !r.wifi_bssid.is_empty() {
                write_string_item(out, ITEM_WIFI_BSSID, &r.wifi_bssid);
            }
            if let Some(ag) = &r.adguard_domain {
                out.push(ITEM_ADGUARD_DOMAIN);
                blobs.write_adguard_matcher(out, ag);
            }
            if !r.network_type.is_empty() {
                out.push(ITEM_NETWORK_TYPE);
                write_uvarint(out, r.network_type.len() as u64);
                out.extend_from_slice(&r.network_type);
            }
            if r.network_is_expensive {
                out.push(ITEM_NETWORK_IS_EXPENSIVE);
            }
            if r.network_is_constrained {
                out.push(ITEM_NETWORK_IS_CONSTRAINED);
            }
            if !r.network_interface_address.is_empty() {
                out.push(ITEM_NETWORK_INTERFACE_ADDRESS);
                write_uvarint(out, r.network_interface_address.len() as u64);
                for (&k, prefixes) in &r.network_interface_address {
                    out.push(k);
                    write_uvarint(out, prefixes.len() as u64);
                    for p in prefixes {
                        write_prefix(out, *p);
                    }
                }
            }
            if !r.default_interface_address.is_empty() {
                out.push(ITEM_DEFAULT_INTERFACE_ADDRESS);
                write_uvarint(out, r.default_interface_address.len() as u64);
                for p in &r.default_interface_address {
                    write_prefix(out, *p);
                }
            }
            out.push(ITEM_FINAL);
            out.push(u8::from(r.invert));
        }
        SrsHeadlessRule::Logical(l) => {
            out.push(1);
            out.push(match l.mode {
                SrsLogicalMode::And => 0,
                SrsLogicalMode::Or => 1,
            });
            write_uvarint(out, l.rules.len() as u64);
            for child in &l.rules {
                write_rule(out, child, blobs)?;
            }
            out.push(u8::from(l.invert));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Low-level helpers
// ---------------------------------------------------------------------------

pub(crate) struct BinCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> BinCursor<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self, ctx: &str) -> Result<u8> {
        let Some(&b) = self.buf.get(self.pos) else {
            bail!("unexpected EOF reading {ctx}");
        };
        self.pos += 1;
        Ok(b)
    }

    fn read_bool(&mut self, ctx: &str) -> Result<bool> {
        match self.read_u8(ctx)? {
            0 => Ok(false),
            1 => Ok(true),
            other => bail!("invalid bool byte {other} for {ctx}"),
        }
    }

    fn read_bytes(&mut self, len: usize, ctx: &str) -> Result<&'a [u8]> {
        let Some(end) = self.pos.checked_add(len) else {
            bail!("length overflow reading {ctx}");
        };
        if end > self.buf.len() {
            bail!(
                "unexpected EOF reading {ctx} (need {len}, have {})",
                self.remaining()
            );
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u64_be(&mut self, ctx: &str) -> Result<u64> {
        let b = self.read_bytes(8, ctx)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_u16_be_vec(&mut self, len: usize, ctx: &str) -> Result<Vec<u16>> {
        let byte_len = len
            .checked_mul(2)
            .ok_or_else(|| anyhow::anyhow!("u16 slice length overflow for {ctx}"))?;
        let raw = self.read_bytes(byte_len, ctx)?;
        let mut out = Vec::with_capacity(len);
        for &chunk in raw.as_chunks::<2>().0 {
            out.push(u16::from_be_bytes(chunk));
        }
        Ok(out)
    }

    fn read_u64_be_vec(&mut self, len: usize, ctx: &str) -> Result<Vec<u64>> {
        let byte_len = len
            .checked_mul(8)
            .ok_or_else(|| anyhow::anyhow!("u64 slice length overflow for {ctx}"))?;
        let raw = self.read_bytes(byte_len, ctx)?;
        let mut out = Vec::with_capacity(len);
        for &chunk in raw.as_chunks::<8>().0 {
            out.push(u64::from_be_bytes(chunk));
        }
        Ok(out)
    }

    fn read_uvarint(&mut self, ctx: &str) -> Result<u64> {
        let mut x = 0u64;
        let mut shift = 0u32;
        for i in 0..10 {
            let b = self.read_u8(ctx)?;
            if b < 0x80 {
                if i == 9 && b > 1 {
                    bail!("uvarint overflow reading {ctx}");
                }
                return Ok(x | ((b as u64) << shift));
            }
            x |= ((b & 0x7F) as u64) << shift;
            shift += 7;
        }
        bail!("uvarint exceeds 10 bytes reading {ctx}")
    }

    pub(crate) fn read_uvarint_usize(&mut self, ctx: &str) -> Result<usize> {
        usize::try_from(self.read_uvarint(ctx)?)
            .map_err(|_| anyhow::anyhow!("uvarint does not fit in usize for {ctx}"))
    }
}

pub(crate) fn write_uvarint(out: &mut Vec<u8>, mut x: u64) {
    while x >= 0x80 {
        out.push((x as u8) | 0x80);
        x >>= 7;
    }
    out.push(x as u8);
}

fn read_string_slice(cursor: &mut BinCursor<'_>, ctx: &str) -> Result<Vec<String>> {
    let count = cursor.read_uvarint_usize(ctx)?;
    if count > cursor.remaining() {
        bail!("malformed string slice count {count} for {ctx}");
    }
    let mut out = Vec::with_capacity(count.min(4096));
    for _ in 0..count {
        let len = cursor.read_uvarint_usize(ctx)?;
        let raw = cursor.read_bytes(len, ctx)?;
        let s = std::str::from_utf8(raw)
            .with_context(|| format!("invalid UTF-8 string in {ctx}"))?
            .to_owned();
        out.push(s);
    }
    Ok(out)
}

fn write_string_item(out: &mut Vec<u8>, tag: u8, values: &[String]) {
    out.push(tag);
    write_uvarint(out, values.len() as u64);
    for s in values {
        write_uvarint(out, s.len() as u64);
        out.extend_from_slice(s.as_bytes());
    }
}

fn write_u16_item(out: &mut Vec<u8>, tag: u8, values: &[u16]) {
    out.push(tag);
    write_uvarint(out, values.len() as u64);
    for &v in values {
        out.extend_from_slice(&v.to_be_bytes());
    }
}

fn read_ipset_addr(cursor: &mut BinCursor<'_>) -> Result<IpAddr> {
    let len = cursor.read_uvarint_usize("ipset addr len")?;
    match len {
        4 => {
            let b = cursor.read_bytes(4, "ipv4 addr")?;
            Ok(IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])))
        }
        16 => {
            let b = cursor.read_bytes(16, "ipv6 addr")?;
            let mut arr = [0u8; 16];
            arr.copy_from_slice(b);
            Ok(IpAddr::V6(Ipv6Addr::from(arr)))
        }
        other => bail!("invalid IPSet address length: {other}"),
    }
}

fn read_prefix(cursor: &mut BinCursor<'_>) -> Result<IpNet> {
    let ip = read_ipset_addr(cursor)?;
    let prefix_len = cursor.read_u8("prefix bits")?;
    match ip {
        IpAddr::V4(a) => Ok(IpNet::V4(Ipv4Net::new(a, prefix_len)?)),
        IpAddr::V6(a) => Ok(IpNet::V6(Ipv6Net::new(a, prefix_len)?)),
    }
}

fn write_prefix(out: &mut Vec<u8>, net: IpNet) {
    match net {
        IpNet::V4(n) => {
            write_uvarint(out, 4);
            out.extend_from_slice(&n.addr().octets());
            out.push(n.prefix_len());
        }
        IpNet::V6(n) => {
            write_uvarint(out, 16);
            out.extend_from_slice(&n.addr().octets());
            out.push(n.prefix_len());
        }
    }
}

fn compile_regexes(raw: &[String]) -> Result<Vec<Regex>> {
    raw.iter()
        .map(|pat| Regex::new(pat).with_context(|| format!("invalid .srs regex '{pat}'")))
        .collect()
}

fn parse_port_ranges(raw: &[String]) -> Result<Vec<PortRange>> {
    let mut out = Vec::with_capacity(raw.len());
    for entry in raw {
        let Some((lhs, rhs)) = entry.split_once(':') else {
            bail!("invalid .srs port range '{entry}' (expected start:end)");
        };
        let start = if lhs.is_empty() {
            0
        } else {
            lhs.parse::<u16>()
                .with_context(|| format!("invalid port range start in '{entry}'"))?
        };
        let end = if rhs.is_empty() {
            u16::MAX
        } else {
            rhs.parse::<u16>()
                .with_context(|| format!("invalid port range end in '{entry}'"))?
        };
        if start > end {
            bail!("inverted port range '{entry}'");
        }
        out.push(PortRange { start, end });
    }
    Ok(out)
}

fn reverse_domain(s: &str) -> String {
    s.chars().rev().collect()
}

fn ensure_bit_word(bm: &mut Vec<u64>, idx: usize) {
    let word = idx >> 6;
    if word >= bm.len() {
        bm.resize(word + 1, 0);
    }
}

fn set_bit(bm: &mut Vec<u64>, idx: usize) {
    ensure_bit_word(bm, idx);
    bm[idx >> 6] |= 1u64 << (idx & 63);
}

fn count_label_bitmap(bm: &[u64]) -> (usize, usize) {
    let mut ones = 0usize;
    let mut last_one: Option<usize> = None;
    for (wi, &w) in bm.iter().enumerate() {
        ones += w.count_ones() as usize;
        if w != 0 {
            last_one = Some((wi << 6) | (63 - w.leading_zeros() as usize));
        }
    }
    let zeros = match last_one {
        Some(idx) => idx + 1 - ones,
        None => 0,
    };
    (ones, zeros)
}

fn build_select_rank(words: &[u64]) -> (Vec<u32>, Vec<u32>) {
    let mut ranks = Vec::with_capacity(words.len() + 1);
    let mut selects = Vec::new();
    let mut total_ones = 0u32;
    for (wi, &w) in words.iter().enumerate() {
        ranks.push(total_ones);
        let mut rem = w;
        while rem != 0 {
            let bit = rem.trailing_zeros();
            if (total_ones & 31) == 0 {
                selects.push(((wi as u32) << 6) | bit);
            }
            total_ones += 1;
            rem &= rem - 1;
        }
    }
    ranks.push(total_ones);
    (selects, ranks)
}

fn merge_ranges_u32(mut ranges: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort_unstable();
    let mut merged = Vec::with_capacity(ranges.len());
    let (mut cur_from, mut cur_to) = ranges[0];
    for (from, to) in ranges.into_iter().skip(1) {
        if from <= cur_to.saturating_add(1) {
            cur_to = cur_to.max(to);
        } else {
            merged.push((cur_from, cur_to));
            cur_from = from;
            cur_to = to;
        }
    }
    merged.push((cur_from, cur_to));
    merged
}

fn merge_ranges_u128(mut ranges: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort_unstable();
    let mut merged = Vec::with_capacity(ranges.len());
    let (mut cur_from, mut cur_to) = ranges[0];
    for (from, to) in ranges.into_iter().skip(1) {
        if from <= cur_to.saturating_add(1) {
            cur_to = cur_to.max(to);
        } else {
            merged.push((cur_from, cur_to));
            cur_from = from;
            cur_to = to;
        }
    }
    merged.push((cur_from, cur_to));
    merged
}

fn json_string_list(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Vec<String>> {
    let Some(val) = obj.get(key) else {
        return Ok(Vec::new());
    };
    match val {
        serde_json::Value::String(s) => Ok(vec![s.clone()]),
        serde_json::Value::Array(arr) => arr
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| anyhow::anyhow!("'{key}' entries must be strings"))
            })
            .collect(),
        _ => bail!("'{key}' must be a string or array of strings"),
    }
}

fn json_u16_list(obj: &serde_json::Map<String, serde_json::Value>, key: &str) -> Result<Vec<u16>> {
    let Some(val) = obj.get(key) else {
        return Ok(Vec::new());
    };
    match val {
        serde_json::Value::Number(n) => {
            let v = n
                .as_u64()
                .and_then(|x| u16::try_from(x).ok())
                .ok_or_else(|| anyhow::anyhow!("invalid u16 in '{key}'"))?;
            Ok(vec![v])
        }
        serde_json::Value::Array(arr) => arr
            .iter()
            .map(|v| {
                v.as_u64()
                    .and_then(|x| u16::try_from(x).ok())
                    .ok_or_else(|| anyhow::anyhow!("invalid u16 entry in '{key}'"))
            })
            .collect(),
        _ => bail!("'{key}' must be an integer or array of integers"),
    }
}

fn parse_cidr_list(raw: &[String]) -> Result<Option<SrsIpSet>> {
    if raw.is_empty() {
        return Ok(None);
    }
    let mut nets = Vec::with_capacity(raw.len());
    for entry in raw {
        let net: IpNet = if entry.contains('/') {
            entry
                .parse()
                .with_context(|| format!("invalid CIDR '{entry}'"))?
        } else {
            let ip: IpAddr = entry
                .parse()
                .with_context(|| format!("invalid IP '{entry}'"))?;
            IpNet::from(ip)
        };
        nets.push(net);
    }
    Ok(Some(SrsIpSet::from_cidrs(&nets)))
}

fn parse_json_headless_rule(val: &serde_json::Value, depth: usize) -> Result<SrsHeadlessRule> {
    if depth > MAX_LOGICAL_DEPTH {
        bail!("logical rule nested deeper than {MAX_LOGICAL_DEPTH}");
    }
    let obj = val
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("headless rule must be a JSON object"))?;
    let invert = obj
        .get("invert")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    if obj.get("type").and_then(serde_json::Value::as_str) == Some("logical") {
        let mode = match obj.get("mode").and_then(serde_json::Value::as_str) {
            Some("and") | None => SrsLogicalMode::And,
            Some("or") => SrsLogicalMode::Or,
            Some(other) => bail!("unknown logical rule mode '{other}'"),
        };
        let child_vals = obj
            .get("rules")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| anyhow::anyhow!("logical rule missing 'rules' array"))?;
        let mut rules = Vec::with_capacity(child_vals.len());
        for (idx, child) in child_vals.iter().enumerate() {
            rules.push(
                parse_json_headless_rule(child, depth + 1)
                    .with_context(|| format!("parse logical child[{idx}]"))?,
            );
        }
        return Ok(SrsHeadlessRule::Logical(SrsLogicalRule {
            mode,
            rules,
            invert,
        }));
    }

    let domains = json_string_list(obj, "domain")?;
    let domain_suffix = json_string_list(obj, "domain_suffix")?;
    let domain = if !domains.is_empty() || !domain_suffix.is_empty() {
        Some(SuccinctDomainMatcher::new(&domains, &domain_suffix, false))
    } else {
        None
    };
    let domain_keyword = json_string_list(obj, "domain_keyword")?
        .into_iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let domain_regex_raw = json_string_list(obj, "domain_regex")?;
    let domain_regex = compile_regexes(&domain_regex_raw)?;
    let source_ip_set = parse_cidr_list(&json_string_list(obj, "source_ip_cidr")?)?;
    let ip_set = parse_cidr_list(&json_string_list(obj, "ip_cidr")?)?;
    let source_port_range_raw = json_string_list(obj, "source_port_range")?;
    let source_port_range = parse_port_ranges(&source_port_range_raw)?;
    let port_range_raw = json_string_list(obj, "port_range")?;
    let port_range = parse_port_ranges(&port_range_raw)?;
    let process_path_regex_raw = json_string_list(obj, "process_path_regex")?;
    let process_path_regex = compile_regexes(&process_path_regex_raw)?;
    let package_name_regex_raw = json_string_list(obj, "package_name_regex")?;
    let package_name_regex = compile_regexes(&package_name_regex_raw)?;

    Ok(SrsHeadlessRule::Default(Box::new(SrsDefaultRule {
        query_type: json_u16_list(obj, "query_type")?,
        network: json_string_list(obj, "network")?,
        domain,
        domain_keyword,
        domain_regex_raw,
        domain_regex,
        source_ip_set,
        ip_set,
        source_port: json_u16_list(obj, "source_port")?,
        source_port_range_raw,
        source_port_range,
        port: json_u16_list(obj, "port")?,
        port_range_raw,
        port_range,
        process_name: json_string_list(obj, "process_name")?,
        process_path: json_string_list(obj, "process_path")?,
        process_path_regex_raw,
        process_path_regex,
        package_name: json_string_list(obj, "package_name")?,
        package_name_regex_raw,
        package_name_regex,
        wifi_ssid: json_string_list(obj, "wifi_ssid")?,
        wifi_bssid: json_string_list(obj, "wifi_bssid")?,
        invert,
        ..Default::default()
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_srs_v3_domains_cidrs_ports_and_logical_rules() {
        let domain_matcher = SuccinctDomainMatcher::new(
            &["exact.example.com".into(), "api.test.org".into()],
            &["google.com".into(), ".internal.lan".into()],
            false,
        );
        let ip_set = SrsIpSet::from_cidrs(&[
            "10.0.0.0/8".parse().unwrap(),
            "192.168.1.0/24".parse().unwrap(),
            "2001:db8::/32".parse().unwrap(),
        ]);

        let rule_set = SrsRuleSet {
            version: 3,
            rules: vec![
                SrsHeadlessRule::Default(Box::new(SrsDefaultRule {
                    network: vec!["tcp".into()],
                    domain: Some(domain_matcher),
                    domain_keyword: vec!["analytics".into()],
                    ip_set: Some(ip_set),
                    port: vec![443],
                    port_range_raw: vec!["8000:8080".into()],
                    port_range: vec![PortRange {
                        start: 8000,
                        end: 8080,
                    }],
                    process_name: vec!["curl".into()],
                    ..Default::default()
                })),
                SrsHeadlessRule::Logical(SrsLogicalRule {
                    mode: SrsLogicalMode::And,
                    rules: vec![
                        SrsHeadlessRule::Default(Box::new(SrsDefaultRule {
                            domain: Some(SuccinctDomainMatcher::new(
                                &[],
                                &["blocked.invalid".into()],
                                false,
                            )),
                            ..Default::default()
                        })),
                        SrsHeadlessRule::Default(Box::new(SrsDefaultRule {
                            port: vec![80, 443],
                            ..Default::default()
                        })),
                    ],
                    invert: false,
                }),
            ],
        };

        let bytes = rule_set.to_bytes().unwrap();
        assert_eq!(&bytes[..3], b"SRS");
        assert_eq!(bytes[3], 3);

        let decoded = SrsRuleSet::from_bytes(&bytes).unwrap();
        assert_eq!(decoded.version, 3);
        assert_eq!(decoded.rules.len(), 2);

        // First rule requires all items (network + domain + ip + port + process_name).
        assert!(decoded.matches(&SrsMatchInput {
            network: Some("tcp"),
            domain: Some("www.google.com"),
            dst_ip: Some("10.1.2.3".parse().unwrap()),
            dst_port: Some(443),
            process_name: Some("curl"),
            ..Default::default()
        }));
        assert!(decoded.matches(&SrsMatchInput {
            network: Some("tcp"),
            domain: Some("sub.internal.lan"),
            dst_ip: Some("2001:db8::1".parse().unwrap()),
            dst_port: Some(8050),
            process_name: Some("curl"),
            ..Default::default()
        }));
        assert!(!decoded.matches(&SrsMatchInput {
            network: Some("udp"),
            domain: Some("www.google.com"),
            dst_ip: Some("10.1.2.3".parse().unwrap()),
            dst_port: Some(443),
            process_name: Some("curl"),
            ..Default::default()
        }));

        // Second rule (logical AND): blocked.invalid + port 80/443.
        assert!(decoded.matches(&SrsMatchInput {
            domain: Some("a.blocked.invalid"),
            dst_port: Some(443),
            ..Default::default()
        }));
        assert!(!decoded.matches(&SrsMatchInput {
            domain: Some("a.blocked.invalid"),
            dst_port: Some(53),
            ..Default::default()
        }));

        // Check succinct dump recovery.
        let SrsHeadlessRule::Default(first) = &decoded.rules[0] else {
            panic!("expected default rule");
        };
        let (exact, suffix) = first.domain.as_ref().unwrap().dump();
        assert_eq!(exact, vec!["api.test.org", "exact.example.com"]);
        assert_eq!(suffix, vec![".internal.lan", "google.com"]);
    }

    #[test]
    fn succinct_domain_matcher_v1_legacy_and_v2_semantics() {
        for legacy in [true, false] {
            let m = SuccinctDomainMatcher::new(
                &["only.exact.com".into()],
                &["example.org".into(), ".dotonly.net".into()],
                legacy,
            );
            assert!(m.matches("only.exact.com"));
            assert!(!m.matches("sub.only.exact.com"));
            assert!(m.matches("example.org"));
            assert!(m.matches("a.b.example.org"));
            assert!(!m.matches("notexample.org"));
            assert!(m.matches("sub.dotonly.net"));
            assert!(!m.matches("dotonly.net"));
        }
    }

    #[test]
    fn ipset_range_to_cidr_decomposition_is_exact() {
        let cidrs: Vec<IpNet> = vec![
            "192.168.0.0/24".parse().unwrap(),
            "192.168.1.0/24".parse().unwrap(),
            "2001:db8:0:1::/64".parse().unwrap(),
        ];
        let set = SrsIpSet::from_cidrs(&cidrs);
        let recovered = set.to_cidrs();
        assert_eq!(
            recovered,
            vec![
                "192.168.0.0/23".parse::<IpNet>().unwrap(),
                "2001:db8:0:1::/64".parse::<IpNet>().unwrap(),
            ]
        );
        assert!(set.contains("192.168.1.254".parse().unwrap()));
        assert!(!set.contains("192.168.2.1".parse().unwrap()));
    }

    #[test]
    fn rejects_malformed_srs_inputs() {
        assert!(SrsRuleSet::from_bytes(b"BAD\x03").is_err());
        assert!(SrsRuleSet::from_bytes(b"SRS\x00").is_err());
        assert!(SrsRuleSet::from_bytes(b"SRS\x63").is_err());
        assert!(SrsRuleSet::from_bytes(b"SRS\x03not-zlib").is_err());
    }

    #[test]
    fn router_evaluates_local_binary_srs_rule_set_from_json_config() {
        let dir = tempfile::tempdir().unwrap();
        let srs_path = dir.path().join("cn.srs");
        let rule_set = SrsRuleSet {
            version: 3,
            rules: vec![
                SrsHeadlessRule::Default(Box::new(SrsDefaultRule {
                    domain: Some(SuccinctDomainMatcher::new(
                        &["exact.cn".into()],
                        &["baidu.com".into()],
                        false,
                    )),
                    ..Default::default()
                })),
                SrsHeadlessRule::Default(Box::new(SrsDefaultRule {
                    ip_set: Some(SrsIpSet::from_cidrs(&["114.114.114.0/24".parse().unwrap()])),
                    ..Default::default()
                })),
            ],
        };
        std::fs::write(&srs_path, rule_set.to_bytes().unwrap()).unwrap();

        let routing_json = serde_json::json!({
            "rule_set": [
                {
                    "tag": "cn",
                    "type": "local",
                    "format": "binary",
                    "path": srs_path.to_str().unwrap()
                }
            ],
            "rules": [
                {
                    "rule_set": ["cn"],
                    "outbound": "direct"
                }
            ],
            "final": "proxy"
        });
        let routing: honk_config::routing::RoutingConfig =
            serde_json::from_value(routing_json).unwrap();
        let router = crate::Router::from_config(&routing).unwrap();

        assert_eq!(
            router.route(&crate::ConnectionInfo {
                domain: Some("www.baidu.com".into()),
                dst_ip: "1.1.1.1".parse().unwrap(),
                dst_port: 443,
                ..Default::default()
            }),
            "direct"
        );
        assert_eq!(
            router.route(&crate::ConnectionInfo {
                domain: Some("example.com".into()),
                dst_ip: "114.114.114.114".parse().unwrap(),
                dst_port: 53,
                ..Default::default()
            }),
            "direct"
        );
        assert_eq!(
            router.route(&crate::ConnectionInfo {
                domain: Some("github.com".into()),
                dst_ip: "140.82.121.4".parse().unwrap(),
                dst_port: 443,
                ..Default::default()
            }),
            "proxy"
        );

        // Undeclared rule_set must fail closed at router compile time.
        let bad_routing: honk_config::routing::RoutingConfig =
            serde_json::from_value(serde_json::json!({
                "rules": [{ "rule_set": ["missing"], "outbound": "direct" }],
                "final": "proxy"
            }))
            .unwrap();
        assert!(crate::Router::from_config(&bad_routing).is_err());
    }

    #[test]
    fn inline_source_and_pure_ip_ebpf_lpm_lowering() {
        let dir = tempfile::tempdir().unwrap();
        let src_path = dir.path().join("custom.json");
        std::fs::write(
            &src_path,
            serde_json::json!({
                "version": 3,
                "rules": [{ "domain_suffix": ["corp.internal"] }]
            })
            .to_string(),
        )
        .unwrap();
        let geoip_path = dir.path().join("geoip-cn.srs");
        let geoip_srs = SrsRuleSet {
            version: 3,
            rules: vec![SrsHeadlessRule::Default(Box::new(SrsDefaultRule {
                ip_set: Some(SrsIpSet::from_cidrs(&["223.5.5.0/24".parse().unwrap()])),
                ..Default::default()
            }))],
        };
        assert!(geoip_srs.pure_dst_ip_cidrs().is_some());
        std::fs::write(&geoip_path, geoip_srs.to_bytes().unwrap()).unwrap();

        let routing: honk_config::routing::RoutingConfig =
            serde_json::from_value(serde_json::json!({
                "rule_set": [
                    { "tag": "inline-ads", "type": "inline", "rules": [{ "domain_keyword": ["adserver"] }] },
                    { "tag": "corp-src", "type": "local", "format": "source", "path": src_path.to_str().unwrap() },
                    { "tag": "geoip-cn", "type": "local", "format": "binary", "path": geoip_path.to_str().unwrap() }
                ],
                "rules": [
                    { "rule_set": "inline-ads", "outbound": "block" },
                    { "rule_set": "corp-src", "outbound": "direct" },
                    { "rule_set": "geoip-cn", "outbound": "direct" }
                ],
                "final": "proxy"
            }))
            .unwrap();
        let router = crate::Router::from_config(&routing).unwrap();

        // Verify pure-IP `.srs` lowered directly to `CompiledPredicate::DestinationIp` (eBPF LPM).
        assert!(matches!(
            router.compiled_routes()[2].conditions[0].predicate,
            crate::ir::CompiledPredicate::DestinationIp(_)
        ));
        assert_eq!(
            router.route(&crate::ConnectionInfo {
                domain: Some("track.adserver.net".into()),
                ..Default::default()
            }),
            "block"
        );
        assert_eq!(
            router.route(&crate::ConnectionInfo {
                domain: Some("git.corp.internal".into()),
                ..Default::default()
            }),
            "direct"
        );
        assert_eq!(
            router.route(&crate::ConnectionInfo {
                dst_ip: "223.5.5.5".parse().unwrap(),
                ..Default::default()
            }),
            "direct"
        );
    }

    #[test]
    fn decodes_official_sing_box_compiled_srs_fixtures_and_match_source() {
        // Generated directly by `/usr/bin/sing-box rule-set compile`.
        const OFFICIAL_PURE_IP_SRS: &[u8] = &[
            83, 82, 83, 2, 120, 218, 98, 100, 96, 99, 100, 128, 0, 102, 22, 46, 6, 6, 6, 22, 174,
            255, 255, 255, 179, 28, 51, 78, 97, 0, 17, 255, 5, 20, 24, 121, 119, 48, 32, 1, 176,
            192, 127, 100, 192, 0, 8, 0, 0, 255, 255, 198, 135, 21, 197,
        ];
        const OFFICIAL_MIXED_SRS: &[u8] = &[
            83, 82, 83, 2, 120, 218, 98, 98, 96, 98, 96, 100, 96, 96, 96, 113, 98, 96, 96, 96, 218,
            26, 181, 106, 213, 170, 85, 43, 86, 49, 64, 128, 148, 82, 110, 126, 178, 94, 114, 106,
            102, 102, 78, 98, 65, 65, 94, 126, 110, 106, 81, 98, 65, 70, 69, 126, 73, 42, 87, 158,
            94, 98, 9, 87, 114, 98, 69, 234, 127, 6, 70, 6, 38, 6, 102, 70, 150, 228, 252, 162,
            130, 255, 12, 12, 156, 76, 140, 187, 21, 126, 255, 103, 96, 0, 4, 0, 0, 255, 255, 10,
            211, 25, 37,
        ];

        let ip_rs = SrsRuleSet::from_bytes(OFFICIAL_PURE_IP_SRS).expect("decode official pure IP");
        assert!(ip_rs.pure_dst_ip_cidrs().is_some_and(|v| v.len() == 3));
        assert!(ip_rs.matches(&SrsMatchInput {
            dst_ip: Some("198.51.100.42".parse().unwrap()),
            ..Default::default()
        }));
        assert!(ip_rs.matches(&SrsMatchInput {
            dst_ip: Some("2001:db8::1".parse().unwrap()),
            ..Default::default()
        }));
        assert!(!ip_rs.matches(&SrsMatchInput {
            dst_ip: Some("8.8.8.8".parse().unwrap()),
            ..Default::default()
        }));

        let mix_rs = SrsRuleSet::from_bytes(OFFICIAL_MIXED_SRS).expect("decode official mixed");
        assert!(mix_rs.matches(&SrsMatchInput {
            domain: Some("exact.example.com"),
            ..Default::default()
        }));
        assert!(mix_rs.matches(&SrsMatchInput {
            domain: Some("api.anthropic.com"),
            ..Default::default()
        }));
        assert!(mix_rs.matches(&SrsMatchInput {
            domain: Some("git.corp.local"),
            dst_port: Some(8443),
            ..Default::default()
        }));
        assert!(!mix_rs.matches(&SrsMatchInput {
            domain: Some("git.corp.local"),
            dst_port: Some(80),
            ..Default::default()
        }));

        // Verify `rule_set_ip_cidr_match_source: true` lowers pure-IP `.srs` to `SourceIp` LPM.
        let dir = tempfile::tempdir().unwrap();
        let ip_path = dir.path().join("official-ip.srs");
        std::fs::write(&ip_path, OFFICIAL_PURE_IP_SRS).unwrap();
        let routing: honk_config::routing::RoutingConfig = serde_json::from_value(serde_json::json!({
            "rule_set": [
                { "tag": "src-nets", "type": "local", "format": "binary", "path": ip_path.to_str().unwrap() }
            ],
            "rules": [
                { "rule_set": "src-nets", "rule_set_ip_cidr_match_source": true, "outbound": "direct" }
            ],
            "final": "proxy"
        }))
        .unwrap();
        let router = crate::Router::from_config(&routing).unwrap();
        assert!(matches!(
            router.compiled_routes()[0].conditions[0].predicate,
            crate::ir::CompiledPredicate::SourceIp(_)
        ));
        assert_eq!(
            router.route(&crate::ConnectionInfo {
                src_ip: "198.51.100.7".parse().unwrap(),
                dst_ip: "1.1.1.1".parse().unwrap(),
                ..Default::default()
            }),
            "direct"
        );
    }
}
