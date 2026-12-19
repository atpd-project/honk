//! Native `sing-box` binary rule-set (`.srs` v1–v4) decoder, encoder, and
//! runtime matcher.
//!
//! Wire format matches `github.com/sagernet/sing-box/common/srs` and
//! `github.com/sagernet/sing/common/domain` bit-for-bit:
//! - 3-byte magic `SRS` (`[0x53, 0x52, 0x53]`) + 1-byte version (`1..=4`)
//! - zlib stream containing `uvarint` rule count + headless Default/Logical rules
//! - Succinct LOUDS trie for domain / domain_suffix / AdGuard domain matching
//! - Sorted inclusive IPv4/IPv6 range sets for O(log N) CIDR matching

mod codec;
mod ip_set;
mod source_json;
mod succinct;

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::Path;

use anyhow::{Context, Result, bail};
use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use ipnet::IpNet;
use regex::Regex;

pub(crate) use codec::{
    BinCursor, SrsBlobSink, SrsBlobSource, decode_rules_with_blobs, encode_rules_with_blobs,
    write_uvarint,
};
use codec::{InlineBlobSink, InlineBlobSource};
pub use ip_set::SrsIpSet;
use source_json::parse_json_headless_rule;
pub(crate) use succinct::SuccinctSet;
pub use succinct::{AdGuardDomainMatcher, SuccinctDomainMatcher};

/// Magic header for `sing-box` binary `.srs` files (`"SRS"`).
pub const SRS_MAGIC: [u8; 3] = *b"SRS";
/// Latest supported `.srs` format version.
pub const SRS_MAX_VERSION: u8 = 4;
/// Upper bound on decompressed `.srs` payload size (64 MiB) to prevent zip bombs.
const MAX_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;
/// Maximum logical rule nesting depth (matches `sing-box` `maxLogicalRuleDepth`).
pub(super) const MAX_LOGICAL_DEPTH: usize = 100;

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

#[cfg(test)]
mod tests;
