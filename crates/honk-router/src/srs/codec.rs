//! Wire readers / writers (shared between zlib `.srs` and mmap `.srsm`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::{Context, Result, bail};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use regex::Regex;

use super::{
    AdGuardDomainMatcher, MAX_LOGICAL_DEPTH, PortRange, SrsDefaultRule, SrsHeadlessRule, SrsIpSet,
    SrsLogicalMode, SrsLogicalRule, SuccinctDomainMatcher,
};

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

pub(super) struct InlineBlobSink;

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

pub(super) struct InlineBlobSource;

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

    pub(super) fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    pub(super) fn read_u8(&mut self, ctx: &str) -> Result<u8> {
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

    pub(super) fn read_bytes(&mut self, len: usize, ctx: &str) -> Result<&'a [u8]> {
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

    pub(super) fn read_u64_be(&mut self, ctx: &str) -> Result<u64> {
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

    pub(super) fn read_u64_be_vec(&mut self, len: usize, ctx: &str) -> Result<Vec<u64>> {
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

pub(super) fn read_ipset_addr(cursor: &mut BinCursor<'_>) -> Result<IpAddr> {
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

pub(super) fn compile_regexes(raw: &[String]) -> Result<Vec<Regex>> {
    raw.iter()
        .map(|pat| Regex::new(pat).with_context(|| format!("invalid .srs regex '{pat}'")))
        .collect()
}

pub(super) fn parse_port_ranges(raw: &[String]) -> Result<Vec<PortRange>> {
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
