//! Sorted inclusive IPv4/IPv6 range set with O(log N) binary search and CIDR conversion.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::{Result, bail};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};

use super::codec::{BinCursor, read_ipset_addr, write_uvarint};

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

    pub(super) fn read(cursor: &mut BinCursor<'_>) -> Result<Self> {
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

    pub(super) fn write(&self, out: &mut Vec<u8>) {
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
