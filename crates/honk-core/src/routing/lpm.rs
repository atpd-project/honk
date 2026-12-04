use super::*;

/// Sorted, merged IPv4/IPv6 CIDR interval matcher in O(log N) time.
/// Keeps `geoip:cn` (~9.7k CIDRs) to ~160 KiB instead of megabytes of bit-trie nodes.
#[derive(Debug, Clone)]
pub(crate) struct BinaryLpmTrie {
    v4_ranges: Box<[(u32, u32)]>,
    v6_ranges: Box<[(u128, u128)]>,
}

fn merge_ranges<T: Ord + Copy>(
    mut ranges: Vec<(T, T)>,
    max_val: T,
    inc: fn(T) -> T,
) -> Box<[(T, T)]> {
    if ranges.is_empty() {
        return Box::new([]);
    }
    ranges.sort_unstable();
    let mut merged: Vec<(T, T)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut()
            && (last.1 == max_val || start <= inc(last.1))
        {
            if end > last.1 {
                last.1 = end;
            }
        } else {
            merged.push((start, end));
        }
    }
    merged.into_boxed_slice()
}

fn cidr_range_v4(addr: u32, prefix: u8) -> (u32, u32) {
    if prefix == 0 {
        return (0, u32::MAX);
    }
    let mask = !0u32 << (32 - prefix);
    let start = addr & mask;
    (start, start | !mask)
}

fn cidr_range_v6(addr: u128, prefix: u8) -> (u128, u128) {
    if prefix == 0 {
        return (0, u128::MAX);
    }
    let mask = !0u128 << (128 - prefix);
    let start = addr & mask;
    (start, start | !mask)
}

fn contains_in_ranges<T: Ord + Copy>(ranges: &[(T, T)], addr: T) -> bool {
    let idx = ranges.partition_point(|&(start, _)| start <= addr);
    idx > 0 && addr <= ranges[idx - 1].1
}

impl BinaryLpmTrie {
    pub(crate) fn from_nets(nets: &[ipnet::IpNet]) -> Self {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();

        for net in nets {
            let prefix = net.prefix_len();
            match net.addr() {
                IpAddr::V4(ip) => v4.push(cidr_range_v4(u32::from(ip), prefix)),
                IpAddr::V6(ip) => v6.push(cidr_range_v6(u128::from(ip), prefix)),
            }
        }
        Self {
            v4_ranges: merge_ranges(v4, u32::MAX, |x| x + 1),
            v6_ranges: merge_ranges(v6, u128::MAX, |x| x + 1),
        }
    }

    pub(crate) fn matches(&self, ip: &IpAddr) -> bool {
        match ip {
            IpAddr::V4(ip) => contains_in_ranges(&self.v4_ranges, u32::from(*ip)),
            IpAddr::V6(ip) => contains_in_ranges(&self.v6_ranges, u128::from(*ip)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    #[test]
    fn merged_cidr_ranges_preserve_overlapping_and_default_routes() {
        let nets = [
            "192.0.2.0/24".parse().unwrap(),
            "192.0.3.0/24".parse().unwrap(),
            "192.0.2.128/25".parse().unwrap(),
            "2001:db8::/33".parse().unwrap(),
        ];
        let trie = super::BinaryLpmTrie::from_nets(&nets);
        assert_eq!(trie.v4_ranges.len(), 1);
        assert_eq!(trie.v6_ranges.len(), 1);
        assert!(trie.matches(&"192.0.2.1".parse::<IpAddr>().unwrap()));
        assert!(trie.matches(&"192.0.3.254".parse::<IpAddr>().unwrap()));
        assert!(!trie.matches(&"192.0.4.1".parse::<IpAddr>().unwrap()));
        assert!(trie.matches(&"2001:db8:7fff::1".parse::<IpAddr>().unwrap()));
        assert!(!trie.matches(&"2001:db8:8000::1".parse::<IpAddr>().unwrap()));

        let all = super::BinaryLpmTrie::from_nets(&[
            "0.0.0.0/0".parse().unwrap(),
            "::/0".parse().unwrap(),
        ]);
        assert!(all.matches(&"255.255.255.255".parse::<IpAddr>().unwrap()));
        assert!(all.matches(&"ffff::1".parse::<IpAddr>().unwrap()));
    }
}
