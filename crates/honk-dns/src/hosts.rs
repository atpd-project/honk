//! Runtime lookup table for `DnsServer::Hosts` (`"type": "hosts"`).

use std::collections::HashMap;
use std::fs;
use std::io;
use std::net::IpAddr;

use honk_config::dns::{HostsDnsPredefinedValue, HostsDnsServer};

/// Maximum number of alias hops followed in a single lookup.
pub const MAX_ALIAS_DEPTH: usize = 8;

const QTYPE_A: u16 = 1;
const QTYPE_AAAA: u16 = 28;

#[derive(Debug, Clone, PartialEq, Eq)]
enum HostsEntry {
    Addresses(Vec<IpAddr>),
    Alias(String),
}

#[derive(Debug, thiserror::Error)]
pub enum HostsError {
    #[error("failed to read hosts file {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("hosts alias cycle detected at {0}")]
    AliasCycle(String),
    #[error("hosts alias chain exceeded max depth {MAX_ALIAS_DEPTH} at {0}")]
    AliasDepthExceeded(String),
}

/// Static hosts lookup table built from [`HostsDnsServer`].
///
/// `predefined` entries take precedence over entries loaded from `path`.
#[derive(Debug, Default, Clone)]
pub struct HostsTable {
    predefined: HashMap<String, HostsEntry>,
    file_entries: HashMap<String, Vec<IpAddr>>,
}

impl HostsTable {
    /// Build a [`HostsTable`] from a [`HostsDnsServer`] config.
    pub fn from_config(server: &HostsDnsServer) -> Result<Self, HostsError> {
        let mut table = Self::default();
        for raw_path in &server.path {
            let path = honk_config::paths::resolve_dependency_path(raw_path);
            let content = fs::read_to_string(&path).map_err(|source| HostsError::Io {
                path: path.display().to_string(),
                source,
            })?;
            table.load_hosts_content(&content);
        }
        for (domain, value) in &server.predefined {
            let key = normalize_domain(domain);
            if key.is_empty() {
                continue;
            }
            let entry = match value {
                HostsDnsPredefinedValue::Address(addr) => HostsEntry::Addresses(vec![*addr]),
                HostsDnsPredefinedValue::Addresses(addrs) => HostsEntry::Addresses(addrs.clone()),
                HostsDnsPredefinedValue::Domain(target) => {
                    HostsEntry::Alias(normalize_domain(target))
                }
            };
            table.predefined.insert(key, entry);
        }
        table.validate_aliases()?;
        Ok(table)
    }

    /// Parse `/etc/hosts`-style content into the file entry table.
    pub fn load_hosts_content(&mut self, content: &str) {
        parse_hosts_content(&mut self.file_entries, content);
    }

    fn validate_aliases(&self) -> Result<(), HostsError> {
        for (domain, entry) in &self.predefined {
            if matches!(entry, HostsEntry::Alias(_)) {
                let _ = self.lookup(domain, None)?;
            }
        }
        Ok(())
    }

    /// Resolve `domain` against `predefined` (taking precedence) and loaded hosts files.
    ///
    /// When `qtype` is `Some(1)` (`A`) or `Some(28)` (`AAAA`), results are filtered to
    /// IPv4 or IPv6 respectively. Other explicit query types return an empty list.
    /// When `qtype` is `None`, all matching addresses are returned.
    pub fn lookup(&self, domain: &str, qtype: Option<u16>) -> Result<Vec<IpAddr>, HostsError> {
        let mut current = normalize_domain(domain);
        if current.is_empty() {
            return Ok(Vec::new());
        }
        let mut visited = Vec::with_capacity(MAX_ALIAS_DEPTH + 1);
        visited.push(current.clone());

        for depth in 0..=MAX_ALIAS_DEPTH {
            match self.predefined.get(&current) {
                Some(HostsEntry::Addresses(addrs)) => return Ok(filter_by_qtype(addrs, qtype)),
                Some(HostsEntry::Alias(target)) => {
                    if visited.iter().any(|seen| seen == target) {
                        return Err(HostsError::AliasCycle(target.clone()));
                    }
                    if depth == MAX_ALIAS_DEPTH {
                        return Err(HostsError::AliasDepthExceeded(current));
                    }
                    visited.push(target.clone());
                    current = target.clone();
                }
                None => {
                    return Ok(self
                        .file_entries
                        .get(&current)
                        .map_or_else(Vec::new, |addrs| filter_by_qtype(addrs, qtype)));
                }
            }
        }

        Err(HostsError::AliasDepthExceeded(current))
    }
}

fn normalize_domain(domain: &str) -> String {
    let mut name = domain.trim_end_matches('.').to_owned();
    name.make_ascii_lowercase();
    name
}

fn filter_by_qtype(addrs: &[IpAddr], qtype: Option<u16>) -> Vec<IpAddr> {
    match qtype {
        None => addrs.to_vec(),
        Some(QTYPE_A) => addrs.iter().copied().filter(IpAddr::is_ipv4).collect(),
        Some(QTYPE_AAAA) => addrs.iter().copied().filter(IpAddr::is_ipv6).collect(),
        Some(_) => Vec::new(),
    }
}

fn parse_hosts_content(entries: &mut HashMap<String, Vec<IpAddr>>, content: &str) {
    for line in content.lines() {
        let record = line.split_once('#').map_or(line, |(head, _)| head);
        let mut fields = record.split_whitespace();
        let Some(addr) = fields.next().and_then(|s| s.parse::<IpAddr>().ok()) else {
            continue;
        };
        for host in fields {
            let name = normalize_domain(host);
            if name.is_empty() {
                continue;
            }
            let list = entries.entry(name).or_default();
            if !list.contains(&addr) {
                list.push(addr);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use HostsDnsPredefinedValue as Val;
    use std::collections::BTreeMap;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn build(
        entries: impl IntoIterator<Item = (&'static str, Val)>,
    ) -> Result<HostsTable, HostsError> {
        let predefined = entries
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect::<BTreeMap<_, _>>();
        HostsTable::from_config(&HostsDnsServer {
            predefined,
            ..Default::default()
        })
    }

    fn look(t: &HostsTable, name: &str, q: Option<u16>) -> Vec<IpAddr> {
        t.lookup(name, q).unwrap()
    }

    #[test]
    fn predefined_single_multi_and_qtype_filter() {
        let t = build([
            ("One.Example.COM.", Val::Address(ip("10.0.0.1"))),
            (
                "dual.example.com",
                Val::Addresses(vec![ip("10.0.0.2"), ip("2001:db8::2")]),
            ),
        ])
        .unwrap();
        assert_eq!(look(&t, "one.example.com", None), [ip("10.0.0.1")]);
        assert_eq!(
            look(&t, "DUAL.EXAMPLE.COM.", Some(QTYPE_A)),
            [ip("10.0.0.2")]
        );
        assert_eq!(
            look(&t, "dual.example.com", Some(QTYPE_AAAA)),
            [ip("2001:db8::2")]
        );
        assert!(look(&t, "dual.example.com", Some(16)).is_empty());
    }

    #[test]
    fn predefined_alias_chain_and_cycle_rejection() {
        let mut t = build([
            ("a.example", Val::Domain("B.EXAMPLE.".into())),
            ("b.example", Val::Domain("c.example".into())),
        ])
        .unwrap();
        t.load_hosts_content("192.0.2.9 c.example\n");
        assert_eq!(look(&t, "a.example", Some(QTYPE_A)), [ip("192.0.2.9")]);

        let err = build([
            ("x.example", Val::Domain("y.example".into())),
            ("y.example", Val::Domain("x.example".into())),
        ])
        .unwrap_err();
        assert!(matches!(err, HostsError::AliasCycle(_)));
    }

    #[test]
    fn hosts_file_parsing_and_predefined_precedence() {
        let mut t = build([("override.local", Val::Address(ip("127.0.0.99")))]).unwrap();
        t.load_hosts_content(
            "# full line comment\n\n\
             127.0.0.1 LocalHost. override.local  # inline comment\n\
             ::1       LOCALHOST\n\
             not-an-ip ignored.local\n\
             127.0.0.1 localhost\n",
        );
        assert_eq!(look(&t, "localhost.", None), [ip("127.0.0.1"), ip("::1")]);
        assert_eq!(
            look(&t, "override.local", Some(QTYPE_A)),
            [ip("127.0.0.99")]
        );
        assert!(look(&t, "ignored.local", None).is_empty());
    }
}
