//! Parsed dae-expression goldens shared by the unprivileged userspace check and
//! the root-gated real-object comparison, so every rule text is proven on both.

use super::sample;
use crate::{ConnectionInfo, Router};

pub struct ParsedCase {
    pub label: String,
    pub expression: String,
    pub samples: Vec<(ConnectionInfo, bool)>,
}

impl ParsedCase {
    fn new(label: impl Into<String>, expression: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            expression: expression.into(),
            samples: Vec::new(),
        }
    }

    fn domains(self, domains: &[(&str, bool)]) -> Self {
        self.values(set_domain, domains)
    }

    fn destinations(self, destinations: &[(&str, bool)]) -> Self {
        self.values(set_destination, destinations)
    }

    fn values(mut self, set: Setter, values: &[(&str, bool)]) -> Self {
        for &(value, hit) in values {
            self = self.with(hit, |c| set(c, value));
        }
        self
    }

    fn with(mut self, hit: bool, change: impl FnOnce(&mut ConnectionInfo)) -> Self {
        self.samples.push((sample(change), hit));
        self
    }

    /// `-> proxy(must)` with `default: block`, so a hit and a miss differ in
    /// both outbound and `must`.
    pub fn router(&self) -> Router {
        let mut routing = honk_config::routing::RoutingConfig::default();
        routing.rules = vec![parse_rule_expression(&self.label, &self.expression)];
        routing.default_outbound = "block".to_owned();
        Router::from_config(&routing).unwrap()
    }
}

fn parse_rule_expression(name: &str, expression: &str) -> honk_config::routing::RoutingRule {
    let mut condition = honk_config::routing::RoutingCondition::default();
    for raw_term in expression.split("&&") {
        let term = raw_term.trim();
        let (negated, call) = match term.strip_prefix('!') {
            Some(rest) => (true, rest.trim()),
            None => (false, term),
        };
        let open = call.find('(').expect("predicate call opening paren");
        assert!(call.ends_with(')'), "predicate call closing paren: {call}");
        let func = call[..open].trim();
        let args = call[open + 1..call.len() - 1]
            .split(',')
            .map(|arg| {
                let s = arg.trim();
                if s.len() >= 2
                    && ((s.starts_with('\'') && s.ends_with('\''))
                        || (s.starts_with('"') && s.ends_with('"')))
                {
                    s[1..s.len() - 1].to_owned()
                } else {
                    s.to_owned()
                }
            })
            .collect::<Vec<_>>();
        for arg in args {
            let push_domain = |dst: &mut Vec<String>,
                               dst_suffix: &mut Vec<String>,
                               dst_kw: &mut Vec<String>,
                               dst_re: &mut Vec<String>| {
                if let Some(v) = arg.strip_prefix("full:") {
                    dst.push(v.to_owned());
                } else if let Some(v) = arg.strip_prefix("keyword:") {
                    dst_kw.push(v.to_owned());
                } else if let Some(v) = arg.strip_prefix("regex:") {
                    dst_re.push(v.to_owned());
                } else if let Some(v) = arg.strip_prefix("suffix:") {
                    dst_suffix.push(v.to_owned());
                } else {
                    dst_suffix.push(arg.clone());
                }
            };
            match (negated, func) {
                (false, "domain") => push_domain(
                    &mut condition.domain,
                    &mut condition.domain_suffix,
                    &mut condition.domain_keyword,
                    &mut condition.domain_regex,
                ),
                (true, "domain") => push_domain(
                    &mut condition.not.domain,
                    &mut condition.not.domain_suffix,
                    &mut condition.not.domain_keyword,
                    &mut condition.not.domain_regex,
                ),
                (false, "dip") => condition.ip.push(arg),
                (true, "dip") => condition.not.ip.push(arg),
                (true, "sip") => condition.not.source_ip.push(arg),
                (false, "sip") => condition.source_ip.push(arg),
                (true, "dport") => condition.not.port.push(arg),
                (false, "dport") => condition.port.push(arg),
                (true, "sport") => condition.not.source_port.push(arg),
                (false, "sport") => condition.source_port.push(arg),
                (true, "l4proto") => condition.not.protocol.push(arg),
                (false, "l4proto") => condition.protocol.push(arg),
                (true, "pname") => condition.not.process_name.push(arg),
                (false, "pname") => condition.process_name.push(arg),
                (true, "mac") => condition.not.mac.push(arg),
                (false, "mac") => condition.mac.push(arg),
                (true, "ipversion") => condition.not.ip_version.push(arg),
                (false, "ipversion") => condition.ip_version.push(arg),
                (true, "dscp") => condition.not.dscp.push(arg),
                (false, "dscp") => condition.dscp.push(arg),
                (true, "clash_mode") => condition.not.clash_mode.push(arg),
                (false, "clash_mode") => condition.clash_mode.push(arg),
                (_, other) => panic!("unsupported rule predicate: {other}"),
            }
        }
    }
    honk_config::routing::RoutingRule {
        name: name.to_owned(),
        condition,
        outbound: honk_config::routing::RoutingOutbound::Simple("proxy".to_owned()),
        priority: 0,
        must: true,
        mark: 0,
    }
}

type Setter = fn(&mut ConnectionInfo, &str);
/// `(label, argument, sample)`: the sample is matched by that argument alone.
type Kind = (&'static str, &'static str, &'static str);

fn set_domain(connection: &mut ConnectionInfo, domain: &str) {
    connection.domain = Some(domain.into());
}

fn set_destination(connection: &mut ConnectionInfo, destination: &str) {
    connection.dst_ip = destination.parse().unwrap();
    if connection.dst_ip.is_ipv6() {
        connection.src_ip = "fd00::2".parse().unwrap();
    }
}

const DOMAIN_KINDS: &[Kind] = &[
    ("bare", "alias.test", "a.alias.test"),
    ("suffix", "suffix:plain.test", "a.plain.test"),
    ("full", "full:exact.test", "exact.test"),
    ("keyword", "keyword:kw", "a-kw-b.test"),
    ("regex", r"regex:^re[0-9]+\.test$", "re7.test"),
];
const DOMAIN_MISS: &str = "miss.example";

const DESTINATION_KINDS: &[Kind] = &[
    ("v4-cidr", "45.0.0.0/16", "45.0.7.7"),
    ("v4-host", "8.8.4.4", "8.8.4.4"),
    ("v6-cidr", "2001:db9::/32", "2001:db9::5"),
    ("v6-host", "2606:4700::1111", "2606:4700::1111"),
];
const DESTINATION_MISSES: &[&str] = &["8.8.8.8", "2606:4700::1"];

pub fn cases() -> Vec<ParsedCase> {
    let mut cases = single_domain_cases();
    cases.extend(
        union_cases("domain", DOMAIN_KINDS, &[DOMAIN_MISS], set_domain)
            .into_iter()
            .map(|case| {
                // An unknown domain is "not x", so only a negated call matches.
                let negated = case.expression.starts_with('!');
                case.with(negated, |_| {})
            }),
    );
    cases.extend(union_cases(
        "dip",
        DESTINATION_KINDS,
        DESTINATION_MISSES,
        set_destination,
    ));
    cases.extend(destination_overlap_cases());
    cases.extend(cross_function_cases());
    cases.extend(scalar_cases());
    cases
}

fn single_domain_cases() -> Vec<ParsedCase> {
    [
        (
            "bare-domain-suffix",
            "domain(alias.test)",
            &[
                ("alias.test", true),
                ("a.alias.test", true),
                ("notalias.test", true),
                ("ALIAS.TEST", false),
            ][..],
        ),
        (
            "explicit-domain-suffix",
            "domain(suffix:alias.test)",
            &[
                ("alias.test", true),
                ("a.alias.test", true),
                ("notalias.test", true),
                ("other.test", false),
            ],
        ),
        (
            "question-wildcard",
            "domain(full:q?.wild.test)",
            &[
                ("q1.wild.test", true),
                ("qa.wild.test", true),
                ("q.wild.test", false),
                ("qab.wild.test", false),
            ],
        ),
    ]
    .into_iter()
    .map(|(label, expression, domains)| {
        ParsedCase::new(label, expression)
            .domains(domains)
            .with(false, |_| {})
    })
    .collect()
}

/// Every pair of argument kinds inside one call, and all kinds together, plain
/// and negated: one call is a union, so each member's own sample hits and only
/// the shared misses fail.
fn union_cases(call: &str, kinds: &[Kind], misses: &[&str], set: Setter) -> Vec<ParsedCase> {
    let mut groups = Vec::new();
    for (index, first) in kinds.iter().enumerate() {
        for second in &kinds[index + 1..] {
            groups.push(vec![first, second]);
        }
    }
    groups.push(kinds.iter().collect());
    let mut cases = Vec::new();
    for members in groups {
        let label = members.iter().map(|kind| kind.0).collect::<Vec<_>>();
        let arguments = members.iter().map(|kind| kind.1).collect::<Vec<_>>();
        for negated in [false, true] {
            let bang = if negated { "!" } else { "" };
            let hits = members.iter().map(|kind| (kind.2, !negated));
            let misses = misses.iter().map(|miss| (*miss, negated));
            cases.push(
                ParsedCase::new(
                    format!("{bang}{call}:{}", label.join("+")),
                    format!("{bang}{call}({})", arguments.join(", ")),
                )
                .values(set, &hits.chain(misses).collect::<Vec<_>>()),
            );
        }
    }
    cases
}

/// Literal prefixes nested in, equal to, or covering each other, within one
/// call and across a positive and a negated call.
fn destination_overlap_cases() -> Vec<ParsedCase> {
    vec![
        ParsedCase::new(
            "cidr-inside-cidr",
            "dip(198.51.100.128/25, 198.51.100.0/24, 2001:db8::/32)",
        )
        .destinations(&[
            ("198.51.100.9", true),
            ("198.51.100.200", true),
            ("2001:db8::9", true),
            ("198.51.101.1", false),
        ]),
        ParsedCase::new(
            "cidr-minus-nested-cidr",
            "dip(198.51.100.0/24, 2001:db8::/32) && !dip(198.51.100.128/25)",
        )
        .destinations(&[
            ("198.51.100.9", true),
            ("2001:db8::9", true),
            ("198.51.100.200", false),
            ("8.8.8.8", false),
        ]),
        ParsedCase::new(
            "cidr-minus-covering-cidr",
            "dip(198.51.100.128/25) && !dip(198.51.100.0/24)",
        )
        .destinations(&[("198.51.100.200", false), ("198.51.100.9", false)]),
        ParsedCase::new(
            "cidr-minus-hole",
            "dip(198.51.0.0/16, 2001:db8::/31) && !dip(198.51.100.0/24, 2001:db8::/32)",
        )
        .destinations(&[
            ("198.51.7.7", true),
            ("2001:db9::5", true),
            ("198.51.100.9", false),
            ("2001:db8::9", false),
        ]),
        ParsedCase::new(
            "negated-union-of-cidrs",
            "!dip(10.0.0.0/8, fd00::/8, 2001:db9::/32) && l4proto(udp)",
        )
        .with(true, |c| {
            set_destination(c, "8.8.8.8");
            c.protocol = "udp";
        })
        .with(false, |c| {
            set_destination(c, "2001:db9::5");
            c.protocol = "udp";
        })
        .with(false, |c| {
            set_destination(c, "fd01::9");
            c.protocol = "udp";
        })
        .with(false, |c| set_destination(c, "8.8.8.8")),
    ]
}

fn cross_function_cases() -> Vec<ParsedCase> {
    let lab_ip = |c: &mut ConnectionInfo| c.dst_ip = "198.51.100.9".parse().unwrap();
    vec![
        ParsedCase::new(
            "mixed-domain-and-port",
            "domain(suffix:suffix.test, full:exact.test) && dport(443)",
        )
        .with(true, |c| {
            c.domain = Some("exact.test".into());
            c.dst_port = 443;
        })
        .with(true, |c| {
            c.domain = Some("a.suffix.test".into());
            c.dst_port = 443;
        })
        .with(false, |c| c.domain = Some("exact.test".into()))
        .with(false, |c| {
            c.domain = Some(DOMAIN_MISS.into());
            c.dst_port = 443;
        }),
        ParsedCase::new(
            "mixed-domain-and-negated-cidr",
            "domain(keyword:needle, suffix:alias.test) && !dip(198.51.100.0/24)",
        )
        .with(true, |c| c.domain = Some("a.alias.test".into()))
        .with(true, |c| c.domain = Some("a-needle-b.test".into()))
        .with(false, |c| {
            c.domain = Some("a.alias.test".into());
            lab_ip(c);
        })
        .with(false, |c| c.domain = Some(DOMAIN_MISS.into())),
        ParsedCase::new(
            "negated-mixed-domain-and-protocol",
            "!domain(full:full.test, keyword:kw) && l4proto(udp)",
        )
        .with(true, |c| {
            c.domain = Some(DOMAIN_MISS.into());
            c.protocol = "udp";
        })
        .with(true, |c| c.protocol = "udp")
        .with(false, |c| {
            c.domain = Some("full.test".into());
            c.protocol = "udp";
        })
        .with(false, |c| {
            c.domain = Some("a-kw-b.test".into());
            c.protocol = "udp";
        })
        .with(false, |c| c.domain = Some(DOMAIN_MISS.into())),
        ParsedCase::new(
            "positive-and-negated-domain-calls",
            "domain(suffix:suffix.test, keyword:kw) && !domain(full:deny.suffix.test)",
        )
        .domains(&[
            ("a.suffix.test", true),
            ("a-kw-b.test", true),
            ("deny.suffix.test", false),
            (DOMAIN_MISS, false),
        ]),
    ]
}

fn scalar_cases() -> Vec<ParsedCase> {
    let mut cases = Vec::new();
    for source in [false, true] {
        let field = if source { "sport" } else { "dport" };
        for (values, endpoints) in [
            (
                "0,1,65535",
                &[
                    (0, true),
                    (1, true),
                    (65535, true),
                    (2, false),
                    (65534, false),
                ][..],
            ),
            (
                "0-65535",
                &[(0, true), (1, true), (32768, true), (65535, true)],
            ),
        ] {
            let mut case =
                ParsedCase::new(format!("{field}-{values}"), format!("{field}({values})"));
            for &(port, hit) in endpoints {
                case = case.with(hit, |c| {
                    if source {
                        c.src_port = port
                    } else {
                        c.dst_port = port
                    }
                });
            }
            cases.push(case);
        }
    }
    cases.push(
        ParsedCase::new("dscp-endpoints", "dscp(0,63)")
            .with(true, |c| c.dscp = Some(0))
            .with(true, |c| c.dscp = Some(63))
            .with(false, |c| c.dscp = Some(46))
            .with(false, |c| c.dscp = None),
    );
    cases.push(
        ParsedCase::new("protocol-union", "l4proto(tcp,udp)")
            .with(true, |_| {})
            .with(true, |c| c.protocol = "udp"),
    );
    let ipv6 = |c: &mut ConnectionInfo| {
        c.src_ip = "2001:db8::2".parse().unwrap();
        c.dst_ip = "2001:db8::9".parse().unwrap();
    };
    for (expression, v4_hit, v6_hit) in [
        ("ipversion(ipv4)", true, false),
        ("ipversion(ipv6)", false, true),
        ("ipversion(ipv4,ipv6)", true, true),
        ("!ipversion(ipv4)", false, true),
    ] {
        cases.push(
            ParsedCase::new(expression, expression)
                .with(v4_hit, |_| {})
                .with(v6_hit, ipv6),
        );
    }
    cases
}

#[test]
fn parsed_expressions_match_independent_cases() {
    for case in cases() {
        let router = case.router();
        for (index, (connection, hit)) in case.samples.iter().enumerate() {
            let (action, _) = router.route_action(connection);
            assert_eq!(
                (action.outbound.as_str(), action.must),
                if *hit {
                    ("proxy", true)
                } else {
                    ("block", false)
                },
                "{}/{index}: `{}`",
                case.label,
                case.expression
            );
            // The kernel sees only the userspace domain bitmap, never the name.
            let bitmap = connection
                .domain
                .as_deref()
                .and_then(|domain| router.domain_bitmap(domain));
            let mut projected = connection.clone();
            projected.domain = None;
            assert_eq!(
                router
                    .route_full_with_domain_bitmap(&projected, bitmap.as_ref())
                    .map(|result| result.rule_id),
                router.route_full(connection).map(|result| result.rule_id),
                "{}/{index}: bitmap projection",
                case.label
            );
        }
    }
}

/// Union cases prove each member only if its sample is matched by that kind
/// alone and the shared misses are matched by none.
#[test]
fn union_kind_samples_are_exclusive() {
    for (call, kinds, misses, set) in [
        (
            "domain",
            DOMAIN_KINDS,
            &[DOMAIN_MISS][..],
            set_domain as Setter,
        ),
        (
            "dip",
            DESTINATION_KINDS,
            DESTINATION_MISSES,
            set_destination,
        ),
    ] {
        for kind in kinds {
            let router = ParsedCase::new(kind.0, format!("{call}({})", kind.1)).router();
            for &other in kinds.iter().map(|other| &other.2).chain(misses) {
                let expected = if other == kind.2 { "proxy" } else { "block" };
                let connection = sample(|c| set(c, other));
                assert_eq!(router.route(&connection), expected, "{} on {other}", kind.0);
            }
        }
    }
}
