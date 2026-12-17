//! Routing engine: compiles rules and determines outbound for connections.

use honk_config::routing::{RoutingConfig, RoutingRule};
pub use honk_ebpf_common::DomainRouting;
use honk_ebpf_common::ROUTING_FACT_CAPACITY;
use honk_outbound::proxy::DirectMark;
use regex::Regex;
use std::{net::IpAddr, sync::Arc};

mod domain;
mod fingerprint;
mod geo;
mod ir;
#[cfg(any(feature = "ebpf", feature = "test-support", test))]
mod lan_protection;
mod lpm;

#[cfg(feature = "native-api")]
pub mod native;
pub mod srs;
pub use domain::{CompactDomainSet, CompiledRegexSet, GeositeMatcher};
use domain::{DomainMatcher, DomainRegistry};
#[cfg(feature = "native-api")]
pub use geo::GeoAssetSnapshot;
pub use geo::{GeoAssets, GeoRequirements, GeoSourceSet};
pub use ir::SharedMatchers;
pub use ir::{CompiledCondition, CompiledPredicate, IpMatcher, PortRange};
pub use lpm::BinaryLpmTrie;

// Read-only dat scan API consumed by honk-tool (`geosite`/`geoip`
// subcommands); separate from the routing hot path.
pub use geo::{
    GeoipCategory, GeoipScan, GeositeCategory, GeositeEntry, GeositeKind, GeositeScan,
    find_geoip_dat, find_geosite_dat,
};
const KERNEL_COMM_VISIBLE_LEN: usize = honk_ebpf_common::TASK_COMM_LEN - 1;

fn normalize_process_matcher(name: &str) -> String {
    let bytes = name.as_bytes();
    let len = bytes.len().min(KERNEL_COMM_VISIBLE_LEN);
    String::from_utf8_lossy(&bytes[..len]).into_owned()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteAction {
    pub outbound: String,
    pub must: bool,
    pub mark: Option<DirectMark>,
    pub direct_mark_index: Option<u8>,
}

impl RouteAction {
    pub fn is_terminal_direct_mark(&self) -> bool {
        self.must && self.outbound == "direct" && self.mark.is_some()
    }
}

#[derive(Debug, Clone)]
pub struct CompiledRoute {
    pub id: u32,
    pub name: String,
    /// Clash-style matched-rule type and payload (`clash_rule_parts`).
    pub rule_type: String,
    pub rule_payload: String,
    pub priority: u32,
    pub conditions: Vec<CompiledCondition>,
    pub action: RouteAction,
    /// The configured conditions as dae text, bounded; rendered once here so
    /// every API projection shows the same spelling without touching matchers.
    pub expression: String,
    /// Source-spelled conditions in compiled order; never expanded GeoIP networks.
    #[cfg(feature = "native-api")]
    pub condition_expressions: Vec<String>,
}

impl CompiledRoute {
    /// Whether the rule references any domain-class matcher, positive or negated.
    pub fn has_domain_conditions(&self) -> bool {
        self.conditions
            .iter()
            .any(|condition| matches!(condition.predicate, CompiledPredicate::Domain(_)))
    }
}

// The untimed production specialization has no clock reads or per-alternative budget branch.
fn bounded_any<const BOUNDED: bool, T>(
    values: &[T],
    deadline: Option<std::time::Instant>,
    mut matches: impl FnMut(&T) -> bool,
) -> bool {
    values
        .iter()
        .take_while(|_| !BOUNDED || deadline.is_some_and(|end| std::time::Instant::now() < end))
        .any(&mut matches)
}

#[derive(Debug, Clone)]
pub struct ConnectionInfo {
    pub domain: Option<String>,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub protocol: &'static str,
    pub process_name: Option<String>,
    pub mac: Option<String>,
    pub dscp: Option<u8>,
    /// Active Clash mode id, read once per flow from `ModeState`.
    pub clash_mode: u8,
    pub inbound: Option<String>,
    pub inbound_type: Option<String>,
    pub auth_user: Option<String>,
    pub user_id: Option<u32>,
    pub android_user: Option<u32>,
    pub package_name: Option<String>,
}

impl Default for ConnectionInfo {
    fn default() -> Self {
        Self {
            domain: None,
            dst_ip: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            dst_port: 0,
            src_ip: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            src_port: 0,
            protocol: "tcp",
            process_name: None,
            mac: None,
            dscp: None,
            clash_mode: 0,
            inbound: None,
            inbound_type: None,
            auth_user: None,
            user_id: None,
            android_user: None,
            package_name: None,
        }
    }
}

#[derive(Clone, Copy, Default)]
pub struct PredicateInput<'a> {
    pub domain: Option<&'a str>,
    pub dst_ip: Option<IpAddr>,
    pub dst_port: Option<u16>,
    pub src_ip: Option<IpAddr>,
    pub src_port: Option<u16>,
    pub protocol: &'a str,
    pub process_name: Option<&'a str>,
    pub mac: Option<&'a str>,
    pub dscp: Option<u8>,
    pub clash_mode: Option<u8>,
    pub inbound: Option<&'a str>,
    pub inbound_type: Option<&'a str>,
    pub auth_user: Option<&'a str>,
    pub user_id: Option<u32>,
    pub android_user: Option<u32>,
    pub package_name: Option<&'a str>,
}

/// Human-readable connection identity for routing debug logs.
///
/// Domain-only probes (DNS snoop) used to log as `0.0.0.0:0`, which looked
/// like a broken TPROXY original-destination. Prefer the domain name when
/// the 5-tuple is unspecified.
fn conn_log_id(conn: &ConnectionInfo) -> String {
    match &conn.domain {
        Some(d) if conn.dst_ip.is_unspecified() && conn.dst_port == 0 => {
            format!("domain '{d}'")
        }
        Some(d) => format!("{}:{} (domain '{d}')", conn.dst_ip, conn.dst_port),
        None => format!("{}:{}", conn.dst_ip, conn.dst_port),
    }
}

#[derive(Debug, Clone)]
struct CompiledRoutes {
    routes: Arc<[CompiledRoute]>,
    geo_fingerprint: [u8; 32],
    geo_requirements: GeoRequirements,
    #[cfg(feature = "native-api")]
    geo_assets: Arc<[GeoAssetSnapshot]>,
}

impl CompiledRoutes {
    fn new(
        routes: Vec<CompiledRoute>,
        geo_fingerprint: [u8; 32],
        #[cfg(feature = "native-api")] geo_assets: Vec<GeoAssetSnapshot>,
        geo_requirements: GeoRequirements,
    ) -> Self {
        Self {
            routes: routes.into(),
            geo_fingerprint,
            geo_requirements,
            #[cfg(feature = "native-api")]
            geo_assets: geo_assets.into(),
        }
    }
}

impl From<Vec<CompiledRoute>> for CompiledRoutes {
    fn from(routes: Vec<CompiledRoute>) -> Self {
        let requirements = GeoRequirements::default();
        let sources = GeoSourceSet::load(&requirements);
        Self::new(
            routes,
            sources.fingerprint(),
            #[cfg(feature = "native-api")]
            Vec::new(),
            requirements,
        )
    }
}

impl std::ops::Deref for CompiledRoutes {
    type Target = Arc<[CompiledRoute]>;

    fn deref(&self) -> &Self::Target {
        &self.routes
    }
}

impl AsRef<[CompiledRoute]> for CompiledRoutes {
    fn as_ref(&self) -> &[CompiledRoute] {
        &self.routes
    }
}

#[derive(Debug, Clone)]
pub struct Router {
    routes: CompiledRoutes,
    fallback: RouteAction,
    domain_matchers: Arc<[DomainMatcher]>,
    direct_marks: Arc<[u32]>,
    policy_fingerprint: [u8; 32],
    rule_set_fingerprint: [u8; 32],
}

impl Router {
    /// Ad-hoc rule set; its fallback carries no configured `must` or mark.
    pub fn new(rules: &[RoutingRule], plain_fallback: &str) -> anyhow::Result<Self> {
        let sources = GeoSourceSet::load(&GeoRequirements::for_traffic(rules));
        Self::build(
            rules,
            &std::collections::HashMap::new(),
            [0u8; 32],
            RouteAction {
                outbound: plain_fallback.to_owned(),
                must: false,
                mark: None,
                direct_mark_index: None,
            },
            &builtin_clash_modes(),
            &sources,
            &mut SharedMatchers::default(),
        )
    }

    pub fn from_config(routing: &RoutingConfig) -> anyhow::Result<Self> {
        let sources = GeoSourceSet::load(&GeoRequirements::for_traffic(&routing.rules));
        Self::from_config_with_geo_sources(routing, &sources)
    }

    /// Built-in Clash modes only; a `clash_mode()` naming a custom mode fails.
    pub fn from_config_with_geo_sources(
        routing: &RoutingConfig,
        geo_sources: &GeoSourceSet,
    ) -> anyhow::Result<Self> {
        Self::from_config_with_modes(routing, &builtin_clash_modes(), geo_sources)
    }

    /// `modes` is the effective Clash mode list; `clash_mode()` names compile to its ids.
    pub fn from_config_with_modes(
        routing: &RoutingConfig,
        modes: &[String],
        geo_sources: &GeoSourceSet,
    ) -> anyhow::Result<Self> {
        Self::from_config_sharing(routing, modes, geo_sources, &mut SharedMatchers::default())
    }

    /// Builds with matchers shared with the other router of the same build.
    pub fn from_config_sharing(
        routing: &RoutingConfig,
        modes: &[String],
        geo_sources: &GeoSourceSet,
        shared: &mut SharedMatchers,
    ) -> anyhow::Result<Self> {
        let fallback = RouteAction {
            outbound: routing.default_outbound.clone(),
            must: routing.default_must,
            mark: DirectMark::new(routing.default_mark),
            direct_mark_index: None,
        };
        let rule_sets = shared.load_rule_sets(&routing.rule_set)?;
        let rule_set_fingerprint = rule_set_files_fingerprint(&routing.rule_set);
        Self::build(
            &routing.rules,
            &rule_sets,
            rule_set_fingerprint,
            fallback,
            modes,
            geo_sources,
            shared,
        )
    }

    fn build(
        rules: &[RoutingRule],
        rule_sets: &std::collections::HashMap<String, Arc<srs::SrsRuleSet>>,
        rule_set_fingerprint: [u8; 32],
        mut fallback: RouteAction,
        modes: &[String],
        geo_sources: &GeoSourceSet,
        shared: &mut SharedMatchers,
    ) -> anyhow::Result<Self> {
        let requirements = GeoRequirements::for_traffic(rules);
        let assets = GeoAssets::from_sources(&requirements, geo_sources);
        let geo_fingerprint = geo_sources.fingerprint_for(&requirements);
        let mut registry = DomainRegistry::default();
        let mut compiled = Vec::with_capacity(rules.len());

        for (source_index, rule) in rules.iter().enumerate() {
            let mut conditions = Vec::new();
            for not in [false, true] {
                append_conditions(
                    &mut conditions,
                    not,
                    rule,
                    modes,
                    rule_sets,
                    &assets,
                    &mut registry,
                    shared,
                )?;
            }

            let outbound = rule.outbound.as_str().to_owned();
            let (rule_type, rule_payload) = rule
                .condition
                .clash_rule_parts()
                .map(|(kind, payload)| (kind.to_owned(), payload))
                .unwrap_or_else(|| ("Match".to_owned(), String::new()));
            compiled.push(CompiledRoute {
                id: source_index as u32,
                name: rule.name.clone(),
                rule_type,
                rule_payload,
                priority: rule.priority,
                conditions,
                action: RouteAction {
                    outbound,
                    must: rule.must,
                    mark: DirectMark::new(rule.mark),
                    direct_mark_index: None,
                },
                expression: String::new(),
                #[cfg(feature = "native-api")]
                condition_expressions: Vec::new(),
            });
        }
        #[cfg(feature = "native-api")]
        for route in &mut compiled {
            route.condition_expressions = route
                .conditions
                .iter()
                .map(|condition| {
                    native::bounded_expression(native::condition_display(
                        condition,
                        &rules[route.id as usize].condition,
                    ))
                })
                .collect();
            route.expression = native::join_expressions(route.condition_expressions.iter());
        }

        // `sort_by_key` is stable, so equal priorities retain source order.
        compiled.sort_by_key(|route| route.priority);
        for (id, route) in compiled.iter_mut().enumerate() {
            route.id = id as u32;
        }
        let mut direct_marks: Vec<u32> = compiled
            .iter()
            .map(|route| &route.action)
            .chain(std::iter::once(&fallback))
            .filter(|action| action.is_terminal_direct_mark())
            .filter_map(|action| action.mark.map(DirectMark::get))
            .collect();
        direct_marks.sort_unstable();
        direct_marks.dedup();
        anyhow::ensure!(
            direct_marks.len() <= 256,
            "terminal direct mark capacity exceeded ({} > 256 distinct nonzero marks)",
            direct_marks.len()
        );
        let index_for = |action: &mut RouteAction| {
            if action.is_terminal_direct_mark() {
                action.direct_mark_index = Some(
                    direct_marks
                        .binary_search(&action.mark.unwrap().get())
                        .unwrap() as u8,
                );
            }
        };
        for route in &mut compiled {
            index_for(&mut route.action);
        }
        index_for(&mut fallback);

        let policy_fingerprint =
            fingerprint::policy(&compiled, &registry.keys, &fallback, geo_fingerprint);
        Ok(Self {
            routes: CompiledRoutes::new(
                compiled,
                geo_fingerprint,
                #[cfg(feature = "native-api")]
                geo_sources.snapshots(&requirements),
                requirements,
            ),
            fallback,
            domain_matchers: registry.matchers.into(),
            direct_marks: direct_marks.into(),
            policy_fingerprint,
            rule_set_fingerprint,
        })
    }

    pub fn rule_set_fingerprint(&self) -> [u8; 32] {
        self.rule_set_fingerprint
    }

    pub fn fallback(&self) -> &RouteAction {
        &self.fallback
    }

    /// Resolve a terminal direct packet's mark index in this immutable generation.
    pub fn direct_mark(&self, index: u8) -> Option<u32> {
        self.direct_marks.get(usize::from(index)).copied()
    }

    pub fn has_direct_marks(&self) -> bool {
        self.fallback.outbound == "direct" && self.fallback.mark.is_some()
            || self
                .routes
                .iter()
                .any(|route| route.action.outbound == "direct" && route.action.mark.is_some())
    }

    /// Whether any rule has a `pname()` condition, positive or negated.
    pub fn uses_process_name(&self) -> bool {
        self.routes.iter().any(|route| {
            route
                .conditions
                .iter()
                .any(|condition| matches!(condition.predicate, CompiledPredicate::ProcessName(_)))
        })
    }

    pub fn geo_fingerprint(&self) -> [u8; 32] {
        self.routes.geo_fingerprint
    }

    #[cfg(feature = "native-api")]
    pub fn geo_assets(&self) -> &[GeoAssetSnapshot] {
        &self.routes.geo_assets
    }

    pub fn geo_requirements(&self) -> &GeoRequirements {
        &self.routes.geo_requirements
    }

    pub fn policy_fingerprint(&self) -> [u8; 32] {
        self.policy_fingerprint
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn geosite_matchers(&self) -> Vec<&Arc<GeositeMatcher>> {
        self.domain_matchers
            .iter()
            .flat_map(|matcher| &matcher.geosite)
            .collect()
    }

    pub fn domain_predicate_count(&self) -> usize {
        self.domain_matchers.len()
    }

    pub fn domain_bitmap(&self, domain: &str) -> Option<DomainRouting> {
        if self.domain_matchers.is_empty() {
            return None;
        }
        let mut bitmap = DomainRouting::default();
        for (id, matcher) in self.domain_matchers.iter().enumerate() {
            if matcher.matches(domain) {
                bitmap.bitmap[id / 32] |= 1 << (id % 32);
            }
        }
        Some(bitmap)
    }

    pub fn route(&self, conn: &ConnectionInfo) -> &str {
        let (action, matched) = self.route_action(conn);
        if matched.is_none() {
            tracing::debug!(
                "Connection {} → default outbound '{}'",
                conn_log_id(conn),
                action.outbound
            );
        }
        &action.outbound
    }

    /// First matching rule's action, else the configured fallback action.
    pub fn route_action<'a>(
        &'a self,
        conn: &ConnectionInfo,
    ) -> (&'a RouteAction, Option<RouteMatch<'a>>) {
        match self.route_full(conn) {
            Some(hit) => (hit.action, Some(hit)),
            None => (self.fallback(), None),
        }
    }

    pub fn route_full<'a>(&'a self, conn: &ConnectionInfo) -> Option<RouteMatch<'a>> {
        self.route_full_with_domain_bitmap(conn, None)
    }

    pub fn route_full_with_domain_bitmap<'a>(
        &'a self,
        conn: &ConnectionInfo,
        domain_bitmap: Option<&DomainRouting>,
    ) -> Option<RouteMatch<'a>> {
        self.route_full_with_observer(conn, domain_bitmap, |_, _, _| {})
    }

    #[inline]
    fn route_full_with_observer<'a>(
        &'a self,
        conn: &ConnectionInfo,
        domain_bitmap: Option<&DomainRouting>,
        mut observe: impl FnMut(usize, Option<usize>, bool),
    ) -> Option<RouteMatch<'a>> {
        self.routes.iter().enumerate().find_map(|(index, route)| {
            let matched = self.matches_route(route, conn, domain_bitmap, |condition, matched| {
                observe(index, Some(condition), matched);
            });
            observe(index, None, matched);
            if !matched {
                return None;
            }
            tracing::debug!(
                "Connection {} matched rule '{}' → '{}' (must={}, mark={})",
                conn_log_id(conn),
                route.name,
                route.action.outbound,
                route.action.must,
                route.action.mark.map_or(0, DirectMark::get)
            );
            Some(RouteMatch {
                rule_id: route.id,
                action: &route.action,
                rule_name: &route.name,
                rule_type: &route.rule_type,
                rule_payload: &route.rule_payload,
            })
        })
    }

    fn matches_route(
        &self,
        route: &CompiledRoute,
        conn: &ConnectionInfo,
        domain_bitmap: Option<&DomainRouting>,
        mut observe: impl FnMut(usize, bool),
    ) -> bool {
        let input = PredicateInput {
            domain: conn.domain.as_deref(),
            dst_ip: Some(conn.dst_ip),
            dst_port: Some(conn.dst_port),
            src_ip: Some(conn.src_ip),
            src_port: Some(conn.src_port),
            protocol: conn.protocol,
            process_name: conn.process_name.as_deref(),
            mac: conn.mac.as_deref(),
            dscp: conn.dscp,
            clash_mode: Some(conn.clash_mode),
            inbound: conn.inbound.as_deref(),
            inbound_type: conn.inbound_type.as_deref(),
            auth_user: conn.auth_user.as_deref(),
            user_id: conn.user_id,
            android_user: conn.android_user,
            package_name: conn.package_name.as_deref(),
        };
        !route.conditions.is_empty()
            && route
                .conditions
                .iter()
                .enumerate()
                .all(|(index, condition)| {
                    // Production absence is a miss before negation; simulations retain unknown.
                    let matched = self
                        .evaluate_predicate::<false>(
                            &condition.predicate,
                            input,
                            domain_bitmap,
                            None,
                        )
                        .unwrap_or(false);
                    let matched = if condition.not { !matched } else { matched };
                    observe(index, matched);
                    matched
                })
    }

    fn evaluate_predicate<const BOUNDED: bool>(
        &self,
        predicate: &CompiledPredicate,
        input: PredicateInput<'_>,
        domain_bitmap: Option<&DomainRouting>,
        deadline: Option<std::time::Instant>,
    ) -> Option<bool> {
        match predicate {
            CompiledPredicate::Domain(id) => domain_bitmap
                .map(|bitmap| {
                    let id = *id as usize;
                    id < ROUTING_FACT_CAPACITY && bitmap.bitmap[id / 32] & (1 << (id % 32)) != 0
                })
                .or_else(|| {
                    input.domain.map(|domain| {
                        self.domain_matchers
                            .get(*id as usize)
                            .is_some_and(|matcher| {
                                matcher.matches_bounded::<BOUNDED>(domain, deadline)
                            })
                    })
                }),
            CompiledPredicate::DestinationIp(matcher) => {
                input.dst_ip.map(|ip| matcher.matches(&ip))
            }
            CompiledPredicate::SourceIp(matcher) => input.src_ip.map(|ip| matcher.matches(&ip)),
            CompiledPredicate::DestinationPort(ranges) => input.dst_port.map(|port| {
                bounded_any::<BOUNDED, _>(ranges, deadline, |range| range.contains(port))
            }),
            CompiledPredicate::SourcePort(ranges) => input.src_port.map(|port| {
                bounded_any::<BOUNDED, _>(ranges, deadline, |range| range.contains(port))
            }),
            CompiledPredicate::Protocol(mask) => Some(protocol_value(input.protocol) & *mask != 0),
            CompiledPredicate::IpVersion(mask) => input.dst_ip.map(|ip| {
                let version = if ip.is_ipv4() { 1 } else { 2 };
                *mask & version != 0
            }),
            CompiledPredicate::Dscp(values) => input
                .dscp
                .map(|dscp| bounded_any::<BOUNDED, _>(values, deadline, |value| *value == dscp)),
            CompiledPredicate::ProcessName(patterns) => input.process_name.map(|name| {
                bounded_any::<BOUNDED, _>(patterns, deadline, |pattern| name.contains(pattern))
            }),
            CompiledPredicate::Mac(macs) => input.mac.map(|mac| {
                normalize_mac_bytes(mac).is_some_and(|mac| {
                    bounded_any::<BOUNDED, _>(macs, deadline, |value| *value == mac)
                })
            }),
            CompiledPredicate::ClashMode(ids) => input.clash_mode.map(|mode| ids.contains(&mode)),
            CompiledPredicate::Inbound(names) => input
                .inbound
                .map(|inbound| bounded_any::<BOUNDED, _>(names, deadline, |want| want == inbound)),
            CompiledPredicate::InboundType(types) => input.inbound_type.map(|inbound_type| {
                bounded_any::<BOUNDED, _>(types, deadline, |want| {
                    want.eq_ignore_ascii_case(inbound_type)
                })
            }),
            CompiledPredicate::AuthUser(users) => input.auth_user.map(|auth_user| {
                bounded_any::<BOUNDED, _>(users, deadline, |want| want == auth_user)
            }),
            CompiledPredicate::UserId(uids) => input
                .user_id
                .map(|uid| bounded_any::<BOUNDED, _>(uids, deadline, |want| *want == uid)),
            CompiledPredicate::AndroidUser(users) => input
                .android_user
                .or_else(|| input.user_id.map(|uid| uid / 100_000))
                .map(|au| bounded_any::<BOUNDED, _>(users, deadline, |want| *want == au)),
            CompiledPredicate::PackageName(pkgs) => input
                .package_name
                .map(|pkg| bounded_any::<BOUNDED, _>(pkgs, deadline, |want| want == pkg)),
            CompiledPredicate::RuleSet {
                sets,
                ip_cidr_match_source,
            } => {
                let network = match protocol_value(input.protocol) {
                    1 => Some("tcp"),
                    2 => Some("udp"),
                    _ => None,
                };
                let srs_input = srs::SrsMatchInput {
                    network,
                    domain: input.domain,
                    src_ip: input.src_ip,
                    dst_ip: if *ip_cidr_match_source {
                        input.src_ip
                    } else {
                        input.dst_ip
                    },
                    src_port: input.src_port,
                    dst_port: input.dst_port,
                    process_name: input.process_name,
                    package_name: input.package_name,
                    ..Default::default()
                };
                Some(bounded_any::<BOUNDED, _>(sets, deadline, |(_, set)| {
                    set.matches(&srs_input)
                }))
            }
        }
    }

    pub fn route_count(&self) -> usize {
        self.routes.len()
    }

    pub fn compiled_routes(&self) -> &[CompiledRoute] {
        self.routes.as_ref()
    }

    pub fn ip_matchers(&self) -> impl Iterator<Item = &Arc<IpMatcher>> {
        self.compiled_routes()
            .iter()
            .flat_map(|route| &route.conditions)
            .filter_map(|condition| match &condition.predicate {
                CompiledPredicate::DestinationIp(matcher)
                | CompiledPredicate::SourceIp(matcher) => Some(matcher),
                _ => None,
            })
    }
}

#[derive(Debug, Clone)]
pub struct RouteMatch<'a> {
    pub rule_id: u32,
    pub action: &'a RouteAction,
    pub rule_name: &'a str,
    pub rule_type: &'a str,
    pub rule_payload: &'a str,
}

/// The effective Clash mode list of a configuration without custom modes.
pub fn builtin_clash_modes() -> Vec<String> {
    honk_config::experimental::ClashApiConfig::default().effective_modes()
}

/// Fast metadata fingerprint (`tag`, `path`, file length, mtime) for all
/// file-backed `route.rule_set` entries so reloads detect on-disk updates.
pub fn rule_set_files_fingerprint(configs: &[honk_config::routing::RuleSetConfig]) -> [u8; 32] {
    if configs.is_empty() {
        return [0u8; 32];
    }
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    for cfg in configs {
        let tag = cfg.tag.trim();
        hasher.update(tag.as_bytes());
        hasher.update([0]);
        hasher.update(cfg.kind.as_bytes());
        hasher.update([0]);
        let raw_path = if !cfg.path.trim().is_empty() {
            cfg.path.trim()
        } else {
            cfg.initial_path.trim()
        };
        if !raw_path.is_empty() {
            let expanded = raw_path.replace("{tag}", tag);
            hasher.update(expanded.as_bytes());
            hasher.update([0]);
            if let Ok(meta) = std::fs::metadata(&expanded) {
                hasher.update(meta.len().to_le_bytes());
                if let Ok(mtime) = meta.modified()
                    && let Ok(dur) = mtime.duration_since(std::time::UNIX_EPOCH)
                {
                    hasher.update(dur.as_secs().to_le_bytes());
                    hasher.update(dur.subsec_nanos().to_le_bytes());
                }
            }
        }
    }
    hasher.finalize().into()
}

pub fn load_srs_rule_sets(
    configs: &[honk_config::routing::RuleSetConfig],
) -> anyhow::Result<std::collections::HashMap<String, Arc<srs::SrsRuleSet>>> {
    let mut map = std::collections::HashMap::with_capacity(configs.len());
    for cfg in configs {
        let tag = cfg.tag.trim();
        if tag.is_empty() {
            anyhow::bail!("route.rule_set entry has an empty tag");
        }
        if map.contains_key(tag) {
            anyhow::bail!("duplicate route.rule_set tag '{tag}'");
        }
        let expand_tag = |raw: &str| raw.trim().replace("{tag}", tag);
        let load_from_path = |raw_path: &str, label: &str| -> anyhow::Result<srs::SrsRuleSet> {
            let expanded = expand_tag(raw_path);
            let path = std::path::Path::new(&expanded);
            if cfg.format.eq_ignore_ascii_case("binary") {
                srs::SrsRuleSet::from_file(path)
            } else if cfg.format.eq_ignore_ascii_case("source") {
                let text = std::fs::read_to_string(path).map_err(|e| {
                    anyhow::anyhow!(
                        "route.rule_set '{tag}': read {label} {}: {e}",
                        path.display()
                    )
                })?;
                srs::SrsRuleSet::from_source_json(&text)
            } else {
                anyhow::bail!(
                    "route.rule_set '{tag}': unsupported format '{}' (expected 'binary' or 'source')",
                    cfg.format
                );
            }
        };
        let loaded = if cfg.kind.eq_ignore_ascii_case("inline") {
            srs::SrsRuleSet::from_inline_rules(&cfg.rules)?
        } else if cfg.kind.eq_ignore_ascii_case("local") {
            if cfg.path.trim().is_empty() {
                anyhow::bail!("route.rule_set '{tag}': path must not be empty");
            }
            load_from_path(&cfg.path, "local")?
        } else if cfg.kind.eq_ignore_ascii_case("remote") {
            let has_path = !cfg.path.trim().is_empty();
            let has_initial = !cfg.initial_path.trim().is_empty();
            if has_path && has_initial {
                anyhow::bail!(
                    "route.rule_set '{tag}': path and initial_path are mutually exclusive"
                );
            }
            if has_path {
                load_from_path(&cfg.path, "cache")?
            } else if has_initial {
                load_from_path(&cfg.initial_path, "initial_path")?
            } else {
                anyhow::bail!(
                    "route.rule_set '{tag}': remote rule-set requires a cached local 'path' or 'initial_path' before router compilation"
                );
            }
        } else {
            anyhow::bail!(
                "route.rule_set '{tag}': unsupported type '{}' (expected 'local', 'inline', or 'remote')",
                cfg.kind
            );
        };
        map.insert(tag.to_owned(), Arc::new(loaded));
    }
    Ok(map)
}

#[allow(clippy::too_many_arguments)]
fn append_conditions(
    conditions: &mut Vec<CompiledCondition>,
    not: bool,
    rule: &RoutingRule,
    modes: &[String],
    rule_sets: &std::collections::HashMap<String, Arc<srs::SrsRuleSet>>,
    assets: &GeoAssets<'_>,
    registry: &mut DomainRegistry,
    shared: &mut SharedMatchers,
) -> anyhow::Result<()> {
    macro_rules! field {
        ($name:ident) => {
            if not {
                &rule.condition.not.$name
            } else {
                &rule.condition.$name
            }
        };
    }
    let domains = field!(domain);
    let domain_suffixes = field!(domain_suffix);
    let domain_keywords = field!(domain_keyword);
    let domain_regex = field!(domain_regex);
    let ips = field!(ip);
    let source_ips = field!(source_ip);
    let ports = field!(port);
    let source_ports = field!(source_port);
    let protocols = field!(protocol);
    let process_names = field!(process_name);
    let macs = field!(mac);
    let geo_ips = field!(geo_ip);
    let geosites = field!(geosite);
    let ip_versions = field!(ip_version);
    let dscps = field!(dscp);
    let clash_modes = field!(clash_mode);
    let inbounds = field!(inbound);
    let inbound_types = field!(inbound_type);
    let auth_users = field!(auth_user);
    let user_ids = field!(user_id);
    let android_users = field!(android_user);
    let package_names = field!(package_name);
    let rule_set_tags = field!(rule_set);
    if !clash_modes.is_empty() {
        let ids = clash_modes
            .iter()
            .map(|name| {
                honk_config::experimental::clash_mode_id(modes, name)
                    .ok_or_else(|| anyhow::anyhow!("unknown Clash mode '{name}'"))
            })
            .collect::<anyhow::Result<Vec<u8>>>()?;
        conditions.push(CompiledCondition {
            not,
            predicate: CompiledPredicate::ClashMode(ids),
        });
    }
    if !inbounds.is_empty() {
        conditions.push(CompiledCondition {
            not,
            predicate: CompiledPredicate::Inbound(
                inbounds.iter().map(|s| s.trim().to_owned()).collect(),
            ),
        });
    }
    if !inbound_types.is_empty() {
        conditions.push(CompiledCondition {
            not,
            predicate: CompiledPredicate::InboundType(
                inbound_types
                    .iter()
                    .map(|s| {
                        honk_config::inbound::InboundType::parse(s)
                            .map(|t| t.as_str().to_owned())
                            .unwrap_or_else(|| s.trim().to_ascii_lowercase())
                    })
                    .collect(),
            ),
        });
    }
    if !auth_users.is_empty() {
        conditions.push(CompiledCondition {
            not,
            predicate: CompiledPredicate::AuthUser(
                auth_users.iter().map(|s| s.trim().to_owned()).collect(),
            ),
        });
    }
    if !user_ids.is_empty() {
        let parsed = user_ids
            .iter()
            .map(|s| {
                s.trim()
                    .parse::<u32>()
                    .map_err(|_| anyhow::anyhow!("invalid user_id '{s}'"))
            })
            .collect::<anyhow::Result<Vec<u32>>>()?;
        conditions.push(CompiledCondition {
            not,
            predicate: CompiledPredicate::UserId(parsed),
        });
    }
    if !android_users.is_empty() {
        let parsed = android_users
            .iter()
            .map(|s| {
                s.trim()
                    .parse::<u32>()
                    .map_err(|_| anyhow::anyhow!("invalid android_user '{s}'"))
            })
            .collect::<anyhow::Result<Vec<u32>>>()?;
        conditions.push(CompiledCondition {
            not,
            predicate: CompiledPredicate::AndroidUser(parsed),
        });
    }
    if !package_names.is_empty() {
        conditions.push(CompiledCondition {
            not,
            predicate: CompiledPredicate::PackageName(
                package_names.iter().map(|s| s.trim().to_owned()).collect(),
            ),
        });
    }
    if !rule_set_tags.is_empty() {
        let mut resolved = Vec::with_capacity(rule_set_tags.len());
        let mut pure_ip_cidrs: Option<Vec<ipnet::IpNet>> = Some(Vec::new());
        for raw_tag in rule_set_tags {
            let tag = raw_tag.trim();
            let set = rule_sets.get(tag).ok_or_else(|| {
                anyhow::anyhow!("unknown rule_set '{tag}' (declare it in route.rule_set)")
            })?;
            if let Some(acc) = pure_ip_cidrs.as_mut() {
                if let Some(cidrs) = set.pure_dst_ip_cidrs() {
                    acc.extend(cidrs);
                } else {
                    pure_ip_cidrs = None;
                }
            }
            resolved.push((tag.to_owned(), Arc::clone(set)));
        }
        let ip_cidr_match_source = if not {
            rule.condition.not.rule_set_ip_cidr_match_source
        } else {
            rule.condition.rule_set_ip_cidr_match_source
        };
        if let Some(cidrs) = pure_ip_cidrs.filter(|c| !c.is_empty()) {
            conditions.push(CompiledCondition {
                not,
                predicate: if ip_cidr_match_source {
                    CompiledPredicate::SourceIp(shared.ip(cidrs))
                } else {
                    CompiledPredicate::DestinationIp(shared.ip(cidrs))
                },
            });
        } else {
            conditions.push(CompiledCondition {
                not,
                predicate: CompiledPredicate::RuleSet {
                    sets: resolved,
                    ip_cidr_match_source,
                },
            });
        }
    }
    if !domains.is_empty()
        || !domain_suffixes.is_empty()
        || !domain_keywords.is_empty()
        || !domain_regex.is_empty()
        || !geosites.is_empty()
    {
        let mut selectors = Vec::with_capacity(geosites.len());
        let mut matchers = Vec::with_capacity(geosites.len());
        for code in geosites {
            matchers
                .push(shared.geosite(code, || assets.geosite_domains(std::slice::from_ref(code))));
            selectors.push(geo::normalize_geosite_selector(code));
        }
        let id = registry.intern(DomainMatcher::new(
            domains,
            domain_suffixes,
            domain_keywords,
            domain_regex,
            &selectors,
            matchers,
        )?)?;
        conditions.push(CompiledCondition {
            not,
            predicate: CompiledPredicate::Domain(id),
        });
    }
    if !ips.is_empty() || !geo_ips.is_empty() {
        let mut nets: Vec<_> = ips
            .iter()
            .filter_map(|value| parse_ip_net_str(value))
            .collect();
        nets.extend(assets.geoip_nets(geo_ips));
        conditions.push(CompiledCondition {
            not,
            predicate: CompiledPredicate::DestinationIp(shared.ip(nets)),
        });
    }
    if !source_ips.is_empty() {
        let nets = source_ips
            .iter()
            .filter_map(|value| parse_ip_net_str(value))
            .collect();
        conditions.push(CompiledCondition {
            not,
            predicate: CompiledPredicate::SourceIp(shared.ip(nets)),
        });
    }
    if !ports.is_empty() {
        conditions.push(CompiledCondition {
            not,
            predicate: CompiledPredicate::DestinationPort(parse_port_ranges(ports)?),
        });
    }
    if !source_ports.is_empty() {
        conditions.push(CompiledCondition {
            not,
            predicate: CompiledPredicate::SourcePort(parse_port_ranges(source_ports)?),
        });
    }
    if !protocols.is_empty() {
        conditions.push(CompiledCondition {
            not,
            predicate: CompiledPredicate::Protocol(protocol_mask(protocols)),
        });
    }
    if !process_names.is_empty() {
        conditions.push(CompiledCondition {
            not,
            predicate: CompiledPredicate::ProcessName(
                process_names
                    .iter()
                    .map(|name| normalize_process_matcher(name))
                    .collect(),
            ),
        });
    }
    if !macs.is_empty() {
        conditions.push(CompiledCondition {
            not,
            predicate: CompiledPredicate::Mac(
                macs.iter()
                    .filter_map(|mac| normalize_mac_bytes(mac))
                    .collect(),
            ),
        });
    }
    if !ip_versions.is_empty() {
        let mask = ip_versions
            .iter()
            .filter_map(|value| parse_ip_version(value))
            .fold(0, |mask, version| mask | if version == 4 { 1 } else { 2 });
        conditions.push(CompiledCondition {
            not,
            predicate: CompiledPredicate::IpVersion(mask),
        });
    }
    if !dscps.is_empty() {
        conditions.push(CompiledCondition {
            not,
            predicate: CompiledPredicate::Dscp(
                dscps
                    .iter()
                    .filter_map(|value| {
                        let value = value.trim();
                        value
                            .strip_prefix("0x")
                            .or_else(|| value.strip_prefix("0X"))
                            .map_or_else(|| value.parse(), |hex| u8::from_str_radix(hex, 16))
                            .ok()
                    })
                    .collect(),
            ),
        });
    }
    Ok(())
}

fn protocol_mask(protocols: &[String]) -> u8 {
    protocols.iter().fold(0, |mask, protocol| {
        mask | if protocol.eq_ignore_ascii_case("tcp") {
            1
        } else if protocol.eq_ignore_ascii_case("udp") {
            2
        } else {
            0
        }
    })
}

fn protocol_value(protocol: &str) -> u8 {
    if protocol.eq_ignore_ascii_case("tcp") {
        1
    } else if protocol.eq_ignore_ascii_case("udp") {
        2
    } else {
        0
    }
}

/// Normalize MAC to canonical `aa:bb:cc:dd:ee:ff` form.
/// Accepts `aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff`, `aabb.ccdd.eeff`, `aabbccddeeff`.
fn normalize_mac(s: &str) -> Option<String> {
    let stripped: String = s
        .chars()
        .filter(|&c| c != ':' && c != '-' && c != '.')
        .collect();
    if stripped.len() != 12 {
        return None;
    }
    let bytes: Vec<u8> = (0..12)
        .step_by(2)
        .map(|i| u8::from_str_radix(&stripped[i..i + 2], 16).ok())
        .collect::<Option<Vec<_>>>()?;
    Some(
        bytes
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<Vec<_>>()
            .join(":"),
    )
}

fn normalize_mac_bytes(s: &str) -> Option<[u8; 6]> {
    let canonical = normalize_mac(s)?;
    let mut bytes = [0_u8; 6];
    for (index, value) in canonical.split(':').enumerate() {
        bytes[index] = u8::from_str_radix(value, 16).ok()?;
    }
    Some(bytes)
}

fn parse_ip_version(s: &str) -> Option<u8> {
    match s.trim().to_lowercase().as_str() {
        "4" | "ipv4" => Some(4),
        "6" | "ipv6" => Some(6),
        _ => None,
    }
}

/// Decode a dae IP host or CIDR using the shared configuration conversion.
pub fn parse_ip_net_str(s: &str) -> Option<ipnet::IpNet> {
    honk_config::dns::decode_ip_or_cidr(s).map(|decoded| decoded.network)
}

fn parse_port_ranges(ports: &[String]) -> anyhow::Result<Vec<PortRange>> {
    let mut ranges = Vec::new();
    for port_str in ports {
        if let Some((start, end)) = port_str.split_once('-') {
            let start: u16 = start
                .parse()
                .map_err(|_| anyhow::anyhow!("Invalid port: {}", port_str))?;
            let end: u16 = end
                .parse()
                .map_err(|_| anyhow::anyhow!("Invalid port: {}", port_str))?;
            ranges.push(PortRange { start, end });
        } else {
            let port: u16 = port_str
                .parse()
                .map_err(|_| anyhow::anyhow!("Invalid port: {}", port_str))?;
            ranges.push(PortRange {
                start: port,
                end: port,
            });
        }
    }
    Ok(ranges)
}

#[cfg(test)]
mod tests;

#[cfg(any(test, feature = "test-support"))]
pub mod golden;
