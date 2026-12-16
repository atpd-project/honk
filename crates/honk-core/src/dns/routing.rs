//! DNS request/response routing.
//!
//! Routes DNS queries by domain, qtype, logical client source, response IPs, and upstream metadata.

mod compiler {

    use honk_config::dns::{
        DnsCond, DnsDomainMatcher, DnsRequestAction, DnsRequestRouting, DnsResponseAction,
        DnsResponseRouting, DnsTagMatcher,
    };

    use super::matcher::{CompiledCond, CompiledQnameSet};
    use crate::routing::{
        CompactDomainSet, CompiledRegexSet, GeoAssets, GeoRequirements, SharedMatchers,
        parse_ip_net_str,
    };

    #[derive(Clone)]
    pub(super) struct CompiledRequestRule {
        pub(super) conditions: Vec<CompiledCond>,
        pub(super) action: DnsRequestAction,
        #[cfg(feature = "native-api")]
        pub(super) source_conditions: Vec<honk_config::dns::DnsCond>,
    }

    #[derive(Clone)]
    pub(super) struct CompiledResponseRule {
        pub(super) conditions: Vec<CompiledCond>,
        pub(super) action: DnsResponseAction,
        #[cfg(feature = "native-api")]
        pub(super) source_conditions: Vec<honk_config::dns::DnsCond>,
    }

    pub(super) struct CompiledRouting {
        pub(super) request_rules: Vec<CompiledRequestRule>,
        pub(super) response_rules: Vec<CompiledResponseRule>,
        #[cfg(feature = "native-api")]
        pub(super) observed_request_rules: Option<Vec<CompiledRequestRule>>,
        #[cfg(feature = "native-api")]
        pub(super) observed_response_rules: Option<Vec<CompiledResponseRule>>,
    }

    pub(super) fn requirements(
        request: &DnsRequestRouting,
        response: &DnsResponseRouting,
    ) -> GeoRequirements {
        let mut requirements = GeoRequirements::default();
        for conditions in request
            .rules
            .iter()
            .map(|rule| rule.conditions.as_slice())
            .chain(response.rules.iter().map(|rule| rule.conditions.as_slice()))
        {
            collect_cond_codes(conditions, &mut requirements);
        }
        requirements
    }

    fn positive_qname_matchers(conditions: &[DnsCond]) -> Option<&[DnsDomainMatcher]> {
        match conditions {
            [
                DnsCond::Qname {
                    not: false,
                    matchers,
                },
            ] => Some(matchers),
            _ => None,
        }
    }

    struct CompileCtx<'a, 'b> {
        modes: &'a [String],
        assets: &'a GeoAssets<'a>,
        shared: &'b mut SharedMatchers,
        allow_sip: bool,
    }

    fn flush_qname_batch<'a, A, C>(
        compiled: &mut Vec<C>,
        pending_action: &mut Option<&'a A>,
        pending_matchers: &mut Vec<&'a DnsDomainMatcher>,
        ctx: &mut CompileCtx<'_, '_>,
        build_rule: &mut impl FnMut(Vec<CompiledCond>, &'a A, &[DnsCond]) -> C,
    ) -> anyhow::Result<()> {
        if let Some(action) = pending_action.take() {
            let qnames =
                compile_qname_matchers(pending_matchers.drain(..), ctx.assets, ctx.shared)?;
            compiled.push(build_rule(
                vec![CompiledCond::Qname { not: false, qnames }],
                action,
                &[],
            ));
        }
        Ok(())
    }

    fn compile_coalesced<'a, R, A, C>(
        rules: &'a [R],
        conditions_of: impl Fn(&'a R) -> &'a [DnsCond],
        action_of: impl Fn(&'a R) -> &'a A,
        mut build_rule: impl FnMut(Vec<CompiledCond>, &'a A, &[DnsCond]) -> C,
        ctx: &mut CompileCtx<'_, '_>,
    ) -> anyhow::Result<Vec<C>>
    where
        A: PartialEq + 'a,
    {
        let mut compiled = Vec::with_capacity(rules.len());
        let mut pending_action: Option<&'a A> = None;
        let mut pending_matchers: Vec<&'a DnsDomainMatcher> = Vec::new();

        for rule in rules {
            let conditions = conditions_of(rule);
            let action = action_of(rule);
            if let Some(matchers) = positive_qname_matchers(conditions) {
                if pending_action.is_some_and(|prev| prev != action) {
                    flush_qname_batch(
                        &mut compiled,
                        &mut pending_action,
                        &mut pending_matchers,
                        ctx,
                        &mut build_rule,
                    )?;
                }
                pending_action = Some(action);
                pending_matchers.extend(matchers.iter());
                continue;
            }
            flush_qname_batch(
                &mut compiled,
                &mut pending_action,
                &mut pending_matchers,
                ctx,
                &mut build_rule,
            )?;
            let compiled_conds =
                compile_conditions(conditions, ctx.modes, ctx.assets, ctx.shared, ctx.allow_sip)?;
            compiled.push(build_rule(compiled_conds, action, conditions));
        }
        flush_qname_batch(
            &mut compiled,
            &mut pending_action,
            &mut pending_matchers,
            ctx,
            &mut build_rule,
        )?;
        Ok(compiled)
    }

    pub(super) fn compile(
        request: &DnsRequestRouting,
        response: &DnsResponseRouting,
        modes: &[String],
        assets: &GeoAssets<'_>,
        shared: &mut SharedMatchers,
    ) -> anyhow::Result<CompiledRouting> {
        let mut ctx = CompileCtx {
            modes,
            assets,
            shared,
            allow_sip: true,
        };
        let request_rules = compile_coalesced(
            &request.rules,
            |rule| &rule.conditions,
            |rule| &rule.action,
            |conditions, action, _source| CompiledRequestRule {
                conditions,
                action: action.clone(),
                #[cfg(feature = "native-api")]
                source_conditions: _source.to_vec(),
            },
            &mut ctx,
        )?;
        ctx.allow_sip = false;
        let response_rules = compile_coalesced(
            &response.rules,
            |rule| &rule.conditions,
            |rule| &rule.action,
            |conditions, action, _source| CompiledResponseRule {
                conditions,
                action: action.clone(),
                #[cfg(feature = "native-api")]
                source_conditions: _source.to_vec(),
            },
            &mut ctx,
        )?;
        #[cfg(feature = "native-api")]
        let observed_request_rules = (request_rules.len() < request.rules.len())
            .then(|| {
                request
                    .rules
                    .iter()
                    .map(|rule| {
                        Ok(CompiledRequestRule {
                            conditions: compile_conditions(
                                &rule.conditions,
                                modes,
                                assets,
                                shared,
                                true,
                            )?,
                            action: rule.action.clone(),
                            source_conditions: rule.conditions.clone(),
                        })
                    })
                    .collect::<anyhow::Result<Vec<_>>>()
            })
            .transpose()?;
        #[cfg(feature = "native-api")]
        let observed_response_rules = (response_rules.len() < response.rules.len())
            .then(|| {
                response
                    .rules
                    .iter()
                    .map(|rule| {
                        Ok(CompiledResponseRule {
                            conditions: compile_conditions(
                                &rule.conditions,
                                modes,
                                assets,
                                shared,
                                false,
                            )?,
                            action: rule.action.clone(),
                            source_conditions: rule.conditions.clone(),
                        })
                    })
                    .collect::<anyhow::Result<Vec<_>>>()
            })
            .transpose()?;
        Ok(CompiledRouting {
            request_rules,
            response_rules,
            #[cfg(feature = "native-api")]
            observed_request_rules,
            #[cfg(feature = "native-api")]
            observed_response_rules,
        })
    }

    fn collect_cond_codes(conditions: &[DnsCond], requirements: &mut GeoRequirements) {
        for condition in conditions {
            match condition {
                DnsCond::Qname { matchers, .. } => {
                    for matcher in matchers {
                        if let DnsDomainMatcher::Geosite(code) = matcher {
                            requirements.add_geosite(code);
                        }
                    }
                }
                DnsCond::Ip { geoip: codes, .. } => {
                    for code in codes {
                        requirements.add_geoip(code);
                    }
                }
                DnsCond::Sip { .. }
                | DnsCond::Qtype { .. }
                | DnsCond::Upstream { .. }
                | DnsCond::Subtag { .. }
                | DnsCond::ClashMode { .. }
                | DnsCond::RuleSet { .. } => {}
            }
        }
    }

    fn compile_conditions(
        conditions: &[DnsCond],
        modes: &[String],
        assets: &GeoAssets<'_>,
        shared: &mut SharedMatchers,
        allow_sip: bool,
    ) -> anyhow::Result<Vec<CompiledCond>> {
        conditions
            .iter()
            .map(|condition| match condition {
                DnsCond::Qname { not, matchers } => Ok(CompiledCond::Qname {
                    not: *not,
                    qnames: compile_qname_set(matchers, assets, shared)?,
                }),
                DnsCond::Qtype { not, types } => Ok(CompiledCond::Qtype {
                    not: *not,
                    types: types.clone(),
                }),
                DnsCond::Sip { not, cidrs } => {
                    if !allow_sip {
                        anyhow::bail!("DNS sip() condition is request-only");
                    }
                    if cidrs.is_empty() {
                        anyhow::bail!("DNS sip() condition requires at least one IP or CIDR");
                    }
                    let nets = cidrs
                        .iter()
                        .map(|value| {
                            parse_ip_net_str(value)
                                .ok_or_else(|| anyhow::anyhow!("invalid DNS source IP or CIDR"))
                        })
                        .collect::<anyhow::Result<Vec<_>>>()?;
                    Ok(CompiledCond::Sip { not: *not, nets })
                }
                DnsCond::Subtag { not, tags } => {
                    if !allow_sip {
                        anyhow::bail!("DNS subtag() condition is request-only");
                    }
                    Ok(CompiledCond::Subtag {
                        not: *not,
                        pattern: compile_tag_matchers(tags)?,
                    })
                }
                DnsCond::ClashMode { not, names } => {
                    if !allow_sip {
                        anyhow::bail!("DNS clash_mode() condition is request-only");
                    }
                    let ids = names
                        .iter()
                        .map(|name| {
                            honk_config::experimental::clash_mode_id(modes, name)
                                .ok_or_else(|| anyhow::anyhow!("unknown Clash mode {name:?}"))
                        })
                        .collect::<anyhow::Result<_>>()?;
                    Ok(CompiledCond::ClashMode { not: *not, ids })
                }
                DnsCond::Upstream { not, names } => Ok(CompiledCond::Upstream {
                    not: *not,
                    names: names.clone(),
                }),
                DnsCond::Ip { not, cidrs, geoip } => {
                    let mut nets = cidrs
                        .iter()
                        .map(|value| {
                            parse_ip_net_str(value)
                                .ok_or_else(|| anyhow::anyhow!("invalid DNS response IP or CIDR"))
                        })
                        .collect::<anyhow::Result<Vec<_>>>()?;
                    nets.extend(assets.geoip_nets(geoip));
                    Ok(CompiledCond::Ip {
                        not: *not,
                        trie: shared.trie(nets),
                    })
                }
                DnsCond::RuleSet {
                    not,
                    tags,
                    ip_cidr_accept_empty,
                } => {
                    let mut sets = Vec::with_capacity(tags.len());
                    for tag in tags {
                        let Some(rs) = shared.rule_set(tag) else {
                            anyhow::bail!("DNS rule references unknown rule_set '{tag}'");
                        };
                        sets.push(rs);
                    }
                    Ok(CompiledCond::RuleSet {
                        not: *not,
                        sets,
                        ip_cidr_accept_empty: *ip_cidr_accept_empty,
                    })
                }
            })
            .collect()
    }

    fn compile_qname_set(
        matchers: &[DnsDomainMatcher],
        assets: &GeoAssets<'_>,
        shared: &mut SharedMatchers,
    ) -> anyhow::Result<CompiledQnameSet> {
        compile_qname_matchers(matchers.iter(), assets, shared)
    }

    fn compile_qname_matchers<'a>(
        matchers: impl IntoIterator<Item = &'a DnsDomainMatcher>,
        assets: &GeoAssets<'_>,
        shared: &mut SharedMatchers,
    ) -> anyhow::Result<CompiledQnameSet> {
        let mut full = Vec::new();
        let mut suffix = Vec::new();
        let mut keywords: Vec<Box<str>> = Vec::new();
        let mut regex_patterns: Vec<&str> = Vec::new();
        let mut geosite = Vec::new();
        for matcher in matchers {
            match matcher {
                DnsDomainMatcher::Full(value) => full.push(value.to_lowercase()),
                DnsDomainMatcher::Suffix(value) => {
                    suffix.push(value.trim_start_matches('.').to_lowercase());
                }
                DnsDomainMatcher::Keyword(value) => keywords.push(value.as_str().into()),
                DnsDomainMatcher::Regex(pattern) => regex_patterns.push(pattern.as_str()),
                DnsDomainMatcher::Geosite(code) => {
                    // `geosite_domains` already warns when a code expands to nothing.
                    geosite.push(
                        shared.geosite(code, || assets.geosite_domains(std::slice::from_ref(code))),
                    );
                }
            }
        }
        let regexes = CompiledRegexSet::build(regex_patterns.iter().copied()).map_err(|error| {
            for pattern in regex_patterns {
                if let Err(err) = regex::Regex::new(pattern) {
                    return anyhow::anyhow!("Invalid DNS regex '{}': {}", pattern, err);
                }
            }
            error
        })?;
        Ok(CompiledQnameSet {
            full: CompactDomainSet::from_vec(full),
            suffix: CompactDomainSet::from_vec(suffix),
            keywords: keywords.into_boxed_slice(),
            regexes,
            geosite: geosite.into_boxed_slice(),
        })
    }

    /// One alternation with the group filter's `subtag(...)` semantics.
    fn compile_tag_matchers(tags: &[DnsTagMatcher]) -> anyhow::Result<regex::Regex> {
        let pattern = tags
            .iter()
            .map(|tag| match tag {
                DnsTagMatcher::Exact(value) => format!("^(?:{})$", regex::escape(value)),
                DnsTagMatcher::Keyword(value) => regex::escape(value),
                DnsTagMatcher::Regex(value) => format!("(?:{value})"),
            })
            .collect::<Vec<_>>()
            .join("|");
        regex::Regex::new(&pattern)
            .map_err(|error| anyhow::anyhow!("Invalid DNS subtag pattern: {error}"))
    }
}
mod config {
    use honk_config::dns::{DnsRequestAction, DnsResponseAction};

    pub(super) fn request_upstream(action: &DnsRequestAction) -> Option<&str> {
        match action {
            DnsRequestAction::Reject | DnsRequestAction::AsIs | DnsRequestAction::FakeIp => None,
            DnsRequestAction::Upstream(name) => Some(name),
        }
    }

    pub(super) fn response_upstream(action: &DnsResponseAction) -> Option<&str> {
        match action {
            DnsResponseAction::Accept | DnsResponseAction::Reject => None,
            DnsResponseAction::Upstream(name) => Some(name),
        }
    }
}
mod matcher {
    use std::net::IpAddr;
    use std::sync::Arc;

    use crate::routing::{BinaryLpmTrie, CompactDomainSet, CompiledRegexSet, GeositeMatcher};

    #[derive(Clone)]
    pub(super) struct CompiledQnameSet {
        pub(super) full: CompactDomainSet,
        pub(super) suffix: CompactDomainSet,
        pub(super) keywords: Box<[Box<str>]>,
        pub(super) regexes: CompiledRegexSet,
        pub(super) geosite: Box<[Arc<GeositeMatcher>]>,
    }

    impl CompiledQnameSet {
        fn matches(&self, domain: &str) -> bool {
            self.full.contains(domain)
                || self.suffix.contains_dot_suffix(domain)
                || self.keywords.iter().any(|kw| domain.contains(kw.as_ref()))
                || self.regexes.is_match(domain)
                || self.geosite.iter().any(|matcher| matcher.matches(domain))
        }
    }

    #[derive(Clone)]
    pub(super) enum CompiledCond {
        Qname {
            not: bool,
            qnames: CompiledQnameSet,
        },
        Qtype {
            not: bool,
            types: Vec<u16>,
        },
        Sip {
            not: bool,
            nets: Vec<ipnet::IpNet>,
        },
        Upstream {
            not: bool,
            names: Vec<String>,
        },
        Subtag {
            not: bool,
            pattern: regex::Regex,
        },
        ClashMode {
            not: bool,
            ids: Vec<u8>,
        },
        Ip {
            not: bool,
            trie: Arc<BinaryLpmTrie>,
        },
        RuleSet {
            not: bool,
            sets: Vec<Arc<honk_router::srs::SrsRuleSet>>,
            ip_cidr_accept_empty: bool,
        },
    }

    pub(super) struct Evaluation<'a> {
        domain: &'a str,
        qtype: u16,
        source_ip: Option<IpAddr>,
        subscriptions: Option<&'a [String]>,
        clash_mode: Option<u8>,
        answer_ips: &'a [IpAddr],
        from_upstream: &'a str,
    }

    pub(super) struct ResponseContext<'a> {
        pub(super) answer_ips: &'a [IpAddr],
        pub(super) from_upstream: &'a str,
    }

    impl<'a> Evaluation<'a> {
        pub(super) fn request(
            domain: &'a str,
            qtype: u16,
            source_ip: Option<IpAddr>,
            clash_mode: u8,
        ) -> Self {
            Self {
                domain,
                qtype,
                source_ip,
                subscriptions: None,
                clash_mode: Some(clash_mode),
                answer_ips: &[],
                from_upstream: "",
            }
        }

        /// A node server host lookup: the qname and the node's subscription
        /// tags, without a client or query type.
        pub(super) fn node_host(
            domain: &'a str,
            subscriptions: &'a [String],
            clash_mode: u8,
        ) -> Self {
            Self {
                domain,
                qtype: 0,
                source_ip: None,
                subscriptions: Some(subscriptions),
                clash_mode: Some(clash_mode),
                answer_ips: &[],
                from_upstream: "",
            }
        }

        pub(super) fn response(domain: &'a str, qtype: u16, context: ResponseContext<'a>) -> Self {
            Self {
                domain,
                qtype,
                source_ip: None,
                subscriptions: None,
                clash_mode: None,
                answer_ips: context.answer_ips,
                from_upstream: context.from_upstream,
            }
        }
    }

    pub(super) fn eval_conditions(conditions: &[CompiledCond], value: &Evaluation<'_>) -> bool {
        eval_conditions_observed(conditions, value, |_, _| {})
    }

    pub(super) fn eval_conditions_observed(
        conditions: &[CompiledCond],
        value: &Evaluation<'_>,
        mut observe: impl FnMut(usize, bool),
    ) -> bool {
        conditions.iter().enumerate().all(|(index, condition)| {
            let (matched, negated) = match condition {
                CompiledCond::Qname { not, qnames } => (qnames.matches(value.domain), *not),
                CompiledCond::Qtype { not, types } => (types.contains(&value.qtype), *not),
                CompiledCond::Sip { not, nets } => {
                    let Some(source_ip) = value.source_ip else {
                        observe(index, false);
                        return false;
                    };
                    (nets.iter().any(|net| net.contains(&source_ip)), *not)
                }
                CompiledCond::Subtag { not, pattern } => {
                    let Some(subscriptions) = value.subscriptions else {
                        observe(index, false);
                        return false;
                    };
                    (subscriptions.iter().any(|tag| pattern.is_match(tag)), *not)
                }
                CompiledCond::ClashMode { not, ids } => {
                    let Some(mode) = value.clash_mode else {
                        observe(index, false);
                        return false;
                    };
                    (ids.contains(&mode), *not)
                }
                CompiledCond::Upstream { not, names } => {
                    (names.iter().any(|name| name == value.from_upstream), *not)
                }
                CompiledCond::Ip { not, trie } => {
                    (value.answer_ips.iter().any(|ip| trie.matches(ip)), *not)
                }
                CompiledCond::RuleSet {
                    not,
                    sets,
                    ip_cidr_accept_empty,
                } => {
                    let matched = if value.answer_ips.is_empty() {
                        if *ip_cidr_accept_empty && !value.from_upstream.is_empty() {
                            true
                        } else {
                            let input = honk_router::srs::SrsMatchInput {
                                query_type: (value.qtype != 0).then_some(value.qtype),
                                domain: Some(value.domain),
                                src_ip: value.source_ip,
                                ..Default::default()
                            };
                            sets.iter().any(|rs| rs.matches(&input))
                        }
                    } else {
                        value.answer_ips.iter().any(|ip| {
                            let input = honk_router::srs::SrsMatchInput {
                                query_type: (value.qtype != 0).then_some(value.qtype),
                                domain: Some(value.domain),
                                src_ip: value.source_ip,
                                dst_ip: Some(*ip),
                                ..Default::default()
                            };
                            sets.iter().any(|rs| rs.matches(&input))
                        })
                    };
                    (matched, *not)
                }
            };
            let result = matched != negated;
            observe(index, result);
            result
        })
    }
}

#[cfg(test)]
mod tests;

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

use honk_config::dns::{
    DnsConfig, DnsRequestAction, DnsResponseAction, DnsResponseRouting, DnsRouting,
};
use tracing::debug;

use self::compiler::{CompiledRequestRule, CompiledResponseRule, compile, requirements};
use self::config::{request_upstream, response_upstream};
use self::matcher::{Evaluation, ResponseContext, eval_conditions};
use crate::routing::{GeoAssets, GeoRequirements, GeoSourceSet, SharedMatchers};

/// Output of request routing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsRequestDecision {
    Reject,
    AsIs,
    FakeIp,
    Upstream(String),
}

/// Output of response routing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsResponseDecision {
    Accept,
    Reject,
    Requery(String),
}

/// DNS router that selects upstreams based on domain, qtype, logical client source, and response metadata.
#[derive(Clone)]
pub struct DnsRouter {
    request_rules: Vec<CompiledRequestRule>,
    #[cfg(feature = "native-api")]
    observed_request_rules: Option<Vec<CompiledRequestRule>>,
    request_fallback: DnsRequestAction,
    response_rules: Vec<CompiledResponseRule>,
    #[cfg(feature = "native-api")]
    observed_response_rules: Option<Vec<CompiledResponseRule>>,
    response_fallback: DnsResponseAction,
    fixed_domain_ttl: HashMap<String, u32>,
    rule_count: usize,
    geo_fingerprint: [u8; 32],
    geo_requirements: GeoRequirements,
    #[cfg(feature = "native-api")]
    geo_assets: std::sync::Arc<[crate::routing::GeoAssetSnapshot]>,
}

impl DnsRouter {
    pub fn new(config: &DnsRouting) -> anyhow::Result<Self> {
        Self::new_with_fixed_ttl(config, &HashMap::new())
    }

    pub fn new_with_fixed_ttl(
        config: &DnsRouting,
        fixed_domain_ttl: &HashMap<String, u32>,
    ) -> anyhow::Result<Self> {
        let request = config.effective_request();
        let requirements = requirements(&request, &config.response);
        let sources = GeoSourceSet::load(&requirements);
        Self::build(
            &request,
            &config.response,
            &crate::routing::builtin_clash_modes(),
            fixed_domain_ttl,
            &requirements,
            &sources,
            &mut SharedMatchers::default(),
        )
    }

    pub fn new_from_dns_config(dns_config: &DnsConfig) -> anyhow::Result<Self> {
        let request = dns_config.routing.effective_request();
        let requirements = requirements(&request, &dns_config.routing.response);
        let sources = GeoSourceSet::load(&requirements);
        Self::build(
            &request,
            &dns_config.routing.response,
            &crate::routing::builtin_clash_modes(),
            &dns_config.fixed_domain_ttl,
            &requirements,
            &sources,
            &mut SharedMatchers::default(),
        )
    }

    pub(crate) fn geo_requirements(dns_config: &DnsConfig) -> GeoRequirements {
        let request = dns_config.routing.effective_request();
        requirements(&request, &dns_config.routing.response)
    }

    pub(crate) fn new_with_geo_sources(
        dns_config: &DnsConfig,
        modes: &[String],
        geo_sources: &GeoSourceSet,
    ) -> anyhow::Result<Self> {
        Self::new_sharing(
            dns_config,
            modes,
            geo_sources,
            &mut SharedMatchers::default(),
        )
    }

    /// Builds with matchers shared with the traffic router of the same build.
    pub(crate) fn new_sharing(
        dns_config: &DnsConfig,
        modes: &[String],
        geo_sources: &GeoSourceSet,
        shared: &mut SharedMatchers,
    ) -> anyhow::Result<Self> {
        let request = dns_config.routing.effective_request();
        let requirements = requirements(&request, &dns_config.routing.response);
        Self::build(
            &request,
            &dns_config.routing.response,
            modes,
            &dns_config.fixed_domain_ttl,
            &requirements,
            geo_sources,
            shared,
        )
    }

    fn build(
        request: &honk_config::dns::DnsRequestRouting,
        response: &DnsResponseRouting,
        modes: &[String],
        fixed_domain_ttl: &HashMap<String, u32>,
        requirements: &GeoRequirements,
        geo_sources: &GeoSourceSet,
        shared: &mut SharedMatchers,
    ) -> anyhow::Result<Self> {
        let uncached = requirements.without_geosite(|code| shared.has_geosite(code));
        let assets = GeoAssets::from_sources(&uncached, geo_sources);
        let compiled = compile(request, response, modes, &assets, shared)?;
        Ok(Self {
            rule_count: request.rules.len() + response.rules.len(),
            request_rules: compiled.request_rules,
            #[cfg(feature = "native-api")]
            observed_request_rules: compiled.observed_request_rules,
            request_fallback: request.fallback.clone(),
            response_rules: compiled.response_rules,
            #[cfg(feature = "native-api")]
            observed_response_rules: compiled.observed_response_rules,
            response_fallback: response.fallback.clone(),
            fixed_domain_ttl: fixed_domain_ttl.clone(),
            geo_fingerprint: geo_sources.fingerprint_for(requirements),
            geo_requirements: requirements.clone(),
            #[cfg(feature = "native-api")]
            geo_assets: geo_sources.snapshots(requirements).into(),
        })
    }

    /// Select a request route for a domain that has already been normalized to
    /// ASCII lowercase by the DNS query parser.
    pub(crate) fn select_request_normalized(
        &self,
        domain: &str,
        qtype: u16,
        source_ip: Option<IpAddr>,
    ) -> DnsRequestDecision {
        self.select_request_with_source(domain, qtype, source_ip, crate::mode::published_mode_id())
            .0
    }

    #[cfg_attr(not(feature = "native-api"), allow(clippy::unused_enumerate_index))]
    pub(crate) fn select_request_with_source(
        &self,
        domain: &str,
        qtype: u16,
        source_ip: Option<IpAddr>,
        clash_mode: u8,
    ) -> (DnsRequestDecision, crate::dns::outcome::RouteSource) {
        let evaluation = Evaluation::request(domain, qtype, source_ip, clash_mode);
        let mut capture =
            crate::observe::flows::dns::RuleCapture::request(domain, qtype, source_ip);
        #[cfg(feature = "native-api")]
        let rules = if capture.is_some() {
            self.observed_request_rules
                .as_deref()
                .unwrap_or(&self.request_rules)
        } else {
            &self.request_rules
        };
        #[cfg(not(feature = "native-api"))]
        let rules = &self.request_rules;
        for (_index, rule) in rules.iter().enumerate() {
            #[cfg(feature = "native-api")]
            if let Some(capture) = &mut capture {
                capture.begin_rule(Some(_index), &rule.source_conditions);
            }
            let matched = matcher::eval_conditions_observed(
                &rule.conditions,
                &evaluation,
                |index, matched| {
                    if let Some(capture) = &mut capture {
                        capture.condition(index, matched);
                    }
                },
            );
            if let Some(capture) = &mut capture {
                capture.rule_result(matched);
            }
            if matched {
                if let Some(capture) = capture {
                    let (action, upstream) = request_evidence(&rule.action);
                    capture.finish(action, upstream);
                }
                debug!(qtype, action = ?rule.action, "DNS request route selected");
                return (
                    map_request_action(&rule.action),
                    crate::dns::outcome::RouteSource::Routing,
                );
            }
        }
        if let Some(mut capture) = capture {
            capture.begin_rule(None, &[]);
            capture.rule_result(true);
            let (action, upstream) = request_evidence(&self.request_fallback);
            capture.finish(action, upstream);
        }
        debug!(qtype, action = ?self.request_fallback, fallback = true, "DNS request route selected");
        (
            map_request_action(&self.request_fallback),
            crate::dns::outcome::RouteSource::Default,
        )
    }

    pub fn select_request(&self, domain: &str, qtype: u16) -> DnsRequestDecision {
        self.select_request_normalized(&domain.to_ascii_lowercase(), qtype, None)
    }

    /// Select a response route for a domain that has already been normalized
    /// to ASCII lowercase by the DNS query parser.
    #[cfg_attr(not(feature = "native-api"), allow(clippy::unused_enumerate_index))]
    pub(crate) fn select_response_normalized(
        &self,
        domain: &str,
        qtype: u16,
        answer_ips: &[IpAddr],
        from_upstream: &str,
    ) -> DnsResponseDecision {
        let evaluation = Evaluation::response(
            domain,
            qtype,
            ResponseContext {
                answer_ips,
                from_upstream,
            },
        );
        let mut capture = crate::observe::flows::dns::RuleCapture::response(
            domain,
            qtype,
            answer_ips,
            from_upstream,
        );
        #[cfg(feature = "native-api")]
        let rules = if capture.is_some() {
            self.observed_response_rules
                .as_deref()
                .unwrap_or(&self.response_rules)
        } else {
            &self.response_rules
        };
        #[cfg(not(feature = "native-api"))]
        let rules = &self.response_rules;
        for (_index, rule) in rules.iter().enumerate() {
            #[cfg(feature = "native-api")]
            if let Some(capture) = &mut capture {
                capture.begin_rule(Some(_index), &rule.source_conditions);
            }
            let matched = matcher::eval_conditions_observed(
                &rule.conditions,
                &evaluation,
                |index, matched| {
                    if let Some(capture) = &mut capture {
                        capture.condition(index, matched);
                    }
                },
            );
            if let Some(capture) = &mut capture {
                capture.rule_result(matched);
            }
            if matched {
                if let Some(capture) = capture {
                    let (action, upstream) = response_evidence(&rule.action);
                    capture.finish(action, upstream);
                }
                debug!(qtype, upstream = from_upstream, action = ?rule.action, "DNS response route selected");
                return map_response_action(&rule.action);
            }
        }
        if let Some(mut capture) = capture {
            capture.begin_rule(None, &[]);
            capture.rule_result(true);
            let (action, upstream) = response_evidence(&self.response_fallback);
            capture.finish(action, upstream);
        }
        debug!(qtype, action = ?self.response_fallback, fallback = true, "DNS response route selected");
        map_response_action(&self.response_fallback)
    }

    pub fn select_response(
        &self,
        domain: &str,
        qtype: u16,
        answer_ips: &[IpAddr],
        from_upstream: &str,
    ) -> DnsResponseDecision {
        self.select_response_normalized(
            &domain.to_ascii_lowercase(),
            qtype,
            answer_ips,
            from_upstream,
        )
    }

    pub fn fixed_ttl(&self, domain: &str) -> Option<u32> {
        self.fixed_domain_ttl.get(domain).copied()
    }

    pub(crate) fn upstream_names(&self) -> BTreeSet<String> {
        let request = self
            .request_rules
            .iter()
            .filter_map(|rule| request_upstream(&rule.action))
            .chain(request_upstream(&self.request_fallback));
        let response = self
            .response_rules
            .iter()
            .filter_map(|rule| response_upstream(&rule.action))
            .chain(response_upstream(&self.response_fallback));
        request
            .chain(response)
            .chain(std::iter::once("default"))
            .map(str::to_owned)
            .collect()
    }

    pub fn rule_count(&self) -> usize {
        self.rule_count
    }

    pub(crate) fn geo_fingerprint(&self) -> [u8; 32] {
        self.geo_fingerprint
    }

    #[cfg(feature = "native-api")]
    pub(crate) fn geo_assets(&self) -> &[crate::routing::GeoAssetSnapshot] {
        &self.geo_assets
    }

    pub(crate) fn geo_requirements_snapshot(&self) -> &GeoRequirements {
        &self.geo_requirements
    }
    #[cfg(test)]
    pub(crate) fn geosite_matchers(&self) -> Vec<&std::sync::Arc<crate::routing::GeositeMatcher>> {
        self.request_rules
            .iter()
            .flat_map(|rule| &rule.conditions)
            .chain(self.response_rules.iter().flat_map(|rule| &rule.conditions))
            .filter_map(|condition| match condition {
                matcher::CompiledCond::Qname { qnames, .. } => Some(qnames.geosite.iter()),
                _ => None,
            })
            .flatten()
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn answer_ip_tries(&self) -> Vec<&std::sync::Arc<crate::routing::BinaryLpmTrie>> {
        self.response_rules
            .iter()
            .flat_map(|rule| &rule.conditions)
            .filter_map(|condition| match condition {
                matcher::CompiledCond::Ip { trie, .. } => Some(trie),
                _ => None,
            })
            .collect()
    }

    pub(crate) fn select_upstream_normalized(&self, domain: &str) -> &str {
        let evaluation = Evaluation::request(domain, 1, None, crate::mode::published_mode_id());
        for rule in &self.request_rules {
            if eval_conditions(&rule.conditions, &evaluation) {
                return request_action_name(&rule.action, false);
            }
        }
        request_action_name(&self.request_fallback, true)
    }

    pub fn select_upstream(&self, domain: &str) -> &str {
        self.select_upstream_normalized(&domain.to_ascii_lowercase())
    }

    pub(crate) fn has_node_rules(&self) -> bool {
        self.request_rules.iter().any(|rule| {
            rule.conditions
                .iter()
                .any(|condition| matches!(condition, matcher::CompiledCond::Subtag { .. }))
        })
    }

    /// The upstream of the first `subtag()` request rule matching a node's
    /// lowercase server host and subscription tags. Rules without `subtag()`
    /// never claim node hosts: those keep the bootstrap resolver.
    pub(crate) fn select_node_upstream(
        &self,
        domain: &str,
        subscriptions: &[String],
    ) -> Option<&str> {
        let evaluation =
            Evaluation::node_host(domain, subscriptions, crate::mode::published_mode_id());
        self.request_rules
            .iter()
            .filter(|rule| {
                rule.conditions
                    .iter()
                    .any(|condition| matches!(condition, matcher::CompiledCond::Subtag { .. }))
            })
            .find(|rule| eval_conditions(&rule.conditions, &evaluation))
            .and_then(|rule| request_upstream(&rule.action))
    }
}

fn map_request_action(action: &DnsRequestAction) -> DnsRequestDecision {
    match action {
        DnsRequestAction::Reject => DnsRequestDecision::Reject,
        DnsRequestAction::AsIs => DnsRequestDecision::AsIs,
        DnsRequestAction::FakeIp => DnsRequestDecision::FakeIp,
        DnsRequestAction::Upstream(name) => DnsRequestDecision::Upstream(name.clone()),
    }
}

fn map_response_action(action: &DnsResponseAction) -> DnsResponseDecision {
    match action {
        DnsResponseAction::Accept => DnsResponseDecision::Accept,
        DnsResponseAction::Reject => DnsResponseDecision::Reject,
        DnsResponseAction::Upstream(name) => DnsResponseDecision::Requery(name.clone()),
    }
}

fn request_action_name(action: &DnsRequestAction, fallback: bool) -> &str {
    match action {
        DnsRequestAction::Upstream(name) => {
            debug!(upstream = %name, fallback, "DNS request route selected");
            name
        }
        DnsRequestAction::Reject => {
            debug!(action = "reject", fallback, "DNS request route selected");
            "reject"
        }
        DnsRequestAction::AsIs => {
            debug!(action = "asis", fallback, "DNS request route selected");
            "asis"
        }
        DnsRequestAction::FakeIp => {
            debug!(action = "fakeip", fallback, "DNS request route selected");
            "fakeip"
        }
    }
}

fn request_evidence(action: &DnsRequestAction) -> (&'static str, Option<&str>) {
    match action {
        DnsRequestAction::Reject => ("reject", None),
        DnsRequestAction::AsIs => ("asis", None),
        DnsRequestAction::FakeIp => ("fakeip", None),
        DnsRequestAction::Upstream(name) => ("upstream", Some(name)),
    }
}

fn response_evidence(action: &DnsResponseAction) -> (&'static str, Option<&str>) {
    match action {
        DnsResponseAction::Accept => ("accept", None),
        DnsResponseAction::Reject => ("reject", None),
        DnsResponseAction::Upstream(name) => ("requery", Some(name)),
    }
}
