use super::{
    DnsCond, DnsConfig, DnsRequestAction, DnsResponseAction, DnsTagMatcher, DohMethod,
    MANAGED_DOH_HEADERS, RequestSource,
};
use crate::diagnostic::{SettingPath, SourceRef};
use crate::error::{DetailedConfigError, ErrorCategory};
use crate::types::DnsProtocol;

impl DnsConfig {
    pub(crate) fn validate_upstream_options_detailed(
        &self,
        source: &SourceRef,
    ) -> Result<(), DetailedConfigError> {
        let fakeip = self.fakeip();
        if let Some(fakeip) = fakeip {
            if fakeip.inet4_range.is_none() && fakeip.inet6_range.is_none() {
                return Err(DetailedConfigError::new(
                    ErrorCategory::Validation,
                    "invalid-config-value",
                    source.clone(),
                    SettingPath::new("dns").field("servers"),
                    "fakeip server requires inet4_range or inet6_range",
                ));
            }
            if fakeip.inet4_range.is_some_and(|n| n.prefix_len() > 30) {
                return Err(DetailedConfigError::new(
                    ErrorCategory::Validation,
                    "invalid-config-value",
                    source.clone(),
                    SettingPath::new("dns").field("servers"),
                    "fakeip inet4_range prefix length must be at most /30",
                ));
            }
            if fakeip.inet6_range.is_some_and(|n| n.prefix_len() > 126) {
                return Err(DetailedConfigError::new(
                    ErrorCategory::Validation,
                    "invalid-config-value",
                    source.clone(),
                    SettingPath::new("dns").field("servers"),
                    "fakeip inet6_range prefix length must be at most /126",
                ));
            }
        }
        let upstreams = self.upstreams();
        for (index, upstream) in upstreams.iter().enumerate() {
            if fakeip.is_some_and(|fp| fp.tag == upstream.name) {
                let mut error = DetailedConfigError::new(
                    ErrorCategory::Validation,
                    "duplicate-dns-upstream",
                    source.clone(),
                    SettingPath::new("dns")
                        .field("upstream")
                        .index(index + 1)
                        .field("tag"),
                    "DNS upstream tag collides with fakeip server tag",
                );
                error.diagnostic.entry_index = Some(index + 1);
                return Err(error);
            }
            let is_doh = matches!(upstream.protocol, DnsProtocol::Https | DnsProtocol::H3);
            let rejection = if !is_doh && upstream.method != DohMethod::Post {
                Some((
                    "method",
                    "HTTP method is supported only for DoH and DoH3 upstreams",
                ))
            } else if !is_doh && !upstream.headers.is_empty() {
                Some((
                    "headers",
                    "custom HTTP headers are supported only for DoH and DoH3 upstreams",
                ))
            } else if is_doh && !upstream.headers.is_empty() {
                crate::node::headers::validate(&upstream.headers, MANAGED_DOH_HEADERS)
                    .err()
                    .map(|msg| ("headers", msg))
            } else {
                None
            };
            if let Some((field, message)) = rejection {
                let mut error = DetailedConfigError::new(
                    ErrorCategory::Validation,
                    "invalid-config-value",
                    source.clone(),
                    SettingPath::new("dns")
                        .field("upstream")
                        .index(index + 1)
                        .field(field),
                    message,
                );
                error.diagnostic.entry_index = Some(index + 1);
                return Err(error);
            }
            if upstream.protocol == DnsProtocol::Group {
                let (strategy, members) = upstream.group_spec();
                if !matches!(strategy, "fallback" | "parallel" | "round_robin") {
                    let mut error = DetailedConfigError::new(
                        ErrorCategory::Validation,
                        "invalid-config-value",
                        source.clone(),
                        SettingPath::new("dns")
                            .field("upstream")
                            .index(index + 1)
                            .field("strategy"),
                        "DNS group strategy must be one of fallback, parallel, or round_robin",
                    );
                    error.diagnostic.entry_index = Some(index + 1);
                    return Err(error);
                }
                if members.is_empty() {
                    let mut error = DetailedConfigError::new(
                        ErrorCategory::Validation,
                        "invalid-config-value",
                        source.clone(),
                        SettingPath::new("dns")
                            .field("upstream")
                            .index(index + 1)
                            .field("servers"),
                        "DNS group upstream requires at least one member server",
                    );
                    error.diagnostic.entry_index = Some(index + 1);
                    return Err(error);
                }
                for member in members {
                    if member == upstream.name {
                        let mut error = DetailedConfigError::new(
                            ErrorCategory::Validation,
                            "invalid-config-value",
                            source.clone(),
                            SettingPath::new("dns")
                                .field("upstream")
                                .index(index + 1)
                                .field("servers"),
                            "DNS group upstream cannot reference itself",
                        );
                        error.diagnostic.entry_index = Some(index + 1);
                        return Err(error);
                    }
                    if !upstreams.iter().any(|u| u.name == member) {
                        let mut error = DetailedConfigError::new(
                            ErrorCategory::Validation,
                            "unknown-dns-upstream",
                            source.clone(),
                            SettingPath::new("dns")
                                .field("upstream")
                                .index(index + 1)
                                .field("servers"),
                            "DNS group references an undeclared upstream",
                        );
                        error.diagnostic.entry_index = Some(index + 1);
                        return Err(error);
                    }
                }
            }
        }
        Ok(())
    }
    fn check_upstream_reference(
        &self,
        target: &str,
        source: &SourceRef,
        index: Option<usize>,
        setting: impl FnOnce() -> SettingPath,
    ) -> Result<(), DetailedConfigError> {
        if self
            .upstreams()
            .iter()
            .any(|upstream| upstream.name == target)
        {
            return Ok(());
        }
        let mut error = DetailedConfigError::new(
            ErrorCategory::Validation,
            "unknown-dns-upstream",
            source.clone(),
            setting(),
            "DNS routing references an undeclared upstream",
        );
        error.diagnostic.entry_index = index.map(|index| index + 1);
        Err(error)
    }

    pub(crate) fn validate_upstream_references_detailed(
        &self,
        source: &SourceRef,
    ) -> Result<(), DetailedConfigError> {
        let routing = &self.routing;
        match routing.request_source() {
            RequestSource::Current => {
                for (index, rule) in routing.request.rules.iter().enumerate() {
                    match &rule.action {
                        DnsRequestAction::Upstream(target) => {
                            self.check_upstream_reference(target, source, Some(index), || {
                                SettingPath::new("dns")
                                    .field("routing")
                                    .field("request")
                                    .field("rules")
                                    .index(index + 1)
                                    .field("action")
                            })?;
                        }
                        DnsRequestAction::FakeIp if self.fakeip().is_none() => {
                            let mut error = DetailedConfigError::new(
                                ErrorCategory::Validation,
                                "unknown-dns-upstream",
                                source.clone(),
                                SettingPath::new("dns")
                                    .field("routing")
                                    .field("request")
                                    .field("rules")
                                    .index(index + 1)
                                    .field("action"),
                                "DNS routing references fakeip without a configured fakeip server",
                            );
                            error.diagnostic.entry_index = Some(index + 1);
                            return Err(error);
                        }
                        _ => {}
                    }
                }
                match &routing.request.fallback {
                    DnsRequestAction::Upstream(target) => {
                        self.check_upstream_reference(target, source, None, || {
                            SettingPath::new("dns")
                                .field("routing")
                                .field("request")
                                .field("fallback")
                        })?;
                    }
                    DnsRequestAction::FakeIp if self.fakeip().is_none() => {
                        return Err(DetailedConfigError::new(
                            ErrorCategory::Validation,
                            "unknown-dns-upstream",
                            source.clone(),
                            SettingPath::new("dns")
                                .field("routing")
                                .field("request")
                                .field("fallback"),
                            "DNS routing references fakeip without a configured fakeip server",
                        ));
                    }
                    _ => {}
                }
            }
            RequestSource::Legacy => {
                for (index, rule) in routing.rules.iter().enumerate() {
                    self.check_upstream_reference(&rule.upstream, source, Some(index), || {
                        SettingPath::new("dns")
                            .field("routing")
                            .field("rules")
                            .index(index + 1)
                            .field("upstream")
                    })?;
                }
                self.check_upstream_reference(&routing.fallback, source, None, || {
                    SettingPath::new("dns").field("routing").field("fallback")
                })
                .map_err(|mut error| {
                    let (code, message) = match routing.fallback.as_str() {
                        "" => (
                            "empty-dns-fallback",
                            "empty legacy DNS fallback has no matching upstream declaration",
                        ),
                        "upstream" => (
                            "missing-dns-fallback",
                            "legacy default fallback 'upstream' requires an upstream declaration",
                        ),
                        _ => return error,
                    };
                    error.diagnostic.code = code;
                    error.diagnostic.message = message;
                    error
                })?;
            }
        }
        for (index, rule) in routing.response.rules.iter().enumerate() {
            if let DnsResponseAction::Upstream(target) = &rule.action {
                self.check_upstream_reference(target, source, Some(index), || {
                    SettingPath::new("dns")
                        .field("routing")
                        .field("response")
                        .field("rules")
                        .index(index + 1)
                        .field("action")
                })?;
            }
        }
        if let DnsResponseAction::Upstream(target) = &routing.response.fallback {
            self.check_upstream_reference(target, source, None, || {
                SettingPath::new("dns")
                    .field("routing")
                    .field("response")
                    .field("fallback")
            })?;
        }
        Ok(())
    }

    /// A `subtag()` rule resolves node server hosts on the dial path, so its
    /// upstream must be pinned `-> direct`: an unpinned upstream follows
    /// traffic routing, which may pick a node whose dial needs this lookup.
    pub(crate) fn validate_node_host_rules_detailed(
        &self,
        source: &SourceRef,
    ) -> Result<(), DetailedConfigError> {
        for (index, rule) in self.routing.request.rules.iter().enumerate() {
            if !rule
                .conditions
                .iter()
                .any(|condition| matches!(condition, DnsCond::Subtag { .. }))
            {
                continue;
            }
            let rejection = if rule.conditions.iter().any(|condition| match condition {
                DnsCond::Qname { .. } => false,
                // Built without the parser, an empty tag list, keyword or regex would claim every tag.
                DnsCond::Subtag { tags, .. } => {
                    tags.is_empty()
                        || tags.iter().any(|tag| match tag {
                            DnsTagMatcher::Exact(value)
                            | DnsTagMatcher::Keyword(value)
                            | DnsTagMatcher::Regex(value) => value.is_empty(),
                        })
                }
                _ => true,
            }) {
                Some((
                    "subtag-dns-condition",
                    "conditions",
                    "a subtag() DNS rule combines only with qname() and names its tags",
                ))
            } else {
                match &rule.action {
                    // Every declaration counts: the runtime keeps the last one.
                    DnsRequestAction::Upstream(name) => {
                        self.upstreams()
                            .iter()
                            .any(|upstream| {
                                upstream.name == *name
                                    && !upstream.outbound.as_deref().is_some_and(|outbound| {
                                        outbound.eq_ignore_ascii_case("direct")
                                    })
                            })
                            .then_some((
                                "subtag-dns-upstream-route",
                                "action",
                                "a subtag() DNS rule's upstream must be declared `-> direct`",
                            ))
                    }
                    DnsRequestAction::AsIs
                    | DnsRequestAction::Reject
                    | DnsRequestAction::FakeIp => Some((
                        "subtag-dns-action",
                        "action",
                        "a subtag() DNS rule must select an upstream",
                    )),
                }
            };
            if let Some((code, field, message)) = rejection {
                let mut error = DetailedConfigError::new(
                    ErrorCategory::Validation,
                    code,
                    source.clone(),
                    SettingPath::new("dns")
                        .field("routing")
                        .field("request")
                        .field("rules")
                        .index(index + 1)
                        .field(field),
                    message,
                );
                error.diagnostic.entry_index = Some(index + 1);
                return Err(error);
            }
        }
        Ok(())
    }
}
