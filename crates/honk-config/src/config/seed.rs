use std::collections::HashSet;

use serde::de::{DeserializeSeed, Error as _, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};

use super::{Config, OutboundItem};
use crate::diagnostic::{
    DetailedDiagnostic, DiagnosticSources, SettingPath, SourceRef, report_detailed_diagnostics,
};
use crate::node::{Group, Node, RawNodeSeed};

pub(crate) const CONFIG_FIELDS: &[&str] = &[
    "log",
    "inbounds",
    "outbounds",
    "endpoints",
    "route",
    "dns",
    "providers",
    "experimental",
    "$schema",
    "ntp",
    "certificate",
    "certificate_providers",
    "http_clients",
    "network_namespaces",
    "services",
    "include",
];

/// Public data-only adapter. Its serde errors are always redacted.
pub struct ConfigSeed<'a> {
    pub diagnostics: &'a mut Vec<DetailedDiagnostic>,
    pub source: SourceRef,
}

/// Internal adapter used by format-specific loaders before they project errors.
pub(super) struct RawConfigSeed<'a> {
    pub(super) diagnostics: &'a mut Vec<DetailedDiagnostic>,
    pub(super) source: SourceRef,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum Field {
    #[serde(rename = "$schema")]
    Schema,
    Log,
    Inbounds,
    Outbounds,
    Endpoints,
    Providers,
    Route,
    Dns,
    Ntp,
    Certificate,
    CertificateProviders,
    HttpClients,
    NetworkNamespaces,
    Services,
    // Expanded by the source loader before parsing; a seed that still
    // sees it (candidate validation, export reload) ignores it.
    Include,
    Experimental,
    #[serde(other)]
    Ignore,
}

impl<'de> DeserializeSeed<'de> for ConfigSeed<'_> {
    type Value = Config;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Config, D::Error> {
        RawConfigSeed {
            diagnostics: self.diagnostics,
            source: self.source,
        }
        .deserialize(deserializer)
        .map_err(|_| D::Error::custom("invalid configuration fields"))
    }
}

impl<'de> DeserializeSeed<'de> for RawConfigSeed<'_> {
    type Value = Config;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Config, D::Error> {
        deserializer.deserialize_struct("Config", CONFIG_FIELDS, self)
    }
}

fn normalize_log_level(level: &str) -> String {
    match level.trim().to_ascii_lowercase().as_str() {
        "warning" => "warn".to_owned(),
        "fatal" | "panic" => "error".to_owned(),
        other => other.to_owned(),
    }
}

impl<'de> Visitor<'de> for RawConfigSeed<'_> {
    type Value = Config;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a configuration")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Config, A::Error> {
        let mut config = Config::default();
        let mut seen = 0u32;
        let mut log_input: Option<crate::config::LogConfig> = None;
        let mut auto_detect_interface = false;
        let mut default_interface: Option<String> = None;
        let mut service_native_api: Option<crate::experimental::NativeApiConfig> = None;
        while let Some(raw_key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
            if raw_key.starts_with('_') {
                map.next_value::<serde::de::IgnoredAny>()?;
                continue;
            }
            let field =
                Field::deserialize(serde::de::value::StrDeserializer::<A::Error>::new(&raw_key))?;
            if matches!(field, Field::Ignore) {
                map.next_value::<serde::de::IgnoredAny>()?;
                // The key name is operator-supplied and stays out of the
                // diagnostic; the warning still marks the drop as visible.
                self.diagnostics.push(DetailedDiagnostic::warning(
                    "unknown-config-field",
                    self.source.clone(),
                    SettingPath::new("config"),
                    crate::diagnostic::SafeValue::Redacted,
                    "unknown top-level setting is ignored; check for a misspelled or unsupported key",
                ));
                continue;
            }
            let bit = 1u32 << (field as u8);
            if seen & bit != 0 {
                return Err(A::Error::custom("duplicate configuration field"));
            }
            seen |= bit;
            match field {
                Field::Schema | Field::Include => {
                    map.next_value::<serde::de::IgnoredAny>()?;
                }
                Field::Ntp | Field::Certificate | Field::NetworkNamespaces => {
                    map.next_value::<serde::de::IgnoredAny>()?;
                    let section = match field {
                        Field::Ntp => "ntp",
                        Field::Certificate => "certificate",
                        _ => "network_namespaces",
                    };
                    self.diagnostics.push(DetailedDiagnostic::warning(
                        "ignored-config-section",
                        self.source.clone(),
                        SettingPath::new(section),
                        crate::diagnostic::SafeValue::Redacted,
                        "section is accepted for sing-box compatibility but not implemented by honk-box; it has no effect",
                    ));
                }
                Field::CertificateProviders => {
                    config.certificate_providers = map.next_value()?;
                }
                Field::HttpClients => {
                    config.http_clients = map.next_value()?;
                }
                Field::Log => log_input = Some(map.next_value()?),
                Field::Inbounds => {
                    config.inbounds = map.next_value_seed(InboundsSeed {
                        diagnostics: self.diagnostics,
                        source: self.source.clone(),
                    })?;
                }
                Field::Outbounds => {
                    config.outbounds = map.next_value_seed(OutboundsSeed {
                        diagnostics: self.diagnostics,
                        source: self.source.clone(),
                    })?;
                }
                Field::Endpoints => {
                    config.endpoints = map.next_value()?;
                }
                Field::Providers => {
                    let providers: Vec<crate::subscription::Subscription> = map.next_value()?;
                    config.subscriptions.extend(providers);
                }
                Field::Route => {
                    let routing: crate::routing::RoutingConfig = map.next_value()?;
                    record_dropped_action_only_rules(&routing, self.diagnostics, &self.source);
                    auto_detect_interface = routing.auto_detect_interface;
                    default_interface = routing.default_interface.clone();
                    config.routing = routing;
                }
                Field::Dns => {
                    let mut dns = map.next_value_seed(DnsSeed {
                        diagnostics: self.diagnostics,
                        source: &self.source,
                    })?;
                    dns.normalize();
                    config.dns = dns;
                }
                Field::Services => {
                    let (api, sys_services) = map.next_value_seed(ServicesSeed {
                        diagnostics: self.diagnostics,
                        source: self.source.clone(),
                    })?;
                    if api.is_some() {
                        service_native_api = api;
                    }
                    config.services.extend(sys_services);
                }
                Field::Experimental => {
                    config.experimental = map.next_value_seed(ExperimentalSeed {
                        diagnostics: self.diagnostics,
                        source: &self.source,
                    })?;
                    record_experimental_warnings(
                        &config.experimental,
                        self.diagnostics,
                        &self.source,
                    );
                }
                Field::Ignore => unreachable!(),
            }
        }
        if let Some(api) = service_native_api {
            if config.experimental.native_api.enabled {
                self.diagnostics.push(DetailedDiagnostic::warning(
                    "ignored-api-service",
                    self.source.clone(),
                    SettingPath::new("services"),
                    crate::diagnostic::SafeValue::Redacted,
                    "services api entry is ignored because experimental.native_api is enabled and takes precedence",
                ));
            } else {
                config.experimental.native_api = api;
            }
        }
        apply_log_and_route_hints(
            &mut config,
            log_input,
            auto_detect_interface,
            default_interface,
        );
        Ok(config)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Config, A::Error> {
        let log_input: Option<crate::config::LogConfig> = seq.next_element()?.unwrap_or(None);
        let inbounds: Vec<crate::inbound::InboundConfig> = seq.next_element()?.unwrap_or_default();
        let outbounds = seq
            .next_element_seed(OutboundsSeed {
                diagnostics: self.diagnostics,
                source: self.source.clone(),
            })?
            .unwrap_or_default();
        let endpoints = seq.next_element()?.unwrap_or_default();
        let routing: crate::routing::RoutingConfig = seq.next_element()?.unwrap_or_default();
        record_dropped_action_only_rules(&routing, self.diagnostics, &self.source);
        let auto_detect_interface = routing.auto_detect_interface;
        let default_interface = routing.default_interface.clone();
        let mut dns: crate::dns::DnsConfig = seq.next_element()?.unwrap_or_default();
        dns.normalize();
        let subscriptions: Vec<crate::subscription::Subscription> =
            seq.next_element()?.unwrap_or_default();
        let experimental: crate::experimental::ExperimentalConfig =
            seq.next_element()?.unwrap_or_default();
        record_experimental_warnings(&experimental, self.diagnostics, &self.source);
        let mut config = Config {
            log: crate::config::LogConfig::default(),
            inbounds,
            outbounds,
            endpoints,
            subscriptions,
            routing,
            dns,
            experimental,
            http_clients: Vec::new(),
            services: Vec::new(),
            certificate_providers: Vec::new(),
        };
        apply_log_and_route_hints(
            &mut config,
            log_input,
            auto_detect_interface,
            default_interface,
        );
        Ok(config)
    }
}

fn record_dropped_action_only_rules(
    routing: &crate::routing::RoutingConfig,
    diagnostics: &mut Vec<DetailedDiagnostic>,
    source: &SourceRef,
) {
    for (index, action) in &routing.dropped_action_only_rules {
        let message = match *action {
            "sniff" => {
                "route rule action 'sniff' is not implemented by honk-box; the rule is ignored"
            }
            "resolve" => {
                "route rule action 'resolve' is not implemented by honk-box; the rule is ignored"
            }
            "hijack-dns" => {
                "route rule action 'hijack-dns' is not implemented by honk-box; the rule is ignored"
            }
            _ => {
                "route rule action 'route-options' is not implemented by honk-box; the rule is ignored"
            }
        };
        diagnostics.push(DetailedDiagnostic::warning(
            "ignored-action-only-rule",
            source.clone(),
            SettingPath::new("route").field("rules").index(*index),
            crate::diagnostic::SafeValue::Redacted,
            message,
        ));
    }
}

fn record_experimental_warnings(
    experimental: &crate::experimental::ExperimentalConfig,
    diagnostics: &mut Vec<DetailedDiagnostic>,
    source: &SourceRef,
) {
    if let Some(diagnostic) = experimental.clash_api.exposure_diagnostic(source.clone()) {
        diagnostics.push(diagnostic);
    }
}

struct DnsSeed<'a> {
    diagnostics: &'a mut Vec<DetailedDiagnostic>,
    source: &'a SourceRef,
}

impl<'de> DeserializeSeed<'de> for DnsSeed<'_> {
    type Value = crate::dns::DnsConfig;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        let mut dns_val = serde_json::Value::deserialize(deserializer)?;
        strip_compat_dns_fields(&mut dns_val, self.diagnostics, self.source);
        serde_json::from_value(dns_val).map_err(D::Error::custom)
    }
}

struct ExperimentalSeed<'a> {
    diagnostics: &'a mut Vec<DetailedDiagnostic>,
    source: &'a SourceRef,
}

impl<'de> DeserializeSeed<'de> for ExperimentalSeed<'_> {
    type Value = crate::experimental::ExperimentalConfig;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        let mut exp_val = serde_json::Value::deserialize(deserializer)?;
        if exp_val
            .as_object()
            .is_some_and(|obj| obj.contains_key("native_api"))
        {
            tracing::warn!(
                "experimental.native_api is deprecated; configure it under services with \"type\": \"api\" instead"
            );
        }
        strip_compat_experimental_fields(&mut exp_val, self.diagnostics, self.source);
        serde_json::from_value(exp_val).map_err(D::Error::custom)
    }
}

fn strip_compat_experimental_fields(
    value: &mut serde_json::Value,
    diagnostics: &mut Vec<DetailedDiagnostic>,
    source: &SourceRef,
) {
    let Some(obj) = value.as_object_mut() else {
        return;
    };
    for key in ["v2ray_api", "debug"] {
        if obj.remove(key).is_some() {
            diagnostics.push(DetailedDiagnostic::warning(
                "ignored-experimental-field",
                source.clone(),
                SettingPath::new("experimental").field(key),
                crate::diagnostic::SafeValue::Redacted,
                "sing-box experimental setting is accepted for compatibility but not implemented by honk-box; it has no effect",
            ));
        }
    }
}

fn strip_compat_dns_fields(
    value: &mut serde_json::Value,
    diagnostics: &mut Vec<DetailedDiagnostic>,
    source: &SourceRef,
) {
    let Some(servers) = value
        .get_mut("servers")
        .and_then(serde_json::Value::as_array_mut)
    else {
        return;
    };
    for (idx, server) in servers.iter_mut().enumerate() {
        let Some(server_obj) = server.as_object_mut() else {
            continue;
        };
        let index = idx + 1;
        for key in [
            "domain_resolver",
            "inet4_bind_address",
            "inet6_bind_address",
            "bind_interface",
            "routing_mark",
            "connect_timeout",
        ] {
            if server_obj.remove(key).is_some() {
                diagnostics.push(DetailedDiagnostic::warning(
                    "ignored-dns-server-field",
                    source.clone(),
                    SettingPath::new("dns")
                        .field("servers")
                        .index(index)
                        .field(key),
                    crate::diagnostic::SafeValue::Redacted,
                    "sing-box dns server setting is accepted for compatibility but not implemented by honk-box; it has no effect",
                ));
            }
        }
        if let Some(tls_obj) = server_obj
            .get_mut("tls")
            .and_then(serde_json::Value::as_object_mut)
        {
            for key in ["insecure", "alpn", "utls"] {
                if tls_obj.remove(key).is_some() {
                    diagnostics.push(DetailedDiagnostic::warning(
                        "ignored-dns-server-field",
                        source.clone(),
                        SettingPath::new("dns")
                            .field("servers")
                            .index(index)
                            .field("tls")
                            .field(key),
                        crate::diagnostic::SafeValue::Redacted,
                        "sing-box dns server tls setting is accepted for compatibility but not implemented by honk-box; it has no effect",
                    ));
                }
            }
        }
    }
}

fn apply_log_and_route_hints(
    config: &mut Config,
    log: Option<crate::config::LogConfig>,
    auto_detect_interface: bool,
    default_interface: Option<String>,
) {
    if let Some(mut log) = log {
        log.level = normalize_log_level(&log.level);
        config.log = log;
    }
    if let Some(ebpf) = config.inbounds.iter_mut().find_map(|ib| ib.as_ebpf_mut()) {
        if let Some(iface) = default_interface
            && !iface.trim().is_empty()
            && ebpf.wan_interface.is_empty()
        {
            ebpf.wan_interface = vec![iface.trim().to_owned()];
        } else if auto_detect_interface && ebpf.wan_interface.is_empty() {
            ebpf.wan_interface = vec!["auto".to_owned()];
        }
    }
}

pub(super) fn is_group_type(kind: &str) -> bool {
    matches!(
        kind,
        "selector" | "urltest" | "loadbalance" | "roundrobin" | "fallback" | "score"
    )
}

enum RawOutboundItem {
    Node(Box<Node>),
    Group(Box<Group>, Vec<String>),
}

struct OutboundsSeed<'a> {
    diagnostics: &'a mut Vec<DetailedDiagnostic>,
    source: SourceRef,
}

impl<'de> DeserializeSeed<'de> for OutboundsSeed<'_> {
    type Value = Vec<OutboundItem>;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for OutboundsSeed<'_> {
    type Value = Vec<OutboundItem>;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an outbounds sequence")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut raw_items: Vec<RawOutboundItem> = Vec::new();
        let mut idx = 0usize;
        while let Some(mut item) = seq.next_element::<serde_json::Value>()? {
            idx += 1;
            let Some(obj) = item.as_object_mut() else {
                return Err(A::Error::custom("outbound entry must be a JSON object"));
            };
            let kind = obj
                .get("type")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .ok_or_else(|| A::Error::custom("outbound type is missing or not a string"))?;
            if matches!(kind.as_str(), "direct" | "block" | "dns") {
                continue;
            }
            if is_group_type(&kind) {
                let raw_outbounds = obj
                    .remove("outbounds")
                    .map(serde_json::from_value::<Vec<String>>)
                    .transpose()
                    .map_err(|_| A::Error::custom("group outbounds must be string array"))?
                    .unwrap_or_default();
                let group = Group::deserialize(item)
                    .map_err(|e| A::Error::custom(format!("invalid outbound group: {e}")))?;
                raw_items.push(RawOutboundItem::Group(Box::new(group), raw_outbounds));
            } else {
                let node = RawNodeSeed {
                    diagnostics: self.diagnostics,
                    source: self.source.clone(),
                    setting: SettingPath::new("outbounds").index(idx),
                    record_semantic: true,
                }
                .deserialize(item)
                .map_err(A::Error::custom)?;
                raw_items.push(RawOutboundItem::Node(Box::new(node)));
            }
        }
        let group_tags: HashSet<String> = raw_items
            .iter()
            .filter_map(|item| match item {
                RawOutboundItem::Group(g, _) => Some(g.name.clone()),
                RawOutboundItem::Node(_) => None,
            })
            .collect();
        let outbounds = raw_items
            .into_iter()
            .map(|item| match item {
                RawOutboundItem::Node(node) => OutboundItem::Node(node),
                RawOutboundItem::Group(mut group, raw_outbounds) => {
                    for member in raw_outbounds {
                        if group_tags.contains(&member) {
                            if !group.groups.contains(&member) {
                                group.groups.push(member);
                            }
                        } else if !group.outbounds.contains(&member) {
                            group.outbounds.push(member);
                        }
                    }
                    OutboundItem::Group(group)
                }
            })
            .collect();
        Ok(outbounds)
    }
}

struct InboundsSeed<'a> {
    diagnostics: &'a mut Vec<DetailedDiagnostic>,
    source: SourceRef,
}

impl<'de> DeserializeSeed<'de> for InboundsSeed<'_> {
    type Value = Vec<crate::inbound::InboundConfig>;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for InboundsSeed<'_> {
    type Value = Vec<crate::inbound::InboundConfig>;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an inbounds sequence")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut inbounds: Vec<crate::inbound::InboundConfig> = Vec::new();
        let mut ebpf_pos: Option<usize> = None;
        let mut index = 0usize;
        while let Some(mut item) = seq.next_element::<serde_json::Value>()? {
            index += 1;
            let kind = item
                .get("type")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase());
            if kind.as_deref() == Some("ebpf") {
                let mut local_vpn_bypass: Option<crate::config::VpnServerBypassConfig> = None;
                let mut shared_interfaces: Vec<String> = Vec::new();
                let mut tag = String::new();
                if let Some(obj) = item.as_object_mut() {
                    if let Some(t) = obj.remove("tag").and_then(|v| match v {
                        serde_json::Value::String(s) => Some(s),
                        _ => None,
                    }) {
                        tag = t.trim().to_owned();
                    }
                    obj.remove("type");
                    obj.retain(|k, _| !k.starts_with('_'));
                    for removed in [
                        "vpn_server_ip",
                        "vpn_server_port",
                        "vpn_server_l4proto",
                        "vpn_interface_address",
                    ] {
                        if obj.contains_key(removed) {
                            return Err(A::Error::custom(format!(
                                "invalid ebpf inbound: '{removed}' was removed; use nested 'vpn_server_bypass' object"
                            )));
                        }
                    }
                    // Extract `sing-box` `local.vpn_server_bypass` (`EBPFLocalOptions.VPNServerBypass`).
                    let has_top_level_bypass = obj.contains_key("vpn_server_bypass");
                    if let Some(mut local_val) = obj.remove("local")
                        && let Some(local_obj) = local_val.as_object_mut()
                    {
                        if let Some(bypass_val) = local_obj.remove("vpn_server_bypass") {
                            if has_top_level_bypass {
                                return Err(A::Error::custom(
                                    "invalid ebpf inbound: specify 'vpn_server_bypass' either at top level or under 'local', not both",
                                ));
                            }
                            let parsed: crate::config::VpnServerBypassConfig =
                                serde_json::from_value(bypass_val).map_err(|e| {
                                    A::Error::custom(format!(
                                        "invalid ebpf inbound local.vpn_server_bypass: {e}"
                                    ))
                                })?;
                            local_vpn_bypass = Some(parsed);
                        }
                        let has_unsupported_local = local_obj.keys().any(|k| k != "enabled");
                        if has_unsupported_local {
                            self.diagnostics.push(DetailedDiagnostic::warning(
                                "ignored-ebpf-inbound-field",
                                self.source.clone(),
                                SettingPath::new("inbounds").index(index).field("local"),
                                crate::diagnostic::SafeValue::Redacted,
                                "unsupported sing-box ebpf local setting is ignored; only local.vpn_server_bypass is mapped",
                            ));
                        }
                    }
                    // Extract `sing-box` `shared.interface` into `lan_interface` when unset.
                    if let Some(mut shared_val) = obj.remove("shared")
                        && let Some(shared_obj) = shared_val.as_object_mut()
                    {
                        if let Some(iface_val) = shared_obj.remove("interface") {
                            match iface_val {
                                serde_json::Value::String(s) if !s.trim().is_empty() => {
                                    shared_interfaces.push(s);
                                }
                                serde_json::Value::Array(items) => {
                                    for v in items {
                                        if let Some(s) = v.as_str()
                                            && !s.trim().is_empty()
                                        {
                                            shared_interfaces.push(s.to_owned());
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                        let has_unsupported_shared = shared_obj.keys().any(|k| k != "enabled");
                        if has_unsupported_shared {
                            self.diagnostics.push(DetailedDiagnostic::warning(
                                "ignored-ebpf-inbound-field",
                                self.source.clone(),
                                SettingPath::new("inbounds").index(index).field("shared"),
                                crate::diagnostic::SafeValue::Redacted,
                                "unsupported sing-box ebpf shared setting is ignored; only shared.interface is mapped",
                            ));
                        }
                    }
                    // sing-box ebpf capture settings have no honk-box
                    // equivalent: the entry only carries global settings.
                    for key in [
                        "cgroup_enabled",
                        "cgroup_path",
                        "data_plane",
                        "include_uid",
                        "exclude_uid",
                        "include_package",
                        "exclude_package",
                    ] {
                        if obj.remove(key).is_some() {
                            self.diagnostics.push(DetailedDiagnostic::warning(
                                "ignored-ebpf-inbound-field",
                                self.source.clone(),
                                SettingPath::new("inbounds").index(index).field(key),
                                crate::diagnostic::SafeValue::Redacted,
                                "sing-box ebpf inbound setting is not supported by honk-box; this key is ignored",
                            ));
                        }
                    }
                }
                let mut ebpf = crate::inbound::EbpfInboundConfig::deserialize(item)
                    .map_err(|e| A::Error::custom(format!("invalid ebpf inbound: {e}")))?;
                if let Some(bypass) = local_vpn_bypass {
                    ebpf.vpn_server_bypass = bypass;
                }
                if ebpf.lan_interface.is_empty() && !shared_interfaces.is_empty() {
                    ebpf.lan_interface = shared_interfaces;
                }
                let inbound = crate::inbound::InboundConfig::from_ebpf(tag, ebpf);
                if let Some(pos) = ebpf_pos {
                    self.diagnostics.push(DetailedDiagnostic::warning(
                        "ignored-ebpf-inbound",
                        self.source.clone(),
                        SettingPath::new("inbounds").index(index),
                        crate::diagnostic::SafeValue::Redacted,
                        "multiple ebpf inbound entries: this entry replaces the earlier one",
                    ));
                    inbounds[pos] = inbound;
                } else {
                    ebpf_pos = Some(inbounds.len());
                    inbounds.push(inbound);
                }
            } else {
                // sing-box allows untagged inbounds; derive a stable tag.
                if let (Some(kind), Some(obj)) = (kind.as_deref(), item.as_object_mut())
                    && obj
                        .get("tag")
                        .and_then(|v| v.as_str())
                        .is_none_or(|t| t.trim().is_empty())
                {
                    obj.insert("tag".into(), format!("{kind}-in-{index}").into());
                }
                let mut inbound = crate::inbound::InboundConfig::deserialize(item)
                    .map_err(|e| A::Error::custom(format!("invalid inbound: {e}")))?;
                inbound.normalize();
                inbounds.push(inbound);
            }
        }
        Ok(inbounds)
    }
}

struct ServicesSeed<'a> {
    diagnostics: &'a mut Vec<DetailedDiagnostic>,
    source: SourceRef,
}

type ParsedServices = (
    Option<crate::experimental::NativeApiConfig>,
    Vec<crate::experimental::SystemServiceConfig>,
);

impl<'de> DeserializeSeed<'de> for ServicesSeed<'_> {
    type Value = ParsedServices;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for ServicesSeed<'_> {
    type Value = ParsedServices;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a services sequence")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut native_api = None;
        let mut system_services = Vec::new();
        let mut index = 0usize;
        while let Some(mut item) = seq.next_element::<serde_json::Value>()? {
            index += 1;
            let kind = item
                .get("type")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase());
            match kind.as_deref() {
                Some("api" | "native_api") => {
                    if let Some(obj) = item.as_object_mut() {
                        obj.remove("type");
                        obj.remove("tag");
                        normalize_api_listen(obj)
                            .map_err(|e| A::Error::custom(format!("invalid api service: {e}")))?;
                    }
                    let explicit_enabled = item.get("enabled").is_some();
                    let mut api = crate::experimental::NativeApiConfig::deserialize(item)
                        .map_err(|e| A::Error::custom(format!("invalid api service: {e}")))?;
                    if !explicit_enabled {
                        api.enabled = true;
                    }
                    native_api = Some(api);
                }
                Some("mcp") => {
                    if let Some(obj) = item.as_object_mut() {
                        obj.remove("type");
                    }
                    let explicit_enabled = item.get("enabled").is_some();
                    let mut mcp = crate::experimental::McpServiceConfig::deserialize(item)
                        .map_err(|e| A::Error::custom(format!("invalid mcp service: {e}")))?;
                    if !explicit_enabled {
                        mcp.enabled = true;
                    }
                    if let Some(existing) = system_services.iter_mut().find_map(|svc| match svc {
                        crate::experimental::SystemServiceConfig::Mcp(existing) => Some(existing),
                        _ => None,
                    }) {
                        *existing = mcp;
                    } else {
                        system_services.push(crate::experimental::SystemServiceConfig::Mcp(mcp));
                    }
                }
                Some("oomkiller" | "oom_killer" | "ssmapi" | "ssm_api" | "derp" | "resolved") => {
                    if let Some(obj) = item.as_object_mut() {
                        let canonical = match kind.as_deref() {
                            Some("oomkiller" | "oom_killer") => "oom_killer",
                            Some("ssmapi" | "ssm_api") => "ssm_api",
                            Some("derp") => "derp",
                            Some("resolved") => "resolved",
                            _ => unreachable!(),
                        };
                        obj.insert(
                            "type".to_owned(),
                            serde_json::Value::String(canonical.to_owned()),
                        );
                    }
                    let svc = crate::experimental::SystemServiceConfig::deserialize(item)
                        .map_err(|e| A::Error::custom(format!("invalid system service: {e}")))?;
                    system_services.push(svc);
                }
                _ => {
                    self.diagnostics.push(DetailedDiagnostic::warning(
                        "unknown-service-type",
                        self.source.clone(),
                        SettingPath::new("services").index(index),
                        crate::diagnostic::SafeValue::Redacted,
                        "unknown service type is ignored; the entry has no effect",
                    ));
                }
            }
        }
        Ok((native_api, system_services))
    }
}

/// Accept the sing-box `listen` + `listen_port` split form in a
/// `services` api entry and normalize it to the combined `ip:port`
/// string `NativeApiConfig` stores, mirroring inbound `resolve_listen`.
fn normalize_api_listen(
    obj: &mut serde_json::Map<String, serde_json::Value>,
) -> Result<(), String> {
    let Some(raw_port) = obj.remove("listen_port") else {
        return Ok(());
    };
    let port = raw_port
        .as_u64()
        .filter(|port| (1..=65535).contains(port))
        .ok_or_else(|| "listen_port must be an integer in 1..=65535".to_owned())?
        as u16;
    match obj.get("listen") {
        None => {
            obj.insert(
                "listen".to_owned(),
                serde_json::Value::String(format!("127.0.0.1:{port}")),
            );
        }
        Some(serde_json::Value::String(listen)) => {
            let listen = listen.trim();
            if listen.is_empty() {
                obj.insert(
                    "listen".to_owned(),
                    serde_json::Value::String(format!("127.0.0.1:{port}")),
                );
            } else if let Ok(addr) = listen.parse::<std::net::SocketAddr>() {
                if addr.port() != port {
                    return Err(format!(
                        "listen port {} conflicts with listen_port {port}",
                        addr.port()
                    ));
                }
            } else {
                let merged = if listen.contains(':') && !listen.starts_with('[') {
                    format!("[{listen}]:{port}")
                } else {
                    format!("{listen}:{port}")
                };
                obj.insert("listen".to_owned(), serde_json::Value::String(merged));
            }
        }
        Some(_) => return Err("listen must be a string".to_owned()),
    }
    Ok(())
}

impl<'de> Deserialize<'de> for Config {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut diagnostics = Vec::new();
        let result = ConfigSeed {
            diagnostics: &mut diagnostics,
            source: DiagnosticSources::new(None).root(),
        }
        .deserialize(deserializer);
        report_detailed_diagnostics(&diagnostics);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::Config;

    #[test]
    fn sing_box_compat_experimental_and_dns_server_fields_warn_not_fail() {
        let input = r#"{
            "dns": {
                "servers": [
                    {
                        "type": "https",
                        "tag": "doh",
                        "server": "dns.example",
                        "domain_resolver": "local",
                        "inet4_bind_address": "127.0.0.1",
                        "inet6_bind_address": "::1",
                        "bind_interface": "eth0",
                        "routing_mark": 255,
                        "connect_timeout": "5s",
                        "tls": {
                            "enabled": true,
                            "server_name": "dns.example",
                            "insecure": true,
                            "alpn": ["h2"],
                            "utls": { "enabled": true, "fingerprint": "chrome" }
                        }
                    },
                    {
                        "type": "local",
                        "tag": "local"
                    }
                ]
            },
            "experimental": {
                "v2ray_api": { "listen": "127.0.0.1:8080" },
                "debug": { "listen": "127.0.0.1:6060" }
            }
        }"#;
        let mut diagnostics = Vec::new();
        Config::from_json_str_with_detailed_diagnostics(input, &mut diagnostics)
            .expect("sing-box compat fields should parse with warnings");

        let by_code = |code: &str| {
            diagnostics
                .iter()
                .filter(|d| d.code == code)
                .map(|d| d.setting.to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            by_code("ignored-experimental-field"),
            ["experimental.v2ray_api", "experimental.debug"]
        );
        assert_eq!(
            by_code("ignored-dns-server-field"),
            [
                "dns.servers[1].domain_resolver",
                "dns.servers[1].inet4_bind_address",
                "dns.servers[1].inet6_bind_address",
                "dns.servers[1].bind_interface",
                "dns.servers[1].routing_mark",
                "dns.servers[1].connect_timeout",
                "dns.servers[1].tls.insecure",
                "dns.servers[1].tls.alpn",
                "dns.servers[1].tls.utls",
            ]
        );
    }

    #[test]
    fn typos_in_experimental_and_dns_server_still_fail_closed() {
        for raw in [
            r#"{"experimental":{"clash_api_typo":{}}}"#,
            r#"{"dns":{"servers":[{"type":"udp","tag":"u","server":"1.1.1.1","domain_resolvre":"local"}]}}"#,
            r#"{"dns":{"servers":[{"type":"tls","tag":"t","server":"1.1.1.1","tls":{"enabled":true,"insecrue":true}}]}}"#,
        ] {
            assert!(
                Config::from_json_str_with_detailed_diagnostics(raw, &mut Vec::new()).is_err(),
                "expected typo config to fail closed: {raw}"
            );
        }
    }

    #[test]
    fn experimental_native_api_parses_without_extra_diagnostics() {
        for raw in [
            r#"{"experimental":{"native_api":{"enabled":true,"listen":"127.0.0.1:9091"}}}"#,
            r#"{"experimental":{"native_api":{"enabled":true,"listen":"127.0.0.1:9091"}},"services":[{"type":"api","listen":"127.0.0.1:9092"}]}"#,
            r#"{"experimental":{"native_api":{"enabled":false}}}"#,
        ] {
            let mut diagnostics = Vec::new();
            Config::from_json_str_with_detailed_diagnostics(raw, &mut diagnostics)
                .expect("deprecated experimental.native_api should still parse");
            assert!(
                diagnostics
                    .iter()
                    .all(|d| d.code != "deprecated-native-api"),
                "unexpected deprecated-native-api diagnostic for {raw}, got: {diagnostics:?}"
            );
        }
    }
}
