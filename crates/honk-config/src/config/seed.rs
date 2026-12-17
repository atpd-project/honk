use std::collections::HashSet;

use serde::de::{DeserializeSeed, Error as _, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};

use super::Config;
use crate::diagnostic::{
    DetailedDiagnostic, DiagnosticSources, SettingPath, SourceRef, report_detailed_diagnostics,
};
use crate::node::{Group, Node, RawNodeSeed, quote_filter_tag};

pub(crate) const CONFIG_FIELDS: &[&str] = &[
    "log",
    "global",
    "inbounds",
    "outbounds",
    "endpoints",
    "route",
    "dns",
    "subscriptions",
    "assets",
    "experimental",
    "$schema",
    "providers",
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
    Global,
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
    Subscriptions,
    Assets,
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

#[derive(Default, Deserialize)]
#[serde(default)]
struct LogInput {
    level: Option<String>,
    output: Option<String>,
    disabled: Option<bool>,
    #[allow(dead_code)]
    timestamp: Option<bool>,
    syslog_addr: Option<String>,
    syslog_dns_enabled: Option<bool>,
    syslog_cee_enabled: Option<bool>,
    syslog_hostname: Option<String>,
    syslog_app_name: Option<String>,
}

impl<'de> Visitor<'de> for RawConfigSeed<'_> {
    type Value = Config;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a configuration")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Config, A::Error> {
        let mut config = Config::default();
        let mut seen = 0u32;
        let mut log_input: Option<LogInput> = None;
        let mut auto_detect_interface = false;
        let mut default_interface: Option<String> = None;
        let mut ebpf_global: Option<crate::config::GlobalConfig> = None;
        let mut service_native_api: Option<crate::experimental::NativeApiConfig> = None;
        let mut service_mcp: Option<crate::experimental::McpServiceConfig> = None;
        let mut explicit_log_level = false;
        let mut explicit_log_file = false;
        let mut experimental_assets = false;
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
                Field::Global => {
                    config.global = map.next_value()?;
                    let default_global = crate::config::GlobalConfig::default();
                    explicit_log_level = config.global.log_level != default_global.log_level;
                    explicit_log_file = config.global.log_file != default_global.log_file;
                }
                Field::Inbounds => {
                    let (inbounds, ebpf) = map.next_value_seed(InboundsSeed {
                        diagnostics: self.diagnostics,
                        source: self.source.clone(),
                    })?;
                    config.inbounds = inbounds;
                    ebpf_global = ebpf;
                }
                Field::Outbounds => {
                    let (nodes, groups) = map.next_value_seed(OutboundsSeed {
                        diagnostics: self.diagnostics,
                        source: self.source.clone(),
                    })?;
                    config.nodes = nodes;
                    config.groups = groups;
                }
                Field::Endpoints => {
                    let (endpoints, tailscales) = map.next_value_seed(EndpointsSeed)?;
                    config.endpoints = endpoints;
                    config.tailscales = tailscales;
                }
                Field::Providers => {
                    let providers = map.next_value_seed(ProvidersSeed)?;
                    config.subscriptions.extend(providers);
                }
                Field::Route => {
                    let routing: crate::routing::RoutingConfig = map.next_value()?;
                    record_dropped_action_only_rules(&routing, self.diagnostics, &self.source);
                    auto_detect_interface = routing.auto_detect_interface;
                    default_interface = routing.default_interface.clone();
                    config.routing = routing;
                }
                Field::Dns => config.dns = map.next_value()?,
                Field::Services => {
                    let (api, mcp, sys_services) = map.next_value_seed(ServicesSeed {
                        diagnostics: self.diagnostics,
                        source: self.source.clone(),
                    })?;
                    if api.is_some() {
                        service_native_api = api;
                    }
                    if mcp.is_some() {
                        service_mcp = mcp;
                    }
                    config.services.extend(sys_services);
                }
                Field::Subscriptions => {
                    let subs: Vec<crate::subscription::Subscription> = map.next_value()?;
                    config.subscriptions.extend(subs);
                }
                Field::Assets => {
                    if experimental_assets {
                        return Err(A::Error::custom(
                            "assets is set both at top level and in experimental.assets",
                        ));
                    }
                    config.assets = map.next_value()?;
                }
                Field::Experimental => {
                    let mut input: ExperimentalInput = map.next_value()?;
                    let assets = std::mem::take(&mut input.assets);
                    if !assets.is_default() {
                        if seen & (1u32 << (Field::Assets as u8)) != 0 {
                            return Err(A::Error::custom(
                                "assets is set both at top level and in experimental.assets",
                            ));
                        }
                        experimental_assets = true;
                        config.assets = assets;
                    }
                    config.experimental = input.into_config(self.diagnostics, &self.source);
                    record_experimental_warnings(
                        &config.experimental,
                        self.diagnostics,
                        &self.source,
                    );
                }
                Field::Ignore => unreachable!(),
            }
        }
        if let Some(ebpf) = ebpf_global {
            if seen & (1u32 << (Field::Global as u8)) == 0 {
                config.global = ebpf;
            } else {
                self.diagnostics.push(DetailedDiagnostic::warning(
                    "ignored-ebpf-inbound",
                    self.source.clone(),
                    SettingPath::new("inbounds"),
                    crate::diagnostic::SafeValue::Redacted,
                    "ebpf inbound entry is ignored because a top-level global section is present",
                ));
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
        if let Some(mcp) = service_mcp {
            config.mcp = Some(mcp);
        }
        apply_log_and_route_hints(
            &mut config,
            log_input,
            explicit_log_level,
            explicit_log_file,
            auto_detect_interface,
            default_interface,
        );
        Ok(config)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Config, A::Error> {
        let log_input: Option<LogInput> = seq.next_element()?.unwrap_or(None);
        let global = seq.next_element()?.unwrap_or_default();
        let inbounds = seq.next_element()?.unwrap_or_default();
        let (nodes, groups) = seq
            .next_element_seed(OutboundsSeed {
                diagnostics: self.diagnostics,
                source: self.source.clone(),
            })?
            .unwrap_or_default();
        let (endpoints, tailscales) = seq.next_element_seed(EndpointsSeed)?.unwrap_or_default();
        let routing: crate::routing::RoutingConfig = seq.next_element()?.unwrap_or_default();
        record_dropped_action_only_rules(&routing, self.diagnostics, &self.source);
        let auto_detect_interface = routing.auto_detect_interface;
        let default_interface = routing.default_interface.clone();
        let dns = seq.next_element()?.unwrap_or_default();
        let subscriptions = seq.next_element()?.unwrap_or_default();
        let assets: crate::assets::AssetsConfig = seq.next_element()?.unwrap_or_default();
        let mut input: ExperimentalInput = seq.next_element()?.unwrap_or_default();
        let experimental_assets = std::mem::take(&mut input.assets);
        let assets = if experimental_assets.is_default() {
            assets
        } else {
            experimental_assets
        };
        let experimental = input.into_config(self.diagnostics, &self.source);
        record_experimental_warnings(&experimental, self.diagnostics, &self.source);
        let mut config = Config {
            global,
            dns,
            routing,
            nodes,
            groups,
            subscriptions,
            experimental,
            assets,
            tailscales,
            inbounds,
            endpoints,
            http_clients: Vec::new(),
            mcp: None,
            services: Vec::new(),
            certificate_providers: Vec::new(),
        };
        apply_log_and_route_hints(
            &mut config,
            log_input,
            false,
            false,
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
    for key in experimental.cache_file.legacy_keys() {
        diagnostics.push(crate::diagnostic::legacy_cache_file_warning(
            source.clone(),
            key,
        ));
    }
    if let Some(diagnostic) = experimental.clash_api.exposure_diagnostic(source.clone()) {
        diagnostics.push(diagnostic);
    }
}

fn apply_log_and_route_hints(
    config: &mut Config,
    log: Option<LogInput>,
    explicit_log_level: bool,
    explicit_log_file: bool,
    auto_detect_interface: bool,
    default_interface: Option<String>,
) {
    if let Some(log) = log {
        if !explicit_log_level {
            if log.disabled.unwrap_or(false) {
                config.global.log_level = "off".to_owned();
            } else if let Some(level) = log.level {
                config.global.log_level = match level.trim().to_ascii_lowercase().as_str() {
                    "warning" => "warn".to_owned(),
                    "fatal" | "panic" => "error".to_owned(),
                    other => other.to_owned(),
                };
            }
        }
        if !explicit_log_file
            && let Some(output) = log.output
            && !output.is_empty()
        {
            config.global.log_file = output;
        }
        if let Some(addr) = log.syslog_addr {
            config.global.syslog_addr = addr;
        }
        if let Some(enabled) = log.syslog_dns_enabled {
            config.global.syslog_dns_enabled = enabled;
        }
        if let Some(enabled) = log.syslog_cee_enabled {
            config.global.syslog_cee_enabled = enabled;
        }
        if let Some(host) = log.syslog_hostname {
            config.global.syslog_hostname = host;
        }
        if let Some(app) = log.syslog_app_name {
            config.global.syslog_app_name = app;
        }
    }
    if let Some(iface) = default_interface
        && !iface.trim().is_empty()
        && config.global.wan_interface.is_empty()
    {
        config.global.wan_interface = vec![iface.trim().to_owned()];
    } else if auto_detect_interface && config.global.wan_interface.is_empty() {
        config.global.wan_interface = vec!["auto".to_owned()];
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ExperimentalInput {
    clash_api: crate::experimental::ClashApiConfig,
    cache_file: crate::experimental::CacheFileConfig,
    native_api: NativeApiInput,
    /// honk download defaults; the native home of the legacy top-level `assets`.
    assets: crate::assets::AssetsConfig,
}

impl ExperimentalInput {
    fn into_config(
        self,
        diagnostics: &mut Vec<DetailedDiagnostic>,
        source: &SourceRef,
    ) -> crate::experimental::ExperimentalConfig {
        for (key, present) in [
            ("probe_allowed_cidrs", self.native_api.probe_allowed_cidrs),
            ("probe_allowed_ports", self.native_api.probe_allowed_ports),
        ] {
            if present {
                diagnostics.push(DetailedDiagnostic::warning(
                    "legacy-config-warning",
                    source.clone(),
                    SettingPath::new("experimental")
                        .field("native_api")
                        .field(key),
                    crate::diagnostic::SafeValue::Redacted,
                    "setting was removed and can be deleted; its value is ignored",
                ));
            }
        }
        crate::experimental::ExperimentalConfig {
            clash_api: self.clash_api,
            cache_file: self.cache_file,
            native_api: self.native_api.config,
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeApiInput {
    #[serde(flatten)]
    config: crate::experimental::NativeApiConfig,
    #[serde(default, deserialize_with = "removed_setting")]
    probe_allowed_cidrs: bool,
    #[serde(default, deserialize_with = "removed_setting")]
    probe_allowed_ports: bool,
}

fn removed_setting<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    serde::de::IgnoredAny::deserialize(deserializer).map(|_| true)
}

fn is_group_type(kind: &str) -> bool {
    matches!(
        kind,
        "selector" | "select" | "urltest" | "loadbalance" | "roundrobin" | "fallback" | "score"
    )
}

struct OutboundsSeed<'a> {
    diagnostics: &'a mut Vec<DetailedDiagnostic>,
    source: SourceRef,
}

impl<'de> DeserializeSeed<'de> for OutboundsSeed<'_> {
    type Value = (Vec<Node>, Vec<Group>);
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for OutboundsSeed<'_> {
    type Value = (Vec<Node>, Vec<Group>);
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an outbounds sequence")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut nodes = Vec::new();
        let mut raw_groups: Vec<(Group, Vec<String>)> = Vec::new();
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
                raw_groups.push((group, raw_outbounds));
            } else {
                let node = RawNodeSeed {
                    diagnostics: self.diagnostics,
                    source: self.source.clone(),
                    setting: SettingPath::new("outbounds").index(idx),
                    record_semantic: true,
                }
                .deserialize(item)
                .map_err(A::Error::custom)?;
                nodes.push(node);
            }
        }
        let group_tags: HashSet<String> = raw_groups.iter().map(|(g, _)| g.name.clone()).collect();
        let groups = raw_groups
            .into_iter()
            .map(|(mut group, raw_outbounds)| {
                let mut member_names = Vec::new();
                for member in raw_outbounds {
                    if group_tags.contains(&member) {
                        if !group.groups.contains(&member) {
                            group.groups.push(member);
                        }
                    } else if let Ok(uuid) = uuid::Uuid::parse_str(&member) {
                        if !group.nodes.contains(&uuid) {
                            group.nodes.push(uuid);
                        }
                    } else {
                        member_names.push(quote_filter_tag(&member));
                    }
                }
                if !member_names.is_empty() {
                    group
                        .filters
                        .push(format!("name({})", member_names.join(", ")));
                }
                group
            })
            .collect();
        Ok((nodes, groups))
    }
}

struct EndpointsSeed;

impl<'de> DeserializeSeed<'de> for EndpointsSeed {
    type Value = (
        Vec<crate::endpoint::EndpointConfig>,
        Vec<crate::tailscale::TailscaleConfig>,
    );
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for EndpointsSeed {
    type Value = (
        Vec<crate::endpoint::EndpointConfig>,
        Vec<crate::tailscale::TailscaleConfig>,
    );
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an endpoints sequence")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut endpoints = Vec::new();
        let mut tailscales = Vec::new();
        while let Some(item) = seq.next_element::<serde_json::Value>()? {
            let kind = item
                .get("type")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .ok_or_else(|| A::Error::custom("endpoint type is missing or not a string"))?;
            if kind == "tailscale" {
                let ts = crate::tailscale::TailscaleConfig::deserialize(item)
                    .map_err(|e| A::Error::custom(format!("invalid tailscale endpoint: {e}")))?;
                tailscales.push(ts);
            } else {
                let ep = crate::endpoint::EndpointConfig::deserialize(item)
                    .map_err(|e| A::Error::custom(format!("invalid endpoint: {e}")))?;
                endpoints.push(ep);
            }
        }
        Ok((endpoints, tailscales))
    }
}

struct InboundsSeed<'a> {
    diagnostics: &'a mut Vec<DetailedDiagnostic>,
    source: SourceRef,
}

impl<'de> DeserializeSeed<'de> for InboundsSeed<'_> {
    type Value = (
        Vec<crate::inbound::InboundConfig>,
        Option<crate::config::GlobalConfig>,
    );
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for InboundsSeed<'_> {
    type Value = (
        Vec<crate::inbound::InboundConfig>,
        Option<crate::config::GlobalConfig>,
    );
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an inbounds sequence")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut inbounds = Vec::new();
        let mut ebpf_global = None;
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
                if let Some(obj) = item.as_object_mut() {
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
                    if let Some(local_val) = obj.get_mut("local")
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
                    if let Some(shared_val) = obj.get_mut("shared")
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
                        if obj.contains_key(key) {
                            self.diagnostics.push(DetailedDiagnostic::warning(
                                "ignored-ebpf-inbound-field",
                                self.source.clone(),
                                SettingPath::new("inbounds").index(index).field(key),
                                crate::diagnostic::SafeValue::Redacted,
                                "sing-box ebpf inbound setting is not supported by honk-box; the ebpf entry only carries global settings and this key is ignored",
                            ));
                        }
                    }
                }
                if ebpf_global.is_some() {
                    self.diagnostics.push(DetailedDiagnostic::warning(
                        "ignored-ebpf-inbound",
                        self.source.clone(),
                        SettingPath::new("inbounds").index(index),
                        crate::diagnostic::SafeValue::Redacted,
                        "multiple ebpf inbound entries: this entry replaces the earlier one",
                    ));
                }
                let mut global = crate::config::GlobalConfig::deserialize(item)
                    .map_err(|e| A::Error::custom(format!("invalid ebpf inbound: {e}")))?;
                if let Some(bypass) = local_vpn_bypass {
                    global.vpn_server_bypass = bypass;
                }
                if global.lan_interface.is_empty() && !shared_interfaces.is_empty() {
                    global.lan_interface = shared_interfaces;
                }
                ebpf_global = Some(global);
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
                let inbound = crate::inbound::InboundConfig::deserialize(item)
                    .map_err(|e| A::Error::custom(format!("invalid inbound: {e}")))?;
                inbounds.push(inbound);
            }
        }
        Ok((inbounds, ebpf_global))
    }
}

struct ProvidersSeed;

impl<'de> DeserializeSeed<'de> for ProvidersSeed {
    type Value = Vec<crate::subscription::Subscription>;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for ProvidersSeed {
    type Value = Vec<crate::subscription::Subscription>;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a providers sequence")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut out = Vec::new();
        while let Some(mut item) = seq.next_element::<serde_json::Value>()? {
            if let Some(obj) = item.as_object_mut() {
                if !obj.contains_key("name")
                    && let Some(tag) = obj.remove("tag")
                {
                    obj.insert("name".into(), tag);
                }
                if let Some(serde_json::Value::String(raw_dur)) = obj.get("update_interval") {
                    let secs = parse_duration_secs(raw_dur);
                    obj.insert("update_interval".into(), serde_json::json!(secs));
                }
            }
            let sub = crate::subscription::Subscription::deserialize(item)
                .map_err(|e| A::Error::custom(format!("invalid provider: {e}")))?;
            out.push(sub);
        }
        Ok(out)
    }
}

fn parse_duration_secs(raw: &str) -> u64 {
    let s = raw.trim();
    if s.is_empty() {
        return 86400;
    }
    let mut total = 0u64;
    let mut num = 0u64;
    let mut has_digits = false;
    for &b in s.as_bytes() {
        if b.is_ascii_digit() {
            num = num.saturating_mul(10).saturating_add(u64::from(b - b'0'));
            has_digits = true;
            continue;
        }
        if !has_digits {
            return 86400;
        }
        let mult = match b {
            b'd' | b'D' => 86_400,
            b'h' | b'H' => 3_600,
            b'm' | b'M' => 60,
            b's' | b'S' => 1,
            _ => return 86400,
        };
        total = total.saturating_add(num.saturating_mul(mult));
        num = 0;
        has_digits = false;
    }
    if has_digits {
        total = total.saturating_add(num);
    }
    if total == 0 { 86400 } else { total }
}

struct ServicesSeed<'a> {
    diagnostics: &'a mut Vec<DetailedDiagnostic>,
    source: SourceRef,
}

type ParsedServices = (
    Option<crate::experimental::NativeApiConfig>,
    Option<crate::experimental::McpServiceConfig>,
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
        let mut mcp_service = None;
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
                    mcp_service = Some(mcp);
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
        Ok((native_api, mcp_service, system_services))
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
