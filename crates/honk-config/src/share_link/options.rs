//! Apply share-link query fields before validating and deriving node identity.

use crate::diagnostic::{SettingPath, SourceRef};
use crate::error::{ConfigError, DetailedConfigError, ErrorCategory};
use crate::node::{
    Hysteria2Config, Node, OutboundConfig, QuicOptions, Udp443Policy, VlessConfig, VlessMultiplex,
    VlessUdpEncoding,
};
use crate::options::vocab::{
    coalesce_equal, optional_flow, optional_text, verification_text, vmess_cipher,
    xhttp_stream_transport,
};
use crate::types::{NodeProtocol, parse_duration_secs};

#[derive(Default)]
pub(super) struct Query(pub(super) Vec<(String, String)>, pub(super) bool);

impl Query {
    fn push(&mut self, key: String, value: String) {
        self.0.push((key, value));
    }

    pub(super) fn get(&self, key: &str) -> Option<&String> {
        self.0
            .iter()
            .rev()
            .find(|(candidate, _)| candidate == key)
            .map(|(_, value)| value)
    }

    pub(super) fn values<'a>(&'a self, key: &str) -> impl Iterator<Item = &'a str> {
        self.0
            .iter()
            .filter(move |(candidate, _)| candidate == key)
            .map(|(_, value)| value.as_str())
    }

    fn verification_values_with_indices(&self) -> impl Iterator<Item = (usize, &str)> {
        self.0
            .iter()
            .enumerate()
            .filter(|(_, (key, _))| {
                matches!(
                    key.as_str(),
                    "allowInsecure" | "allow_insecure" | "insecure"
                )
            })
            .map(|(index, (_, value))| (index, value.as_str()))
    }

    pub(super) fn contains_key(&self, key: &str) -> bool {
        self.0.iter().any(|(candidate, _)| candidate == key)
    }
}

pub(super) fn query_error(
    source: &SourceRef,
    fields: &[&'static str],
    code: &'static str,
    message: &'static str,
) -> DetailedConfigError {
    DetailedConfigError::new(
        ErrorCategory::Parse,
        code,
        source.clone(),
        fields
            .iter()
            .fold(SettingPath::new("nodes"), |path, field| path.field(field)),
        message,
    )
}

pub(super) fn parse_query(
    url: &url::Url,
    protocol: NodeProtocol,
    shadowrocket: bool,
    source: &SourceRef,
) -> Result<Query, DetailedConfigError> {
    let legacy = |error| DetailedConfigError::from_config_error(error, source.clone());
    let shadowrocket_vmess = shadowrocket && protocol == NodeProtocol::VMess;
    let mut query = Query(Vec::new(), super::xhttp::is_xhttp_link(url));
    for segment in url.query().unwrap_or("").split('&') {
        if segment.is_empty() {
            continue;
        }
        let (raw_key, raw_val) = segment.split_once('=').unwrap_or((segment, ""));
        let key = String::from_utf8_lossy(&super::form_decode_bytes(raw_key)).into_owned();
        let value = if matches!(key.as_str(), "ech" | "ech_config" | "echconfig") {
            String::from_utf8(super::percent_decode_bytes(raw_val)).map_err(|_| {
                query_error(
                    source,
                    &["ech_config"],
                    "invalid-config-value",
                    "ECH query parameter must be valid UTF-8",
                )
            })?
        } else {
            String::from_utf8_lossy(&super::form_decode_bytes(raw_val)).into_owned()
        };
        if shadowrocket_vmess
            && !(query.1 && super::xhttp::is_xhttp_parameter(&key))
            && !matches!(
                key.as_str(),
                "sni"
                    | "peer"
                    | "allowInsecure"
                    | "allow_insecure"
                    | "insecure"
                    | "type"
                    | "network"
                    | "obfs"
                    | "scy"
                    | "encryption"
                    | "security"
                    | "tls"
                    | "udp"
            )
            && query.get(&key).is_some_and(|previous| previous != &value)
        {
            return Err(legacy(ConfigError::Parse(
                "duplicate VMess share-link parameter".into(),
            )));
        }
        if protocol == NodeProtocol::VLess && key == "vless_mode" {
            return Err(query_error(
                source,
                &["vless_mode"],
                "removed-vless-mode",
                "VLESS vless_mode was removed; use packetEncoding and mux",
            ));
        }
        query.push(key, value);
    }
    if protocol != NodeProtocol::VLess
        && (query.contains_key("vless_mode")
            || (!shadowrocket_vmess && query.get("packetEncoding").is_some_and(|v| v != "none")))
    {
        return Err(legacy(ConfigError::Parse(
            "unsupported vless_mode or packetEncoding for this share link".into(),
        )));
    }
    if shadowrocket_vmess {
        vmess_cipher(
            query
                .values("security")
                .filter(|value| !matches!(*value, "none" | "tls")),
        )
        .map_err(|reason| legacy(ConfigError::Parse(reason.into())))?;
        if ["pbk", "sid", "spx"]
            .iter()
            .any(|key| query.get(key).is_some_and(|value| !value.is_empty()))
        {
            return Err(legacy(ConfigError::Parse(
                "REALITY parameters are unsupported in encoded VMess links".into(),
            )));
        }
        if query.get("alterId").is_some_and(|value| value != "0") {
            return Err(legacy(ConfigError::Parse(
                "unsupported VMess share-link option".into(),
            )));
        }
    }
    Ok(query)
}

pub(super) fn apply_tls(
    node: &mut Node,
    query: &Query,
    shadowrocket: bool,
    source: &crate::diagnostic::SourceRef,
    emit: &mut impl FnMut(crate::diagnostic::DetailedDiagnostic),
) -> Result<(), DetailedConfigError> {
    let protocol = node.protocol();
    let shadowrocket_vless = shadowrocket && protocol == NodeProtocol::VLess;
    let shadowrocket_vmess = shadowrocket && protocol == NodeProtocol::VMess;
    let invalid_tls = || {
        query_error(
            source,
            &["tls"],
            "invalid-config-value",
            "TLS security claims must be supported and agree",
        )
    };
    let security = coalesce_equal(
        query.values("security").map(|value| {
            if shadowrocket_vmess && !matches!(value, "none" | "tls") {
                vmess_cipher([value])
            } else {
                Ok(Some(value))
            }
        }),
        "conflicting security parameters",
    )
    .map_err(|_| invalid_tls())?;
    let explicit_tls = coalesce_equal(
        query.values("tls").map(|value| match value {
            "0" => Ok(Some(false)),
            "1" => Ok(Some(true)),
            _ if protocol == NodeProtocol::VLess || shadowrocket_vmess => {
                Err("unsupported tls parameter")
            }
            _ => Ok(None),
        }),
        "conflicting tls parameters",
    )
    .map_err(|_| invalid_tls())?;
    let security_tls = match security {
        Some("none") => Some(false),
        Some("tls" | "reality") => Some(true),
        Some(_) if !shadowrocket_vmess => Some(true),
        _ => None,
    };
    let reality_fields = ["pbk", "sid", "spx", "pqv"]
        .iter()
        .any(|key| query.contains_key(key));
    let reality = security == Some("reality") || reality_fields;
    let https_initial_tls =
        protocol == NodeProtocol::Http && node.tls().is_some_and(|tls| tls.enabled);
    if explicit_tls.is_some_and(|enabled| security_tls.is_some_and(|claim| claim != enabled))
        || reality_fields && security.is_some_and(|value| value != "reality")
        || reality && explicit_tls == Some(false)
        || (https_initial_tls
            || matches!(
                protocol,
                NodeProtocol::Trojan | NodeProtocol::AnyTLS | NodeProtocol::Naive
            ))
            && (explicit_tls == Some(false) || security_tls == Some(false))
    {
        return Err(invalid_tls());
    }
    if reality && !matches!(protocol, NodeProtocol::VLess | NodeProtocol::Trojan) {
        return Err(query_error(
            source,
            &["reality_public_key"],
            "invalid-config-value",
            "REALITY share-link parameters are supported only for VLESS and Trojan",
        ));
    }

    if let Some(tls) = node.tls_mut() {
        tls.enabled = match protocol {
            NodeProtocol::Trojan | NodeProtocol::AnyTLS | NodeProtocol::Naive => true,
            NodeProtocol::VLess => match security {
                Some("none") => false,
                Some(_) => true,
                None => reality || explicit_tls.unwrap_or(!shadowrocket_vless),
            },
            NodeProtocol::VMess if shadowrocket_vmess => {
                explicit_tls.or(security_tls).unwrap_or(false)
            }
            NodeProtocol::VMess => security.is_some_and(|value| value != "none"),
            NodeProtocol::SS | NodeProtocol::Http | NodeProtocol::Masque => {
                security_tls.or(explicit_tls).unwrap_or(tls.enabled)
            }
            _ => tls.enabled,
        };
        tls.sni = optional_text(
            query
                .values("sni")
                .map(Some)
                .chain(query.values("peer").map(Some)),
        )
        .map_err(|_| {
            query_error(
                source,
                &["sni"],
                "invalid-config-value",
                "conflicting TLS server name aliases",
            )
        })?
        .map(str::to_string);
        let mut verification = None;
        for (ordinal, value) in query.verification_values_with_indices() {
            let parsed = verification_text(value).map_err(|_| {
                query_error(
                    source,
                    &["skip_cert_verify"],
                    "invalid-config-value",
                    "certificate verification aliases must be valid agreeing booleans",
                )
            })?;
            if let Some(previous) = verification {
                if previous != parsed {
                    return Err(query_error(
                        source,
                        &["skip_cert_verify"],
                        "invalid-config-value",
                        "certificate verification aliases must be valid agreeing booleans",
                    ));
                }
            } else {
                verification = Some(parsed);
            }
            if value.trim().eq_ignore_ascii_case("yes") || value.trim().eq_ignore_ascii_case("on") {
                let mut warning = crate::diagnostic::DetailedDiagnostic::warning(
                    "legacy-config-warning",
                    source.clone(),
                    crate::diagnostic::SettingPath::new("nodes").field("skip_cert_verify"),
                    crate::diagnostic::SafeValue::Redacted,
                    "yes/on now disables certificate verification; use true or false explicitly",
                );
                warning.entry_index = Some(ordinal + 1);
                emit(warning);
            }
        }
        if let Some(value) = verification {
            tls.skip_cert_verify = value;
        }
        tls.pin_sha256 = query
            .get("pinSHA256")
            .or_else(|| query.get("pin_sha256"))
            .cloned();
        super::ech::apply_ech(tls, query, source)?;
        if reality {
            tls.enabled = true;
            tls.reality_public_key = query.get("pbk").cloned();
            tls.reality_short_id = query.get("sid").cloned();
            tls.reality_spider_x = Some(
                query
                    .get("spx")
                    .filter(|value| !value.is_empty())
                    .cloned()
                    .unwrap_or_else(|| "/".to_string()),
            );
            tls.reality_mldsa65_verify = query.get("pqv").cloned();
        }
    }
    Ok(())
}
fn resolve_stream_transport<'a>(
    query: &'a Query,
    protocol: NodeProtocol,
    source: &SourceRef,
) -> Result<Option<&'a str>, DetailedConfigError> {
    let invalid = || {
        query_error(
            source,
            &["transport"],
            "invalid-config-value",
            "stream transport must be tcp, ws, grpc, or xhttp (splithttp); aliases must agree",
        )
    };
    let mut resolved = None;
    for (key, value) in &query.0 {
        let canonical = match key.as_str() {
            "type" | "network" => xhttp_stream_transport(value).map_err(|_| invalid())?,
            "obfs" if matches!(protocol, NodeProtocol::VLess | NodeProtocol::VMess) => {
                match value.as_str() {
                    "" | "none" => "tcp",
                    "websocket" => "ws",
                    "grpc" => "grpc",
                    _ => return Err(invalid()),
                }
            }
            _ => continue,
        };
        if resolved.is_some_and(|previous| previous != canonical) {
            return Err(invalid());
        }
        resolved = Some(canonical);
    }
    Ok(query
        .get("type")
        .or_else(|| query.get("network"))
        .map(String::as_str)
        .or(resolved))
}

pub(super) fn apply_transport(
    node: &mut Node,
    query: &Query,
    source: &SourceRef,
) -> Result<(), DetailedConfigError> {
    let protocol = node.protocol();
    let host_fallback = query.get("host").map(String::as_str);
    let host_sni_fallback =
        optional_text([host_fallback]).map_err(|_| super::invalid_link(source))?;
    let obfs_host = if matches!(protocol, NodeProtocol::VLess | NodeProtocol::VMess) {
        query.get("obfsParam").map(String::as_str)
    } else {
        None
    };
    let mut host_consumed = false;
    if let Some(transport) = node.transport_mut()
        && let Some(value) = resolve_stream_transport(query, protocol, source)?
    {
        transport.transport = value.to_string();
    }
    host_consumed |= super::xhttp::apply_xhttp_query(node, query, source)?;
    if let Some(transport) = node.transport_mut() {
        let transport_kind = xhttp_stream_transport(&transport.transport).map_err(|_| {
            query_error(
                source,
                &["transport"],
                "invalid-config-value",
                "stream transport must be tcp, ws, grpc, or xhttp (splithttp); aliases must agree",
            )
        })?;
        match transport_kind {
            "ws" => {
                if let Some(value) = host_fallback.or(obfs_host) {
                    transport.ws_host = Some(value.to_string());
                    host_consumed = true;
                }
                transport.ws_path = query.get("path").cloned();
                transport.extract_ws_ed_query().map_err(|msg| {
                    query_error(source, &["ws_max_early_data"], "invalid-config-value", msg)
                })?;
                if let Some(ed) = query.get("ed") {
                    let ed: u32 = ed
                        .parse()
                        .ok()
                        .filter(|&n| n <= crate::node::StreamTransportOptions::MAX_EARLY_DATA)
                        .ok_or_else(|| {
                            query_error(
                                source,
                                &["ws_max_early_data"],
                                "invalid-config-value",
                                "WebSocket ed early data limit must be 0..=65535",
                            )
                        })?;
                    if ed > 0 {
                        transport.ws_max_early_data = ed;
                        if transport.ws_early_data_header.is_none() {
                            transport.ws_early_data_header =
                                Some("sec-websocket-protocol".to_string());
                        }
                    }
                }
                if let Some(header) = query.get("eh").filter(|v| !v.is_empty()) {
                    transport.ws_early_data_header = Some(header.clone());
                }
            }
            "httpupgrade" => {
                if let Some(value) = host_fallback.or(obfs_host) {
                    transport.ws_host = Some(value.to_string());
                    host_consumed = true;
                }
                transport.ws_path = query.get("path").cloned();
            }
            "grpc" => {
                transport.grpc_service = query
                    .get("serviceName")
                    .or_else(|| query.get("service_name"))
                    .or_else(|| {
                        (matches!(protocol, NodeProtocol::VLess | NodeProtocol::VMess)
                            && query.values("obfs").any(|value| value == "grpc"))
                        .then(|| query.get("path"))
                        .flatten()
                    })
                    .cloned();
            }
            _ => {}
        }
    }
    if !host_consumed
        && node.tls().is_some_and(|tls| tls.sni.is_none())
        && let Some(value) = host_sni_fallback
        && let Some(tls) = node.tls_mut()
    {
        tls.sni = Some(value.to_string());
    }
    Ok(())
}

pub(super) fn apply_protocol(
    node: &mut Node,
    query: &Query,
    embedded_hop_ports: Option<String>,
    shadowrocket: bool,
    source: &crate::diagnostic::SourceRef,
    emit: &mut impl FnMut(crate::diagnostic::DetailedDiagnostic),
) -> Result<(), DetailedConfigError> {
    let legacy = |error| DetailedConfigError::from_config_error(error, source.clone());
    if node.protocol() != NodeProtocol::SS
        && ["plugin", "plugin-opts", "plugin_opts"]
            .iter()
            .any(|key| query.contains_key(key))
    {
        return Err(super::invalid_link(source));
    }
    match &mut node.outbound {
        OutboundConfig::Shadowsocks(config) => {
            if let Some(value) = query.get("plugin") {
                if let Some((name, options)) = value.split_once(';') {
                    config.plugin = Some(name.to_string());
                    if !options.is_empty() {
                        config.plugin_opts = Some(options.to_string());
                    }
                } else {
                    config.plugin = Some(value.clone());
                }
            }
            if let Some(value) = query
                .get("plugin-opts")
                .or_else(|| query.get("plugin_opts"))
            {
                config.plugin_opts = Some(value.clone());
            }
            if let Some(enabled) = udp_permission(query).map_err(|_| {
                query_error(
                    source,
                    &["network"],
                    "invalid-config-value",
                    "Shadowsocks udp must be 1/true or 0/false; repeated values must agree",
                )
            })? {
                config.network = (!enabled).then(|| "tcp".to_string());
            }
        }
        OutboundConfig::Vmess(config) if shadowrocket => {
            match query.get("packetEncoding").map(String::as_str) {
                None | Some("none") => {
                    config.udp_over_tcp = false;
                    config.packet_encoding = None;
                }
                Some("uot-v2") => {
                    config.udp_over_tcp = true;
                    config.packet_encoding = None;
                }
                Some(other) => {
                    let encoding = crate::options::vocab::vmess_packet_encoding([other])
                        .map_err(|_| {
                            legacy(ConfigError::Parse(
                                "unsupported VMess packetEncoding".into(),
                            ))
                        })?
                        .ok_or_else(|| {
                            legacy(ConfigError::Parse(
                                "unsupported VMess packetEncoding".into(),
                            ))
                        })?;
                    config.udp_over_tcp = false;
                    config.packet_encoding = Some(encoding.to_owned());
                }
            }
            if let Some(enabled) =
                udp_permission(query).map_err(|reason| legacy(ConfigError::Parse(reason.into())))?
            {
                config.network = (!enabled).then(|| "tcp".into());
            }
            config.encryption = vmess_cipher(
                query.values("encryption").chain(query.values("scy")).chain(
                    query
                        .values("security")
                        .filter(|value| !matches!(*value, "none" | "tls")),
                ),
            )
            .map_err(|reason| legacy(ConfigError::Parse(reason.into())))?
            .map(str::to_owned)
            .or_else(|| config.encryption.take());
        }
        OutboundConfig::Vless(config) => apply_vless(config, query, source)?,
        OutboundConfig::Hysteria2(config) => {
            apply_hysteria2(config, query, embedded_hop_ports).map_err(legacy)?;
            for (ordinal, (key, value)) in query.0.iter().enumerate() {
                if key == "mhop" && parse_mhop_range(value).is_none() {
                    let mut warning = crate::diagnostic::DetailedDiagnostic::warning(
                        "legacy-config-warning",
                        source.clone(),
                        crate::diagnostic::SettingPath::new("nodes").field("hy2_hop_interval"),
                        crate::diagnostic::SafeValue::Redacted,
                        "ignored mhop value; share links require unsigned integer seconds or min-max range",
                    );
                    warning.entry_index = Some(ordinal + 1);
                    emit(warning);
                }
            }
            apply_quic(&mut config.quic, query);
        }
        OutboundConfig::Tuic(config) => {
            config.udp_relay_mode = crate::options::vocab::tuic_udp_relay_mode(
                query
                    .values("udp-relay-mode")
                    .chain(query.values("udp_relay_mode")),
            )
            .map_err(|reason| legacy(ConfigError::Parse(reason.into())))?
            .map(str::to_owned);
            config.zero_rtt = query
                .get("reduce-rtt")
                .or_else(|| query.get("reduce_rtt"))
                .or_else(|| query.get("zero-rtt"))
                .or_else(|| query.get("zero_rtt"))
                .or_else(|| query.get("zero-rtt-handshake"))
                .or_else(|| query.get("zero_rtt_handshake"))
                .is_some_and(|value| value == "1" || value.eq_ignore_ascii_case("true"));
            config.heartbeat_interval = query
                .get("heartbeat")
                .or_else(|| query.get("heartbeat-interval"))
                .or_else(|| query.get("heartbeat_interval"))
                .and_then(|value| parse_duration_secs(value))
                .filter(|secs| *secs > 0);
            config.init_stream_recv_window = query
                .get("initStreamReceiveWindow")
                .and_then(|value| value.parse().ok());
            config.init_conn_recv_window = query
                .get("initConnReceiveWindow")
                .and_then(|value| value.parse().ok());
            config.congestion = query
                .get("congestion_control")
                .map(|value| value.trim())
                .filter(|value| !value.is_empty())
                .map(str::to_string);
            config.alpn = query
                .get("alpn")
                .map(|value| value.trim())
                .filter(|value| !value.is_empty())
                .map(str::to_string);
            apply_quic(&mut config.quic, query);
        }
        OutboundConfig::AnyTls(config) => {
            config.idle_session_check_interval = query
                .get("idle_session_check_interval")
                .and_then(|value| parse_duration_secs(value));
            config.idle_session_timeout = query
                .get("idle_session_timeout")
                .and_then(|value| parse_duration_secs(value));
            config.min_idle_session = query
                .get("min_idle_session")
                .and_then(|value| value.parse::<u16>().ok())
                .map(usize::from);
            config.padding_scheme = query
                .get("padding-scheme")
                .or_else(|| query.get("padding_scheme"))
                .map(|value| value.trim())
                .filter(|value| !value.is_empty())
                .map(str::to_string);
            config.disable_reuse = query
                .get("disable-reuse")
                .or_else(|| query.get("disable_reuse"))
                .is_some_and(|value| value == "1" || value.eq_ignore_ascii_case("true"));
        }
        OutboundConfig::Http(config) => {
            config.resolve_hostname = query
                .get("resolve-hostname")
                .or_else(|| query.get("resolve_hostname"))
                .or_else(|| query.get("resolveHostname"))
                .is_some_and(|value| value == "1" || value.eq_ignore_ascii_case("true"));
            if let Some(raw_version) = query
                .get("http-version")
                .or_else(|| query.get("http_version"))
                .or_else(|| query.get("httpVersion"))
            {
                let version = crate::options::vocab::http_version(raw_version).map_err(|msg| {
                    query_error(source, &["http_version"], "invalid-config-value", msg)
                })?;
                config.http_version = version.map(str::to_owned);
            }
            if let Some(raw_alpn) = query.get("alpn") {
                config.tls.alpn = raw_alpn
                    .split(',')
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(str::to_owned)
                    .collect();
            }
        }
        OutboundConfig::Naive(config) => {
            if let Some(padding) = query.get("padding") {
                config.padding = Some(match padding.trim().to_ascii_lowercase().as_str() {
                    "1" | "true" | "yes" => true,
                    "0" | "false" | "no" => false,
                    _ => {
                        return Err(query_error(
                            source,
                            &["naive_padding"],
                            "invalid-config-value",
                            "NaiveProxy padding parameter must be boolean",
                        ));
                    }
                });
            }
            if let Some(raw_uot) = query
                .get("udp-over-tcp")
                .or_else(|| query.get("udp_over_tcp"))
                .or_else(|| query.get("uot"))
            {
                config.udp_over_tcp = match raw_uot.trim().to_ascii_lowercase().as_str() {
                    "1" | "true" | "yes" => true,
                    "0" | "false" | "no" => false,
                    _ => {
                        return Err(query_error(
                            source,
                            &["udp_over_tcp"],
                            "invalid-config-value",
                            "NaiveProxy udp_over_tcp parameter must be boolean",
                        ));
                    }
                };
            }
            if let Some(raw_conc) = query
                .get("insecure-concurrency")
                .or_else(|| query.get("insecure_concurrency"))
            {
                let parsed = raw_conc.trim().parse::<u8>().map_err(|_| {
                    query_error(
                        source,
                        &["naive_insecure_concurrency"],
                        "invalid-config-value",
                        "NaiveProxy insecure_concurrency must be 1..=255",
                    )
                })?;
                config.insecure_concurrency = Some(parsed);
            }
        }
        OutboundConfig::Masque(config) => {
            if let Some(raw_path) = query.get("path").or_else(|| query.get("masque_path")) {
                config.path = Some(raw_path.clone());
            }
            if let Some(raw_version) = query.get("version").or_else(|| query.get("masque_version"))
            {
                let version = raw_version.trim().parse::<u8>().map_err(|_| {
                    query_error(
                        source,
                        &["masque_version"],
                        "invalid-config-value",
                        "MASQUE version must be 1, 2, or 3",
                    )
                })?;
                config.version = Some(version);
            }
            if let Some(raw_fb) = query
                .get("disable_version_fallback")
                .or_else(|| query.get("disable-version-fallback"))
            {
                config.disable_version_fallback = match raw_fb.trim().to_ascii_lowercase().as_str()
                {
                    "1" | "true" | "yes" => true,
                    "0" | "false" | "no" => false,
                    _ => {
                        return Err(query_error(
                            source,
                            &["masque_disable_version_fallback"],
                            "invalid-config-value",
                            "MASQUE disable_version_fallback must be boolean",
                        ));
                    }
                };
            }
            if let Some(raw_mtu) = query.get("mtu").or_else(|| query.get("masque_mtu")) {
                let mtu = raw_mtu.trim().parse::<u16>().map_err(|_| {
                    query_error(
                        source,
                        &["masque_mtu"],
                        "invalid-config-value",
                        "MASQUE mtu must be an integer between 1280 and 9000",
                    )
                })?;
                config.mtu = Some(mtu);
            }
            if let Some(raw_cc) = query
                .get("congestion")
                .or_else(|| query.get("congestion_control"))
                .or_else(|| query.get("masque_congestion"))
            {
                config.congestion = Some(raw_cc.clone());
            }
            if let Some(raw_warp) = query.get("warp").or_else(|| query.get("masque_warp")) {
                config.warp = matches!(
                    raw_warp.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes"
                );
            }
            if let Some(raw_pk) = query
                .get("private_key")
                .or_else(|| query.get("masque_private_key"))
            {
                config.private_key = Some(raw_pk.clone());
            }
            if let Some(raw_peer) = query
                .get("peer_public_key")
                .or_else(|| query.get("masque_peer_public_key"))
            {
                config.peer_public_key = Some(raw_peer.clone());
            }
            for addr in query
                .values("local_address")
                .chain(query.values("masque_local_address"))
                .chain(query.values("ip"))
                .chain(query.values("ipv6"))
                .flat_map(|v| v.split(','))
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                config.local_address.push(addr.to_owned());
            }
            if let Some(raw_alpn) = query.get("alpn") {
                config.tls.alpn = raw_alpn
                    .split(',')
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(str::to_owned)
                    .collect();
            }
            if let Some(raw_network) = query.get("network").filter(|v| !v.trim().is_empty()) {
                config.network = Some(raw_network.trim().to_owned());
            }
            config.normalize().map_err(|(field, message)| {
                query_error(source, &[field], "invalid-config-value", message)
            })?;
        }
        OutboundConfig::Snell(config) => {
            if let Some(psk) = query.get("psk").filter(|v| !v.is_empty()) {
                config.psk = Some(psk.clone());
            }
            if let Some(raw_version) = query.get("version") {
                let parsed = raw_version.trim().parse::<u8>().map_err(|_| {
                    query_error(
                        source,
                        &["snell_version"],
                        "invalid-config-value",
                        "Snell version must be an integer (1-6)",
                    )
                })?;
                config.version = Some(parsed);
            }
            if let Some(mode) = query.get("mode").filter(|v| !v.is_empty()) {
                config.mode = Some(mode.clone());
            }
            if let Some(obfs) = query.get("obfs").filter(|v| !v.is_empty()) {
                config.obfs = Some(obfs.clone());
            }
            if let Some(obfs_host) = query
                .get("obfs-host")
                .or_else(|| query.get("obfs_host"))
                .filter(|v| !v.is_empty())
            {
                config.obfs_host = Some(obfs_host.clone());
            }
            if let Some(userkey) = query.get("userkey").filter(|v| !v.is_empty()) {
                config.userkey = Some(userkey.clone());
            }
        }
        _ => {}
    }
    Ok(())
}

fn apply_hysteria2(
    config: &mut Hysteria2Config,
    query: &Query,
    embedded_hop_ports: Option<String>,
) -> Result<(), ConfigError> {
    let mut obfs = false;
    for value in query.values("obfs") {
        match value {
            "" => {}
            "salamander" => obfs = true,
            _ => {
                return Err(ConfigError::Parse(
                    "unsupported Hysteria2 obfuscation".into(),
                ));
            }
        }
    }
    let mut password = None;
    for value in query
        .values("obfs-password")
        .chain(query.values("obfs_password"))
    {
        if password.is_some_and(|previous| previous != value) {
            return Err(ConfigError::Parse(
                "conflicting Hysteria2 obfuscation passwords".into(),
            ));
        }
        password = Some(value);
    }
    if obfs {
        config.obfs = password
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
    }
    config.up_mbps = query.get("upmbps").and_then(|value| value.parse().ok());
    config.down_mbps = query.get("downmbps").and_then(|value| value.parse().ok());
    let mport = query.get("mport").filter(|value| !value.is_empty());
    if mport.is_some() && embedded_hop_ports.is_some() {
        return Err(ConfigError::Parse(
            "hysteria2 port hopping specified in both address and mport".into(),
        ));
    }
    config.port_hopping = mport.cloned().or(embedded_hop_ports);
    let (hop_min, hop_max) = query
        .get("mhop")
        .and_then(|value| parse_mhop_range(value))
        .map_or((None, None), |(min, max)| (Some(min), max));
    config.hop_interval = hop_min;
    config.hop_interval_max = query
        .get("mhop_max")
        .or_else(|| query.get("hop_interval_max"))
        .and_then(|value| value.parse().ok())
        .or(hop_max);
    config.init_stream_recv_window = query
        .get("initStreamReceiveWindow")
        .and_then(|value| value.parse().ok());
    config.init_conn_recv_window = query
        .get("initConnReceiveWindow")
        .and_then(|value| value.parse().ok());
    Ok(())
}

fn parse_mhop_range(value: &str) -> Option<(u64, Option<u64>)> {
    if let Some((min, max)) = value.split_once('-') {
        let min = min.trim().parse::<u64>().ok()?;
        let max = max.trim().parse::<u64>().ok()?;
        (max >= min).then_some((min, Some(max)))
    } else {
        value.trim().parse::<u64>().ok().map(|v| (v, None))
    }
}

fn apply_quic(quic: &mut QuicOptions, query: &Query) {
    if let Some(mtu) = query
        .get("mtu")
        .and_then(|value| value.parse::<u16>().ok())
        .filter(|mtu| (1200..=65527).contains(mtu))
    {
        quic.mtu = Some(mtu);
    }
    quic.disable_mtu_discovery = query
        .get("disablePathMTUDiscovery")
        .or_else(|| query.get("disable_mtu_discovery"))
        .or_else(|| query.get("disable-mtu-discovery"))
        .is_some_and(|value| value == "1" || value.eq_ignore_ascii_case("true"));
}

fn udp_permission(query: &Query) -> Result<Option<bool>, &'static str> {
    coalesce_equal(
        query.values("udp").map(|value| {
            if value == "1" || value.eq_ignore_ascii_case("true") {
                Ok(Some(true))
            } else if value == "0" || value.eq_ignore_ascii_case("false") {
                Ok(Some(false))
            } else {
                Err("udp must be 1/true or 0/false")
            }
        }),
        "conflicting udp parameters",
    )
}

fn apply_vless(
    config: &mut VlessConfig,
    query: &Query,
    source: &SourceRef,
) -> Result<(), DetailedConfigError> {
    let invalid = |fields: &[&'static str], message| {
        query_error(source, fields, "invalid-config-value", message)
    };
    if let Some(parameter) = [
        "smux",
        "multiplex",
        "udp-over-tcp",
        "udp_over_tcp",
        "packet-encoding",
        "packet_encoding",
        "packet-addr",
        "packet_addr",
        "xudp",
        "only-tcp",
        "only_tcp",
        "brutal",
        "brutal-opts",
        "brutal_opts",
        "max-connections",
        "max_connections",
        "min-streams",
        "min_streams",
        "max-streams",
        "max_streams",
    ]
    .into_iter()
    .find(|parameter| query.contains_key(parameter))
    {
        let (field, message) = match parameter {
            "udp-over-tcp" | "udp_over_tcp" | "packet-encoding" | "packet_encoding"
            | "packet-addr" | "packet_addr" | "xudp" => (
                "packet_encoding",
                "unsupported VLESS UDP encoding alias; use packetEncoding=auto, none, xudp, or uot-v2",
            ),
            "only-tcp" | "only_tcp" => (
                "network",
                "unsupported VLESS network alias; use udp=0 to disable UDP",
            ),
            _ => (
                "multiplex",
                "unsupported VLESS multiplex parameter; use mux=off, h2mux, or xray and its supported controls",
            ),
        };
        return Err(query_error(
            source,
            &[field],
            "unsupported-vless-parameter",
            message,
        ));
    }
    const CONTROLS: [(&str, &[&str]); 6] = [
        ("packetEncoding", &["packet_encoding"]),
        ("mux", &["multiplex"]),
        ("padding", &["multiplex", "padding"]),
        ("concurrency", &["multiplex", "tcp"]),
        ("xudpConcurrency", &["multiplex", "udp"]),
        ("xudpProxyUDP443", &["multiplex", "udp443"]),
    ];
    for (parameter, fields) in CONTROLS {
        if query.values(parameter).nth(1).is_some() {
            return Err(query_error(
                source,
                fields,
                "duplicate-vless-parameter",
                "VLESS share-link controls must occur only once",
            ));
        }
    }

    if let Some(encoding) = query.get("packetEncoding") {
        config.udp_encoding = match encoding.as_str() {
            "auto" => VlessUdpEncoding::Auto,
            "none" => VlessUdpEncoding::Native,
            "xudp" => VlessUdpEncoding::Xudp,
            "uot-v2" => VlessUdpEncoding::UotV2,
            "packetaddr" => VlessUdpEncoding::PacketAddr,
            _ => {
                return Err(invalid(
                    &["packet_encoding"],
                    "VLESS packetEncoding must be auto, none, xudp, uot-v2, or packetaddr",
                ));
            }
        };
    }

    let mux = query.get("mux").map(String::as_str).unwrap_or("off");
    let xray_control = CONTROLS[3..]
        .iter()
        .find(|(parameter, _)| query.contains_key(parameter));
    config.multiplex = match mux {
        "off" => {
            if let Some((_, fields)) = query
                .contains_key("padding")
                .then_some(&CONTROLS[2])
                .or(xray_control)
            {
                return Err(invalid(
                    fields,
                    "VLESS multiplex tuning requires an enabled mux; padding uses h2mux and concurrency/UDP policy use xray",
                ));
            }
            VlessMultiplex::Off
        }
        "h2mux" => {
            if let Some((_, fields)) = xray_control {
                return Err(invalid(
                    fields,
                    "VLESS concurrency and UDP policy controls require mux=xray",
                ));
            }
            let padding = match query.get("padding").map(String::as_str) {
                None | Some("false") => false,
                Some("true") => true,
                Some(_) => {
                    return Err(invalid(
                        &["multiplex", "padding"],
                        "VLESS padding must be true or false",
                    ));
                }
            };
            VlessMultiplex::H2 { padding }
        }
        "xray" => {
            if query.contains_key("padding") {
                return Err(invalid(
                    &["multiplex", "padding"],
                    "VLESS padding requires mux=h2mux",
                ));
            }
            let concurrency = query
                .get("concurrency")
                .map(|value| value.parse::<i16>())
                .transpose()
                .map_err(|_| {
                    invalid(
                        &["multiplex", "tcp"],
                        "VLESS concurrency must be an integer from -32768 to 32767",
                    )
                })?
                .unwrap_or(0);
            let xudp_concurrency = query
                .get("xudpConcurrency")
                .map(|value| value.parse::<i16>())
                .transpose()
                .map_err(|_| {
                    invalid(
                        &["multiplex", "udp"],
                        "VLESS xudpConcurrency must be an integer from -32768 to 32767",
                    )
                })?
                .unwrap_or(0);
            let udp443 = match query.get("xudpProxyUDP443").map(String::as_str) {
                None => Udp443Policy::default(),
                Some("reject") => Udp443Policy::Reject,
                Some("skip") => Udp443Policy::Skip,
                Some("allow") => Udp443Policy::Allow,
                Some(_) => {
                    return Err(invalid(
                        &["multiplex", "udp443"],
                        "VLESS xudpProxyUDP443 must be reject, skip, or allow",
                    ));
                }
            };
            VlessMultiplex::xray(concurrency, xudp_concurrency, udp443)
        }
        _ => {
            return Err(invalid(
                &["multiplex"],
                "VLESS mux must be off, h2mux, or xray",
            ));
        }
    };

    if let Some(enabled) = udp_permission(query).map_err(|_| {
        invalid(
            &["network"],
            "VLESS udp must be 1/true or 0/false; repeated values must agree",
        )
    })? {
        config.network = (!enabled).then(|| "tcp".to_string());
    }
    let flow_error = |category| {
        let mut error = invalid(
            &["flow"],
            "VLESS flow must be absent, xtls-rprx-vision, or xtls-rprx-vision-udp443; aliases must agree",
        );
        error.category = category;
        error
    };
    let flow = optional_text(query.values("flow").map(Some))
        .map_err(|_| flow_error(ErrorCategory::Parse))?;
    config.flow = optional_flow(flow)
        .map_err(|_| flow_error(ErrorCategory::Validation))?
        .map(str::to_string);
    // Shadowrocket's exporter maps 1 to retired XTLS Direct and 2 to Vision.
    if let Some(xtls) = query.get("xtls") {
        let flow = match xtls.as_str() {
            "0" => None,
            "2" => Some("xtls-rprx-vision"),
            _ => {
                return Err(invalid(
                    &["flow"],
                    "VLESS xtls must be 0 (disabled) or 2 (Vision)",
                ));
            }
        };
        if config.flow.is_some() && config.flow.as_deref() != flow
            || flow.is_some() && !config.tls.enabled
        {
            return Err(flow_error(ErrorCategory::Parse));
        }
        config.flow = flow.map(str::to_string);
    }
    config.encryption = query
        .get("encryption")
        .filter(|value| !value.trim().is_empty())
        .cloned();
    Ok(())
}
