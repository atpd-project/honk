//! SIP008 and sing-box JSON node imports built directly from `serde_json`.

use std::collections::BTreeMap;

use honk_config::node::{Node, OutboundConfig, ShadowsocksConfig, ShadowsocksPlugin};
use serde_json::{Map, Value};

use super::IndexedOutcome;
#[cfg(test)]
use super::IndexedOutcomeKind;
use super::clash::finalize_imported_node;

mod sing_box;

enum NormalizedEntry {
    Node(Box<Node>),
    Profile(&'static str),
    Unsupported(&'static str),
}

type NodeResult = Result<NormalizedEntry, (Option<&'static str>, &'static str)>;

#[cfg(test)]
pub(super) fn parse_json_subscription(
    value: Value,
    subscription_id: Option<uuid::Uuid>,
) -> anyhow::Result<Vec<Node>> {
    let mut nodes = Vec::new();
    emit_json_subscription(value, subscription_id, |outcome| {
        if let IndexedOutcomeKind::Node(node) = outcome.kind {
            nodes.push(node);
        }
    })?;
    if nodes.is_empty() {
        anyhow::bail!("no supported nodes found in JSON subscription");
    }
    Ok(nodes)
}

pub(super) fn emit_json_subscription(
    value: Value,
    subscription_id: Option<uuid::Uuid>,
    mut emit: impl FnMut(IndexedOutcome),
) -> anyhow::Result<()> {
    match value {
        Value::Array(servers) => parse_entries(
            servers,
            subscription_id,
            normalize_sip008,
            "servers",
            &mut emit,
        ),
        Value::Object(mut root) => {
            let outbounds = root.remove("outbounds");
            let endpoints = root.remove("endpoints");
            let servers = root.remove("servers");
            match (outbounds, endpoints, servers) {
                (Some(_), _, Some(_)) | (_, Some(_), Some(_)) => {
                    anyhow::bail!("ambiguous JSON subscription wrapper")
                }
                (None, None, Some(Value::Array(servers))) => {
                    if let Some(version) = root.remove("version")
                        && !matches!(version.as_u64(), Some(1 | 2))
                    {
                        anyhow::bail!("unsupported SIP008 version");
                    }
                    parse_entries(
                        servers,
                        subscription_id,
                        normalize_sip008,
                        "servers",
                        &mut emit,
                    )
                }
                (None, None, Some(_)) => anyhow::bail!("SIP008 'servers' must be an array"),
                (None, None, None) => anyhow::bail!("unsupported JSON subscription wrapper"),
                (outbounds, endpoints, None) => {
                    if let Some(outbounds) = outbounds {
                        let Value::Array(outbounds) = outbounds else {
                            anyhow::bail!("sing-box 'outbounds' must be an array");
                        };
                        parse_entries(
                            outbounds,
                            subscription_id,
                            sing_box::normalize_with,
                            "outbounds",
                            &mut emit,
                        )?;
                    }
                    if let Some(endpoints) = endpoints {
                        let Value::Array(endpoints) = endpoints else {
                            anyhow::bail!("sing-box 'endpoints' must be an array");
                        };
                        parse_entries(
                            endpoints,
                            subscription_id,
                            sing_box::normalize_with,
                            "endpoints",
                            &mut emit,
                        )?;
                    }
                    Ok(())
                }
            }
        }
        _ => anyhow::bail!("JSON subscription root must be an object or array"),
    }
}

fn parse_entries(
    entries: Vec<Value>,
    subscription_id: Option<uuid::Uuid>,
    normalize: fn(Value, Option<uuid::Uuid>) -> NodeResult,
    path: &'static str,
    emit: &mut impl FnMut(IndexedOutcome),
) -> anyhow::Result<()> {
    for (index, entry) in entries.into_iter().enumerate() {
        let ordinal = index + 1;
        let outcome = match normalize(entry, subscription_id) {
            Ok(NormalizedEntry::Node(node)) => IndexedOutcome::parsed(ordinal, path, Ok(*node)),
            Ok(NormalizedEntry::Profile(reason)) => IndexedOutcome::profile(ordinal, path, reason),
            Ok(NormalizedEntry::Unsupported(reason)) => {
                IndexedOutcome::unsupported(ordinal, path, reason)
            }
            Err(error) => IndexedOutcome::malformed_error(ordinal, path, error),
        };
        emit(outcome);
    }
    Ok(())
}

fn normalize_sip008(value: Value, subscription_id: Option<uuid::Uuid>) -> NodeResult {
    let entry_error = |message| (None, message);
    let Value::Object(mut source) = value else {
        return Err(entry_error("SIP008 server must be an object"));
    };
    let server = take_nonempty_string(&mut source, "server")
        .map_err(entry_error)?
        .ok_or_else(|| entry_error("proxy server is missing"))?;
    let port = match source.remove("server_port") {
        Some(port) => port
            .as_u64()
            .and_then(|v| u16::try_from(v).ok())
            .filter(|&v| v > 0)
            .ok_or_else(|| entry_error("SIP008 server port must be an integer"))?,
        None => return Err(entry_error("SIP008 server port must be an integer")),
    };
    let name = take_nonempty_string(&mut source, "remarks")
        .map_err(entry_error)?
        .unwrap_or_else(|| format!("ss-{server}:{port}"));
    let encryption = take_nonempty_string(&mut source, "method").map_err(entry_error)?;
    let password = take_optional_credential(&mut source, "password").map_err(entry_error)?;
    let plugin = take_nonempty_string(&mut source, "plugin").map_err(entry_error)?;
    let plugin_opts = take_nonempty_string(&mut source, "plugin_opts").map_err(entry_error)?;

    let mut ss = ShadowsocksConfig {
        encryption,
        password,
        plugin,
        plugin_opts,
        ..Default::default()
    };
    validate_ss_plugin(&ss).map_err(entry_error)?;
    if ss.plugin.is_none() {
        ss.plugin_opts = None;
    }

    let node = Node {
        name,
        address: format!("{server}:{port}"),
        host: server,
        port,
        outbound: OutboundConfig::Shadowsocks(ss),
        subscription_id,
        ..Default::default()
    };
    finalize_imported_node(node).map(|node| NormalizedEntry::Node(Box::new(node)))
}

pub(super) fn validate_ss_plugin(config: &ShadowsocksConfig) -> Result<(), &'static str> {
    match config.resolve_plugin()? {
        ShadowsocksPlugin::None
        | ShadowsocksPlugin::SimpleObfs(_)
        | ShadowsocksPlugin::ShadowTls(_)
        | ShadowsocksPlugin::V2Ray(_) => Ok(()),
        ShadowsocksPlugin::Unsupported => Err("proxy plugins are unsupported"),
    }
}

fn take_optional_string(
    map: &mut Map<String, Value>,
    key: &str,
) -> Result<Option<String>, &'static str> {
    match map.remove(key) {
        Some(Value::String(value)) => Ok(Some(value)),
        Some(Value::Null) | None => Ok(None),
        Some(_) => Err("JSON string setting has an invalid type"),
    }
}

fn take_nonempty_string(
    map: &mut Map<String, Value>,
    key: &str,
) -> Result<Option<String>, &'static str> {
    Ok(take_optional_string(map, key)?.filter(|value| !value.trim().is_empty()))
}

fn take_optional_credential(
    map: &mut Map<String, Value>,
    key: &str,
) -> Result<Option<String>, &'static str> {
    match map.remove(key) {
        Some(Value::String(value)) => Ok(Some(value)),
        Some(Value::Number(value)) if value.as_f64().is_some_and(f64::is_finite) => {
            Ok(Some(value.to_string()))
        }
        Some(Value::Null) | None => Ok(None),
        Some(_) => Err("JSON credential setting has an invalid type"),
    }
}

fn parse_json_headers(
    value: Option<Value>,
    out: &mut BTreeMap<String, String>,
) -> Result<(), &'static str> {
    let Some(value) = value else {
        return Ok(());
    };
    if value.is_null() {
        return Ok(());
    }
    let Value::Object(headers) = value else {
        return Err("HTTP headers must be an object");
    };
    for (name, val) in headers {
        match val {
            Value::Null => {}
            Value::String(s) => {
                out.insert(name, s);
            }
            Value::Number(n) if n.as_f64().is_some_and(f64::is_finite) => {
                out.insert(name, n.to_string());
            }
            _ => return Err("HTTP header values must be scalars"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;

#[cfg(all(unix, test))]
mod ech_tests;
