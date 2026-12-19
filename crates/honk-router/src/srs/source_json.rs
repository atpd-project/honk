//! JSON source / inline rule-set parser for `sing-box` rule-sets.

use std::net::IpAddr;

use anyhow::{Context, Result, bail};
use ipnet::IpNet;

use super::codec::{compile_regexes, parse_port_ranges};
use super::{
    MAX_LOGICAL_DEPTH, SrsDefaultRule, SrsHeadlessRule, SrsIpSet, SrsLogicalMode, SrsLogicalRule,
    SuccinctDomainMatcher,
};

fn json_string_list(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Vec<String>> {
    let Some(val) = obj.get(key) else {
        return Ok(Vec::new());
    };
    match val {
        serde_json::Value::String(s) => Ok(vec![s.clone()]),
        serde_json::Value::Array(arr) => arr
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| anyhow::anyhow!("'{key}' entries must be strings"))
            })
            .collect(),
        _ => bail!("'{key}' must be a string or array of strings"),
    }
}

fn json_u16_list(obj: &serde_json::Map<String, serde_json::Value>, key: &str) -> Result<Vec<u16>> {
    let Some(val) = obj.get(key) else {
        return Ok(Vec::new());
    };
    match val {
        serde_json::Value::Number(n) => {
            let v = n
                .as_u64()
                .and_then(|x| u16::try_from(x).ok())
                .ok_or_else(|| anyhow::anyhow!("invalid u16 in '{key}'"))?;
            Ok(vec![v])
        }
        serde_json::Value::Array(arr) => arr
            .iter()
            .map(|v| {
                v.as_u64()
                    .and_then(|x| u16::try_from(x).ok())
                    .ok_or_else(|| anyhow::anyhow!("invalid u16 entry in '{key}'"))
            })
            .collect(),
        _ => bail!("'{key}' must be an integer or array of integers"),
    }
}

fn parse_cidr_list(raw: &[String]) -> Result<Option<SrsIpSet>> {
    if raw.is_empty() {
        return Ok(None);
    }
    let mut nets = Vec::with_capacity(raw.len());
    for entry in raw {
        let net: IpNet = if entry.contains('/') {
            entry
                .parse()
                .with_context(|| format!("invalid CIDR '{entry}'"))?
        } else {
            let ip: IpAddr = entry
                .parse()
                .with_context(|| format!("invalid IP '{entry}'"))?;
            IpNet::from(ip)
        };
        nets.push(net);
    }
    Ok(Some(SrsIpSet::from_cidrs(&nets)))
}

pub(super) fn parse_json_headless_rule(
    val: &serde_json::Value,
    depth: usize,
) -> Result<SrsHeadlessRule> {
    if depth > MAX_LOGICAL_DEPTH {
        bail!("logical rule nested deeper than {MAX_LOGICAL_DEPTH}");
    }
    let obj = val
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("headless rule must be a JSON object"))?;
    let invert = obj
        .get("invert")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    if obj.get("type").and_then(serde_json::Value::as_str) == Some("logical") {
        let mode = match obj.get("mode").and_then(serde_json::Value::as_str) {
            Some("and") | None => SrsLogicalMode::And,
            Some("or") => SrsLogicalMode::Or,
            Some(other) => bail!("unknown logical rule mode '{other}'"),
        };
        let child_vals = obj
            .get("rules")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| anyhow::anyhow!("logical rule missing 'rules' array"))?;
        let mut rules = Vec::with_capacity(child_vals.len());
        for (idx, child) in child_vals.iter().enumerate() {
            rules.push(
                parse_json_headless_rule(child, depth + 1)
                    .with_context(|| format!("parse logical child[{idx}]"))?,
            );
        }
        return Ok(SrsHeadlessRule::Logical(SrsLogicalRule {
            mode,
            rules,
            invert,
        }));
    }

    let domains = json_string_list(obj, "domain")?;
    let domain_suffix = json_string_list(obj, "domain_suffix")?;
    let domain = if !domains.is_empty() || !domain_suffix.is_empty() {
        Some(SuccinctDomainMatcher::new(&domains, &domain_suffix, false))
    } else {
        None
    };
    let domain_keyword = json_string_list(obj, "domain_keyword")?
        .into_iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let domain_regex_raw = json_string_list(obj, "domain_regex")?;
    let domain_regex = compile_regexes(&domain_regex_raw)?;
    let source_ip_set = parse_cidr_list(&json_string_list(obj, "source_ip_cidr")?)?;
    let ip_set = parse_cidr_list(&json_string_list(obj, "ip_cidr")?)?;
    let source_port_range_raw = json_string_list(obj, "source_port_range")?;
    let source_port_range = parse_port_ranges(&source_port_range_raw)?;
    let port_range_raw = json_string_list(obj, "port_range")?;
    let port_range = parse_port_ranges(&port_range_raw)?;
    let process_path_regex_raw = json_string_list(obj, "process_path_regex")?;
    let process_path_regex = compile_regexes(&process_path_regex_raw)?;
    let package_name_regex_raw = json_string_list(obj, "package_name_regex")?;
    let package_name_regex = compile_regexes(&package_name_regex_raw)?;

    Ok(SrsHeadlessRule::Default(Box::new(SrsDefaultRule {
        query_type: json_u16_list(obj, "query_type")?,
        network: json_string_list(obj, "network")?,
        domain,
        domain_keyword,
        domain_regex_raw,
        domain_regex,
        source_ip_set,
        ip_set,
        source_port: json_u16_list(obj, "source_port")?,
        source_port_range_raw,
        source_port_range,
        port: json_u16_list(obj, "port")?,
        port_range_raw,
        port_range,
        process_name: json_string_list(obj, "process_name")?,
        process_path: json_string_list(obj, "process_path")?,
        process_path_regex_raw,
        process_path_regex,
        package_name: json_string_list(obj, "package_name")?,
        package_name_regex_raw,
        package_name_regex,
        wifi_ssid: json_string_list(obj, "wifi_ssid")?,
        wifi_bssid: json_string_list(obj, "wifi_bssid")?,
        invert,
        ..Default::default()
    })))
}
