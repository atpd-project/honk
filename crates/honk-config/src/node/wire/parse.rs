use std::collections::BTreeMap;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer};

use crate::diagnostic::{SettingPath, SourceRef};
use crate::node::validation::semantic_error;
use crate::node::{MultiplexOptions, MultiplexProtocol, VlessMultiplex};
use crate::types::parse_duration_secs;

pub(super) fn deser_pem_string_or_vec<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Vec<String>, D::Error> {
    let val = Option::<serde_json::Value>::deserialize(d)?;
    match val {
        None | Some(serde_json::Value::Null) => Ok(Vec::new()),
        Some(serde_json::Value::String(s)) => {
            if s.trim().is_empty() {
                Ok(Vec::new())
            } else {
                Ok(vec![s])
            }
        }
        Some(serde_json::Value::Array(items)) => items
            .into_iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| serde::de::Error::custom("expected string in PEM array"))
            })
            .collect(),
        _ => Err(serde::de::Error::custom("expected string or array")),
    }
}

pub(super) fn deser_string_or_vec<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Vec<String>, D::Error> {
    let val = Option::<serde_json::Value>::deserialize(d)?;
    match val {
        None | Some(serde_json::Value::Null) => Ok(Vec::new()),
        Some(serde_json::Value::String(s)) => Ok(s
            .split(',')
            .map(|p| p.trim().to_owned())
            .filter(|p| !p.is_empty())
            .collect()),
        Some(serde_json::Value::Array(items)) => items
            .into_iter()
            .map(|v| match v {
                serde_json::Value::String(s) => Ok(s.trim().to_owned()),
                _ => Err(D::Error::custom("expected string array")),
            })
            .collect(),
        _ => Err(D::Error::custom("expected string or string array")),
    }
}

pub(super) fn deser_ech_config<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<String>, D::Error> {
    let val = Option::<serde_json::Value>::deserialize(d)?;
    match val {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) => Ok((!s.trim().is_empty()).then_some(s)),
        Some(serde_json::Value::Array(items)) => {
            let lines = items
                .iter()
                .map(|v| {
                    v.as_str()
                        .ok_or_else(|| D::Error::custom("expected string"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let joined = lines.join("\n");
            Ok((!joined.trim().is_empty()).then_some(joined))
        }
        _ => Err(D::Error::custom("expected string or string array")),
    }
}

pub(super) fn parse_stream_multiplex(
    raw: Option<serde_json::Value>,
    source: &SourceRef,
    setting: &SettingPath,
) -> Result<MultiplexOptions, crate::error::DetailedConfigError> {
    let Some(raw) = raw.filter(|v| !v.is_null()) else {
        return Ok(MultiplexOptions::default());
    };
    let mut mux: MultiplexOptions = serde_json::from_value(raw).map_err(|_| {
        semantic_error(
            source,
            setting.clone().field("multiplex"),
            "invalid multiplex options",
        )
    })?;
    mux.normalize();
    if mux.enabled {
        mux.validate()
            .map_err(|msg| semantic_error(source, setting.clone().field("multiplex"), msg))?;
    }
    Ok(mux)
}

pub(super) fn parse_vless_multiplex(
    raw: serde_json::Value,
    source: &SourceRef,
    setting: &SettingPath,
) -> Result<VlessMultiplex, crate::error::DetailedConfigError> {
    if let Ok(mux) = serde_json::from_value::<VlessMultiplex>(raw.clone()) {
        return Ok(mux);
    }
    let stream = parse_stream_multiplex(Some(raw), source, setting)?;
    if !stream.enabled {
        return Ok(VlessMultiplex::Off);
    }
    if stream.protocol != MultiplexProtocol::H2Mux {
        return Err(semantic_error(
            source,
            setting.clone().field("multiplex").field("protocol"),
            "VLESS multiplex only supports h2mux or xray",
        ));
    }
    Ok(VlessMultiplex::H2 {
        padding: stream.padding,
    })
}

pub(super) fn parse_uot(
    raw: Option<serde_json::Value>,
    source: &SourceRef,
    setting: &SettingPath,
) -> Result<bool, crate::error::DetailedConfigError> {
    let Some(raw) = raw else {
        return Ok(false);
    };
    match raw {
        serde_json::Value::Null | serde_json::Value::Bool(false) => Ok(false),
        serde_json::Value::Bool(true) => Ok(true),
        serde_json::Value::Object(obj) => {
            let enabled = obj
                .get("enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if !enabled {
                return Ok(false);
            }
            if let Some(version) = obj.get("version")
                && version.as_u64() != Some(2)
            {
                return Err(semantic_error(
                    source,
                    setting.clone().field("udp_over_tcp"),
                    "only UoT version 2 is supported",
                ));
            }
            Ok(true)
        }
        _ => Err(semantic_error(
            source,
            setting.clone().field("udp_over_tcp"),
            "udp_over_tcp must be boolean or an object",
        )),
    }
}

pub(super) fn parse_server_ports(
    raw: Option<serde_json::Value>,
    source: &SourceRef,
    setting: &SettingPath,
) -> Result<(Option<String>, Option<u16>), crate::error::DetailedConfigError> {
    let Some(raw) = raw.filter(|v| !v.is_null()) else {
        return Ok((None, None));
    };
    let values = match raw {
        serde_json::Value::String(s) => vec![s],
        serde_json::Value::Array(items) => items
            .into_iter()
            .map(|v| {
                v.as_str().map(str::to_owned).ok_or_else(|| {
                    semantic_error(
                        source,
                        setting.clone().field("server_ports"),
                        "Hysteria2 server_ports entries must be strings",
                    )
                })
            })
            .collect::<Result<Vec<_>, _>>()?,
        _ => {
            return Err(semantic_error(
                source,
                setting.clone().field("server_ports"),
                "Hysteria2 server_ports must be a string array",
            ));
        }
    };
    if values.is_empty() || (values.len() == 1 && values[0].trim().is_empty()) {
        return Ok((None, None));
    }
    let joined = values
        .into_iter()
        .map(|s| s.replace(':', "-"))
        .collect::<Vec<_>>()
        .join(",");
    let first = joined
        .split(',')
        .next()
        .and_then(|range| range.split('-').next())
        .and_then(|s| s.trim().parse::<u16>().ok())
        .filter(|&p| p > 0);
    Ok((Some(joined), first))
}

pub(super) fn parse_mbps(
    raw: Option<serde_json::Value>,
    source: &SourceRef,
    setting: &SettingPath,
    field: &'static str,
) -> Result<Option<u32>, crate::error::DetailedConfigError> {
    let Some(raw) = raw.filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    match raw {
        serde_json::Value::Number(n) => {
            let v = n
                .as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| {
                    semantic_error(source, setting.clone().field(field), "invalid mbps")
                })?;
            Ok((v > 0).then_some(v))
        }
        serde_json::Value::String(s) => {
            let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
            let v = digits.parse::<u32>().map_err(|_| {
                semantic_error(source, setting.clone().field(field), "invalid mbps")
            })?;
            Ok((v > 0).then_some(v))
        }
        _ => Err(semantic_error(
            source,
            setting.clone().field(field),
            "bandwidth must be an integer or string",
        )),
    }
}

pub(super) fn parse_duration_val(
    raw: Option<serde_json::Value>,
    source: &SourceRef,
    setting: &SettingPath,
    field: &'static str,
) -> Result<Option<u64>, crate::error::DetailedConfigError> {
    let Some(raw) = raw.filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    match raw {
        serde_json::Value::Number(n) => n.as_u64().map(Some).ok_or_else(|| {
            semantic_error(source, setting.clone().field(field), "invalid duration")
        }),
        serde_json::Value::String(s) => parse_duration_secs(&s).map(Some).ok_or_else(|| {
            semantic_error(source, setting.clone().field(field), "invalid duration")
        }),
        _ => Err(semantic_error(
            source,
            setting.clone().field(field),
            "duration must be integer or string",
        )),
    }
}

pub(super) fn parse_padding_scheme(
    raw: Option<serde_json::Value>,
    source: &SourceRef,
    setting: &SettingPath,
) -> Result<Option<String>, crate::error::DetailedConfigError> {
    let Some(raw) = raw.filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    match raw {
        serde_json::Value::String(s) => Ok((!s.trim().is_empty()).then_some(s)),
        serde_json::Value::Array(items) => {
            let lines = items
                .iter()
                .map(|v| {
                    v.as_str().ok_or_else(|| {
                        semantic_error(
                            source,
                            setting.clone().field("padding_scheme"),
                            "padding_scheme list must contain strings",
                        )
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            let joined = lines.join("\n");
            Ok((!joined.trim().is_empty()).then_some(joined))
        }
        _ => Err(semantic_error(
            source,
            setting.clone().field("padding_scheme"),
            "padding_scheme must be a string or string array",
        )),
    }
}

pub(super) fn parse_u8_val(
    raw: Option<serde_json::Value>,
    source: &SourceRef,
    setting: &SettingPath,
    field: &'static str,
) -> Result<Option<u8>, crate::error::DetailedConfigError> {
    let Some(raw) = raw.filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    match raw {
        serde_json::Value::Number(n) => n
            .as_u64()
            .and_then(|v| u8::try_from(v).ok())
            .map(Some)
            .ok_or_else(|| semantic_error(source, setting.clone().field(field), "invalid version")),
        serde_json::Value::String(s) => {
            s.trim().parse::<u8>().map(Some).map_err(|_| {
                semantic_error(source, setting.clone().field(field), "invalid version")
            })
        }
        _ => Err(semantic_error(
            source,
            setting.clone().field(field),
            "version must be an integer",
        )),
    }
}

pub(super) fn parse_headers(
    raw: Option<BTreeMap<String, serde_json::Value>>,
    out: &mut BTreeMap<String, String>,
    source: &SourceRef,
    setting: &SettingPath,
    field: &'static str,
) -> Result<(), crate::error::DetailedConfigError> {
    let Some(map) = raw else {
        return Ok(());
    };
    for (k, v) in map {
        let s = match v {
            serde_json::Value::String(s) => s,
            serde_json::Value::Array(arr) => arr
                .first()
                .and_then(|x| x.as_str())
                .map(str::to_owned)
                .unwrap_or_default(),
            serde_json::Value::Null => continue,
            _ => {
                return Err(semantic_error(
                    source,
                    setting.clone().field(field),
                    "header values must be strings",
                ));
            }
        };
        out.insert(k, s);
    }
    Ok(())
}

pub(super) fn parse_string_list(
    raw: Option<serde_json::Value>,
    source: &SourceRef,
    setting: &SettingPath,
    field: &'static str,
) -> Result<Vec<String>, crate::error::DetailedConfigError> {
    let Some(raw) = raw.filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    match raw {
        serde_json::Value::String(s) => Ok(s
            .split(',')
            .map(|p| p.trim().to_owned())
            .filter(|p| !p.is_empty())
            .collect()),
        serde_json::Value::Array(items) => items
            .into_iter()
            .map(|v| {
                v.as_str().map(|s| s.trim().to_owned()).ok_or_else(|| {
                    semantic_error(
                        source,
                        setting.clone().field(field),
                        "address entries must be strings",
                    )
                })
            })
            .collect(),
        _ => Err(semantic_error(
            source,
            setting.clone().field(field),
            "expected string or string array",
        )),
    }
}

pub(super) fn parse_wg_reserved(
    raw: serde_json::Value,
    source: &SourceRef,
    setting: &SettingPath,
) -> Result<[u8; 3], crate::error::DetailedConfigError> {
    use base64::Engine as _;
    match raw {
        serde_json::Value::Array(bytes) => {
            if bytes.len() != 3 {
                return Err(semantic_error(
                    source,
                    setting.clone().field("reserved"),
                    "WireGuard reserved must contain 3 integers",
                ));
            }
            let mut out = [0u8; 3];
            for (slot, item) in out.iter_mut().zip(bytes) {
                *slot = item
                    .as_u64()
                    .and_then(|v| u8::try_from(v).ok())
                    .ok_or_else(|| {
                        semantic_error(
                            source,
                            setting.clone().field("reserved"),
                            "WireGuard reserved bytes must be 0..=255",
                        )
                    })?;
            }
            Ok(out)
        }
        serde_json::Value::String(encoded) => {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(encoded.trim())
                .map_err(|_| {
                    semantic_error(
                        source,
                        setting.clone().field("reserved"),
                        "WireGuard reserved string must be base64",
                    )
                })?;
            decoded.try_into().map_err(|_| {
                semantic_error(
                    source,
                    setting.clone().field("reserved"),
                    "WireGuard reserved must decode to 3 bytes",
                )
            })
        }
        _ => Err(semantic_error(
            source,
            setting.clone().field("reserved"),
            "WireGuard reserved must be a 3-byte array or base64 string",
        )),
    }
}
