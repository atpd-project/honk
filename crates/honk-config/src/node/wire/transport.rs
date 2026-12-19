use std::borrow::Cow;
use std::collections::BTreeMap;

use serde::de::DeserializeSeed;
use serde::{Deserialize, Deserializer, Serialize};

use crate::diagnostic::{SettingPath, SourceRef};
use crate::node::validation::semantic_error;
use crate::node::{StreamTransportOptions, XhttpDownload, XhttpOptions};
use crate::types::NodeProtocol;

struct StrictHeadersSeed;

impl<'de> DeserializeSeed<'de> for StrictHeadersSeed {
    type Value = BTreeMap<String, serde_json::Value>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = BTreeMap<String, serde_json::Value>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a transport header map")
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                mut map: M,
            ) -> Result<Self::Value, M::Error> {
                let mut out = BTreeMap::new();
                let mut seen = std::collections::HashSet::new();
                while let Some(key) = map.next_key::<String>()? {
                    if !seen.insert(key.clone()) {
                        return Err(serde::de::Error::custom("duplicate transport header"));
                    }
                    let val = map.next_value::<serde_json::Value>()?;
                    out.insert(key, val);
                }
                Ok(out)
            }
        }
        deserializer.deserialize_map(Visitor)
    }
}

fn deser_strict_headers<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, serde_json::Value>, D::Error> {
    StrictHeadersSeed.deserialize(deserializer)
}

struct StrictJsonValueSeed;

impl<'de> DeserializeSeed<'de> for StrictJsonValueSeed {
    type Value = serde_json::Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = serde_json::Value;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON value without duplicate object keys")
            }
            fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(serde_json::Value::Bool(v))
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(serde_json::Value::Number(v.into()))
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(serde_json::Value::Number(v.into()))
            }
            fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
                serde_json::Number::from_f64(v)
                    .map(serde_json::Value::Number)
                    .ok_or_else(|| serde::de::Error::custom("invalid float"))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(serde_json::Value::String(v.to_owned()))
            }
            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(serde_json::Value::String(v))
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(serde_json::Value::Null)
            }
            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(serde_json::Value::Null)
            }
            fn visit_some<D2: Deserializer<'de>>(
                self,
                deserializer: D2,
            ) -> Result<Self::Value, D2::Error> {
                StrictJsonValueSeed.deserialize(deserializer)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(v) = seq.next_element_seed(StrictJsonValueSeed)? {
                    out.push(v);
                }
                Ok(serde_json::Value::Array(out))
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                mut map: M,
            ) -> Result<Self::Value, M::Error> {
                let mut out = serde_json::Map::new();
                while let Some(k) = map.next_key::<String>()? {
                    let v = map.next_value_seed(StrictJsonValueSeed)?;
                    if out.insert(k, v).is_some() {
                        return Err(serde::de::Error::custom("duplicate object key"));
                    }
                }
                Ok(serde_json::Value::Object(out))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

fn deser_strict_json_value_opt<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<serde_json::Value>, D::Error> {
    StrictJsonValueSeed.deserialize(deserializer).map(Some)
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TcpTransportWire {}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct WsTransportWire {
    path: Option<String>,
    #[serde(deserialize_with = "deser_strict_json_value_opt")]
    host: Option<serde_json::Value>,
    #[serde(deserialize_with = "deser_strict_headers")]
    headers: BTreeMap<String, serde_json::Value>,
    max_early_data: Option<u32>,
    early_data_header_name: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct HttpTransportWire {
    path: Option<String>,
    #[serde(deserialize_with = "deser_strict_json_value_opt")]
    host: Option<serde_json::Value>,
    method: Option<String>,
    #[serde(deserialize_with = "deser_strict_headers")]
    headers: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct GrpcTransportWire {
    service_name: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct XhttpTransportWire {
    path: Option<String>,
    #[serde(deserialize_with = "deser_strict_json_value_opt")]
    host: Option<serde_json::Value>,
    mode: Option<String>,
    #[serde(deserialize_with = "deser_strict_headers")]
    headers: BTreeMap<String, serde_json::Value>,
    x_padding_obfs_mode: Option<bool>,
    #[serde(alias = "no-grpc-header")]
    no_grpc_header: Option<bool>,
    #[serde(
        alias = "sc-max-each-post-bytes",
        deserialize_with = "deser_strict_json_value_opt"
    )]
    sc_max_each_post_bytes: Option<serde_json::Value>,
    #[serde(
        alias = "sc-min-posts-interval-ms",
        deserialize_with = "deser_strict_json_value_opt"
    )]
    sc_min_posts_interval_ms: Option<serde_json::Value>,
    #[serde(
        alias = "x-padding-bytes",
        deserialize_with = "deser_strict_json_value_opt"
    )]
    x_padding_bytes: Option<serde_json::Value>,
    #[serde(deserialize_with = "deser_strict_json_value_opt")]
    xmux: Option<serde_json::Value>,
    download: Option<Box<XhttpDownload>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub(super) enum TransportWire {
    Tcp(TcpTransportWire),
    Ws(WsTransportWire),
    Http(HttpTransportWire),
    HttpUpgrade(WsTransportWire),
    Grpc(GrpcTransportWire),
    Quic(TcpTransportWire),
    #[serde(alias = "splithttp")]
    Xhttp(XhttpTransportWire),
}

#[derive(Serialize)]
pub(super) struct WsTransportWireSer<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    host: Option<&'a str>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    headers: &'a BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_early_data: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    early_data_header_name: Option<&'a str>,
}

#[derive(Serialize)]
pub(super) struct GrpcTransportWireSer<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    service_name: Option<&'a str>,
}

#[derive(Serialize)]
pub(super) struct HttpTransportWireSer<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    host: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    method: Option<&'a str>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    headers: &'a BTreeMap<String, String>,
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub(super) enum TransportWireSer<'a> {
    Tcp,
    Ws(WsTransportWireSer<'a>),
    Http(HttpTransportWireSer<'a>),
    HttpUpgrade(WsTransportWireSer<'a>),
    Grpc(GrpcTransportWireSer<'a>),
    Quic,
    Xhttp(Cow<'a, XhttpOptions>),
}

impl<'a> TransportWireSer<'a> {
    pub(super) fn from_options(t: &'a StreamTransportOptions) -> Option<Self> {
        let active = t.transport != "tcp"
            || t.ws_path.is_some()
            || t.ws_host.is_some()
            || !t.ws_headers.is_empty()
            || t.ws_max_early_data > 0
            || t.ws_early_data_header.is_some()
            || t.grpc_service.is_some()
            || t.http_method.is_some()
            || t.xhttp.is_some();
        if !active {
            return None;
        }
        let ws_ser = || WsTransportWireSer {
            path: t.ws_path.as_deref(),
            host: t.ws_host.as_deref(),
            headers: &t.ws_headers,
            max_early_data: (t.ws_max_early_data > 0).then_some(t.ws_max_early_data),
            early_data_header_name: t.ws_early_data_header.as_deref(),
        };
        Some(match t.transport.as_str() {
            "ws" => Self::Ws(ws_ser()),
            "http" => Self::Http(HttpTransportWireSer {
                path: t.ws_path.as_deref(),
                host: t.ws_host.as_deref(),
                method: t.http_method.as_deref(),
                headers: &t.ws_headers,
            }),
            "httpupgrade" => Self::HttpUpgrade(ws_ser()),
            "grpc" => Self::Grpc(GrpcTransportWireSer {
                service_name: t.grpc_service.as_deref(),
            }),
            "quic" => Self::Quic,
            "xhttp" | "splithttp" => Self::Xhttp(match &t.xhttp {
                Some(xhttp) => Cow::Borrowed(xhttp),
                None => Cow::Owned(XhttpOptions::default()),
            }),
            _ => Self::Tcp,
        })
    }
}

impl TransportWire {
    pub(super) fn into_options(
        self,
        protocol: NodeProtocol,
        source: &SourceRef,
        setting: &SettingPath,
    ) -> Result<StreamTransportOptions, crate::error::DetailedConfigError> {
        match self {
            Self::Tcp(_) => Ok(StreamTransportOptions::default()),
            Self::Ws(ws) => ws.into_options("ws", source, setting),
            Self::Http(http) => {
                let mut opts = WsTransportWire {
                    path: http.path,
                    host: http.host,
                    headers: http.headers,
                    max_early_data: None,
                    early_data_header_name: None,
                }
                .into_options("http", source, setting)?;
                opts.http_method = http.method;
                Ok(opts)
            }
            Self::HttpUpgrade(ws) => ws.into_options("httpupgrade", source, setting),
            Self::Grpc(grpc) => Ok(StreamTransportOptions {
                transport: "grpc".to_owned(),
                grpc_service: grpc.service_name,
                ..StreamTransportOptions::default()
            }),
            Self::Quic(_) => Ok(StreamTransportOptions {
                transport: "quic".to_owned(),
                ..StreamTransportOptions::default()
            }),
            Self::Xhttp(xhttp) => {
                if !matches!(
                    protocol,
                    NodeProtocol::Trojan | NodeProtocol::VMess | NodeProtocol::VLess
                ) {
                    return Err(semantic_error(
                        source,
                        setting.clone().field("transport"),
                        "XHTTP options require a stream protocol",
                    ));
                }
                xhttp.into_options(source, setting)
            }
        }
    }
}

pub(crate) fn deser_transport_wire_opt<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<StreamTransportOptions>, D::Error> {
    let Some(wire) = Option::<TransportWire>::deserialize(deserializer)? else {
        return Ok(None);
    };
    let sources = crate::diagnostic::DiagnosticSources::new(None);
    let source = sources.root();
    let setting = SettingPath::new("transport");
    let mut opts = wire
        .into_options(NodeProtocol::VLess, &source, &setting)
        .map_err(serde::de::Error::custom)?;
    opts.normalize()
        .map_err(|(_, msg)| serde::de::Error::custom(msg))?;
    Ok(Some(opts))
}

pub(crate) fn ser_transport_wire_opt<S: serde::Serializer>(
    transport: &Option<StreamTransportOptions>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let Some(t) = transport else {
        return serializer.serialize_none();
    };
    match TransportWireSer::from_options(t) {
        Some(wire) => serializer.serialize_some(&wire),
        None => serializer.serialize_none(),
    }
}

impl WsTransportWire {
    fn into_options(
        self,
        kind: &'static str,
        source: &SourceRef,
        setting: &SettingPath,
    ) -> Result<StreamTransportOptions, crate::error::DetailedConfigError> {
        let mut out = StreamTransportOptions {
            transport: kind.to_owned(),
            ws_path: self.path,
            ws_max_early_data: self.max_early_data.unwrap_or(0),
            ws_early_data_header: self.early_data_header_name,
            ws_host: match self.host {
                Some(serde_json::Value::String(s)) => Some(s),
                Some(serde_json::Value::Array(arr)) => {
                    arr.first().and_then(|v| v.as_str()).map(str::to_owned)
                }
                _ => None,
            },
            ..StreamTransportOptions::default()
        };
        for (k, v) in self.headers {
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
                        setting.clone().field("transport").field("headers"),
                        "header value must be a string",
                    ));
                }
            };
            if k.eq_ignore_ascii_case("host") && out.ws_host.is_none() {
                out.ws_host = Some(s);
            } else {
                out.ws_headers.insert(k, s);
            }
        }
        Ok(out)
    }
}

impl XhttpTransportWire {
    fn into_options(
        self,
        source: &SourceRef,
        setting: &SettingPath,
    ) -> Result<StreamTransportOptions, crate::error::DetailedConfigError> {
        let mut map = serde_json::Map::new();
        if let Some(v) = self.path {
            map.insert("path".into(), v.into());
        }
        if let Some(v) = self.host {
            map.insert("host".into(), v);
        }
        if let Some(v) = self.mode {
            map.insert("mode".into(), v.into());
        }
        if !self.headers.is_empty() {
            map.insert(
                "headers".into(),
                serde_json::Value::Object(self.headers.into_iter().collect()),
            );
        }
        if let Some(v) = self.x_padding_obfs_mode {
            map.insert("x_padding_obfs_mode".into(), v.into());
        }
        if let Some(v) = self.no_grpc_header {
            map.insert("no_grpc_header".into(), v.into());
        }
        if let Some(v) = self.sc_max_each_post_bytes {
            map.insert("sc_max_each_post_bytes".into(), v);
        }
        if let Some(v) = self.sc_min_posts_interval_ms {
            map.insert("sc_min_posts_interval_ms".into(), v);
        }
        if let Some(v) = self.x_padding_bytes {
            map.insert("x_padding_bytes".into(), v);
        }
        if let Some(v) = self.xmux {
            map.insert("xmux".into(), v);
        }
        if let Some(v) = self.download {
            let dl = serde_json::to_value(v).map_err(|_| {
                semantic_error(
                    source,
                    setting.clone().field("transport"),
                    "invalid XHTTP download options",
                )
            })?;
            map.insert("download".into(), dl);
        }
        let xhttp = XhttpOptions::deserialize(serde_json::Value::Object(map)).map_err(|_| {
            semantic_error(
                source,
                setting.clone().field("transport"),
                "invalid XHTTP transport options",
            )
        })?;
        Ok(StreamTransportOptions {
            transport: "xhttp".to_owned(),
            xhttp: Some(xhttp),
            ..StreamTransportOptions::default()
        })
    }
}
