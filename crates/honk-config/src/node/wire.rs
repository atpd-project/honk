use std::borrow::Cow;
use std::collections::BTreeMap;

use serde::de::{DeserializeSeed, Error as _};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::validation::semantic_error;
use super::{
    AnyTlsConfig, ChainConfig, HttpConfig, Hysteria2Config, MasqueConfig, MultiplexOptions,
    MultiplexProtocol, NaiveConfig, Node, OutboundConfig, QuicOptions, ShadowTlsConfig,
    ShadowsocksConfig, SnellConfig, Socks5Config, SocksVersion, StreamTransportOptions, TlsOptions,
    TrojanConfig, TrojanShadowsocksConfig, TuicConfig, VlessConfig, VlessMultiplex,
    VlessUdpEncoding, VmessConfig, WireGuardConfig, XhttpDownload, XhttpOptions,
};
use crate::diagnostic::{
    DetailedDiagnostic, DiagnosticSources, SettingPath, SourceRef, report_detailed_diagnostics,
};
use crate::options::vocab::{coalesce_equal, optional_flow, packet_network};
use crate::types::{NodeProtocol, parse_duration_secs};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum RawVlessMode {
    #[default]
    Missing,
    Null,
    Legacy,
    Incompatible,
}

impl<'de> Deserialize<'de> for RawVlessMode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'value> serde::de::Visitor<'value> for Visitor {
            type Value = RawVlessMode;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a legacy VLESS mode string or null")
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                match value {
                    "legacy" => Ok(RawVlessMode::Legacy),
                    "auto" | "native" | "uot-v2" | "h2mux" | "h2mux-padded" | "xudp"
                    | "mux-cool" => Ok(RawVlessMode::Incompatible),
                    _ => Err(E::unknown_variant(
                        value,
                        &[
                            "legacy",
                            "auto",
                            "native",
                            "uot-v2",
                            "h2mux",
                            "h2mux-padded",
                            "xudp",
                            "mux-cool",
                        ],
                    )),
                }
            }

            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(RawVlessMode::Null)
            }

            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(RawVlessMode::Null)
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct WireEch {
    #[serde(default, skip_serializing_if = "is_false")]
    enabled: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deser_ech_config"
    )]
    config: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    config_path: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct WireReality {
    #[serde(default, skip_serializing_if = "is_false")]
    enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    short_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    spider_x: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mldsa65_verify: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_string_or_vec"
    )]
    cipher_suites: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct WireUtls {
    #[serde(default, skip_serializing_if = "is_false")]
    enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fingerprint: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct WireTls {
    #[serde(default)]
    enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    server_name: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    disable_sni: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    insecure: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    min_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_version: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_string_or_vec"
    )]
    cipher_suites: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_pem_string_or_vec"
    )]
    certificate: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    certificate_path: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_pem_string_or_vec"
    )]
    client_certificate: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    client_certificate_path: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_pem_string_or_vec"
    )]
    client_key: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    client_key_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    utls: Option<WireUtls>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_string_or_vec"
    )]
    alpn: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ech: Option<WireEch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reality: Option<WireReality>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pin_sha256: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_string_or_vec"
    )]
    key_exchange_groups: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    fragment: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fragment_fallback_delay: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    record_fragment: bool,
}

impl WireTls {
    fn from_options(tls: &TlsOptions, extra_alpn: Option<&str>) -> Option<Self> {
        let mut alpn = tls.alpn.clone();
        if alpn.is_empty()
            && let Some(raw) = extra_alpn
        {
            alpn = raw
                .split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect();
        }
        let ech = (tls.ech_enabled || tls.ech_config.is_some() || tls.ech_config_path.is_some())
            .then(|| WireEch {
                enabled: tls.ech_enabled,
                config: tls.ech_config.clone(),
                config_path: tls.ech_config_path.clone(),
            });
        let reality = tls.has_reality_fields().then(|| WireReality {
            enabled: tls.reality_public_key.is_some(),
            public_key: tls.reality_public_key.clone(),
            short_id: tls.reality_short_id.clone(),
            spider_x: tls.reality_spider_x.clone(),
            mldsa65_verify: tls.reality_mldsa65_verify.clone(),
            cipher_suites: tls.reality_cipher_suites.clone(),
        });
        let utls = tls.utls_fingerprint.as_ref().map(|fp| WireUtls {
            enabled: true,
            fingerprint: Some(fp.clone()),
        });
        let active = tls.enabled
            || tls.sni.is_some()
            || tls.disable_sni
            || tls.skip_cert_verify
            || tls.min_version.is_some()
            || tls.max_version.is_some()
            || !tls.cipher_suites.is_empty()
            || !tls.certificate.is_empty()
            || tls.certificate_path.is_some()
            || !tls.client_certificate.is_empty()
            || tls.client_certificate_path.is_some()
            || !tls.client_key.is_empty()
            || tls.client_key_path.is_some()
            || utls.is_some()
            || !alpn.is_empty()
            || ech.is_some()
            || reality.is_some()
            || tls.pin_sha256.is_some()
            || !tls.key_exchange_groups.is_empty()
            || tls.fragment
            || tls.fragment_fallback_delay.is_some()
            || tls.record_fragment;
        active.then(|| Self {
            enabled: tls.enabled,
            server_name: tls.sni.clone(),
            disable_sni: tls.disable_sni,
            insecure: tls.skip_cert_verify,
            min_version: tls.min_version.clone(),
            max_version: tls.max_version.clone(),
            cipher_suites: tls.cipher_suites.clone(),
            certificate: tls.certificate.clone(),
            certificate_path: tls.certificate_path.clone(),
            client_certificate: tls.client_certificate.clone(),
            client_certificate_path: tls.client_certificate_path.clone(),
            client_key: tls.client_key.clone(),
            client_key_path: tls.client_key_path.clone(),
            utls,
            alpn,
            ech,
            reality,
            pin_sha256: tls.pin_sha256.clone(),
            key_exchange_groups: tls.key_exchange_groups.clone(),
            fragment: tls.fragment,
            fragment_fallback_delay: tls.fragment_fallback_delay.clone(),
            record_fragment: tls.record_fragment,
        })
    }

    fn into_options(self) -> TlsOptions {
        let mut ech_enabled = false;
        let mut ech_config = None;
        let mut ech_config_path = None;
        if let Some(ech) = self.ech {
            ech_enabled = ech.enabled;
            ech_config = ech.config;
            ech_config_path = ech.config_path;
        }
        let mut reality_public_key = None;
        let mut reality_short_id = None;
        let mut reality_spider_x = None;
        let mut reality_mldsa65_verify = None;
        let mut reality_cipher_suites = Vec::new();
        if let Some(reality) = self.reality
            && (reality.enabled || reality.public_key.is_some())
        {
            reality_public_key = reality.public_key;
            reality_short_id = reality.short_id;
            reality_spider_x = reality.spider_x;
            reality_mldsa65_verify = reality.mldsa65_verify;
            reality_cipher_suites = reality.cipher_suites;
        }
        let utls_fingerprint = self.utls.and_then(|utls| {
            if utls.enabled {
                Some(
                    utls.fingerprint
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "chrome".to_owned()),
                )
            } else {
                None
            }
        });
        TlsOptions {
            enabled: self.enabled,
            sni: self.server_name.filter(|s| !s.trim().is_empty()),
            disable_sni: self.disable_sni,
            skip_cert_verify: self.insecure,
            min_version: self.min_version.filter(|s| !s.trim().is_empty()),
            max_version: self.max_version.filter(|s| !s.trim().is_empty()),
            cipher_suites: self.cipher_suites,
            certificate: self.certificate,
            certificate_path: self.certificate_path.filter(|s| !s.trim().is_empty()),
            client_certificate: self.client_certificate,
            client_certificate_path: self
                .client_certificate_path
                .filter(|s| !s.trim().is_empty()),
            client_key: self.client_key,
            client_key_path: self.client_key_path.filter(|s| !s.trim().is_empty()),
            utls_fingerprint,
            ech_enabled,
            ech_config,
            ech_config_path,
            reality_public_key,
            reality_short_id,
            reality_spider_x,
            reality_mldsa65_verify,
            reality_cipher_suites,
            pin_sha256: self.pin_sha256,
            alpn: self.alpn,
            key_exchange_groups: self.key_exchange_groups,
            fragment: self.fragment,
            fragment_fallback_delay: self
                .fragment_fallback_delay
                .filter(|s| !s.trim().is_empty()),
            record_fragment: self.record_fragment,
        }
    }
}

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
struct TcpTransportWire {}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct WsTransportWire {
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
struct HttpTransportWire {
    path: Option<String>,
    #[serde(deserialize_with = "deser_strict_json_value_opt")]
    host: Option<serde_json::Value>,
    method: Option<String>,
    #[serde(deserialize_with = "deser_strict_headers")]
    headers: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct GrpcTransportWire {
    service_name: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct XhttpTransportWire {
    path: Option<String>,
    #[serde(deserialize_with = "deser_strict_json_value_opt")]
    host: Option<serde_json::Value>,
    mode: Option<String>,
    #[serde(deserialize_with = "deser_strict_headers")]
    headers: BTreeMap<String, serde_json::Value>,
    #[serde(alias = "x-padding-obfs-mode")]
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
enum TransportWire {
    #[serde(alias = "")]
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
struct WsTransportWireSer<'a> {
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
struct GrpcTransportWireSer<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    service_name: Option<&'a str>,
}

#[derive(Serialize)]
struct HttpTransportWireSer<'a> {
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
enum TransportWireSer<'a> {
    Tcp,
    Ws(WsTransportWireSer<'a>),
    Http(HttpTransportWireSer<'a>),
    HttpUpgrade(WsTransportWireSer<'a>),
    Grpc(GrpcTransportWireSer<'a>),
    Quic,
    Xhttp(Cow<'a, XhttpOptions>),
}

impl<'a> TransportWireSer<'a> {
    fn from_options(t: &'a StreamTransportOptions) -> Option<Self> {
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
    fn into_options(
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct WireHy2Obfs {
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    min_packet_size: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_packet_size: Option<u16>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct WireSnellObfs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    uri: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct WireWgPeer {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    server_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pre_shared_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reserved: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    persistent_keepalive_interval: Option<u16>,
}

struct NodeMeta {
    id: uuid::Uuid,
    tag: String,
    server: Option<String>,
    server_port: Option<u16>,
    mark: Option<u32>,
    detour: Option<String>,
    bind_interface: Option<String>,
    inet4_bind_address: Option<String>,
    inet6_bind_address: Option<String>,
    routing_mark: Option<u32>,
    connect_timeout: Option<String>,
    tcp_fast_open: bool,
    tcp_multi_path: bool,
    udp_fragment: Option<bool>,
    tags: Vec<String>,
    subscription_id: Option<uuid::Uuid>,
    group_id: Option<uuid::Uuid>,
    created_at: chrono::DateTime<chrono::Utc>,
    updated_at: chrono::DateTime<chrono::Utc>,
}

macro_rules! outbound_de_struct {
    (
        struct $name:ident {
            $(
                $(#[$fmeta:meta])*
                $field:ident : $ty:ty
            ),* $(,)?
        }
    ) => {
        #[derive(Debug, Clone, Deserialize)]
        #[serde(deny_unknown_fields)]
        struct $name {
            #[serde(default)]
            id: uuid::Uuid,
            tag: String,
            #[serde(default)]
            server: Option<String>,
            #[serde(default)]
            server_port: Option<u16>,
            $(
                $(#[$fmeta])*
                $field: $ty,
            )*
            #[serde(default)]
            mark: Option<u32>,
            #[serde(default)]
            detour: Option<String>,
            #[serde(default)]
            bind_interface: Option<String>,
            #[serde(default)]
            inet4_bind_address: Option<String>,
            #[serde(default)]
            inet6_bind_address: Option<String>,
            #[serde(default)]
            routing_mark: Option<u32>,
            #[serde(default)]
            connect_timeout: Option<String>,
            #[serde(default)]
            tcp_fast_open: bool,
            #[serde(default)]
            tcp_multi_path: bool,
            #[serde(default)]
            udp_fragment: Option<bool>,
            #[serde(default)]
            tags: Vec<String>,
            #[serde(default)]
            subscription_id: Option<uuid::Uuid>,
            #[serde(default)]
            group_id: Option<uuid::Uuid>,
            #[serde(default = "chrono::Utc::now")]
            created_at: chrono::DateTime<chrono::Utc>,
            #[serde(default = "chrono::Utc::now")]
            updated_at: chrono::DateTime<chrono::Utc>,
        }

        impl $name {
            fn take_meta(&mut self) -> NodeMeta {
                NodeMeta {
                    id: self.id,
                    tag: std::mem::take(&mut self.tag),
                    server: self.server.take(),
                    server_port: self.server_port.take(),
                    mark: self.mark.take(),
                    detour: self.detour.take(),
                    bind_interface: self.bind_interface.take(),
                    inet4_bind_address: self.inet4_bind_address.take(),
                    inet6_bind_address: self.inet6_bind_address.take(),
                    routing_mark: self.routing_mark.take(),
                    connect_timeout: self.connect_timeout.take(),
                    tcp_fast_open: self.tcp_fast_open,
                    tcp_multi_path: self.tcp_multi_path,
                    udp_fragment: self.udp_fragment.take(),
                    tags: std::mem::take(&mut self.tags),
                    subscription_id: self.subscription_id.take(),
                    group_id: self.group_id.take(),
                    created_at: self.created_at,
                    updated_at: self.updated_at,
                }
            }
        }
    };
}

outbound_de_struct! {
    struct ShadowsocksOutboundDe {
        #[serde(default)]
        method: Option<String>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        plugin: Option<String>,
        #[serde(default)]
        plugin_opts: Option<String>,
        #[serde(default)]
        network: Option<String>,
        #[serde(default)]
        udp_over_tcp: Option<serde_json::Value>,
        #[serde(default)]
        multiplex: Option<serde_json::Value>,
        #[serde(default)]
        transport: Option<TransportWire>,
        #[serde(default)]
        tls: Option<WireTls>,
    }
}

outbound_de_struct! {
    struct SocksOutboundDe {
        #[serde(default)]
        version: Option<serde_json::Value>,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        udp_over_tcp: Option<serde_json::Value>,
    }
}

outbound_de_struct! {
    struct TrojanOutboundDe {
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        network: Option<String>,
        #[serde(default)]
        ss_opts: Option<TrojanShadowsocksConfig>,
        #[serde(default)]
        multiplex: Option<serde_json::Value>,
        #[serde(default)]
        transport: Option<TransportWire>,
        #[serde(default)]
        tls: Option<WireTls>,
    }
}

outbound_de_struct! {
    struct VmessOutboundDe {
        #[serde(default)]
        uuid: Option<String>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        security: Option<String>,
        #[serde(default)]
        global_padding: Option<bool>,
        #[serde(default)]
        authenticated_length: Option<bool>,
        #[serde(default)]
        network: Option<String>,
        #[serde(default)]
        udp_over_tcp: Option<serde_json::Value>,
        #[serde(default)]
        packet_encoding: Option<String>,
        #[serde(default)]
        multiplex: Option<serde_json::Value>,
        #[serde(default)]
        transport: Option<TransportWire>,
        #[serde(default)]
        tls: Option<WireTls>,
    }
}

outbound_de_struct! {
    struct VlessOutboundDe {
        #[serde(default)]
        uuid: Option<String>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        encryption: Option<String>,
        #[serde(default)]
        flow: Option<String>,
        #[serde(default)]
        vless_mode: RawVlessMode,
        #[serde(default)]
        network: Option<String>,
        #[serde(default)]
        udp_over_tcp: Option<serde_json::Value>,
        #[serde(default)]
        packet_encoding: Option<String>,
        #[serde(default)]
        multiplex: Option<serde_json::Value>,
        #[serde(default)]
        transport: Option<TransportWire>,
        #[serde(default)]
        tls: Option<WireTls>,
    }
}

outbound_de_struct! {
    struct Hysteria2OutboundDe {
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        obfs: Option<WireHy2Obfs>,
        #[serde(default)]
        up_mbps: Option<serde_json::Value>,
        #[serde(default)]
        down_mbps: Option<serde_json::Value>,
        #[serde(default)]
        bbr_profile: Option<String>,
        #[serde(default)]
        server_ports: Option<serde_json::Value>,
        #[serde(default)]
        hop_interval: Option<serde_json::Value>,
        #[serde(default)]
        hop_interval_max: Option<serde_json::Value>,
        #[serde(default, alias = "init_stream_receive_window")]
        initial_stream_receive_window: Option<u64>,
        #[serde(default, alias = "initial_conn_receive_window")]
        initial_connection_receive_window: Option<u64>,
        #[serde(default, alias = "mtu")]
        initial_packet_size: Option<u16>,
        #[serde(default, alias = "disable_path_mtu_discovery")]
        disable_mtu_discovery: Option<bool>,
        #[serde(default)]
        tls: Option<WireTls>,
    }
}

outbound_de_struct! {
    struct TuicOutboundDe {
        #[serde(default)]
        uuid: Option<String>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        congestion_control: Option<String>,
        #[serde(default)]
        udp_relay_mode: Option<String>,
        #[serde(default)]
        udp_over_stream: Option<bool>,
        #[serde(default)]
        zero_rtt_handshake: Option<bool>,
        #[serde(default)]
        heartbeat: Option<serde_json::Value>,
        #[serde(default, alias = "init_stream_receive_window")]
        initial_stream_receive_window: Option<u64>,
        #[serde(default, alias = "initial_conn_receive_window")]
        initial_connection_receive_window: Option<u64>,
        #[serde(default, alias = "mtu")]
        initial_packet_size: Option<u16>,
        #[serde(default, alias = "disable_path_mtu_discovery")]
        disable_mtu_discovery: Option<bool>,
        #[serde(default)]
        tls: Option<WireTls>,
    }
}

outbound_de_struct! {
    struct AnyTlsOutboundDe {
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        network: Option<String>,
        #[serde(default)]
        min_idle_session: Option<usize>,
        #[serde(default)]
        idle_session_check_interval: Option<serde_json::Value>,
        #[serde(default)]
        idle_session_timeout: Option<serde_json::Value>,
        #[serde(default)]
        padding_scheme: Option<serde_json::Value>,
        #[serde(default)]
        disable_reuse: Option<bool>,
        #[serde(default)]
        tls: Option<WireTls>,
    }
}

outbound_de_struct! {
    struct SnellOutboundDe {
        #[serde(default)]
        psk: Option<String>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        version: Option<serde_json::Value>,
        #[serde(default)]
        cipher: Option<String>,
        #[serde(default)]
        userkey: Option<String>,
        #[serde(default)]
        mode: Option<String>,
        #[serde(default)]
        network: Option<String>,
        #[serde(default)]
        reuse: Option<bool>,
        #[serde(default, alias = "obfs-opts")]
        obfs_opts: Option<WireSnellObfs>,
        #[serde(default)]
        quic_proxy: Option<bool>,
    }
}

outbound_de_struct! {
    struct HttpOutboundDe {
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        headers: Option<BTreeMap<String, serde_json::Value>>,
        #[serde(default)]
        version: Option<serde_json::Value>,
        #[serde(default)]
        http_version: Option<String>,
        #[serde(default)]
        disable_version_fallback: Option<bool>,
        #[serde(default)]
        h3_congestion_control: Option<String>,
        #[serde(default)]
        resolve_hostname: Option<bool>,
        #[serde(default)]
        tls: Option<WireTls>,
    }
}

outbound_de_struct! {
    struct NaiveOutboundDe {
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        extra_headers: Option<BTreeMap<String, serde_json::Value>>,
        #[serde(default)]
        headers: Option<BTreeMap<String, serde_json::Value>>,
        #[serde(default)]
        insecure_concurrency: Option<u8>,
        #[serde(default)]
        padding: Option<bool>,
        #[serde(default)]
        udp_over_tcp: Option<serde_json::Value>,
        #[serde(default)]
        quic: Option<bool>,
        #[serde(default)]
        quic_congestion_control: Option<String>,
        #[serde(default)]
        tls: Option<WireTls>,
    }
}

outbound_de_struct! {
    struct ShadowTlsOutboundDe {
        #[serde(default)]
        version: Option<serde_json::Value>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        strict_mode: Option<bool>,
        #[serde(default)]
        tls: Option<WireTls>,
    }
}

outbound_de_struct! {
    struct WireGuardOutboundDe {
        #[serde(default)]
        private_key: Option<String>,
        #[serde(default)]
        public_key: Option<String>,
        #[serde(default)]
        peer_public_key: Option<String>,
        #[serde(default)]
        pre_shared_key: Option<String>,
        #[serde(default, alias = "address")]
        local_address: Option<serde_json::Value>,
        #[serde(default, alias = "initial_packet_size")]
        mtu: Option<u16>,
        #[serde(default)]
        reserved: Option<serde_json::Value>,
        #[serde(default)]
        persistent_keepalive_interval: Option<u16>,
        #[serde(default)]
        peers: Option<Vec<WireWgPeer>>,
        #[serde(default)]
        network: Option<String>,
    }
}

outbound_de_struct! {
    struct MasqueOutboundDe {
        #[serde(default)]
        uri: Option<String>,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default, alias = "address")]
        local_address: Option<serde_json::Value>,
        #[serde(default)]
        path: Option<String>,
        #[serde(default)]
        headers: Option<BTreeMap<String, serde_json::Value>>,
        #[serde(default)]
        version: Option<serde_json::Value>,
        #[serde(default)]
        disable_version_fallback: Option<bool>,
        #[serde(default)]
        http2_connect_mode: Option<String>,
        #[serde(default)]
        capsule_include_context_id: Option<bool>,
        #[serde(default)]
        address_mode: Option<String>,
        #[serde(default)]
        advertise_routes: Option<Vec<String>>,
        #[serde(default, alias = "initial_packet_size")]
        mtu: Option<u16>,
        #[serde(default)]
        congestion_control: Option<String>,
        #[serde(default)]
        warp: Option<bool>,
        #[serde(default)]
        private_key: Option<String>,
        #[serde(default)]
        peer_public_key: Option<String>,
        #[serde(default)]
        public_key: Option<String>,
        #[serde(default)]
        network: Option<String>,
        #[serde(default)]
        tls: Option<WireTls>,
    }
}

outbound_de_struct! {
    struct ChainOutboundDe {
        #[serde(default)]
        hops: Vec<String>,
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum OutboundWireDe {
    #[serde(alias = "ss")]
    Shadowsocks(ShadowsocksOutboundDe),
    #[serde(alias = "socks5")]
    Socks(SocksOutboundDe),
    Socks4(SocksOutboundDe),
    Socks4a(SocksOutboundDe),
    Trojan(TrojanOutboundDe),
    Vmess(VmessOutboundDe),
    Vless(VlessOutboundDe),
    #[serde(alias = "hy2")]
    Hysteria2(Hysteria2OutboundDe),
    Tuic(TuicOutboundDe),
    AnyTls(AnyTlsOutboundDe),
    Snell(SnellOutboundDe),
    Http(HttpOutboundDe),
    Naive(NaiveOutboundDe),
    #[serde(alias = "shadow-tls")]
    ShadowTls(ShadowTlsOutboundDe),
    #[serde(alias = "wg")]
    WireGuard(WireGuardOutboundDe),
    #[serde(alias = "masque-client")]
    Masque(MasqueOutboundDe),
    Chain(ChainOutboundDe),
}

impl OutboundWireDe {
    fn into_node(
        self,
        source: &SourceRef,
        setting: &SettingPath,
    ) -> Result<Node, crate::error::DetailedConfigError> {
        let (meta, host, port, outbound) = match self {
            Self::Shadowsocks(mut c) => {
                let meta = c.take_meta();
                let (host, port) = extract_host_port(&meta);
                let network = normalize_network(c.network, source, setting)?;
                let transport = match c.transport {
                    Some(t) => t.into_options(NodeProtocol::SS, source, setting)?,
                    None => StreamTransportOptions::default(),
                };
                let multiplex = parse_stream_multiplex(c.multiplex, source, setting)?;
                let outbound = OutboundConfig::Shadowsocks(ShadowsocksConfig {
                    password: c.password,
                    encryption: c.method,
                    plugin: c.plugin,
                    plugin_opts: c.plugin_opts,
                    network,
                    udp_over_tcp: parse_uot(c.udp_over_tcp, source, setting)?,
                    multiplex,
                    transport,
                    tls: c.tls.map(WireTls::into_options).unwrap_or_default(),
                });
                (meta, host, port, outbound)
            }
            Self::Socks(c) => parse_socks(c, None, source, setting)?,
            Self::Socks4(c) => parse_socks(c, Some(SocksVersion::V4), source, setting)?,
            Self::Socks4a(c) => parse_socks(c, Some(SocksVersion::V4a), source, setting)?,
            Self::Trojan(mut c) => {
                let meta = c.take_meta();
                let (host, port) = extract_host_port(&meta);
                let network = normalize_network(c.network, source, setting)?;
                let transport = match c.transport {
                    Some(t) => t.into_options(NodeProtocol::Trojan, source, setting)?,
                    None => StreamTransportOptions::default(),
                };
                let multiplex = parse_stream_multiplex(c.multiplex, source, setting)?;
                let mut tls = c.tls.map(WireTls::into_options).unwrap_or_default();
                tls.enabled = true;
                let shadowsocks = c.ss_opts.map(|mut ss| {
                    ss.normalize();
                    ss
                });
                let outbound = OutboundConfig::Trojan(TrojanConfig {
                    password: c.password,
                    network,
                    shadowsocks,
                    multiplex,
                    transport,
                    tls,
                });
                (meta, host, port, outbound)
            }
            Self::Vmess(mut c) => {
                let meta = c.take_meta();
                let (host, port) = extract_host_port(&meta);
                let network = normalize_network(c.network, source, setting)?;
                let transport = match c.transport {
                    Some(t) => t.into_options(NodeProtocol::VMess, source, setting)?,
                    None => StreamTransportOptions::default(),
                };
                let multiplex = parse_stream_multiplex(c.multiplex, source, setting)?;
                let encryption = crate::options::vocab::vmess_cipher(c.security.as_deref())
                    .map_err(|msg| semantic_error(source, setting.clone().field("security"), msg))?
                    .map(str::to_owned);
                let packet_encoding = match c.packet_encoding {
                    None => None,
                    Some(raw) => crate::options::vocab::vmess_packet_encoding([raw.as_str()])
                        .map_err(|msg| {
                            semantic_error(source, setting.clone().field("packet_encoding"), msg)
                        })?
                        .map(str::to_owned),
                };
                let uuid = coalesce_equal(
                    [Ok(c.uuid), Ok(c.password)],
                    "credential aliases must agree",
                )
                .map_err(|msg| semantic_error(source, setting.clone().field("uuid"), msg))?;
                let outbound = OutboundConfig::Vmess(VmessConfig {
                    uuid,
                    encryption,
                    global_padding: c.global_padding.unwrap_or(false),
                    authenticated_length: c.authenticated_length.unwrap_or(false),
                    network,
                    udp_over_tcp: parse_uot(c.udp_over_tcp, source, setting)?,
                    packet_encoding,
                    multiplex,
                    transport,
                    tls: c.tls.map(WireTls::into_options).unwrap_or_default(),
                });
                (meta, host, port, outbound)
            }
            Self::Vless(mut c) => {
                if c.vless_mode != RawVlessMode::Missing {
                    return Err(crate::error::DetailedConfigError::new(
                        crate::error::ErrorCategory::Validation,
                        "removed-vless-mode",
                        source.clone(),
                        setting.clone().field("vless_mode"),
                        "VLESS vless_mode was removed; use packet_encoding and multiplex",
                    ));
                }
                let meta = c.take_meta();
                let (host, port) = extract_host_port(&meta);
                let network = normalize_network(c.network, source, setting)?;
                let transport = match c.transport {
                    Some(t) => t.into_options(NodeProtocol::VLess, source, setting)?,
                    None => StreamTransportOptions::default(),
                };
                let flow = optional_flow(c.flow.as_deref())
                    .map_err(|msg| semantic_error(source, setting.clone().field("flow"), msg))?
                    .map(str::to_owned);
                let uot = parse_uot(c.udp_over_tcp, source, setting)?;
                let multiplex = match c.multiplex.filter(|v| !v.is_null()) {
                    Some(raw) => parse_vless_multiplex(raw, source, setting)?,
                    None => VlessMultiplex::Off,
                };
                let udp_encoding = if uot {
                    VlessUdpEncoding::UotV2
                } else {
                    match c.packet_encoding.as_deref().map(str::trim) {
                        None => VlessUdpEncoding::Auto,
                        Some("" | "none" | "native") => VlessUdpEncoding::Native,
                        Some("xudp") => VlessUdpEncoding::Xudp,
                        Some("uot-v2") => VlessUdpEncoding::UotV2,
                        Some("packetaddr") => VlessUdpEncoding::PacketAddr,
                        Some(_) => {
                            return Err(semantic_error(
                                source,
                                setting.clone().field("packet_encoding"),
                                "unsupported VLESS packet_encoding",
                            ));
                        }
                    }
                };
                let uuid = coalesce_equal(
                    [Ok(c.uuid), Ok(c.password)],
                    "credential aliases must agree",
                )
                .map_err(|msg| semantic_error(source, setting.clone().field("uuid"), msg))?;
                let outbound = OutboundConfig::Vless(VlessConfig {
                    uuid,
                    encryption: c.encryption,
                    udp_encoding,
                    multiplex,
                    flow,
                    network,
                    transport,
                    tls: c.tls.map(WireTls::into_options).unwrap_or_default(),
                });
                (meta, host, port, outbound)
            }
            Self::Hysteria2(mut c) => {
                let meta = c.take_meta();
                let (host, mut port) = extract_host_port(&meta);
                let (port_hopping, hopping_first) =
                    parse_server_ports(c.server_ports, source, setting)?;
                if port.is_none() {
                    port = hopping_first;
                }
                let (obfs, obfs_type, obfs_gecko_min_packet_size, obfs_gecko_max_packet_size) =
                    match c.obfs {
                        None => (None, None, None, None),
                        Some(obfs) => match obfs.kind.as_deref().map(str::trim) {
                            None | Some("") => (None, None, None, None),
                            Some(kind)
                                if kind.eq_ignore_ascii_case("salamander")
                                    || kind.eq_ignore_ascii_case("gecko") =>
                            {
                                let is_gecko = kind.eq_ignore_ascii_case("gecko");
                                if !is_gecko
                                    && (obfs.min_packet_size.is_some()
                                        || obfs.max_packet_size.is_some())
                                {
                                    return Err(semantic_error(
                                        source,
                                        setting.clone().field("obfs"),
                                        "Hysteria2 salamander does not accept packet size bounds",
                                    ));
                                }
                                let pw = obfs
                                    .password
                                    .filter(|p| !p.trim().is_empty())
                                    .ok_or_else(|| {
                                        semantic_error(
                                            source,
                                            setting.clone().field("obfs").field("password"),
                                            "Hysteria2 obfs password is missing",
                                        )
                                    })?;
                                (
                                    Some(pw),
                                    is_gecko.then(|| "gecko".to_owned()),
                                    obfs.min_packet_size,
                                    obfs.max_packet_size,
                                )
                            }
                            Some(_) => {
                                return Err(semantic_error(
                                    source,
                                    setting.clone().field("obfs").field("type"),
                                    "unsupported Hysteria2 obfuscation algorithm",
                                ));
                            }
                        },
                    };
                let bbr_profile =
                    crate::options::vocab::hysteria2_bbr_profile(c.bbr_profile.as_deref())
                        .map_err(|msg| {
                            semantic_error(source, setting.clone().field("bbr_profile"), msg)
                        })?
                        .map(str::to_owned);
                let mut tls = c.tls.map(WireTls::into_options).unwrap_or_default();
                tls.alpn.clear();
                let outbound = OutboundConfig::Hysteria2(Hysteria2Config {
                    auth: c.password,
                    obfs,
                    obfs_type,
                    obfs_gecko_min_packet_size,
                    obfs_gecko_max_packet_size,
                    up_mbps: parse_mbps(c.up_mbps, source, setting, "up_mbps")?,
                    down_mbps: parse_mbps(c.down_mbps, source, setting, "down_mbps")?,
                    bbr_profile,
                    port_hopping,
                    hop_interval: parse_duration_val(
                        c.hop_interval,
                        source,
                        setting,
                        "hop_interval",
                    )?,
                    hop_interval_max: parse_duration_val(
                        c.hop_interval_max,
                        source,
                        setting,
                        "hop_interval_max",
                    )?,
                    init_stream_recv_window: c.initial_stream_receive_window,
                    init_conn_recv_window: c.initial_connection_receive_window,
                    quic: QuicOptions {
                        tls,
                        mtu: c.initial_packet_size,
                        disable_mtu_discovery: c.disable_mtu_discovery.unwrap_or(false),
                    },
                });
                (meta, host, port, outbound)
            }
            Self::Tuic(mut c) => {
                let meta = c.take_meta();
                let (host, port) = extract_host_port(&meta);
                let mut tls = c.tls.map(WireTls::into_options).unwrap_or_default();
                let alpn = if tls.alpn.is_empty() {
                    None
                } else {
                    Some(std::mem::take(&mut tls.alpn).join(","))
                };
                let udp_over_stream = c.udp_over_stream.unwrap_or(false);
                let udp_relay_mode = c
                    .udp_relay_mode
                    .filter(|m| !m.trim().is_empty() && m != "native");
                if udp_over_stream && udp_relay_mode.is_some() {
                    return Err(semantic_error(
                        source,
                        setting.clone().field("udp_over_stream"),
                        "tuic: udp_over_stream cannot combine with udp_relay_mode",
                    ));
                }
                let outbound = OutboundConfig::Tuic(TuicConfig {
                    uuid: c.uuid,
                    password: c.password,
                    congestion: c.congestion_control,
                    alpn,
                    udp_relay_mode,
                    udp_over_stream,
                    zero_rtt: c.zero_rtt_handshake.unwrap_or(false),
                    heartbeat_interval: parse_duration_val(
                        c.heartbeat,
                        source,
                        setting,
                        "heartbeat",
                    )?
                    .filter(|&v| v > 0),
                    init_stream_recv_window: c.initial_stream_receive_window,
                    init_conn_recv_window: c.initial_connection_receive_window,
                    quic: QuicOptions {
                        tls,
                        mtu: c.initial_packet_size,
                        disable_mtu_discovery: c.disable_mtu_discovery.unwrap_or(false),
                    },
                });
                (meta, host, port, outbound)
            }
            Self::AnyTls(mut c) => {
                let meta = c.take_meta();
                let (host, port) = extract_host_port(&meta);
                let network = normalize_network(c.network, source, setting)?;
                let mut tls = c.tls.map(WireTls::into_options).unwrap_or_default();
                tls.enabled = true;
                let padding_scheme = parse_padding_scheme(c.padding_scheme, source, setting)?;
                let outbound = OutboundConfig::AnyTls(AnyTlsConfig {
                    password: c.password,
                    network,
                    min_idle_session: c.min_idle_session,
                    idle_session_check_interval: parse_duration_val(
                        c.idle_session_check_interval,
                        source,
                        setting,
                        "idle_session_check_interval",
                    )?,
                    idle_session_timeout: parse_duration_val(
                        c.idle_session_timeout,
                        source,
                        setting,
                        "idle_session_timeout",
                    )?,
                    padding_scheme,
                    disable_reuse: c.disable_reuse.unwrap_or(false),
                    tls,
                });
                (meta, host, port, outbound)
            }
            Self::Snell(mut c) => {
                let meta = c.take_meta();
                let (host, port) = extract_host_port(&meta);
                let network = normalize_network(c.network, source, setting)?;
                let psk =
                    coalesce_equal([Ok(c.psk), Ok(c.password)], "credential aliases must agree")
                        .map_err(|msg| semantic_error(source, setting.clone().field("psk"), msg))?;
                let cipher = c
                    .cipher
                    .as_deref()
                    .map(|v| crate::options::vocab::snell_cipher([v]))
                    .transpose()
                    .map_err(|msg| semantic_error(source, setting.clone().field("cipher"), msg))?
                    .flatten()
                    .map(str::to_owned);
                let version = parse_u8_val(c.version, source, setting, "version")?;
                let (obfs, obfs_host, obfs_uri) = match c.obfs_opts {
                    Some(opts) => {
                        let mode = opts
                            .mode
                            .as_deref()
                            .map(|m| m.trim().to_ascii_lowercase())
                            .filter(|m| !matches!(m.as_str(), "" | "off" | "none"));
                        (
                            mode,
                            opts.host.filter(|h| !h.trim().is_empty()),
                            opts.uri.filter(|u| !u.trim().is_empty()),
                        )
                    }
                    None => (None, None, None),
                };
                let outbound = OutboundConfig::Snell(SnellConfig {
                    psk,
                    version,
                    cipher,
                    userkey: c.userkey,
                    mode: c.mode,
                    network,
                    reuse: c.reuse,
                    obfs,
                    obfs_host,
                    obfs_uri,
                    quic_proxy: c.quic_proxy.unwrap_or(false),
                });
                (meta, host, port, outbound)
            }
            Self::Http(mut c) => {
                let meta = c.take_meta();
                let (host, port) = extract_host_port(&meta);
                let mut headers = BTreeMap::new();
                parse_headers(c.headers, &mut headers, source, setting, "headers")?;
                let version = match c.version {
                    Some(serde_json::Value::Number(n)) => match n.as_u64() {
                        Some(0) => None,
                        Some(1) => Some("http/1.1".to_owned()),
                        Some(2) => Some("h2".to_owned()),
                        Some(3) => Some("h3".to_owned()),
                        _ => {
                            return Err(semantic_error(
                                source,
                                setting.clone().field("version"),
                                "unsupported HTTP proxy version",
                            ));
                        }
                    },
                    Some(serde_json::Value::String(s)) => Some(s),
                    Some(_) => {
                        return Err(semantic_error(
                            source,
                            setting.clone().field("version"),
                            "HTTP version must be an integer or string",
                        ));
                    }
                    None => c.http_version,
                };
                let mut config = HttpConfig {
                    username: c.username,
                    password: c.password,
                    tls: c.tls.map(WireTls::into_options).unwrap_or_default(),
                    headers,
                    http_version: version,
                    disable_version_fallback: c.disable_version_fallback.unwrap_or(false),
                    h3_congestion_control: c.h3_congestion_control,
                    resolve_hostname: c.resolve_hostname.unwrap_or(false),
                };
                config.normalize().map_err(|(field, message)| {
                    semantic_error(source, setting.clone().field(field), message)
                })?;
                (meta, host, port, OutboundConfig::Http(config))
            }
            Self::Naive(mut c) => {
                let meta = c.take_meta();
                let (host, port) = extract_host_port(&meta);
                let mut headers = BTreeMap::new();
                parse_headers(
                    c.extra_headers.or(c.headers),
                    &mut headers,
                    source,
                    setting,
                    "extra_headers",
                )?;
                let mut tls = c.tls.map(WireTls::into_options).unwrap_or_default();
                tls.enabled = true;
                let mut config = NaiveConfig {
                    username: c.username,
                    password: c.password,
                    tls,
                    headers,
                    insecure_concurrency: c.insecure_concurrency,
                    padding: c.padding,
                    udp_over_tcp: parse_uot(c.udp_over_tcp, source, setting)?,
                    quic: c.quic.unwrap_or(false),
                    quic_congestion_control: c.quic_congestion_control,
                };
                config.normalize().map_err(|(field, message)| {
                    semantic_error(source, setting.clone().field(field), message)
                })?;
                (meta, host, port, OutboundConfig::Naive(config))
            }
            Self::ShadowTls(mut c) => {
                let meta = c.take_meta();
                let (host, port) = extract_host_port(&meta);
                let mut tls = c.tls.map(WireTls::into_options).unwrap_or_default();
                tls.enabled = true;
                let version = parse_u8_val(c.version, source, setting, "version")?;
                let outbound = OutboundConfig::ShadowTls(ShadowTlsConfig {
                    version,
                    password: c.password,
                    tls,
                    strict_mode: c.strict_mode.unwrap_or(false),
                });
                (meta, host, port, outbound)
            }
            Self::WireGuard(mut c) => {
                let meta = c.take_meta();
                let (mut host, mut port) = extract_host_port(&meta);
                let network = normalize_network(c.network, source, setting)?;
                let local_address =
                    parse_string_list(c.local_address, source, setting, "local_address")?;
                let mut public_key = c.public_key.or(c.peer_public_key);
                let mut preshared_key = c.pre_shared_key;
                let mut reserved = c
                    .reserved
                    .map(|v| parse_wg_reserved(v, source, setting))
                    .transpose()?;
                let mut persistent_keepalive = c.persistent_keepalive_interval;
                if let Some(peers) = c.peers {
                    if peers.len() > 1 {
                        return Err(semantic_error(
                            source,
                            setting.clone().field("peers"),
                            "multiple WireGuard peers are unsupported",
                        ));
                    }
                    if let Some(peer) = peers.into_iter().next() {
                        if host.is_none() {
                            host = peer
                                .address
                                .or(peer.server)
                                .map(|s| s.trim().to_owned())
                                .filter(|s| !s.is_empty());
                        }
                        if port.is_none() {
                            port = peer.port.or(peer.server_port).filter(|&p| p > 0);
                        }
                        if public_key.is_none() {
                            public_key = peer.public_key;
                        }
                        if preshared_key.is_none() {
                            preshared_key = peer.pre_shared_key;
                        }
                        if reserved.is_none()
                            && let Some(r) = peer.reserved
                        {
                            reserved = Some(parse_wg_reserved(r, source, setting)?);
                        }
                        if persistent_keepalive.is_none() {
                            persistent_keepalive = peer.persistent_keepalive_interval;
                        }
                    }
                }
                let outbound = OutboundConfig::WireGuard(WireGuardConfig {
                    private_key: c.private_key,
                    public_key,
                    preshared_key,
                    local_address,
                    mtu: c.mtu,
                    reserved,
                    persistent_keepalive,
                    network,
                });
                (meta, host, port, outbound)
            }
            Self::Masque(mut c) => {
                let meta = c.take_meta();
                let (mut host, mut port) = extract_host_port(&meta);
                let network = normalize_network(c.network, source, setting)?;
                let explicit_tls = c.tls.is_some();
                let mut tls = c.tls.map(WireTls::into_options).unwrap_or_default();
                let mut path = c.path;
                if let Some(uri) = c.uri.filter(|u| !u.trim().is_empty()) {
                    let parsed = url::Url::parse(uri.trim()).map_err(|_| {
                        semantic_error(
                            source,
                            setting.clone().field("uri"),
                            "MASQUE uri is invalid",
                        )
                    })?;
                    if host.is_none() {
                        host = parsed
                            .host_str()
                            .map(str::to_owned)
                            .filter(|s| !s.is_empty());
                    }
                    if port.is_none() {
                        port = parsed.port_or_known_default();
                    }
                    if path.is_none() {
                        let uri_path = match parsed.query() {
                            Some(q) => format!("{}?{q}", parsed.path()),
                            None => parsed.path().to_owned(),
                        };
                        if !uri_path.is_empty() {
                            path = Some(uri_path);
                        }
                    }
                    if !explicit_tls {
                        tls.enabled = parsed.scheme() != "http";
                    }
                } else if !explicit_tls {
                    tls.enabled = true;
                }
                let local_address =
                    parse_string_list(c.local_address, source, setting, "local_address")?;
                let mut headers = BTreeMap::new();
                parse_headers(c.headers, &mut headers, source, setting, "headers")?;
                let version = parse_u8_val(c.version, source, setting, "version")?;
                let mut config = MasqueConfig {
                    username: c.username,
                    password: c.password,
                    local_address,
                    path,
                    headers,
                    version,
                    disable_version_fallback: c.disable_version_fallback.unwrap_or(false),
                    http2_connect_mode: c.http2_connect_mode,
                    capsule_include_context_id: c.capsule_include_context_id,
                    address_mode: c.address_mode,
                    advertise_routes: c.advertise_routes.unwrap_or_default(),
                    mtu: c.mtu,
                    congestion: c.congestion_control,
                    warp: c.warp.unwrap_or(false),
                    private_key: c.private_key,
                    peer_public_key: c.peer_public_key.or(c.public_key),
                    network,
                    tls,
                };
                config.normalize().map_err(|(field, message)| {
                    semantic_error(source, setting.clone().field(field), message)
                })?;
                (meta, host, port, OutboundConfig::Masque(config))
            }
            Self::Chain(mut c) => {
                let meta = c.take_meta();
                let (host, port) = extract_host_port(&meta);
                (
                    meta,
                    host,
                    port,
                    OutboundConfig::Chain(ChainConfig::new(c.hops)),
                )
            }
        };

        let is_chain = matches!(outbound, OutboundConfig::Chain(_));
        let host_str = host.unwrap_or_default();
        let port_num = port.unwrap_or(0);
        let address = if is_chain || host_str.is_empty() || port_num == 0 {
            host_str.clone()
        } else {
            format_host_port(&host_str, port_num)
        };

        let inet4_bind_address = meta
            .inet4_bind_address
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|raw| {
                raw.parse::<std::net::Ipv4Addr>().map_err(|_| {
                    semantic_error(
                        source,
                        setting.clone().field("inet4_bind_address"),
                        "inet4_bind_address must be a valid IPv4 address",
                    )
                })
            })
            .transpose()?;
        let inet6_bind_address = meta
            .inet6_bind_address
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|raw| {
                raw.parse::<std::net::Ipv6Addr>().map_err(|_| {
                    semantic_error(
                        source,
                        setting.clone().field("inet6_bind_address"),
                        "inet6_bind_address must be a valid IPv6 address",
                    )
                })
            })
            .transpose()?;
        let dialer = crate::node::DialerOptions {
            detour: meta.detour.filter(|s| !s.trim().is_empty()),
            bind_interface: meta
                .bind_interface
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            inet4_bind_address,
            inet6_bind_address,
            routing_mark: meta.routing_mark,
            connect_timeout: meta.connect_timeout.filter(|s| !s.trim().is_empty()),
            tcp_fast_open: meta.tcp_fast_open,
            tcp_multi_path: meta.tcp_multi_path,
            udp_fragment: meta.udp_fragment,
            resolved_detour: None,
        };

        let mut node = Node {
            id: meta.id,
            name: meta.tag,
            address,
            host: host_str,
            port: port_num,
            outbound,
            dialer,
            mark: meta.mark,
            tags: meta.tags,
            subscription_id: meta.subscription_id,
            group_id: meta.group_id,
            created_at: meta.created_at,
            updated_at: meta.updated_at,
        };
        node.normalize_stream_transport()
            .map_err(|(field, message)| {
                semantic_error(source, setting.clone().field(field), message)
            })?;
        node.validate_detailed_at(source, setting)?;
        if let Some(config) = node.vless_mut() {
            config.normalize();
        }
        Ok(node)
    }
}

fn extract_host_port(meta: &NodeMeta) -> (Option<String>, Option<u16>) {
    let host = meta
        .server
        .as_deref()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let port = meta.server_port.filter(|&p| p > 0);
    (host, port)
}

fn normalize_network(
    network: Option<String>,
    source: &SourceRef,
    setting: &SettingPath,
) -> Result<Option<String>, crate::error::DetailedConfigError> {
    let Some(value) = network else {
        return Ok(None);
    };
    if packet_network(&value)
        .map_err(|_| {
            semantic_error(
                source,
                setting.clone().field("network"),
                "packet network must contain only tcp or udp tokens",
            )
        })?
        .is_none()
    {
        return Ok(None);
    }
    Ok(Some(value))
}

fn parse_socks(
    mut c: SocksOutboundDe,
    socks_hint: Option<SocksVersion>,
    source: &SourceRef,
    setting: &SettingPath,
) -> Result<
    (NodeMeta, Option<String>, Option<u16>, OutboundConfig),
    crate::error::DetailedConfigError,
> {
    let meta = c.take_meta();
    let (host, port) = extract_host_port(&meta);
    let version = if let Some(v) = c.version {
        let text = match &v {
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Number(n) => n.to_string(),
            _ => {
                return Err(semantic_error(
                    source,
                    setting.clone().field("version"),
                    "SOCKS version must be 4, 4a, or 5",
                ));
            }
        };
        SocksVersion::parse(&text).ok_or_else(|| {
            semantic_error(
                source,
                setting.clone().field("version"),
                "SOCKS version must be 4, 4a, or 5",
            )
        })?
    } else {
        socks_hint.unwrap_or(SocksVersion::V5)
    };
    let outbound = OutboundConfig::Socks5(Socks5Config {
        version,
        username: c.username,
        password: c.password,
        udp_over_tcp: parse_uot(c.udp_over_tcp, source, setting)?,
    });
    Ok((meta, host, port, outbound))
}

macro_rules! outbound_ser_struct {
    (
        struct $name:ident<'a> {
            $(
                $(#[$fmeta:meta])*
                $field:ident : $ty:ty
            ),* $(,)?
        }
    ) => {
        #[derive(Serialize)]
        struct $name<'a> {
            #[serde(skip_serializing_if = "uuid::Uuid::is_nil")]
            id: uuid::Uuid,
            tag: &'a str,
            #[serde(skip_serializing_if = "str::is_empty")]
            server: &'a str,
            #[serde(skip_serializing_if = "is_zero_u16")]
            server_port: u16,
            $(
                $(#[$fmeta])*
                $field: $ty,
            )*
            #[serde(skip_serializing_if = "Option::is_none")]
            mark: Option<u32>,
            #[serde(skip_serializing_if = "Option::is_none")]
            detour: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            bind_interface: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            inet4_bind_address: Option<std::net::Ipv4Addr>,
            #[serde(skip_serializing_if = "Option::is_none")]
            inet6_bind_address: Option<std::net::Ipv6Addr>,
            #[serde(skip_serializing_if = "Option::is_none")]
            routing_mark: Option<u32>,
            #[serde(skip_serializing_if = "Option::is_none")]
            connect_timeout: Option<&'a str>,
            #[serde(skip_serializing_if = "is_false")]
            tcp_fast_open: bool,
            #[serde(skip_serializing_if = "is_false")]
            tcp_multi_path: bool,
            #[serde(skip_serializing_if = "Option::is_none")]
            udp_fragment: Option<bool>,
            #[serde(skip_serializing_if = "slice_is_empty")]
            tags: &'a [String],
            #[serde(skip_serializing_if = "Option::is_none")]
            subscription_id: Option<uuid::Uuid>,
            #[serde(skip_serializing_if = "Option::is_none")]
            group_id: Option<uuid::Uuid>,
            created_at: chrono::DateTime<chrono::Utc>,
            updated_at: chrono::DateTime<chrono::Utc>,
        }
    };
}

macro_rules! ser_outbound {
    ($ty:ident, $node:expr $(, $field:ident : $val:expr )* $(,)?) => {
        $ty {
            id: $node.id,
            tag: &$node.name,
            server: &$node.host,
            server_port: $node.port,
            $( $field: $val, )*
            mark: $node.mark,
            detour: $node.dialer.detour.as_deref(),
            bind_interface: $node.dialer.bind_interface.as_deref(),
            inet4_bind_address: $node.dialer.inet4_bind_address,
            inet6_bind_address: $node.dialer.inet6_bind_address,
            routing_mark: $node.dialer.routing_mark,
            connect_timeout: $node.dialer.connect_timeout.as_deref(),
            tcp_fast_open: $node.dialer.tcp_fast_open,
            tcp_multi_path: $node.dialer.tcp_multi_path,
            udp_fragment: $node.dialer.udp_fragment,
            tags: &$node.tags,
            subscription_id: $node.subscription_id,
            group_id: $node.group_id,
            created_at: $node.created_at,
            updated_at: $node.updated_at,
        }
    };
}

outbound_ser_struct! {
    struct ShadowsocksOutboundSer<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        method: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        plugin: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        plugin_opts: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        network: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        udp_over_tcp: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        multiplex: Option<&'a MultiplexOptions>,
        #[serde(skip_serializing_if = "Option::is_none")]
        transport: Option<TransportWireSer<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls: Option<WireTls>,
    }
}

outbound_ser_struct! {
    struct SocksOutboundSer<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        version: Option<&'static str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        username: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        udp_over_tcp: Option<bool>,
    }
}

outbound_ser_struct! {
    struct TrojanOutboundSer<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        network: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        ss_opts: Option<&'a TrojanShadowsocksConfig>,
        #[serde(skip_serializing_if = "Option::is_none")]
        multiplex: Option<&'a MultiplexOptions>,
        #[serde(skip_serializing_if = "Option::is_none")]
        transport: Option<TransportWireSer<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls: Option<WireTls>,
    }
}

outbound_ser_struct! {
    struct VmessOutboundSer<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        uuid: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        security: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        global_padding: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        authenticated_length: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        network: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        udp_over_tcp: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        packet_encoding: Option<&'static str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        multiplex: Option<&'a MultiplexOptions>,
        #[serde(skip_serializing_if = "Option::is_none")]
        transport: Option<TransportWireSer<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls: Option<WireTls>,
    }
}

outbound_ser_struct! {
    struct VlessOutboundSer<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        uuid: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        encryption: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        flow: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        network: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        udp_over_tcp: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        packet_encoding: Option<&'static str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        multiplex: Option<&'a VlessMultiplex>,
        #[serde(skip_serializing_if = "Option::is_none")]
        transport: Option<TransportWireSer<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls: Option<WireTls>,
    }
}

outbound_ser_struct! {
    struct Hysteria2OutboundSer<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        obfs: Option<WireHy2Obfs>,
        #[serde(skip_serializing_if = "Option::is_none")]
        up_mbps: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        down_mbps: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        bbr_profile: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        server_ports: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        hop_interval: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        hop_interval_max: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        initial_stream_receive_window: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        initial_connection_receive_window: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        initial_packet_size: Option<u16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        disable_mtu_discovery: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls: Option<WireTls>,
    }
}

outbound_ser_struct! {
    struct TuicOutboundSer<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        uuid: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        congestion_control: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        udp_relay_mode: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        udp_over_stream: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        zero_rtt_handshake: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        heartbeat: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        initial_stream_receive_window: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        initial_connection_receive_window: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        initial_packet_size: Option<u16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        disable_mtu_discovery: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls: Option<WireTls>,
    }
}

outbound_ser_struct! {
    struct AnyTlsOutboundSer<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        network: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        min_idle_session: Option<usize>,
        #[serde(skip_serializing_if = "Option::is_none")]
        idle_session_check_interval: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        idle_session_timeout: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        padding_scheme: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        disable_reuse: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls: Option<WireTls>,
    }
}

outbound_ser_struct! {
    struct SnellOutboundSer<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        psk: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        version: Option<u8>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cipher: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        userkey: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        mode: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        network: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        reuse: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        obfs_opts: Option<WireSnellObfs>,
        #[serde(skip_serializing_if = "Option::is_none")]
        quic_proxy: Option<bool>,
    }
}

outbound_ser_struct! {
    struct HttpOutboundSer<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        username: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        headers: Option<&'a BTreeMap<String, String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        http_version: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        disable_version_fallback: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        h3_congestion_control: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        resolve_hostname: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls: Option<WireTls>,
    }
}

outbound_ser_struct! {
    struct NaiveOutboundSer<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        username: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        extra_headers: Option<&'a BTreeMap<String, String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        insecure_concurrency: Option<u8>,
        #[serde(skip_serializing_if = "Option::is_none")]
        padding: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        udp_over_tcp: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        quic: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        quic_congestion_control: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls: Option<WireTls>,
    }
}

outbound_ser_struct! {
    struct ShadowTlsOutboundSer<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        version: Option<u8>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        strict_mode: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls: Option<WireTls>,
    }
}

outbound_ser_struct! {
    struct WireGuardOutboundSer<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        private_key: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        public_key: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pre_shared_key: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        local_address: Option<&'a [String]>,
        #[serde(skip_serializing_if = "Option::is_none")]
        mtu: Option<u16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        reserved: Option<[u8; 3]>,
        #[serde(skip_serializing_if = "Option::is_none")]
        persistent_keepalive_interval: Option<u16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        network: Option<&'a str>,
    }
}

outbound_ser_struct! {
    struct MasqueOutboundSer<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        username: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        local_address: Option<&'a [String]>,
        #[serde(skip_serializing_if = "Option::is_none")]
        path: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        headers: Option<&'a BTreeMap<String, String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        version: Option<u8>,
        #[serde(skip_serializing_if = "Option::is_none")]
        disable_version_fallback: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        http2_connect_mode: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        capsule_include_context_id: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        address_mode: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        advertise_routes: Option<&'a [String]>,
        #[serde(skip_serializing_if = "Option::is_none")]
        mtu: Option<u16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        congestion_control: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        warp: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        private_key: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        peer_public_key: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        network: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls: Option<WireTls>,
    }
}

outbound_ser_struct! {
    struct ChainOutboundSer<'a> {
        hops: &'a [String],
    }
}

outbound_ser_struct! {
    struct BuiltinOutboundSer<'a> {}
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum OutboundWireSer<'a> {
    Shadowsocks(ShadowsocksOutboundSer<'a>),
    Socks(SocksOutboundSer<'a>),
    Trojan(TrojanOutboundSer<'a>),
    Vmess(VmessOutboundSer<'a>),
    Vless(VlessOutboundSer<'a>),
    Hysteria2(Hysteria2OutboundSer<'a>),
    Tuic(TuicOutboundSer<'a>),
    AnyTls(AnyTlsOutboundSer<'a>),
    Snell(SnellOutboundSer<'a>),
    Http(HttpOutboundSer<'a>),
    Naive(NaiveOutboundSer<'a>),
    ShadowTls(ShadowTlsOutboundSer<'a>),
    WireGuard(WireGuardOutboundSer<'a>),
    Masque(MasqueOutboundSer<'a>),
    Chain(ChainOutboundSer<'a>),
    Direct(BuiltinOutboundSer<'a>),
    Block(BuiltinOutboundSer<'a>),
    Tailscale(BuiltinOutboundSer<'a>),
}

impl<'a> OutboundWireSer<'a> {
    fn from_node(node: &'a Node) -> Self {
        match &node.outbound {
            OutboundConfig::Shadowsocks(c) => Self::Shadowsocks(ser_outbound!(
                ShadowsocksOutboundSer,
                node,
                method: c.encryption.as_deref(),
                password: c.password.as_deref(),
                plugin: c.plugin.as_deref(),
                plugin_opts: c.plugin_opts.as_deref(),
                network: c.network.as_deref(),
                udp_over_tcp: c.udp_over_tcp.then_some(true),
                multiplex: c.multiplex.enabled.then_some(&c.multiplex),
                transport: TransportWireSer::from_options(&c.transport),
                tls: WireTls::from_options(&c.tls, None),
            )),
            OutboundConfig::Socks5(c) => Self::Socks(ser_outbound!(
                SocksOutboundSer,
                node,
                version: (c.version != SocksVersion::V5).then_some(c.version.as_str()),
                username: c.username.as_deref(),
                password: c.password.as_deref(),
                udp_over_tcp: c.udp_over_tcp.then_some(true),
            )),
            OutboundConfig::Trojan(c) => Self::Trojan(ser_outbound!(
                TrojanOutboundSer,
                node,
                password: c.password.as_deref(),
                network: c.network.as_deref(),
                ss_opts: c.shadowsocks.as_ref(),
                multiplex: c.multiplex.enabled.then_some(&c.multiplex),
                transport: TransportWireSer::from_options(&c.transport),
                tls: WireTls::from_options(&c.tls, None),
            )),
            OutboundConfig::Vmess(c) => Self::Vmess(ser_outbound!(
                VmessOutboundSer,
                node,
                uuid: c.uuid.as_deref(),
                security: c.encryption.as_deref(),
                global_padding: c.global_padding.then_some(true),
                authenticated_length: c.authenticated_length.then_some(true),
                network: c.network.as_deref(),
                udp_over_tcp: c.udp_over_tcp.then_some(true),
                packet_encoding: c.packet_encoding.as_deref().map(|e| match e {
                    "xudp" => "xudp",
                    "packetaddr" => "packetaddr",
                    _ => "native",
                }),
                multiplex: c.multiplex.enabled.then_some(&c.multiplex),
                transport: TransportWireSer::from_options(&c.transport),
                tls: WireTls::from_options(&c.tls, None),
            )),
            OutboundConfig::Vless(c) => {
                let (packet_encoding, udp_over_tcp) = match c.udp_encoding {
                    VlessUdpEncoding::Auto => (None, None),
                    VlessUdpEncoding::Native => (Some(""), None),
                    VlessUdpEncoding::Xudp => (Some("xudp"), None),
                    VlessUdpEncoding::UotV2 => (None, Some(true)),
                    VlessUdpEncoding::PacketAddr => (Some("packetaddr"), None),
                };
                Self::Vless(ser_outbound!(
                    VlessOutboundSer,
                    node,
                    uuid: c.uuid.as_deref(),
                    encryption: c.encryption.as_deref(),
                    flow: c.flow.as_deref(),
                    network: c.network.as_deref(),
                    udp_over_tcp: udp_over_tcp,
                    packet_encoding: packet_encoding,
                    multiplex: (c.multiplex != VlessMultiplex::Off).then_some(&c.multiplex),
                    transport: TransportWireSer::from_options(&c.transport),
                    tls: WireTls::from_options(&c.tls, None),
                ))
            }
            OutboundConfig::Hysteria2(c) => Self::Hysteria2(ser_outbound!(
                Hysteria2OutboundSer,
                node,
                password: c.auth.as_deref(),
                obfs: c.obfs.as_ref().map(|pw| WireHy2Obfs {
                    kind: Some(c.obfs_kind().unwrap_or("salamander").to_owned()),
                    password: Some(pw.clone()),
                    min_packet_size: c.obfs_gecko_min_packet_size,
                    max_packet_size: c.obfs_gecko_max_packet_size,
                }),
                up_mbps: c.up_mbps,
                down_mbps: c.down_mbps,
                bbr_profile: c.bbr_profile.as_deref(),
                server_ports: c.port_hopping.as_ref().map(|ports| {
                    ports
                        .split(',')
                        .map(|s| s.trim().replace('-', ":"))
                        .collect()
                }),
                hop_interval: c.hop_interval,
                hop_interval_max: c.hop_interval_max,
                initial_stream_receive_window: c.init_stream_recv_window,
                initial_connection_receive_window: c.init_conn_recv_window,
                initial_packet_size: c.quic.mtu,
                disable_mtu_discovery: c.quic.disable_mtu_discovery.then_some(true),
                tls: WireTls::from_options(&c.quic.tls, None),
            )),
            OutboundConfig::Tuic(c) => Self::Tuic(ser_outbound!(
                TuicOutboundSer,
                node,
                uuid: c.uuid.as_deref(),
                password: c.password.as_deref(),
                congestion_control: c.congestion.as_deref(),
                udp_relay_mode: c.udp_relay_mode.as_deref(),
                udp_over_stream: c.udp_over_stream.then_some(true),
                zero_rtt_handshake: c.zero_rtt.then_some(true),
                heartbeat: c.heartbeat_interval,
                initial_stream_receive_window: c.init_stream_recv_window,
                initial_connection_receive_window: c.init_conn_recv_window,
                initial_packet_size: c.quic.mtu,
                disable_mtu_discovery: c.quic.disable_mtu_discovery.then_some(true),
                tls: WireTls::from_options(&c.quic.tls, c.alpn.as_deref()),
            )),
            OutboundConfig::AnyTls(c) => Self::AnyTls(ser_outbound!(
                AnyTlsOutboundSer,
                node,
                password: c.password.as_deref(),
                network: c.network.as_deref(),
                min_idle_session: c.min_idle_session,
                idle_session_check_interval: c.idle_session_check_interval,
                idle_session_timeout: c.idle_session_timeout,
                padding_scheme: c.padding_scheme.as_deref(),
                disable_reuse: c.disable_reuse.then_some(true),
                tls: WireTls::from_options(&c.tls, None),
            )),
            OutboundConfig::Snell(c) => Self::Snell(ser_outbound!(
                SnellOutboundSer,
                node,
                psk: c.psk.as_deref(),
                version: c.version,
                cipher: c.cipher.as_deref(),
                userkey: c.userkey.as_deref(),
                mode: c.mode.as_deref(),
                network: c.network.as_deref(),
                reuse: c.reuse,
                obfs_opts: (c.obfs.is_some() || c.obfs_host.is_some() || c.obfs_uri.is_some())
                    .then(|| WireSnellObfs {
                        mode: c.obfs.clone(),
                        host: c.obfs_host.clone(),
                        uri: c.obfs_uri.clone(),
                    }),
                quic_proxy: c.quic_proxy.then_some(true),
            )),
            OutboundConfig::Http(c) => Self::Http(ser_outbound!(
                HttpOutboundSer,
                node,
                username: c.username.as_deref(),
                password: c.password.as_deref(),
                headers: (!c.headers.is_empty()).then_some(&c.headers),
                http_version: c.http_version.as_deref(),
                disable_version_fallback: c.disable_version_fallback.then_some(true),
                h3_congestion_control: c.h3_congestion_control.as_deref(),
                resolve_hostname: c.resolve_hostname.then_some(true),
                tls: WireTls::from_options(&c.tls, None),
            )),
            OutboundConfig::Naive(c) => Self::Naive(ser_outbound!(
                NaiveOutboundSer,
                node,
                username: c.username.as_deref(),
                password: c.password.as_deref(),
                extra_headers: (!c.headers.is_empty()).then_some(&c.headers),
                insecure_concurrency: c.insecure_concurrency,
                padding: c.padding,
                udp_over_tcp: c.udp_over_tcp.then_some(true),
                quic: c.quic.then_some(true),
                quic_congestion_control: c.quic_congestion_control.as_deref(),
                tls: WireTls::from_options(&c.tls, None),
            )),
            OutboundConfig::ShadowTls(c) => Self::ShadowTls(ser_outbound!(
                ShadowTlsOutboundSer,
                node,
                version: c.version,
                password: c.password.as_deref(),
                strict_mode: c.strict_mode.then_some(true),
                tls: WireTls::from_options(&c.tls, None),
            )),
            OutboundConfig::WireGuard(c) => Self::WireGuard(ser_outbound!(
                WireGuardOutboundSer,
                node,
                private_key: c.private_key.as_deref(),
                public_key: c.public_key.as_deref(),
                pre_shared_key: c.preshared_key.as_deref(),
                local_address: (!c.local_address.is_empty()).then_some(&c.local_address),
                mtu: c.mtu,
                reserved: c.reserved,
                persistent_keepalive_interval: c.persistent_keepalive,
                network: c.network.as_deref(),
            )),
            OutboundConfig::Masque(c) => Self::Masque(ser_outbound!(
                MasqueOutboundSer,
                node,
                username: c.username.as_deref(),
                password: c.password.as_deref(),
                local_address: (!c.local_address.is_empty()).then_some(&c.local_address),
                path: c.path.as_deref(),
                headers: (!c.headers.is_empty()).then_some(&c.headers),
                version: c.version,
                disable_version_fallback: c.disable_version_fallback.then_some(true),
                http2_connect_mode: c.http2_connect_mode.as_deref(),
                capsule_include_context_id: c.capsule_include_context_id,
                address_mode: c.address_mode.as_deref(),
                advertise_routes: (!c.advertise_routes.is_empty()).then_some(&c.advertise_routes),
                mtu: c.mtu,
                congestion_control: c.congestion.as_deref(),
                warp: c.warp.then_some(true),
                private_key: c.private_key.as_deref(),
                peer_public_key: c.peer_public_key.as_deref(),
                network: c.network.as_deref(),
                tls: if c.tls.enabled {
                    WireTls::from_options(&c.tls, None)
                } else {
                    Some(WireTls {
                        enabled: false,
                        ..Default::default()
                    })
                },
            )),
            OutboundConfig::Chain(c) => Self::Chain(ser_outbound!(
                ChainOutboundSer,
                node,
                hops: &c.hops,
            )),
            OutboundConfig::Direct => Self::Direct(ser_outbound!(BuiltinOutboundSer, node)),
            OutboundConfig::Block => Self::Block(ser_outbound!(BuiltinOutboundSer, node)),
            OutboundConfig::Tailscale => Self::Tailscale(ser_outbound!(BuiltinOutboundSer, node)),
        }
    }
}

impl Serialize for Node {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        OutboundWireSer::from_node(self).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Node {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut diagnostics = Vec::new();
        let node = NodeSeed {
            diagnostics: &mut diagnostics,
            source: DiagnosticSources::new(None).root(),
            setting: SettingPath::new("outbounds"),
        }
        .deserialize(deserializer)?;
        report_detailed_diagnostics(&diagnostics);
        Ok(node)
    }
}

/// Public data-only adapter for loading a standalone [`Node`].
pub struct NodeSeed<'a> {
    pub diagnostics: &'a mut Vec<DetailedDiagnostic>,
    pub source: SourceRef,
    pub setting: SettingPath,
}

/// Crate-private variant preserving semantic errors for source-location mapping.
pub(crate) struct RawNodeSeed<'a> {
    pub diagnostics: &'a mut Vec<DetailedDiagnostic>,
    pub source: SourceRef,
    pub setting: SettingPath,
    pub record_semantic: bool,
}

impl<'de> DeserializeSeed<'de> for NodeSeed<'_> {
    type Value = Node;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Node, D::Error> {
        RawNodeSeed {
            diagnostics: self.diagnostics,
            source: self.source,
            setting: self.setting,
            record_semantic: false,
        }
        .deserialize(deserializer)
        .map_err(|_| D::Error::custom("invalid node fields"))
    }
}

impl<'de> DeserializeSeed<'de> for RawNodeSeed<'_> {
    type Value = Node;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Node, D::Error> {
        let RawNodeSeed {
            diagnostics,
            source,
            setting,
            record_semantic,
        } = self;
        let outbound = OutboundWireDe::deserialize(deserializer)?;
        outbound.into_node(&source, &setting).map_err(|mut error| {
            if record_semantic {
                error.diagnostic.entry_index = setting.0.iter().find_map(|segment| match segment {
                    crate::diagnostic::SettingSegment::Index(index) => Some(*index),
                    _ => None,
                });
                diagnostics.push(*error.diagnostic);
            }
            D::Error::custom("invalid node fields")
        })
    }
}

fn is_false(v: &bool) -> bool {
    !*v
}

fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}

fn slice_is_empty<T>(s: &[T]) -> bool {
    s.is_empty()
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn deser_pem_string_or_vec<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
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

fn deser_string_or_vec<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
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

fn deser_ech_config<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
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

fn parse_stream_multiplex(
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

fn parse_vless_multiplex(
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

fn parse_uot(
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

fn parse_server_ports(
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

fn parse_mbps(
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

fn parse_duration_val(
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

fn parse_padding_scheme(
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

fn parse_u8_val(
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

fn parse_headers(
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

fn parse_string_list(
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

fn parse_wg_reserved(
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
