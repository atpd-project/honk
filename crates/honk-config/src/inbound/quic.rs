//! QUIC-based server inbound configurations (Hysteria2, TUIC).

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

use super::{
    InboundTlsConfig, InboundUser, TuicUser, effective_users_from, is_false, resolve_listen_addr,
    validate_opt_tls, validate_tag, validate_users,
};

/// Hysteria2 QUIC UDP obfuscation settings.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hysteria2ObfsConfig {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_packet_size: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_packet_size: Option<u16>,
}

impl Hysteria2ObfsConfig {
    pub const GECKO_DEFAULT_MIN_PACKET_SIZE: u16 = 512;
    pub const GECKO_DEFAULT_MAX_PACKET_SIZE: u16 = 1200;
    pub const GECKO_MAX_ON_WIRE_SIZE: u16 = 2048;

    pub fn gecko_bounds(&self) -> (u16, u16) {
        (
            self.min_packet_size
                .unwrap_or(Self::GECKO_DEFAULT_MIN_PACKET_SIZE),
            self.max_packet_size
                .unwrap_or(Self::GECKO_DEFAULT_MAX_PACKET_SIZE),
        )
    }
}

impl fmt::Debug for Hysteria2ObfsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hysteria2ObfsConfig")
            .field("kind", &self.kind)
            .field("has_password", &self.password.is_some())
            .finish()
    }
}

/// Hysteria2 HTTP/3 masquerade response configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Hysteria2MasqueradeConfig {
    File {
        directory: String,
    },
    Proxy {
        url: String,
        #[serde(default, skip_serializing_if = "is_false")]
        rewrite_host: bool,
    },
    String {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status_code: Option<u16>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        headers: BTreeMap<String, String>,
        content: String,
    },
}

impl<'de> Deserialize<'de> for Hysteria2MasqueradeConfig {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
        enum Helper {
            File {
                directory: String,
            },
            Proxy {
                url: String,
                #[serde(default)]
                rewrite_host: bool,
            },
            String {
                #[serde(default)]
                status_code: Option<u16>,
                #[serde(default)]
                headers: BTreeMap<String, String>,
                content: String,
            },
        }

        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Input {
            Url(String),
            Object(Helper),
        }

        match Input::deserialize(deserializer)? {
            Input::Url(raw) => {
                let parsed = url::Url::parse(raw.trim()).map_err(|e| {
                    serde::de::Error::custom(format!("invalid masquerade URL '{raw}': {e}"))
                })?;
                match parsed.scheme() {
                    "file" => Ok(Self::File {
                        directory: parsed.path().to_owned(),
                    }),
                    "http" | "https" => Ok(Self::Proxy {
                        url: raw.trim().to_owned(),
                        rewrite_host: false,
                    }),
                    other => Err(serde::de::Error::custom(format!(
                        "unsupported masquerade URL scheme '{other}' (expected file/http/https)"
                    ))),
                }
            }
            Input::Object(Helper::File { directory }) => Ok(Self::File { directory }),
            Input::Object(Helper::Proxy { url, rewrite_host }) => {
                Ok(Self::Proxy { url, rewrite_host })
            }
            Input::Object(Helper::String {
                status_code,
                headers,
                content,
            }) => Ok(Self::String {
                status_code,
                headers,
                content,
            }),
        }
    }
}

/// Hysteria2 QUIC/HTTP3 server inbound (`hysteria2` / `hy2`).
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hysteria2InboundConfig {
    #[serde(default)]
    pub tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<InboundUser>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<InboundTlsConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up_mbps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub down_mbps: Option<u32>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub ignore_client_bandwidth: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs: Option<Hysteria2ObfsConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub masquerade: Option<Hysteria2MasqueradeConfig>,
}

impl fmt::Debug for Hysteria2InboundConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hysteria2InboundConfig")
            .field("tag", &self.tag)
            .field("listen", &self.listen)
            .field("listen_port", &self.listen_port)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("users", &self.users)
            .field("tls", &self.tls)
            .field("up_mbps", &self.up_mbps)
            .field("down_mbps", &self.down_mbps)
            .field("ignore_client_bandwidth", &self.ignore_client_bandwidth)
            .field("obfs", &self.obfs)
            .field("masquerade", &self.masquerade)
            .finish()
    }
}

impl Hysteria2InboundConfig {
    pub fn listen_addr(&self) -> Result<SocketAddr, String> {
        resolve_listen_addr(&self.tag, self.listen.as_deref(), self.listen_port)
    }

    pub fn effective_users(&self) -> Vec<InboundUser> {
        effective_users_from(&self.users, self.password.as_deref(), None, None)
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_tag(&self.tag)?;
        self.listen_addr()?;
        validate_opt_tls(self.tls.as_ref(), &self.tag, true)?;
        if self.effective_users().is_empty() {
            return Err(format!(
                "inbound '{}': hysteria2 requires password or users",
                self.tag
            ));
        }
        validate_users(&self.tag, "hysteria2", &self.users, false)?;
        if let Some(obfs) = &self.obfs {
            let is_salamander = obfs.kind.eq_ignore_ascii_case("salamander");
            let is_gecko = obfs.kind.eq_ignore_ascii_case("gecko");
            if !is_salamander && !is_gecko {
                return Err(format!(
                    "inbound '{}': hysteria2 obfs.type '{}' is unsupported (expected salamander or gecko)",
                    self.tag, obfs.kind
                ));
            }
            if obfs
                .password
                .as_deref()
                .map(str::len)
                .is_none_or(|len| len < 4)
            {
                return Err(format!(
                    "inbound '{}': hysteria2 obfs password must be at least 4 bytes",
                    self.tag
                ));
            }
            if is_salamander && (obfs.min_packet_size.is_some() || obfs.max_packet_size.is_some()) {
                return Err(format!(
                    "inbound '{}': hysteria2 salamander does not accept packet size bounds",
                    self.tag
                ));
            }
            if is_gecko {
                let (min_sz, max_sz) = obfs.gecko_bounds();
                if min_sz == 0
                    || min_sz > max_sz
                    || max_sz > Hysteria2ObfsConfig::GECKO_MAX_ON_WIRE_SIZE
                {
                    return Err(format!(
                        "inbound '{}': hysteria2 gecko packet size range {min_sz}..={max_sz} is invalid",
                        self.tag
                    ));
                }
            }
        }
        match &self.masquerade {
            Some(Hysteria2MasqueradeConfig::File { directory }) => {
                if directory.trim().is_empty() {
                    return Err(format!(
                        "inbound '{}': hysteria2 masquerade file directory must not be empty",
                        self.tag
                    ));
                }
            }
            Some(Hysteria2MasqueradeConfig::Proxy { url, .. }) => {
                let parsed = url::Url::parse(url.trim()).map_err(|e| {
                    format!(
                        "inbound '{}': invalid hysteria2 masquerade proxy url '{url}': {e}",
                        self.tag
                    )
                })?;
                if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
                    return Err(format!(
                        "inbound '{}': hysteria2 masquerade proxy url must be http(s) with host",
                        self.tag
                    ));
                }
            }
            Some(Hysteria2MasqueradeConfig::String {
                status_code: Some(code),
                ..
            }) if !(100..=599).contains(code) => {
                return Err(format!(
                    "inbound '{}': invalid hysteria2 masquerade status_code {code}",
                    self.tag
                ));
            }
            _ => {}
        }
        Ok(())
    }
}

/// TUIC v5 QUIC TCP/UDP server inbound (`tuic`).
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TuicInboundConfig {
    #[serde(default)]
    pub tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<TuicUser>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub congestion_control: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub zero_rtt_handshake: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<InboundTlsConfig>,
}

impl fmt::Debug for TuicInboundConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TuicInboundConfig")
            .field("tag", &self.tag)
            .field("listen", &self.listen)
            .field("listen_port", &self.listen_port)
            .field("uuid", &self.uuid.as_ref().map(|_| "<redacted>"))
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("users", &self.users)
            .field("congestion_control", &self.congestion_control)
            .field("zero_rtt_handshake", &self.zero_rtt_handshake)
            .field("heartbeat", &self.heartbeat)
            .field("tls", &self.tls)
            .finish()
    }
}

impl TuicInboundConfig {
    pub fn listen_addr(&self) -> Result<SocketAddr, String> {
        resolve_listen_addr(&self.tag, self.listen.as_deref(), self.listen_port)
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_tag(&self.tag)?;
        self.listen_addr()?;
        validate_opt_tls(self.tls.as_ref(), &self.tag, false)?;
        let has_single = self.uuid.as_deref().is_some_and(|u| !u.trim().is_empty());
        if !has_single && self.users.is_empty() {
            return Err(format!(
                "inbound '{}': tuic requires uuid or users",
                self.tag
            ));
        }
        let mut seen_uuids = std::collections::HashSet::with_capacity(self.users.len());
        for (idx, u) in self.users.iter().enumerate() {
            if u.uuid.trim().is_empty() {
                return Err(format!(
                    "inbound '{}': tuic users[{idx}] uuid must not be empty",
                    self.tag
                ));
            }
            if !seen_uuids.insert(u.uuid.as_str()) {
                return Err(format!(
                    "inbound '{}': tuic users[{idx}] has duplicate uuid",
                    self.tag
                ));
            }
        }
        Ok(())
    }
}
