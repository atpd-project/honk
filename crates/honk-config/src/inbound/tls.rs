//! Server inbound TLS, ECH, and REALITY configuration types.

use std::fmt;

use serde::{Deserialize, Serialize};

use super::deser_listable_strings;

/// Client TLS certificate verification policy (matches sing-box `client_authentication`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClientAuthType {
    #[default]
    No,
    Request,
    RequireAny,
    VerifyIfGiven,
    RequireAndVerify,
}

impl ClientAuthType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::No => "no",
            Self::Request => "request",
            Self::RequireAny => "require-any",
            Self::VerifyIfGiven => "verify-if-given",
            Self::RequireAndVerify => "require-and-verify",
        }
    }

    fn is_no(&self) -> bool {
        *self == Self::No
    }
}

/// Server ECH configuration (`tls.ech`).
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InboundEchConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_strings"
    )]
    pub key: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_path: Option<String>,
}

impl fmt::Debug for InboundEchConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboundEchConfig")
            .field("enabled", &self.enabled)
            .field("key_count", &self.key.len())
            .field("key_path", &self.key_path)
            .finish()
    }
}

/// Server REALITY handshake target (`tls.reality.handshake`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InboundRealityHandshakeConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_port: Option<u16>,
}

/// Server REALITY configuration (`tls.reality`).
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InboundRealityConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handshake: Option<InboundRealityHandshakeConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_strings"
    )]
    pub short_id: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_time_difference: Option<String>,
}

impl InboundRealityConfig {
    pub fn handshake_server(&self) -> Option<&str> {
        self.handshake.as_ref().and_then(|h| h.server.as_deref())
    }

    pub fn handshake_server_port(&self) -> Option<u16> {
        self.handshake.as_ref().and_then(|h| h.server_port)
    }

    pub fn is_active(&self) -> bool {
        self.enabled || self.private_key.is_some() || self.handshake_server().is_some()
    }

    pub fn dest(&self) -> Option<String> {
        let server = self.handshake_server()?;
        let port = self.handshake_server_port().unwrap_or(443);
        Some(if server.contains(':') && !server.starts_with('[') {
            format!("[{server}]:{port}")
        } else {
            format!("{server}:{port}")
        })
    }
}

impl fmt::Debug for InboundRealityConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboundRealityConfig")
            .field("enabled", &self.enabled)
            .field("handshake", &self.handshake)
            .field(
                "private_key",
                &self.private_key.as_ref().map(|_| "<redacted>"),
            )
            .field("short_id", &self.short_id)
            .field("max_time_difference", &self.max_time_difference)
            .finish()
    }
}

/// Unified inbound TLS configuration (matches sing-box `InboundTLSOptions`).
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InboundTlsConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_strings"
    )]
    pub server_name: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_strings"
    )]
    pub alpn: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_version: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_strings"
    )]
    pub certificate: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_path: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_strings"
    )]
    pub key: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_path: Option<String>,
    #[serde(default, skip_serializing_if = "ClientAuthType::is_no")]
    pub client_authentication: ClientAuthType,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_strings"
    )]
    pub client_certificate: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_strings"
    )]
    pub client_certificate_path: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ech: Option<InboundEchConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality: Option<InboundRealityConfig>,
}

impl InboundTlsConfig {
    pub fn has_certificate(&self) -> bool {
        !self.certificate.is_empty() || self.certificate_path.is_some()
    }

    pub fn has_key(&self) -> bool {
        !self.key.is_empty() || self.key_path.is_some()
    }

    pub fn is_reality(&self) -> bool {
        self.reality
            .as_ref()
            .is_some_and(InboundRealityConfig::is_active)
    }

    pub fn is_active(&self) -> bool {
        match self.enabled {
            Some(false) => false,
            Some(true) => true,
            None => self.has_certificate() || self.has_key() || self.is_reality(),
        }
    }

    pub fn validate(&self, inbound_name: &str, require_cert: bool) -> Result<(), String> {
        if self.enabled == Some(false) {
            if require_cert {
                return Err(format!(
                    "inbound '{inbound_name}': requires TLS certificate and key"
                ));
            }
            return Ok(());
        }
        if self.has_certificate() != self.has_key() {
            return Err(format!(
                "inbound '{inbound_name}': tls certificate/certificate_path and key/key_path must both be set or both omitted"
            ));
        }
        if !self.certificate.is_empty() && self.certificate_path.is_some() {
            return Err(format!(
                "inbound '{inbound_name}': tls certificate and certificate_path cannot both be set"
            ));
        }
        if !self.key.is_empty() && self.key_path.is_some() {
            return Err(format!(
                "inbound '{inbound_name}': tls key and key_path cannot both be set"
            ));
        }
        if !self.client_certificate.is_empty() && !self.client_certificate_path.is_empty() {
            return Err(format!(
                "inbound '{inbound_name}': tls client_certificate and client_certificate_path cannot both be set"
            ));
        }
        if matches!(
            self.client_authentication,
            ClientAuthType::VerifyIfGiven | ClientAuthType::RequireAndVerify
        ) && self.client_certificate.is_empty()
            && self.client_certificate_path.is_empty()
        {
            return Err(format!(
                "inbound '{inbound_name}': tls client_authentication '{}' requires client_certificate or client_certificate_path",
                self.client_authentication.as_str()
            ));
        }
        let min_v =
            parse_tls_version_opt(self.min_version.as_deref(), inbound_name, "min_version")?;
        let max_v =
            parse_tls_version_opt(self.max_version.as_deref(), inbound_name, "max_version")?;
        if let (Some(min_v), Some(max_v)) = (min_v, max_v)
            && min_v > max_v
        {
            return Err(format!(
                "inbound '{inbound_name}': tls min_version cannot exceed max_version"
            ));
        }
        if let Some(ech) = &self.ech
            && ech.enabled
            && ech.key.is_empty()
            && ech.key_path.is_none()
        {
            return Err(format!(
                "inbound '{inbound_name}': tls.ech requires key or key_path when enabled"
            ));
        }
        if let Some(reality) = &self.reality
            && reality.is_active()
        {
            if reality
                .handshake_server()
                .is_none_or(|s| s.trim().is_empty())
                || reality
                    .private_key
                    .as_deref()
                    .is_none_or(|s| s.trim().is_empty())
            {
                return Err(format!(
                    "inbound '{inbound_name}': REALITY requires both handshake.server and private_key"
                ));
            }
            if self.has_certificate() || self.has_key() {
                return Err(format!(
                    "inbound '{inbound_name}': cannot combine REALITY with static tls certificate/key"
                ));
            }
            if let Some(raw) = &reality.max_time_difference
                && crate::types::parse_duration_ms(raw)
                    .filter(|&v| v > 0)
                    .is_none()
            {
                return Err(format!(
                    "inbound '{inbound_name}': reality.max_time_difference must be a positive duration"
                ));
            }
        }
        if self.enabled == Some(true) && !self.has_certificate() && !self.is_reality() {
            return Err(format!(
                "inbound '{inbound_name}': tls enabled without certificate or reality"
            ));
        }
        if require_cert && (!self.has_certificate() || !self.has_key()) {
            return Err(format!(
                "inbound '{inbound_name}': requires TLS certificate and key"
            ));
        }
        Ok(())
    }
}

pub(super) fn validate_opt_tls(
    tls: Option<&InboundTlsConfig>,
    inbound_name: &str,
    require_cert: bool,
) -> Result<(), String> {
    match tls {
        Some(t) => t.validate(inbound_name, require_cert),
        None if require_cert => Err(format!(
            "inbound '{inbound_name}': requires TLS certificate and key"
        )),
        None => Ok(()),
    }
}

pub(super) fn validate_opt_tls_required(
    tls: Option<&InboundTlsConfig>,
    inbound_name: &str,
    allow_reality: bool,
) -> Result<(), String> {
    if !allow_reality {
        return validate_opt_tls(tls, inbound_name, true);
    }
    match tls {
        Some(t) => {
            t.validate(inbound_name, false)?;
            if !t.is_active() {
                return Err(format!(
                    "inbound '{inbound_name}': requires TLS (certificate/key or reality)"
                ));
            }
            if !t.is_reality() && (!t.has_certificate() || !t.has_key()) {
                return Err(format!(
                    "inbound '{inbound_name}': requires TLS certificate and key (or reality)"
                ));
            }
            Ok(())
        }
        None => Err(format!(
            "inbound '{inbound_name}': requires TLS (certificate/key or reality)"
        )),
    }
}

fn parse_tls_version_opt(
    raw: Option<&str>,
    inbound_name: &str,
    field: &str,
) -> Result<Option<u8>, String> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    match raw {
        "1.0" => Ok(Some(0)),
        "1.1" => Ok(Some(1)),
        "1.2" => Ok(Some(2)),
        "1.3" => Ok(Some(3)),
        _ => Err(format!(
            "inbound '{inbound_name}': unsupported tls {field} '{raw}'"
        )),
    }
}

impl fmt::Debug for InboundTlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboundTlsConfig")
            .field("enabled", &self.enabled)
            .field("server_name", &self.server_name)
            .field("alpn", &self.alpn)
            .field("min_version", &self.min_version)
            .field("max_version", &self.max_version)
            .field("certificate_count", &self.certificate.len())
            .field("certificate_path", &self.certificate_path)
            .field("has_inline_key", &(!self.key.is_empty()))
            .field("key_path", &self.key_path)
            .field("client_authentication", &self.client_authentication)
            .field("client_certificate_count", &self.client_certificate.len())
            .field("client_certificate_path", &self.client_certificate_path)
            .field("ech", &self.ech)
            .field("reality", &self.reality)
            .finish()
    }
}
