//! Additional TCP/TLS proxy server inbound configurations (AnyTLS, Naive, Snell, ShadowTLS).

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

use super::{
    InboundTlsConfig, InboundUser, default_udp, effective_users_from, is_false, is_true,
    resolve_listen_addr, validate_opt_tls_required, validate_tag, validate_users,
};

/// ShadowTLS upstream TLS handshake target (`handshake` / `handshake_for_server_name`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ShadowTlsHandshakeConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_port: Option<u16>,
}

impl ShadowTlsHandshakeConfig {
    /// Formats `server` and `server_port` (default 443) as `host:port`.
    pub fn to_host_port(&self) -> Option<String> {
        let host = self
            .server
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        let port = self.server_port.unwrap_or(443);
        Some(if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        })
    }
}

/// ShadowTLS wildcard SNI matching mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WildcardSni {
    #[default]
    Off,
    Authed,
    All,
}

impl WildcardSni {
    fn is_off(&self) -> bool {
        *self == Self::Off
    }
}

/// AnyTLS v2 multiplexed TLS server inbound (`anytls`).
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnyTlsInboundConfig {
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub padding_scheme: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<InboundTlsConfig>,
}

impl fmt::Debug for AnyTlsInboundConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnyTlsInboundConfig")
            .field("tag", &self.tag)
            .field("listen", &self.listen)
            .field("listen_port", &self.listen_port)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("users", &self.users)
            .field("padding_scheme", &self.padding_scheme)
            .field("tls", &self.tls)
            .finish()
    }
}

impl AnyTlsInboundConfig {
    pub fn listen_addr(&self) -> Result<SocketAddr, String> {
        resolve_listen_addr(&self.tag, self.listen.as_deref(), self.listen_port)
    }

    pub fn effective_users(&self) -> Vec<InboundUser> {
        effective_users_from(&self.users, self.password.as_deref(), None, None)
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_tag(&self.tag)?;
        self.listen_addr()?;
        validate_opt_tls_required(self.tls.as_ref(), &self.tag, true)?;
        if self.effective_users().is_empty() {
            return Err(format!(
                "inbound '{}': anytls requires password or users",
                self.tag
            ));
        }
        validate_users(&self.tag, "anytls", &self.users, false)?;
        Ok(())
    }
}

/// NaiveProxy HTTP/2 CONNECT + Variant 1 padding server inbound (`naive`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NaiveInboundConfig {
    #[serde(default)]
    pub tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<InboundUser>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<InboundTlsConfig>,
}

impl NaiveInboundConfig {
    pub fn listen_addr(&self) -> Result<SocketAddr, String> {
        resolve_listen_addr(&self.tag, self.listen.as_deref(), self.listen_port)
    }

    pub fn effective_users(&self) -> Vec<InboundUser> {
        self.users.clone()
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_tag(&self.tag)?;
        self.listen_addr()?;
        validate_opt_tls_required(self.tls.as_ref(), &self.tag, false)?;
        if self.users.is_empty() {
            return Err(format!("inbound '{}': naive requires users", self.tag));
        }
        validate_users(&self.tag, "naive", &self.users, true)?;
        Ok(())
    }
}

/// Snell v4 / v5 / v6 TCP + optional QUIC UDP proxy inbound (`snell`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnellInboundConfig {
    #[serde(default)]
    pub tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    #[serde(default, alias = "psk", skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<InboundUser>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snell_mode: Option<String>,
    #[serde(default = "default_udp", skip_serializing_if = "is_true")]
    pub udp: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub quic_proxy: bool,
}

impl Default for SnellInboundConfig {
    fn default() -> Self {
        Self {
            tag: String::new(),
            listen: None,
            listen_port: None,
            password: None,
            users: Vec::new(),
            version: None,
            snell_mode: None,
            udp: default_udp(),
            quic_proxy: false,
        }
    }
}

impl fmt::Debug for SnellInboundConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SnellInboundConfig")
            .field("tag", &self.tag)
            .field("listen", &self.listen)
            .field("listen_port", &self.listen_port)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("users", &self.users)
            .field("version", &self.version)
            .field("snell_mode", &self.snell_mode)
            .field("udp", &self.udp)
            .field("quic_proxy", &self.quic_proxy)
            .finish()
    }
}

impl SnellInboundConfig {
    pub fn listen_addr(&self) -> Result<SocketAddr, String> {
        resolve_listen_addr(&self.tag, self.listen.as_deref(), self.listen_port)
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_tag(&self.tag)?;
        self.listen_addr()?;
        if self.password.as_deref().is_none_or(|p| p.trim().is_empty()) {
            return Err(format!(
                "inbound '{}': snell requires password (psk)",
                self.tag
            ));
        }
        validate_users(&self.tag, "snell", &self.users, false)?;
        let ver = self.version.unwrap_or(4);
        if !matches!(ver, 4..=6) {
            return Err(format!(
                "inbound '{}': snell version must be 4, 5, or 6",
                self.tag
            ));
        }
        if let Some(mode) = self
            .snell_mode
            .as_deref()
            .map(str::trim)
            .filter(|m| !m.is_empty())
        {
            if ver != 6 {
                return Err(format!(
                    "inbound '{}': snell_mode is only supported with version 6",
                    self.tag
                ));
            }
            if !matches!(mode, "default" | "unshaped" | "unsafe-raw") {
                return Err(format!(
                    "inbound '{}': unsupported snell_mode '{mode}'",
                    self.tag
                ));
            }
        }
        if self.quic_proxy && ver < 5 {
            return Err(format!(
                "inbound '{}': quic_proxy requires snell version 5 or 6",
                self.tag
            ));
        }
        Ok(())
    }
}

/// ShadowTLS v3 handshake-relay wrapper inbound (`shadowtls` / `shadow-tls`).
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowTlsInboundConfig {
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
    pub handshake: Option<ShadowTlsHandshakeConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handshake_dest: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub handshake_for_server_name: BTreeMap<String, ShadowTlsHandshakeConfig>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub strict_mode: bool,
    #[serde(default, skip_serializing_if = "WildcardSni::is_off")]
    pub wildcard_sni: WildcardSni,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inner_dest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u8>,
}

impl fmt::Debug for ShadowTlsInboundConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShadowTlsInboundConfig")
            .field("tag", &self.tag)
            .field("listen", &self.listen)
            .field("listen_port", &self.listen_port)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("users", &self.users)
            .field("handshake", &self.handshake)
            .field("handshake_dest", &self.handshake_dest)
            .field("handshake_for_server_name", &self.handshake_for_server_name)
            .field("strict_mode", &self.strict_mode)
            .field("wildcard_sni", &self.wildcard_sni)
            .field("inner_dest", &self.inner_dest)
            .field("version", &self.version)
            .finish()
    }
}

impl ShadowTlsInboundConfig {
    pub fn listen_addr(&self) -> Result<SocketAddr, String> {
        resolve_listen_addr(&self.tag, self.listen.as_deref(), self.listen_port)
    }

    pub fn effective_users(&self) -> Vec<InboundUser> {
        effective_users_from(&self.users, self.password.as_deref(), None, None)
    }

    /// Resolves `handshake_dest` or falls back to `handshake.to_host_port()`.
    pub fn effective_handshake_dest(&self) -> Option<String> {
        self.handshake_dest
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .or_else(|| {
                self.handshake
                    .as_ref()
                    .and_then(ShadowTlsHandshakeConfig::to_host_port)
            })
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_tag(&self.tag)?;
        self.listen_addr()?;
        if self.effective_users().is_empty() {
            return Err(format!(
                "inbound '{}': shadowtls requires password or users",
                self.tag
            ));
        }
        validate_users(&self.tag, "shadowtls", &self.users, false)?;
        if let Some(ver) = self.version
            && ver != 3
        {
            return Err(format!(
                "inbound '{}': shadowtls only supports version 3",
                self.tag
            ));
        }
        if self.wildcard_sni != WildcardSni::All && self.effective_handshake_dest().is_none() {
            return Err(format!(
                "inbound '{}': shadowtls requires handshake/handshake_dest unless wildcard_sni is 'all'",
                self.tag
            ));
        }
        for (sni, hs) in &self.handshake_for_server_name {
            if sni.trim().is_empty() || hs.to_host_port().is_none() || hs.server_port == Some(0) {
                return Err(format!(
                    "inbound '{}': shadowtls handshake_for_server_name entry '{sni}' requires server and nonzero server_port",
                    self.tag
                ));
            }
        }
        if self
            .inner_dest
            .as_deref()
            .is_none_or(|d| d.trim().is_empty())
        {
            return Err(format!(
                "inbound '{}': shadowtls requires inner_dest",
                self.tag
            ));
        }
        Ok(())
    }
}
