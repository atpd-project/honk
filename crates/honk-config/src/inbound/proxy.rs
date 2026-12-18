//! Core proxy server inbound configurations (Mixed, Shadowsocks, VLESS, VMess, Trojan).

use std::fmt;
use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

use super::{
    InboundMultiplexConfig, InboundTlsConfig, InboundUser, default_udp, deser_listable_strings,
    effective_users_from, is_false, is_true, is_valid_uuid_str, resolve_listen_addr,
    validate_inbound_network, validate_opt_tls, validate_opt_tls_required, validate_opt_transport,
    validate_tag, validate_users,
};

/// Combined SOCKS5 + HTTP proxy inbound (`mixed` / `socks` / `socks5` / `http`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MixedInboundConfig {
    #[serde(default)]
    pub tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<InboundUser>,
    #[serde(default = "default_udp", skip_serializing_if = "is_true")]
    pub udp: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<InboundTlsConfig>,
}

impl Default for MixedInboundConfig {
    fn default() -> Self {
        Self {
            tag: String::new(),
            listen: None,
            listen_port: None,
            username: None,
            password: None,
            users: Vec::new(),
            udp: default_udp(),
            tls: None,
        }
    }
}

impl fmt::Debug for MixedInboundConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MixedInboundConfig")
            .field("tag", &self.tag)
            .field("listen", &self.listen)
            .field("listen_port", &self.listen_port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("users", &self.users)
            .field("udp", &self.udp)
            .field("tls", &self.tls)
            .finish()
    }
}

impl MixedInboundConfig {
    pub fn listen_addr(&self) -> Result<SocketAddr, String> {
        resolve_listen_addr(&self.tag, self.listen.as_deref(), self.listen_port)
    }

    pub fn effective_users(&self) -> Vec<InboundUser> {
        if !self.users.is_empty() {
            return self.users.clone();
        }
        match (
            self.username.as_deref().filter(|s| !s.trim().is_empty()),
            self.password.as_deref().filter(|s| !s.trim().is_empty()),
        ) {
            (Some(u), Some(p)) => vec![InboundUser {
                name: u.to_owned(),
                credential: p.to_owned(),
                flow: None,
            }],
            _ => Vec::new(),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_tag(&self.tag)?;
        self.listen_addr()?;
        validate_opt_tls(self.tls.as_ref(), &self.tag, false)?;
        match (&self.username, &self.password) {
            (None, None) => {}
            (Some(u), Some(p)) if !u.trim().is_empty() && !p.trim().is_empty() => {}
            _ => {
                return Err(format!(
                    "inbound '{}': mixed username and password must both be non-empty or both omitted",
                    self.tag
                ));
            }
        }
        validate_users(&self.tag, "mixed", &self.users, true)
    }
}

/// Shadowsocks AEAD / 2022 TCP/UDP inbound (`ss` / `shadowsocks`).
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SsInboundConfig {
    #[serde(default)]
    pub tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub managed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<InboundUser>,
    #[serde(default = "default_udp", skip_serializing_if = "is_true")]
    pub udp: bool,
    /// `sing-box` `network` (`tcp`/`udp`, string or list); empty = both.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_listable_strings"
    )]
    pub network: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::node::wire::deser_transport_wire_opt",
        serialize_with = "crate::node::wire::ser_transport_wire_opt"
    )]
    pub transport: Option<crate::node::StreamTransportOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multiplex: Option<InboundMultiplexConfig>,
}

impl Default for SsInboundConfig {
    fn default() -> Self {
        Self {
            tag: String::new(),
            listen: None,
            listen_port: None,
            method: None,
            managed: false,
            password: None,
            users: Vec::new(),
            udp: default_udp(),
            network: Vec::new(),
            transport: None,
            multiplex: None,
        }
    }
}

impl fmt::Debug for SsInboundConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SsInboundConfig")
            .field("tag", &self.tag)
            .field("listen", &self.listen)
            .field("listen_port", &self.listen_port)
            .field("method", &self.method)
            .field("managed", &self.managed)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("users", &self.users)
            .field("udp", &self.udp)
            .field("network", &self.network)
            .field("transport", &self.transport)
            .field("multiplex", &self.multiplex)
            .finish()
    }
}

impl SsInboundConfig {
    pub fn listen_addr(&self) -> Result<SocketAddr, String> {
        resolve_listen_addr(&self.tag, self.listen.as_deref(), self.listen_port)
    }

    pub fn udp_enabled(&self) -> bool {
        self.udp
            && (self.network.is_empty()
                || self
                    .network
                    .iter()
                    .any(|n| n.trim().eq_ignore_ascii_case("udp")))
    }

    pub fn allows_tcp(&self) -> bool {
        self.network.is_empty() || self.network.iter().any(|n| n.eq_ignore_ascii_case("tcp"))
    }

    pub fn effective_users(&self) -> Vec<InboundUser> {
        effective_users_from(&self.users, self.password.as_deref(), None, None)
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_tag(&self.tag)?;
        self.listen_addr()?;
        validate_opt_transport(self.transport.as_ref(), &self.tag)?;
        validate_inbound_network(&self.tag, &self.network)?;
        let method = self
            .method
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("inbound '{}': ss requires method", self.tag))?;
        match method.to_ascii_lowercase().as_str() {
            "aes-128-gcm"
            | "aes-256-gcm"
            | "chacha20-ietf-poly1305"
            | "chacha20-poly1305"
            | "2022-blake3-aes-128-gcm"
            | "2022-blake3-aes-256-gcm"
            | "2022-blake3-chacha20-poly1305" => {}
            _ => {
                return Err(format!(
                    "inbound '{}': unsupported ss method '{method}'",
                    self.tag
                ));
            }
        }
        if !self.managed
            && self.password.as_deref().is_none_or(|p| p.trim().is_empty())
            && self.users.is_empty()
        {
            return Err(format!(
                "inbound '{}': ss requires password or users",
                self.tag
            ));
        }
        validate_users(&self.tag, "ss", &self.users, false)?;
        Ok(())
    }
}

/// VLESS TCP/UDP (optional TLS / REALITY) server inbound (`vless`).
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VlessInboundConfig {
    #[serde(default)]
    pub tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<InboundUser>,
    #[serde(default = "default_udp", skip_serializing_if = "is_true")]
    pub udp: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<InboundTlsConfig>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::node::wire::deser_transport_wire_opt",
        serialize_with = "crate::node::wire::ser_transport_wire_opt"
    )]
    pub transport: Option<crate::node::StreamTransportOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multiplex: Option<InboundMultiplexConfig>,
}

impl Default for VlessInboundConfig {
    fn default() -> Self {
        Self {
            tag: String::new(),
            listen: None,
            listen_port: None,
            uuid: None,
            flow: None,
            users: Vec::new(),
            udp: default_udp(),
            tls: None,
            transport: None,
            multiplex: None,
        }
    }
}

impl fmt::Debug for VlessInboundConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VlessInboundConfig")
            .field("tag", &self.tag)
            .field("listen", &self.listen)
            .field("listen_port", &self.listen_port)
            .field("uuid", &self.uuid.as_ref().map(|_| "<redacted>"))
            .field("flow", &self.flow)
            .field("users", &self.users)
            .field("udp", &self.udp)
            .field("tls", &self.tls)
            .field("transport", &self.transport)
            .field("multiplex", &self.multiplex)
            .finish()
    }
}

impl VlessInboundConfig {
    pub fn listen_addr(&self) -> Result<SocketAddr, String> {
        resolve_listen_addr(&self.tag, self.listen.as_deref(), self.listen_port)
    }

    pub fn effective_users(&self) -> Vec<InboundUser> {
        effective_users_from(
            &self.users,
            self.uuid.as_deref(),
            None,
            self.flow.as_deref(),
        )
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_tag(&self.tag)?;
        self.listen_addr()?;
        validate_opt_transport(self.transport.as_ref(), &self.tag)?;
        validate_opt_tls(self.tls.as_ref(), &self.tag, false)?;
        let users = self.effective_users();
        if users.is_empty() {
            return Err(format!(
                "inbound '{}': vless requires uuid or users",
                self.tag
            ));
        }
        validate_users(&self.tag, "vless", &self.users, false)?;
        for u in &users {
            if !is_valid_uuid_str(&u.credential) {
                return Err(format!(
                    "inbound '{}': invalid vless uuid for user '{}'",
                    self.tag, u.name
                ));
            }
            if let Some(flow) = u.flow.as_deref().map(str::trim).filter(|s| !s.is_empty())
                && flow != "xtls-rprx-vision"
            {
                return Err(format!(
                    "inbound '{}': unsupported vless flow '{flow}'",
                    self.tag
                ));
            }
        }
        Ok(())
    }
}

/// VMess AEAD (`alterId=0`) TCP/UDP server inbound (`vmess`).
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmessInboundConfig {
    #[serde(default)]
    pub tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<InboundUser>,
    #[serde(default = "default_udp", skip_serializing_if = "is_true")]
    pub udp: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<InboundTlsConfig>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::node::wire::deser_transport_wire_opt",
        serialize_with = "crate::node::wire::ser_transport_wire_opt"
    )]
    pub transport: Option<crate::node::StreamTransportOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multiplex: Option<InboundMultiplexConfig>,
}

impl Default for VmessInboundConfig {
    fn default() -> Self {
        Self {
            tag: String::new(),
            listen: None,
            listen_port: None,
            uuid: None,
            users: Vec::new(),
            udp: default_udp(),
            tls: None,
            transport: None,
            multiplex: None,
        }
    }
}

impl fmt::Debug for VmessInboundConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VmessInboundConfig")
            .field("tag", &self.tag)
            .field("listen", &self.listen)
            .field("listen_port", &self.listen_port)
            .field("uuid", &self.uuid.as_ref().map(|_| "<redacted>"))
            .field("users", &self.users)
            .field("udp", &self.udp)
            .field("tls", &self.tls)
            .field("transport", &self.transport)
            .field("multiplex", &self.multiplex)
            .finish()
    }
}

impl VmessInboundConfig {
    pub fn listen_addr(&self) -> Result<SocketAddr, String> {
        resolve_listen_addr(&self.tag, self.listen.as_deref(), self.listen_port)
    }

    pub fn effective_users(&self) -> Vec<InboundUser> {
        effective_users_from(&self.users, self.uuid.as_deref(), None, None)
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_tag(&self.tag)?;
        self.listen_addr()?;
        validate_opt_transport(self.transport.as_ref(), &self.tag)?;
        if self.multiplex.is_some() {
            return Err(format!(
                "inbound '{}': multiplex is only supported on vless/trojan/ss",
                self.tag
            ));
        }
        validate_opt_tls(self.tls.as_ref(), &self.tag, false)?;
        if self.effective_users().is_empty() {
            return Err(format!(
                "inbound '{}': vmess requires uuid or users",
                self.tag
            ));
        }
        validate_users(&self.tag, "vmess", &self.users, false)?;
        Ok(())
    }
}

/// Trojan TLS TCP/UDP server inbound (`trojan`).
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrojanInboundConfig {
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
    #[serde(default = "default_udp", skip_serializing_if = "is_true")]
    pub udp: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<InboundTlsConfig>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::node::wire::deser_transport_wire_opt",
        serialize_with = "crate::node::wire::ser_transport_wire_opt"
    )]
    pub transport: Option<crate::node::StreamTransportOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multiplex: Option<InboundMultiplexConfig>,
}

impl Default for TrojanInboundConfig {
    fn default() -> Self {
        Self {
            tag: String::new(),
            listen: None,
            listen_port: None,
            password: None,
            users: Vec::new(),
            udp: default_udp(),
            tls: None,
            transport: None,
            multiplex: None,
        }
    }
}

impl fmt::Debug for TrojanInboundConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrojanInboundConfig")
            .field("tag", &self.tag)
            .field("listen", &self.listen)
            .field("listen_port", &self.listen_port)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("users", &self.users)
            .field("udp", &self.udp)
            .field("tls", &self.tls)
            .field("transport", &self.transport)
            .field("multiplex", &self.multiplex)
            .finish()
    }
}

impl TrojanInboundConfig {
    pub fn listen_addr(&self) -> Result<SocketAddr, String> {
        resolve_listen_addr(&self.tag, self.listen.as_deref(), self.listen_port)
    }

    pub fn effective_users(&self) -> Vec<InboundUser> {
        effective_users_from(&self.users, self.password.as_deref(), None, None)
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_tag(&self.tag)?;
        self.listen_addr()?;
        validate_opt_transport(self.transport.as_ref(), &self.tag)?;
        if self.transport.is_none() {
            validate_opt_tls_required(self.tls.as_ref(), &self.tag, true)?;
        } else {
            validate_opt_tls(self.tls.as_ref(), &self.tag, false)?;
        }
        if self.effective_users().is_empty() {
            return Err(format!(
                "inbound '{}': trojan requires password or users",
                self.tag
            ));
        }
        validate_users(&self.tag, "trojan", &self.users, false)?;
        Ok(())
    }
}
