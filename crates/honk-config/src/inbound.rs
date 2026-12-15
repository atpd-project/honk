//! Server inbound listener configuration (`inbound { ... }` section).

use std::fmt;
use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

/// Supported server inbound protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InboundType {
    /// Combined SOCKS5 + HTTP proxy listener.
    Mixed,
    /// Shadowsocks AEAD TCP/UDP server.
    SS,
    /// Hysteria2 QUIC/HTTP3 server.
    Hysteria2,
    /// VLESS TCP/UDP (optional TLS / REALITY) server.
    VLess,
    /// Trojan TLS TCP/UDP server.
    Trojan,
    /// Snell v4 / v6 TCP server.
    Snell,
    /// ShadowTLS v3 handshake-relay wrapper server.
    ShadowTls,
}

impl InboundType {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "mixed" | "socks5" | "http" => Some(Self::Mixed),
            "ss" | "shadowsocks" => Some(Self::SS),
            "hysteria2" | "hy2" => Some(Self::Hysteria2),
            "vless" => Some(Self::VLess),
            "trojan" => Some(Self::Trojan),
            "snell" => Some(Self::Snell),
            "shadowtls" | "shadow-tls" => Some(Self::ShadowTls),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mixed => "mixed",
            Self::SS => "ss",
            Self::Hysteria2 => "hysteria2",
            Self::VLess => "vless",
            Self::Trojan => "trojan",
            Self::Snell => "snell",
            Self::ShadowTls => "shadowtls",
        }
    }
}

/// A named user credential entry for multi-user inbounds (modeled after sing-box `users`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundUser {
    pub name: String,
    #[serde(alias = "password", alias = "uuid")]
    pub credential: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
}

impl fmt::Debug for InboundUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboundUser")
            .field("name", &self.name)
            .field("credential", &"<redacted>")
            .field("flow", &self.flow)
            .finish()
    }
}

/// Configuration for one server inbound listener in `"inbounds"`.
#[derive(Clone, PartialEq, Eq)]
pub struct InboundConfig {
    pub name: String,
    pub kind: InboundType,
    pub listen: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub method: Option<String>,
    pub uuid: Option<String>,
    pub flow: Option<String>,
    pub udp: bool,
    pub tls_cert: Option<String>,
    pub tls_key: Option<String>,
    pub reality_dest: Option<String>,
    pub reality_private_key: Option<String>,
    pub reality_short_ids: Vec<String>,
    pub reality_server_names: Vec<String>,
    pub version: Option<u8>,
    pub snell_mode: Option<String>,
    pub handshake_dest: Option<String>,
    pub inner_dest: Option<String>,
    /// Multi-user credentials (`users`).
    pub users: Vec<InboundUser>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct WireInboundRealityHandshake {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    server_port: Option<u16>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct WireInboundReality {
    #[serde(default)]
    enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    handshake: Option<WireInboundRealityHandshake>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    private_key: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    short_id: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct WireInboundTls {
    #[serde(default)]
    enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    certificate_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key_path: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_server_names"
    )]
    server_name: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reality: Option<WireInboundReality>,
}

fn deser_server_names<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    let val = Option::<serde_json::Value>::deserialize(d)?;
    match val {
        None | Some(serde_json::Value::Null) => Ok(Vec::new()),
        Some(serde_json::Value::String(s)) => Ok(vec![s]),
        Some(serde_json::Value::Array(items)) => items
            .into_iter()
            .map(|v| {
                v.as_str().map(str::to_owned).ok_or_else(|| {
                    serde::de::Error::custom("server_name array must contain strings")
                })
            })
            .collect(),
        _ => Err(serde::de::Error::custom(
            "server_name must be string or array",
        )),
    }
}

macro_rules! define_inbound_wire {
    (
        struct $name:ident {
            $(
                $(#[$field_meta:meta])*
                $field:ident : $ty:ty
            ),* $(,)?
        }
    ) => {
        #[derive(Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        struct $name {
            tag: String,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            listen: Option<String>,
            #[serde(default, skip_serializing)]
            listen_port: Option<u16>,
            $(
                $(#[$field_meta])*
                $field: $ty,
            )*
        }
    };
}

define_inbound_wire! {
    struct MixedInboundWire {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        users: Vec<InboundUser>,
        #[serde(default = "default_udp", skip_serializing_if = "is_true")]
        udp: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tls: Option<WireInboundTls>,
    }
}

define_inbound_wire! {
    struct SsInboundWire {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        method: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        users: Vec<InboundUser>,
        #[serde(default = "default_udp", skip_serializing_if = "is_true")]
        udp: bool,
    }
}

define_inbound_wire! {
    struct Hysteria2InboundWire {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        users: Vec<InboundUser>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tls: Option<WireInboundTls>,
    }
}

define_inbound_wire! {
    struct VlessInboundWire {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        uuid: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        flow: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        users: Vec<InboundUser>,
        #[serde(default = "default_udp", skip_serializing_if = "is_true")]
        udp: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tls: Option<WireInboundTls>,
    }
}

define_inbound_wire! {
    struct TrojanInboundWire {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        users: Vec<InboundUser>,
        #[serde(default = "default_udp", skip_serializing_if = "is_true")]
        udp: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tls: Option<WireInboundTls>,
    }
}

define_inbound_wire! {
    struct SnellInboundWire {
        #[serde(default, alias = "psk", skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        version: Option<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        snell_mode: Option<String>,
        #[serde(default = "default_udp", skip_serializing_if = "is_true")]
        udp: bool,
    }
}

define_inbound_wire! {
    struct ShadowTlsInboundWire {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        users: Vec<InboundUser>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        handshake_dest: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        inner_dest: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        version: Option<u8>,
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type")]
enum InboundWire {
    #[serde(rename = "mixed", alias = "socks", alias = "socks5", alias = "http")]
    Mixed(MixedInboundWire),
    #[serde(rename = "ss", alias = "shadowsocks")]
    Ss(SsInboundWire),
    #[serde(rename = "hysteria2", alias = "hy2")]
    Hysteria2(Hysteria2InboundWire),
    #[serde(rename = "vless")]
    Vless(VlessInboundWire),
    #[serde(rename = "trojan")]
    Trojan(TrojanInboundWire),
    #[serde(rename = "snell")]
    Snell(SnellInboundWire),
    #[serde(rename = "shadowtls", alias = "shadow-tls")]
    ShadowTls(ShadowTlsInboundWire),
}

fn is_true(v: &bool) -> bool {
    *v
}

fn resolve_listen<E: serde::de::Error>(
    listen: Option<String>,
    listen_port: Option<u16>,
) -> Result<String, E> {
    match (listen, listen_port) {
        (Some(addr), Some(port)) if addr.parse::<SocketAddr>().is_err() => {
            if addr.contains(':') && !addr.starts_with('[') {
                Ok(format!("[{addr}]:{port}"))
            } else {
                Ok(format!("{addr}:{port}"))
            }
        }
        (Some(addr), _) => Ok(addr),
        (None, Some(port)) => Ok(format!("0.0.0.0:{port}")),
        (None, None) => Err(E::missing_field("listen")),
    }
}

type UnpackedInboundTls = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Vec<String>,
    Vec<String>,
);

fn unpack_inbound_tls(tls: Option<WireInboundTls>) -> UnpackedInboundTls {
    let Some(tls) = tls else {
        return (None, None, None, None, Vec::new(), Vec::new());
    };
    let tls_cert = tls.certificate_path;
    let tls_key = tls.key_path;
    let reality_server_names = tls.server_name;
    let mut reality_dest = None;
    let mut reality_private_key = None;
    let mut reality_short_ids = Vec::new();
    if let Some(reality) = tls.reality
        && (reality.enabled || reality.private_key.is_some() || reality.handshake.is_some())
    {
        reality_private_key = reality.private_key;
        reality_short_ids = reality.short_id;
        if let Some(hs) = reality.handshake
            && let Some(server) = hs.server
        {
            let port = hs.server_port.unwrap_or(443);
            reality_dest = Some(if server.contains(':') && !server.starts_with('[') {
                format!("[{server}]:{port}")
            } else {
                format!("{server}:{port}")
            });
        }
    }
    (
        tls_cert,
        tls_key,
        reality_dest,
        reality_private_key,
        reality_short_ids,
        reality_server_names,
    )
}

impl Serialize for InboundConfig {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let reality = (self.reality_dest.is_some()
            || self.reality_private_key.is_some()
            || !self.reality_short_ids.is_empty())
        .then(|| {
            let handshake = self.reality_dest.as_deref().map(|dest| {
                if let Ok(addr) = dest.parse::<SocketAddr>() {
                    WireInboundRealityHandshake {
                        server: Some(addr.ip().to_string()),
                        server_port: Some(addr.port()),
                    }
                } else if let Some((h, p)) = dest.rsplit_once(':')
                    && let Ok(port) = p.parse::<u16>()
                {
                    WireInboundRealityHandshake {
                        server: Some(h.trim_matches(|c| c == '[' || c == ']').to_owned()),
                        server_port: Some(port),
                    }
                } else {
                    WireInboundRealityHandshake {
                        server: Some(dest.to_owned()),
                        server_port: None,
                    }
                }
            });
            WireInboundReality {
                enabled: true,
                handshake,
                private_key: self.reality_private_key.clone(),
                short_id: self.reality_short_ids.clone(),
            }
        });
        let tls = (self.tls_cert.is_some()
            || self.tls_key.is_some()
            || !self.reality_server_names.is_empty()
            || reality.is_some())
        .then(|| WireInboundTls {
            enabled: true,
            certificate_path: self.tls_cert.clone(),
            key_path: self.tls_key.clone(),
            server_name: self.reality_server_names.clone(),
            reality,
        });
        let wire = match self.kind {
            InboundType::Mixed => InboundWire::Mixed(MixedInboundWire {
                tag: self.name.clone(),
                listen: Some(self.listen.clone()),
                listen_port: None,
                username: self.username.clone(),
                password: self.password.clone(),
                users: self.users.clone(),
                udp: self.udp,
                tls,
            }),
            InboundType::SS => InboundWire::Ss(SsInboundWire {
                tag: self.name.clone(),
                listen: Some(self.listen.clone()),
                listen_port: None,
                method: self.method.clone(),
                password: self.password.clone(),
                users: self.users.clone(),
                udp: self.udp,
            }),
            InboundType::Hysteria2 => InboundWire::Hysteria2(Hysteria2InboundWire {
                tag: self.name.clone(),
                listen: Some(self.listen.clone()),
                listen_port: None,
                password: self.password.clone(),
                users: self.users.clone(),
                tls,
            }),
            InboundType::VLess => InboundWire::Vless(VlessInboundWire {
                tag: self.name.clone(),
                listen: Some(self.listen.clone()),
                listen_port: None,
                uuid: self.uuid.clone(),
                flow: self.flow.clone(),
                users: self.users.clone(),
                udp: self.udp,
                tls,
            }),
            InboundType::Trojan => InboundWire::Trojan(TrojanInboundWire {
                tag: self.name.clone(),
                listen: Some(self.listen.clone()),
                listen_port: None,
                password: self.password.clone(),
                users: self.users.clone(),
                udp: self.udp,
                tls,
            }),
            InboundType::Snell => InboundWire::Snell(SnellInboundWire {
                tag: self.name.clone(),
                listen: Some(self.listen.clone()),
                listen_port: None,
                password: self.password.clone(),
                version: self.version,
                snell_mode: self.snell_mode.clone(),
                udp: self.udp,
            }),
            InboundType::ShadowTls => InboundWire::ShadowTls(ShadowTlsInboundWire {
                tag: self.name.clone(),
                listen: Some(self.listen.clone()),
                listen_port: None,
                password: self.password.clone(),
                users: self.users.clone(),
                handshake_dest: self.handshake_dest.clone(),
                inner_dest: self.inner_dest.clone(),
                version: self.version,
            }),
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for InboundConfig {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut cfg = Self {
            name: String::new(),
            kind: InboundType::Mixed,
            listen: String::new(),
            username: None,
            password: None,
            method: None,
            uuid: None,
            flow: None,
            udp: default_udp(),
            tls_cert: None,
            tls_key: None,
            reality_dest: None,
            reality_private_key: None,
            reality_short_ids: Vec::new(),
            reality_server_names: Vec::new(),
            version: None,
            snell_mode: None,
            handshake_dest: None,
            inner_dest: None,
            users: Vec::new(),
        };
        let tls = match InboundWire::deserialize(deserializer)? {
            InboundWire::Mixed(w) => {
                cfg.name = w.tag;
                cfg.kind = InboundType::Mixed;
                cfg.listen = resolve_listen(w.listen, w.listen_port)?;
                cfg.username = w.username;
                cfg.password = w.password;
                cfg.users = w.users;
                cfg.udp = w.udp;
                w.tls
            }
            InboundWire::Ss(w) => {
                cfg.name = w.tag;
                cfg.kind = InboundType::SS;
                cfg.listen = resolve_listen(w.listen, w.listen_port)?;
                cfg.method = w.method;
                cfg.password = w.password;
                cfg.users = w.users;
                cfg.udp = w.udp;
                None
            }
            InboundWire::Hysteria2(w) => {
                cfg.name = w.tag;
                cfg.kind = InboundType::Hysteria2;
                cfg.listen = resolve_listen(w.listen, w.listen_port)?;
                cfg.password = w.password;
                cfg.users = w.users;
                w.tls
            }
            InboundWire::Vless(w) => {
                cfg.name = w.tag;
                cfg.kind = InboundType::VLess;
                cfg.listen = resolve_listen(w.listen, w.listen_port)?;
                cfg.uuid = w.uuid;
                cfg.flow = w.flow;
                cfg.users = w.users;
                cfg.udp = w.udp;
                w.tls
            }
            InboundWire::Trojan(w) => {
                cfg.name = w.tag;
                cfg.kind = InboundType::Trojan;
                cfg.listen = resolve_listen(w.listen, w.listen_port)?;
                cfg.password = w.password;
                cfg.users = w.users;
                cfg.udp = w.udp;
                w.tls
            }
            InboundWire::Snell(w) => {
                cfg.name = w.tag;
                cfg.kind = InboundType::Snell;
                cfg.listen = resolve_listen(w.listen, w.listen_port)?;
                cfg.password = w.password;
                cfg.version = w.version;
                cfg.snell_mode = w.snell_mode;
                cfg.udp = w.udp;
                None
            }
            InboundWire::ShadowTls(w) => {
                cfg.name = w.tag;
                cfg.kind = InboundType::ShadowTls;
                cfg.listen = resolve_listen(w.listen, w.listen_port)?;
                cfg.password = w.password;
                cfg.users = w.users;
                cfg.handshake_dest = w.handshake_dest;
                cfg.inner_dest = w.inner_dest;
                cfg.version = w.version;
                None
            }
        };
        let (
            tls_cert,
            tls_key,
            reality_dest,
            reality_private_key,
            reality_short_ids,
            reality_server_names,
        ) = unpack_inbound_tls(tls);
        cfg.tls_cert = tls_cert;
        cfg.tls_key = tls_key;
        cfg.reality_dest = reality_dest;
        cfg.reality_private_key = reality_private_key;
        cfg.reality_short_ids = reality_short_ids;
        cfg.reality_server_names = reality_server_names;
        Ok(cfg)
    }
}

fn default_udp() -> bool {
    true
}

impl fmt::Debug for InboundConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboundConfig")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("listen", &self.listen)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("method", &self.method)
            .field("uuid", &self.uuid.as_ref().map(|_| "<redacted>"))
            .field("flow", &self.flow)
            .field("udp", &self.udp)
            .field("tls_cert", &self.tls_cert)
            .field("tls_key", &self.tls_key)
            .field("reality_dest", &self.reality_dest)
            .field(
                "reality_private_key",
                &self.reality_private_key.as_ref().map(|_| "<redacted>"),
            )
            .field("reality_short_ids", &self.reality_short_ids)
            .field("reality_server_names", &self.reality_server_names)
            .field("version", &self.version)
            .field("snell_mode", &self.snell_mode)
            .field("handshake_dest", &self.handshake_dest)
            .field("inner_dest", &self.inner_dest)
            .field("users", &self.users)
            .finish()
    }
}

impl InboundConfig {
    pub fn listen_addr(&self) -> Result<SocketAddr, String> {
        self.listen
            .trim()
            .parse::<SocketAddr>()
            .map_err(|_| format!("invalid listen address '{}'", self.listen))
    }

    /// Returns the effective user list: `self.users` if non-empty, otherwise a
    /// single synthetic user derived from `uuid` / `password` / `username`.
    pub fn effective_users(&self) -> Vec<InboundUser> {
        if !self.users.is_empty() {
            return self.users.clone();
        }
        let cred = match self.kind {
            InboundType::VLess => self.uuid.as_deref(),
            _ => self.password.as_deref(),
        };
        if let Some(c) = cred.map(str::trim).filter(|s| !s.is_empty()) {
            vec![InboundUser {
                name: self
                    .username
                    .clone()
                    .unwrap_or_else(|| "default".to_owned()),
                credential: c.to_owned(),
                flow: self.flow.clone(),
            }]
        } else {
            Vec::new()
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("inbound name must not be empty".to_owned());
        }
        self.listen_addr()?;

        if self.tls_cert.is_some() != self.tls_key.is_some() {
            return Err(format!(
                "inbound '{}': tls_cert and tls_key must both be set or both omitted",
                self.name
            ));
        }

        match self.kind {
            InboundType::Mixed => Ok(()),
            InboundType::SS => {
                let method = self
                    .method
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| format!("inbound '{}': ss requires method", self.name))?;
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
                            "inbound '{}': unsupported ss method '{}'",
                            self.name, method
                        ));
                    }
                }
                if self.password.as_deref().is_none_or(|p| p.trim().is_empty())
                    && self.users.is_empty()
                {
                    return Err(format!(
                        "inbound '{}': ss requires password or users",
                        self.name
                    ));
                }
                Ok(())
            }
            InboundType::Hysteria2 => {
                if self.effective_users().is_empty() {
                    return Err(format!(
                        "inbound '{}': hysteria2 requires password or users",
                        self.name
                    ));
                }
                if self.tls_cert.is_none() || self.tls_key.is_none() {
                    return Err(format!(
                        "inbound '{}': hysteria2 requires tls_cert and tls_key",
                        self.name
                    ));
                }
                Ok(())
            }
            InboundType::VLess => {
                let users = self.effective_users();
                if users.is_empty() {
                    return Err(format!(
                        "inbound '{}': vless requires uuid or users",
                        self.name
                    ));
                }
                for u in &users {
                    if !is_valid_uuid_str(&u.credential) {
                        return Err(format!(
                            "inbound '{}': invalid vless uuid for user '{}'",
                            self.name, u.name
                        ));
                    }
                    if let Some(flow) = u.flow.as_deref().map(str::trim).filter(|s| !s.is_empty())
                        && flow != "xtls-rprx-vision"
                    {
                        return Err(format!(
                            "inbound '{}': unsupported vless flow '{}'",
                            self.name, flow
                        ));
                    }
                }
                if self.reality_dest.is_some() != self.reality_private_key.is_some() {
                    return Err(format!(
                        "inbound '{}': reality_dest and reality_private_key must both be set",
                        self.name
                    ));
                }
                if self.reality_dest.is_some() && self.tls_cert.is_some() {
                    return Err(format!(
                        "inbound '{}': cannot combine REALITY with static tls_cert/tls_key",
                        self.name
                    ));
                }
                Ok(())
            }
            InboundType::Trojan => {
                if self.effective_users().is_empty() {
                    return Err(format!(
                        "inbound '{}': trojan requires password or users",
                        self.name
                    ));
                }
                if self.tls_cert.is_none() || self.tls_key.is_none() {
                    return Err(format!(
                        "inbound '{}': trojan requires tls_cert and tls_key",
                        self.name
                    ));
                }
                Ok(())
            }
            InboundType::Snell => {
                if self.password.as_deref().is_none_or(|p| p.trim().is_empty()) {
                    return Err(format!(
                        "inbound '{}': snell requires password (psk)",
                        self.name
                    ));
                }
                if let Some(ver) = self.version
                    && !matches!(ver, 4 | 6)
                {
                    return Err(format!(
                        "inbound '{}': snell version must be 4 or 6",
                        self.name
                    ));
                }
                Ok(())
            }
            InboundType::ShadowTls => {
                if self.effective_users().is_empty() {
                    return Err(format!(
                        "inbound '{}': shadowtls requires password or users",
                        self.name
                    ));
                }
                if self
                    .handshake_dest
                    .as_deref()
                    .is_none_or(|d| d.trim().is_empty())
                {
                    return Err(format!(
                        "inbound '{}': shadowtls requires handshake_dest",
                        self.name
                    ));
                }
                if self
                    .inner_dest
                    .as_deref()
                    .is_none_or(|d| d.trim().is_empty())
                {
                    return Err(format!(
                        "inbound '{}': shadowtls requires inner_dest",
                        self.name
                    ));
                }
                Ok(())
            }
        }
    }
}

fn is_valid_uuid_str(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_inbound_section_mixed_ss_hy2_vless() {
        let json = r#"{
            "inbounds": [
                {
                    "tag": "local_mixed",
                    "type": "mixed",
                    "listen": "127.0.0.1:7890"
                },
                {
                    "tag": "ss_in",
                    "type": "ss",
                    "listen": "0.0.0.0:18388",
                    "method": "aes-128-gcm",
                    "password": "secret",
                    "udp": true
                },
                {
                    "tag": "hy2_in",
                    "type": "hysteria2",
                    "listen": "0.0.0.0:18443",
                    "password": "hy2-password",
                    "tls": {
                        "certificate_path": "/tmp/cert.pem",
                        "key_path": "/tmp/key.pem"
                    }
                },
                {
                    "tag": "vless_in",
                    "type": "vless",
                    "listen": "0.0.0.0:1443",
                    "uuid": "11111111-2222-3333-4444-555555555555",
                    "flow": "xtls-rprx-vision",
                    "tls": {
                        "certificate_path": "/tmp/cert.pem",
                        "key_path": "/tmp/key.pem"
                    }
                }
            ]
        }"#;
        let cfg = crate::Config::from_json_str(json).expect("parse inbound section");
        assert_eq!(cfg.inbounds.len(), 4);
        assert_eq!(cfg.inbounds[0].kind, InboundType::Mixed);
        assert_eq!(cfg.inbounds[1].kind, InboundType::SS);
        assert_eq!(cfg.inbounds[2].kind, InboundType::Hysteria2);
        assert_eq!(cfg.inbounds[3].kind, InboundType::VLess);
        for ib in &cfg.inbounds {
            ib.validate().expect("valid inbound");
        }
        let dbg = format!("{:?}", cfg.inbounds[1]);
        assert!(!dbg.contains("secret"));
    }

    #[test]
    fn inbound_wire_rejects_cross_protocol_and_unknown_fields() {
        let bad_cases = [
            r#"{"tag":"m","type":"mixed","listen":"127.0.0.1:7890","method":"aes-128-gcm"}"#,
            r#"{"tag":"s","type":"ss","listen":"0.0.0.0:8388","method":"aes-128-gcm","password":"p","tls":{"enabled":true}}"#,
            r#"{"tag":"v","type":"vless","listen":"0.0.0.0:443","uuid":"11111111-2222-3333-4444-555555555555","tls":{"unknown":1}}"#,
        ];
        for raw in bad_cases {
            assert!(
                serde_json::from_str::<InboundConfig>(raw).is_err(),
                "expected rejection for {raw}"
            );
        }
    }
}
