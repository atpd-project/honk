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
    pub credential: String,
    #[serde(default)]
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

/// Configuration for one server inbound listener in `inbound { <name> { ... } }`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundConfig {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: InboundType,
    pub listen: String,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(default)]
    pub flow: Option<String>,
    #[serde(default = "default_udp")]
    pub udp: bool,
    #[serde(default)]
    pub tls_cert: Option<String>,
    #[serde(default)]
    pub tls_key: Option<String>,
    #[serde(default)]
    pub reality_dest: Option<String>,
    #[serde(default)]
    pub reality_private_key: Option<String>,
    #[serde(default)]
    pub reality_short_ids: Vec<String>,
    #[serde(default)]
    pub reality_server_names: Vec<String>,
    #[serde(default)]
    pub version: Option<u8>,
    #[serde(default)]
    pub snell_mode: Option<String>,
    #[serde(default)]
    pub handshake_dest: Option<String>,
    #[serde(default)]
    pub inner_dest: Option<String>,
    /// Multi-user credentials (`user: 'name:password_or_uuid[:flow]'`).
    #[serde(default)]
    pub users: Vec<InboundUser>,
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
                    "name": "local_mixed",
                    "type": "mixed",
                    "listen": "127.0.0.1:7890"
                },
                {
                    "name": "ss_in",
                    "type": "ss",
                    "listen": "0.0.0.0:18388",
                    "method": "aes-128-gcm",
                    "password": "secret",
                    "udp": true
                },
                {
                    "name": "hy2_in",
                    "type": "hysteria2",
                    "listen": "0.0.0.0:18443",
                    "password": "hy2-password",
                    "tls_cert": "/tmp/cert.pem",
                    "tls_key": "/tmp/key.pem"
                },
                {
                    "name": "vless_in",
                    "type": "vless",
                    "listen": "0.0.0.0:1443",
                    "uuid": "11111111-2222-3333-4444-555555555555",
                    "flow": "xtls-rprx-vision",
                    "tls_cert": "/tmp/cert.pem",
                    "tls_key": "/tmp/key.pem"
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
}
