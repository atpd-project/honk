//! Bidirectional L3 Endpoint configuration (`endpoint { ... }` section).

use std::fmt;
use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

use crate::node::{decode_wireguard_key, parse_wireguard_local_ip};

/// Supported bidirectional L3 endpoint types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EndpointType {
    /// WireGuard multi-peer bidirectional L3 endpoint (`gotatun` + `ShardedNetstack`).
    WireGuard,
    /// RFC 9484 MASQUE (`CONNECT-IP`) HTTP/3 server endpoint.
    Masque,
}

impl EndpointType {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "wireguard" | "wg" => Some(Self::WireGuard),
            "masque" | "connect-ip" => Some(Self::Masque),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::WireGuard => "wireguard",
            Self::Masque => "masque",
        }
    }
}

/// Static peer entry for a `wireguard` endpoint (`peer: <pub_b64>[@<endpoint>][/<allowed_ips>]`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointPeer {
    pub public_key: String,
    #[serde(default)]
    pub preshared_key: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub allowed_ips: Vec<String>,
    #[serde(default)]
    pub persistent_keepalive: Option<u16>,
}

impl fmt::Debug for EndpointPeer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EndpointPeer")
            .field("public_key", &self.public_key)
            .field(
                "preshared_key",
                &self.preshared_key.as_ref().map(|_| "<redacted>"),
            )
            .field("endpoint", &self.endpoint)
            .field("allowed_ips", &self.allowed_ips)
            .field("persistent_keepalive", &self.persistent_keepalive)
            .finish()
    }
}

/// Configuration for one bidirectional L3 endpoint in `endpoint { <name> { ... } }`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointConfig {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: EndpointType,
    pub listen: String,
    #[serde(default)]
    pub local_address: Vec<String>,
    #[serde(default)]
    pub private_key: Option<String>,
    #[serde(default)]
    pub peers: Vec<EndpointPeer>,
    #[serde(default)]
    pub mtu: Option<u16>,
    #[serde(default)]
    pub advertise_routes: Vec<String>,
    #[serde(default)]
    pub tls_cert: Option<String>,
    #[serde(default)]
    pub tls_key: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
}

impl fmt::Debug for EndpointConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EndpointConfig")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("listen", &self.listen)
            .field("local_address", &self.local_address)
            .field(
                "private_key",
                &self.private_key.as_ref().map(|_| "<redacted>"),
            )
            .field("peers", &self.peers)
            .field("mtu", &self.mtu)
            .field("advertise_routes", &self.advertise_routes)
            .field("tls_cert", &self.tls_cert)
            .field("tls_key", &self.tls_key)
            .field("path", &self.path)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl EndpointConfig {
    pub fn listen_addr(&self) -> Result<SocketAddr, String> {
        self.listen
            .trim()
            .parse::<SocketAddr>()
            .map_err(|_| format!("invalid endpoint listen address '{}'", self.listen))
    }

    pub fn effective_mtu(&self) -> u16 {
        self.mtu.unwrap_or(1280)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("endpoint name must not be empty".to_owned());
        }
        self.listen_addr()?;
        if let Some(mtu) = self.mtu
            && !(1280..=9000).contains(&mtu)
        {
            return Err(format!(
                "endpoint '{}': mtu must be between 1280 and 9000",
                self.name
            ));
        }
        for addr in &self.local_address {
            if parse_wireguard_local_ip(addr).is_none() {
                return Err(format!(
                    "endpoint '{}': invalid local_address '{addr}'",
                    self.name
                ));
            }
        }
        match self.kind {
            EndpointType::WireGuard => {
                let priv_key = self.private_key.as_deref().ok_or_else(|| {
                    format!("endpoint '{}': wireguard requires private_key", self.name)
                })?;
                if decode_wireguard_key(priv_key).is_none() {
                    return Err(format!(
                        "endpoint '{}': invalid wireguard private_key (expected 32-byte base64)",
                        self.name
                    ));
                }
                if self.peers.is_empty() {
                    return Err(format!(
                        "endpoint '{}': wireguard requires at least one peer",
                        self.name
                    ));
                }
                for peer in &self.peers {
                    if decode_wireguard_key(&peer.public_key).is_none() {
                        return Err(format!(
                            "endpoint '{}': invalid peer public_key '{}'",
                            self.name, peer.public_key
                        ));
                    }
                    if let Some(psk) = peer.preshared_key.as_deref()
                        && decode_wireguard_key(psk).is_none()
                    {
                        return Err(format!(
                            "endpoint '{}': invalid peer preshared_key",
                            self.name
                        ));
                    }
                }
                Ok(())
            }
            EndpointType::Masque => {
                if self.tls_cert.is_none() || self.tls_key.is_none() {
                    return Err(format!(
                        "endpoint '{}': masque server requires tls_cert and tls_key",
                        self.name
                    ));
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_endpoint_section_wireguard_and_masque() {
        let json = r#"{
            "endpoints": [
                {
                    "name": "wg_hub",
                    "type": "wireguard",
                    "listen": "0.0.0.0:51820",
                    "local_address": ["10.66.0.1/24", "fd00:66::1/64"],
                    "private_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                    "peers": [
                        {
                            "public_key": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="
                        }
                    ],
                    "mtu": 1420
                },
                {
                    "name": "masque_srv",
                    "type": "masque",
                    "listen": "0.0.0.0:8443",
                    "local_address": ["10.77.0.1/24"],
                    "tls_cert": "/tmp/cert.pem",
                    "tls_key": "/tmp/key.pem",
                    "username": "alice",
                    "password": "secret"
                }
            ]
        }"#;
        let cfg = crate::Config::from_json_str(json).expect("parse endpoint section");
        assert_eq!(cfg.endpoints.len(), 2);
        assert_eq!(cfg.endpoints[0].kind, EndpointType::WireGuard);
        assert_eq!(cfg.endpoints[0].peers.len(), 1);
        assert_eq!(cfg.endpoints[1].kind, EndpointType::Masque);
        for ep in &cfg.endpoints {
            ep.validate().expect("valid endpoint");
        }
        let dbg = format!("{:?}", cfg.endpoints[1]);
        assert!(!dbg.contains("secret"));
    }
}
