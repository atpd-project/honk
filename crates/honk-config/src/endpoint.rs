//! Bidirectional L3 Endpoint configuration (`"endpoints"` section).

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
    /// Tailscale / Headscale mesh endpoint (`honk-tailscale`).
    Tailscale,
}

impl EndpointType {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "wireguard" | "wg" => Some(Self::WireGuard),
            "masque" | "connect-ip" => Some(Self::Masque),
            "tailscale" | "ts" => Some(Self::Tailscale),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::WireGuard => "wireguard",
            Self::Masque => "masque",
            Self::Tailscale => "tailscale",
        }
    }
}

/// Static peer entry for a `wireguard` endpoint (`peer: <pub_b64>[@<endpoint>][/<allowed_ips>]`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

/// TLS certificate configuration for a MASQUE endpoint.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EndpointTlsConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_path: Option<String>,
}

/// Native WireGuard endpoint configuration.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireGuardEndpointConfig {
    pub tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    #[serde(
        default,
        alias = "local_address",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_address_list"
    )]
    pub address: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<EndpointPeer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advertise_routes: Vec<String>,
}

impl fmt::Debug for WireGuardEndpointConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireGuardEndpointConfig")
            .field("tag", &self.tag)
            .field("listen", &self.listen)
            .field("listen_port", &self.listen_port)
            .field("address", &self.address)
            .field(
                "private_key",
                &self.private_key.as_ref().map(|_| "<redacted>"),
            )
            .field("peers", &self.peers)
            .field("mtu", &self.mtu)
            .field("advertise_routes", &self.advertise_routes)
            .finish()
    }
}

impl WireGuardEndpointConfig {
    pub fn listen_addr(&self) -> Result<SocketAddr, String> {
        resolve_listen_addr(&self.tag, self.listen.as_deref(), self.listen_port)
    }

    pub fn effective_mtu(&self) -> u16 {
        self.mtu.unwrap_or(1280)
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_common_endpoint(&self.tag, self.mtu, &self.address)?;
        self.listen_addr()?;
        let priv_key = self
            .private_key
            .as_deref()
            .ok_or_else(|| format!("endpoint '{}': wireguard requires private_key", self.tag))?;
        if decode_wireguard_key(priv_key).is_none() {
            return Err(format!(
                "endpoint '{}': invalid wireguard private_key (expected 32-byte base64)",
                self.tag
            ));
        }
        if self.peers.is_empty() {
            return Err(format!(
                "endpoint '{}': wireguard requires at least one peer",
                self.tag
            ));
        }
        for peer in &self.peers {
            if decode_wireguard_key(&peer.public_key).is_none() {
                return Err(format!(
                    "endpoint '{}': invalid peer public_key '{}'",
                    self.tag, peer.public_key
                ));
            }
            if let Some(psk) = peer.preshared_key.as_deref()
                && decode_wireguard_key(psk).is_none()
            {
                return Err(format!(
                    "endpoint '{}': invalid peer preshared_key",
                    self.tag
                ));
            }
        }
        Ok(())
    }
}

/// Native MASQUE (`CONNECT-IP`) HTTP/3 server endpoint configuration.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MasqueEndpointConfig {
    pub tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    #[serde(
        default,
        alias = "local_address",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_address_list"
    )]
    pub address: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advertise_routes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<EndpointTlsConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

impl fmt::Debug for MasqueEndpointConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MasqueEndpointConfig")
            .field("tag", &self.tag)
            .field("listen", &self.listen)
            .field("listen_port", &self.listen_port)
            .field("address", &self.address)
            .field("mtu", &self.mtu)
            .field("advertise_routes", &self.advertise_routes)
            .field("tls", &self.tls)
            .field("path", &self.path)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl MasqueEndpointConfig {
    pub fn listen_addr(&self) -> Result<SocketAddr, String> {
        resolve_listen_addr(&self.tag, self.listen.as_deref(), self.listen_port)
    }

    pub fn effective_mtu(&self) -> u16 {
        self.mtu.unwrap_or(1280)
    }

    pub fn tls_cert(&self) -> Option<&str> {
        self.tls
            .as_ref()
            .and_then(|tls| tls.certificate_path.as_deref())
    }

    pub fn tls_key(&self) -> Option<&str> {
        self.tls.as_ref().and_then(|tls| tls.key_path.as_deref())
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_common_endpoint(&self.tag, self.mtu, &self.address)?;
        self.listen_addr()?;
        if self.tls_cert().is_none() || self.tls_key().is_none() {
            return Err(format!(
                "endpoint '{}': masque server requires tls.certificate_path and tls.key_path",
                self.tag
            ));
        }
        Ok(())
    }
}

/// Configuration for one bidirectional L3 endpoint in `"endpoints"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum EndpointConfig {
    #[serde(rename = "wireguard", alias = "wg")]
    WireGuard(WireGuardEndpointConfig),
    #[serde(rename = "masque", alias = "connect-ip")]
    Masque(MasqueEndpointConfig),
    #[serde(rename = "tailscale", alias = "ts")]
    Tailscale(Box<crate::tailscale::TailscaleConfig>),
}

impl EndpointConfig {
    pub fn from_tailscale(ts: crate::tailscale::TailscaleConfig) -> Self {
        Self::Tailscale(Box::new(ts))
    }

    pub fn tag(&self) -> &str {
        match self {
            Self::WireGuard(wg) => &wg.tag,
            Self::Masque(mq) => &mq.tag,
            Self::Tailscale(ts) => &ts.name,
        }
    }

    pub fn kind(&self) -> EndpointType {
        match self {
            Self::WireGuard(_) => EndpointType::WireGuard,
            Self::Masque(_) => EndpointType::Masque,
            Self::Tailscale(_) => EndpointType::Tailscale,
        }
    }

    pub fn listen_addr(&self) -> Result<SocketAddr, String> {
        match self {
            Self::WireGuard(wg) => wg.listen_addr(),
            Self::Masque(mq) => mq.listen_addr(),
            Self::Tailscale(ts) => Err(format!(
                "tailscale endpoint '{}' does not configure a listen address",
                ts.name
            )),
        }
    }

    pub fn effective_mtu(&self) -> u16 {
        match self {
            Self::WireGuard(wg) => wg.effective_mtu(),
            Self::Masque(mq) => mq.effective_mtu(),
            Self::Tailscale(_) => 1280,
        }
    }

    pub fn as_tailscale(&self) -> Option<&crate::tailscale::TailscaleConfig> {
        match self {
            Self::Tailscale(ts) => Some(ts),
            _ => None,
        }
    }

    pub fn as_tailscale_mut(&mut self) -> Option<&mut crate::tailscale::TailscaleConfig> {
        match self {
            Self::Tailscale(ts) => Some(ts),
            _ => None,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::WireGuard(wg) => wg.validate(),
            Self::Masque(mq) => mq.validate(),
            Self::Tailscale(ts) => {
                if ts.name.trim().is_empty() {
                    return Err("endpoint name must not be empty".to_owned());
                }
                Ok(())
            }
        }
    }
}

fn validate_common_endpoint(tag: &str, mtu: Option<u16>, address: &[String]) -> Result<(), String> {
    if tag.trim().is_empty() {
        return Err("endpoint name must not be empty".to_owned());
    }
    if let Some(mtu) = mtu
        && !(1280..=9000).contains(&mtu)
    {
        return Err(format!(
            "endpoint '{tag}': mtu must be between 1280 and 9000"
        ));
    }
    for addr in address {
        if parse_wireguard_local_ip(addr).is_none() {
            return Err(format!("endpoint '{tag}': invalid local_address '{addr}'"));
        }
    }
    Ok(())
}

fn resolve_listen_addr(
    tag: &str,
    listen: Option<&str>,
    listen_port: Option<u16>,
) -> Result<SocketAddr, String> {
    match (listen.map(str::trim).filter(|s| !s.is_empty()), listen_port) {
        (Some(addr), Some(port)) => {
            if let Ok(sa) = addr.parse::<SocketAddr>() {
                return Ok(sa);
            }
            let combined = if addr.contains(':') && !addr.starts_with('[') {
                format!("[{addr}]:{port}")
            } else {
                format!("{addr}:{port}")
            };
            combined
                .parse::<SocketAddr>()
                .map_err(|_| format!("endpoint '{tag}': invalid listen address '{combined}'"))
        }
        (Some(addr), None) => addr
            .parse::<SocketAddr>()
            .map_err(|_| format!("endpoint '{tag}': invalid listen address '{addr}'")),
        (None, Some(port)) => Ok(SocketAddr::from(([0, 0, 0, 0], port))),
        (None, None) => Err(format!("endpoint '{tag}': missing listen address")),
    }
}

fn deser_address_list<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    struct AddressListVisitor;

    impl<'de> serde::de::Visitor<'de> for AddressListVisitor {
        type Value = Vec<String>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a string, string array, or null")
        }

        fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }

        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }

        fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<Self::Value, E> {
            Ok(s.split(',')
                .map(|item| item.trim().to_owned())
                .filter(|item| !item.is_empty())
                .collect())
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let mut out = Vec::new();
            while let Some(item) = seq.next_element::<String>()? {
                out.push(item.trim().to_owned());
            }
            Ok(out)
        }
    }

    d.deserialize_any(AddressListVisitor)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_endpoint_section_wireguard_and_masque() {
        let json = r#"{
            "endpoints": [
                {
                    "tag": "wg_hub",
                    "type": "wireguard",
                    "listen": "0.0.0.0:51820",
                    "address": ["10.66.0.1/24", "fd00:66::1/64"],
                    "private_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                    "peers": [
                        {
                            "public_key": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="
                        }
                    ],
                    "mtu": 1420
                },
                {
                    "tag": "masque_srv",
                    "type": "masque",
                    "listen": "0.0.0.0",
                    "listen_port": 8443,
                    "address": ["10.77.0.1/24"],
                    "tls": {
                        "certificate_path": "/tmp/cert.pem",
                        "key_path": "/tmp/key.pem"
                    },
                    "username": "alice",
                    "password": "secret"
                }
            ]
        }"#;
        let cfg = crate::Config::from_json_str(json).expect("parse endpoint section");
        assert_eq!(cfg.endpoints.len(), 2);
        assert_eq!(cfg.endpoints[0].kind(), EndpointType::WireGuard);
        match &cfg.endpoints[0] {
            EndpointConfig::WireGuard(wg) => assert_eq!(wg.peers.len(), 1),
            other => panic!("expected WireGuard, got {other:?}"),
        }
        assert_eq!(cfg.endpoints[1].kind(), EndpointType::Masque);
        assert_eq!(
            cfg.endpoints[1].listen_addr().unwrap(),
            "0.0.0.0:8443".parse::<SocketAddr>().unwrap()
        );
        for ep in &cfg.endpoints {
            ep.validate().expect("valid endpoint");
        }
        let dbg = format!("{:?}", cfg.endpoints[1]);
        assert!(!dbg.contains("secret"));
    }

    #[test]
    fn endpoint_rejects_cross_type_and_unknown_fields() {
        let bad_cases = [
            r#"{"tag":"wg","type":"wireguard","listen":"0.0.0.0:51820","tls":{"certificate_path":"/tmp/c.pem"}}"#,
            r#"{"tag":"m","type":"masque","listen":"0.0.0.0:8443","private_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}"#,
            r#"{"tag":"m","type":"masque","listen":"0.0.0.0:8443","tls":{"unknown":true}}"#,
        ];
        for raw in bad_cases {
            assert!(
                serde_json::from_str::<EndpointConfig>(raw).is_err(),
                "expected rejection for {raw}"
            );
        }
    }
}
