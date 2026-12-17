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

/// Configuration for one bidirectional L3 endpoint in `"endpoints"`.
#[derive(Clone, PartialEq, Eq)]
pub struct EndpointConfig {
    pub name: String,
    pub kind: EndpointType,
    pub listen: String,
    pub local_address: Vec<String>,
    pub private_key: Option<String>,
    pub peers: Vec<EndpointPeer>,
    pub mtu: Option<u16>,
    pub advertise_routes: Vec<String>,
    pub tls_cert: Option<String>,
    pub tls_key: Option<String>,
    pub path: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub tailscale: Option<Box<crate::tailscale::TailscaleConfig>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct WireEndpointTls {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    certificate_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key_path: Option<String>,
}

macro_rules! define_endpoint_wire {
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
            #[serde(
                default,
                alias = "local_address",
                skip_serializing_if = "Vec::is_empty",
                deserialize_with = "deser_address_list"
            )]
            address: Vec<String>,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            mtu: Option<u16>,
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            advertise_routes: Vec<String>,
            $(
                $(#[$field_meta])*
                $field: $ty,
            )*
        }
    };
}

define_endpoint_wire! {
    struct WireGuardEndpointWire {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        private_key: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        peers: Vec<EndpointPeer>,
    }
}

define_endpoint_wire! {
    struct MasqueEndpointWire {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tls: Option<WireEndpointTls>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type")]
enum EndpointWire {
    #[serde(rename = "wireguard", alias = "wg")]
    WireGuard(WireGuardEndpointWire),
    #[serde(rename = "masque", alias = "connect-ip")]
    Masque(MasqueEndpointWire),
    #[serde(rename = "tailscale", alias = "ts")]
    Tailscale(Box<crate::tailscale::TailscaleConfig>),
}

#[derive(Serialize)]
struct NativeTailscaleEndpoint<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    #[serde(flatten)]
    tailscale: &'a crate::tailscale::TailscaleConfig,
}

fn deser_address_list<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    let val = Option::<serde_json::Value>::deserialize(d)?;
    match val {
        None | Some(serde_json::Value::Null) => Ok(Vec::new()),
        Some(serde_json::Value::String(s)) => Ok(s
            .split(',')
            .map(|item| item.trim().to_owned())
            .filter(|item| !item.is_empty())
            .collect()),
        Some(serde_json::Value::Array(items)) => items
            .into_iter()
            .map(|v| {
                v.as_str()
                    .map(|s| s.trim().to_owned())
                    .ok_or_else(|| serde::de::Error::custom("address entries must be strings"))
            })
            .collect(),
        _ => Err(serde::de::Error::custom(
            "address must be string or string array",
        )),
    }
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

impl Serialize for EndpointConfig {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = match self.kind {
            EndpointType::WireGuard => EndpointWire::WireGuard(WireGuardEndpointWire {
                tag: self.name.clone(),
                listen: Some(self.listen.clone()),
                listen_port: None,
                address: self.local_address.clone(),
                mtu: self.mtu,
                advertise_routes: self.advertise_routes.clone(),
                private_key: self.private_key.clone(),
                peers: self.peers.clone(),
            }),
            EndpointType::Masque => {
                let tls =
                    (self.tls_cert.is_some() || self.tls_key.is_some()).then(|| WireEndpointTls {
                        certificate_path: self.tls_cert.clone(),
                        key_path: self.tls_key.clone(),
                    });
                EndpointWire::Masque(MasqueEndpointWire {
                    tag: self.name.clone(),
                    listen: Some(self.listen.clone()),
                    listen_port: None,
                    address: self.local_address.clone(),
                    mtu: self.mtu,
                    advertise_routes: self.advertise_routes.clone(),
                    tls,
                    path: self.path.clone(),
                    username: self.username.clone(),
                    password: self.password.clone(),
                })
            }
            EndpointType::Tailscale => {
                if let Some(ts) = self.tailscale.as_deref() {
                    return NativeTailscaleEndpoint {
                        kind: "tailscale",
                        tailscale: ts,
                    }
                    .serialize(serializer);
                }
                let fallback = crate::tailscale::TailscaleConfig {
                    name: self.name.clone(),
                    ..Default::default()
                };
                return NativeTailscaleEndpoint {
                    kind: "tailscale",
                    tailscale: &fallback,
                }
                .serialize(serializer);
            }
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for EndpointConfig {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match EndpointWire::deserialize(deserializer)? {
            EndpointWire::WireGuard(w) => Ok(Self {
                name: w.tag,
                kind: EndpointType::WireGuard,
                listen: resolve_listen(w.listen, w.listen_port)?,
                local_address: w.address,
                private_key: w.private_key,
                peers: w.peers,
                mtu: w.mtu,
                advertise_routes: w.advertise_routes,
                tls_cert: None,
                tls_key: None,
                path: None,
                username: None,
                password: None,
                tailscale: None,
            }),
            EndpointWire::Masque(w) => {
                let (tls_cert, tls_key) = match w.tls {
                    Some(tls) => (tls.certificate_path, tls.key_path),
                    None => (None, None),
                };
                Ok(Self {
                    name: w.tag,
                    kind: EndpointType::Masque,
                    listen: resolve_listen(w.listen, w.listen_port)?,
                    local_address: w.address,
                    private_key: None,
                    peers: Vec::new(),
                    mtu: w.mtu,
                    advertise_routes: w.advertise_routes,
                    tls_cert,
                    tls_key,
                    path: w.path,
                    username: w.username,
                    password: w.password,
                    tailscale: None,
                })
            }
            EndpointWire::Tailscale(ts) => Ok(Self::from_tailscale(*ts)),
        }
    }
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
            .field("tailscale", &self.tailscale)
            .finish()
    }
}

impl EndpointConfig {
    pub fn from_tailscale(ts: crate::tailscale::TailscaleConfig) -> Self {
        Self {
            name: ts.name.clone(),
            kind: EndpointType::Tailscale,
            listen: String::new(),
            local_address: Vec::new(),
            private_key: None,
            peers: Vec::new(),
            mtu: None,
            advertise_routes: Vec::new(),
            tls_cert: None,
            tls_key: None,
            path: None,
            username: None,
            password: None,
            tailscale: Some(Box::new(ts)),
        }
    }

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
        if self.kind == EndpointType::Tailscale {
            if !self.listen.is_empty() {
                self.listen_addr()?;
            }
            return Ok(());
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
            EndpointType::Tailscale => Ok(()),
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
                    "listen": "0.0.0.0:8443",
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
        assert_eq!(cfg.endpoints[0].kind, EndpointType::WireGuard);
        assert_eq!(cfg.endpoints[0].peers.len(), 1);
        assert_eq!(cfg.endpoints[1].kind, EndpointType::Masque);
        for ep in &cfg.endpoints {
            ep.validate().expect("valid endpoint");
        }
        let dbg = format!("{:?}", cfg.endpoints[1]);
        assert!(!dbg.contains("secret"));
    }

    #[test]
    fn endpoint_wire_rejects_cross_type_and_unknown_fields() {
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
