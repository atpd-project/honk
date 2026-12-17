//! Configuration model for top-level `tailscale { ... }` instances.

use serde::{Deserialize, Serialize};
use url::Url;

pub const DEFAULT_TAILSCALE_CONTROL_URL: &str = "https://controlplane.tailscale.com";

pub const TAILSCALE_ID_NAMESPACE: uuid::Uuid =
    uuid::Uuid::from_u128(0x7a11_5ca1_e000_4000_8000_0000_0000_0001);

pub fn default_control_url() -> String {
    DEFAULT_TAILSCALE_CONTROL_URL.to_owned()
}

/// A single configured pure-Rust Tailscale instance (`"endpoints"` entry with `"type": "tailscale"`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailscaleConfig {
    #[serde(rename = "tag")]
    pub name: String,
    #[serde(default = "default_control_url")]
    pub control_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub ephemeral: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detour: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub accept_routes: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_node: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub advertise_exit_node: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty", with = "serde_ipnets")]
    pub advertise_routes: Vec<ipnet::IpNet>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advertise_tags: Vec<String>,
    /// Optional UDP port for Tailscale Peer Relay (`relay_server_port`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_server_port: Option<u16>,
    /// Optional local directory for incoming Taildrop file transfers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taildrop_dir: Option<String>,
    /// Enable Tailscale SSH endpoint handling when supported.
    #[serde(default, skip_serializing_if = "is_false")]
    pub ssh: bool,
    /// Attach Tailscale to a host system TUN interface (`system_interface`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub system_interface: bool,
    /// Optional name for the host system TUN interface (`system_interface_name`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_interface_name: Option<String>,
    #[serde(default, skip_serializing_if = "uuid::Uuid::is_nil")]
    pub id: uuid::Uuid,
}

impl Default for TailscaleConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            control_url: default_control_url(),
            auth_key: None,
            hostname: None,
            ephemeral: false,
            detour: None,
            accept_routes: false,
            exit_node: None,
            advertise_exit_node: false,
            advertise_routes: Vec::new(),
            advertise_tags: Vec::new(),
            relay_server_port: None,
            taildrop_dir: None,
            ssh: false,
            system_interface: false,
            system_interface_name: None,
            id: uuid::Uuid::nil(),
        }
    }
}

fn is_false(v: &bool) -> bool {
    !*v
}

impl std::fmt::Debug for TailscaleConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TailscaleConfig")
            .field("name", &self.name)
            .field("control_url", &self.control_url)
            .field("auth_key", &self.auth_key.as_ref().map(|_| "<redacted>"))
            .field("hostname", &self.hostname)
            .field("ephemeral", &self.ephemeral)
            .field("detour", &self.detour)
            .field("accept_routes", &self.accept_routes)
            .field("exit_node", &self.exit_node)
            .field("advertise_exit_node", &self.advertise_exit_node)
            .field("advertise_routes", &self.advertise_routes)
            .field("advertise_tags", &self.advertise_tags)
            .field("id", &self.id)
            .finish()
    }
}

mod serde_ipnets {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub(super) fn serialize<S>(nets: &[ipnet::IpNet], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let strings: Vec<String> = nets.iter().map(ToString::to_string).collect();
        strings.serialize(serializer)
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<Vec<ipnet::IpNet>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let strings = Vec::<String>::deserialize(deserializer)?;
        strings
            .into_iter()
            .map(|s| s.parse::<ipnet::IpNet>().map_err(serde::de::Error::custom))
            .collect()
    }
}

impl TailscaleConfig {
    /// Compute deterministic UUID v5 identity from `(name, control_url, hostname, ephemeral, detour)`.
    pub fn derive_id(
        name: &str,
        control_url: &str,
        hostname: Option<&str>,
        ephemeral: bool,
        detour: Option<&str>,
    ) -> uuid::Uuid {
        let canonical = format!(
            "tailscale\0{}\0{}\0{}\0{}\0{}",
            name.trim(),
            control_url.trim().trim_end_matches('/'),
            hostname.unwrap_or("").trim(),
            ephemeral,
            detour.unwrap_or("").trim()
        );
        uuid::Uuid::new_v5(&TAILSCALE_ID_NAMESPACE, canonical.as_bytes())
    }

    /// [`Self::derive_id`] over this declaration's own fields.
    pub fn derived_id(&self) -> uuid::Uuid {
        Self::derive_id(
            &self.name,
            &self.control_url,
            self.hostname.as_deref(),
            self.ephemeral,
            self.detour.as_deref(),
        )
    }

    /// Return effective control-plane URL (defaulting to Tailscale coordination server).
    pub fn effective_control_url(&self) -> &str {
        let trimmed = self.control_url.trim();
        if trimmed.is_empty() {
            DEFAULT_TAILSCALE_CONTROL_URL
        } else {
            trimmed
        }
    }

    /// Validate local invariants on this Tailscale instance declaration.
    pub fn validate(&self) -> Result<(), (&'static str, &'static str)> {
        let name = self.name.trim();
        if name.is_empty() {
            return Err(("name", "tailscale instance name must not be empty"));
        }
        if name.chars().any(char::is_whitespace) {
            return Err((
                "name",
                "tailscale instance name must not contain whitespace",
            ));
        }
        let url_str = self.effective_control_url();
        let parsed = Url::parse(url_str)
            .map_err(|_| ("control_url", "tailscale control_url must be a valid URL"))?;
        if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
            return Err((
                "control_url",
                "tailscale control_url must use http:// or https:// with a host",
            ));
        }
        if let Some(auth_key) = self.auth_key.as_deref()
            && auth_key.trim().is_empty()
        {
            return Err(("auth_key", "tailscale auth_key must not be empty when set"));
        }
        if let Some(hostname) = self.hostname.as_deref()
            && hostname.trim().is_empty()
        {
            return Err(("hostname", "tailscale hostname must not be empty when set"));
        }
        if let Some(exit_node) = self.exit_node.as_deref() {
            let trimmed = exit_node.trim();
            if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
                return Err((
                    "exit_node",
                    "tailscale exit_node must be a non-empty peer IP or hostname without whitespace",
                ));
            }
        }
        if self.advertise_exit_node && self.exit_node.is_some() {
            return Err((
                "advertise_exit_node",
                "tailscale advertise_exit_node cannot be combined with exit_node",
            ));
        }
        if self
            .advertise_routes
            .iter()
            .any(|net| net.prefix_len() == 0)
        {
            return Err((
                "advertise_routes",
                "default routes belong in advertise_exit_node instead of advertise_routes",
            ));
        }
        if self.advertise_tags.len() > 64 {
            return Err((
                "advertise_tags",
                "tailscale advertise_tags supports at most 64 tags",
            ));
        }
        for tag in &self.advertise_tags {
            if !is_valid_acl_tag(tag) {
                return Err((
                    "advertise_tags",
                    "tailscale advertise_tags entries must match tag:<alnum|-|_|.>",
                ));
            }
        }
        Ok(())
    }
}

fn is_valid_acl_tag(tag: &str) -> bool {
    let Some(suffix) = tag.strip_prefix("tag:") else {
        return false;
    };
    !suffix.is_empty()
        && tag.len() <= 128
        && suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

#[cfg(test)]
mod tests {
    use crate::Config;
    use crate::types::DnsProtocol;

    #[test]
    fn debug_output_redacts_auth_key() {
        let cfg = Config::from_json_str(
            r#"{"endpoints":[{"type":"tailscale","tag":"ts0","auth_key":"tskey-secret"}]}"#,
        )
        .expect("parse tailscale config");
        let shown = format!("{:?}", cfg.tailscales().next().unwrap());
        assert!(!shown.contains("tskey-secret"), "{shown}");
    }

    #[test]
    fn builtin_tailscale_node_passes_runtime_admission() {
        let mut cfg = Config::from_json_str(
            r#"{"endpoints":[{"type":"tailscale","tag":"ts0","auth_key":"tskey-x"}]}"#,
        )
        .expect("parse tailscale config");
        cfg.ensure_builtin_nodes();
        crate::node::validate_node_collection(&cfg.nodes_vec())
            .expect("the runtime registry admits configured tailscale instances");
    }

    #[test]
    fn parses_tailscale_section_and_dns_scheme() {
        let input = r#"{
            "endpoints": [{
                "type": "tailscale",
                "tag": "ts-home",
                "control_url": "https://controlplane.tailscale.com",
                "auth_key": "tskey-auth-123",
                "hostname": "honk-router",
                "ephemeral": false,
                "accept_routes": true,
                "detour": "direct"
            }],
            "dns": {
                "servers": [{
                    "tag": "ts",
                    "type": "tailscale",
                    "server": "ts-home"
                }],
                "final": "ts"
            }
        }"#;
        let cfg = Config::from_json_str(input).expect("parse tailscale config");
        let tailscales: Vec<_> = cfg.tailscales().collect();
        assert_eq!(tailscales.len(), 1);
        let ts = tailscales[0];
        assert_eq!(ts.name, "ts-home");
        assert_eq!(ts.control_url, "https://controlplane.tailscale.com");
        assert_eq!(ts.auth_key.as_deref(), Some("tskey-auth-123"));
        assert_eq!(ts.hostname.as_deref(), Some("honk-router"));
        assert!(!ts.ephemeral);
        assert!(ts.accept_routes);
        assert_eq!(ts.detour.as_deref(), Some("direct"));
        assert_ne!(ts.id, uuid::Uuid::nil());

        let upstreams = cfg.dns.upstreams();
        let up = upstreams.iter().find(|u| u.name == "ts").unwrap();
        assert_eq!(up.protocol, DnsProtocol::Tailscale);
        assert_eq!(up.address, "ts-home");
    }

    #[test]
    fn rejects_tailscale_name_collision_and_unknown_dns_target() {
        let collision = r#"{
            "outbounds": [{ "tag": "ts-home", "type": "socks", "server": "127.0.0.1", "server_port": 1080 }],
            "endpoints": [{ "type": "tailscale", "tag": "ts-home", "auth_key": "tskey-auth-123" }]
        }"#;
        let cfg = Config::from_json_str(collision).unwrap();
        assert!(cfg.validate().is_err());

        let unknown_dns = r#"{
            "dns": {
                "servers": [{ "tag": "ts", "type": "tailscale", "server": "missing" }],
                "final": "ts"
            }
        }"#;
        let cfg2 = Config::from_json_str(unknown_dns).unwrap();
        assert!(cfg2.validate().is_err());
    }

    #[test]
    fn parses_and_validates_exit_node_and_advertised_routes() {
        let input = r#"{
            "endpoints": [{
                "type": "tailscale",
                "tag": "ts-home",
                "exit_node": "exit-jp",
                "advertise_routes": ["192.168.10.0/24", "fd00:10::/64"]
            }]
        }"#;
        let cfg = Config::from_json_str(input).unwrap();
        cfg.validate().unwrap();
        let ts = cfg.tailscales().next().unwrap();
        assert_eq!(ts.exit_node.as_deref(), Some("exit-jp"));
        assert_eq!(
            ts.advertise_routes,
            vec![
                "192.168.10.0/24".parse().unwrap(),
                "fd00:10::/64".parse().unwrap(),
            ]
        );

        let both = r#"{
            "endpoints": [{
                "type": "tailscale",
                "tag": "ts-home",
                "exit_node": "exit-jp",
                "advertise_exit_node": true
            }]
        }"#;
        let err = Config::from_json_str(both).unwrap().validate().unwrap_err();
        assert!(err.to_string().contains("advertise_exit_node"), "{err}");

        let bad_default = r#"{
            "endpoints": [{
                "type": "tailscale",
                "tag": "ts-home",
                "advertise_routes": ["0.0.0.0/0"]
            }]
        }"#;
        assert!(
            Config::from_json_str(bad_default)
                .unwrap()
                .validate()
                .is_err()
        );

        let bad_cidr = r#"{
            "endpoints": [{
                "type": "tailscale",
                "tag": "ts-home",
                "advertise_routes": ["not-a-cidr"]
            }]
        }"#;
        assert!(Config::from_json_str(bad_cidr).is_err());
    }

    #[test]
    fn parses_and_validates_advertise_tags() {
        let input = r#"{
            "endpoints": [{
                "type": "tailscale",
                "tag": "ts-home",
                "advertise_tags": ["tag:router", "tag:exit-jp"]
            }]
        }"#;
        let cfg = Config::from_json_str(input).unwrap();
        cfg.validate().unwrap();
        assert_eq!(
            cfg.tailscales().next().unwrap().advertise_tags,
            vec!["tag:router".to_owned(), "tag:exit-jp".to_owned()]
        );

        for invalid in ["missing-prefix", "tag:", "tag:bad/slash", "tag:has space"] {
            let bad = format!(
                r#"{{"endpoints":[{{"type":"tailscale","tag":"ts-home","advertise_tags":["{invalid}"]}}]}}"#
            );
            assert!(
                Config::from_json_str(&bad).unwrap().validate().is_err(),
                "tag '{invalid}' should be rejected"
            );
        }
    }

    #[test]
    fn structured_configs_derive_distinct_tailscale_ids() {
        let mut cfg = crate::Config::from_json_str(
            r#"{"endpoints":[{"type":"tailscale","tag":"ts0"},{"type":"tailscale","tag":"ts1"}]}"#,
        )
        .expect("parse json config");
        let tailscales: Vec<_> = cfg.tailscales().collect();
        let [ts0, ts1] = tailscales.as_slice() else {
            panic!("two instances");
        };
        assert_eq!(ts0.id, ts0.derived_id());
        assert_eq!(ts1.id, ts1.derived_id());
        assert_ne!(ts0.id, ts1.id);
        cfg.ensure_builtin_nodes();
        cfg.validate().expect("derived instances validate");
        crate::node::validate_node_collection(&cfg.nodes_vec())
            .expect("the runtime registry admits structured tailscale instances");
    }
}
