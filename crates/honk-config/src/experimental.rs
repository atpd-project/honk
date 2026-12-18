use serde::{Deserialize, Serialize};

/// Clash-compatible REST API server configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashApiConfig {
    /// Listen address for the REST API (e.g. "0.0.0.0:9999").
    /// API is disabled when empty.
    #[serde(default)]
    pub external_controller: String,
    /// Path to external UI static files (e.g. "zashboard").
    #[serde(default)]
    pub external_ui: String,
    /// ZIP download URL used when the external UI directory is empty.
    /// An empty value uses the built-in zashboard URL.
    #[serde(default)]
    pub external_ui_download_url: String,
    /// Node or group tag used to download the external UI.
    /// An empty value follows the normal traffic routing decision.
    #[serde(default)]
    pub external_ui_download_detour: String,
    /// Bearer token secret for API authentication.
    /// If empty, authentication is bypassed.
    #[serde(default)]
    pub secret: String,
    /// Default clash mode: a built-in (`Rule`, `Global`, `Direct`) or a
    /// `mode_list` entry.
    #[serde(default = "default_clash_mode")]
    pub default_mode: String,
    /// Custom Clash modes after the built-ins, in declaration order. Built-in
    /// names are accepted and skipped, so a copied Clash `mode-list` works.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mode_list: Vec<String>,
}

/// The built-in Clash modes; their positions are their mode ids.
pub const BUILTIN_CLASH_MODES: [&str; 3] = ["Rule", "Global", "Direct"];
/// Upper bound on built-in plus custom modes; ids fit the datapath's 8-bit
/// mode field with room to spare.
pub const MAX_CLASH_MODES: usize = 64;
/// Upper bound on a custom mode name in bytes.
pub const MAX_CLASH_MODE_NAME_LEN: usize = 64;

impl ClashApiConfig {
    /// Built-in modes, then declared custom modes (trimmed, first spelling of
    /// each ASCII-case-insensitive name). A mode's index is its mode id.
    pub fn effective_modes(&self) -> Vec<String> {
        let mut modes: Vec<String> = BUILTIN_CLASH_MODES.map(str::to_owned).into();
        for name in &self.mode_list {
            let name = name.trim();
            if clash_mode_id(&modes, name).is_none() {
                modes.push(name.to_owned());
            }
        }
        modes
    }
}

/// Id of `name` in `modes`: its index, matched case-insensitively (ASCII)
/// after trimming, as sing-box compares Clash mode names.
pub fn clash_mode_id(modes: &[String], name: &str) -> Option<u8> {
    let name = name.trim();
    modes
        .iter()
        .position(|mode| mode.eq_ignore_ascii_case(name))
        .and_then(|index| u8::try_from(index).ok())
}

fn default_clash_mode() -> String {
    "Rule".to_string()
}

impl Default for ClashApiConfig {
    fn default() -> Self {
        Self {
            external_controller: String::new(),
            external_ui: String::new(),
            external_ui_download_url: String::new(),
            external_ui_download_detour: String::new(),
            secret: String::new(),
            default_mode: "Rule".to_string(),
            mode_list: Vec::new(),
        }
    }
}

/// Persistence of runtime state (mode/selection, delays, DNS cache) in the
/// state database.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheFileConfig {
    /// Unset keeps Selector choices and delay samples; `true` also keeps the
    /// Clash mode, the Clash GLOBAL selection and, with `store_dns`, DNS
    /// answers; `false` keeps nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// Store DNS cache answers across restarts.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub store_dns: bool,
    /// Store FakeIP mappings across restarts (`sing-box` `store_fakeip`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub store_fakeip: bool,
    /// Store rejected DNS response cache (`sing-box` `store_rdrc`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub store_rdrc: bool,
    /// RDRC entry timeout duration (`sing-box` `rdrc_timeout`, e.g. `"7d"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rdrc_timeout: Option<String>,
    /// Cache write buffer size (`sing-box` `buffer_size`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buffer_size: Option<String>,
    /// Cache flush interval (`sing-box` `flush_interval`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flush_interval: Option<String>,
}

impl CacheFileConfig {
    /// Selector choices and delay samples, kept unless `enabled: false`, as
    /// mihomo's `store-selected` defaults on.
    pub fn stores_selections(&self) -> bool {
        self.enabled != Some(false)
    }

    /// The Clash mode and GLOBAL selection stay opt-in, as sing-box's
    /// `cache_file` defaults off: a cached mode would override `default_mode`.
    pub fn stores_mode(&self) -> bool {
        self.enabled == Some(true)
    }

    pub fn stores_dns(&self) -> bool {
        self.enabled == Some(true) && self.store_dns
    }

    pub fn stores_fakeip(&self) -> bool {
        self.enabled == Some(true) && self.store_fakeip
    }
}

fn default_mcp_tag() -> String {
    "mcp".to_string()
}

fn default_mcp_path() -> String {
    "/mcp".to_string()
}

fn default_true() -> bool {
    true
}

/// Independent opt-in MCP Streamable HTTP service (`services[type="mcp"]`).
/// All settings require a restart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct McpServiceConfig {
    #[serde(default = "default_mcp_tag")]
    pub tag: String,
    #[serde(default)]
    pub enabled: bool,
    /// Optional standalone listen address (`ip:port`). When empty, mounts onto the
    /// Native API listener at `path`.
    #[serde(default)]
    pub listen: String,
    #[serde(default = "default_mcp_path")]
    pub path: String,
    /// Bearer token for authenticating MCP requests. Required when `listen` is
    /// non-loopback or `allow_tailscale` is true.
    #[serde(default)]
    pub secret: String,
    /// When true, only read-only diagnostic tools are exposed and callable.
    #[serde(default)]
    pub read_only: bool,
    /// Allow inbound WireGuard-authenticated Tailscale peers to reach this MCP listener.
    #[serde(default)]
    pub allow_tailscale: bool,
    /// Reject TCP connections from globally routable public IP addresses.
    #[serde(default = "default_true")]
    pub deny_public: bool,
}

impl Default for McpServiceConfig {
    fn default() -> Self {
        Self {
            tag: default_mcp_tag(),
            enabled: false,
            listen: String::new(),
            path: default_mcp_path(),
            secret: String::new(),
            read_only: false,
            allow_tailscale: false,
            deny_public: true,
        }
    }
}

impl McpServiceConfig {
    pub(crate) fn validate_detailed(
        &self,
        source: &crate::diagnostic::SourceRef,
    ) -> Result<(), crate::error::DetailedConfigError> {
        use crate::diagnostic::SettingPath;
        use crate::error::{DetailedConfigError, ErrorCategory};

        let err = |field: &'static str, msg: &'static str| {
            DetailedConfigError::new(
                ErrorCategory::Validation,
                "invalid-config-value",
                source.clone(),
                SettingPath::new("services").field("mcp").field(field),
                msg,
            )
        };
        if !self.enabled {
            return Ok(());
        }
        if self.tag.trim().is_empty() {
            return Err(err("tag", "MCP service tag must not be empty"));
        }
        if !self.path.starts_with('/')
            || self.path.len() < 2
            || self
                .path
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b == b'?' || b == b'#')
        {
            return Err(err(
                "path",
                "MCP path must start with '/' and contain no whitespace, query, or fragment",
            ));
        }
        if !self.listen.is_empty() {
            let addr: std::net::SocketAddr = self.listen.parse().map_err(|_| {
                err(
                    "listen",
                    "MCP listen must be a valid ip:port socket address",
                )
            })?;
            if addr.port() == 0 {
                return Err(err("listen", "MCP listen port must be nonzero"));
            }
            if !addr.ip().is_loopback() && self.secret.is_empty() {
                return Err(err(
                    "secret",
                    "MCP non-loopback listen requires a non-empty secret",
                ));
            }
        }
        if self.allow_tailscale && self.secret.is_empty() {
            return Err(err(
                "secret",
                "MCP allow_tailscale requires a non-empty secret",
            ));
        }
        Ok(())
    }
}

/// Background ecosystem service entry inside top-level `"services": [...]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SystemServiceConfig {
    /// Independent opt-in MCP Streamable HTTP service (`mcp`).
    Mcp(McpServiceConfig),
    /// Memory watermark watchdog (`oomkiller`).
    OomKiller {
        #[serde(default = "default_oomkiller_tag")]
        tag: String,
        /// Memory ceiling in bytes (e.g. `536870912` for 512 MiB).
        #[serde(default)]
        memory_limit: u64,
        /// Polling interval in seconds (default `5`).
        #[serde(default = "default_oomkiller_interval_secs")]
        check_interval_secs: u64,
        /// Exit cleanly with code 137 when RSS exceeds `memory_limit` (default `false`: pressure/warn only).
        #[serde(default)]
        kill_on_exceed: bool,
    },
    /// Shadowsocks Server Management API HTTP server (`ssmapi`).
    SsmApi {
        #[serde(default = "default_ssmapi_tag")]
        tag: String,
        /// HTTP listen address (`ip:port`, e.g. `127.0.0.1:9095`).
        listen: String,
        /// Optional Bearer token secret (required for non-loopback listen).
        #[serde(default, skip_serializing_if = "String::is_empty")]
        secret: String,
        /// Managed Shadowsocks inbound tags exposed by this API (empty = all registered managed SS inbounds).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        servers: Vec<String>,
    },
    /// Tailscale DERP relay server (`derp`).
    Derp {
        #[serde(default = "default_derp_tag")]
        tag: String,
        listen: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        verify_client_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stun_port: Option<u16>,
    },
    /// `systemd-resolved` integration service (`resolved`).
    Resolved {
        #[serde(default = "default_resolved_tag")]
        tag: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        listen: Option<String>,
    },
}

impl SystemServiceConfig {
    pub fn tag(&self) -> &str {
        match self {
            Self::Mcp(cfg) => &cfg.tag,
            Self::OomKiller { tag, .. }
            | Self::SsmApi { tag, .. }
            | Self::Derp { tag, .. }
            | Self::Resolved { tag, .. } => tag,
        }
    }
}

fn default_oomkiller_tag() -> String {
    "oomkiller".to_owned()
}
fn default_oomkiller_interval_secs() -> u64 {
    5
}
fn default_ssmapi_tag() -> String {
    "ssmapi".to_owned()
}
fn default_derp_tag() -> String {
    "derp".to_owned()
}
fn default_resolved_tag() -> String {
    "resolved".to_owned()
}

/// Top-level `"certificate_providers": [...]` entry (`acme` / `origin_ca`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CertificateProviderConfig {
    /// ACME / Let's Encrypt certificate provider.
    Acme {
        tag: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        domain: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        email: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        data_directory: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        provider: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        certificate_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_path: Option<String>,
    },
    /// Origin CA / local PEM certificate provider.
    OriginCa {
        tag: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        domain: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        certificate_path: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_path: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        certificate: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        key: Vec<String>,
    },
}

impl CertificateProviderConfig {
    pub fn tag(&self) -> &str {
        match self {
            Self::Acme { tag, .. } | Self::OriginCa { tag, .. } => tag,
        }
    }
}

/// Independent, opt-in native HTTP API. All settings require a restart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NativeApiConfig {
    pub enabled: bool,
    pub listen: String,
    pub secret: String,
    /// Administrator login with a username and password instead of a bearer secret; restart-required.
    pub password_auth: bool,
    pub allow_anonymous_loopback: bool,
    pub allow_anonymous: bool,
    /// Allow inbound WireGuard-authenticated Tailscale peers to reach this listener
    /// via `<tailscale-ip>:<listen-port>`. Requires `secret` or `password_auth`.
    pub allow_tailscale: bool,
    /// Reject TCP connections from globally routable public IP addresses, allowing
    /// only loopback, RFC 1918 private, CGNAT/Tailscale, link-local, and IPv6 ULA peers.
    pub deny_public: bool,
    pub allow_origins: Vec<String>,
    pub allowed_hosts: Vec<String>,
    pub ui: String,
    pub record_flows: bool,
    pub record_traffic: bool,
    pub record_memory: bool,
    pub record_logs: bool,
    pub record_dns_log: bool,
    pub config_write: bool,
}

impl Default for NativeApiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: "127.0.0.1:9080".into(),
            secret: String::new(),
            password_auth: false,
            allow_anonymous_loopback: false,
            allow_anonymous: false,
            allow_tailscale: false,
            deny_public: false,
            allow_origins: Vec::new(),
            allowed_hosts: Vec::new(),
            ui: String::new(),
            record_flows: true,
            record_traffic: true,
            record_memory: true,
            record_logs: true,
            record_dns_log: true,
            config_write: false,
        }
    }
}

impl NativeApiConfig {
    /// A bearer secret or password login protects the listener: administration may be enabled.
    pub fn credentialed(&self) -> bool {
        !self.secret.is_empty() || self.password_auth
    }

    pub(crate) fn validate_detailed(
        &self,
        source: &crate::diagnostic::SourceRef,
    ) -> Result<(), crate::error::DetailedConfigError> {
        let invalid = |field, message| {
            crate::error::DetailedConfigError::new(
                crate::error::ErrorCategory::Validation,
                "invalid-config-value",
                source.clone(),
                crate::diagnostic::SettingPath::new("experimental")
                    .field("native_api")
                    .field(field),
                message,
            )
        };
        if !self.secret.is_empty() && !valid_native_bearer_token(&self.secret) {
            return Err(invalid(
                "secret",
                "native API secret must be visible ASCII without commas or whitespace",
            ));
        }
        if self.config_write && !(self.credentialed() || self.deny_public || self.allow_tailscale) {
            return Err(invalid(
                "secret",
                "configuration administration requires a bearer secret, password login, or non-public/Tailscale-only access",
            ));
        }
        if self.password_auth && !self.secret.is_empty() {
            return Err(invalid(
                "password_auth",
                "password login requires an empty secret; a configured secret selects token mode",
            ));
        }
        if self.password_auth && (self.allow_anonymous_loopback || self.allow_anonymous) {
            return Err(invalid(
                "password_auth",
                "password login cannot be combined with anonymous access",
            ));
        }
        if self.enabled {
            let listen = self
                .listen
                .parse::<std::net::SocketAddr>()
                .ok()
                .filter(|addr| addr.port() != 0)
                .ok_or_else(|| {
                    invalid(
                        "listen",
                        "native API requires a numeric IP and nonzero port",
                    )
                })?;
            if !self.credentialed()
                && !(self.allow_anonymous
                    || self.deny_public
                    || self.allow_tailscale
                    || (self.allow_anonymous_loopback && listen.ip().is_loopback()))
            {
                return Err(invalid(
                    "secret",
                    "native API requires a secret, password login, or explicitly anonymous access",
                ));
            }
        }
        if self
            .allowed_hosts
            .iter()
            .any(|value| parse_native_authority(value, 80).is_none())
        {
            return Err(invalid(
                "allowed_hosts",
                "expected explicit host authorities without URLs or wildcards",
            ));
        }
        if self
            .allow_origins
            .iter()
            .any(|value| parse_native_origin(value).is_none())
        {
            return Err(invalid(
                "allow_origins",
                "expected explicit HTTP origins without paths or credentials",
            ));
        }
        Ok(())
    }
}

/// Credential syntax shared by configuration admission and HTTP authentication.
pub fn valid_native_bearer_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b',')
}

/// Normalize an explicit HTTP authority without DNS resolution or URL rewriting.
pub fn parse_native_authority(value: &str, default_port: u16) -> Option<(String, u16)> {
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let (host, suffix) = rest.split_once(']')?;
        let ip = host.parse::<std::net::Ipv6Addr>().ok()?;
        let port = if suffix.is_empty() {
            default_port
        } else {
            native_port(suffix.strip_prefix(':')?)?
        };
        return Some((ip.to_string(), port));
    } else if let Some((host, port)) = value.split_once(':') {
        (host, native_port(port)?)
    } else {
        (value, default_port)
    };
    if host.is_empty() || host.len() > 253 || !host.is_ascii() {
        return None;
    }
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        return Some((ip.to_string(), port));
    }
    if host.split('.').any(|label| {
        label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    }) {
        return None;
    }
    Some((host.to_ascii_lowercase(), port))
}

fn native_port(value: &str) -> Option<u16> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok().filter(|port| *port != 0)
}

/// Normalize a serialized HTTP origin; paths, credentials and opaque origins are invalid.
pub fn parse_native_origin(value: &str) -> Option<(String, String, u16)> {
    let (scheme, authority) = value.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "http" => 80,
        "https" => 443,
        _ => return None,
    };
    let (host, port) = parse_native_authority(authority, default_port)?;
    Some((scheme, host, port))
}

fn default_data_dir() -> String {
    crate::paths::DEFAULT_DATA_DIR.to_string()
}

fn default_store_subscribe() -> bool {
    true
}

fn default_fallback_resolver() -> String {
    "8.8.8.8:53".into()
}

fn default_tcp_check_urls() -> Vec<String> {
    vec!["https://www.gstatic.com/generate_204".into()]
}

fn default_tcp_check_http_method() -> String {
    "HEAD".into()
}

fn explicit_udp_check_dns<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<String>>, D::Error> {
    Vec::deserialize(deserializer).map(Some)
}

fn default_udp_check_dns() -> Vec<String> {
    vec![
        "dns.google:53".into(),
        "8.8.8.8".into(),
        "2001:4860:4860::8888".into(),
    ]
}

fn default_check_interval_secs() -> u64 {
    30
}

fn default_check_tolerance_ms() -> u64 {
    50
}

fn default_connect_timeout_ms() -> u64 {
    3000
}

fn default_dns_resolve_timeout_ms() -> u64 {
    2000
}

fn default_relay_idle_timeout_secs() -> u64 {
    300
}

fn default_preconnect_node_count() -> usize {
    crate::config::PRECONNECT_NODE_COUNT_AUTO
}

fn default_udp_warm_node_count() -> usize {
    0
}

fn default_max_concurrent_dials() -> usize {
    64
}

/// Cross-platform runtime tuning under `experimental.runtime`.
///
/// Omitted during serialization when equal to [`ExperimentalRuntimeConfig::default`]
/// so standard `sing-box` JSON without `experimental.runtime` stays untouched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ExperimentalRuntimeConfig {
    /// Root for generated state and relative runtime-supplied assets.
    #[serde(default = "default_data_dir")]
    pub data_dir: String,
    /// Persist successfully fetched subscription bodies below the configured
    /// runtime data directory so startup can recover without the network.
    #[serde(default = "default_store_subscribe")]
    pub store_subscribe: bool,
    /// Fallback DNS resolver address (`ip:port`).
    #[serde(default = "default_fallback_resolver")]
    pub fallback_resolver: String,
    /// URLs used for TCP/HTTP health checks.
    #[serde(default = "default_tcp_check_urls")]
    pub tcp_check_url: Vec<String>,
    /// HTTP method used for TCP/HTTP health checks.
    #[serde(default = "default_tcp_check_http_method")]
    pub tcp_check_http_method: String,
    /// Optional explicit DNS targets for UDP health checks.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "explicit_udp_check_dns"
    )]
    pub udp_check_dns: Option<Vec<String>>,
    /// Health check interval in seconds.
    #[serde(default = "default_check_interval_secs")]
    pub check_interval_secs: u64,
    /// Health check latency tolerance in milliseconds.
    #[serde(default = "default_check_tolerance_ms")]
    pub check_tolerance_ms: u64,
    /// Timeout for TCP connect (SYN/SYN-ACK) in milliseconds.
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    /// Timeout for DNS resolution in the control plane in milliseconds
    /// (used when resolving target domains for non-domain-capable proxies).
    #[serde(default = "default_dns_resolve_timeout_ms")]
    pub dns_resolve_timeout_ms: u64,
    /// Relay idle timeout: if no data flows in either direction for this
    /// many seconds, the relay is terminated. 0 disables the timeout.
    #[serde(default = "default_relay_idle_timeout_secs")]
    pub relay_idle_timeout_secs: u64,
    /// Number of proxy nodes to preconnect on startup. `0` disables the
    /// warm-up entirely; [`crate::config::PRECONNECT_NODE_COUNT_AUTO`] picks
    /// `min(nodes, 8)`.
    #[serde(default = "default_preconnect_node_count")]
    pub preconnect_node_count: usize,
    /// Number of selected UDP nodes to warm on startup/reload. Zero strictly
    /// disables this independent warm-up path.
    #[serde(default = "default_udp_warm_node_count")]
    pub udp_warm_node_count: usize,
    /// Process-wide cap on physical proxied connects and protocol handshakes.
    /// Ready-pool hits, logical streams on warm generation transports, and
    /// built-in direct/block dials are exempt.
    #[serde(default = "default_max_concurrent_dials")]
    pub max_concurrent_dials: usize,
    /// Give accepted connections up to five seconds to finish on ordinary shutdown.
    #[serde(default)]
    pub shutdown_wait_connections: bool,
    /// Enable global TLS ClientHello fragmentation default.
    #[serde(default)]
    pub tls_fragment: bool,
    /// Global TLS ClientHello fragment length range (e.g. `"50-100"`).
    #[serde(default)]
    pub tls_fragment_length: String,
    /// Global TLS ClientHello fragment interval range (e.g. `"10ms-20ms"`).
    #[serde(default)]
    pub tls_fragment_interval: String,
}

impl Default for ExperimentalRuntimeConfig {
    fn default() -> Self {
        Self {
            data_dir: default_data_dir(),
            store_subscribe: default_store_subscribe(),
            fallback_resolver: default_fallback_resolver(),
            tcp_check_url: default_tcp_check_urls(),
            tcp_check_http_method: default_tcp_check_http_method(),
            udp_check_dns: None,
            check_interval_secs: default_check_interval_secs(),
            check_tolerance_ms: default_check_tolerance_ms(),
            connect_timeout_ms: default_connect_timeout_ms(),
            dns_resolve_timeout_ms: default_dns_resolve_timeout_ms(),
            relay_idle_timeout_secs: default_relay_idle_timeout_secs(),
            preconnect_node_count: default_preconnect_node_count(),
            udp_warm_node_count: default_udp_warm_node_count(),
            max_concurrent_dials: default_max_concurrent_dials(),
            shutdown_wait_connections: false,
            tls_fragment: false,
            tls_fragment_length: String::new(),
            tls_fragment_interval: String::new(),
        }
    }
}

impl ExperimentalRuntimeConfig {
    /// Returns `true` when all fields match their defaults.
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Ordinary node and CLI probes use the default targets when the setting is omitted.
    pub fn effective_udp_check_dns(&self) -> &[String] {
        static DEFAULT: std::sync::LazyLock<Vec<String>> =
            std::sync::LazyLock::new(default_udp_check_dns);
        self.udp_check_dns.as_deref().unwrap_or_else(|| &DEFAULT)
    }
}

/// Experimental features configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ExperimentalConfig {
    #[serde(default)]
    pub clash_api: ClashApiConfig,
    #[serde(default)]
    pub cache_file: CacheFileConfig,
    #[serde(default)]
    pub native_api: NativeApiConfig,
    #[serde(default, skip_serializing_if = "ExperimentalRuntimeConfig::is_default")]
    pub runtime: ExperimentalRuntimeConfig,
}

/// Whether `ip` is a Tailscale-assigned address (`100.64.0.0/10` or `fd7a:115c:a1e0::/48`).
pub fn is_tailscale_ip(ip: std::net::IpAddr) -> bool {
    match ip.to_canonical() {
        std::net::IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            a == 100 && (b & 0xc0) == 64
        }
        std::net::IpAddr::V6(v6) => {
            let segs = v6.segments();
            segs[0] == 0xfd7a && segs[1] == 0x115c && segs[2] == 0xa1e0
        }
    }
}

/// Whether `ip` belongs to a non-public network (loopback, RFC 1918 private,
/// CGNAT/Tailscale `100.64.0.0/10`, link-local, or IPv6 ULA `fc00::/7`).
pub fn is_non_public_ip(ip: std::net::IpAddr) -> bool {
    match ip.to_canonical() {
        std::net::IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || is_tailscale_ip(std::net::IpAddr::V4(v4))
        }
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback() || v6.is_unicast_link_local() || (v6.segments()[0] & 0xfe00) == 0xfc00
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn tailscale_and_non_public_ip_classification() {
        assert!(is_tailscale_ip("100.64.0.1".parse::<IpAddr>().unwrap()));
        assert!(is_tailscale_ip(
            "100.127.255.254".parse::<IpAddr>().unwrap()
        ));
        assert!(is_tailscale_ip(
            "fd7a:115c:a1e0::1".parse::<IpAddr>().unwrap()
        ));
        assert!(!is_tailscale_ip("100.128.0.1".parse::<IpAddr>().unwrap()));
        assert!(!is_tailscale_ip("192.168.1.1".parse::<IpAddr>().unwrap()));

        for allowed in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.10",
            "169.254.1.2",
            "100.100.100.100",
            "::1",
            "fe80::1",
            "fd7a:115c:a1e0::42",
            "fc00::1",
            "::ffff:192.168.1.5",
        ] {
            assert!(
                is_non_public_ip(allowed.parse::<IpAddr>().unwrap()),
                "{allowed} should be non-public"
            );
        }

        for public in [
            "1.1.1.1",
            "8.8.8.8",
            "100.128.0.1",
            "2606:4700:4700::1111",
            "::ffff:8.8.8.8",
        ] {
            assert!(
                !is_non_public_ip(public.parse::<IpAddr>().unwrap()),
                "{public} should be rejected as public"
            );
        }
    }

    #[test]
    fn allow_tailscale_and_deny_public_permit_passwordless_access() {
        let source = crate::diagnostic::DiagnosticSources::new(None).root();
        let cfg = NativeApiConfig {
            enabled: true,
            listen: "0.0.0.0:9080".into(),
            allow_tailscale: true,
            deny_public: true,
            config_write: true,
            ..NativeApiConfig::default()
        };
        assert!(cfg.validate_detailed(&source).is_ok());
    }
}
