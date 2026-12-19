use serde::{Deserialize, Serialize};

use super::{MultiplexOptions, StreamTransportOptions, TlsOptions, is_valid_obfs_host};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimpleObfsMode {
    Http,
    Tls,
}

impl SimpleObfsMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Tls => "tls",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimpleObfsConfig {
    pub mode: SimpleObfsMode,
    pub host: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowTlsPluginConfig {
    pub version: u8,
    pub password: String,
    pub host: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V2RayPluginMode {
    Websocket,
    Quic,
}

impl V2RayPluginMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Websocket => "websocket",
            Self::Quic => "quic",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V2RayPluginConfig {
    pub mode: V2RayPluginMode,
    pub host: Option<String>,
    pub path: Option<String>,
    pub tls: bool,
    pub mux: u16,
    pub cert_path: Option<String>,
    pub cert_raw: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShadowsocksPlugin {
    None,
    SimpleObfs(SimpleObfsConfig),
    ShadowTls(ShadowTlsPluginConfig),
    V2Ray(V2RayPluginConfig),
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TrojanShadowsocksConfig {
    pub method: String,
    pub password: String,
}

impl TrojanShadowsocksConfig {
    pub fn normalize(&mut self) {
        self.method = self.method.trim().to_ascii_lowercase();
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if !matches!(
            self.method.as_str(),
            "aes-128-gcm" | "aes-256-gcm" | "chacha20-ietf-poly1305" | "chacha20-poly1305"
        ) {
            return Err(
                "trojan ss_opts method must be aes-128-gcm, aes-256-gcm, or chacha20-ietf-poly1305",
            );
        }
        if self.password.is_empty() {
            return Err("trojan ss_opts requires non-empty password");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct ShadowsocksConfig {
    pub password: Option<String>,
    pub encryption: Option<String>,
    pub plugin: Option<String>,
    pub plugin_opts: Option<String>,
    pub network: Option<String>,
    pub udp_over_tcp: bool,
    pub multiplex: MultiplexOptions,
    pub transport: StreamTransportOptions,
    pub tls: TlsOptions,
}

impl ShadowsocksConfig {
    /// Parse `plugin` and `plugin_opts`, normalizing `obfs` / `obfs-local` / `simple-obfs`
    /// while leaving other plugin names as `Unsupported` metadata.
    pub fn resolve_plugin(&self) -> Result<ShadowsocksPlugin, &'static str> {
        let plugin = self
            .plugin
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let opts = self
            .plugin_opts
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let Some(plugin) = plugin else {
            if opts.is_some() {
                return Err("shadowsocks: plugin_opts requires plugin");
            }
            return Ok(ShadowsocksPlugin::None);
        };
        let plugin_lower = plugin.to_ascii_lowercase();
        if matches!(plugin_lower.as_str(), "shadow-tls" | "shadowtls") {
            let mut version: Option<u8> = None;
            let mut password: Option<String> = None;
            let mut host: Option<String> = None;
            if let Some(opts) = opts {
                for part in opts
                    .split(';')
                    .map(str::trim)
                    .filter(|part| !part.is_empty())
                {
                    let Some((key, value)) = part.split_once('=') else {
                        return Err("shadowsocks: invalid shadow-tls option; expected key=value");
                    };
                    let value = value.trim();
                    match key.trim().to_ascii_lowercase().as_str() {
                        "version" | "ver" => {
                            let parsed = value
                                .parse::<u8>()
                                .map_err(|_| "shadowsocks: invalid shadow-tls version")?;
                            if parsed != 3 {
                                return Err("shadowsocks: only shadow-tls version 3 is supported");
                            }
                            if version.is_some_and(|existing| existing != parsed) {
                                return Err("shadowsocks: conflicting shadow-tls versions");
                            }
                            version = Some(parsed);
                        }
                        "password" | "passwd" | "psk" => {
                            if !value.is_empty() {
                                if password
                                    .as_deref()
                                    .is_some_and(|existing| existing != value)
                                {
                                    return Err("shadowsocks: conflicting shadow-tls passwords");
                                }
                                password = Some(value.to_string());
                            }
                        }
                        "host" | "sni" => {
                            if !value.is_empty() {
                                if !is_valid_obfs_host(value) {
                                    return Err("shadowsocks: invalid shadow-tls host");
                                }
                                if host.as_deref().is_some_and(|existing| existing != value) {
                                    return Err("shadowsocks: conflicting shadow-tls hosts");
                                }
                                host = Some(value.to_string());
                            }
                        }
                        _ => return Err("shadowsocks: unsupported shadow-tls option"),
                    }
                }
            }
            let password = password.ok_or("shadowsocks: shadow-tls requires password")?;
            return Ok(ShadowsocksPlugin::ShadowTls(ShadowTlsPluginConfig {
                version: version.unwrap_or(3),
                password,
                host,
            }));
        }
        if plugin_lower == "v2ray-plugin" {
            let mut mode: Option<V2RayPluginMode> = None;
            let mut host: Option<String> = None;
            let mut path: Option<String> = None;
            let mut tls = false;
            let mut mux: Option<u16> = None;
            let mut cert_path: Option<String> = None;
            let mut cert_raw: Option<String> = None;
            if let Some(opts) = opts {
                for part in opts
                    .split(';')
                    .map(str::trim)
                    .filter(|part| !part.is_empty())
                {
                    let Some((key, value)) = part.split_once('=') else {
                        match part.to_ascii_lowercase().as_str() {
                            "tls" => tls = true,
                            "fast-open" | "server" => {}
                            _ => {
                                return Err(
                                    "shadowsocks: invalid v2ray-plugin option; expected key=value or tls",
                                );
                            }
                        }
                        continue;
                    };
                    let value = value.trim();
                    match key.trim().to_ascii_lowercase().as_str() {
                        "mode" => {
                            let parsed = match value.to_ascii_lowercase().as_str() {
                                "websocket" | "ws" => V2RayPluginMode::Websocket,
                                "quic" => V2RayPluginMode::Quic,
                                _ => {
                                    return Err(
                                        "shadowsocks: v2ray-plugin mode must be websocket or quic",
                                    );
                                }
                            };
                            if mode.is_some_and(|existing| existing != parsed) {
                                return Err("shadowsocks: conflicting v2ray-plugin modes");
                            }
                            mode = Some(parsed);
                        }
                        "host" => {
                            if !value.is_empty() {
                                if !is_valid_obfs_host(value) {
                                    return Err("shadowsocks: invalid v2ray-plugin host");
                                }
                                if host.as_deref().is_some_and(|existing| existing != value) {
                                    return Err("shadowsocks: conflicting v2ray-plugin hosts");
                                }
                                host = Some(value.to_string());
                            }
                        }
                        "path" => {
                            if !value.is_empty() {
                                if path.as_deref().is_some_and(|existing| existing != value) {
                                    return Err("shadowsocks: conflicting v2ray-plugin paths");
                                }
                                path = Some(value.to_string());
                            }
                        }
                        "tls" => {
                            tls = crate::options::vocab::verification_text(value)
                                .map_err(|_| "shadowsocks: invalid v2ray-plugin tls boolean")?;
                        }
                        "mux" => {
                            let parsed = value
                                .parse::<u16>()
                                .map_err(|_| "shadowsocks: invalid v2ray-plugin mux value")?;
                            mux = Some(parsed);
                        }
                        "cert" => {
                            if !value.is_empty() {
                                cert_path = Some(value.to_string());
                            }
                        }
                        "certraw" => {
                            if !value.is_empty() {
                                cert_raw = Some(value.to_string());
                            }
                        }
                        "loglevel" | "fast-open" | "server" => {}
                        _ => return Err("shadowsocks: unsupported v2ray-plugin option"),
                    }
                }
            }
            let mode = mode.unwrap_or(V2RayPluginMode::Websocket);
            let mux = mux.unwrap_or(match mode {
                V2RayPluginMode::Websocket => 1,
                V2RayPluginMode::Quic => 0,
            });
            return Ok(ShadowsocksPlugin::V2Ray(V2RayPluginConfig {
                mode,
                host,
                path,
                tls,
                mux,
                cert_path,
                cert_raw,
            }));
        }
        if !matches!(plugin_lower.as_str(), "obfs" | "obfs-local" | "simple-obfs") {
            return Ok(ShadowsocksPlugin::Unsupported);
        }
        let mut mode = None;
        let mut host: Option<String> = None;
        if let Some(opts) = opts {
            for part in opts
                .split(';')
                .map(str::trim)
                .filter(|part| !part.is_empty())
            {
                let Some((key, value)) = part.split_once('=') else {
                    return Err("shadowsocks: invalid simple-obfs option; expected key=value");
                };
                let value = value.trim();
                match key.trim().to_ascii_lowercase().as_str() {
                    "obfs" | "mode" => {
                        let parsed = match value.to_ascii_lowercase().as_str() {
                            "http" => SimpleObfsMode::Http,
                            "tls" => SimpleObfsMode::Tls,
                            _ => {
                                return Err("shadowsocks: simple-obfs mode must be http or tls");
                            }
                        };
                        if mode.is_some_and(|existing| existing != parsed) {
                            return Err("shadowsocks: conflicting simple-obfs modes");
                        }
                        mode = Some(parsed);
                    }
                    "obfs-host" | "host" => {
                        if !value.is_empty() {
                            if !is_valid_obfs_host(value) {
                                return Err("shadowsocks: invalid simple-obfs host");
                            }
                            if host.as_deref().is_some_and(|existing| existing != value) {
                                return Err("shadowsocks: conflicting simple-obfs hosts");
                            }
                            host = Some(value.to_string());
                        }
                    }
                    _ => return Err("shadowsocks: unsupported simple-obfs option"),
                }
            }
        }
        let mode = mode.ok_or("shadowsocks: simple-obfs requires obfs mode (http or tls)")?;
        Ok(ShadowsocksPlugin::SimpleObfs(SimpleObfsConfig {
            mode,
            host,
        }))
    }

    pub fn simple_obfs(&self) -> Result<Option<SimpleObfsConfig>, &'static str> {
        match self.resolve_plugin()? {
            ShadowsocksPlugin::SimpleObfs(config) => Ok(Some(config)),
            ShadowsocksPlugin::None
            | ShadowsocksPlugin::ShadowTls(_)
            | ShadowsocksPlugin::V2Ray(_)
            | ShadowsocksPlugin::Unsupported => Ok(None),
        }
    }

    pub fn shadow_tls(&self) -> Result<Option<ShadowTlsPluginConfig>, &'static str> {
        match self.resolve_plugin()? {
            ShadowsocksPlugin::ShadowTls(config) => Ok(Some(config)),
            ShadowsocksPlugin::None
            | ShadowsocksPlugin::SimpleObfs(_)
            | ShadowsocksPlugin::V2Ray(_)
            | ShadowsocksPlugin::Unsupported => Ok(None),
        }
    }

    pub fn v2ray_plugin(&self) -> Result<Option<V2RayPluginConfig>, &'static str> {
        match self.resolve_plugin()? {
            ShadowsocksPlugin::V2Ray(config) => Ok(Some(config)),
            ShadowsocksPlugin::None
            | ShadowsocksPlugin::SimpleObfs(_)
            | ShadowsocksPlugin::ShadowTls(_)
            | ShadowsocksPlugin::Unsupported => Ok(None),
        }
    }

    pub fn validate_plugin(&self) -> Result<(), &'static str> {
        self.resolve_plugin().map(|_| ())
    }

    pub fn format_simple_obfs_opts(mode: SimpleObfsMode, host: Option<&str>) -> String {
        match host.map(str::trim).filter(|host| !host.is_empty()) {
            Some(host) => format!("obfs={};obfs-host={host}", mode.as_str()),
            None => format!("obfs={}", mode.as_str()),
        }
    }
}
