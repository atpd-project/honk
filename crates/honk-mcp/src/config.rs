use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::Deserialize;

const DEFAULT_TIMEOUT_SECS: u64 = 15;

#[derive(Clone, Deserialize)]
pub struct DeviceProfile {
    pub url: String,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
}

fn default_timeout_secs() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

impl fmt::Debug for DeviceProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceProfile")
            .field("url", &self.url)
            .field(
                "has_secret",
                &self.secret.as_deref().is_some_and(|s| !s.is_empty()),
            )
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

impl DeviceProfile {
    pub fn normalized_url(&self) -> Result<String> {
        let trimmed = self.url.trim().trim_end_matches('/');
        if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
            bail!("honk API url must start with http:// or https://");
        }
        Ok(trimmed.to_owned())
    }

    pub fn bearer_secret(&self) -> Option<&str> {
        self.secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }
}

#[derive(Debug, Default, Clone, Deserialize)]
struct FileConfig {
    #[serde(default)]
    default_device: Option<String>,
    #[serde(default)]
    devices: BTreeMap<String, DeviceProfile>,
}

#[derive(Debug, Clone)]
pub struct McpConfig {
    pub default_device: Option<String>,
    pub devices: BTreeMap<String, DeviceProfile>,
    pub read_only: bool,
}

impl McpConfig {
    pub fn load(
        config_path: Option<&Path>,
        cli_url: Option<String>,
        cli_secret: Option<String>,
        cli_device: Option<String>,
        read_only: bool,
    ) -> Result<Self> {
        let mut parsed = if let Some(path) = config_path {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("failed to read config file {}", path.display()))?;
            parse_file_config(path, &text)?
        } else if let Some(default_path) = default_config_path()
            && default_path.exists()
        {
            let text = std::fs::read_to_string(&default_path).with_context(|| {
                format!("failed to read config file {}", default_path.display())
            })?;
            parse_file_config(&default_path, &text)?
        } else {
            FileConfig::default()
        };

        if let Some(url) = cli_url
            .map(|u| u.trim().to_owned())
            .filter(|u| !u.is_empty())
        {
            let name = cli_device
                .clone()
                .filter(|d| !d.trim().is_empty())
                .unwrap_or_else(|| "default".to_owned());
            let profile = DeviceProfile {
                url,
                secret: cli_secret.filter(|s| !s.trim().is_empty()),
                timeout_secs: DEFAULT_TIMEOUT_SECS,
            };
            profile.normalized_url()?;
            parsed.devices.insert(name.clone(), profile);
            parsed.default_device = Some(name);
        } else if let Some(device) = cli_device.filter(|d| !d.trim().is_empty()) {
            parsed.default_device = Some(device);
        }

        for (name, profile) in &parsed.devices {
            profile
                .normalized_url()
                .with_context(|| format!("invalid url for device '{name}'"))?;
        }

        if parsed.default_device.is_none() && parsed.devices.len() == 1 {
            parsed.default_device = parsed.devices.keys().next().cloned();
        }

        Ok(Self {
            default_device: parsed.default_device,
            devices: parsed.devices,
            read_only,
        })
    }

    pub fn resolve(&self, device: Option<&str>) -> Result<(String, &DeviceProfile)> {
        let requested = device
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(self.default_device.as_deref());

        let Some(name) = requested else {
            if self.devices.is_empty() {
                bail!(
                    "no honk device configured; set HONK_API_URL or configure ~/.config/honk-mcp/config.json"
                );
            }
            let available = self.devices.keys().cloned().collect::<Vec<_>>().join(", ");
            bail!(
                "multiple devices configured ({available}); pass `device` or set `default_device`"
            );
        };

        let Some(profile) = self.devices.get(name) else {
            let available = self.devices.keys().cloned().collect::<Vec<_>>().join(", ");
            bail!("unknown device '{name}' (available: {available})");
        };
        Ok((name.to_owned(), profile))
    }
}

fn parse_file_config(path: &Path, text: &str) -> Result<FileConfig> {
    let is_json = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        || text.trim_start().starts_with('{');
    if is_json {
        serde_json::from_str::<FileConfig>(text)
            .with_context(|| format!("failed to parse JSON config {}", path.display()))
    } else {
        toml::from_str::<FileConfig>(text)
            .with_context(|| format!("failed to parse TOML config {}", path.display()))
    }
}

fn default_config_path() -> Option<PathBuf> {
    let dir = if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        PathBuf::from(xdg).join("honk-mcp")
    } else {
        std::env::var("HOME")
            .ok()
            .filter(|h| !h.trim().is_empty())
            .map(|h| PathBuf::from(h).join(".config").join("honk-mcp"))?
    };
    let json_path = dir.join("config.json");
    if json_path.exists() {
        return Some(json_path);
    }
    Some(dir.join("config.toml"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_json_device_config() {
        let json = r#"{
            "default_device": "y700",
            "devices": {
                "y700": { "url": "http://100.64.0.10:9080", "timeout_secs": 20 }
            }
        }"#;
        let parsed = parse_file_config(Path::new("config.json"), json).unwrap();
        assert_eq!(parsed.default_device.as_deref(), Some("y700"));
        assert_eq!(parsed.devices["y700"].timeout_secs, 20);
    }

    #[test]
    fn resolves_cli_url_without_secret() {
        let cfg = McpConfig::load(
            None,
            Some("http://100.64.0.10:9080/".into()),
            None,
            None,
            false,
        )
        .unwrap();
        let (name, profile) = cfg.resolve(None).unwrap();
        assert_eq!(name, "default");
        assert_eq!(profile.normalized_url().unwrap(), "http://100.64.0.10:9080");
        assert_eq!(profile.bearer_secret(), None);
    }

    #[test]
    fn debug_redacts_secret() {
        let profile = DeviceProfile {
            url: "http://100.64.0.10:9080".into(),
            secret: Some("super-secret-value".into()),
            timeout_secs: 15,
        };
        let rendered = format!("{profile:?}");
        assert!(!rendered.contains("super-secret-value"));
        assert!(rendered.contains("has_secret: true"));
    }
}
