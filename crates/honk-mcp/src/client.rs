use std::time::Duration;

use anyhow::{Context, Result, bail};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use reqwest::{Client, Method, RequestBuilder};
use serde_json::Value;

use crate::config::DeviceProfile;

const PATH_SEGMENT_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'`')
    .add(b'{')
    .add(b'}');

pub fn encode_path_segment(segment: &str) -> String {
    utf8_percent_encode(segment, PATH_SEGMENT_ENCODE_SET).to_string()
}

pub struct HonkApiClient {
    http: Client,
    base_url: String,
    secret: Option<String>,
}

impl HonkApiClient {
    pub fn from_profile(profile: &DeviceProfile) -> Result<Self> {
        let base_url = profile.normalized_url()?;
        let timeout = Duration::from_secs(profile.timeout_secs.clamp(2, 120));
        // Bypass system HTTP_PROXY so LAN and Tailscale targets are always reached directly.
        let http = Client::builder()
            .no_proxy()
            .timeout(timeout)
            .build()
            .context("failed to build HTTP client")?;
        Ok(Self {
            http,
            base_url,
            secret: profile.bearer_secret().map(str::to_owned),
        })
    }

    fn request(&self, method: Method, path: &str) -> RequestBuilder {
        let url = format!("{}{}", self.base_url, path);
        let mut req = self.http.request(method, url);
        if let Some(secret) = &self.secret {
            req = req.bearer_auth(secret);
        }
        req
    }

    pub async fn get_json(&self, path: &str) -> Result<Value> {
        self.send_json(self.request(Method::GET, path)).await
    }

    pub async fn post_json(&self, path: &str, body: Option<&Value>) -> Result<Value> {
        let mut req = self.request(Method::POST, path);
        if let Some(body) = body {
            req = req.json(body);
        }
        self.send_json(req).await
    }

    pub async fn put_json(&self, path: &str, body: &Value) -> Result<Value> {
        let req = self.request(Method::PUT, path).json(body);
        self.send_json(req).await
    }

    pub async fn delete_json(&self, path: &str) -> Result<Value> {
        self.send_json(self.request(Method::DELETE, path)).await
    }

    async fn send_json(&self, req: RequestBuilder) -> Result<Value> {
        let resp = req.send().await.context("honk Native API request failed")?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .context("failed to read honk Native API response body")?;
        if !status.is_success() {
            let snippet = redact_sensitive_lines(&text);
            let truncated: String = snippet.chars().take(600).collect();
            bail!("honk API returned HTTP {}: {}", status.as_u16(), truncated);
        }
        if text.trim().is_empty() {
            return Ok(serde_json::json!({ "ok": true, "status": status.as_u16() }));
        }
        serde_json::from_str::<Value>(&text)
            .or_else(|_| Ok(serde_json::json!({ "raw": redact_sensitive_lines(&text) })))
    }
}

/// Redact secrets, Tailscale auth keys, passwords, and subscription URLs before exposing
/// raw `.dae` configuration text or error snippets to an AI agent.
pub fn redact_sensitive_lines(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for (idx, line) in input.lines().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        let is_secret_kv = [
            "auth_key:",
            "secret:",
            "password:",
            "token:",
            "tskey-",
        ]
        .iter()
        .any(|needle| lower.contains(needle));

        if is_secret_kv {
            if let Some((lhs, _)) = line.split_once(':') {
                out.push_str(lhs);
                out.push_str(": '<redacted>'");
            } else {
                out.push_str("<redacted>");
            }
            continue;
        }

        // Redact subscription URLs containing query tokens or userinfo.
        if (lower.contains("http://") || lower.contains("https://"))
            && (lower.contains("token=")
                || lower.contains("key=")
                || lower.contains("subscribe")
                || lower.contains("substore"))
        {
            if let Some((lhs, _)) = line.split_once(':') {
                out.push_str(lhs);
                out.push_str(": '<redacted-url>'");
            } else {
                out.push_str("<redacted-url>");
            }
            continue;
        }

        out.push_str(line);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_auth_keys_secrets_and_subscription_urls() {
        let sample = "\
tailscale {
    auth_key: 'tskey-auth-k123456-abcdef'
    hostname: 'y700'
}
subscription {
    airport: 'https://sub.example.com/api/v1/client/subscribe?token=abc123'
}
experimental {
    native_api {
        secret: 'my-token'
    }
}";
        let redacted = redact_sensitive_lines(sample);
        assert!(!redacted.contains("tskey-auth"));
        assert!(!redacted.contains("abc123"));
        assert!(!redacted.contains("my-token"));
        assert!(redacted.contains("hostname: 'y700'"));
    }

    #[test]
    fn encodes_non_ascii_group_names() {
        let encoded = encode_path_segment("香港 节点/01");
        assert!(!encoded.contains(' '));
        assert!(!encoded.contains('/'));
    }
}
