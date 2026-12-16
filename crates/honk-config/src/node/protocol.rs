use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose;
use serde::{Deserialize, Serialize};

use super::headers;
use super::validation::ValidationFailure;
use crate::types::NodeProtocol;

use super::{VlessConfig, identity_field};

/// Unified dialer options modeled after sing-box `DialerOptions`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DialerOptions {
    pub detour: Option<String>,
    pub bind_interface: Option<String>,
    pub inet4_bind_address: Option<Ipv4Addr>,
    pub inet6_bind_address: Option<Ipv6Addr>,
    pub routing_mark: Option<u32>,
    pub connect_timeout: Option<String>,
    pub tcp_fast_open: bool,
    pub tcp_multi_path: bool,
    pub udp_fragment: Option<bool>,
    /// Upstream detour chain IDs resolved during snapshot assembly (entry first).
    pub resolved_detour: Option<Arc<[uuid::Uuid]>>,
}

impl DialerOptions {
    pub fn is_empty(&self) -> bool {
        self.uses_plain_socket() && self.connect_timeout.is_none() && self.udp_fragment.is_none()
    }

    pub fn uses_plain_socket(&self) -> bool {
        self.detour.is_none()
            && self.bind_interface.is_none()
            && self.inet4_bind_address.is_none()
            && self.inet6_bind_address.is_none()
            && self.routing_mark.is_none()
            && !self.tcp_fast_open
            && !self.tcp_multi_path
    }

    pub fn connect_timeout_ms(&self) -> Option<u64> {
        self.connect_timeout
            .as_deref()
            .and_then(crate::types::parse_duration_ms)
    }

    pub(super) fn validate(&self) -> Result<(), ValidationFailure> {
        if let Some(detour) = &self.detour
            && detour.trim().is_empty()
        {
            return Err(ValidationFailure::new(
                Some("detour"),
                "detour outbound tag must not be empty",
            ));
        }
        if let Some(iface) = &self.bind_interface {
            let trimmed = iface.trim();
            let valid = !trimmed.is_empty()
                && trimmed.len() <= 15
                && trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
            if !valid {
                return Err(ValidationFailure::new(
                    Some("bind_interface"),
                    "bind_interface must be a valid interface name (1..=15 ASCII chars)",
                ));
            }
        }
        if let Some(raw) = &self.connect_timeout {
            let ms = crate::types::parse_duration_ms(raw).filter(|&v| v > 0);
            if ms.is_none() {
                return Err(ValidationFailure::new(
                    Some("connect_timeout"),
                    "connect_timeout must be a positive duration",
                ));
            }
        }
        Ok(())
    }
}

pub const MLDSA65_VERIFY_KEY_LEN: usize = 1952;

/// Decode an encoded REALITY ML-DSA-65 verification key (`pqv`) into 1952 bytes.
pub fn decode_reality_mldsa65_verify(encoded: &str) -> Option<[u8; MLDSA65_VERIFY_KEY_LEN]> {
    let encoded = encoded.trim();
    for engine in [
        &general_purpose::URL_SAFE_NO_PAD,
        &general_purpose::URL_SAFE,
        &general_purpose::STANDARD_NO_PAD,
        &general_purpose::STANDARD,
    ] {
        if let Ok(bytes) = engine.decode(encoded)
            && let Ok(key) = <[u8; MLDSA65_VERIFY_KEY_LEN]>::try_from(bytes.as_slice())
        {
            return Some(key);
        }
    }
    None
}

/// Map a canonical TLS 1.3 cipher suite name supported by BoringSSL REALITY.
pub fn reality_cipher_suite_id(name: &str) -> Option<u16> {
    match name.trim().to_ascii_uppercase().as_str() {
        "TLS_AES_128_GCM_SHA256" => Some(0x1301),
        "TLS_AES_256_GCM_SHA384" => Some(0x1302),
        "TLS_CHACHA20_POLY1305_SHA256" => Some(0x1303),
        _ => None,
    }
}

/// Return the canonical uppercase TLS 1.3 cipher suite name if supported.
pub fn canonical_reality_cipher_suite(name: &str) -> Option<&'static str> {
    match reality_cipher_suite_id(name)? {
        0x1301 => Some("TLS_AES_128_GCM_SHA256"),
        0x1302 => Some("TLS_AES_256_GCM_SHA384"),
        0x1303 => Some("TLS_CHACHA20_POLY1305_SHA256"),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct TlsOptions {
    pub enabled: bool,
    pub sni: Option<String>,
    pub disable_sni: bool,
    pub skip_cert_verify: bool,
    pub min_version: Option<String>,
    pub max_version: Option<String>,
    pub cipher_suites: Vec<String>,
    pub certificate: Vec<String>,
    pub certificate_path: Option<String>,
    pub client_certificate: Vec<String>,
    pub client_certificate_path: Option<String>,
    pub client_key: Vec<String>,
    pub client_key_path: Option<String>,
    pub utls_fingerprint: Option<String>,
    pub ech_enabled: bool,
    pub ech_config: Option<String>,
    pub ech_config_path: Option<String>,
    pub reality_public_key: Option<String>,
    pub reality_short_id: Option<String>,
    pub reality_spider_x: Option<String>,
    pub reality_mldsa65_verify: Option<String>,
    pub reality_cipher_suites: Vec<String>,
    pub pin_sha256: Option<String>,
    pub alpn: Vec<String>,
    pub key_exchange_groups: Vec<String>,
    pub fragment: bool,
    pub fragment_fallback_delay: Option<String>,
    pub record_fragment: bool,
}

/// Parse a TLS protocol version string (`"1.0"`, `"1.1"`, `"1.2"`, `"1.3"`) into
/// an ordered numeric code (`10..=13`).
pub fn parse_tls_version_code(raw: &str) -> Option<u8> {
    match raw.trim() {
        "1.0" => Some(10),
        "1.1" => Some(11),
        "1.2" => Some(12),
        "1.3" => Some(13),
        _ => None,
    }
}

/// Normalize a supported IANA TLS 1.2 / 1.3 cipher suite name.
pub fn canonical_tls_cipher_suite(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "TLS_RSA_WITH_AES_128_CBC_SHA" => Some("TLS_RSA_WITH_AES_128_CBC_SHA"),
        "TLS_RSA_WITH_AES_256_CBC_SHA" => Some("TLS_RSA_WITH_AES_256_CBC_SHA"),
        "TLS_RSA_WITH_AES_128_GCM_SHA256" => Some("TLS_RSA_WITH_AES_128_GCM_SHA256"),
        "TLS_RSA_WITH_AES_256_GCM_SHA384" => Some("TLS_RSA_WITH_AES_256_GCM_SHA384"),
        "TLS_AES_128_GCM_SHA256" => Some("TLS_AES_128_GCM_SHA256"),
        "TLS_AES_256_GCM_SHA384" => Some("TLS_AES_256_GCM_SHA384"),
        "TLS_CHACHA20_POLY1305_SHA256" => Some("TLS_CHACHA20_POLY1305_SHA256"),
        "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA" => Some("TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"),
        "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA" => Some("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA"),
        "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA" => Some("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"),
        "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA" => Some("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"),
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" => {
            Some("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256")
        }
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" => {
            Some("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384")
        }
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" => Some("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" => Some("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256" => {
            Some("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256")
        }
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256" => {
            Some("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256")
        }
        _ => None,
    }
}

/// True when `raw` names a supported uTLS ClientHello fingerprint family.
pub fn is_valid_utls_fingerprint(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "chrome"
            | "firefox"
            | "edge"
            | "safari"
            | "ios"
            | "android"
            | "360"
            | "qq"
            | "random"
            | "randomized"
    ) {
        return true;
    }
    [
        "chrome_", "chrome-", "firefox_", "firefox-", "edge_", "edge-", "safari_", "safari-",
        "ios_", "ios-", "android_", "android-",
    ]
    .iter()
    .any(|prefix| lower.starts_with(prefix) && lower.len() > prefix.len())
}

/// Normalize a supported TLS key-exchange group name.
pub fn canonical_tls_key_exchange_group(name: &str) -> Option<&'static str> {
    let trimmed = name.trim();
    if trimmed.eq_ignore_ascii_case("X25519MLKEM768") {
        Some("X25519MLKEM768")
    } else if trimmed.eq_ignore_ascii_case("SecP256r1MLKEM768") {
        Some("SecP256r1MLKEM768")
    } else if trimmed.eq_ignore_ascii_case("X25519") {
        Some("X25519")
    } else if trimmed.eq_ignore_ascii_case("SecP256r1")
        || trimmed.eq_ignore_ascii_case("P-256")
        || trimmed.eq_ignore_ascii_case("P256")
    {
        Some("SecP256r1")
    } else if trimmed.eq_ignore_ascii_case("SecP384r1")
        || trimmed.eq_ignore_ascii_case("P-384")
        || trimmed.eq_ignore_ascii_case("P384")
    {
        Some("SecP384r1")
    } else {
        None
    }
}

/// DNS can publish an ECHConfigList for a hostname, not an IP literal.
pub fn ech_discovery_name(server_name: &str) -> Option<&str> {
    let name = server_name.trim_end_matches('.');
    let host = name.trim_start_matches('[').trim_end_matches(']');
    (!name.is_empty() && host.parse::<std::net::IpAddr>().is_err()).then_some(name)
}

impl TlsOptions {
    /// True when any REALITY parameter (including auxiliary fields) is present.
    pub fn has_reality_fields(&self) -> bool {
        self.reality_public_key.is_some()
            || self.reality_short_id.is_some()
            || self.reality_spider_x.is_some()
            || self.reality_mldsa65_verify.is_some()
            || !self.reality_cipher_suites.is_empty()
    }

    /// Resolve key presence without turning incomplete REALITY intent into ordinary TLS.
    /// Decoding the key and short ID belongs to the outbound handshake parser.
    pub fn effective_reality_public_key(&self) -> Result<Option<&str>, &'static str> {
        match self.reality_public_key.as_deref().map(str::trim) {
            Some(key) if !key.is_empty() => Ok(Some(key)),
            None if !self.has_reality_fields() => Ok(None),
            _ => Err("REALITY requires reality_public_key"),
        }
    }

    pub fn normalize_reality(&mut self) {
        self.reality_mldsa65_verify = self
            .reality_mldsa65_verify
            .take()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty());
        let mut suites = Vec::with_capacity(self.reality_cipher_suites.len());
        for raw in std::mem::take(&mut self.reality_cipher_suites) {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let normalized = canonical_reality_cipher_suite(trimmed)
                .map_or_else(|| trimmed.to_owned(), str::to_owned);
            if !suites.contains(&normalized) {
                suites.push(normalized);
            }
        }
        self.reality_cipher_suites = suites;
    }

    pub fn normalize_key_exchange_groups(&mut self) {
        let mut normalized = Vec::with_capacity(self.key_exchange_groups.len());
        for raw in std::mem::take(&mut self.key_exchange_groups) {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let entry = canonical_tls_key_exchange_group(trimmed)
                .map_or_else(|| trimmed.to_owned(), str::to_owned);
            if !normalized.contains(&entry) {
                normalized.push(entry);
            }
        }
        self.key_exchange_groups = normalized;
    }

    pub(super) fn validate_reality(&self) -> Result<(), ValidationFailure> {
        if let Some(encoded) = self.reality_mldsa65_verify.as_deref()
            && decode_reality_mldsa65_verify(encoded).is_none()
        {
            return Err(ValidationFailure::new(
                Some("reality_mldsa65_verify"),
                "REALITY reality_mldsa65_verify must decode to a 1952-byte ML-DSA-65 key",
            ));
        }
        for suite in &self.reality_cipher_suites {
            if reality_cipher_suite_id(suite).is_none() {
                return Err(ValidationFailure::new(
                    Some("reality_cipher_suites"),
                    "unsupported REALITY TLS 1.3 cipher suite",
                ));
            }
        }
        Ok(())
    }

    /// True when the dial speaks TLS or authenticated REALITY.
    pub fn is_secure(&self) -> bool {
        self.enabled || matches!(self.effective_reality_public_key(), Ok(Some(_)))
    }

    pub fn uses_ech_discovery(&self) -> bool {
        self.ech_enabled && self.ech_config.is_none() && self.ech_config_path.is_none()
    }

    pub(super) fn check_xhttp_alpn(&self) -> Result<(), &'static str> {
        let has_duplicates = self
            .alpn
            .iter()
            .enumerate()
            .any(|(idx, proto)| self.alpn[idx + 1..].contains(proto));
        if has_duplicates {
            return Err("XHTTP ALPN must not contain duplicate entries");
        }
        if self.alpn.iter().any(|protocol| protocol == "h3") && self.alpn.len() > 1 {
            return Err("XHTTP H3 ALPN cannot be combined with TCP ALPNs");
        }
        if !self.alpn.is_empty()
            && self
                .alpn
                .iter()
                .all(|protocol| matches!(protocol.as_str(), "h2" | "http/1.1" | "h3"))
        {
            Ok(())
        } else {
            Err("XHTTP ALPN only supports h2, http/1.1, or h3")
        }
    }

    pub(super) fn validate_alpn(&self) -> Result<(), ValidationFailure> {
        let mut encoded_len = 0usize;
        for protocol in &self.alpn {
            let len = protocol.len();
            if !(1..=255).contains(&len) {
                return Err(ValidationFailure::new(
                    Some("tls_alpn"),
                    "TLS ALPN protocol names must be 1..=255 bytes",
                ));
            }
            encoded_len += len + 1;
        }
        if encoded_len > 65_533 {
            return Err(ValidationFailure::new(
                Some("tls_alpn"),
                "TLS ALPN protocol list exceeds 65533 encoded bytes",
            ));
        }
        Ok(())
    }

    pub(super) fn validate_key_exchange_groups(&self) -> Result<(), ValidationFailure> {
        let mut seen = Vec::with_capacity(self.key_exchange_groups.len());
        for raw in &self.key_exchange_groups {
            let Some(canonical) = canonical_tls_key_exchange_group(raw) else {
                return Err(ValidationFailure::new(
                    Some("tls_key_exchange_groups"),
                    "unsupported TLS key_exchange_group",
                ));
            };
            if seen.contains(&canonical) {
                return Err(ValidationFailure::new(
                    Some("tls_key_exchange_groups"),
                    "duplicate TLS key_exchange_groups entry",
                ));
            }
            seen.push(canonical);
        }
        Ok(())
    }

    pub fn requires_hybrid_key_exchange(&self) -> bool {
        !self.key_exchange_groups.is_empty()
            && self.key_exchange_groups.iter().all(|raw| {
                matches!(
                    canonical_tls_key_exchange_group(raw),
                    Some("X25519MLKEM768" | "SecP256r1MLKEM768")
                )
            })
    }

    pub(super) fn validate_fragment(&self) -> Result<(), ValidationFailure> {
        if let Some(raw) = &self.fragment_fallback_delay {
            parse_tls_fragment_fallback_delay_ms(raw).map_err(|message| {
                ValidationFailure::new(Some("tls_fragment_fallback_delay"), message)
            })?;
        }
        Ok(())
    }

    pub fn normalize_client_options(&mut self) {
        let trim_opt = |opt: &mut Option<String>| {
            *opt = opt
                .take()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty());
        };
        trim_opt(&mut self.min_version);
        trim_opt(&mut self.max_version);
        trim_opt(&mut self.certificate_path);
        trim_opt(&mut self.client_certificate_path);
        trim_opt(&mut self.client_key_path);
        trim_opt(&mut self.utls_fingerprint);
        let mut suites = Vec::with_capacity(self.cipher_suites.len());
        for raw in std::mem::take(&mut self.cipher_suites) {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let entry = canonical_tls_cipher_suite(trimmed)
                .map_or_else(|| trimmed.to_owned(), str::to_owned);
            if !suites.contains(&entry) {
                suites.push(entry);
            }
        }
        self.cipher_suites = suites;
        self.certificate.retain(|s| !s.trim().is_empty());
        self.client_certificate.retain(|s| !s.trim().is_empty());
        self.client_key.retain(|s| !s.trim().is_empty());
    }

    pub fn has_client_options(&self) -> bool {
        self.disable_sni
            || self.min_version.is_some()
            || self.max_version.is_some()
            || !self.cipher_suites.is_empty()
            || !self.certificate.is_empty()
            || self.certificate_path.is_some()
            || !self.client_certificate.is_empty()
            || self.client_certificate_path.is_some()
            || !self.client_key.is_empty()
            || self.client_key_path.is_some()
            || self.utls_fingerprint.is_some()
    }

    pub(super) fn validate_client_options(&self) -> Result<(), ValidationFailure> {
        let min_v = match self.min_version.as_deref() {
            Some(raw) => Some(parse_tls_version_code(raw).ok_or_else(|| {
                ValidationFailure::new(
                    Some("tls_min_version"),
                    "unsupported TLS min_version (expected 1.0, 1.1, 1.2, or 1.3)",
                )
            })?),
            None => None,
        };
        let max_v = match self.max_version.as_deref() {
            Some(raw) => Some(parse_tls_version_code(raw).ok_or_else(|| {
                ValidationFailure::new(
                    Some("tls_max_version"),
                    "unsupported TLS max_version (expected 1.0, 1.1, 1.2, or 1.3)",
                )
            })?),
            None => None,
        };
        if let (Some(min_v), Some(max_v)) = (min_v, max_v)
            && min_v > max_v
        {
            return Err(ValidationFailure::new(
                Some("tls_min_version"),
                "TLS min_version cannot exceed max_version",
            ));
        }
        for suite in &self.cipher_suites {
            if canonical_tls_cipher_suite(suite).is_none() {
                return Err(ValidationFailure::new(
                    Some("tls_cipher_suites"),
                    "unsupported TLS cipher suite",
                ));
            }
        }
        let has_client_cert =
            !self.client_certificate.is_empty() || self.client_certificate_path.is_some();
        let has_client_key = !self.client_key.is_empty() || self.client_key_path.is_some();
        if has_client_cert != has_client_key {
            return Err(ValidationFailure::new(
                Some("tls_client_certificate"),
                "TLS mTLS requires both client_certificate/client_certificate_path and client_key/client_key_path",
            ));
        }
        if let Some(fp) = self.utls_fingerprint.as_deref()
            && !is_valid_utls_fingerprint(fp)
        {
            return Err(ValidationFailure::new(
                Some("tls_utls"),
                "unsupported uTLS fingerprint",
            ));
        }
        Ok(())
    }
}

/// Parse `global.tls_fragment_length` (`"50-100"` or `"64"`).
pub fn parse_tls_fragment_length(raw: &str) -> Result<Option<(usize, usize)>, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let (min_raw, max_raw) = match trimmed.split_once('-') {
        Some((min, max)) => (min.trim(), max.trim()),
        None => (trimmed, trimmed),
    };
    let min: usize = min_raw
        .parse()
        .map_err(|_| "tls_fragment_length must be a positive integer or min-max range")?;
    let max: usize = max_raw
        .parse()
        .map_err(|_| "tls_fragment_length must be a positive integer or min-max range")?;
    if min == 0 || max == 0 || max > u16::MAX as usize {
        return Err("tls_fragment_length bounds must be between 1 and 65535");
    }
    if min > max {
        return Err("tls_fragment_length min must not exceed max");
    }
    Ok(Some((min, max)))
}

/// Parse `global.tls_fragment_interval` (`"10-20"`, `"10ms-20ms"`, or `"10ms"`).
pub fn parse_tls_fragment_interval_ms(raw: &str) -> Result<Option<(u64, u64)>, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let (min_raw, max_raw) = match trimmed.split_once('-') {
        Some((min, max)) => (min.trim(), max.trim()),
        None => (trimmed, trimmed),
    };
    let min = crate::types::parse_duration_ms(min_raw)
        .ok_or("tls_fragment_interval must be a duration or min-max range in ms/s")?;
    let max = crate::types::parse_duration_ms(max_raw)
        .ok_or("tls_fragment_interval must be a duration or min-max range in ms/s")?;
    if max > u16::MAX as u64 {
        return Err("tls_fragment_interval must not exceed 65535ms");
    }
    if min > max {
        return Err("tls_fragment_interval min must not exceed max");
    }
    Ok(Some((min, max)))
}

/// Parse outbound `tls.fragment_fallback_delay` (`"500ms"`, `"0.5s"`, etc.).
pub fn parse_tls_fragment_fallback_delay_ms(raw: &str) -> Result<Option<u64>, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let ms = crate::types::parse_duration_ms(trimmed)
        .ok_or("tls.fragment_fallback_delay must be a valid millisecond/second duration")?;
    if ms > u16::MAX as u64 {
        return Err("tls.fragment_fallback_delay must not exceed 65535ms");
    }
    Ok(Some(ms))
}

#[derive(Debug, Clone, PartialEq)]
pub struct StreamTransportOptions {
    pub transport: String,
    pub ws_path: Option<String>,
    pub ws_host: Option<String>,
    /// Additional WebSocket/HTTPUpgrade upgrade headers (`Host` stays in [`Self::ws_host`]).
    pub ws_headers: BTreeMap<String, String>,
    /// WebSocket 0-RTT early data byte limit (`0` disables early data).
    pub ws_max_early_data: u32,
    /// HTTP header carrying base64url early data (e.g. `sec-websocket-protocol`), or `None` for URI path mode.
    pub ws_early_data_header: Option<String>,
    pub grpc_service: Option<String>,
    /// HTTP stream transport method (`PUT`/`GET`/`POST`, empty = `PUT` per V2Ray HTTP).
    pub http_method: Option<String>,
    pub xhttp: Option<super::XhttpOptions>,
}

impl Default for StreamTransportOptions {
    fn default() -> Self {
        Self {
            transport: "tcp".to_string(),
            ws_path: None,
            ws_host: None,
            ws_headers: BTreeMap::new(),
            ws_max_early_data: 0,
            ws_early_data_header: None,
            grpc_service: None,
            http_method: None,
            xhttp: None,
        }
    }
}

impl StreamTransportOptions {
    pub const MAX_EARLY_DATA: u32 = 65_535;

    pub fn is_xhttp(&self) -> bool {
        self.transport == "xhttp"
    }

    pub fn validate(&self) -> Result<(), (&'static str, &'static str)> {
        self.check()
    }

    /// Extract Xray-style `?ed=<N>` early data parameter from [`Self::ws_path`].
    pub fn extract_ws_ed_query(&mut self) -> Result<(), &'static str> {
        let Some(path) = self.ws_path.as_deref() else {
            return Ok(());
        };
        let Some((base, query)) = path.split_once('?') else {
            return Ok(());
        };
        let mut kept = Vec::new();
        let mut parsed_ed: Option<u32> = None;
        for pair in query.split('&') {
            if let Some((key, value)) = pair.split_once('=')
                && key == "ed"
            {
                let value: u32 = value
                    .parse()
                    .ok()
                    .filter(|&n| n <= Self::MAX_EARLY_DATA)
                    .ok_or("WebSocket ed early data limit must be 0..=65535")?;
                if parsed_ed.replace(value).is_some_and(|prev| prev != value) {
                    return Err("conflicting WebSocket ed early data parameters");
                }
            } else if !pair.is_empty() {
                kept.push(pair);
            }
        }
        if let Some(ed) = parsed_ed {
            self.ws_path = Some(if kept.is_empty() {
                base.to_owned()
            } else {
                format!("{base}?{}", kept.join("&"))
            });
            if ed > 0 && self.ws_max_early_data == 0 {
                self.ws_max_early_data = ed;
                if self.ws_early_data_header.is_none() {
                    self.ws_early_data_header = Some("sec-websocket-protocol".to_owned());
                }
            }
        }
        Ok(())
    }

    pub fn normalize(&mut self) -> Result<(), (&'static str, &'static str)> {
        let kind = crate::options::vocab::xhttp_stream_transport(&self.transport)
            .map_err(|message| ("transport", message))?;
        if kind == "xhttp" {
            self.transport = "xhttp".into();
            self.xhttp
                .get_or_insert_with(Default::default)
                .normalize()
                .map_err(|message| ("xhttp", message))?;
        }
        self.ws_early_data_header = self
            .ws_early_data_header
            .take()
            .map(|value| value.trim().to_ascii_lowercase())
            .filter(|value| !value.is_empty());
        self.http_method = self
            .http_method
            .take()
            .map(|value| value.trim().to_ascii_uppercase())
            .filter(|value| !value.is_empty());
        headers::normalize(&mut self.ws_headers).map_err(|message| ("ws_headers", message))?;
        self.check()
    }

    /// Headers tungstenite writes or verifies itself, plus ones that would
    /// alter framing.
    const MANAGED_WS_HEADERS: &[&str] = &[
        "host",
        "connection",
        "upgrade",
        "sec-websocket-key",
        "sec-websocket-version",
        "sec-websocket-extensions",
        "sec-websocket-accept",
        "sec-websocket-protocol",
        "content-length",
        "transfer-encoding",
    ];

    /// Headers reserved for HTTP framing or WebSocket handshake integrity, excluding
    /// `sec-websocket-protocol` which carries early data in Xray/sing-box configs.
    const FORBIDDEN_EARLY_DATA_HEADERS: &[&str] = &[
        "host",
        "connection",
        "upgrade",
        "sec-websocket-key",
        "sec-websocket-version",
        "sec-websocket-extensions",
        "sec-websocket-accept",
        "content-length",
        "transfer-encoding",
    ];

    pub(super) fn check(&self) -> Result<(), (&'static str, &'static str)> {
        let kind = crate::options::vocab::xhttp_stream_transport(&self.transport)
            .map_err(|message| ("transport", message))?;
        if kind == "xhttp" {
            if !self.is_xhttp() {
                return Err((
                    "transport",
                    "XHTTP transport must be normalized before admission",
                ));
            }
            self.xhttp
                .as_ref()
                .ok_or(("xhttp", "XHTTP requires canonical options"))?
                .validate()
                .map_err(|message| ("xhttp", message))?;
            if self.ws_path.is_some()
                || self.ws_host.is_some()
                || !self.ws_headers.is_empty()
                || self.ws_max_early_data > 0
                || self.ws_early_data_header.is_some()
                || self.grpc_service.is_some()
            {
                return Err(("xhttp", "XHTTP cannot use WebSocket or gRPC options"));
            }
        } else if self.xhttp.is_some() {
            return Err(("xhttp", "XHTTP options require XHTTP transport"));
        }
        if kind == "quic"
            && (self.xhttp.is_some()
                || self.ws_path.is_some()
                || self.ws_host.is_some()
                || !self.ws_headers.is_empty()
                || self.ws_max_early_data > 0
                || self.ws_early_data_header.is_some()
                || self.grpc_service.is_some())
        {
            return Err((
                "transport",
                "QUIC transport cannot use WebSocket, gRPC or XHTTP options",
            ));
        }
        if !self.ws_headers.is_empty() {
            if !matches!(kind, "ws" | "httpupgrade" | "http") {
                return Err((
                    "ws_headers",
                    "headers require WebSocket, HTTPUpgrade, or HTTP transport",
                ));
            }
            headers::validate(&self.ws_headers, Self::MANAGED_WS_HEADERS)
                .map_err(|message| ("ws_headers", message))?;
        }
        if let Some(method) = self.http_method.as_deref() {
            if kind != "http" {
                return Err(("transport", "http method requires HTTP transport"));
            }
            if !matches!(
                method,
                "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS"
            ) {
                return Err(("transport", "unsupported HTTP transport method"));
            }
        }
        if self.ws_max_early_data > 0 || self.ws_early_data_header.is_some() {
            if kind != "ws" {
                return Err((
                    "ws_max_early_data",
                    "WebSocket early data requires WebSocket transport",
                ));
            }
            if self.ws_max_early_data == 0 || self.ws_max_early_data > Self::MAX_EARLY_DATA {
                return Err((
                    "ws_max_early_data",
                    "WebSocket max early data must be 1..=65535 when enabled",
                ));
            }
            if let Some(header) = self.ws_early_data_header.as_deref() {
                let normalized = header.to_ascii_lowercase();
                if http::header::HeaderName::from_bytes(normalized.as_bytes()).is_err() {
                    return Err((
                        "ws_early_data_header",
                        "invalid WebSocket early data header name",
                    ));
                }
                if Self::FORBIDDEN_EARLY_DATA_HEADERS.contains(&normalized.as_str()) {
                    return Err((
                        "ws_early_data_header",
                        "reserved WebSocket early data header name",
                    ));
                }
                if self.ws_headers.contains_key(&normalized) {
                    return Err((
                        "ws_early_data_header",
                        "WebSocket early data header collides with ws_headers",
                    ));
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct QuicOptions {
    pub tls: TlsOptions,
    pub mtu: Option<u16>,
    pub disable_mtu_discovery: bool,
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum MultiplexProtocol {
    #[default]
    H2Mux,
    Smux,
    Yamux,
}

impl MultiplexProtocol {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::H2Mux => "h2mux",
            Self::Smux => "smux",
            Self::Yamux => "yamux",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct MultiplexBrutalOptions {
    pub enabled: bool,
    pub up_mbps: u32,
    pub down_mbps: u32,
}

impl MultiplexBrutalOptions {
    pub const MIN_SPEED_BPS: u64 = 65_536;

    pub fn normalize(&mut self) {
        if !self.enabled {
            *self = Self::default();
        }
    }

    pub fn send_bps(&self) -> u64 {
        u64::from(self.up_mbps).saturating_mul(1_000_000)
    }

    pub fn receive_bps(&self) -> u64 {
        u64::from(self.down_mbps).saturating_mul(1_000_000)
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if !self.enabled {
            return Ok(());
        }
        if self.send_bps() < Self::MIN_SPEED_BPS {
            return Err("multiplex brutal upload speed must be at least 1 Mbps");
        }
        if self.receive_bps() < Self::MIN_SPEED_BPS {
            return Err("multiplex brutal download speed must be at least 1 Mbps");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct MultiplexOptions {
    pub enabled: bool,
    pub protocol: MultiplexProtocol,
    pub max_connections: u16,
    pub min_streams: u16,
    pub max_streams: u16,
    pub padding: bool,
    pub brutal: MultiplexBrutalOptions,
}

impl MultiplexOptions {
    pub fn normalize(&mut self) {
        if !self.enabled {
            *self = Self::default();
        } else {
            self.brutal.normalize();
        }
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if !self.enabled {
            return Ok(());
        }
        if self.max_connections > 128 {
            return Err("multiplex max_connections must be at most 128");
        }
        if self.min_streams > 1024 || self.max_streams > 1024 {
            return Err("multiplex min_streams/max_streams must be at most 1024");
        }
        if self.max_streams > 0 && (self.max_connections > 0 || self.min_streams > 0) {
            return Err("multiplex max_streams cannot combine with max_connections or min_streams");
        }
        self.brutal.validate()?;
        Ok(())
    }

    pub(super) fn fingerprint_into(&self, out: &mut String) {
        if !self.enabled {
            return;
        }
        use std::fmt::Write;
        let _ = write!(
            out,
            "|mux:{},{},{},{},{}",
            self.protocol.as_str(),
            self.max_connections,
            self.min_streams,
            self.max_streams,
            u8::from(self.padding)
        );
        if self.brutal.enabled {
            let _ = write!(
                out,
                ",brutal:{}:{}",
                self.brutal.up_mbps, self.brutal.down_mbps
            );
        }
    }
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

/// SOCKS wire protocol version for `socks5` nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SocksVersion {
    #[default]
    #[serde(rename = "5", alias = "v5", alias = "V5", alias = "socks5")]
    V5,
    #[serde(rename = "4", alias = "v4", alias = "V4", alias = "socks4")]
    V4,
    #[serde(
        rename = "4a",
        alias = "v4a",
        alias = "V4a",
        alias = "V4A",
        alias = "socks4a"
    )]
    V4a,
}

impl SocksVersion {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V5 => "5",
            Self::V4 => "4",
            Self::V4a => "4a",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "5" | "v5" | "socks5" => Some(Self::V5),
            "4" | "v4" | "socks4" => Some(Self::V4),
            "4a" | "v4a" | "socks4a" => Some(Self::V4a),
            _ => None,
        }
    }

    pub fn is_v5(self) -> bool {
        self == Self::V5
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Socks5Config {
    pub version: SocksVersion,
    pub username: Option<String>,
    pub password: Option<String>,
    pub udp_over_tcp: bool,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct TrojanConfig {
    pub password: Option<String>,
    pub network: Option<String>,
    pub shadowsocks: Option<TrojanShadowsocksConfig>,
    pub multiplex: MultiplexOptions,
    pub transport: StreamTransportOptions,
    pub tls: TlsOptions,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct VmessConfig {
    pub uuid: Option<String>,
    pub encryption: Option<String>,
    pub global_padding: bool,
    pub authenticated_length: bool,
    pub network: Option<String>,
    pub udp_over_tcp: bool,
    pub packet_encoding: Option<String>,
    pub multiplex: MultiplexOptions,
    pub transport: StreamTransportOptions,
    pub tls: TlsOptions,
}

impl VmessConfig {
    pub fn udp_enabled(&self) -> bool {
        (self.udp_over_tcp || self.packet_encoding.is_some() || self.multiplex.enabled)
            && self.network.as_deref().is_none_or(|network| {
                matches!(
                    crate::options::vocab::packet_network(network),
                    Ok(Some(true))
                )
            })
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Hysteria2Config {
    pub auth: Option<String>,
    pub obfs: Option<String>,
    pub obfs_type: Option<String>,
    pub obfs_gecko_min_packet_size: Option<u16>,
    pub obfs_gecko_max_packet_size: Option<u16>,
    pub up_mbps: Option<u32>,
    pub down_mbps: Option<u32>,
    pub bbr_profile: Option<String>,
    pub port_hopping: Option<String>,
    pub hop_interval: Option<u64>,
    pub hop_interval_max: Option<u64>,
    pub init_stream_recv_window: Option<u64>,
    pub init_conn_recv_window: Option<u64>,
    pub quic: QuicOptions,
}

impl Hysteria2Config {
    pub fn obfs_kind(&self) -> Option<&str> {
        match self.obfs_type.as_deref().map(str::trim) {
            Some(kind) if !kind.is_empty() => Some(kind),
            _ if self.obfs.as_deref().is_some_and(|p| !p.is_empty()) => Some("salamander"),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct TuicConfig {
    pub uuid: Option<String>,
    pub password: Option<String>,
    pub congestion: Option<String>,
    pub alpn: Option<String>,
    pub udp_relay_mode: Option<String>,
    pub udp_over_stream: bool,
    pub zero_rtt: bool,
    pub heartbeat_interval: Option<u64>,
    pub init_stream_recv_window: Option<u64>,
    pub init_conn_recv_window: Option<u64>,
    pub quic: QuicOptions,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct AnyTlsConfig {
    pub password: Option<String>,
    pub network: Option<String>,
    pub min_idle_session: Option<usize>,
    pub idle_session_check_interval: Option<u64>,
    pub idle_session_timeout: Option<u64>,
    pub padding_scheme: Option<String>,
    pub disable_reuse: bool,
    pub tls: TlsOptions,
}

fn normalize_quic_congestion(
    raw: Option<String>,
    field: &'static str,
    allow_bbr2: bool,
) -> Result<Option<String>, (&'static str, &'static str)> {
    let Some(val) = raw
        .map(|c| c.trim().to_ascii_lowercase())
        .filter(|c| !c.is_empty())
    else {
        return Ok(None);
    };
    match val.as_str() {
        "cubic" => Ok(Some("cubic".to_owned())),
        "bbr" => Ok(Some("bbr".to_owned())),
        "bbr2" if allow_bbr2 => Ok(Some("bbr".to_owned())),
        "new_reno" | "newreno" | "new-reno" | "reno" => Ok(Some("new_reno".to_owned())),
        _ => Err((field, "congestion control must be cubic, bbr, or new_reno")),
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct HttpConfig {
    pub username: Option<String>,
    pub password: Option<String>,
    pub tls: TlsOptions,
    pub headers: BTreeMap<String, String>,
    pub http_version: Option<String>,
    pub disable_version_fallback: bool,
    pub h3_congestion_control: Option<String>,
    pub resolve_hostname: bool,
}

impl HttpConfig {
    pub fn normalize(&mut self) -> Result<(), (&'static str, &'static str)> {
        headers::normalize(&mut self.headers).map_err(|msg| ("http_headers", msg))?;
        self.http_version = match self.http_version.take() {
            Some(version) => crate::options::vocab::http_version(&version)
                .map_err(|msg| ("http_version", msg))?
                .map(str::to_owned),
            None => None,
        };
        self.h3_congestion_control = normalize_quic_congestion(
            self.h3_congestion_control.take(),
            "h3_congestion_control",
            false,
        )?;
        Ok(())
    }

    pub(super) fn check(&self) -> Result<(), (&'static str, &'static str)> {
        headers::validate(
            &self.headers,
            &[
                "proxy-authorization",
                "connection",
                "proxy-connection",
                "content-length",
                "transfer-encoding",
                "upgrade",
            ],
        )
        .map_err(|msg| ("http_headers", msg))?;
        if let Some(version) = self.http_version.as_deref()
            && !matches!(version, "http/1.1" | "h2" | "h3")
        {
            return Err((
                "http_version",
                "HTTP proxy version must be normalized before validation",
            ));
        }
        if self.http_version.as_deref() == Some("h3") && !self.tls.enabled {
            return Err(("tls", "HTTP/3 proxy requires enabled TLS"));
        }
        if let Some(cc) = self.h3_congestion_control.as_deref()
            && !matches!(cc, "cubic" | "bbr" | "new_reno")
        {
            return Err((
                "h3_congestion_control",
                "HTTP/3 congestion control must be cubic, bbr, or new_reno",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct NaiveConfig {
    pub username: Option<String>,
    pub password: Option<String>,
    pub tls: TlsOptions,
    pub headers: BTreeMap<String, String>,
    pub insecure_concurrency: Option<u8>,
    pub padding: Option<bool>,
    pub udp_over_tcp: bool,
    pub quic: bool,
    pub quic_congestion_control: Option<String>,
}

impl NaiveConfig {
    pub fn normalize(&mut self) -> Result<(), (&'static str, &'static str)> {
        headers::normalize(&mut self.headers).map_err(|msg| ("naive_headers", msg))?;
        self.quic_congestion_control = normalize_quic_congestion(
            self.quic_congestion_control.take(),
            "quic_congestion_control",
            true,
        )?;
        Ok(())
    }

    pub fn padding_enabled(&self) -> bool {
        self.padding.unwrap_or(true)
    }

    pub(super) fn check(&self) -> Result<(), (&'static str, &'static str)> {
        headers::validate(
            &self.headers,
            &[
                "proxy-authorization",
                "padding",
                "padding-type-request",
                "padding-type-reply",
                "connection",
                "proxy-connection",
                "content-length",
                "transfer-encoding",
                "upgrade",
            ],
        )
        .map_err(|msg| ("naive_headers", msg))?;
        if self.insecure_concurrency == Some(0) {
            return Err((
                "naive_insecure_concurrency",
                "NaiveProxy insecure_concurrency must be at least 1",
            ));
        }
        if let Some(cc) = self.quic_congestion_control.as_deref()
            && !matches!(cc, "cubic" | "bbr" | "new_reno")
        {
            return Err((
                "quic_congestion_control",
                "NaiveProxy QUIC congestion control must be bbr, cubic, or new_reno",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct ShadowTlsConfig {
    pub version: Option<u8>,
    pub password: Option<String>,
    pub tls: TlsOptions,
    pub strict_mode: bool,
}

impl ShadowTlsConfig {
    pub fn effective_version(&self) -> u8 {
        self.version.unwrap_or(3)
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct WireGuardConfig {
    pub private_key: Option<String>,
    pub public_key: Option<String>,
    pub preshared_key: Option<String>,
    pub local_address: Vec<String>,
    pub mtu: Option<u16>,
    pub reserved: Option<[u8; 3]>,
    pub persistent_keepalive: Option<u16>,
    pub network: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct MasqueConfig {
    pub username: Option<String>,
    pub password: Option<String>,
    pub local_address: Vec<String>,
    pub path: Option<String>,
    pub headers: BTreeMap<String, String>,
    pub version: Option<u8>,
    pub disable_version_fallback: bool,
    pub http2_connect_mode: Option<String>,
    pub capsule_include_context_id: Option<bool>,
    pub address_mode: Option<String>,
    pub advertise_routes: Vec<String>,
    pub mtu: Option<u16>,
    pub congestion: Option<String>,
    pub warp: bool,
    pub private_key: Option<String>,
    pub peer_public_key: Option<String>,
    pub network: Option<String>,
    pub tls: TlsOptions,
}

impl MasqueConfig {
    pub fn effective_version(&self) -> u8 {
        self.version.unwrap_or(3)
    }

    pub fn effective_mtu(&self) -> u16 {
        self.mtu.unwrap_or(1280)
    }

    pub fn is_plain_h2_connect(&self) -> bool {
        self.http2_connect_mode.as_deref() == Some("plain")
    }

    pub fn includes_capsule_context_id(&self) -> bool {
        self.capsule_include_context_id.unwrap_or(true)
    }

    pub fn requests_static_addresses(&self) -> bool {
        match self.address_mode.as_deref() {
            Some("request") => true,
            Some("static") => false,
            _ => !self.warp && !self.local_address.is_empty(),
        }
    }

    pub fn effective_path(&self) -> String {
        match self
            .path
            .as_deref()
            .map(str::trim)
            .filter(|path| !path.is_empty())
        {
            Some(path) => {
                let with_slash = if path.starts_with('/') {
                    path.to_owned()
                } else {
                    format!("/{path}")
                };
                with_slash
                    .replace("{target}", "*")
                    .replace("{ipproto}", "*")
            }
            None if self.warp => "/".to_owned(),
            None => "/.well-known/masque/ip/*/*/".to_owned(),
        }
    }

    pub fn normalize(&mut self) -> Result<(), (&'static str, &'static str)> {
        headers::normalize(&mut self.headers).map_err(|msg| ("masque_headers", msg))?;
        self.path = self
            .path
            .take()
            .map(|p| p.trim().to_owned())
            .filter(|p| !p.is_empty());
        self.congestion =
            normalize_quic_congestion(self.congestion.take(), "masque_congestion", false)?;
        self.http2_connect_mode = match self
            .http2_connect_mode
            .take()
            .map(|m| m.trim().to_ascii_lowercase())
            .filter(|m| !m.is_empty())
            .as_deref()
        {
            Some("extended") => Some("extended".to_owned()),
            Some("plain") => Some("plain".to_owned()),
            Some(other) => {
                self.http2_connect_mode = Some(other.to_owned());
                return Err((
                    "http2_connect_mode",
                    "MASQUE http2_connect_mode must be extended or plain",
                ));
            }
            None => None,
        };
        self.address_mode = match self
            .address_mode
            .take()
            .map(|m| m.trim().to_ascii_lowercase())
            .filter(|m| !m.is_empty())
            .as_deref()
        {
            Some("static") => Some("static".to_owned()),
            Some("request") => Some("request".to_owned()),
            Some(other) => {
                self.address_mode = Some(other.to_owned());
                return Err((
                    "address_mode",
                    "MASQUE address_mode must be static or request",
                ));
            }
            None => None,
        };
        self.private_key = self
            .private_key
            .take()
            .map(|k| k.trim().to_owned())
            .filter(|k| !k.is_empty());
        self.peer_public_key = self
            .peer_public_key
            .take()
            .map(|k| k.trim().to_owned())
            .filter(|k| !k.is_empty());
        Ok(())
    }

    pub(super) fn check(&self) -> Result<(), (&'static str, &'static str)> {
        headers::validate(
            &self.headers,
            &[
                "connection",
                "upgrade",
                "proxy-connection",
                "content-length",
                "transfer-encoding",
                "proxy-authorization",
                "authorization",
                "capsule-protocol",
                "host",
            ],
        )
        .map_err(|msg| ("masque_headers", msg))?;
        if let Some(version) = self.version
            && !matches!(version, 1..=3)
        {
            return Err(("masque_version", "MASQUE version must be 1, 2, or 3"));
        }
        if self.effective_version() == 3 && !self.tls.enabled {
            return Err(("tls", "MASQUE HTTP/3 requires enabled TLS"));
        }
        if let Some(mtu) = self.mtu
            && !(1280..=9000).contains(&mtu)
        {
            return Err(("masque_mtu", "MASQUE mtu must be between 1280 and 9000"));
        }
        if self
            .local_address
            .iter()
            .any(|addr| parse_wireguard_local_ip(addr).is_none())
        {
            return Err((
                "masque_local_address",
                "MASQUE local_address entries must be valid IP or CIDR addresses",
            ));
        }
        if let Some(cc) = self.congestion.as_deref()
            && !matches!(cc, "cubic" | "bbr" | "new_reno")
        {
            return Err((
                "masque_congestion",
                "MASQUE congestion control must be cubic, bbr, or new_reno",
            ));
        }
        if let Some(path) = self.path.as_deref()
            && path.bytes().any(|b| b <= b' ' || b == 0x7f)
        {
            return Err((
                "masque_path",
                "MASQUE path must not contain whitespace or control characters",
            ));
        }
        if self.warp && self.private_key.is_none() {
            return Err((
                "masque_private_key",
                "WARP MASQUE requires masque_private_key (ECDSA P-256 PKCS#8 base64 or PEM)",
            ));
        }
        if let Some(mode) = self.http2_connect_mode.as_deref()
            && !matches!(mode, "extended" | "plain")
        {
            return Err((
                "http2_connect_mode",
                "MASQUE http2_connect_mode must be extended or plain",
            ));
        }
        if let Some(mode) = self.address_mode.as_deref() {
            if !matches!(mode, "static" | "request") {
                return Err((
                    "address_mode",
                    "MASQUE address_mode must be static or request",
                ));
            }
            if self.local_address.is_empty() {
                return Err(("address_mode", "MASQUE address_mode requires local_address"));
            }
        }
        if self
            .advertise_routes
            .iter()
            .any(|cidr| cidr.trim().parse::<ipnet::IpNet>().is_err())
        {
            return Err((
                "advertise_routes",
                "MASQUE advertise_routes entries must be valid CIDR prefixes",
            ));
        }
        Ok(())
    }
}

/// Decode a base64-encoded 32-byte WireGuard key (standard or URL-safe, with or without padding).
pub fn decode_wireguard_key(encoded: &str) -> Option<[u8; 32]> {
    let encoded = encoded.trim();
    for engine in [
        &general_purpose::STANDARD,
        &general_purpose::STANDARD_NO_PAD,
        &general_purpose::URL_SAFE,
        &general_purpose::URL_SAFE_NO_PAD,
    ] {
        if let Ok(bytes) = engine.decode(encoded)
            && let Ok(key) = <[u8; 32]>::try_from(bytes.as_slice())
        {
            return Some(key);
        }
    }
    None
}

/// Parse a WireGuard interface local IP or CIDR (`10.0.0.2/32`, `fd00::2/128`, `10.0.0.2`).
pub fn parse_wireguard_local_ip(raw: &str) -> Option<std::net::IpAddr> {
    let trimmed = raw.trim();
    match trimmed.split_once('/') {
        Some((ip_str, prefix_str)) => {
            let ip: std::net::IpAddr = ip_str.trim().parse().ok()?;
            let prefix: u8 = prefix_str.trim().parse().ok()?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            (prefix <= max).then_some(ip)
        }
        None => trimmed.parse().ok(),
    }
}

/// A chain declaration and its snapshot-local binding, both entry first.
#[derive(Debug, Clone, PartialEq)]
pub struct ChainConfig {
    pub(super) hops: Vec<String>,
    pub(super) resolved: Option<std::sync::Arc<[uuid::Uuid]>>,
}

impl ChainConfig {
    pub(super) fn new(hops: Vec<String>) -> Self {
        Self {
            hops,
            resolved: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct SnellConfig {
    pub psk: Option<String>,
    pub version: Option<u8>,
    pub cipher: Option<String>,
    pub userkey: Option<String>,
    pub mode: Option<String>,
    pub network: Option<String>,
    pub reuse: Option<bool>,
    pub obfs: Option<String>,
    pub obfs_host: Option<String>,
    pub obfs_uri: Option<String>,
    pub quic_proxy: bool,
}

/// Rejects empty hostnames, values exceeding the RFC 1034 253-byte FQDN ceiling,
/// or any control/whitespace byte that could split headers or smuggle request data.
pub fn is_valid_obfs_host(host: &str) -> bool {
    !host.is_empty() && host.len() <= 253 && !host.bytes().any(|b| b <= b' ' || b == 0x7f)
}

/// Validates an HTTP simple-obfs request target path.
pub fn is_valid_obfs_uri(uri: &str) -> bool {
    uri.starts_with('/') && uri.len() <= 2048 && !uri.bytes().any(|b| b <= b' ' || b == 0x7f)
}

#[derive(Debug, Clone, PartialEq)]
pub enum OutboundConfig {
    Shadowsocks(ShadowsocksConfig),
    Trojan(TrojanConfig),
    Vmess(VmessConfig),
    Vless(VlessConfig),
    Socks5(Socks5Config),
    Hysteria2(Hysteria2Config),
    Tuic(TuicConfig),
    AnyTls(AnyTlsConfig),
    Snell(SnellConfig),
    Http(HttpConfig),
    Naive(NaiveConfig),
    ShadowTls(ShadowTlsConfig),
    WireGuard(WireGuardConfig),
    Masque(MasqueConfig),
    Direct,
    Block,
    Chain(ChainConfig),
    Tailscale,
}

impl Default for OutboundConfig {
    fn default() -> Self {
        Self::Shadowsocks(ShadowsocksConfig::default())
    }
}

impl OutboundConfig {
    pub fn from_protocol(protocol: NodeProtocol) -> Self {
        match protocol {
            NodeProtocol::SS => Self::Shadowsocks(ShadowsocksConfig::default()),
            NodeProtocol::Trojan => Self::Trojan(TrojanConfig::default()),
            NodeProtocol::VMess => Self::Vmess(VmessConfig::default()),
            NodeProtocol::VLess => Self::Vless(VlessConfig::default()),
            NodeProtocol::Socks5 => Self::Socks5(Socks5Config::default()),
            NodeProtocol::Hysteria2 => Self::Hysteria2(Hysteria2Config::default()),
            NodeProtocol::Tuic => Self::Tuic(TuicConfig::default()),
            NodeProtocol::AnyTLS => Self::AnyTls(AnyTlsConfig::default()),
            NodeProtocol::Snell => Self::Snell(SnellConfig::default()),
            NodeProtocol::Http => Self::Http(HttpConfig::default()),
            NodeProtocol::Naive => Self::Naive(NaiveConfig::default()),
            NodeProtocol::ShadowTls => Self::ShadowTls(ShadowTlsConfig::default()),
            NodeProtocol::WireGuard => Self::WireGuard(WireGuardConfig::default()),
            NodeProtocol::Masque => Self::Masque(MasqueConfig::default()),
            NodeProtocol::Direct => Self::Direct,
            NodeProtocol::Block => Self::Block,
            NodeProtocol::Chain => Self::Chain(ChainConfig::new(Vec::new())),
            NodeProtocol::Tailscale => Self::Tailscale,
        }
    }

    pub fn protocol(&self) -> NodeProtocol {
        match self {
            Self::Shadowsocks(_) => NodeProtocol::SS,
            Self::Trojan(_) => NodeProtocol::Trojan,
            Self::Vmess(_) => NodeProtocol::VMess,
            Self::Vless(_) => NodeProtocol::VLess,
            Self::Socks5(_) => NodeProtocol::Socks5,
            Self::Hysteria2(_) => NodeProtocol::Hysteria2,
            Self::Tuic(_) => NodeProtocol::Tuic,
            Self::AnyTls(_) => NodeProtocol::AnyTLS,
            Self::Snell(_) => NodeProtocol::Snell,
            Self::Http(_) => NodeProtocol::Http,
            Self::Naive(_) => NodeProtocol::Naive,
            Self::ShadowTls(_) => NodeProtocol::ShadowTls,
            Self::WireGuard(_) => NodeProtocol::WireGuard,
            Self::Masque(_) => NodeProtocol::Masque,
            Self::Direct => NodeProtocol::Direct,
            Self::Block => NodeProtocol::Block,
            Self::Chain(_) => NodeProtocol::Chain,
            Self::Tailscale => NodeProtocol::Tailscale,
        }
    }

    pub fn tls(&self) -> Option<&TlsOptions> {
        match self {
            Self::Shadowsocks(config) => Some(&config.tls),
            Self::Trojan(config) => Some(&config.tls),
            Self::Vmess(config) => Some(&config.tls),
            Self::Vless(config) => Some(&config.tls),
            Self::Hysteria2(config) => Some(&config.quic.tls),
            Self::Tuic(config) => Some(&config.quic.tls),
            Self::AnyTls(config) => Some(&config.tls),
            Self::Http(config) => Some(&config.tls),
            Self::Naive(config) => Some(&config.tls),
            Self::ShadowTls(config) => Some(&config.tls),
            Self::Masque(config) => Some(&config.tls),
            Self::Socks5(_)
            | Self::Snell(_)
            | Self::WireGuard(_)
            | Self::Direct
            | Self::Block
            | Self::Chain(_)
            | Self::Tailscale => None,
        }
    }

    pub fn tls_mut(&mut self) -> Option<&mut TlsOptions> {
        match self {
            Self::Shadowsocks(config) => Some(&mut config.tls),
            Self::Trojan(config) => Some(&mut config.tls),
            Self::Vmess(config) => Some(&mut config.tls),
            Self::Vless(config) => Some(&mut config.tls),
            Self::Hysteria2(config) => Some(&mut config.quic.tls),
            Self::Tuic(config) => Some(&mut config.quic.tls),
            Self::AnyTls(config) => Some(&mut config.tls),
            Self::Http(config) => Some(&mut config.tls),
            Self::Naive(config) => Some(&mut config.tls),
            Self::ShadowTls(config) => Some(&mut config.tls),
            Self::Masque(config) => Some(&mut config.tls),
            Self::Socks5(_)
            | Self::Snell(_)
            | Self::WireGuard(_)
            | Self::Direct
            | Self::Block
            | Self::Chain(_)
            | Self::Tailscale => None,
        }
    }

    pub fn quic(&self) -> Option<&QuicOptions> {
        match self {
            Self::Hysteria2(config) => Some(&config.quic),
            Self::Tuic(config) => Some(&config.quic),
            _ => None,
        }
    }

    pub fn quic_mut(&mut self) -> Option<&mut QuicOptions> {
        match self {
            Self::Hysteria2(config) => Some(&mut config.quic),
            Self::Tuic(config) => Some(&mut config.quic),
            _ => None,
        }
    }

    pub fn transport(&self) -> Option<&StreamTransportOptions> {
        match self {
            Self::Shadowsocks(config) => Some(&config.transport),
            Self::Trojan(config) => Some(&config.transport),
            Self::Vmess(config) => Some(&config.transport),
            Self::Vless(config) => Some(&config.transport),
            _ => None,
        }
    }

    pub fn transport_mut(&mut self) -> Option<&mut StreamTransportOptions> {
        match self {
            Self::Shadowsocks(config) => Some(&mut config.transport),
            Self::Trojan(config) => Some(&mut config.transport),
            Self::Vmess(config) => Some(&mut config.transport),
            Self::Vless(config) => Some(&mut config.transport),
            _ => None,
        }
    }

    pub fn multiplex(&self) -> Option<&MultiplexOptions> {
        match self {
            Self::Shadowsocks(config) => Some(&config.multiplex),
            Self::Trojan(config) => Some(&config.multiplex),
            Self::Vmess(config) => Some(&config.multiplex),
            _ => None,
        }
    }

    pub fn multiplex_mut(&mut self) -> Option<&mut MultiplexOptions> {
        match self {
            Self::Shadowsocks(config) => Some(&mut config.multiplex),
            Self::Trojan(config) => Some(&mut config.multiplex),
            Self::Vmess(config) => Some(&mut config.multiplex),
            _ => None,
        }
    }

    pub fn network(&self) -> Option<&str> {
        match self {
            Self::Shadowsocks(config) => config.network.as_deref(),
            Self::Trojan(config) => config.network.as_deref(),
            Self::Vmess(config) => config.network.as_deref(),
            Self::Vless(config) => config.network.as_deref(),
            Self::AnyTls(config) => config.network.as_deref(),
            Self::Snell(config) => config.network.as_deref(),
            Self::WireGuard(config) => config.network.as_deref(),
            Self::Masque(config) => config.network.as_deref(),
            _ => None,
        }
    }

    /// Hop names of a proxy chain, entry first.
    pub fn chain_hops(&self) -> Option<&[String]> {
        match self {
            Self::Chain(config) => Some(&config.hops),
            _ => None,
        }
    }

    pub fn vless(&self) -> Option<&VlessConfig> {
        match self {
            Self::Vless(config) => Some(config),
            _ => None,
        }
    }

    pub fn vless_mut(&mut self) -> Option<&mut VlessConfig> {
        match self {
            Self::Vless(config) => Some(config),
            _ => None,
        }
    }

    pub fn snell(&self) -> Option<&SnellConfig> {
        match self {
            Self::Snell(config) => Some(config),
            _ => None,
        }
    }

    pub fn snell_mut(&mut self) -> Option<&mut SnellConfig> {
        match self {
            Self::Snell(config) => Some(config),
            _ => None,
        }
    }

    pub(crate) fn credential_fingerprint(&self) -> String {
        match self {
            Self::Shadowsocks(config) => identity_join(&[
                config.encryption.as_deref().unwrap_or(""),
                config.password.as_deref().unwrap_or(""),
            ]),
            Self::Trojan(config) => identity_join(&[config.password.as_deref().unwrap_or("")]),
            Self::Vmess(config) => identity_join(&[config.uuid.as_deref().unwrap_or("")]),
            Self::Vless(config) if config.is_encrypted() => identity_join(&[
                config.encryption.as_deref().unwrap_or_default(),
                config.uuid.as_deref().unwrap_or(""),
            ]),
            Self::Vless(config) => identity_join(&[config.uuid.as_deref().unwrap_or("")]),
            Self::Socks5(config) => {
                let mut fp = identity_join(&[
                    config.username.as_deref().unwrap_or(""),
                    config.password.as_deref().unwrap_or(""),
                ]);
                if !config.version.is_v5() {
                    fp.push_str("|socks:");
                    fp.push_str(config.version.as_str());
                }
                fp
            }
            Self::Http(config) => identity_join(&[
                config.username.as_deref().unwrap_or(""),
                config.password.as_deref().unwrap_or(""),
            ]),
            Self::Naive(config) => identity_join(&[
                config.username.as_deref().unwrap_or(""),
                config.password.as_deref().unwrap_or(""),
            ]),
            Self::Hysteria2(config) => identity_join(&[config.auth.as_deref().unwrap_or("")]),
            Self::Tuic(config) => identity_join(&[
                config.uuid.as_deref().unwrap_or(""),
                config.password.as_deref().unwrap_or(""),
            ]),
            Self::AnyTls(config) => identity_join(&[config.password.as_deref().unwrap_or("")]),
            Self::ShadowTls(config) => identity_join(&[config.password.as_deref().unwrap_or("")]),
            Self::WireGuard(config) => identity_join(&[
                config.private_key.as_deref().unwrap_or(""),
                config.public_key.as_deref().unwrap_or(""),
                config.preshared_key.as_deref().unwrap_or(""),
            ]),
            Self::Masque(config) => identity_join(&[
                config.username.as_deref().unwrap_or(""),
                config.password.as_deref().unwrap_or(""),
            ]),
            Self::Snell(config) => {
                let version_str = config.version.map_or(String::new(), |v| v.to_string());
                let mut fp = identity_join(&[
                    config.psk.as_deref().unwrap_or(""),
                    &version_str,
                    config.mode.as_deref().unwrap_or(""),
                ]);
                if let Some(userkey) = config.userkey.as_deref().filter(|k| !k.is_empty()) {
                    fp.push_str("|userkey:");
                    fp.push_str(&identity_field(userkey));
                }
                fp
            }
            Self::Direct | Self::Block | Self::Chain(_) | Self::Tailscale => String::new(),
        }
    }

    pub(crate) fn dial_shape_fingerprint(&self) -> String {
        let tls = self.tls();
        let transport = self.transport();
        let mut fingerprint = [
            tls.and_then(|tls| tls.sni.as_deref()).unwrap_or(""),
            transport
                .map(|transport| transport.transport.as_str())
                .filter(|transport| !transport.is_empty())
                .unwrap_or("tcp"),
            transport
                .and_then(|transport| transport.ws_path.as_deref())
                .unwrap_or(""),
            transport
                .and_then(|transport| transport.ws_host.as_deref())
                .unwrap_or(""),
            transport
                .and_then(|transport| transport.grpc_service.as_deref())
                .unwrap_or(""),
            match self {
                Self::Hysteria2(config) => config.obfs.as_deref().unwrap_or(""),
                Self::Snell(config) => config.obfs.as_deref().unwrap_or(""),
                Self::Shadowsocks(config) => config
                    .simple_obfs()
                    .ok()
                    .flatten()
                    .map_or("", |obfs| obfs.mode.as_str()),
                _ => "",
            },
            tls.and_then(|tls| tls.reality_public_key.as_deref())
                .unwrap_or(""),
            tls.and_then(|tls| tls.reality_short_id.as_deref())
                .unwrap_or(""),
            tls.and_then(|tls| tls.reality_spider_x.as_deref())
                .unwrap_or(""),
            match self {
                Self::Vless(config) => config.wire_flow().unwrap_or(""),
                _ => "",
            },
        ]
        .map(identity_field)
        .join("|");
        if let Some(tls) = tls {
            if let Some(verify) = tls.reality_mldsa65_verify.as_deref() {
                fingerprint.push_str("|reality-mldsa65:");
                fingerprint.push_str(&identity_field(verify));
            }
            if !tls.reality_cipher_suites.is_empty() {
                fingerprint.push_str("|reality-ciphers:");
                fingerprint.push_str(&tls.reality_cipher_suites.join(","));
            }
        }
        if let Some(transport) = transport {
            if !transport.ws_headers.is_empty() {
                fingerprint.push_str("|ws-headers:");
                fingerprint.push_str(
                    &serde_json::to_string(&transport.ws_headers)
                        .expect("WebSocket headers serialize"),
                );
            }
            if transport.ws_max_early_data > 0 {
                fingerprint.push_str("|ws-ed:");
                fingerprint.push_str(&transport.ws_max_early_data.to_string());
                if let Some(header) = &transport.ws_early_data_header {
                    fingerprint.push_str("|ws-edh:");
                    fingerprint.push_str(&identity_field(header));
                }
            }
            if let Some(method) = &transport.http_method {
                fingerprint.push_str("|http-method:");
                fingerprint.push_str(&identity_field(method));
            }
        }
        if let Self::Snell(config) = self {
            if let Some(cipher) = config.cipher.as_deref().filter(|c| *c != "aes-128-gcm") {
                fingerprint.push_str("|snell-cipher:");
                fingerprint.push_str(&identity_field(cipher));
            }
            if config.obfs.is_some()
                && let Some(host) = &config.obfs_host
            {
                fingerprint.push_str("|snell-obfs-host:");
                fingerprint.push_str(&identity_field(host));
            }
            if config.obfs.as_deref() == Some("http")
                && let Some(uri) = &config.obfs_uri
            {
                fingerprint.push_str("|snell-obfs-uri:");
                fingerprint.push_str(&identity_field(uri));
            }
        }
        if let Self::Shadowsocks(config) = self {
            if let Ok(Some(obfs)) = config.simple_obfs()
                && let Some(host) = &obfs.host
            {
                fingerprint.push_str("|ss-obfs-host:");
                fingerprint.push_str(&identity_field(host));
            }
            if let Ok(Some(st)) = config.shadow_tls() {
                fingerprint.push_str("|ss-shadowtls:");
                fingerprint.push_str(&st.version.to_string());
                fingerprint.push('|');
                fingerprint.push_str(&identity_field(&st.password));
                if let Some(host) = &st.host {
                    fingerprint.push('|');
                    fingerprint.push_str(&identity_field(host));
                }
            }
            if config.tls.enabled {
                fingerprint.push_str("|ss-tls:1");
            }
            if config.udp_over_tcp {
                fingerprint.push_str("|uot:1");
            }
        }
        if let Self::Socks5(config) = self
            && config.udp_over_tcp
        {
            fingerprint.push_str("|uot:1");
        }
        if let Self::Naive(config) = self
            && config.udp_over_tcp
        {
            fingerprint.push_str("|uot:1");
        }
        if let Self::Trojan(config) = self
            && let Some(ss) = &config.shadowsocks
        {
            fingerprint.push_str("|trojan-ss:");
            fingerprint.push_str(&identity_join(&[&ss.method, &ss.password]));
        }
        if let Some(mux) = self.multiplex() {
            mux.fingerprint_into(&mut fingerprint);
        }
        if let Self::Vless(config) = self {
            fingerprint.push('|');
            fingerprint.push_str(&config.identity_fingerprint());
            // Keep TLS-on IDs stable while separating the plaintext dial path.
            if !config.tls.enabled && config.tls.reality_public_key.is_none() {
                fingerprint.push_str("|tls:0");
            }
        }
        if let Some(options) = transport
            .filter(|transport| transport.is_xhttp())
            .and_then(|transport| transport.xhttp.as_ref())
        {
            fingerprint.push_str("|xhttp:");
            fingerprint.push_str(&serde_json::to_string(options).expect("XHTTP options serialize"));
            fingerprint.push_str(if tls.is_some_and(TlsOptions::is_secure) {
                "|xhttp-tls:1"
            } else {
                "|xhttp-tls:0"
            });
        }
        if let Self::Vmess(config) = self {
            if let Some(cipher) = config
                .encryption
                .as_deref()
                .filter(|c| matches!(*c, "chacha20-poly1305" | "none" | "zero"))
            {
                fingerprint.push_str("|vmess-cipher:");
                fingerprint.push_str(cipher);
            }
            if config.global_padding {
                fingerprint.push_str("|vmess-gpad:1");
            }
            if config.authenticated_length {
                fingerprint.push_str("|vmess-authlen:1");
            }
            if config.udp_over_tcp {
                fingerprint.push_str("|uot:v2");
                if !config.udp_enabled() {
                    fingerprint.push_str("|net:tcp");
                }
            } else if let Some(encoding) = config.packet_encoding.as_deref() {
                fingerprint.push_str("|vmess-udp:");
                fingerprint.push_str(encoding);
                if !config.udp_enabled() {
                    fingerprint.push_str("|net:tcp");
                }
            }
        }
        if let Self::Hysteria2(config) = self {
            if config
                .obfs_kind()
                .is_some_and(|k| k.eq_ignore_ascii_case("gecko"))
            {
                fingerprint.push_str(&format!(
                    "|hy2-obfs:gecko:{}:{}",
                    config.obfs_gecko_min_packet_size.unwrap_or(512),
                    config.obfs_gecko_max_packet_size.unwrap_or(1200)
                ));
            }
            if let Some(profile) = config.bbr_profile.as_deref() {
                fingerprint.push_str("|hy2-bbr:");
                fingerprint.push_str(profile);
            }
        }
        if let Self::Tuic(config) = self {
            if config.udp_over_stream {
                fingerprint.push_str("|tuic-uos:1");
            }
            if config.udp_relay_mode.as_deref() == Some("quic") {
                fingerprint.push_str("|tuic-udp:quic");
            }
            if config.zero_rtt {
                fingerprint.push_str("|tuic-0rtt:1");
            }
        }
        if let Self::AnyTls(config) = self
            && config.disable_reuse
        {
            fingerprint.push_str("|anytls-reuse:0");
        }
        if let Self::Http(config) = self {
            if config.tls.enabled {
                fingerprint.push_str("|http-tls:1");
            }
            if !config.headers.is_empty() {
                fingerprint.push_str("|http-headers:");
                fingerprint.push_str(
                    &serde_json::to_string(&config.headers).expect("HTTP headers serialize"),
                );
            }
            if let Some(version) = &config.http_version {
                fingerprint.push_str("|http-ver:");
                fingerprint.push_str(&identity_field(version));
            }
            if config.resolve_hostname {
                fingerprint.push_str("|http-resolve:1");
            }
            if config.disable_version_fallback {
                fingerprint.push_str("|http-nofb:1");
            }
            if let Some(cc) = config.h3_congestion_control.as_deref() {
                fingerprint.push_str("|http-h3cc:");
                fingerprint.push_str(cc);
            }
        }
        if let Self::Naive(config) = self {
            if !config.headers.is_empty() {
                fingerprint.push_str("|naive-headers:");
                fingerprint.push_str(
                    &serde_json::to_string(&config.headers).expect("Naive headers serialize"),
                );
            }
            if let Some(concurrency) = config.insecure_concurrency {
                fingerprint.push_str("|naive-conc:");
                fingerprint.push_str(&concurrency.to_string());
            }
            if !config.padding_enabled() {
                fingerprint.push_str("|naive-pad:0");
            }
            if config.quic {
                fingerprint.push_str("|naive-quic:1");
            }
            if let Some(cc) = config.quic_congestion_control.as_deref() {
                fingerprint.push_str("|naive-qcc:");
                fingerprint.push_str(cc);
            }
        }
        if let Self::ShadowTls(config) = self {
            if config.effective_version() != 3 {
                fingerprint.push_str("|shadowtls-v:");
                fingerprint.push_str(&config.effective_version().to_string());
            }
            if config.strict_mode {
                fingerprint.push_str("|shadowtls-strict:1");
            }
        }
        if let Self::Snell(config) = self
            && config.quic_proxy
        {
            fingerprint.push_str("|snell-qp:1");
        }
        if let Self::WireGuard(config) = self {
            fingerprint.push_str("|wg-addr:");
            fingerprint.push_str(&config.local_address.join(","));
            if let Some(mtu) = config.mtu {
                fingerprint.push_str("|wg-mtu:");
                fingerprint.push_str(&mtu.to_string());
            }
            if let Some(reserved) = config.reserved {
                fingerprint.push_str(&format!(
                    "|wg-res:{},{},{}",
                    reserved[0], reserved[1], reserved[2]
                ));
            }
            if let Some(ka) = config.persistent_keepalive {
                fingerprint.push_str("|wg-ka:");
                fingerprint.push_str(&ka.to_string());
            }
            if let Some(network) = config.network.as_deref() {
                fingerprint.push_str("|wg-net:");
                fingerprint.push_str(network);
            }
        }
        if let Self::Masque(config) = self {
            fingerprint.push_str("|masque-v:");
            fingerprint.push_str(&config.effective_version().to_string());
            if config.disable_version_fallback {
                fingerprint.push_str("|masque-nofb:1");
            }
            fingerprint.push_str("|masque-path:");
            fingerprint.push_str(&identity_field(&config.effective_path()));
            if config.tls.enabled {
                fingerprint.push_str("|masque-tls:1");
            }
            if !config.local_address.is_empty() {
                fingerprint.push_str("|masque-addr:");
                fingerprint.push_str(&config.local_address.join(","));
            }
            if let Some(mtu) = config.mtu {
                fingerprint.push_str("|masque-mtu:");
                fingerprint.push_str(&mtu.to_string());
            }
            if let Some(cc) = config.congestion.as_deref() {
                fingerprint.push_str("|masque-cc:");
                fingerprint.push_str(cc);
            }
            if let Some(network) = config.network.as_deref() {
                fingerprint.push_str("|masque-net:");
                fingerprint.push_str(network);
            }
            if let Some(mode) = config.http2_connect_mode.as_deref() {
                fingerprint.push_str("|masque-h2mode:");
                fingerprint.push_str(mode);
            }
            if !config.includes_capsule_context_id() {
                fingerprint.push_str("|masque-ctxid:0");
            }
            if let Some(mode) = config.address_mode.as_deref() {
                fingerprint.push_str("|masque-addrmode:");
                fingerprint.push_str(mode);
            }
            if !config.advertise_routes.is_empty() {
                fingerprint.push_str("|masque-advroutes:");
                fingerprint.push_str(&config.advertise_routes.join(","));
            }
            if !config.headers.is_empty() {
                fingerprint.push_str("|masque-headers:");
                fingerprint.push_str(
                    &serde_json::to_string(&config.headers).expect("MASQUE headers serialize"),
                );
            }
        }
        fingerprint
    }
}

fn identity_join(fields: &[&str]) -> String {
    let capacity =
        fields.iter().map(|field| field.len()).sum::<usize>() + fields.len().saturating_sub(1);
    let mut identity = String::with_capacity(capacity);
    for (index, field) in fields.iter().enumerate() {
        if index != 0 {
            identity.push('|');
        }
        identity.push_str(&identity_field(field));
    }
    identity
}
