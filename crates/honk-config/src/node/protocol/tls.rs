use base64::Engine as _;
use base64::engine::general_purpose;

use crate::node::validation::ValidationFailure;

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

    pub(in crate::node) fn validate_reality(&self) -> Result<(), ValidationFailure> {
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

    pub(in crate::node) fn check_xhttp_alpn(&self) -> Result<(), &'static str> {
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

    pub(in crate::node) fn validate_alpn(&self) -> Result<(), ValidationFailure> {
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

    pub(in crate::node) fn validate_key_exchange_groups(&self) -> Result<(), ValidationFailure> {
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

    pub(in crate::node) fn validate_fragment(&self) -> Result<(), ValidationFailure> {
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

    pub(in crate::node) fn validate_client_options(&self) -> Result<(), ValidationFailure> {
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
