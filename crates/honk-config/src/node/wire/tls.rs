use serde::{Deserialize, Serialize};

use super::is_false;
use super::parse::{deser_ech_config, deser_pem_string_or_vec, deser_string_or_vec};
use crate::node::TlsOptions;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct WireEch {
    #[serde(default, skip_serializing_if = "is_false")]
    enabled: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deser_ech_config"
    )]
    config: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    config_path: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct WireReality {
    #[serde(default, skip_serializing_if = "is_false")]
    enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    short_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    spider_x: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mldsa65_verify: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_string_or_vec"
    )]
    cipher_suites: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct WireUtls {
    #[serde(default, skip_serializing_if = "is_false")]
    enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fingerprint: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct WireTls {
    #[serde(default)]
    pub(super) enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) server_name: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub(super) disable_sni: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub(super) insecure: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) min_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) max_version: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_string_or_vec"
    )]
    pub(super) cipher_suites: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_pem_string_or_vec"
    )]
    pub(super) certificate: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) certificate_path: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_pem_string_or_vec"
    )]
    pub(super) client_certificate: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) client_certificate_path: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_pem_string_or_vec"
    )]
    pub(super) client_key: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) client_key_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) utls: Option<WireUtls>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_string_or_vec"
    )]
    pub(super) alpn: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) ech: Option<WireEch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) reality: Option<WireReality>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) pin_sha256: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deser_string_or_vec"
    )]
    pub(super) key_exchange_groups: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub(super) fragment: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) fragment_fallback_delay: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub(super) record_fragment: bool,
}

impl WireTls {
    pub(super) fn from_options(tls: &TlsOptions, extra_alpn: Option<&str>) -> Option<Self> {
        let mut alpn = tls.alpn.clone();
        if alpn.is_empty()
            && let Some(raw) = extra_alpn
        {
            alpn = raw
                .split(',')
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect();
        }
        let ech = (tls.ech_enabled || tls.ech_config.is_some() || tls.ech_config_path.is_some())
            .then(|| WireEch {
                enabled: tls.ech_enabled,
                config: tls.ech_config.clone(),
                config_path: tls.ech_config_path.clone(),
            });
        let reality = tls.has_reality_fields().then(|| WireReality {
            enabled: tls.reality_public_key.is_some(),
            public_key: tls.reality_public_key.clone(),
            short_id: tls.reality_short_id.clone(),
            spider_x: tls.reality_spider_x.clone(),
            mldsa65_verify: tls.reality_mldsa65_verify.clone(),
            cipher_suites: tls.reality_cipher_suites.clone(),
        });
        let utls = tls.utls_fingerprint.as_ref().map(|fp| WireUtls {
            enabled: true,
            fingerprint: Some(fp.clone()),
        });
        let active = tls.enabled
            || tls.sni.is_some()
            || tls.disable_sni
            || tls.skip_cert_verify
            || tls.min_version.is_some()
            || tls.max_version.is_some()
            || !tls.cipher_suites.is_empty()
            || !tls.certificate.is_empty()
            || tls.certificate_path.is_some()
            || !tls.client_certificate.is_empty()
            || tls.client_certificate_path.is_some()
            || !tls.client_key.is_empty()
            || tls.client_key_path.is_some()
            || utls.is_some()
            || !alpn.is_empty()
            || ech.is_some()
            || reality.is_some()
            || tls.pin_sha256.is_some()
            || !tls.key_exchange_groups.is_empty()
            || tls.fragment
            || tls.fragment_fallback_delay.is_some()
            || tls.record_fragment;
        active.then(|| Self {
            enabled: tls.enabled,
            server_name: tls.sni.clone(),
            disable_sni: tls.disable_sni,
            insecure: tls.skip_cert_verify,
            min_version: tls.min_version.clone(),
            max_version: tls.max_version.clone(),
            cipher_suites: tls.cipher_suites.clone(),
            certificate: tls.certificate.clone(),
            certificate_path: tls.certificate_path.clone(),
            client_certificate: tls.client_certificate.clone(),
            client_certificate_path: tls.client_certificate_path.clone(),
            client_key: tls.client_key.clone(),
            client_key_path: tls.client_key_path.clone(),
            utls,
            alpn,
            ech,
            reality,
            pin_sha256: tls.pin_sha256.clone(),
            key_exchange_groups: tls.key_exchange_groups.clone(),
            fragment: tls.fragment,
            fragment_fallback_delay: tls.fragment_fallback_delay.clone(),
            record_fragment: tls.record_fragment,
        })
    }

    pub(super) fn into_options(self) -> TlsOptions {
        let mut ech_enabled = false;
        let mut ech_config = None;
        let mut ech_config_path = None;
        if let Some(ech) = self.ech {
            ech_enabled = ech.enabled;
            ech_config = ech.config;
            ech_config_path = ech.config_path;
        }
        let mut reality_public_key = None;
        let mut reality_short_id = None;
        let mut reality_spider_x = None;
        let mut reality_mldsa65_verify = None;
        let mut reality_cipher_suites = Vec::new();
        if let Some(reality) = self.reality
            && (reality.enabled || reality.public_key.is_some())
        {
            reality_public_key = reality.public_key;
            reality_short_id = reality.short_id;
            reality_spider_x = reality.spider_x;
            reality_mldsa65_verify = reality.mldsa65_verify;
            reality_cipher_suites = reality.cipher_suites;
        }
        let utls_fingerprint = self.utls.and_then(|utls| {
            if utls.enabled {
                Some(
                    utls.fingerprint
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "chrome".to_owned()),
                )
            } else {
                None
            }
        });
        TlsOptions {
            enabled: self.enabled,
            sni: self.server_name.filter(|s| !s.trim().is_empty()),
            disable_sni: self.disable_sni,
            skip_cert_verify: self.insecure,
            min_version: self.min_version.filter(|s| !s.trim().is_empty()),
            max_version: self.max_version.filter(|s| !s.trim().is_empty()),
            cipher_suites: self.cipher_suites,
            certificate: self.certificate,
            certificate_path: self.certificate_path.filter(|s| !s.trim().is_empty()),
            client_certificate: self.client_certificate,
            client_certificate_path: self
                .client_certificate_path
                .filter(|s| !s.trim().is_empty()),
            client_key: self.client_key,
            client_key_path: self.client_key_path.filter(|s| !s.trim().is_empty()),
            utls_fingerprint,
            ech_enabled,
            ech_config,
            ech_config_path,
            reality_public_key,
            reality_short_id,
            reality_spider_x,
            reality_mldsa65_verify,
            reality_cipher_suites,
            pin_sha256: self.pin_sha256,
            alpn: self.alpn,
            key_exchange_groups: self.key_exchange_groups,
            fragment: self.fragment,
            fragment_fallback_delay: self
                .fragment_fallback_delay
                .filter(|s| !s.trim().is_empty()),
            record_fragment: self.record_fragment,
        }
    }
}
