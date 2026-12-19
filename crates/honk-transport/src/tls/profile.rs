//! Browser fingerprint (uTLS) profiles, ALPS, key shares, and TLS parameter mapping.

use std::io;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use anyhow::Context as _;
use boring::error::ErrorStack;
use boring::ssl::{
    CertificateCompressionAlgorithm, CertificateCompressor, ConnectConfiguration,
    SslContextBuilder, SslRef, SslVersion,
};
use foreign_types::ForeignTypeRef;

// Chrome's TLS 1.3 signature-algorithm list (order matters).
pub const CHROME_SIGALGS: &str = "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:\
     ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:\
     rsa_pss_rsae_sha512:rsa_pkcs1_sha512";
// Chrome 131+: MLKEM hybrid first. Requires boring's `mlkem` feature.
pub const CHROME_CURVES: &str = "X25519MLKEM768:X25519:P-256:P-384";
pub const CHROME_ALPN_WIRE: &[u8] = b"\x02h2\x08http/1.1";
pub(super) const HTTP11_ALPN_WIRE: &[u8] = b"\x08http/1.1";

const FIREFOX_SIGALGS: &str = "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:\
     ecdsa_secp521r1_sha512:rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:\
     rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512";
const FIREFOX_CURVES: &str = "X25519MLKEM768:X25519:P-256:P-384:P-521";
const SAFARI_SIGALGS: &str = "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:\
     ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:\
     rsa_pss_rsae_sha512:rsa_pkcs1_sha512";
const SAFARI_CURVES: &str = "X25519:P-256:P-384:P-521";
const CLASSICAL_CURVES: &str = "X25519:P-256:P-384";

/// Chrome's TLS 1.2 cipher list (TLS 1.3 ciphers are implicit and always
/// lead). Order is irrelevant to JA4 (it sorts), the set is not.
pub const CHROME_CIPHER_LIST: &str = "ECDHE-ECDSA-AES128-GCM-SHA256:\
     ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:\
     ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:\
     ECDHE-RSA-CHACHA20-POLY1305:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:\
     AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA";

// BoringSSL group IDs (ssl.h) for SSL_set1_client_key_shares: Chrome sends
// exactly two shares, MLKEM hybrid then X25519.
const SSL_GROUP_X25519_MLKEM768: u16 = 0x11ec;
const SSL_GROUP_X25519: u16 = 29;

/// Brotli certificate-compression algorithm (RFC 8879), as advertised by Chrome.
pub struct BrotliCertCompression;

impl CertificateCompressor for BrotliCertCompression {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::BROTLI;
    const CAN_COMPRESS: bool = true;
    const CAN_DECOMPRESS: bool = true;

    fn compress<W: io::Write>(&self, input: &[u8], output: &mut W) -> io::Result<()> {
        // write_all + drop finalizes the brotli stream (same pattern as
        // boring's own cert-compression tests).
        let mut writer = brotli::CompressorWriter::new(output, 4096, 5, 22);
        io::Write::write_all(&mut writer, input)
    }

    fn decompress<W: io::Write>(&self, input: &[u8], output: &mut W) -> io::Result<()> {
        let mut reader = brotli::Decompressor::new(input, 4096);
        io::copy(&mut reader, output)?;
        Ok(())
    }
}

/// ClientHello browser fingerprint profile (BoringSSL emulation).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum UtlsProfile {
    #[default]
    None,
    Chrome {
        new_alps: bool,
    },
    Firefox,
    Edge {
        new_alps: bool,
    },
    Safari,
    Android,
    Browser360,
    Qq,
    Randomized,
}

impl UtlsProfile {
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.is_empty() || lower == "chrome" || lower == "chrome_auto" {
            return Some(Self::Chrome { new_alps: false });
        }
        if lower.starts_with("chrome_") || lower.starts_with("chrome-") {
            return Some(Self::Chrome {
                new_alps: version_uses_new_alps(&lower, "chrome"),
            });
        }
        if lower == "firefox" || lower.starts_with("firefox_") || lower.starts_with("firefox-") {
            return Some(Self::Firefox);
        }
        if lower == "edge" || lower.starts_with("edge_") || lower.starts_with("edge-") {
            return Some(Self::Edge {
                new_alps: version_uses_new_alps(&lower, "edge"),
            });
        }
        if lower == "safari"
            || lower == "ios"
            || lower.starts_with("safari_")
            || lower.starts_with("safari-")
            || lower.starts_with("ios_")
            || lower.starts_with("ios-")
        {
            return Some(Self::Safari);
        }
        if lower == "android" || lower.starts_with("android_") || lower.starts_with("android-") {
            return Some(Self::Android);
        }
        if lower == "360" {
            return Some(Self::Browser360);
        }
        if lower == "qq" {
            return Some(Self::Qq);
        }
        if lower == "random" {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let idx = (COUNTER.fetch_add(1, Ordering::Relaxed) % 4) as usize;
            return Some(
                [
                    Self::Chrome { new_alps: true },
                    Self::Firefox,
                    Self::Edge { new_alps: true },
                    Self::Safari,
                ][idx],
            );
        }
        if lower == "randomized" {
            return Some(Self::Randomized);
        }
        None
    }

    pub fn is_enabled(self) -> bool {
        self != Self::None
    }

    pub fn uses_alps(self) -> bool {
        matches!(
            self,
            Self::Chrome { .. } | Self::Edge { .. } | Self::Randomized
        )
    }

    pub fn uses_new_alps(self) -> bool {
        matches!(
            self,
            Self::Chrome { new_alps: true } | Self::Edge { new_alps: true } | Self::Randomized
        )
    }

    pub fn apply_ctx(self, builder: &mut SslContextBuilder) -> anyhow::Result<()> {
        match self {
            Self::None => Ok(()),
            Self::Chrome { .. } | Self::Edge { .. } | Self::Randomized => apply_chrome_ctx(builder),
            Self::Firefox => {
                builder.set_grease_enabled(false);
                builder.set_sigalgs_list(FIREFOX_SIGALGS)?;
                builder.set_curves_list(FIREFOX_CURVES)?;
                Ok(())
            }
            Self::Safari => {
                builder.set_grease_enabled(true);
                builder.set_sigalgs_list(SAFARI_SIGALGS)?;
                builder.set_curves_list(SAFARI_CURVES)?;
                Ok(())
            }
            Self::Android | Self::Browser360 | Self::Qq => {
                builder.set_grease_enabled(true);
                builder.set_sigalgs_list(CHROME_SIGALGS)?;
                builder.set_curves_list(CLASSICAL_CURVES)?;
                builder.add_certificate_compression_algorithm(BrotliCertCompression)?;
                Ok(())
            }
        }
    }

    pub fn apply_ssl(
        self,
        ssl: &mut SslRef,
        custom_curves: bool,
        alps: bool,
    ) -> anyhow::Result<()> {
        match self {
            Self::None => Ok(()),
            Self::Chrome { .. } | Self::Edge { .. } | Self::Randomized => {
                ssl.set_permute_extensions(true);
                if !custom_curves {
                    set_chrome_key_shares_ssl_ref(ssl)?;
                }
                ssl.set_enable_ech_grease(true);
                if alps {
                    add_alps_ssl_ref(ssl, self.uses_new_alps())?;
                }
                Ok(())
            }
            Self::Firefox => {
                if !custom_curves {
                    set_chrome_key_shares_ssl_ref(ssl)?;
                }
                ssl.set_enable_ech_grease(true);
                Ok(())
            }
            Self::Safari => {
                if !custom_curves {
                    set_x25519_key_share_ssl_ref(ssl)?;
                }
                Ok(())
            }
            Self::Android | Self::Browser360 | Self::Qq => {
                ssl.set_permute_extensions(true);
                if !custom_curves {
                    set_x25519_key_share_ssl_ref(ssl)?;
                }
                Ok(())
            }
        }
    }
}

/// Chrome sends X25519MLKEM768 and X25519 key shares, in that order.
/// BoringSSL exposes this only through FFI.
pub fn set_chrome_key_shares_ssl_ref(ssl: &SslRef) -> anyhow::Result<()> {
    let shares = [SSL_GROUP_X25519_MLKEM768, SSL_GROUP_X25519];
    let ok = unsafe {
        boring_sys::SSL_set1_client_key_shares(ssl.as_ptr(), shares.as_ptr(), shares.len())
    };
    if ok != 1 {
        return Err(ErrorStack::get()).context("SSL_set1_client_key_shares");
    }
    Ok(())
}

fn set_x25519_key_share_ssl_ref(ssl: &SslRef) -> anyhow::Result<()> {
    let shares = [SSL_GROUP_X25519];
    let ok = unsafe {
        boring_sys::SSL_set1_client_key_shares(ssl.as_ptr(), shares.as_ptr(), shares.len())
    };
    if ok != 1 {
        return Err(ErrorStack::get()).context("SSL_set1_client_key_shares");
    }
    Ok(())
}

fn add_alps_ssl_ref(ssl: &SslRef, use_new: bool) -> anyhow::Result<()> {
    let ok = unsafe {
        boring_sys::SSL_set_alps_use_new_codepoint(ssl.as_ptr(), i32::from(use_new));
        boring_sys::SSL_add_application_settings(
            ssl.as_ptr(),
            b"h2".as_ptr(),
            2,
            std::ptr::null(),
            0,
        )
    };
    if ok != 1 {
        return Err(ErrorStack::get()).context("SSL_add_application_settings");
    }
    Ok(())
}

/// Add h2 ALPS. `chrome_133`+ profiles use codepoint `0x44cd`;
/// `chrome_auto` and earlier Chrome versions keep `0x4469` compatibility.
pub fn add_chrome_alps(cfg: &mut ConnectConfiguration) -> anyhow::Result<()> {
    let use_new = USE_NEW_ALPS.load(Ordering::Acquire);
    add_alps_ssl_ref(cfg, use_new)
}

static USE_CHROME_TLS: LazyLock<AtomicBool> = LazyLock::new(|| AtomicBool::new(false));
pub(super) static USE_NEW_ALPS: LazyLock<AtomicBool> = LazyLock::new(|| AtomicBool::new(false));
static GLOBAL_UTLS_PROFILE: LazyLock<parking_lot::RwLock<UtlsProfile>> =
    LazyLock::new(|| parking_lot::RwLock::new(UtlsProfile::Chrome { new_alps: false }));

fn version_uses_new_alps(imitate: &str, prefix: &str) -> bool {
    let Some(rest) = imitate.strip_prefix(prefix) else {
        return false;
    };
    let rest = rest.trim_start_matches(['_', '-']);
    let digits_len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits_len == 0 {
        return false;
    }
    rest[..digits_len]
        .parse::<u16>()
        .is_ok_and(|major| major >= 133)
}

/// Set the process-wide default TLS mode (`"tls"` or `"utls"`).
pub fn set_tls_mode(implementation: &str) {
    let chrome = implementation.eq_ignore_ascii_case("utls");
    USE_CHROME_TLS.store(chrome, Ordering::Release);
    tracing::info!("TLS mode: {} (uTLS fingerprint={})", implementation, chrome);
}

/// Set the process-wide default uTLS fingerprint profile.
pub fn set_utls_imitate(imitate: &str) {
    let requested = imitate.trim();
    match UtlsProfile::parse(requested) {
        Some(profile) => {
            USE_NEW_ALPS.store(profile.uses_new_alps(), Ordering::Release);
            *GLOBAL_UTLS_PROFILE.write() = profile;
        }
        None => {
            USE_NEW_ALPS.store(false, Ordering::Release);
            *GLOBAL_UTLS_PROFILE.write() = UtlsProfile::Chrome { new_alps: false };
            tracing::warn!(
                "utls_imitate '{}' is unrecognized; falling back to Chrome profile",
                requested
            );
        }
    }
}

/// uTLS fingerprint active (global `tls_implementation: utls`).
pub fn chrome_mode() -> bool {
    USE_CHROME_TLS.load(Ordering::Acquire)
}

pub fn effective_utls_profile(per_node: Option<&str>) -> anyhow::Result<UtlsProfile> {
    if let Some(fp) = per_node.map(str::trim).filter(|s| !s.is_empty()) {
        UtlsProfile::parse(fp).ok_or_else(|| anyhow::anyhow!("unsupported uTLS fingerprint '{fp}'"))
    } else if chrome_mode() {
        Ok(*GLOBAL_UTLS_PROFILE.read())
    } else {
        Ok(UtlsProfile::None)
    }
}

pub fn apply_chrome_ctx(builder: &mut SslContextBuilder) -> anyhow::Result<()> {
    builder.set_grease_enabled(true);
    builder.set_sigalgs_list(CHROME_SIGALGS)?;
    builder.set_curves_list(CHROME_CURVES)?;
    builder.add_certificate_compression_algorithm(BrotliCertCompression)?;
    Ok(())
}

pub fn boring_curves_list(groups: &[String]) -> anyhow::Result<Option<String>> {
    if groups.is_empty() {
        return Ok(None);
    }
    let mut names = Vec::with_capacity(groups.len());
    for group in groups {
        let mapped = match honk_config::node::canonical_tls_key_exchange_group(group) {
            Some("X25519MLKEM768") => "X25519MLKEM768",
            Some("SecP256r1MLKEM768") => "SecP256r1MLKEM768",
            Some("X25519") => "X25519",
            Some("SecP256r1") => "P-256",
            Some("SecP384r1") => "P-384",
            _ => anyhow::bail!("unsupported TLS key_exchange_group '{group}'"),
        };
        if !names.contains(&mapped) {
            names.push(mapped);
        }
    }
    Ok(Some(names.join(":")))
}

pub fn parse_ssl_version(raw: &str) -> anyhow::Result<SslVersion> {
    match raw.trim() {
        "1.0" => Ok(SslVersion::TLS1),
        "1.1" => Ok(SslVersion::TLS1_1),
        "1.2" => Ok(SslVersion::TLS1_2),
        "1.3" => Ok(SslVersion::TLS1_3),
        other => {
            anyhow::bail!("unsupported TLS version '{other}' (expected 1.0, 1.1, 1.2, or 1.3)")
        }
    }
}

pub fn boring_cipher_list(suites: &[String]) -> anyhow::Result<Option<String>> {
    if suites.is_empty() {
        return Ok(None);
    }
    let mut tls12 = Vec::new();
    for raw in suites {
        let Some(canonical) = honk_config::node::canonical_tls_cipher_suite(raw) else {
            anyhow::bail!("unsupported TLS cipher suite '{raw}'");
        };
        let mapped = match canonical {
            "TLS_RSA_WITH_AES_128_CBC_SHA" => Some("AES128-SHA"),
            "TLS_RSA_WITH_AES_256_CBC_SHA" => Some("AES256-SHA"),
            "TLS_RSA_WITH_AES_128_GCM_SHA256" => Some("AES128-GCM-SHA256"),
            "TLS_RSA_WITH_AES_256_GCM_SHA384" => Some("AES256-GCM-SHA384"),
            "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA" => Some("ECDHE-ECDSA-AES128-SHA"),
            "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA" => Some("ECDHE-ECDSA-AES256-SHA"),
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA" => Some("ECDHE-RSA-AES128-SHA"),
            "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA" => Some("ECDHE-RSA-AES256-SHA"),
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" => Some("ECDHE-ECDSA-AES128-GCM-SHA256"),
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" => Some("ECDHE-ECDSA-AES256-GCM-SHA384"),
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" => Some("ECDHE-RSA-AES128-GCM-SHA256"),
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" => Some("ECDHE-RSA-AES256-GCM-SHA384"),
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256" => {
                Some("ECDHE-ECDSA-CHACHA20-POLY1305")
            }
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256" => Some("ECDHE-RSA-CHACHA20-POLY1305"),
            // TLS 1.3 cipher suites are always managed by BoringSSL's TLS 1.3 suite list.
            "TLS_AES_128_GCM_SHA256"
            | "TLS_AES_256_GCM_SHA384"
            | "TLS_CHACHA20_POLY1305_SHA256" => None,
            _ => unreachable!("canonical_tls_cipher_suite returned unknown suite"),
        };
        if let Some(name) = mapped
            && !tls12.contains(&name)
        {
            tls12.push(name);
        }
    }
    Ok((!tls12.is_empty()).then(|| tls12.join(":")))
}
