//! Cloudflare WARP MASQUE mTLS certificate generator and SPKI pin helper.
//!
//! Pure BoringSSL 5.2 implementation (zero runtime `rcgen`/`rustls`):
//! - Parses ECDSA P-256 private key from PEM or raw base64 PKCS#8 DER.
//! - Generates a 24-hour self-signed X.509 v3 certificate in memory and
//!   rotates it automatically when less than 1 hour remains (`reF1nd-testing` parity).
//! - Computes the SHA-256 pin of Cloudflare's `peer_public_key` SPKI DER.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Context as _;
use base64::{Engine as _, engine::general_purpose};
use boring::asn1::{Asn1Integer, Asn1Time};
use boring::bn::BigNum;
use boring::hash::MessageDigest;
use boring::pkey::{PKey, Private};
use boring::x509::{X509Builder, X509NameBuilder};
use parking_lot::Mutex;
use rand::RngExt;
use sha2::Digest as _;

const CERT_LIFETIME_SECS: i64 = 24 * 60 * 60;
const CERT_BACKDATE_SECS: i64 = 5 * 60;
const CERT_ROTATE_MARGIN: Duration = Duration::from_secs(60 * 60);

/// Default Cloudflare WARP MASQUE SNI / `:authority` (`reF1nd-testing`).
pub(super) const WARP_DEFAULT_SNI: &str = "consumer-masque.cloudflareclient.com";

#[derive(Clone)]
struct CachedCert {
    cert_pem: Vec<u8>,
    key_pem: Vec<u8>,
    expires_at: SystemTime,
}

/// Holds a WARP ECDSA P-256 identity and caches its rolling 24h self-signed mTLS cert.
pub(super) struct WarpTlsMaterial {
    key_pem: Vec<u8>,
    pin_spki_sha256: Option<[u8; 32]>,
    cached: Mutex<Option<CachedCert>>,
}

impl std::fmt::Debug for WarpTlsMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WarpTlsMaterial")
            .field("has_spki_pin", &self.pin_spki_sha256.is_some())
            .finish()
    }
}

impl WarpTlsMaterial {
    pub(super) fn from_config(
        private_key_raw: &str,
        peer_public_key_raw: Option<&str>,
    ) -> anyhow::Result<Self> {
        let pkey = parse_private_key(private_key_raw)?;
        let key_pem = pkey
            .private_key_to_pem_pkcs8()
            .context("encode WARP private key to PKCS#8 PEM")?;
        let pin_spki_sha256 = peer_public_key_raw.map(parse_spki_sha256_pin).transpose()?;
        Ok(Self {
            key_pem,
            pin_spki_sha256,
            cached: Mutex::new(None),
        })
    }

    pub(super) fn pin_spki_sha256(&self) -> Option<[u8; 32]> {
        self.pin_spki_sha256
    }

    /// Return `(cert_pem, key_pem)`, regenerating the 24h self-signed X.509 cert
    /// if absent or within 1 hour of expiry.
    pub(super) fn current_client_cert_and_key(&self) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
        let now = SystemTime::now();
        {
            let guard = self.cached.lock();
            if let Some(entry) = guard.as_ref()
                && entry
                    .expires_at
                    .checked_sub(CERT_ROTATE_MARGIN)
                    .is_some_and(|rotate_at| now < rotate_at)
            {
                return Ok((entry.cert_pem.clone(), entry.key_pem.clone()));
            }
        }
        let pkey = PKey::private_key_from_pem(&self.key_pem)?;
        let (cert_pem, expires_at) = generate_self_signed_cert(&pkey, now)?;
        let mut guard = self.cached.lock();
        *guard = Some(CachedCert {
            cert_pem: cert_pem.clone(),
            key_pem: self.key_pem.clone(),
            expires_at,
        });
        Ok((cert_pem, self.key_pem.clone()))
    }
}

fn decode_b64_flexible(raw: &str) -> anyhow::Result<Vec<u8>> {
    let trimmed = raw.trim();
    for engine in [
        &general_purpose::STANDARD,
        &general_purpose::STANDARD_NO_PAD,
        &general_purpose::URL_SAFE,
        &general_purpose::URL_SAFE_NO_PAD,
    ] {
        if let Ok(bytes) = engine.decode(trimmed) {
            return Ok(bytes);
        }
    }
    anyhow::bail!("invalid base64 key material")
}

fn parse_private_key(raw: &str) -> anyhow::Result<PKey<Private>> {
    let trimmed = raw.trim();
    if trimmed.contains("-----BEGIN") {
        return PKey::private_key_from_pem(trimmed.as_bytes())
            .context("failed to parse WARP PEM private key");
    }
    let der = decode_b64_flexible(trimmed).context("decode WARP base64 private key")?;
    PKey::private_key_from_der(&der).context("failed to parse WARP PKCS#8 DER private key")
}

pub(super) fn parse_spki_sha256_pin(raw: &str) -> anyhow::Result<[u8; 32]> {
    let trimmed = raw.trim();
    let pkey = if trimmed.contains("-----BEGIN") {
        PKey::public_key_from_pem(trimmed.as_bytes())
            .context("failed to parse WARP peer PEM public key")?
    } else {
        let der = decode_b64_flexible(trimmed).context("decode WARP base64 peer_public_key")?;
        PKey::public_key_from_der(&der).context("failed to parse WARP peer_public_key SPKI DER")?
    };
    let spki_der = pkey
        .public_key_to_der()
        .context("re-encode WARP peer_public_key to SPKI DER")?;
    let digest = sha2::Sha256::digest(&spki_der);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

fn generate_self_signed_cert(
    pkey: &PKey<Private>,
    now: SystemTime,
) -> anyhow::Result<(Vec<u8>, SystemTime)> {
    let now_secs = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64;
    let not_before = Asn1Time::from_unix(now_secs - CERT_BACKDATE_SECS)?;
    let not_after = Asn1Time::from_unix(now_secs + CERT_LIFETIME_SECS)?;
    let expires_at = now + Duration::from_secs(CERT_LIFETIME_SECS as u64);

    let mut serial_bytes = [0u8; 16];
    rand::rng().fill(&mut serial_bytes);
    serial_bytes[0] &= 0x7f; // positive ASN.1 integer
    let bn = BigNum::from_slice(&serial_bytes)?;
    let serial = Asn1Integer::from_bn(&bn)?;

    let mut name_builder = X509NameBuilder::new()?;
    name_builder.append_entry_by_text("CN", "Cloudflare WARP Client")?;
    let name = name_builder.build();

    let mut builder = X509Builder::new()?;
    builder.set_version(2)?; // X.509 v3
    builder.set_serial_number(&serial)?;
    builder.set_subject_name(&name)?;
    builder.set_issuer_name(&name)?;
    builder.set_pubkey(pkey)?;
    builder.set_not_before(&not_before)?;
    builder.set_not_after(&not_after)?;
    builder.sign(pkey, MessageDigest::sha256())?;

    let cert = builder.build();
    let pem = cert.to_pem()?;
    Ok((pem, expires_at))
}

#[cfg(test)]
mod tests {
    use super::*;
    use boring::ec::{EcGroup, EcKey};
    use boring::nid::Nid;

    #[test]
    fn generates_and_caches_24h_warp_mtls_cert_and_spki_pin() {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec = EcKey::generate(&group).unwrap();
        let pkey = PKey::from_ec_key(ec).unwrap();
        let priv_b64 = general_purpose::STANDARD.encode(pkey.private_key_to_der_pkcs8().unwrap());
        let pub_b64 = general_purpose::STANDARD.encode(pkey.public_key_to_der().unwrap());

        let mat = WarpTlsMaterial::from_config(&priv_b64, Some(&pub_b64)).unwrap();
        assert!(mat.pin_spki_sha256().is_some());
        let (cert1, key1) = mat.current_client_cert_and_key().unwrap();
        let (cert2, key2) = mat.current_client_cert_and_key().unwrap();
        assert_eq!(cert1, cert2, "cached cert should be reused within 23h");
        assert_eq!(key1, key2);
        let parsed = boring::x509::X509::from_pem(&cert1).unwrap();
        assert_eq!(
            parsed.public_key().unwrap().public_key_to_der().unwrap(),
            pkey.public_key_to_der().unwrap()
        );
    }
}
