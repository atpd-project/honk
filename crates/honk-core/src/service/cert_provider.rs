//! Concrete [`honk_adapter::CertificateProvider`] backed by `acme` / `origin_ca`
//! config entries in top-level `"certificate_providers": [...]`.

use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use honk_adapter::{CertificateProvider, StartStage};
use honk_config::experimental::CertificateProviderConfig;
use parking_lot::RwLock;

/// Loaded PEM certificate chain and private key pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PemKeyPair {
    pub certificate_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
}

/// Concrete [`CertificateProvider`] supporting both `origin_ca` (inline/file PEM)
/// and `acme` (file/cache-directory PEM) entries with live reload.
pub struct LocalCertificateProvider {
    config: CertificateProviderConfig,
    pair: RwLock<Option<PemKeyPair>>,
}

impl LocalCertificateProvider {
    pub fn new(config: CertificateProviderConfig) -> Self {
        Self {
            config,
            pair: RwLock::new(None),
        }
    }

    pub fn current_pem(&self) -> Option<PemKeyPair> {
        self.pair.read().clone()
    }

    pub fn reload(&self) -> anyhow::Result<()> {
        let loaded = self.load_from_source()?;
        *self.pair.write() = loaded;
        Ok(())
    }

    fn load_from_source(&self) -> anyhow::Result<Option<PemKeyPair>> {
        match &self.config {
            CertificateProviderConfig::OriginCa {
                tag,
                certificate_path,
                key_path,
                certificate,
                key,
                ..
            } => {
                let cert_pem = if !certificate.is_empty() {
                    certificate.join("\n").into_bytes()
                } else if let Some(path) = certificate_path.as_deref() {
                    let resolved = honk_config::paths::resolve_dependency_path(path);
                    std::fs::read(&resolved).map_err(|e| {
                        anyhow::anyhow!(
                            "certificate_provider '{tag}': failed to read certificate '{}': {e}",
                            resolved.display()
                        )
                    })?
                } else {
                    return Ok(None);
                };
                let key_pem = if !key.is_empty() {
                    key.join("\n").into_bytes()
                } else if let Some(path) = key_path.as_deref() {
                    let resolved = honk_config::paths::resolve_dependency_path(path);
                    std::fs::read(&resolved).map_err(|e| {
                        anyhow::anyhow!(
                            "certificate_provider '{tag}': failed to read key '{}': {e}",
                            resolved.display()
                        )
                    })?
                } else {
                    anyhow::bail!("certificate_provider '{tag}': key or key_path is required");
                };
                Ok(Some(PemKeyPair {
                    certificate_pem: cert_pem,
                    key_pem,
                }))
            }
            CertificateProviderConfig::Acme {
                tag,
                domain,
                data_directory,
                certificate_path,
                key_path,
                ..
            } => {
                let (cert_p, key_p) = match (certificate_path.as_deref(), key_path.as_deref()) {
                    (Some(c), Some(k)) => (
                        honk_config::paths::resolve_dependency_path(c),
                        honk_config::paths::resolve_dependency_path(k),
                    ),
                    _ => {
                        let Some(dir) = data_directory.as_deref() else {
                            return Ok(None);
                        };
                        let Some(primary) = domain.first() else {
                            return Ok(None);
                        };
                        let base = PathBuf::from(dir);
                        (
                            base.join(format!("{primary}.crt")),
                            base.join(format!("{primary}.key")),
                        )
                    }
                };
                if !cert_p.exists() || !key_p.exists() {
                    return Ok(None);
                }
                let cert_pem = std::fs::read(&cert_p).map_err(|e| {
                    anyhow::anyhow!(
                        "certificate_provider '{tag}': failed to read ACME cert '{}': {e}",
                        cert_p.display()
                    )
                })?;
                let key_pem = std::fs::read(&key_p).map_err(|e| {
                    anyhow::anyhow!(
                        "certificate_provider '{tag}': failed to read ACME key '{}': {e}",
                        key_p.display()
                    )
                })?;
                Ok(Some(PemKeyPair {
                    certificate_pem: cert_pem,
                    key_pem,
                }))
            }
        }
    }
}

#[async_trait]
impl CertificateProvider for LocalCertificateProvider {
    fn tag(&self) -> &str {
        self.config.tag()
    }

    fn kind(&self) -> &'static str {
        match &self.config {
            CertificateProviderConfig::Acme { .. } => "acme",
            CertificateProviderConfig::OriginCa { .. } => "origin_ca",
        }
    }

    async fn start(&self, stage: StartStage) -> anyhow::Result<()> {
        match stage {
            StartStage::Initialize => {
                if self.tag().trim().is_empty() {
                    anyhow::bail!("certificate_provider tag must not be empty");
                }
                Ok(())
            }
            StartStage::Start => self.reload(),
            StartStage::PostStart | StartStage::Started => Ok(()),
        }
    }

    async fn close(&self) -> anyhow::Result<()> {
        *self.pair.write() = None;
        Ok(())
    }
}

pub fn build_provider(config: CertificateProviderConfig) -> Arc<dyn CertificateProvider> {
    Arc::new(LocalCertificateProvider::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;
    use honk_adapter::CertificateProviderManager;

    #[tokio::test]
    async fn certificate_provider_loads_inline_origin_ca_and_registers_in_manager() {
        let cfg = CertificateProviderConfig::OriginCa {
            tag: "cf-origin".into(),
            domain: vec!["example.com".into()],
            certificate_path: None,
            key_path: None,
            certificate: vec![
                "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----".into(),
            ],
            key: vec!["-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----".into()],
        };
        let provider = Arc::new(LocalCertificateProvider::new(cfg));
        let mut mgr = CertificateProviderManager::new();
        mgr.register(Arc::clone(&provider) as Arc<dyn CertificateProvider>)
            .unwrap();
        for stage in StartStage::ALL {
            mgr.start_stage(stage).await.unwrap();
        }
        let pem = provider.current_pem().unwrap();
        assert!(
            pem.certificate_pem
                .starts_with(b"-----BEGIN CERTIFICATE-----")
        );
        mgr.close_all().await.unwrap();
        assert!(provider.current_pem().is_none());
    }
}
