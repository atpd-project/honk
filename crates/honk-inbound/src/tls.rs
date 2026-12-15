//! Shared BoringSSL 5.2 inbound TLS & REALITY acceptor for TCP and QUIC listeners.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use anyhow::Context as _;
use boring::ssl::{SslAcceptor, SslMethod, SslVerifyMode, SslVersion};
use honk_config::inbound::{ClientAuthType, InboundConfig, InboundTlsConfig};
use honk_outbound::quic::boring::{
    BoringQuicServerConfig, ServerClientAuth, configure_server_pem_and_client_auth,
};
use honk_outbound::tls::FastTlsStream;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::reality::{self, PrependStream, RealityAcceptResult, RealityServerConfig};

pub(crate) enum AcceptedTlsStream {
    Standard(FastTlsStream<TcpStream>),
    Reality(crate::CoalescedRead<tokio_boring::SslStream<PrependStream<TcpStream>>>),
}

impl AsyncRead for AcceptedTlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Standard(s) => Pin::new(s).poll_read(cx, buf),
            Self::Reality(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for AcceptedTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Standard(s) => Pin::new(s).poll_write(cx, buf),
            Self::Reality(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Standard(s) => Pin::new(s).poll_flush(cx),
            Self::Reality(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Standard(s) => Pin::new(s).poll_shutdown(cx),
            Self::Reality(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

#[derive(Clone)]
pub(crate) enum ServerTlsAcceptor {
    Standard(Arc<SslAcceptor>),
    Reality(Arc<RealityServerConfig>),
}

impl ServerTlsAcceptor {
    pub(crate) fn from_inbound_config(
        cfg: &InboundConfig,
        label: &str,
    ) -> anyhow::Result<Option<Self>> {
        let tls = &cfg.tls;
        if !tls.is_active() {
            return Ok(None);
        }
        if tls.ech.as_ref().is_some_and(|e| e.enabled) {
            anyhow::bail!("{label} inbound: tls.ech server keys are not yet supported");
        }
        if let Some(reality) = &tls.reality
            && reality.is_active()
        {
            let dest = reality
                .dest()
                .ok_or_else(|| anyhow::anyhow!("{label} REALITY requires handshake.server"))?;
            let priv_key = reality
                .private_key
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("{label} REALITY requires private_key"))?;
            let mut rcfg = RealityServerConfig::new(
                dest,
                priv_key,
                &reality.short_ids,
                tls.server_names.clone(),
            )?;
            if let Some(raw) = reality.max_time_difference.as_deref() {
                let ms = honk_config::types::parse_duration_ms(raw)
                    .filter(|&v| v > 0)
                    .ok_or_else(|| {
                        anyhow::anyhow!("{label} REALITY max_time_difference must be positive")
                    })?;
                rcfg = rcfg.with_max_time_diff_secs(ms.div_ceil(1000) as i64);
            }
            return Ok(Some(Self::Reality(Arc::new(rcfg))));
        }

        let (cert_pem, key_pem) = resolve_pem_pair(tls, label)?;
        let client_ca = resolve_client_ca_pem(tls, label)?;
        let (verify_mode, accept_any) = client_auth_mode(tls.client_authentication);
        let alpn_refs: Vec<&[u8]> = tls.alpn.iter().map(String::as_bytes).collect();

        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
        builder.set_read_ahead(true);
        builder.set_keylog_callback(honk_outbound::tls::capture_tls13_keylog);
        configure_server_pem_and_client_auth(
            &mut builder,
            &cert_pem,
            &key_pem,
            &alpn_refs,
            ServerClientAuth {
                ca_pem: client_ca.as_deref(),
                verify_mode,
                accept_any,
            },
            label,
        )?;

        if let Some(min_v) = tls.min_version.as_deref() {
            builder.set_min_proto_version(Some(parse_ssl_version(min_v, label, "min_version")?))?;
        }
        if let Some(max_v) = tls.max_version.as_deref() {
            builder.set_max_proto_version(Some(parse_ssl_version(max_v, label, "max_version")?))?;
        }

        Ok(Some(Self::Standard(Arc::new(builder.build()))))
    }

    pub(crate) async fn accept(&self, stream: TcpStream) -> io::Result<Option<AcceptedTlsStream>> {
        match self {
            Self::Standard(acceptor) => honk_outbound::tls::accept_fast_tcp(acceptor, stream)
                .await
                .map(|s| Some(AcceptedTlsStream::Standard(s))),
            Self::Reality(rcfg) => match reality::accept(stream, rcfg).await? {
                RealityAcceptResult::Authenticated(s) => Ok(Some(AcceptedTlsStream::Reality(
                    crate::CoalescedRead::new(s),
                ))),
                RealityAcceptResult::FallbackHandled => Ok(None),
            },
        }
    }
}

pub(crate) fn build_quic_server_config(
    cfg: &InboundConfig,
    label: &str,
    default_alpn: &[&[u8]],
) -> anyhow::Result<BoringQuicServerConfig> {
    let tls = &cfg.tls;
    if tls.ech.as_ref().is_some_and(|e| e.enabled) {
        anyhow::bail!("{label} inbound: tls.ech server keys are not yet supported");
    }
    let (cert_pem, key_pem) = resolve_pem_pair(tls, label)?;
    let custom_alpn: Vec<&[u8]> = tls.alpn.iter().map(String::as_bytes).collect();
    let alpn = if custom_alpn.is_empty() {
        default_alpn
    } else {
        custom_alpn.as_slice()
    };
    let client_ca = resolve_client_ca_pem(tls, label)?;
    let (verify_mode, accept_any) = client_auth_mode(tls.client_authentication);
    BoringQuicServerConfig::from_pem_bytes_with_client_auth(
        &cert_pem,
        &key_pem,
        alpn,
        ServerClientAuth {
            ca_pem: client_ca.as_deref(),
            verify_mode,
            accept_any,
        },
    )
}

fn client_auth_mode(auth: ClientAuthType) -> (SslVerifyMode, bool) {
    match auth {
        ClientAuthType::No => (SslVerifyMode::NONE, false),
        ClientAuthType::Request => (SslVerifyMode::PEER, true),
        ClientAuthType::RequireAny => (
            SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT,
            true,
        ),
        ClientAuthType::VerifyIfGiven => (SslVerifyMode::PEER, false),
        ClientAuthType::RequireAndVerify => (
            SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT,
            false,
        ),
    }
}

fn resolve_pem_pair(tls: &InboundTlsConfig, label: &str) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    let cert_pem = if !tls.certificate.is_empty() {
        tls.certificate.join("\n").into_bytes()
    } else if let Some(path) = tls.certificate_path.as_deref() {
        let resolved = honk_config::paths::resolve_dependency_path(path);
        std::fs::read(&resolved).with_context(|| {
            format!(
                "failed to load {label} TLS certificate chain '{}'",
                resolved.display()
            )
        })?
    } else {
        anyhow::bail!("{label} inbound requires tls certificate or certificate_path");
    };

    let key_pem = if !tls.key.is_empty() {
        tls.key.join("\n").into_bytes()
    } else if let Some(path) = tls.key_path.as_deref() {
        let resolved = honk_config::paths::resolve_dependency_path(path);
        std::fs::read(&resolved).with_context(|| {
            format!(
                "failed to load {label} TLS private key '{}'",
                resolved.display()
            )
        })?
    } else {
        anyhow::bail!("{label} inbound requires tls key or key_path");
    };

    Ok((cert_pem, key_pem))
}

fn resolve_client_ca_pem(tls: &InboundTlsConfig, label: &str) -> anyhow::Result<Option<Vec<u8>>> {
    if !tls.client_certificate.is_empty() {
        return Ok(Some(tls.client_certificate.join("\n").into_bytes()));
    }
    if tls.client_certificate_path.is_empty() {
        return Ok(None);
    }
    let mut combined = Vec::new();
    for path in &tls.client_certificate_path {
        let resolved = honk_config::paths::resolve_dependency_path(path);
        let bytes = std::fs::read(&resolved).with_context(|| {
            format!(
                "failed to load {label} client CA certificate '{}'",
                resolved.display()
            )
        })?;
        combined.extend_from_slice(&bytes);
        if !combined.ends_with(b"\n") {
            combined.push(b'\n');
        }
    }
    Ok(Some(combined))
}

fn parse_ssl_version(raw: &str, label: &str, field: &str) -> anyhow::Result<SslVersion> {
    match raw.trim() {
        "1.0" => Ok(SslVersion::TLS1),
        "1.1" => Ok(SslVersion::TLS1_1),
        "1.2" => Ok(SslVersion::TLS1_2),
        "1.3" => Ok(SslVersion::TLS1_3),
        other => anyhow::bail!("{label} inbound: unsupported tls {field} '{other}'"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use boring::asn1::Asn1Time;
    use boring::ec::{EcGroup, EcKey};
    use boring::hash::MessageDigest;
    use boring::nid::Nid;
    use boring::pkey::PKey;
    use boring::x509::store::X509StoreBuilder;
    use boring::x509::{X509, X509Builder, X509NameBuilder};
    use honk_config::inbound::{InboundType, InboundUser};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn generate_self_signed_pem() -> (String, String) {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ec = EcKey::generate(&group).unwrap();
        let pkey = PKey::from_ec_key(ec).unwrap();

        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "localhost").unwrap();
        let name = name.build();

        let mut cert = X509Builder::new().unwrap();
        cert.set_version(2).unwrap();
        cert.set_subject_name(&name).unwrap();
        cert.set_issuer_name(&name).unwrap();
        cert.set_pubkey(&pkey).unwrap();
        let not_before = Asn1Time::days_from_now(0).unwrap();
        let not_after = Asn1Time::days_from_now(30).unwrap();
        cert.set_not_before(&not_before).unwrap();
        cert.set_not_after(&not_after).unwrap();
        cert.sign(&pkey, MessageDigest::sha256()).unwrap();

        let cert_pem = String::from_utf8(cert.build().to_pem().unwrap()).unwrap();
        let key_pem = String::from_utf8(pkey.private_key_to_pem_pkcs8().unwrap()).unwrap();
        (cert_pem, key_pem)
    }

    #[tokio::test]
    async fn inline_pem_alpn_and_mtls_acceptor_and_quic_build() {
        let (cert_pem, key_pem) = generate_self_signed_pem();
        let mut cfg = InboundConfig {
            name: "trojan_in".into(),
            kind: InboundType::Trojan,
            listen: "127.0.0.1:0".into(),
            tls: InboundTlsConfig {
                enabled: true,
                alpn: vec!["h2".into(), "http/1.1".into()],
                min_version: Some("1.2".into()),
                max_version: Some("1.3".into()),
                certificate: vec![cert_pem.clone()],
                key: vec![key_pem],
                ..Default::default()
            },
            users: vec![InboundUser {
                name: "u".into(),
                credential: "pw".into(),
                flow: None,
            }],
            ..Default::default()
        };

        let acceptor = ServerTlsAcceptor::from_inbound_config(&cfg, "trojan")
            .unwrap()
            .expect("enabled tls");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(sock).await.unwrap().expect("tls stream");
            let mut buf = [0u8; 4];
            tls.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            tls.write_all(b"pong").await.unwrap();
            tls.shutdown().await.unwrap();
        });

        let mut client_cfg = boring::ssl::SslConnector::builder(SslMethod::tls()).unwrap();
        let mut store = X509StoreBuilder::new().unwrap();
        store
            .add_cert(X509::from_pem(cert_pem.as_bytes()).unwrap())
            .unwrap();
        client_cfg.set_verify_cert_store(store.build()).unwrap();
        client_cfg.set_alpn_protos(b"\x02h2").unwrap();
        let connector = client_cfg.build();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let ssl_cfg = connector.configure().unwrap();
        let mut client = tokio_boring::connect(ssl_cfg, "localhost", tcp)
            .await
            .unwrap();
        assert_eq!(client.ssl().selected_alpn_protocol(), Some(&b"h2"[..]));
        client.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong");
        server_task.await.unwrap();

        cfg.tls.client_authentication = ClientAuthType::RequireAndVerify;
        cfg.tls.client_certificate = vec![cert_pem];
        assert!(ServerTlsAcceptor::from_inbound_config(&cfg, "trojan").is_ok());

        cfg.tls.min_version = None;
        cfg.tls.max_version = None;
        cfg.tls.alpn = vec!["h3".into()];
        assert!(build_quic_server_config(&cfg, "hysteria2", &[b"h3"]).is_ok());
    }
}
