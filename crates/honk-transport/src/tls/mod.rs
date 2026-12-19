//! BoringSSL TLS client with native and Chrome-oriented profiles plus ECH.
//!
//! The emulation configures GREASE, permuted extensions, hybrid key shares,
//! ALPS and certificate compression; it does not promise exact browser identity.
//!
//! ECH: when a node carries an ECHConfigList (`ech_config` / `ech_config_path`)
//! the connector offers real ECH via `SSL_set1_ech_config_list`; `ech_enabled`
//! without a static config triggers DNS HTTPS-RR discovery (RFC 9460) at
//! connect time; when no supported ECHConfig is selected, Chrome mode sends
//! ECH GREASE like a real browser.
//!
//! Controlled by global config: tls_implementation ("tls"|"utls"), utls_imitate
//! (only the Chrome profile exists; other values warn and fall back).

#[cfg(test)]
use std::io;
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;

use boring::ssl::{
    ConnectConfiguration, SslConnector, SslMethod, SslSessionCacheMode, SslVerifyMode, SslVersion,
};
#[cfg(test)]
use boring::x509::X509;
#[cfg(test)]
use boring::x509::store::X509StoreBuilder;
use foreign_types::ForeignTypeRef;
use honk_config::node::{Node, ech_discovery_name};
#[cfg(test)]
use honk_config::node::{decode_and_validate_ech_config_list, validate_ech_config_list};

mod batch;
mod ech;
pub mod fragment;
mod profile;
pub mod record13;
mod session;
mod verify;

pub use batch::{BatchRead, TlsBatchStream};
#[cfg(test)]
use ech::{ECH_DISCOVERY_CACHE, EchCacheEntry, MAX_ECH_CACHE_ENTRIES, insert_ech_cache_entry};
pub use ech::{discover_ech_config, load_ech_config_list};
use ech::{load_ech_config_list_with_reader, read_dependency};
pub use fragment::set_tls_fragment;
pub use profile::{
    BrotliCertCompression, CHROME_ALPN_WIRE, CHROME_CIPHER_LIST, CHROME_CURVES, CHROME_SIGALGS,
    UtlsProfile, add_chrome_alps, apply_chrome_ctx, boring_cipher_list, boring_curves_list,
    chrome_mode, effective_utls_profile, parse_ssl_version, set_chrome_key_shares_ssl_ref,
    set_tls_mode, set_utls_imitate,
};
use profile::{HTTP11_ALPN_WIRE, USE_NEW_ALPS};
pub use record13::{FastTlsStream, accept_fast_tcp, capture_tls13_keylog};
#[cfg(test)]
use session::session_tickets;
use session::{
    ConnectorKey, SESSION_KEY_INDEX, SessionAttempt, SessionTicketKey, caches_session_tickets,
    enable_client_session_cache, evict_session_attempt, shared_connector, store_session_for,
    take_session_ticket,
};
use verify::sha256_bytes;
pub use verify::{
    apply_client_identity, build_custom_ca_store, build_mtls_ssl_connector, load_pem_bundle,
    parse_pin_sha256, pin_sha256_custom_verify, pin_spki_sha256_custom_verify, root_store,
};

/// TLS client stream produced by [`TlsConnector::connect`].
pub type TlsStream<S> = tokio_boring::SslStream<fragment::FragmentStream<S>>;

/// BoringSSL connector carrying per-node ECH settings and the global
/// fingerprint mode. Clone-cheap (Arc inside); build once per node.
#[derive(Clone, Debug)]
pub struct TlsConnector {
    connector: SslConnector,
    ctx_id: u64,
    resumable: bool,
    utls: UtlsProfile,
    alps: bool,
    custom_curves: bool,
    disable_sni: bool,
    ech_config_list: Option<Arc<Vec<u8>>>,
    /// `ech_enabled` without a static config: discover via DNS HTTPS RR at
    /// connect time (best-effort, fail-open).
    ech_discovery: bool,
    fragment: fragment::NodeFragmentPolicy,
}

impl TlsConnector {
    fn fragment_policy(&self) -> fragment::FragmentPolicy {
        self.fragment.merge(fragment::global_fragment_policy())
    }
    /// Per-connection `Ssl` configuration: applies the parts of the browser
    /// profile that only exist per-SSL (permuted extensions, key shares,
    /// ALPS, ECH) plus `disable_sni` — BoringSSL has no ctx-level API for these.
    pub fn configuration(&self, ech: Option<&[u8]>) -> anyhow::Result<ConnectConfiguration> {
        let mut cfg = self.connector.configure()?;
        if self.disable_sni {
            cfg.set_use_server_name_indication(false);
        }
        if self.utls.is_enabled() {
            self.utls
                .apply_ssl(&mut cfg, self.custom_curves, self.alps)?;
        }
        if let Some(list) = ech {
            cfg.set_ech_config_list(list)?;
        }
        Ok(cfg)
    }

    /// Whether `connect` to `domain` may query DNS for its ECHConfigList.
    pub fn discovers_ech(&self, domain: &str) -> bool {
        self.ech_discovery && ech_discovery_name(domain).is_some()
    }

    #[cfg(any(test, feature = "test-util"))]
    pub fn context_ptr(&self) -> usize {
        self.connector.context().as_ptr() as usize
    }

    #[cfg(any(test, feature = "test-util"))]
    pub fn is_chrome(&self) -> bool {
        self.utls.is_enabled()
    }

    pub async fn connect_configuration(
        &self,
        domain: &str,
    ) -> anyhow::Result<(ConnectConfiguration, bool)> {
        match &self.ech_config_list {
            Some(list) => Ok((self.configuration(Some(list.as_slice()))?, true)),
            None if self.ech_discovery => {
                let ech = discover_ech_config(domain).await;
                Ok((self.configuration(ech.as_deref())?, ech.is_some()))
            }
            None => Ok((self.configuration(None)?, false)),
        }
    }

    fn attach_session_ticket(
        &self,
        cfg: &mut ConnectConfiguration,
        domain: &str,
    ) -> Option<SessionAttempt> {
        if !self.resumable {
            return None;
        }
        let key = SessionTicketKey {
            ctx_id: self.ctx_id,
            server_name: domain.to_ascii_lowercase(),
        };
        cfg.set_ex_data(*SESSION_KEY_INDEX, key.clone());
        let offered_ptr = take_session_ticket(&key).and_then(|session| {
            let ptr = ForeignTypeRef::as_ptr(&*session) as usize;
            // SAFETY: `ctx_id` uniquely identifies `self.connector`'s `SslContext`,
            // and `session` was stored under that exact context in `new_session_callback`.
            unsafe { cfg.set_session(&session) }.ok().map(|()| ptr)
        });
        Some(SessionAttempt { key, offered_ptr })
    }

    /// TLS client handshake over `stream`, verifying the peer against
    /// `domain` (unless the node skips verification).
    pub async fn connect<S>(&self, domain: &str, stream: S) -> anyhow::Result<TlsStream<S>>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        self.connect_with_error_retainer(domain, stream, |_| None)
            .await
    }

    /// TLS client handshake over `stream` with an optional typed I/O error
    /// retainer so callers can preserve structured carrier causes across the
    /// BoringSSL handshake error boundary.
    pub async fn connect_with_error_retainer<S>(
        &self,
        domain: &str,
        stream: S,
        retain_error: fn(&std::io::Error) -> Option<std::io::Error>,
    ) -> anyhow::Result<TlsStream<S>>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let (mut cfg, has_ech) = self.connect_configuration(domain).await?;
        let session_attempt = self.attach_session_ticket(&mut cfg, domain);
        let stream = fragment::FragmentStream::new(stream, self.fragment_policy());
        match tokio_boring::connect(cfg, domain, stream).await {
            Ok(stream) => {
                if has_ech {
                    tracing::debug!(
                        ech_accepted = stream.ssl().ech_accepted(),
                        sni = domain,
                        "TLS handshake completed"
                    );
                }
                Ok(stream)
            }
            Err(e) => {
                evict_session_attempt(session_attempt);
                // ECH rejection: the server may hand us fresh retry configs.
                // NB: SSL_get0_ech_retry_configs asserts unless the failure
                // reason really is ECH_REJECTED — gate on the error text.
                let rejected = e.to_string().contains("ECH_REJECTED");
                if rejected
                    && let Some(ssl) = e.ssl()
                    && ssl.get_ech_retry_configs().is_some()
                {
                    tracing::debug!(
                        sni = domain,
                        "ECH rejected; server offered retry ECH configs (not persisted)"
                    );
                }
                if let Some(cause) = e.as_io_error().and_then(retain_error) {
                    return Err(anyhow::Error::new(cause)
                        .context(format!("TLS handshake with {domain} failed")));
                }
                Err(anyhow::anyhow!("TLS handshake with {domain} failed: {e}"))
            }
        }
    }

    /// Client TLS handshake over `ObservedTcp` that promotes negotiated TLS 1.3
    /// streams to the zero-BIO [`FastTlsStream::Record13`] record layer.
    pub async fn connect_fast(
        &self,
        domain: &str,
        stream: crate::transport_quality::tcp::ObservedTcp,
    ) -> anyhow::Result<(
        FastTlsStream<crate::transport_quality::tcp::ObservedTcp>,
        Option<Vec<u8>>,
    )> {
        self.connect_fast_with_error_retainer(domain, stream, |_| None)
            .await
    }

    /// Client TLS handshake over `ObservedTcp` with a typed I/O error retainer.
    pub async fn connect_fast_with_error_retainer(
        &self,
        domain: &str,
        stream: crate::transport_quality::tcp::ObservedTcp,
        retain_error: fn(&std::io::Error) -> Option<std::io::Error>,
    ) -> anyhow::Result<(
        FastTlsStream<crate::transport_quality::tcp::ObservedTcp>,
        Option<Vec<u8>>,
    )> {
        let (mut cfg, has_ech) = self.connect_configuration(domain).await?;
        let session_attempt = self.attach_session_ticket(&mut cfg, domain);
        match record13::connect_fast_config(cfg, domain, stream, self.fragment_policy()).await {
            Ok((stream, alpn)) => {
                if has_ech {
                    tracing::debug!(sni = domain, "TLS fast handshake completed");
                }
                Ok((stream, alpn))
            }
            Err(e) => {
                evict_session_attempt(session_attempt);
                let err_msg = match &e {
                    boring::ssl::HandshakeError::SetupFailure(err) => err.to_string(),
                    boring::ssl::HandshakeError::Failure(s) => s.error().to_string(),
                    boring::ssl::HandshakeError::WouldBlock(_) => {
                        "handshake interrupted".to_string()
                    }
                };
                if let boring::ssl::HandshakeError::Failure(s) = &e {
                    if err_msg.contains("ECH_REJECTED") && s.ssl().get_ech_retry_configs().is_some()
                    {
                        tracing::debug!(
                            sni = domain,
                            "ECH rejected; server offered retry ECH configs (not persisted)"
                        );
                    }
                    if let Some(cause) = s.error().io_error().and_then(retain_error) {
                        return Err(anyhow::Error::new(cause)
                            .context(format!("TLS handshake with {domain} failed")));
                    }
                }
                Err(anyhow::anyhow!(
                    "TLS handshake with {domain} failed: {err_msg}"
                ))
            }
        }
    }
}

/// Validate fail-closed per-node TLS inputs without allocating an SSL_CTX or
/// root store. Runtime registries use this before publication; connectors are
/// built lazily when a node first enters the active working set.
pub fn validate_connector_config(node: &Node) -> anyhow::Result<()> {
    validate_connector_config_with_ech_reader(node, |path| read_dependency(node, path))
}

/// Validate the same TLS inputs using caller-authorized, captured ECH bytes.
/// Inline ECH takes precedence; this never performs discovery or constructs a connector.
pub fn validate_connector_config_with_ech_reader(
    node: &Node,
    read: impl FnOnce(&str) -> anyhow::Result<String>,
) -> anyhow::Result<()> {
    if node.tls().is_some_and(|tls| !tls.alpn.is_empty()) {
        node.validate_protocol()?;
    }
    load_ech_config_list_with_reader(node, read)?;
    if let Some(pin) = node.tls().and_then(|tls| tls.pin_sha256.as_deref())
        && parse_pin_sha256(pin).is_none()
    {
        anyhow::bail!(
            "node '{}': invalid tls_pin_sha256 (expected 64 hex chars)",
            node.name
        );
    }
    if let Some(tls) = node.tls() {
        let min_v = tls
            .min_version
            .as_deref()
            .map(parse_ssl_version)
            .transpose()?;
        let max_v = tls
            .max_version
            .as_deref()
            .map(parse_ssl_version)
            .transpose()?;
        if let (Some(min_raw), Some(max_raw)) =
            (tls.min_version.as_deref(), tls.max_version.as_deref())
            && honk_config::node::parse_tls_version_code(min_raw)
                > honk_config::node::parse_tls_version_code(max_raw)
        {
            anyhow::bail!(
                "node '{}': TLS min_version cannot exceed max_version",
                node.name
            );
        }
        let _ = (min_v, max_v);
        boring_cipher_list(&tls.cipher_suites)?;
        if let Some(fp) = tls.utls_fingerprint.as_deref()
            && UtlsProfile::parse(fp).is_none()
        {
            anyhow::bail!("node '{}': unsupported uTLS fingerprint '{fp}'", node.name);
        }
        if let Some(ca_pem) = load_pem_bundle(
            &node.name,
            &tls.certificate,
            tls.certificate_path.as_deref(),
            "certificate",
        )? {
            build_custom_ca_store(&ca_pem)?;
        }
        let client_cert = load_pem_bundle(
            &node.name,
            &tls.client_certificate,
            tls.client_certificate_path.as_deref(),
            "client_certificate",
        )?;
        let client_key = load_pem_bundle(
            &node.name,
            &tls.client_key,
            tls.client_key_path.as_deref(),
            "client_key",
        )?;
        if client_cert.is_some() != client_key.is_some() {
            anyhow::bail!(
                "node '{}': TLS mTLS requires both client_certificate and client_key",
                node.name
            );
        }
    }
    Ok(())
}

/// Build the shared BoringSSL trust and protocol defaults.
///
/// `SslConnector::builder` parses the OS CA bundle into the context's own
/// cert store (~0.8 MiB of C heap) and `set_verify_cert_store` would only
/// override it for verification, leaving that copy resident. Replacing the
/// store itself frees the copy and shares the process-wide one.
fn base_builder(
    skip_cert_verify: bool,
    read_ahead: bool,
) -> anyhow::Result<boring::ssl::SslConnectorBuilder> {
    let mut builder = SslConnector::builder(SslMethod::tls())?;
    builder.set_min_proto_version(Some(SslVersion::TLS1_2))?;
    builder.set_max_proto_version(Some(SslVersion::TLS1_3))?;
    builder.set_read_ahead(read_ahead);
    builder.set_cert_store(root_store()?);
    builder.set_keylog_callback(record13::capture_tls13_keylog);
    builder.set_verify(if skip_cert_verify {
        SslVerifyMode::NONE
    } else {
        SslVerifyMode::PEER
    });
    Ok(builder)
}

pub fn build_connector(node: &Node) -> anyhow::Result<TlsConnector> {
    let tls = node.tls().ok_or_else(|| {
        anyhow::anyhow!(
            "internal configuration error: node '{}' protocol '{}' has no TLS options",
            node.name,
            node.protocol().as_str()
        )
    })?;
    let http1_only = node
        .transport()
        .is_some_and(|transport| matches!(transport.transport.as_str(), "ws" | "httpupgrade"))
        || node.http().and_then(|http| http.http_version.as_deref()) == Some("http/1.1");
    let h2_only = node
        .transport()
        .is_some_and(|transport| matches!(transport.transport.as_str(), "grpc" | "xhttp"))
        || node.http().and_then(|http| http.http_version.as_deref()) == Some("h2")
        || node.naive().is_some();
    let read_ahead = node.vless().is_none_or(|vless| !vless.is_vision());
    let ech_config_list = load_ech_config_list(node)?;
    if !tls.alpn.is_empty() {
        node.validate_protocol()?;
    }
    build_connector_from_tls(
        &node.name,
        tls,
        ech_config_list,
        http1_only,
        h2_only,
        read_ahead,
    )
}

pub fn build_connector_from_tls(
    name: &str,
    tls: &honk_config::node::TlsOptions,
    ech_config_list: Option<Vec<u8>>,
    http1_only: bool,
    h2_only: bool,
    read_ahead: bool,
) -> anyhow::Result<TlsConnector> {
    let utls = effective_utls_profile(tls.utls_fingerprint.as_deref())?;
    let chrome = utls.is_enabled();
    let pin = match tls.pin_sha256.as_deref() {
        Some(s) => Some(parse_pin_sha256(s).ok_or_else(|| {
            // pinSHA256 is a security assertion: an unparseable pin
            // must fail closed, never degrade to plain PKI.
            anyhow::anyhow!("node '{name}': invalid tls_pin_sha256 (expected 64 hex chars)",)
        })?),
        None => None,
    };
    let min_version_code = match tls.min_version.as_deref() {
        Some(raw) => Some(
            honk_config::node::parse_tls_version_code(raw).ok_or_else(|| {
                anyhow::anyhow!("node '{name}': unsupported TLS min_version '{raw}'")
            })?,
        ),
        None => None,
    };
    let max_version_code = match tls.max_version.as_deref() {
        Some(raw) => Some(
            honk_config::node::parse_tls_version_code(raw).ok_or_else(|| {
                anyhow::anyhow!("node '{name}': unsupported TLS max_version '{raw}'")
            })?,
        ),
        None => None,
    };
    if let (Some(min_v), Some(max_v)) = (min_version_code, max_version_code)
        && min_v > max_v
    {
        anyhow::bail!("node '{name}': TLS min_version cannot exceed max_version");
    }
    let min_ssl_version = tls
        .min_version
        .as_deref()
        .map(parse_ssl_version)
        .transpose()?;
    let max_ssl_version = tls
        .max_version
        .as_deref()
        .map(parse_ssl_version)
        .transpose()?;
    let cipher_list = boring_cipher_list(&tls.cipher_suites)?;
    let ca_pem = load_pem_bundle(
        name,
        &tls.certificate,
        tls.certificate_path.as_deref(),
        "certificate",
    )?;
    let client_cert_pem = load_pem_bundle(
        name,
        &tls.client_certificate,
        tls.client_certificate_path.as_deref(),
        "client_certificate",
    )?;
    let client_key_pem = load_pem_bundle(
        name,
        &tls.client_key,
        tls.client_key_path.as_deref(),
        "client_key",
    )?;
    if client_cert_pem.is_some() != client_key_pem.is_some() {
        anyhow::bail!("node '{name}': TLS mTLS requires both client_certificate and client_key");
    }
    let ca_hash = ca_pem.as_deref().map(|bytes| sha256_bytes(&[bytes]));
    let client_identity_hash = match (&client_cert_pem, &client_key_pem) {
        (Some(cert), Some(key)) => Some(sha256_bytes(&[cert, b"\0", key])),
        _ => None,
    };
    let custom_alpn = if tls.alpn.is_empty() {
        None
    } else {
        let mut wire = Vec::with_capacity(tls.alpn.iter().map(|proto| 1 + proto.len()).sum());
        for proto in &tls.alpn {
            wire.push(proto.len() as u8);
            wire.extend_from_slice(proto.as_bytes());
        }
        Some(wire)
    };
    let alps = utls.uses_alps()
        && if tls.alpn.is_empty() {
            !http1_only
        } else {
            tls.alpn.iter().any(|protocol| protocol == "h2")
        };
    let default_alpn = if h2_only {
        Some(b"\x02h2".as_slice())
    } else {
        chrome.then_some(if http1_only {
            HTTP11_ALPN_WIRE
        } else {
            CHROME_ALPN_WIRE
        })
    };
    let alpn_wire = custom_alpn.as_deref().or(default_alpn);
    let skip_verify = tls.skip_cert_verify || pin.is_some();
    let curves = boring_curves_list(&tls.key_exchange_groups)?;
    let custom_curves = curves.is_some();
    let key = ConnectorKey {
        reality: false,
        skip_verify,
        read_ahead,
        pin,
        alpn: alpn_wire.map(<[u8]>::to_vec),
        curves: curves.clone(),
        min_version: min_version_code,
        max_version: max_version_code,
        cipher_list: cipher_list.clone(),
        ca_hash,
        client_identity_hash,
        utls,
    };
    let resumable = pin.is_none();
    let (connector, ctx_id) = shared_connector(key, || {
        let mut builder = base_builder(skip_verify, read_ahead)?;
        if let Some(min_v) = min_ssl_version {
            builder.set_min_proto_version(Some(min_v))?;
        }
        if let Some(max_v) = max_ssl_version {
            builder.set_max_proto_version(Some(max_v))?;
        }
        if let Some(pin) = pin {
            builder.set_session_cache_mode(SslSessionCacheMode::OFF);
            builder.set_custom_verify_callback(SslVerifyMode::PEER, pin_sha256_custom_verify(pin));
        } else {
            if let Some(ref pem) = ca_pem
                && !skip_verify
            {
                builder.set_cert_store(build_custom_ca_store(pem)?);
            }
            enable_client_session_cache(&mut builder);
        }
        if let (Some(cert_pem), Some(key_pem)) = (&client_cert_pem, &client_key_pem) {
            apply_client_identity(&mut builder, cert_pem, key_pem)?;
        }
        if utls.is_enabled() {
            utls.apply_ctx(&mut builder)?;
        }
        if let Some(ref ciphers) = cipher_list {
            builder.set_cipher_list(ciphers)?;
        }
        if let Some(ref curves_list) = curves {
            builder.set_curves_list(curves_list)?;
        }
        if let Some(alpn_wire) = alpn_wire {
            builder.set_alpn_protos(alpn_wire)?;
        }
        Ok(builder.build())
    })?;

    Ok(TlsConnector {
        connector,
        ctx_id,
        resumable,
        utls,
        alps,
        custom_curves,
        disable_sni: tls.disable_sni,
        ech_discovery: tls.uses_ech_discovery(),
        ech_config_list: ech_config_list.map(Arc::new),
        fragment: fragment::NodeFragmentPolicy::from_tls_options(tls),
    })
}

/// BoringSSL connector for DNS upstreams (DoT/DoH): caller-chosen ALPN,
/// webpki verification, the global uTLS fingerprint mode applies.
pub fn build_dns_connector(
    skip_cert_verify: bool,
    alpn_wire: &[u8],
) -> anyhow::Result<TlsConnector> {
    let utls = effective_utls_profile(None)?;
    let key = ConnectorKey {
        reality: false,
        skip_verify: skip_cert_verify,
        read_ahead: true,
        pin: None,
        alpn: (!alpn_wire.is_empty()).then(|| alpn_wire.to_vec()),
        curves: None,
        min_version: None,
        max_version: None,
        cipher_list: None,
        ca_hash: None,
        client_identity_hash: None,
        utls,
    };
    let (connector, ctx_id) = shared_connector(key, || {
        let mut builder = base_builder(skip_cert_verify, true)?;
        enable_client_session_cache(&mut builder);
        if utls.is_enabled() {
            utls.apply_ctx(&mut builder)?;
        }
        if !alpn_wire.is_empty() {
            builder.set_alpn_protos(alpn_wire)?;
        }
        Ok(builder.build())
    })?;
    Ok(TlsConnector {
        connector,
        ctx_id,
        resumable: true,
        utls,
        alps: utls.uses_alps() && alpn_wire.windows(3).any(|proto| proto == b"\x02h2"),
        custom_curves: false,
        disable_sni: false,
        ech_config_list: None,
        ech_discovery: false,
        fragment: fragment::NodeFragmentPolicy::default(),
    })
}

/// ALPN wire offering HTTP/2 with HTTP/1.1 fallback (Chrome / Go-client
/// style: the server picks).
const PROBE_ALPN_WIRE: &[u8] = b"\x02h2\x08http/1.1";

/// Connector for urltest-style latency probes. Offers `h2,http/1.1` — the
/// probe dispatches on the negotiated protocol (HTTP/1.1 HEAD or a real H2
/// session), so h2-only and h2-preferring endpoints (gstatic & co.) work,
/// and in Chrome mode the offer matches the browser fingerprint anyway.
pub fn build_http_probe_connector(skip_cert_verify: bool) -> anyhow::Result<TlsConnector> {
    build_dns_connector(skip_cert_verify, PROBE_ALPN_WIRE)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod ech_tests;

#[cfg(test)]
mod pin_tests;

#[cfg(test)]
mod batch_read_tests;

/// REALITY's TLS-1.3-only connector; authentication runs post-handshake in
/// `reality::verify_server_certificate`. Chrome mode configures the ctx-level
/// emulation fields. REALITY callers never restore a cached SSL session.
pub fn build_reality_connector(chrome: bool) -> anyhow::Result<SslConnector> {
    let utls = if chrome {
        UtlsProfile::Chrome {
            new_alps: USE_NEW_ALPS.load(Ordering::Acquire),
        }
    } else {
        UtlsProfile::None
    };
    let key = ConnectorKey {
        reality: true,
        skip_verify: true,
        read_ahead: false,
        pin: None,
        alpn: None,
        curves: None,
        min_version: None,
        max_version: None,
        cipher_list: None,
        ca_hash: None,
        client_identity_hash: None,
        utls,
    };
    shared_connector(key, || {
        let mut builder = base_builder(true, false)?;
        builder.set_session_cache_mode(SslSessionCacheMode::OFF);
        builder.set_min_proto_version(Some(SslVersion::TLS1_3))?;
        if chrome {
            apply_chrome_ctx(&mut builder)?;
            builder.set_cipher_list(CHROME_CIPHER_LIST)?;
            builder.set_alpn_protos(CHROME_ALPN_WIRE)?;
            builder.enable_ocsp_stapling();
            builder.enable_signed_cert_timestamps();
        }
        Ok(builder.build())
    })
    .map(|(connector, _)| connector)
}
