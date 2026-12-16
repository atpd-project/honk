//! Shadowsocks AEAD outbound handler.
//!
//! Supports the standard AEAD ciphers (legacy, per shadowsocks.org/doc/aead.html):
//! - `aes-128-gcm`
//! - `aes-256-gcm`
//! - `chacha20-ietf-poly1305` (alias `chacha20-poly1305`)
//!
//! and the Shadowsocks 2022 methods (SIP022, implemented in
//! [`aead2022`]):
//! - `2022-blake3-aes-128-gcm`
//! - `2022-blake3-aes-256-gcm`
//! - `2022-blake3-chacha20-poly1305`
//!
//! The handler dials the Shadowsocks server, writes the salt + request
//! prologue, and returns the inline codec in [`stream::SsStream`].
//! Caller-driven reads and writes apply Shadowsocks record chunking directly.
//!
//! UDP is supported for both cipher families through `dial_udp_transport`:
//! datagrams are sealed/opened in place and exchanged over a connected
//! server-facing socket (legacy: per-packet salt + AEAD; 2022: session-based
//! separate-header construction). One transport serves every destination of a
//! client source ([`MultiTargetTransport`]) and returns the authenticated
//! address the server reports as the reply's source.
//!
//! References: <https://shadowsocks.org/doc/aead.html>,
//! <https://shadowsocks.org/doc/sip022.html>

mod aead2022;
mod stream;
mod v2ray_plugin;

use async_trait::async_trait;
use hkdf::Hkdf;
use honk_config::node::{Node, ShadowsocksConfig, ShadowsocksPlugin, SimpleObfsMode};
use rand::Rng;
use sha1::Sha1;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tracing::debug;

use super::addr;
use super::obfs::{HttpObfs, TlsObfs};
use super::packet::send_with_admission_check;
use super::{
    AsyncReadWrite, MultiTargetTransport, PacketOutbound, PacketTransport, PreparedUdpTransport,
    ProbeableOutbound, ProxyStream, SharedSourceOutbound, TcpOutbound, TunnelDialOptions,
    WarmRequirement, WarmableOutbound,
};
use aead2022::{Ss2022Method, Ss2022UdpSession};

pub(crate) const SS_SUBKEY_INFO: &[u8] = b"ss-subkey";
pub(crate) const CHUNK_MAX_LEN: usize = 0x3FFF; // 2^14 - 1
// The UDP wire-length bound includes address headers, padding, and AEAD tags.
const UDP_PACKET_BUFFER_SIZE: usize = u16::MAX as usize + 1;

/// Whether `method` names a Shadowsocks 2022 (SIP022) cipher.
pub(crate) fn is_2022_method(method: &str) -> bool {
    matches!(
        method.to_lowercase().as_str(),
        "2022-blake3-aes-128-gcm" | "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305"
    )
}

/// Cipher configuration shared by all supported AEAD methods.
pub(crate) struct CipherConf {
    pub(crate) key_len: usize,
    pub(crate) salt_len: usize,
    pub(crate) nonce_len: usize,
    pub(crate) tag_len: usize,
}

impl CipherConf {
    pub(crate) fn for_method(method: &str) -> anyhow::Result<Self> {
        let (key_len, salt_len, nonce_len) = match method.to_lowercase().as_str() {
            "aes-128-gcm" | "2022-blake3-aes-128-gcm" => (16, 16, 12),
            "aes-192-gcm" => (24, 24, 12),
            "aes-256-gcm"
            | "chacha20-ietf-poly1305"
            | "chacha20-poly1305"
            | "2022-blake3-aes-256-gcm"
            | "2022-blake3-chacha20-poly1305" => (32, 32, 12),
            "xchacha20-ietf-poly1305" | "xchacha20-poly1305" => (32, 32, 24),
            _ => anyhow::bail!("unsupported Shadowsocks cipher: {}", method),
        };
        Ok(Self {
            key_len,
            salt_len,
            nonce_len,
            tag_len: 16,
        })
    }
}

type Aes192GcmInner = aes_gcm::AesGcm<aes::Aes192, aes_gcm::aead::consts::U12>;

pub(crate) enum AeadCipher {
    Aes128Gcm(boring::aead::AeadCtx),
    Aes192Gcm(Box<Aes192GcmInner>),
    Aes256Gcm(boring::aead::AeadCtx),
    ChaCha20Poly1305(boring::aead::AeadCtx),
    XChaCha20Poly1305(Box<chacha20poly1305::XChaCha20Poly1305>),
}

/// Map a BoringSSL failure into the RustCrypto-shaped error callers use.
fn aead_err(_: boring::error::ErrorStack) -> aes_gcm::aead::Error {
    aes_gcm::aead::Error
}

fn rustcrypto_seal_with_aad_into<C: aes_gcm::aead::AeadInOut>(
    cipher: &C,
    nonce: &[u8],
    plaintext: &[u8],
    aad: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), aes_gcm::aead::Error> {
    out.extend_from_slice(plaintext);
    let start = out.len() - plaintext.len();
    let nonce: &aes_gcm::aead::Nonce<C> = nonce.try_into().map_err(|_| aes_gcm::aead::Error)?;
    let tag = cipher.encrypt_inout_detached(
        nonce,
        aad,
        aes_gcm::aead::inout::InOutBuf::from(&mut out[start..]),
    )?;
    out.extend_from_slice(&tag);
    Ok(())
}

fn rustcrypto_open_with_aad_in_place<C: aes_gcm::aead::AeadInOut>(
    cipher: &C,
    nonce: &[u8],
    ct: &mut [u8],
    tag: &[u8],
    aad: &[u8],
) -> Result<(), aes_gcm::aead::Error> {
    let nonce: &aes_gcm::aead::Nonce<C> = nonce.try_into().map_err(|_| aes_gcm::aead::Error)?;
    let tag: &aes_gcm::aead::Tag<C> = tag.try_into().map_err(|_| aes_gcm::aead::Error)?;
    cipher.decrypt_inout_detached(nonce, aad, aes_gcm::aead::inout::InOutBuf::from(ct), tag)
}

impl AeadCipher {
    pub(crate) fn new(method: &str, key: &[u8]) -> anyhow::Result<Self> {
        use aes_gcm::aead::KeyInit as _;
        use boring::aead::Algorithm;
        match method.to_lowercase().as_str() {
            "aes-128-gcm" | "2022-blake3-aes-128-gcm" => Ok(AeadCipher::Aes128Gcm(
                boring::aead::AeadCtx::new_default_tag(&Algorithm::aes_128_gcm(), key)?,
            )),
            "aes-192-gcm" => Ok(AeadCipher::Aes192Gcm(Box::new(
                Aes192GcmInner::new_from_slice(key)?,
            ))),
            "aes-256-gcm" | "2022-blake3-aes-256-gcm" => Ok(AeadCipher::Aes256Gcm(
                boring::aead::AeadCtx::new_default_tag(&Algorithm::aes_256_gcm(), key)?,
            )),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" | "2022-blake3-chacha20-poly1305" => {
                Ok(AeadCipher::ChaCha20Poly1305(
                    boring::aead::AeadCtx::new_default_tag(&Algorithm::chacha20_poly1305(), key)?,
                ))
            }
            "xchacha20-ietf-poly1305" | "xchacha20-poly1305" => Self::new_xchacha20(key),
            _ => anyhow::bail!("unsupported Shadowsocks cipher: {}", method),
        }
    }

    #[cfg(feature = "rprx")]
    pub(crate) fn new_vless(use_aes: bool, key: &[u8]) -> anyhow::Result<Self> {
        Self::new(
            if use_aes {
                "aes-256-gcm"
            } else {
                "chacha20-poly1305"
            },
            key,
        )
    }

    /// XChaCha20-Poly1305 with a 24-byte nonce, used by the Shadowsocks 2022
    /// chacha UDP construction (keyed directly with the PSK).
    pub(crate) fn new_xchacha20(key: &[u8]) -> anyhow::Result<Self> {
        use aes_gcm::aead::KeyInit;
        Ok(AeadCipher::XChaCha20Poly1305(Box::new(
            chacha20poly1305::XChaCha20Poly1305::new_from_slice(key)?,
        )))
    }

    pub(crate) fn seal(
        &self,
        nonce: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, aes_gcm::aead::Error> {
        use aes_gcm::aead::Aead;
        match self {
            AeadCipher::Aes128Gcm(_)
            | AeadCipher::Aes256Gcm(_)
            | AeadCipher::ChaCha20Poly1305(_) => {
                let mut out = Vec::with_capacity(plaintext.len() + 16);
                self.seal_into(nonce, plaintext, &mut out)?;
                Ok(out)
            }
            AeadCipher::Aes192Gcm(c) => {
                let nonce: &aes_gcm::aead::Nonce<Aes192GcmInner> =
                    nonce.try_into().map_err(|_| aes_gcm::aead::Error)?;
                c.encrypt(nonce, plaintext)
            }
            AeadCipher::XChaCha20Poly1305(c) => {
                let nonce: &chacha20poly1305::XNonce =
                    nonce.try_into().map_err(|_| aes_gcm::aead::Error)?;
                c.encrypt(nonce, plaintext)
            }
        }
    }

    pub(crate) fn open(
        &self,
        nonce: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, aes_gcm::aead::Error> {
        use aes_gcm::aead::Aead;
        match self {
            AeadCipher::Aes128Gcm(_)
            | AeadCipher::Aes256Gcm(_)
            | AeadCipher::ChaCha20Poly1305(_) => {
                let mut buf = ciphertext.to_vec();
                let n = self.open_in_place(nonce, &mut buf)?;
                buf.truncate(n);
                Ok(buf)
            }
            AeadCipher::Aes192Gcm(c) => {
                let nonce: &aes_gcm::aead::Nonce<Aes192GcmInner> =
                    nonce.try_into().map_err(|_| aes_gcm::aead::Error)?;
                c.decrypt(nonce, ciphertext)
            }
            AeadCipher::XChaCha20Poly1305(c) => {
                let nonce: &chacha20poly1305::XNonce =
                    nonce.try_into().map_err(|_| aes_gcm::aead::Error)?;
                c.decrypt(nonce, ciphertext)
            }
        }
    }

    /// Encrypt `plaintext`, appending ciphertext+tag to `out` (no allocation
    /// once `out` has capacity) — the hot-path batch form of [`Self::seal`].
    pub(crate) fn seal_into(
        &self,
        nonce: &[u8],
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), aes_gcm::aead::Error> {
        self.seal_with_aad_into(nonce, plaintext, b"", out)
    }

    pub(crate) fn seal_with_aad_into(
        &self,
        nonce: &[u8],
        plaintext: &[u8],
        aad: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), aes_gcm::aead::Error> {
        match self {
            AeadCipher::Aes128Gcm(c)
            | AeadCipher::Aes256Gcm(c)
            | AeadCipher::ChaCha20Poly1305(c) => boring_seal_into(c, nonce, plaintext, aad, out),
            AeadCipher::Aes192Gcm(c) => {
                rustcrypto_seal_with_aad_into(c.as_ref(), nonce, plaintext, aad, out)
            }
            AeadCipher::XChaCha20Poly1305(c) => {
                rustcrypto_seal_with_aad_into(c.as_ref(), nonce, plaintext, aad, out)
            }
        }
    }

    /// Decrypt `buf` in place (ciphertext+tag → plaintext, tag stripped) and
    /// return the plaintext length — the hot-path form of [`Self::open`].
    pub(crate) fn open_in_place(
        &self,
        nonce: &[u8],
        buf: &mut [u8],
    ) -> Result<usize, aes_gcm::aead::Error> {
        self.open_with_aad_in_place(nonce, buf, b"")
    }

    pub(crate) fn open_with_aad_in_place(
        &self,
        nonce: &[u8],
        buf: &mut [u8],
        aad: &[u8],
    ) -> Result<usize, aes_gcm::aead::Error> {
        let tag_len = self.tag_len();
        if buf.len() < tag_len {
            return Err(aes_gcm::aead::Error);
        }
        let (ct, tag) = buf.split_at_mut(buf.len() - tag_len);
        match self {
            AeadCipher::Aes128Gcm(c)
            | AeadCipher::Aes256Gcm(c)
            | AeadCipher::ChaCha20Poly1305(c) => {
                c.open_in_place(nonce, ct, tag, aad).map_err(aead_err)?;
            }
            AeadCipher::Aes192Gcm(c) => {
                rustcrypto_open_with_aad_in_place(c.as_ref(), nonce, ct, tag, aad)?;
            }
            AeadCipher::XChaCha20Poly1305(c) => {
                rustcrypto_open_with_aad_in_place(c.as_ref(), nonce, ct, tag, aad)?;
            }
        }
        Ok(buf.len() - tag_len)
    }

    fn seal_in_place(
        &self,
        nonce: &[u8],
        plaintext_in_out: &mut [u8],
        tag_out: &mut [u8],
    ) -> Result<(), aes_gcm::aead::Error> {
        use aes_gcm::aead::AeadInOut;
        match self {
            AeadCipher::Aes128Gcm(c)
            | AeadCipher::Aes256Gcm(c)
            | AeadCipher::ChaCha20Poly1305(c) => c
                .seal_in_place(nonce, plaintext_in_out, tag_out, b"")
                .map(|_| ())
                .map_err(aead_err),
            AeadCipher::Aes192Gcm(c) => {
                let nonce: &aes_gcm::aead::Nonce<Aes192GcmInner> =
                    nonce.try_into().map_err(|_| aes_gcm::aead::Error)?;
                let tag = c.encrypt_inout_detached(
                    nonce,
                    b"",
                    aes_gcm::aead::inout::InOutBuf::from(plaintext_in_out),
                )?;
                tag_out.copy_from_slice(&tag);
                Ok(())
            }
            AeadCipher::XChaCha20Poly1305(c) => {
                let nonce: &chacha20poly1305::XNonce =
                    nonce.try_into().map_err(|_| aes_gcm::aead::Error)?;
                let tag = c.encrypt_inout_detached(
                    nonce,
                    b"",
                    aes_gcm::aead::inout::InOutBuf::from(plaintext_in_out),
                )?;
                tag_out.copy_from_slice(&tag);
                Ok(())
            }
        }
    }

    fn tag_len(&self) -> usize {
        16
    }
}

/// BoringSSL in-place seal appending to `out` (shared by the three
/// BoringSSL-backed variants).
fn boring_seal_into(
    ctx: &boring::aead::AeadCtx,
    nonce: &[u8],
    plaintext: &[u8],
    aad: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), aes_gcm::aead::Error> {
    use foreign_types::ForeignTypeRef as _;

    let need = plaintext
        .len()
        .checked_add(16)
        .ok_or(aes_gcm::aead::Error)?;
    out.reserve(need);
    let old_len = out.len();
    let dst = out.spare_capacity_mut().as_mut_ptr().cast::<u8>();
    let mut out_tag_len = need;
    // SAFETY: `dst` points to `need` writable bytes reserved in `out`, `plaintext`
    // and `aad` never alias `out`, and `set_len` commits only the `out_tag_len`
    // bytes initialized by `EVP_AEAD_CTX_seal_scatter`.
    let ok = unsafe {
        boring_sys::EVP_AEAD_CTX_seal_scatter(
            ctx.as_ptr(),
            std::ptr::null_mut(),
            dst,
            &mut out_tag_len,
            need,
            nonce.as_ptr(),
            nonce.len(),
            std::ptr::null(),
            0,
            plaintext.as_ptr(),
            plaintext.len(),
            aad.as_ptr(),
            aad.len(),
        )
    };
    if ok != 1 || out_tag_len != need {
        return Err(aes_gcm::aead::Error);
    }
    unsafe { out.set_len(old_len + out_tag_len) };
    Ok(())
}

impl fmt::Debug for AeadCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AeadCipher::Aes128Gcm(_) => f.write_str("Aes128Gcm"),
            AeadCipher::Aes192Gcm(_) => f.write_str("Aes192Gcm"),
            AeadCipher::Aes256Gcm(_) => f.write_str("Aes256Gcm"),
            AeadCipher::ChaCha20Poly1305(_) => f.write_str("ChaCha20Poly1305"),
            AeadCipher::XChaCha20Poly1305(_) => f.write_str("XChaCha20Poly1305"),
        }
    }
}

/// Shadowsocks proxy handler.
#[derive(Debug, Default, Clone, Copy)]
pub struct ShadowsocksHandler;

/// Wrap `server` in a legacy Shadowsocks AEAD stream and write the salt plus
/// an optional sealed `initial_payload` (e.g. SS target address or Trojan header).
pub(super) async fn start_legacy_aead_stream<T: stream::SsTransport>(
    method: &str,
    password: &str,
    mut server: T,
    initial_payload: &[u8],
) -> anyhow::Result<stream::SsStream<T>> {
    let conf = CipherConf::for_method(method)?;
    let master_key = ShadowsocksHandler::master_key(password, conf.key_len);
    let mut send_salt = vec![0u8; conf.salt_len];
    rand::rng().fill_bytes(&mut send_salt);
    let mut send_subkey = vec![0u8; conf.key_len];
    hkdf_sha1_derive(&master_key, &send_salt, &mut send_subkey);
    let send_cipher = AeadCipher::new(method, &send_subkey)?;
    let mut prologue = Vec::with_capacity(
        conf.salt_len
            + if initial_payload.is_empty() {
                0
            } else {
                initial_payload.len() + 64
            },
    );
    prologue.extend_from_slice(&send_salt);

    let mut send_nonce = vec![0u8; conf.nonce_len];
    if !initial_payload.is_empty() {
        seal_chunks_append(
            &send_cipher,
            &mut send_nonce,
            initial_payload,
            &mut prologue,
        )?;
    }
    server.write_all(&prologue).await?;
    server.flush().await?;

    let prologue = stream::LegacyPrologue {
        conf,
        master_key,
        method: method.to_string(),
    };
    Ok(stream::SsStream::new_legacy(
        server,
        send_cipher,
        send_nonce,
        prologue,
    ))
}

impl ShadowsocksHandler {
    pub fn new() -> Self {
        Self
    }

    fn uses_transport_wrap(node: &Node) -> bool {
        let config = node.shadowsocks().unwrap();
        config.tls.enabled || !matches!(config.transport.transport.as_str(), "" | "tcp")
    }

    fn validate_dial_config(config: &ShadowsocksConfig) -> anyhow::Result<()> {
        let method = config.encryption.as_deref().unwrap_or("aes-128-gcm");
        let password = config.password.as_deref().unwrap_or("");
        if is_2022_method(method) {
            Ss2022Method::new(method, password)?;
        } else {
            CipherConf::for_method(method)?;
        }
        supported_plugin(config)?;
        Ok(())
    }

    /// Derive the master key from the password using OpenSSL's EVP_BytesToKey.
    pub(crate) fn master_key(password: &str, key_len: usize) -> Vec<u8> {
        use md5::{Digest, Md5};
        let mut key = Vec::with_capacity(key_len);
        let mut last = Vec::new();
        while key.len() < key_len {
            let mut h = Md5::new();
            h.update(&last);
            h.update(password.as_bytes());
            last = h.finalize().to_vec();
            key.extend_from_slice(&last);
        }
        key.truncate(key_len);
        key
    }

    /// Shared dial tail: run the cipher-family prologue on the connected
    /// server stream and return the inline codec stream (no relay task).
    async fn start_relay<T: stream::SsTransport>(
        &self,
        method: &str,
        password: &str,
        server: T,
        header: Vec<u8>,
        target: SocketAddr,
        target_domain: Option<&str>,
    ) -> anyhow::Result<ProxyStream> {
        let prologue = async {
            let stream: Box<dyn AsyncReadWrite> = if is_2022_method(method) {
                let method_2022 = Ss2022Method::new(method, password)?;
                Box::new(aead2022::dial_stream(server, method_2022, header).await?)
            } else {
                Box::new(start_legacy_aead_stream(method, password, server, &header).await?)
            };
            anyhow::Ok(stream)
        };
        let stream =
            crate::runtime::flow_observation::request_write(std::pin::pin!(prologue)).await?;
        Ok(ProxyStream {
            stream,
            target_addr: target,
            target_domain: target_domain.map(|s| s.to_string()),
        })
    }

    async fn dial_physical(
        node: &Node,
        runtime: Option<&Arc<crate::runtime::NodeRuntime>>,
        target: SocketAddr,
        target_domain: Option<&str>,
        tcp: Option<TcpStream>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<ProxyStream> {
        let config = node.shadowsocks().unwrap();
        Self::validate_dial_config(config)?;
        let handler = ShadowsocksHandler::new();
        if let Ok(ShadowsocksPlugin::V2Ray(v2ray)) = config.resolve_plugin()
            && v2ray.mode == honk_config::node::V2RayPluginMode::Quic
        {
            anyhow::ensure!(
                tcp.is_none(),
                "Shadowsocks v2ray-plugin mode=quic cannot reuse a supplied TCP stream"
            );
            let method = config.encryption.as_deref().unwrap_or("aes-128-gcm");
            let password = config.password.as_deref().unwrap_or("");
            let header = addr::encode_address(target, target_domain)?;
            let wrapped = v2ray_plugin::dial_quic_stream(node, &v2ray, connect_timeout).await?;
            return handler
                .start_relay(method, password, wrapped, header, target, target_domain)
                .await;
        }
        if Self::uses_transport_wrap(node) {
            let (carrier, preparation) =
                super::transport::prepare_transport(node, runtime, tcp, connect_timeout).await?;
            preparation.commit()?;
            return handler
                .start_node_relay(node, carrier, target, target_domain, connect_timeout)
                .await;
        }
        let server = match tcp {
            Some(server) => server,
            None => {
                let addr = format!("{}:{}", node.host(), node.port);
                debug!("Shadowsocks: connecting to {} for target {}", addr, target);
                crate::dialer::OutboundDialer::from_node(node, connect_timeout)
                    .connect_proxy_tcp(&addr)
                    .await?
            }
        };
        crate::runtime::flow_observation::milestone(
            crate::runtime::flow_observation::Milestone::TransportReady,
        );
        handler
            .start_node_relay(node, server, target, target_domain, connect_timeout)
            .await
    }

    async fn dial_mux_carrier(
        runtime: Arc<crate::runtime::NodeRuntime>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
        let (mux_addr, mux_domain) = super::mux::physical_target();
        let stream = Self::dial_physical(
            &runtime.node,
            Some(&runtime),
            mux_addr,
            Some(mux_domain),
            None,
            connect_timeout,
        )
        .await?;
        Ok(stream.stream)
    }

    async fn dial_uot_transport(
        node: &Node,
        runtime: Option<&Arc<crate::runtime::NodeRuntime>>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<Arc<super::uot::StreamUotTransport>> {
        if !crate::descriptor::network_allows_udp(node) {
            anyhow::bail!("Shadowsocks UDP disabled by node network setting");
        }
        let uot_addr = SocketAddr::from(([0; 4], 0));
        let request = super::uot::request(false, target, target_domain)?;
        let stream = Self::dial_physical(
            node,
            runtime,
            uot_addr,
            Some(super::uot::MAGIC_ADDRESS),
            None,
            connect_timeout,
        )
        .await?;
        Ok(Arc::new(super::uot::StreamUotTransport::new(
            stream.stream,
            target,
            target_domain.map(Box::from),
            request,
            super::chain::native_udp_writer_handoff(node),
            None,
        )))
    }

    async fn dial_runtime_inner(
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<ProxyStream> {
        if let Some(mux) = &runtime.mux {
            return mux
                .dial_tcp(
                    &runtime,
                    target,
                    target_domain,
                    connect_timeout,
                    Self::dial_mux_carrier,
                )
                .await;
        }
        Self::dial_physical(
            &runtime.node,
            Some(&runtime),
            target,
            target_domain,
            None,
            connect_timeout,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn prepare_udp_runtime<T: ?Sized + Send + Sync + 'static>(
        runtime: &Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
        speculative: bool,
        project_mux: fn(Arc<super::mux::MuxUdpTransport>) -> Arc<T>,
        project_uot: fn(Arc<super::uot::StreamUotTransport>) -> Arc<T>,
        project_native: fn(Arc<SsUdpTransport>) -> Arc<T>,
    ) -> anyhow::Result<PreparedUdpTransport<T>> {
        if !crate::descriptor::network_allows_udp(&runtime.node) {
            anyhow::bail!("Shadowsocks UDP disabled by node network setting");
        }
        if let Some(mux) = &runtime.mux {
            return mux
                .prepare_udp(
                    runtime,
                    target,
                    target_domain,
                    connect_timeout,
                    speculative,
                    project_mux,
                    Self::dial_mux_carrier,
                )
                .await;
        }
        if runtime.node.shadowsocks().unwrap().udp_over_tcp {
            let transport = Self::dial_uot_transport(
                &runtime.node,
                Some(runtime),
                target,
                target_domain,
                connect_timeout,
            )
            .await?;
            return Ok(PreparedUdpTransport::ready(project_uot(transport)));
        }
        let transport =
            Self::udp_transport(&runtime.node, target, target_domain, connect_timeout).await?;
        Ok(PreparedUdpTransport::ready(project_native(Arc::new(
            transport,
        ))))
    }

    async fn start_node_relay<S: stream::SsTransport + AsyncReadWrite>(
        &self,
        node: &Node,
        server: S,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<ProxyStream> {
        let config = node.shadowsocks().unwrap();
        let method = config.encryption.as_deref().unwrap_or("aes-128-gcm");
        let password = config.password.as_deref().unwrap_or("");
        let plugin = supported_plugin(config)?;
        let header = addr::encode_address(target, target_domain)?;
        match plugin {
            ShadowsocksPlugin::None => {
                self.start_relay(method, password, server, header, target, target_domain)
                    .await
            }
            ShadowsocksPlugin::SimpleObfs(obfs) => {
                let host = obfs.host.unwrap_or_else(|| node.host().to_string());
                let wrapped: Box<dyn AsyncReadWrite> = match obfs.mode {
                    SimpleObfsMode::Http => Box::new(HttpObfs::new(server, host, node.port)?),
                    SimpleObfsMode::Tls => Box::new(TlsObfs::new(server, host)?),
                };
                self.start_relay(method, password, wrapped, header, target, target_domain)
                    .await
            }
            ShadowsocksPlugin::ShadowTls(shadow_tls) => {
                let host = shadow_tls
                    .host
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| node.host());
                let wrapped = super::shadow_tls::wrap_shadow_tls_plugin(
                    &node.name,
                    Box::new(server),
                    host,
                    &shadow_tls.password,
                    connect_timeout,
                )
                .await?;
                self.start_relay(method, password, wrapped, header, target, target_domain)
                    .await
            }
            ShadowsocksPlugin::V2Ray(v2ray) => {
                let wrapped = v2ray_plugin::wrap_websocket_stream(
                    node,
                    Box::new(server),
                    &v2ray,
                    connect_timeout,
                )
                .await?;
                self.start_relay(method, password, wrapped, header, target, target_domain)
                    .await
            }
            ShadowsocksPlugin::Unsupported => unreachable!("validated by supported_plugin"),
        }
    }
}

fn supported_plugin(config: &ShadowsocksConfig) -> anyhow::Result<ShadowsocksPlugin> {
    match config.resolve_plugin() {
        Ok(ShadowsocksPlugin::Unsupported) => anyhow::bail!(
            "Shadowsocks plugin '{}' is unsupported",
            config.plugin.as_deref().unwrap_or("")
        ),
        Ok(plugin) => Ok(plugin),
        Err(reason) => anyhow::bail!("{reason}"),
    }
}

#[async_trait]
impl TcpOutbound for ShadowsocksHandler {
    async fn dial(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<ProxyStream> {
        let config = node.shadowsocks().unwrap();
        if config.multiplex.enabled {
            let domain = target_domain.map(str::to_owned);
            return super::mux::dial_cold_tcp(
                node,
                target,
                target_domain,
                connect_timeout,
                move |rt, target, _, timeout| {
                    let domain = domain.clone();
                    Box::pin(async move {
                        Self::dial_runtime_inner(rt, target, domain.as_deref(), timeout).await
                    })
                },
            )
            .await;
        }
        Self::dial_physical(node, None, target, target_domain, None, connect_timeout).await
    }

    async fn dial_with_tcp(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        server: TcpStream,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<ProxyStream> {
        anyhow::ensure!(
            !node.shadowsocks().unwrap().multiplex.enabled,
            "Shadowsocks multiplex cannot reuse supplied raw TCP"
        );
        Self::dial_physical(
            node,
            None,
            target,
            target_domain,
            Some(server),
            connect_timeout,
        )
        .await
    }

    async fn dial_runtime(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<ProxyStream> {
        Self::dial_runtime_inner(runtime, target, target_domain, connect_timeout).await
    }

    async fn dial_over(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        carrier: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        target_domain: Option<&str>,
        options: TunnelDialOptions,
    ) -> anyhow::Result<ProxyStream> {
        let node = &runtime.node;
        Self::validate_dial_config(node.shadowsocks().unwrap())?;
        let carrier = if Self::uses_transport_wrap(node) {
            super::transport::wrap_tunnel(node, carrier, options).await?
        } else {
            carrier
        };
        self.start_node_relay(
            node,
            carrier,
            target,
            target_domain,
            options.connect_timeout,
        )
        .await
    }
}

#[async_trait]
impl SharedSourceOutbound for ShadowsocksHandler {
    async fn prepare_shared_source(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
        speculative: bool,
    ) -> anyhow::Result<PreparedUdpTransport<dyn MultiTargetTransport>> {
        Self::prepare_udp_runtime(
            &runtime,
            target,
            target_domain,
            connect_timeout,
            speculative,
            |t| t as Arc<dyn MultiTargetTransport>,
            |t| t as Arc<dyn MultiTargetTransport>,
            |t| t as Arc<dyn MultiTargetTransport>,
        )
        .await
    }
}

#[async_trait]
impl PacketOutbound for ShadowsocksHandler {
    async fn dial_udp_transport(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        if node.shadowsocks().unwrap().multiplex.enabled {
            let domain = target_domain.map(str::to_owned);
            return super::mux::dial_cold_udp(
                node,
                target,
                target_domain,
                connect_timeout,
                move |rt, target, _, timeout| {
                    let domain = domain.clone();
                    Box::pin(async move {
                        Self::prepare_udp_runtime(
                            &rt,
                            target,
                            domain.as_deref(),
                            timeout,
                            false,
                            |t| t as Arc<dyn PacketTransport>,
                            |t| t as Arc<dyn PacketTransport>,
                            |t| t as Arc<dyn PacketTransport>,
                        )
                        .await?
                        .commit()
                        .await
                    })
                },
            )
            .await;
        }
        if node.shadowsocks().unwrap().udp_over_tcp {
            return Ok(Self::dial_uot_transport(
                node,
                None,
                target,
                target_domain,
                connect_timeout,
            )
            .await?);
        }
        Ok(Arc::new(
            Self::udp_transport(node, target, target_domain, connect_timeout).await?,
        ))
    }

    async fn dial_udp_transport_runtime(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        self.dial_udp_transport_speculative_runtime(runtime, target, target_domain, connect_timeout)
            .await?
            .commit()
            .await
    }

    async fn dial_udp_transport_speculative_runtime(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<PreparedUdpTransport> {
        Self::prepare_udp_runtime(
            &runtime,
            target,
            target_domain,
            connect_timeout,
            true,
            |t| t as Arc<dyn PacketTransport>,
            |t| t as Arc<dyn PacketTransport>,
            |t| t as Arc<dyn PacketTransport>,
        )
        .await
    }
}

#[async_trait]
impl WarmableOutbound for ShadowsocksHandler {
    async fn warm(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        connect_timeout: std::time::Duration,
        _requirement: WarmRequirement,
    ) -> anyhow::Result<()> {
        let Some(mux) = &runtime.mux else {
            return Ok(());
        };
        mux.warm(&runtime, connect_timeout, Self::dial_mux_carrier)
            .await
    }
}

#[async_trait]
impl ProbeableOutbound for ShadowsocksHandler {}

impl ShadowsocksHandler {
    async fn udp_transport(
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<SsUdpTransport> {
        if !crate::descriptor::network_allows_udp(node) {
            anyhow::bail!("Shadowsocks UDP disabled by node network setting");
        }
        let config = node.shadowsocks().unwrap();
        let method = config.encryption.as_deref().unwrap_or("aes-128-gcm");
        let password = config.password.as_deref().unwrap_or("");
        let socks = addr::encode_address(target, target_domain)?;

        let crypto = if is_2022_method(method) {
            SsUdpCrypto::V2022(tokio::sync::Mutex::new(Box::new(Ss2022UdpSession::new(
                Ss2022Method::new(method, password)?,
            )?)))
        } else {
            SsUdpCrypto::Legacy(LegacyUdpCrypto::new(method, password)?)
        };

        // Resolve the server address up front: the session socket is
        // connected, which also pins the reply peer.
        let lookup = format!("{}:{}", node.host(), node.port);
        let server_addr = tokio::time::timeout(connect_timeout, async {
            let resolution = crate::bootstrap::resolve(node.host());
            let (resolution, selection) =
                crate::runtime::flow_observation::observe_resolution(resolution).await;
            let ip = resolution?.into_iter().next().ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotFound, "no address for host")
            })?;
            if let Some(selection) = selection {
                selection.selected_ip(ip);
            }
            Ok::<_, std::io::Error>(SocketAddr::new(ip, node.port))
        })
        .await
        .map_err(|_| anyhow::anyhow!("Shadowsocks UDP: resolve {} timed out", lookup))??;

        // Server-facing socket (bypass-marked so eBPF does not re-route it).
        let bind_addr: SocketAddr = if server_addr.is_ipv4() {
            "0.0.0.0:0".parse().expect("hardcoded IPv4 bind address")
        } else {
            "[::]:0".parse().expect("hardcoded IPv6 bind address")
        };
        use crate::dialer::Dialer as _;
        let outbound =
            crate::dialer::OutboundDialer::from_node(node, connect_timeout).bind_udp(bind_addr)?;
        outbound.connect(server_addr).await?;
        crate::runtime::flow_observation::milestone(
            crate::runtime::flow_observation::Milestone::TransportReady,
        );
        debug!(
            "Shadowsocks UDP: session to {} for target {}",
            server_addr, target
        );
        Ok(SsUdpTransport {
            socket: outbound,
            crypto,
            send_buf: tokio::sync::Mutex::new(Vec::new()),
            recv_buf: tokio::sync::Mutex::new(None),
            socks,
            target,
            target_domain: target_domain.map(Box::from),
            server_addr,
        })
    }
}

/// Framed Shadowsocks UDP transport: datagrams are sealed/opened in place
/// and go straight over the connected server-facing socket. One transport
/// carries every destination of a client source: the crypto state (legacy
/// salts, SS2022 session id, packet counter and server replay windows) is
/// shared, and the outer socket stays pinned to the server while the
/// authenticated inner address names the real remote peer.
struct SsUdpTransport {
    socket: tokio::net::UdpSocket,
    crypto: SsUdpCrypto,
    send_buf: tokio::sync::Mutex<Vec<u8>>,
    recv_buf: tokio::sync::Mutex<Option<Vec<u8>>>,
    /// Pre-encoded address of the default `target`.
    socks: Vec<u8>,
    target: SocketAddr,
    target_domain: Option<Box<str>>,
    server_addr: SocketAddr,
}

impl fmt::Debug for SsUdpTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SsUdpTransport")
            .field("target", &self.target)
            .finish()
    }
}

/// Longest SOCKS address: ATYP, length, 255-byte domain, port.
const MAX_SOCKS_ADDR_LEN: usize = 1 + 1 + u8::MAX as usize + 2;

/// Encode `target` (or its dialed `domain`) into `out`, returning the length.
fn encode_socks_addr(
    target: SocketAddr,
    domain: Option<&str>,
    out: &mut [u8; MAX_SOCKS_ADDR_LEN],
) -> std::io::Result<usize> {
    let port = target.port().to_be_bytes();
    let len = match (domain, target) {
        (Some(domain), _) => {
            if domain.is_empty() || domain.len() > u8::MAX as usize {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "proxy target domain must contain 1..=255 bytes",
                ));
            }
            out[0] = addr::ATYP_DOMAIN;
            out[1] = domain.len() as u8;
            out[2..2 + domain.len()].copy_from_slice(domain.as_bytes());
            out[2 + domain.len()..4 + domain.len()].copy_from_slice(&port);
            4 + domain.len()
        }
        (None, SocketAddr::V4(v4)) => {
            out[0] = addr::ATYP_IPV4;
            out[1..5].copy_from_slice(&v4.ip().octets());
            out[5..7].copy_from_slice(&port);
            7
        }
        (None, SocketAddr::V6(v6)) => {
            out[0] = addr::ATYP_IPV6;
            out[1..17].copy_from_slice(&v6.ip().octets());
            out[17..19].copy_from_slice(&port);
            19
        }
    };
    Ok(len)
}

impl SsUdpTransport {
    /// The one send path of both trait entry points: seal into the reusable
    /// buffer (zero per-packet heap allocation for Legacy AEAD) and send.
    async fn send_sealed(
        &self,
        socks: &[u8],
        target_port: u16,
        data: &[u8],
        admitted: Option<&AtomicBool>,
    ) -> std::io::Result<()> {
        let mut buf = self.send_buf.lock().await;
        buf.clear();
        self.crypto
            .seal_into(socks, target_port, data, &mut buf)
            .await
            .map_err(std::io::Error::other)?;
        let sent = self
            .socket
            .send(&buf)
            .await
            .map_err(crate::proxy::send_size_refusal)?;
        if sent != buf.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "partial Shadowsocks UDP datagram send",
            ));
        }
        if let Some(admitted) = admitted {
            admitted.store(true, Ordering::Release);
        }
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn send_sealed_batch(
        &self,
        socks: &[u8],
        target_port: u16,
        datagrams: &[&[u8]],
    ) -> std::io::Result<usize> {
        use std::os::fd::AsRawFd as _;

        const MAX_BATCH: usize = 16;
        let count = datagrams.len().min(MAX_BATCH);
        if count == 0 {
            return Ok(0);
        }
        let mut buf = self.send_buf.lock().await;
        buf.clear();
        let mut spans = [(0usize, 0usize); MAX_BATCH];
        for (i, data) in datagrams[..count].iter().enumerate() {
            let start = buf.len();
            self.crypto
                .seal_into(socks, target_port, data, &mut buf)
                .await
                .map_err(std::io::Error::other)?;
            spans[i] = (start, buf.len() - start);
        }

        let mut sent_total = 0usize;
        while sent_total < count {
            self.socket.writable().await?;
            let remaining = count - sent_total;
            match self.socket.try_io(tokio::io::Interest::WRITABLE, || {
                let mut iovs: [libc::iovec; MAX_BATCH] = unsafe { std::mem::zeroed() };
                let mut msgs: [libc::mmsghdr; MAX_BATCH] = unsafe { std::mem::zeroed() };
                let base = buf.as_ptr();
                for i in 0..remaining {
                    let (off, len) = spans[sent_total + i];
                    iovs[i].iov_base = unsafe { base.add(off) as *mut libc::c_void };
                    iovs[i].iov_len = len;
                    msgs[i].msg_hdr.msg_iov = &mut iovs[i];
                    msgs[i].msg_hdr.msg_iovlen = 1 as _;
                }
                let n = unsafe {
                    libc::sendmmsg(
                        self.socket.as_raw_fd(),
                        msgs.as_mut_ptr(),
                        remaining as _,
                        libc::MSG_DONTWAIT as _,
                    )
                };
                if n < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(0) => {
                    return if sent_total > 0 {
                        Ok(sent_total)
                    } else {
                        Err(std::io::Error::new(
                            std::io::ErrorKind::WriteZero,
                            "Shadowsocks UDP sendmmsg returned 0",
                        ))
                    };
                }
                Ok(n) => sent_total += n,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(err) => {
                    return if sent_total > 0 {
                        Ok(sent_total)
                    } else {
                        Err(crate::proxy::send_size_refusal(err))
                    };
                }
            }
        }
        Ok(sent_total)
    }

    async fn send(
        &self,
        target: SocketAddr,
        domain: Option<&str>,
        data: &[u8],
        admitted: Option<&AtomicBool>,
    ) -> std::io::Result<()> {
        let domain = addr::dialed_name(self.target_domain.as_deref(), domain);
        if target == self.target && domain == self.target_domain.as_deref() {
            return self
                .send_sealed(&self.socks, target.port(), data, admitted)
                .await;
        }
        let mut socks = [0u8; MAX_SOCKS_ADDR_LEN];
        let len = encode_socks_addr(target, domain, &mut socks)?;
        self.send_sealed(&socks[..len], target.port(), data, admitted)
            .await
    }

    /// The reply source a decoded inner address stands for, or `None` for a
    /// domain other than the dialed one (never resolved: it names no IP).
    fn reply_peer(&self, peer: &addr::SocksAddr) -> Option<SocketAddr> {
        match peer {
            addr::SocksAddr::V4(peer) => Some(SocketAddr::V4(*peer)),
            addr::SocksAddr::V6(peer) => Some(match peer.ip().to_ipv4_mapped() {
                Some(ip) => SocketAddr::new(ip.into(), peer.port()),
                None => SocketAddr::V6(*peer),
            }),
            addr::SocksAddr::Domain(domain, port) => {
                addr::dialed_domain_peer(self.target_domain.as_deref(), self.target, domain, *port)
            }
        }
    }
}

#[async_trait]
impl PacketTransport for SsUdpTransport {
    fn relay_addr(&self) -> SocketAddr {
        self.target
    }
    fn allows_full_cone_replies(&self) -> bool {
        true
    }
    fn send_timeout_is_congestion(&self) -> bool {
        true
    }

    async fn send_packet(&self, data: &[u8]) -> std::io::Result<()> {
        self.send_sealed(&self.socks, self.target.port(), data, None)
            .await
    }

    async fn recv_packet(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        let mut recv_buf = self.recv_buf.lock().await;
        // Core already supplies a full datagram buffer; only smaller callers
        // need reusable ciphertext scratch separate from their plaintext output.
        let mut scratch = if buf.len() >= UDP_PACKET_BUFFER_SIZE {
            None
        } else {
            Some(recv_buf.get_or_insert_with(|| vec![0u8; UDP_PACKET_BUFFER_SIZE]))
        };
        // A datagram that fails to open (short, wrong key, replayed, bad
        // address) or names an unprojectable source is that datagram's
        // problem: the session and the endpoint stay valid, so drop it and
        // keep receiving. Only the socket ends the transport.
        loop {
            let wire = match scratch.as_deref_mut() {
                Some(scratch) => scratch.as_mut_slice(),
                None => &mut *buf,
            };
            let n = self.socket.recv(wire).await?;
            let opened = self.crypto.open(&wire[..n]).await;
            let datagram = match opened {
                Ok(datagram) => datagram,
                Err(error) => {
                    debug!(
                        "Shadowsocks UDP: dropping {} byte datagram for {}: {}",
                        n, self.target, error
                    );
                    continue;
                }
            };
            let Some(peer) = self.reply_peer(&datagram.peer) else {
                debug!(
                    "Shadowsocks UDP: dropping datagram from unmapped source {:?} for {}",
                    datagram.peer, self.target
                );
                continue;
            };
            let payload = datagram.payload();
            if payload.len() > buf.len() {
                debug!(
                    "Shadowsocks UDP: dropping {} byte payload for {} that exceeds the {} byte buffer",
                    payload.len(),
                    self.target,
                    buf.len()
                );
                continue;
            }
            buf[..payload.len()].copy_from_slice(payload);
            return Ok((payload.len(), peer));
        }
    }
}

#[async_trait]
impl MultiTargetTransport for SsUdpTransport {
    async fn send_to(
        &self,
        target: SocketAddr,
        domain: Option<&str>,
        data: &[u8],
        _confirmed: bool,
        admitted: Option<&AtomicBool>,
    ) -> std::io::Result<()> {
        self.send(target, domain, data, admitted).await
    }

    async fn send_to_checked(
        &self,
        target: SocketAddr,
        domain: Option<&str>,
        data: &[u8],
        admitted: Option<&AtomicBool>,
        current: &(dyn Fn() -> bool + Send + Sync),
    ) -> std::io::Result<()> {
        let local_admitted = AtomicBool::new(false);
        let admitted = admitted.unwrap_or(&local_admitted);
        send_with_admission_check(
            self.send(target, domain, data, Some(admitted)),
            admitted,
            current,
        )
        .await
    }

    fn supports_send_batch(&self) -> bool {
        cfg!(any(target_os = "linux", target_os = "android"))
    }

    async fn send_to_batch(
        &self,
        target: SocketAddr,
        domain: Option<&str>,
        datagrams: &[&[u8]],
    ) -> std::io::Result<usize> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let domain = addr::dialed_name(self.target_domain.as_deref(), domain);
            if target == self.target && domain == self.target_domain.as_deref() {
                return self
                    .send_sealed_batch(&self.socks, target.port(), datagrams)
                    .await;
            }
            let mut socks = [0u8; MAX_SOCKS_ADDR_LEN];
            let len = encode_socks_addr(target, domain, &mut socks)?;
            self.send_sealed_batch(&socks[..len], target.port(), datagrams)
                .await
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            for (idx, data) in datagrams.iter().enumerate() {
                if let Err(err) = self.send_to(target, domain, data, false, None).await {
                    return if idx > 0 { Ok(idx) } else { Err(err) };
                }
            }
            Ok(datagrams.len())
        }
    }

    fn carrier_addr(&self) -> Option<SocketAddr> {
        Some(self.server_addr)
    }
}

/// Maximum plaintext payload accepted in one bulk stream batch (16 × 0x3FFF).
/// Aligned to `CHUNK_MAX_LEN` so saturated reads never emit a tiny tail chunk.
pub(crate) const RELAY_BATCH: usize = 16 * CHUNK_MAX_LEN;

/// Seal `payload` as Shadowsocks chunks into `out` (cleared first). One
/// allocation-free pass in steady state.
#[cfg(test)]
pub(crate) fn seal_chunks_into(
    cipher: &AeadCipher,
    nonce: &mut [u8],
    payload: &[u8],
    out: &mut Vec<u8>,
) -> anyhow::Result<()> {
    out.clear();
    seal_chunks_append(cipher, nonce, payload, out)
}

/// Seal `payload` as Shadowsocks chunks, appending onto `out`.
pub(crate) fn seal_chunks_append(
    cipher: &AeadCipher,
    nonce: &mut [u8],
    payload: &[u8],
    out: &mut Vec<u8>,
) -> anyhow::Result<()> {
    let chunks = payload.len().div_ceil(CHUNK_MAX_LEN);
    out.reserve(payload.len() + chunks * (2 + 2 * cipher.tag_len()));
    let mut offset = 0;
    while offset < payload.len() {
        let end = (offset + CHUNK_MAX_LEN).min(payload.len());
        let chunk = &payload[offset..end];
        let len = (chunk.len() as u16).to_be_bytes();
        cipher
            .seal_into(nonce, &len, out)
            .map_err(|e| anyhow::anyhow!("encrypt length failed: {:?}", e))?;
        increment_nonce(nonce);
        cipher
            .seal_into(nonce, chunk, out)
            .map_err(|e| anyhow::anyhow!("encrypt payload failed: {:?}", e))?;
        increment_nonce(nonce);
        offset = end;
    }
    Ok(())
}

/// Batched chunk-decrypting reader: reads whatever is available into
/// `buf`, decrypts complete chunks in place, and compacts plaintext at the
/// front; returns `(plaintext_len, carry)` — the first `plaintext_len`
/// bytes of `buf` are ready for the client, and `carry` bytes after them
/// hold an incomplete chunk to prepend to the next batch.
///
/// `pending_len` carries the already-decrypted length of an incomplete
/// chunk across feeds: the length field is only ever decrypted once (the
/// nonce must advance exactly once per chunk part).
pub(crate) fn decrypt_chunks_in_place(
    cipher: &AeadCipher,
    nonce: &mut [u8],
    pending_len: &mut Option<u16>,
    buf: &mut [u8],
    total: usize,
    tag_len: usize,
) -> anyhow::Result<(usize, usize)> {
    let len_field = 2 + tag_len;
    let mut pos = 0;
    let mut out_len = 0;
    loop {
        let len = match *pending_len {
            Some(len) => len as usize,
            None => {
                if pos + len_field > total {
                    break; // no complete length field yet
                }
                cipher
                    .open_in_place(nonce, &mut buf[pos..pos + len_field])
                    .map_err(|e| anyhow::anyhow!("decrypt length failed: {:?}", e))?;
                increment_nonce(nonce);
                let len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
                *pending_len = Some(len as u16);
                len
            }
        };
        let chunk_end = pos + len_field + len + tag_len;
        if chunk_end > total {
            break; // incomplete chunk: wait for more data (len kept pending)
        }
        cipher
            .open_in_place(nonce, &mut buf[pos + len_field..chunk_end])
            .map_err(|e| anyhow::anyhow!("decrypt payload failed: {:?}", e))?;
        increment_nonce(nonce);
        *pending_len = None;
        // Compact plaintext to the front (out_len < pos always holds, since
        // plaintext is shorter than ciphertext).
        buf.copy_within(pos + len_field..pos + len_field + len, out_len);
        out_len += len;
        pos = chunk_end;
    }
    // Move the unparsed remainder behind the plaintext.
    let carry = total - pos;
    if carry > 0 && pos != out_len {
        buf.copy_within(pos..total, out_len);
    }
    Ok((out_len, carry))
}

/// Derive a per-session subkey with HKDF-SHA1.
pub(crate) fn hkdf_sha1_derive(master_key: &[u8], salt: &[u8], okm: &mut [u8]) {
    let hk = Hkdf::<Sha1>::new(Some(salt), master_key);
    hk.expand(SS_SUBKEY_INFO, okm)
        .expect("valid HKDF output length");
}

/// Increment a nonce treating it as a little-endian counter.
pub(crate) fn increment_nonce(nonce: &mut [u8]) {
    for byte in nonce.iter_mut() {
        if *byte == 0xFF {
            *byte = 0;
        } else {
            *byte += 1;
            break;
        }
    }
}

/// Legacy AEAD UDP encapsulation: `salt | AEAD(subkey)(addr | payload)`
/// with a fresh random salt and an all-zero nonce per datagram.
pub(crate) struct LegacyUdpCrypto {
    method: String,
    master_key: Vec<u8>,
    conf: CipherConf,
}

impl LegacyUdpCrypto {
    pub(crate) fn new(method: &str, password: &str) -> anyhow::Result<Self> {
        let conf = CipherConf::for_method(method)?;
        Ok(Self {
            method: method.to_owned(),
            master_key: ShadowsocksHandler::master_key(password, conf.key_len),
            conf,
        })
    }

    pub(crate) fn seal_into(
        &self,
        socks: &[u8],
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> anyhow::Result<()> {
        let salt_len = self.conf.salt_len;
        let tag_len = self.conf.tag_len;
        let body_len = socks.len() + payload.len();
        let start = out.len();
        out.reserve(salt_len + body_len + tag_len);

        let mut salt = [0u8; 32];
        let salt = &mut salt[..salt_len];
        rand::rng().fill_bytes(salt);

        let mut subkey = [0u8; 32];
        let subkey = &mut subkey[..self.conf.key_len];
        hkdf_sha1_derive(&self.master_key, salt, subkey);

        let cipher = AeadCipher::new(&self.method, subkey)?;
        out.extend_from_slice(salt);
        out.extend_from_slice(socks);
        out.extend_from_slice(payload);
        out.resize(start + salt_len + body_len + tag_len, 0);

        let (body, tag) = out[start + salt_len..].split_at_mut(body_len);
        const ZERO_NONCE: [u8; 24] = [0u8; 24];
        cipher
            .seal_in_place(&ZERO_NONCE[..self.conf.nonce_len], body, tag)
            .map_err(|e| anyhow::anyhow!("seal UDP packet failed: {:?}", e))?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn seal(&self, socks: &[u8], payload: &[u8]) -> anyhow::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(
            self.conf.salt_len + socks.len() + payload.len() + self.conf.tag_len,
        );
        self.seal_into(socks, payload, &mut out)?;
        Ok(out)
    }

    pub(crate) fn open(&self, packet: &[u8]) -> anyhow::Result<UdpDatagram> {
        if packet.len() < self.conf.salt_len + self.conf.tag_len {
            anyhow::bail!("UDP packet too short");
        }
        let (salt, ciphertext) = packet.split_at(self.conf.salt_len);
        let mut subkey = [0u8; 32];
        let subkey = &mut subkey[..self.conf.key_len];
        hkdf_sha1_derive(&self.master_key, salt, subkey);

        let cipher = AeadCipher::new(&self.method, subkey)?;
        let mut body = ciphertext.to_vec();
        let ct_len = cipher
            .open_in_place(&[0u8; 24][..self.conf.nonce_len], &mut body)
            .map_err(|e| anyhow::anyhow!("open UDP packet failed: {:?}", e))?;
        body.truncate(ct_len);
        UdpDatagram::new(body, 0)
    }
}

/// One authenticated datagram: the remote peer the server names and the
/// payload behind that address.
pub(crate) struct UdpDatagram {
    pub(crate) peer: addr::SocksAddr,
    body: Vec<u8>,
    payload_at: usize,
}

impl UdpDatagram {
    /// Decode the address at `body[address_at..]`. Callers that commit state
    /// on success must build this first, so a bad address changes nothing.
    pub(crate) fn new(body: Vec<u8>, address_at: usize) -> anyhow::Result<Self> {
        let mut rest = &body[address_at..];
        let peer = addr::SocksAddr::decode_with(&mut rest, addr::ATYP_SOCKS5)?;
        let payload_at = body.len() - rest.len();
        Ok(Self {
            peer,
            body,
            payload_at,
        })
    }

    pub(crate) fn payload(&self) -> &[u8] {
        &self.body[self.payload_at..]
    }
}

/// UDP encapsulation for the two Shadowsocks cipher families.
pub(crate) enum SsUdpCrypto {
    Legacy(LegacyUdpCrypto),
    V2022(tokio::sync::Mutex<Box<Ss2022UdpSession>>),
}

impl SsUdpCrypto {
    async fn seal_into(
        &self,
        socks: &[u8],
        target_port: u16,
        payload: &[u8],
        out: &mut Vec<u8>,
    ) -> anyhow::Result<()> {
        match self {
            SsUdpCrypto::Legacy(c) => c.seal_into(socks, payload, out),
            SsUdpCrypto::V2022(s) => {
                let packet = s.lock().await.seal_packet(socks, target_port, payload)?;
                out.extend_from_slice(&packet);
                Ok(())
            }
        }
    }

    async fn open(&self, packet: &[u8]) -> anyhow::Result<UdpDatagram> {
        match self {
            SsUdpCrypto::Legacy(c) => c.open(packet),
            SsUdpCrypto::V2022(s) => s.lock().await.open_packet(packet),
        }
    }
}

#[cfg(test)]
mod tests;
