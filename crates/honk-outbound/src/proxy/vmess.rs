//! VMess AEAD outbound handler (alterId = 0).

mod relay;
mod udp;
mod uot;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use async_trait::async_trait;
use honk_config::node::Node;
use md5::{Digest, Md5};
use rand::Rng;
use rand::RngExt;
use sha2::Sha256;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

use super::addr::{self, SocksAddr};
use super::{
    AsyncReadWrite, ProbeableOutbound, ProxyStream, TcpOutbound, TunnelDialOptions,
    WarmRequirement, WarmableOutbound,
};

/// VMess protocol version byte.
const VMESS_VERSION: u8 = 0x01;
/// Request options: ChunkStream | ChunkMasking — what Xray's outbound sets
/// for chunk-framed VMess streams (`proxy/vmess/outbound/outbound.go`).
const REQUEST_OPTION: u8 = 0x01 | 0x04;
const REQUEST_OPTION_GLOBAL_PADDING: u8 = 0x08;
const REQUEST_OPTION_AUTHENTICATED_LENGTH: u8 = 0x10;
/// Raw unchunked stream (`zero` security).
const REQUEST_OPTION_NONE: u8 = 0x00;
const AUTH_LEN_KDF_SALT: &[u8] = b"auth_len";
const MAX_GLOBAL_PADDING: u16 = 64;
/// Security nibbles (`SecurityType_*`).
const SECURITY_AES128_GCM: u8 = 0x03;
const SECURITY_CHACHA20_POLY1305: u8 = 0x04;
const SECURITY_NONE: u8 = 0x05;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum VmessSecurity {
    Aes128Gcm,
    ChaCha20Poly1305,
    None,
    Zero,
}

impl VmessSecurity {
    fn resolve(encryption: Option<&str>) -> anyhow::Result<Self> {
        let value = encryption.map(str::trim).filter(|v| !v.is_empty());
        match value {
            None => Ok(Self::auto()),
            Some(v) if v.eq_ignore_ascii_case("auto") => Ok(Self::auto()),
            Some(v) if v.eq_ignore_ascii_case("aes-128-gcm") => Ok(Self::Aes128Gcm),
            Some(v)
                if v.eq_ignore_ascii_case("chacha20-poly1305")
                    || v.eq_ignore_ascii_case("chacha20-ietf-poly1305") =>
            {
                Ok(Self::ChaCha20Poly1305)
            }
            Some(v) if v.eq_ignore_ascii_case("none") => Ok(Self::None),
            Some(v) if v.eq_ignore_ascii_case("zero") => Ok(Self::Zero),
            Some(v) => anyhow::bail!("unsupported VMess cipher: {v}"),
        }
    }

    fn auto() -> Self {
        if crate::proxy::aes_gcm_hardware_available() {
            Self::Aes128Gcm
        } else {
            Self::ChaCha20Poly1305
        }
    }

    fn request_option(self, global_padding: bool, authenticated_length: bool) -> u8 {
        match self {
            Self::Zero => REQUEST_OPTION_NONE,
            Self::None => REQUEST_OPTION,
            Self::Aes128Gcm | Self::ChaCha20Poly1305 => {
                let mut opt = REQUEST_OPTION;
                if global_padding {
                    opt |= REQUEST_OPTION_GLOBAL_PADDING;
                }
                if authenticated_length {
                    opt |= REQUEST_OPTION_AUTHENTICATED_LENGTH;
                }
                opt
            }
        }
    }

    fn supports_aead_chunk_options(self) -> bool {
        matches!(self, Self::Aes128Gcm | Self::ChaCha20Poly1305)
    }

    fn wire_byte(self) -> u8 {
        match self {
            Self::Aes128Gcm => SECURITY_AES128_GCM,
            Self::ChaCha20Poly1305 => SECURITY_CHACHA20_POLY1305,
            Self::None | Self::Zero => SECURITY_NONE,
        }
    }
}

fn chacha20_key(key16: &[u8; 16]) -> [u8; 32] {
    let first: [u8; 16] = Md5::digest(key16).into();
    let second: [u8; 16] = Md5::digest(first).into();
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&first);
    out[16..].copy_from_slice(&second);
    out
}
/// Request commands (`CMD_TCP` / `CMD_UDP` / `CMD_MUX`).
const CMD_TCP: u8 = 0x01;
const CMD_UDP: u8 = 0x02;
const CMD_MUX: u8 = 0x03;
/// Suffix for cmd_key derivation (`vmess.Account.ID.CmdKey`).
const CMD_KEY_SUFFIX: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
/// Seed of the chained KDF (`aead/kdf.go` KDFSaltConstVMessAEADKDF).
const KDF_SALT_SEED: &[u8] = b"VMess AEAD KDF";
const KDF_SALT_AUTH_ID: &[u8] = b"AES Auth ID Encryption";
const KDF_SALT_HEADER_LEN_KEY: &[u8] = b"VMess Header AEAD Key_Length";
const KDF_SALT_HEADER_LEN_IV: &[u8] = b"VMess Header AEAD Nonce_Length";
const KDF_SALT_HEADER_KEY: &[u8] = b"VMess Header AEAD Key";
const KDF_SALT_HEADER_IV: &[u8] = b"VMess Header AEAD Nonce";
const KDF_SALT_RESP_LEN_KEY: &[u8] = b"AEAD Resp Header Len Key";
const KDF_SALT_RESP_LEN_IV: &[u8] = b"AEAD Resp Header Len IV";
const KDF_SALT_RESP_KEY: &[u8] = b"AEAD Resp Header Key";
const KDF_SALT_RESP_IV: &[u8] = b"AEAD Resp Header IV";
/// AES-GCM tag length in bytes.
const GCM_TAG_LEN: usize = 16;
/// Maximum plaintext per body chunk (Xray `buf.Size` - tag - size field,
/// no global padding).
const CHUNK_MAX_LEN: usize = 16384 - GCM_TAG_LEN - 2;

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    use hmac::Mac;
    let mut mac = <hmac::Hmac<Sha256>>::new_from_slice(key).expect("HMAC key length is free");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

/// HMAC block pads for a key that fits the 64-byte block (every KDF path
/// element does, so the >64-byte pre-hash branch never applies).
fn hmac_pads(key: &[u8]) -> ([u8; 64], [u8; 64]) {
    debug_assert!(key.len() <= 64);
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for (i, &b) in key.iter().enumerate() {
        ipad[i] ^= b;
        opad[i] ^= b;
    }
    (ipad, opad)
}

/// The chained hash of `aead/kdf.go`: `chain[0]` is the innermost HMAC key
/// (the salt seed); each further element wraps the previous hash as an HMAC
/// whose "hash function" is the previous level — `H_k(m) = H_{k-1}(opad_k
/// || H_{k-1}(ipad_k || m))`. Verified byte-identical to both Xray-core's
/// `KDF` and sing-vmess's `KDF` against their Go sources.
fn chain_hash(chain: &[&[u8]], msg: &[u8]) -> [u8; 32] {
    if let &[seed] = chain {
        return hmac_sha256(seed, msg);
    }
    let (rest, last) = chain.split_at(chain.len() - 1);
    let (ipad, opad) = hmac_pads(last[0]);
    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let inner = chain_hash(rest, &inner);
    let mut outer = Vec::with_capacity(64 + 32);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner);
    chain_hash(rest, &outer)
}

fn kdf(key: &[u8], salt: &[u8], extra: &[&[u8]]) -> [u8; 32] {
    let mut chain: Vec<&[u8]> = Vec::with_capacity(2 + extra.len());
    chain.push(KDF_SALT_SEED);
    chain.push(salt);
    chain.extend_from_slice(extra);
    chain_hash(&chain, key)
}

fn kdf16(key: &[u8], salt: &[u8], extra: &[&[u8]]) -> [u8; 16] {
    kdf(key, salt, extra)[..16]
        .try_into()
        .expect("slice length")
}

fn kdf12(key: &[u8], salt: &[u8], extra: &[&[u8]]) -> [u8; 12] {
    kdf(key, salt, extra)[..12]
        .try_into()
        .expect("slice length")
}

/// CRC-32 IEEE (gzip polynomial), used by the auth ID
/// (`crc32.ChecksumIEEE` in `aead/authid.go`).
fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// FNV-1a 32 (`hash/fnv` in `EncodeRequestHeader`; Go's `Sum` appends
/// big-endian).
fn fnv1a32(data: &[u8]) -> u32 {
    let mut h = 0x811C_9DC5u32;
    for &b in data {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// VMess AEAD proxy handler.
#[derive(Debug, Default, Clone, Copy)]
pub struct VmessHandler;

tokio::task_local! {
    pub(super) static ROUTED_CARRIER: ();
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct VmessChunkOptions {
    pub(super) global_padding: bool,
    pub(super) authenticated_length: bool,
}

impl VmessChunkOptions {
    fn from_node(node: &Node) -> Self {
        node.vmess()
            .map(|c| Self {
                global_padding: c.global_padding,
                authenticated_length: c.authenticated_length,
            })
            .unwrap_or_default()
    }
}

/// Per-connection session material (`encoding.NewClientSession`).
struct Session {
    req_key: [u8; 16],
    req_iv: [u8; 16],
    resp_key: [u8; 16],
    resp_iv: [u8; 16],
    resp_header: u8,
    security: VmessSecurity,
    ambiguous_header_io: bool,
    global_padding: bool,
    authenticated_length: bool,
}

impl Session {
    fn with_options(
        security: VmessSecurity,
        ambiguous_header_io: bool,
        options: VmessChunkOptions,
    ) -> Self {
        let mut rng = rand::rng();
        let mut req_key = [0u8; 16];
        let mut req_iv = [0u8; 16];
        rng.fill_bytes(&mut req_key);
        rng.fill_bytes(&mut req_iv);
        // Response body keys derive from the request keys
        // (encoding/client.go NewClientSession).
        let resp_key: [u8; 16] = Sha256::digest(req_key)[..16]
            .try_into()
            .expect("sha256 > 16");
        let resp_iv: [u8; 16] = Sha256::digest(req_iv)[..16]
            .try_into()
            .expect("sha256 > 16");
        let enabled = security.supports_aead_chunk_options();
        Self {
            req_key,
            req_iv,
            resp_key,
            resp_iv,
            resp_header: rng.random(),
            security,
            ambiguous_header_io,
            global_padding: enabled && options.global_padding,
            authenticated_length: enabled && options.authenticated_length,
        }
    }
}

/// The terminal relay failure, surfaced after any buffered application data.
type RelayFailure = std::sync::Arc<std::sync::OnceLock<(std::io::ErrorKind, crate::SharedError)>>;

#[derive(Default)]
struct FlushFence {
    flushed: u64,
    closed: bool,
    waiter: Option<(u64, Waker)>,
}

/// The relay owns closure even when its runtime aborts it before the first poll.
struct RelayFence(Arc<parking_lot::Mutex<FlushFence>>);

impl RelayFence {
    fn advance(&self, through: u64) {
        let mut fence = self.0.lock();
        fence.flushed = through;
        if fence
            .waiter
            .as_ref()
            .is_some_and(|(end, _)| *end <= through)
            && let Some((_, wake)) = fence.waiter.take()
        {
            drop(fence);
            wake.wake();
        }
    }
}

impl Drop for RelayFence {
    fn drop(&mut self) {
        let mut fence = self.0.lock();
        fence.closed = true;
        let waiter = fence.waiter.take();
        drop(fence);
        if let Some((_, wake)) = waiter {
            wake.wake();
        }
    }
}

#[derive(Default)]
struct UotFlush {
    fence: Arc<parking_lot::Mutex<FlushFence>>,
    accepted: u64,
}

impl UotFlush {
    fn poll(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut fence = self.fence.lock();
        if self.accepted <= fence.flushed {
            return Poll::Ready(Ok(()));
        }
        if fence.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if let Some((end, wake)) = &mut fence.waiter {
            *end = self.accepted;
            wake.clone_from(cx.waker());
        } else {
            fence.waiter = Some((self.accepted, cx.waker().clone()));
        }
        Poll::Pending
    }
}

struct VmessStream {
    _relay: super::transport::RelayTask,
    inner: tokio::io::DuplexStream,
    failure: RelayFailure,
    pipe: super::transport::relay_upload::Writer,
    upload_done: super::transport::UploadEnd,
    uot_flush: Option<Box<UotFlush>>,
}

impl VmessStream {
    fn start(
        stream: Box<dyn AsyncReadWrite>,
        header_wire: Vec<u8>,
        session: Session,
    ) -> anyhow::Result<Self> {
        Self::spawn(stream, (header_wire, session), None, None)
    }

    fn spawn(
        stream: Box<dyn AsyncReadWrite>,
        request: (Vec<u8>, Session),
        uot_flush: Option<Box<UotFlush>>,
        gate: Option<oneshot::Receiver<()>>,
    ) -> anyhow::Result<Self> {
        let (inner, server) = tokio::io::duplex(65536);
        let failure = RelayFailure::default();
        let (pipe, reader) = super::transport::relay_upload::pipe();
        let (uploaded, upload_done) = super::transport::UploadEnd::channel();
        let observer = match &uot_flush {
            Some(_) => None,
            None => crate::runtime::flow_observation::current(),
        };
        let relay = vmess_relay_recorded(
            stream,
            server,
            request,
            failure.clone(),
            reader,
            uploaded,
            uot_flush
                .as_ref()
                .map(|flush| RelayFence(Arc::clone(&flush.fence))),
        );
        let relay = crate::runtime::flow_observation::scope(observer, async move {
            if let Some(gate) = gate
                && gate.await.is_err()
            {
                return;
            }
            relay.await;
        });
        Ok(Self {
            _relay: super::transport::RelayTask::spawn(relay)?,
            inner,
            failure,
            pipe,
            upload_done,
            uot_flush,
        })
    }

    fn relay_error(&self) -> Option<std::io::Error> {
        self.failure
            .get()
            .map(|(kind, message)| std::io::Error::new(*kind, message.clone()))
    }
}

/// The failure is recorded before the duplex half closes, so the owner sees it
/// on the poll that would otherwise be EOF.
async fn vmess_relay_recorded(
    server: Box<dyn AsyncReadWrite>,
    mut client: tokio::io::DuplexStream,
    request: (Vec<u8>, Session),
    failure: RelayFailure,
    pipe: super::transport::relay_upload::Reader,
    uploaded: tokio::sync::oneshot::Sender<std::io::Result<()>>,
    fence: Option<RelayFence>,
) {
    let mut uploaded = Some(uploaded);
    let mut tail = Vec::new();
    if let Err(error) = relay::run(
        server,
        &mut client,
        request,
        &pipe,
        &mut uploaded,
        &mut tail,
        fence.as_ref(),
    )
    .await
    {
        let kind = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<std::io::Error>())
            .map(std::io::Error::kind)
            .unwrap_or(std::io::ErrorKind::InvalidData);
        let _ = failure.set((
            kind,
            crate::SharedError::new(error.context("VMess relay failed")),
        ));
    }
    drop(fence);
    if let Some(uploaded) = uploaded {
        let result = match failure.get() {
            Some((kind, cause)) => Err(std::io::Error::new(*kind, cause.clone())),
            None => Ok(()),
        };
        let _ = uploaded.send(result);
    }
    drop(pipe);
    if !tail.is_empty() {
        // Shutdown can now return even if the application has yet to read.
        let _ = client.write_all(&tail).await;
    }
}

impl std::fmt::Debug for VmessStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmessStream").finish_non_exhaustive()
    }
}

impl AsyncRead for VmessStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) if buf.filled().len() == before => match self.relay_error() {
                Some(error) => Poll::Ready(Err(error)),
                None => Poll::Ready(Ok(())),
            },
            Poll::Ready(Err(error)) => Poll::Ready(Err(self.relay_error().unwrap_or(error))),
            other => other,
        }
    }
}

impl AsyncWrite for VmessStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let inner = &mut this.inner;
        match this
            .pipe
            .poll_write(cx, |cx| Pin::new(inner).poll_write(cx, buf))
        {
            Poll::Ready(Ok(n)) => {
                if let Some(flush) = &mut this.uot_flush {
                    flush.accepted += n as u64;
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(this.relay_error().unwrap_or(error))),
            other => other,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if let Some(flush) = &mut self.uot_flush {
            return flush
                .poll(cx)
                .map_err(|error| self.relay_error().unwrap_or(error));
        }
        if std::task::ready!(self.pipe.poll_flush(cx)).is_err() {
            std::task::ready!(self.upload_done.poll(cx))
                .map_err(|error| self.relay_error().unwrap_or(error))?;
            return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        }
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(self.relay_error().unwrap_or(error))),
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        std::task::ready!(Pin::new(&mut self.inner).poll_shutdown(cx))?;
        self.upload_done
            .poll(cx)
            .map_err(|error| self.relay_error().unwrap_or(error))
    }
}

impl VmessHandler {
    pub fn new() -> Self {
        Self
    }

    /// Derive the command key: `MD5(uuid || CMD_KEY_SUFFIX)`.
    fn derive_cmd_key(uuid: &[u8]) -> [u8; 16] {
        let mut h = Md5::new();
        h.update(uuid);
        h.update(CMD_KEY_SUFFIX);
        h.finalize().into()
    }

    /// `CreateAuthID`: AES-128 single-block encryption of
    /// `ts(8 BE) | rand(4) | crc32(ts|rand)(4 BE)` under the auth-ID key.
    fn create_auth_id(cmd_key: &[u8; 16], ts: u64, rand4: [u8; 4]) -> [u8; 16] {
        use aes_gcm::aes::cipher::BlockCipherEncrypt;
        let mut block = [0u8; 16];
        block[..8].copy_from_slice(&ts.to_be_bytes());
        block[8..12].copy_from_slice(&rand4);
        let crc = crc32_ieee(&block[..12]);
        block[12..].copy_from_slice(&crc.to_be_bytes());
        let key = kdf16(cmd_key, KDF_SALT_AUTH_ID, &[]);
        let cipher = aes_gcm::aes::Aes128::new_from_slice(&key).expect("key length");
        cipher.encrypt_block((&mut block).into());
        block
    }

    /// Header plaintext per `EncodeRequestHeader` (fnv checksum included).
    #[cfg(test)]
    fn build_header_plain(
        session: &Session,
        padding_len: u8,
        padding: &[u8],
        target: SocketAddr,
        target_domain: Option<&str>,
    ) -> anyhow::Result<Vec<u8>> {
        Self::build_header_plain_with_cmd(
            session,
            CMD_TCP,
            padding_len,
            padding,
            Some(target),
            target_domain,
        )
    }

    fn build_header_plain_with_cmd(
        session: &Session,
        command: u8,
        padding_len: u8,
        padding: &[u8],
        target: Option<SocketAddr>,
        target_domain: Option<&str>,
    ) -> anyhow::Result<Vec<u8>> {
        debug_assert_eq!(padding_len as usize, padding.len());
        let addr_len = match (command, target) {
            (CMD_MUX, _) => 0,
            (_, Some(target)) => {
                let addr = SocksAddr::new(target, target_domain)?;
                addr.encoded_len()
            }
            (_, None) => anyhow::bail!("VMess request command {command} requires target"),
        };
        let mut plain = Vec::with_capacity(41 + addr_len + padding.len() + 4);
        plain.push(VMESS_VERSION);
        plain.extend_from_slice(&session.req_iv);
        plain.extend_from_slice(&session.req_key);
        plain.push(session.resp_header);
        plain.push(
            session
                .security
                .request_option(session.global_padding, session.authenticated_length),
        );
        plain.push((padding_len << 4) | session.security.wire_byte());
        plain.push(0);
        plain.push(command);
        if command != CMD_MUX
            && let Some(target) = target
        {
            let addr = SocksAddr::new(target, target_domain)?;
            plain.extend_from_slice(&target.port().to_be_bytes());
            // V2Ray writes port first, then ATYP + address
            // (protocol.AddressSerializer with PortThenAddress).
            match &addr {
                SocksAddr::V4(v4) => {
                    plain.push(addr::ATYP_VMESS.ipv4);
                    plain.extend_from_slice(&v4.ip().octets());
                }
                SocksAddr::V6(v6) => {
                    plain.push(addr::ATYP_VMESS.ipv6);
                    plain.extend_from_slice(&v6.ip().octets());
                }
                SocksAddr::Domain(domain, _) => {
                    plain.push(addr::ATYP_VMESS.domain);
                    plain.push(domain.len() as u8);
                    plain.extend_from_slice(domain.as_bytes());
                }
            }
        }
        plain.extend_from_slice(padding);
        plain.extend_from_slice(&fnv1a32(&plain).to_be_bytes());
        Ok(plain)
    }

    /// `SealVMessAEADHeader`: auth_id | enc_len | conn_nonce | enc_header,
    /// both AEAD blocks authenticated with auth_id as AAD.
    fn seal_request_header(
        cmd_key: &[u8; 16],
        auth_id: &[u8; 16],
        conn_nonce: &[u8; 8],
        plain: &[u8],
    ) -> Vec<u8> {
        let extra: [&[u8]; 2] = [auth_id, conn_nonce];
        let len_key = kdf16(cmd_key, KDF_SALT_HEADER_LEN_KEY, &extra);
        let len_nonce = kdf12(cmd_key, KDF_SALT_HEADER_LEN_IV, &extra);
        let hdr_key = kdf16(cmd_key, KDF_SALT_HEADER_KEY, &extra);
        let hdr_nonce = kdf12(cmd_key, KDF_SALT_HEADER_IV, &extra);

        let mut out = Vec::with_capacity(16 + 18 + 8 + plain.len() + GCM_TAG_LEN);
        out.extend_from_slice(auth_id);
        out.extend_from_slice(&Self::seal_aad(
            &len_key,
            &len_nonce,
            &(plain.len() as u16).to_be_bytes(),
            auth_id,
        ));
        out.extend_from_slice(conn_nonce);
        out.extend_from_slice(&Self::seal_aad(&hdr_key, &hdr_nonce, plain, auth_id));
        out
    }

    fn seal_aad(key: &[u8; 16], nonce: &[u8; 12], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
        let cipher = aes_gcm::Aes128Gcm::new_from_slice(key).expect("valid key length");
        cipher
            .encrypt(
                <&aes_gcm::aead::Nonce<aes_gcm::Aes128Gcm>>::try_from(nonce.as_slice())
                    .expect("nonce size"),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .expect("seal")
    }

    fn open(
        key: &[u8; 16],
        nonce: &[u8; 12],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, aes_gcm::aead::Error> {
        let cipher = aes_gcm::Aes128Gcm::new_from_slice(key).expect("valid key length");
        cipher.decrypt(
            <&aes_gcm::aead::Nonce<aes_gcm::Aes128Gcm>>::try_from(nonce.as_slice())
                .expect("nonce size"),
            ciphertext,
        )
    }

    #[cfg(test)]
    fn open_aad(
        key: &[u8; 16],
        nonce: &[u8; 12],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, aes_gcm::aead::Error> {
        let cipher = aes_gcm::Aes128Gcm::new_from_slice(key).expect("valid key length");
        cipher.decrypt(
            <&aes_gcm::aead::Nonce<aes_gcm::Aes128Gcm>>::try_from(nonce.as_slice())
                .expect("nonce size"),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
    }

    fn request_header_with_options(
        uuid_bytes: &[u8],
        target: SocketAddr,
        target_domain: Option<&str>,
        security: VmessSecurity,
        ambiguous_header_io: bool,
        options: VmessChunkOptions,
    ) -> anyhow::Result<(Vec<u8>, Session)> {
        Self::request_header_with_cmd_options(
            uuid_bytes,
            CMD_TCP,
            Some(target),
            target_domain,
            security,
            ambiguous_header_io,
            options,
        )
    }

    fn request_header_with_cmd_options(
        uuid_bytes: &[u8],
        command: u8,
        target: Option<SocketAddr>,
        target_domain: Option<&str>,
        security: VmessSecurity,
        ambiguous_header_io: bool,
        options: VmessChunkOptions,
    ) -> anyhow::Result<(Vec<u8>, Session)> {
        let cmd_key = Self::derive_cmd_key(uuid_bytes);
        let session = Session::with_options(security, ambiguous_header_io, options);

        let mut rng = rand::rng();
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let auth_id = Self::create_auth_id(&cmd_key, ts, rng.random());
        let conn_nonce: [u8; 8] = rng.random();
        // dice.Roll(16): 0..=15 — the length lives in the high nibble.
        let padding_len: u8 = rng.random_range(0..16);
        let mut padding = vec![0u8; padding_len as usize];
        rng.fill_bytes(&mut padding);

        let plain = Self::build_header_plain_with_cmd(
            &session,
            command,
            padding_len,
            &padding,
            target,
            target_domain,
        )?;
        let header_wire = Self::seal_request_header(&cmd_key, &auth_id, &conn_nonce, &plain);
        Ok((header_wire, session))
    }

    #[cfg(test)]
    fn perform_handshake(
        uuid_bytes: &[u8],
        stream: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        target_domain: Option<&str>,
        ambiguous_header_io: bool,
    ) -> anyhow::Result<ProxyStream> {
        Self::perform_handshake_with_security(
            uuid_bytes,
            stream,
            target,
            target_domain,
            VmessSecurity::Aes128Gcm,
            ambiguous_header_io,
        )
    }

    #[cfg(test)]
    fn perform_handshake_with_security(
        uuid_bytes: &[u8],
        stream: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        target_domain: Option<&str>,
        security: VmessSecurity,
        ambiguous_header_io: bool,
    ) -> anyhow::Result<ProxyStream> {
        Self::perform_handshake_with_options(
            uuid_bytes,
            stream,
            target,
            target_domain,
            security,
            ambiguous_header_io,
            VmessChunkOptions::default(),
        )
    }

    fn perform_handshake_with_options(
        uuid_bytes: &[u8],
        stream: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        target_domain: Option<&str>,
        security: VmessSecurity,
        ambiguous_header_io: bool,
        options: VmessChunkOptions,
    ) -> anyhow::Result<ProxyStream> {
        let (header_wire, session) = Self::request_header_with_options(
            uuid_bytes,
            target,
            target_domain,
            security,
            ambiguous_header_io,
            options,
        )?;

        Ok(ProxyStream {
            stream: Box::new(VmessStream::start(stream, header_wire, session)?),
            target_addr: target,
            target_domain: target_domain.map(|s| s.to_string()),
        })
    }

    pub(super) async fn dial_mux_carrier(
        runtime: Arc<crate::runtime::NodeRuntime>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
        let (mux_addr, mux_domain) = super::mux::physical_target();
        let (uuid, security) = uuid_and_security(&runtime.node)?;
        let options = VmessChunkOptions::from_node(&runtime.node);
        let stream =
            super::transport::wrap_transport_runtime(&runtime, None, connect_timeout).await?;
        let proxy = Self::perform_handshake_with_options(
            uuid.as_bytes(),
            stream,
            mux_addr,
            Some(mux_domain),
            security,
            false,
            options,
        )?;
        Ok(proxy.stream)
    }
}

fn uuid_and_security(node: &Node) -> anyhow::Result<(uuid::Uuid, VmessSecurity)> {
    let config = node.vmess().unwrap();
    let uuid = uuid::Uuid::parse_str(config.uuid.as_deref().unwrap_or(""))
        .map_err(|error| anyhow::anyhow!("invalid VMess UUID: {}", error))?;
    let security = VmessSecurity::resolve(config.encryption.as_deref())?;
    Ok((uuid, security))
}

#[async_trait]
impl TcpOutbound for VmessHandler {
    async fn dial(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<ProxyStream> {
        if node.vmess().unwrap().multiplex.enabled {
            let domain = target_domain.map(str::to_owned);
            return super::mux::dial_cold_tcp(
                node,
                target,
                target_domain,
                connect_timeout,
                move |rt, target, _, timeout| {
                    let domain = domain.clone();
                    Box::pin(async move {
                        rt.mux
                            .as_ref()
                            .unwrap()
                            .dial_tcp(
                                &rt,
                                target,
                                domain.as_deref(),
                                timeout,
                                Self::dial_mux_carrier,
                            )
                            .await
                    })
                },
            )
            .await;
        }
        let (uuid, security) = uuid_and_security(node)?;
        let options = VmessChunkOptions::from_node(node);

        let stream = super::transport::wrap_transport(node, None, connect_timeout).await?;
        Self::perform_handshake_with_options(
            uuid.as_bytes(),
            stream,
            target,
            target_domain,
            security,
            false,
            options,
        )
    }

    async fn dial_with_tcp(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        tcp: TcpStream,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<ProxyStream> {
        anyhow::ensure!(
            !node.vmess().unwrap().multiplex.enabled,
            "VMess multiplex cannot reuse supplied raw TCP"
        );
        let (uuid, security) = uuid_and_security(node)?;
        let options = VmessChunkOptions::from_node(node);

        let stream = super::transport::wrap_transport(node, Some(tcp), connect_timeout).await?;
        Self::perform_handshake_with_options(
            uuid.as_bytes(),
            stream,
            target,
            target_domain,
            security,
            false,
            options,
        )
    }

    async fn dial_runtime(
        &self,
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
        let (uuid, security) = uuid_and_security(&runtime.node)?;
        let chunk_options = VmessChunkOptions::from_node(&runtime.node);
        let stream =
            super::transport::wrap_transport_runtime(&runtime, None, connect_timeout).await?;
        Self::perform_handshake_with_options(
            uuid.as_bytes(),
            stream,
            target,
            target_domain,
            security,
            false,
            chunk_options,
        )
    }

    async fn dial_over(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        carrier: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        target_domain: Option<&str>,
        options: TunnelDialOptions,
    ) -> anyhow::Result<ProxyStream> {
        let (uuid, security) = uuid_and_security(&runtime.node)?;
        let chunk_options = VmessChunkOptions::from_node(&runtime.node);
        let stream = super::transport::wrap_tunnel(&runtime.node, carrier, options).await?;
        // Capture the route context before spawning the relay that reads the header.
        let ambiguous_header_io = ROUTED_CARRIER.try_with(|_| ()).is_ok();
        Self::perform_handshake_with_options(
            uuid.as_bytes(),
            stream,
            target,
            target_domain,
            security,
            ambiguous_header_io,
            chunk_options,
        )
    }
}

#[async_trait]
impl WarmableOutbound for VmessHandler {
    async fn warm(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        connect_timeout: std::time::Duration,
        _requirement: WarmRequirement,
    ) -> anyhow::Result<()> {
        if let Some(mux) = &runtime.mux {
            return mux
                .warm(&runtime, connect_timeout, Self::dial_mux_carrier)
                .await;
        }
        super::transport::xhttp::XhttpRuntime::warm(&runtime, connect_timeout).await
    }
}

#[async_trait]
impl ProbeableOutbound for VmessHandler {}

/// `ShakeSizeParser` (encoding/auth.go): a SHAKE128 stream over the body IV
/// yielding the 2-byte XOR mask for each chunk's length field, in order.
struct ShakeSizeParser(shake::ShakeReader<168>);

impl ShakeSizeParser {
    fn new(iv: &[u8; 16]) -> Self {
        use sha3::digest::{ExtendableOutput, Update};
        let mut h = shake::Shake128::default();
        h.update(iv);
        Self(h.finalize_xof())
    }

    fn next_mask(&mut self) -> [u8; 2] {
        use sha3::digest::XofReader;
        let mut mask = [0u8; 2];
        self.0.read(&mut mask);
        mask
    }

    fn next_padding(&mut self) -> usize {
        usize::from(u16::from_be_bytes(self.next_mask()) % MAX_GLOBAL_PADDING)
    }

    #[cfg(test)]
    fn encode_len(&mut self, size: u16) -> [u8; 2] {
        let mask = self.next_mask();
        let [a, b] = size.to_be_bytes();
        [a ^ mask[0], b ^ mask[1]]
    }
}

enum ChunkSizeCoder {
    Mask {
        shake: ShakeSizeParser,
        global_padding: bool,
    },
    AuthLen {
        ctx: boring::aead::AeadCtx,
        iv: [u8; 16],
        next: Option<u16>,
        padding_shake: Option<ShakeSizeParser>,
    },
}

impl ChunkSizeCoder {
    #[cfg(test)]
    fn encode_len(&mut self, size: u16) -> [u8; 2] {
        match self {
            Self::Mask { shake, .. } => shake.encode_len(size),
            Self::AuthLen { .. } => panic!("encode_len only applies to Mask chunk size coder"),
        }
    }

    fn len_field_size(&self) -> usize {
        match self {
            Self::Mask { .. } => 2,
            Self::AuthLen { .. } => 2 + GCM_TAG_LEN,
        }
    }

    fn next_padding(&mut self) -> usize {
        match self {
            Self::Mask {
                shake,
                global_padding: true,
            } => shake.next_padding(),
            Self::Mask {
                global_padding: false,
                ..
            } => 0,
            Self::AuthLen {
                padding_shake: Some(shake),
                ..
            } => shake.next_padding(),
            Self::AuthLen {
                padding_shake: None,
                ..
            } => 0,
        }
    }

    fn encode_chunk_len(
        &mut self,
        payload_and_tag_len: usize,
        out: &mut Vec<u8>,
    ) -> io::Result<usize> {
        let padding_len = self.next_padding();
        match self {
            Self::Mask { shake, .. } => {
                let total = u16::try_from(payload_and_tag_len + padding_len).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "VMess chunk length overflow")
                })?;
                let mask = shake.next_mask();
                let [a, b] = total.to_be_bytes();
                out.extend_from_slice(&[a ^ mask[0], b ^ mask[1]]);
                Ok(padding_len)
            }
            Self::AuthLen { ctx, iv, next, .. } => {
                let count = next.ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "VMess authenticated length nonce budget exhausted",
                    )
                })?;
                *next = count.checked_add(1);
                let data_len = payload_and_tag_len
                    .checked_add(padding_len)
                    .and_then(|n| n.checked_sub(GCM_TAG_LEN))
                    .and_then(|n| u16::try_from(n).ok())
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "VMess chunk length overflow")
                    })?;
                let nonce = chunk_nonce(iv, count);
                let start = out.len();
                out.resize(start + 2 + GCM_TAG_LEN, 0);
                out[start..start + 2].copy_from_slice(&data_len.to_be_bytes());
                let (body, tag) = out[start..].split_at_mut(2);
                ctx.seal_in_place(&nonce, body, tag, b"")
                    .map_err(io::Error::other)?;
                Ok(padding_len)
            }
        }
    }

    fn decode_chunk_len(&mut self, encoded: &[u8]) -> io::Result<(usize, usize)> {
        match self {
            Self::Mask {
                shake,
                global_padding,
            } => {
                if encoded.len() != 2 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid VMess length slice",
                    ));
                }
                let padding_len = if *global_padding {
                    shake.next_padding()
                } else {
                    0
                };
                let mask = shake.next_mask();
                let raw_len = usize::from(u16::from_be_bytes([
                    encoded[0] ^ mask[0],
                    encoded[1] ^ mask[1],
                ]));
                let data_len = raw_len.checked_sub(padding_len).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("bad VMess length chunk: length={raw_len}, padding={padding_len}"),
                    )
                })?;
                Ok((data_len, padding_len))
            }
            Self::AuthLen {
                ctx,
                iv,
                next,
                padding_shake,
            } => {
                if encoded.len() != 2 + GCM_TAG_LEN {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid VMess AEAD length slice",
                    ));
                }
                let count = next.ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "VMess authenticated length nonce budget exhausted",
                    )
                })?;
                *next = count.checked_add(1);
                let nonce = chunk_nonce(iv, count);
                let mut buf = [0u8; 2 + GCM_TAG_LEN];
                buf.copy_from_slice(encoded);
                let (body, tag) = buf.split_at_mut(2);
                ctx.open_in_place(&nonce, body, tag, b"").map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        crate::proxy::NodeFailure(
                            anyhow::anyhow!("VMess chunk length decrypt failed: {e}")
                                .context("VMess response body"),
                        ),
                    )
                })?;
                let raw_len = usize::from(u16::from_be_bytes([body[0], body[1]])) + GCM_TAG_LEN;
                let padding_len = padding_shake
                    .as_mut()
                    .map_or(0, ShakeSizeParser::next_padding);
                let data_len = raw_len.checked_sub(padding_len).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "bad VMess AEAD length chunk: length={raw_len}, padding={padding_len}"
                        ),
                    )
                })?;
                Ok((data_len, padding_len))
            }
        }
    }
}

/// `GenerateChunkNonce`: the 12-byte nonce is the body IV's first 12 bytes
/// with the first two replaced by the big-endian chunk counter.
fn chunk_nonce(iv: &[u8; 16], count: u16) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..2].copy_from_slice(&count.to_be_bytes());
    nonce[2..].copy_from_slice(&iv[2..12]);
    nonce
}

enum BodyCipher {
    Encrypted {
        ctx: boring::aead::AeadCtx,
        iv: [u8; 16],
        next: Option<u16>,
    },
    Plain,
}

/// Per-direction body chunk coder: SHAKE128 length masking or AEAD authenticated
/// length + optional global padding + AEAD payload (or unauthenticated `none`
/// chunks). `zero` bypasses chunk framing entirely in `relay.rs`.
struct BodyChunks {
    cipher: BodyCipher,
    size: ChunkSizeCoder,
}

impl BodyChunks {
    #[cfg(test)]
    fn new(key: &[u8; 16], iv: &[u8; 16]) -> anyhow::Result<Self> {
        Self::for_security(VmessSecurity::Aes128Gcm, key, iv)
    }

    #[cfg(test)]
    fn for_security(
        security: VmessSecurity,
        key: &[u8; 16],
        iv: &[u8; 16],
    ) -> anyhow::Result<Self> {
        Self::for_security_with_options(security, key, iv, key, iv, VmessChunkOptions::default())
    }

    fn for_session(session: &Session, upload: bool) -> anyhow::Result<Self> {
        let (key, iv) = if upload {
            (&session.req_key, &session.req_iv)
        } else {
            (&session.resp_key, &session.resp_iv)
        };
        Self::for_security_with_options(
            session.security,
            &session.req_key,
            &session.req_iv,
            key,
            iv,
            VmessChunkOptions {
                global_padding: session.global_padding,
                authenticated_length: session.authenticated_length,
            },
        )
    }

    fn for_security_with_options(
        security: VmessSecurity,
        req_key: &[u8; 16],
        req_iv: &[u8; 16],
        key: &[u8; 16],
        iv: &[u8; 16],
        options: VmessChunkOptions,
    ) -> anyhow::Result<Self> {
        let cipher = match security {
            VmessSecurity::Aes128Gcm => BodyCipher::Encrypted {
                ctx: boring::aead::AeadCtx::new_default_tag(
                    &boring::aead::Algorithm::aes_128_gcm(),
                    key,
                )?,
                iv: *iv,
                next: Some(0),
            },
            VmessSecurity::ChaCha20Poly1305 => BodyCipher::Encrypted {
                ctx: boring::aead::AeadCtx::new_default_tag(
                    &boring::aead::Algorithm::chacha20_poly1305(),
                    &chacha20_key(key),
                )?,
                iv: *iv,
                next: Some(0),
            },
            VmessSecurity::None => BodyCipher::Plain,
            VmessSecurity::Zero => {
                anyhow::bail!("zero security does not use VMess chunk framing")
            }
        };
        let use_aead_opts = security.supports_aead_chunk_options();
        let size = if use_aead_opts && options.authenticated_length {
            let len_key16 = kdf16(req_key, AUTH_LEN_KDF_SALT, &[]);
            let ctx = match security {
                VmessSecurity::Aes128Gcm => boring::aead::AeadCtx::new_default_tag(
                    &boring::aead::Algorithm::aes_128_gcm(),
                    &len_key16,
                )?,
                VmessSecurity::ChaCha20Poly1305 => boring::aead::AeadCtx::new_default_tag(
                    &boring::aead::Algorithm::chacha20_poly1305(),
                    &chacha20_key(&len_key16),
                )?,
                _ => unreachable!(),
            };
            ChunkSizeCoder::AuthLen {
                ctx,
                iv: *req_iv,
                next: Some(0),
                padding_shake: options.global_padding.then(|| ShakeSizeParser::new(iv)),
            }
        } else {
            ChunkSizeCoder::Mask {
                shake: ShakeSizeParser::new(iv),
                global_padding: use_aead_opts && options.global_padding,
            }
        };
        Ok(Self { cipher, size })
    }

    fn len_field_size(&self) -> usize {
        self.size.len_field_size()
    }

    fn tag_len(&self) -> usize {
        match &self.cipher {
            BodyCipher::Encrypted { .. } => GCM_TAG_LEN,
            BodyCipher::Plain => 0,
        }
    }

    fn into_terminator(self) -> io::Result<Option<([u8; 12], boring::aead::AeadCtx)>> {
        match self.cipher {
            BodyCipher::Encrypted { iv, next, ctx } => {
                let count = next.ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "VMess AEAD nonce budget exhausted",
                    )
                })?;
                Ok(Some((chunk_nonce(&iv, count), ctx)))
            }
            BodyCipher::Plain => Ok(None),
        }
    }

    /// Seal one chunk: encoded length field + optional AEAD(payload) + optional padding.
    fn seal_chunk(&mut self, payload: &[u8]) -> io::Result<Vec<u8>> {
        debug_assert!(payload.len() <= CHUNK_MAX_LEN);
        let tag_len = self.tag_len();
        let len_size = self.len_field_size();
        let mut out = Vec::with_capacity(
            len_size + payload.len() + tag_len + usize::from(MAX_GLOBAL_PADDING),
        );
        let padding_len = self
            .size
            .encode_chunk_len(payload.len() + tag_len, &mut out)?;
        out.extend_from_slice(payload);
        if let BodyCipher::Encrypted { ctx, iv, next } = &mut self.cipher {
            let count = next.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "VMess AEAD nonce budget exhausted",
                )
            })?;
            *next = count.checked_add(1);
            let nonce = chunk_nonce(iv, count);
            out.resize(out.len() + GCM_TAG_LEN, 0);
            let (body, tag) = out[len_size..].split_at_mut(payload.len());
            ctx.seal_in_place(&nonce, body, tag, b"")
                .map_err(io::Error::other)?;
        }
        if padding_len > 0 {
            let start = out.len();
            out.resize(start + padding_len, 0);
            rand::rng().fill_bytes(&mut out[start..]);
        }
        Ok(out)
    }

    #[cfg(test)]
    fn decode_len(&mut self, encoded: [u8; 2]) -> u16 {
        self.size
            .decode_chunk_len(&encoded)
            .expect("test decode_len")
            .0 as u16
    }

    fn decode_len_and_padding(&mut self, encoded: &[u8]) -> io::Result<(usize, usize)> {
        self.size.decode_chunk_len(encoded)
    }

    #[cfg(test)]
    async fn read_chunk(
        &mut self,
        reader: &mut (impl AsyncRead + Unpin),
        length: usize,
    ) -> anyhow::Result<Vec<u8>> {
        self.read_chunk_padded(reader, length, 0).await
    }

    async fn read_chunk_padded(
        &mut self,
        reader: &mut (impl AsyncRead + Unpin),
        length: usize,
        padding_len: usize,
    ) -> anyhow::Result<Vec<u8>> {
        if let BodyCipher::Encrypted { next: None, .. } = &self.cipher {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "VMess AEAD nonce budget exhausted",
            )
            .into());
        }
        let mut chunk = vec![0; length];
        reader.read_exact(&mut chunk).await?;
        if padding_len > 0 {
            let mut pad = [0u8; MAX_GLOBAL_PADDING as usize];
            reader.read_exact(&mut pad[..padding_len]).await?;
        }
        if let BodyCipher::Encrypted { ctx, iv, next } = &mut self.cipher {
            let count = next.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "VMess AEAD nonce budget exhausted",
                )
            })?;
            *next = count.checked_add(1);
            let nonce = chunk_nonce(iv, count);
            let payload_len = length
                .checked_sub(GCM_TAG_LEN)
                .ok_or_else(|| anyhow::anyhow!("short VMess chunk"))?;
            let (body, tag) = chunk.split_at_mut(payload_len);
            ctx.open_in_place(&nonce, body, tag, b"").map_err(|e| {
                crate::proxy::NodeFailure(
                    anyhow::anyhow!("VMess response chunk decrypt failed: {e}")
                        .context("VMess response body"),
                )
            })?;
            chunk.truncate(payload_len);
        }
        Ok(chunk)
    }
}

fn response_header_fault(error: anyhow::Error) -> anyhow::Error {
    crate::proxy::NodeFailure(error.context("VMess response header")).into()
}

fn header_read_error(error: io::Error, ambiguous_header_io: bool) -> anyhow::Error {
    if ambiguous_header_io {
        // A raw carrier error can come from any preceding hop.
        error.into()
    } else {
        response_header_fault(error.into())
    }
}

async fn read_response_header_tail(
    reader: &mut (impl AsyncRead + Unpin),
    mut tail: &mut [u8],
    ambiguous_header_io: bool,
) -> anyhow::Result<()> {
    while !tail.is_empty() {
        let n = reader
            .read(tail)
            .await
            .map_err(|error| header_read_error(error, ambiguous_header_io))?;
        if n == 0 {
            let error = io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated VMess response header",
            );
            return Err(header_read_error(error, ambiguous_header_io));
        }
        tail = &mut tail[n..];
    }
    Ok(())
}

/// `DecodeResponseHeader`: AEAD-sealed length then AEAD-sealed payload,
/// keyed from the response body key/IV with no AAD.
async fn read_response_header<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    session: &Session,
) -> anyhow::Result<bool> {
    let mut len_ct = [0u8; 2 + GCM_TAG_LEN];
    let received = reader
        .read(&mut len_ct)
        .await
        .map_err(|error| header_read_error(error, session.ambiguous_header_io))?;
    // sing-vmess writes its response header lazily with the first target data;
    // no response bytes cannot distinguish target closure from a carrier fault.
    if received == 0 {
        return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
    }
    read_response_header_tail(reader, &mut len_ct[received..], session.ambiguous_header_io).await?;
    let len_plain = VmessHandler::open(
        &kdf16(&session.resp_key, KDF_SALT_RESP_LEN_KEY, &[]),
        &kdf12(&session.resp_iv, KDF_SALT_RESP_LEN_IV, &[]),
        &len_ct,
    )
    .map_err(|e| {
        response_header_fault(anyhow::anyhow!(
            "VMess response header length decrypt failed: {e:?}"
        ))
    })?;
    let hdr_len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
    if !(4..=256).contains(&hdr_len) {
        return Err(response_header_fault(anyhow::anyhow!(
            "invalid VMess response header length {hdr_len}"
        )));
    }

    let mut hdr_ct = vec![0u8; hdr_len + GCM_TAG_LEN];
    read_response_header_tail(reader, &mut hdr_ct, session.ambiguous_header_io).await?;
    let hdr = VmessHandler::open(
        &kdf16(&session.resp_key, KDF_SALT_RESP_KEY, &[]),
        &kdf12(&session.resp_iv, KDF_SALT_RESP_IV, &[]),
        &hdr_ct,
    )
    .map_err(|e| {
        response_header_fault(anyhow::anyhow!(
            "VMess response header decrypt failed: {e:?}"
        ))
    })?;
    if hdr[0] != session.resp_header {
        return Err(response_header_fault(anyhow::anyhow!(
            "unexpected VMess response header byte {:#x}, expected {:#x}",
            hdr[0],
            session.resp_header
        )));
    }
    // hdr[1] option, hdr[2] command id, hdr[3] command data length; the
    // command data rides inside the same header block and carries nothing
    // a plain TCP outbound needs.
    Ok(hdr[2] == 0 || hdr.len() >= 4 + usize::from(hdr[3]))
}

#[cfg(test)]
pub(super) mod test_support;

#[cfg(test)]
mod tests;
