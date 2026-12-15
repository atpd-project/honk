//! ShadowTLS v3 client handshake and authenticated stream wrapper.

mod hmac;
mod stream;

#[cfg(test)]
mod tests;

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::os::raw::{c_int, c_long, c_void};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use async_trait::async_trait;
use foreign_types::ForeignTypeRef as _;
use honk_config::node::{Node, TlsOptions};
use parking_lot::Mutex;
use rand::Rng as _;
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tracing::debug;

use self::hmac::ShadowTlsHmac;
pub(crate) use self::stream::ShadowTlsStream;
use super::{
    AsyncReadWrite, ProbeableOutbound, ProxyStream, TcpOutbound, TunnelDialOptions,
    TunnelUnsupported,
};

const TLS_HEADER_LEN: usize = 5;
const TLS_CONTENT_CHANGE_CIPHER_SPEC: u8 = 0x14;
const TLS_CONTENT_ALERT: u8 = 0x15;
const TLS_CONTENT_HANDSHAKE: u8 = 0x16;
const TLS_CONTENT_APPLICATION_DATA: u8 = 0x17;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const TLS_HANDSHAKE_SERVER_HELLO: u8 = 0x02;
const TLS_EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const SESSION_ID_OFFSET: usize = 39;
const SESSION_ID_LEN: usize = 32;
const HMAC_TAG_LEN: usize = 4;

/// Special `server_random` value sent in TLS 1.3 HelloRetryRequest messages
/// (SHA-256("HelloRetryRequest")).
const RETRY_REQUEST_RANDOM_BYTES: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// ShadowTLS v3 standalone/chainable outbound handler.
#[derive(Default)]
pub struct ShadowTlsHandler;

impl ShadowTlsHandler {
    pub fn new() -> Self {
        Self
    }

    async fn dial_carrier(
        node: &Node,
        carrier: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
        allow_ech_discovery: bool,
    ) -> anyhow::Result<ProxyStream> {
        let config = node
            .shadow_tls()
            .ok_or_else(|| anyhow::anyhow!("expected ShadowTls outbound config"))?;
        node.validate_protocol()?;
        let connector = crate::tls::build_connector(node)?;
        let server_name = node.tls_server_name();
        if !allow_ech_discovery && connector.discovers_ech(&server_name) {
            return Err(TunnelUnsupported("tls ech discovery").into());
        }
        let password = config.password.as_deref().unwrap_or("");
        let stream = tokio::time::timeout(
            connect_timeout,
            connect_shadow_tls_stream(carrier, &connector, &server_name, password),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "ShadowTLS handshake timeout"))??;
        Ok(ProxyStream {
            stream,
            target_addr: target,
            target_domain: target_domain.map(str::to_owned),
        })
    }
}

struct ShadowTlsClientHelloState {
    initial_hmac: ShadowTlsHmac,
    sealed: bool,
}

fn shadow_tls_ex_index() -> c_int {
    static INDEX: OnceLock<c_int> = OnceLock::new();
    *INDEX.get_or_init(|| unsafe {
        boring_sys::SSL_get_ex_new_index(
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            None,
            Some(shadow_tls_state_free),
        )
    })
}

unsafe extern "C" fn shadow_tls_state_free(
    _parent: *mut c_void,
    ptr: *mut c_void,
    _ad: *mut boring_sys::CRYPTO_EX_DATA,
    _index: c_int,
    _argl: c_long,
    _argp: *mut c_void,
) {
    if !ptr.is_null() {
        drop(unsafe { Box::from_raw(ptr.cast::<ShadowTlsClientHelloState>()) });
    }
}

/// Inserts random session bytes plus the 4-byte ShadowTLS v3 HMAC-SHA1 tag
/// into `ClientHello.session_id` ([67..71] of the handshake payload).
extern "C" fn shadow_tls_fixup_cb(
    ssl: *mut boring_sys::SSL,
    msg: *mut u8,
    msg_len: usize,
) -> c_int {
    unsafe {
        let state = boring_sys::SSL_get_ex_data(ssl, shadow_tls_ex_index())
            .cast::<ShadowTlsClientHelloState>();
        if state.is_null() || msg.is_null() || msg_len < SESSION_ID_OFFSET + SESSION_ID_LEN {
            return 0;
        }
        let state = &mut *state;
        if state.sealed {
            return 0;
        }
        let msg = std::slice::from_raw_parts_mut(msg, msg_len);
        if msg[0] != TLS_HANDSHAKE_CLIENT_HELLO || msg[38] != SESSION_ID_LEN as u8 {
            return 0;
        }

        let tag_start = SESSION_ID_OFFSET + SESSION_ID_LEN - HMAC_TAG_LEN;
        let tag_end = SESSION_ID_OFFSET + SESSION_ID_LEN;
        rand::rng().fill_bytes(&mut msg[SESSION_ID_OFFSET..tag_start]);
        msg[tag_start..tag_end].fill(0);

        let mut hmac = state.initial_hmac.clone();
        hmac.update(msg);
        let tag = hmac.digest();
        msg[tag_start..tag_end].copy_from_slice(&tag);
        state.sealed = true;
        1
    }
}

struct ParsedServerHello {
    server_random: [u8; 32],
}

fn parse_validated_server_hello(frame: &[u8]) -> io::Result<ParsedServerHello> {
    if frame.len() < TLS_HEADER_LEN + 4 + 2 + 32 + 1 + 2 + 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ShadowTLS ServerHello frame too short",
        ));
    }
    if frame[0] != TLS_CONTENT_HANDSHAKE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected TLS handshake ServerHello (22), got {}", frame[0]),
        ));
    }
    let record_len = u16::from_be_bytes([frame[3], frame[4]]) as usize;
    if TLS_HEADER_LEN + record_len != frame.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ShadowTLS ServerHello record length mismatch",
        ));
    }
    if frame[5] != TLS_HANDSHAKE_SERVER_HELLO {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected ServerHello handshake type (2), got {}", frame[5]),
        ));
    }
    let hs_len = u32::from_be_bytes([0, frame[6], frame[7], frame[8]]) as usize;
    if TLS_HEADER_LEN + 4 + hs_len != frame.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ShadowTLS ServerHello handshake length mismatch",
        ));
    }
    if frame[9] != 3 || frame[10] != 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "ShadowTLS ServerHello unexpected legacy version {}.{}",
                frame[9], frame[10]
            ),
        ));
    }
    let mut server_random = [0u8; 32];
    server_random.copy_from_slice(&frame[11..43]);
    if server_random == RETRY_REQUEST_RANDOM_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ShadowTLS server sent HelloRetryRequest",
        ));
    }

    let session_id_len = frame[43] as usize;
    if session_id_len != SESSION_ID_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("ShadowTLS expects session_id_len 32, got {session_id_len}"),
        ));
    }

    // Skip session_id (32) + cipher_suite (2) + compression_method (1).
    let mut pos = 44 + session_id_len + 2 + 1;
    if frame.len() < pos {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ShadowTLS ServerHello truncated before extensions",
        ));
    }

    let mut is_tls13 = false;
    if pos < frame.len() {
        if frame.len() < pos + 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ShadowTLS ServerHello truncated extensions length",
            ));
        }
        let ext_total = u16::from_be_bytes([frame[pos], frame[pos + 1]]) as usize;
        pos += 2;
        if pos + ext_total != frame.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ShadowTLS ServerHello extensions length mismatch",
            ));
        }
        while pos < frame.len() {
            if frame.len() < pos + 4 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ShadowTLS ServerHello truncated extension header",
                ));
            }
            let ext_type = u16::from_be_bytes([frame[pos], frame[pos + 1]]);
            let ext_len = u16::from_be_bytes([frame[pos + 2], frame[pos + 3]]) as usize;
            pos += 4;
            if frame.len() < pos + ext_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ShadowTLS ServerHello truncated extension body",
                ));
            }
            if ext_type == TLS_EXT_SUPPORTED_VERSIONS {
                if ext_len != 2 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("supported_versions extension should be 2 bytes, got {ext_len}"),
                    ));
                }
                is_tls13 = frame[pos] == 0x03 && frame[pos + 1] == 0x04;
            }
            pos += ext_len;
        }
    }

    if !is_tls13 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ShadowTLS requires TLS 1.3 ServerHello",
        ));
    }

    Ok(ParsedServerHello { server_random })
}

fn derive_handshake_xor_mask(initial_xor: &Sha256, server_random: &[u8]) -> [u8; 32] {
    let mut hasher = initial_xor.clone();
    hasher.update(server_random);
    hasher.finalize().into()
}

fn apply_handshake_xor_mask(mask: &[u8; 32], payload: &mut [u8]) {
    for (i, byte) in payload.iter_mut().enumerate() {
        *byte ^= mask[i % mask.len()];
    }
}

struct ShadowTlsBridgeState {
    carrier: Option<Box<dyn AsyncReadWrite>>,
    raw_read: Vec<u8>,
    hmac_sr: Option<ShadowTlsHmac>,
    hmac_cd: Option<ShadowTlsHmac>,
    hmac_sd: Option<ShadowTlsHmac>,
    handshake_authed: bool,
}

/// Bridges BoringSSL's TLS 1.3 client handshake over `carrier`, verifying
/// `ServerHello` and authenticating each `0x17` handshake record with
/// `hmac_server_random`, stripping the 4-byte tag, and un-XORing the payload
/// with `SHA256(password || server_random)` so BoringSSL completes certificate,
/// SAN, pin, and `Finished` verification before `carrier` is reclaimed for
/// `ShadowTlsStream`.
struct ShadowTlsHandshakeBridge {
    shared: Arc<Mutex<ShadowTlsBridgeState>>,
    to_boring: VecDeque<u8>,
    initial_hmac: ShadowTlsHmac,
    initial_xor: Sha256,
    server_app_data_xor: Option<[u8; 32]>,
    server_hello_seen: bool,
}

impl ShadowTlsHandshakeBridge {
    fn new(
        shared: Arc<Mutex<ShadowTlsBridgeState>>,
        initial_hmac: ShadowTlsHmac,
        initial_xor: Sha256,
    ) -> Self {
        Self {
            shared,
            to_boring: VecDeque::with_capacity(4096),
            initial_hmac,
            initial_xor,
            server_app_data_xor: None,
            server_hello_seen: false,
        }
    }

    fn copy_to_boring(&mut self, buf: &mut ReadBuf<'_>) -> usize {
        let count = buf.remaining().min(self.to_boring.len());
        if count == 0 {
            return 0;
        }
        let (first, second) = self.to_boring.as_slices();
        let take_first = count.min(first.len());
        buf.put_slice(&first[..take_first]);
        let take_second = count - take_first;
        if take_second > 0 {
            buf.put_slice(&second[..take_second]);
        }
        self.to_boring.drain(..count);
        count
    }

    fn process_next_frame(&mut self) -> io::Result<bool> {
        let frame = {
            let mut state = self.shared.lock();
            if state.raw_read.len() < TLS_HEADER_LEN {
                return Ok(false);
            }
            let payload_len = u16::from_be_bytes([state.raw_read[3], state.raw_read[4]]) as usize;
            let frame_len = TLS_HEADER_LEN + payload_len;
            if state.raw_read.len() < frame_len {
                return Ok(false);
            }
            state.raw_read.drain(..frame_len).collect::<Vec<u8>>()
        };

        let content_type = frame[0];
        let payload_len = frame.len() - TLS_HEADER_LEN;

        if !self.server_hello_seen {
            if content_type == TLS_CONTENT_ALERT {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected TLS alert from ShadowTLS server before ServerHello",
                ));
            }
            let parsed = parse_validated_server_hello(&frame)?;
            let mut hmac_sr = self.initial_hmac.clone();
            hmac_sr.update(&parsed.server_random);
            let mut hmac_cd = hmac_sr.clone();
            hmac_cd.update(b"C");
            let mut hmac_sd = hmac_sr.clone();
            hmac_sd.update(b"S");
            self.server_app_data_xor = Some(derive_handshake_xor_mask(
                &self.initial_xor,
                &parsed.server_random,
            ));
            let mut state = self.shared.lock();
            state.hmac_sr = Some(hmac_sr);
            state.hmac_cd = Some(hmac_cd);
            state.hmac_sd = Some(hmac_sd);
            self.server_hello_seen = true;
            self.to_boring.extend(&frame);
            return Ok(true);
        }

        if content_type == TLS_CONTENT_APPLICATION_DATA {
            if payload_len < HMAC_TAG_LEN + 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "ShadowTLS handshake ApplicationData record too short",
                ));
            }
            let received_hmac = &frame[TLS_HEADER_LEN..TLS_HEADER_LEN + HMAC_TAG_LEN];
            let data_after_hmac = &frame[TLS_HEADER_LEN + HMAC_TAG_LEN..];
            {
                let mut state = self.shared.lock();
                let hmac_sr = state.hmac_sr.as_mut().ok_or_else(|| {
                    io::Error::other("missing ShadowTLS server random HMAC state")
                })?;
                hmac_sr.update(data_after_hmac);
                if !ShadowTlsHmac::authenticates_tag(received_hmac, &hmac_sr.digest()) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid HMAC for ShadowTLS handshake data",
                    ));
                }
                state.handshake_authed = true;
            }
            let xor_mask = self
                .server_app_data_xor
                .as_ref()
                .ok_or_else(|| io::Error::other("missing ShadowTLS server handshake XOR mask"))?;
            let stripped_len = (data_after_hmac.len() as u16).to_be_bytes();
            self.to_boring.extend([
                TLS_CONTENT_APPLICATION_DATA,
                frame[1],
                frame[2],
                stripped_len[0],
                stripped_len[1],
            ]);
            let mut decrypted = data_after_hmac.to_vec();
            apply_handshake_xor_mask(xor_mask, &mut decrypted);
            self.to_boring.extend(decrypted);
            return Ok(true);
        }

        if content_type == TLS_CONTENT_ALERT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected alert frame from ShadowTLS server during handshake",
            ));
        }

        if content_type != TLS_CONTENT_CHANGE_CIPHER_SPEC && content_type != TLS_CONTENT_HANDSHAKE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected TLS record type {content_type} during ShadowTLS handshake"),
            ));
        }

        self.to_boring.extend(&frame);
        Ok(true)
    }
}

impl AsyncRead for ShadowTlsHandshakeBridge {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            if self.copy_to_boring(buf) > 0 {
                return Poll::Ready(Ok(()));
            }

            if self.process_next_frame()? {
                continue;
            }

            let mut tmp = [0u8; 16384];
            let mut read_buf = ReadBuf::new(&mut tmp);
            let filled_len = {
                let mut state = self.shared.lock();
                let Some(carrier) = state.carrier.as_mut() else {
                    return Poll::Ready(Ok(()));
                };
                ready!(Pin::new(carrier).poll_read(cx, &mut read_buf))?;
                read_buf.filled().len()
            };
            if filled_len == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF during ShadowTLS handshake",
                )));
            }
            self.shared
                .lock()
                .raw_read
                .extend_from_slice(&tmp[..filled_len]);
        }
    }
}

impl AsyncWrite for ShadowTlsHandshakeBridge {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut state = self.shared.lock();
        let Some(carrier) = state.carrier.as_mut() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "ShadowTLS handshake bridge already detached",
            )));
        };
        Pin::new(carrier).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.shared.lock();
        let Some(carrier) = state.carrier.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(carrier).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.shared.lock();
        let Some(carrier) = state.carrier.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(carrier).poll_shutdown(cx)
    }
}

async fn connect_shadow_tls_stream(
    carrier: Box<dyn AsyncReadWrite>,
    connector: &crate::tls::TlsConnector,
    server_name: &str,
    password: &str,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    anyhow::ensure!(
        !password.is_empty(),
        "ShadowTLS v3 requires a non-empty password"
    );
    let initial_hmac = ShadowTlsHmac::new(password.as_bytes());
    let mut initial_xor = Sha256::new();
    initial_xor.update(password.as_bytes());
    let (mut cfg, _) = connector.connect_configuration(server_name).await?;
    cfg.set_min_proto_version(Some(boring::ssl::SslVersion::TLS1_3))?;
    cfg.set_max_proto_version(Some(boring::ssl::SslVersion::TLS1_3))?;

    {
        let ssl: &boring::ssl::SslRef = &cfg;
        let state = Box::into_raw(Box::new(ShadowTlsClientHelloState {
            initial_hmac: initial_hmac.clone(),
            sealed: false,
        }));
        let ok = unsafe {
            boring_sys::SSL_set_ex_data(ssl.as_ptr(), shadow_tls_ex_index(), state.cast())
        };
        if ok != 1 {
            drop(unsafe { Box::from_raw(state) });
            anyhow::bail!("ShadowTLS SSL_set_ex_data failed");
        }
        unsafe {
            boring_sys::SSL_set_client_hello_fixup_cb(ssl.as_ptr(), Some(shadow_tls_fixup_cb));
        }
    }

    let shared = Arc::new(Mutex::new(ShadowTlsBridgeState {
        carrier: Some(carrier),
        raw_read: Vec::with_capacity(16384),
        hmac_sr: None,
        hmac_cd: None,
        hmac_sd: None,
        handshake_authed: false,
    }));
    let bridge = ShadowTlsHandshakeBridge::new(Arc::clone(&shared), initial_hmac, initial_xor);
    let tls_stream = match tokio_boring::connect(cfg, server_name, bridge).await {
        Ok(stream) => stream,
        Err(e) => {
            if let Some(cause) = e
                .as_io_error()
                .and_then(crate::proxy::retain_typed_io_error)
            {
                return Err(anyhow::Error::new(cause)
                    .context(format!("ShadowTLS handshake with {server_name} failed")));
            }
            return Err(anyhow::anyhow!(
                "ShadowTLS handshake with {server_name} failed: {e}"
            ));
        }
    };
    drop(tls_stream);

    let mut state = shared.lock();
    anyhow::ensure!(
        state.handshake_authed,
        "ShadowTLS handshake completed without server authentication"
    );
    let carrier = state
        .carrier
        .take()
        .ok_or_else(|| anyhow::anyhow!("missing ShadowTLS carrier stream"))?;
    let hmac_server_data = state
        .hmac_sd
        .take()
        .ok_or_else(|| anyhow::anyhow!("missing ShadowTLS server data HMAC"))?;
    let hmac_client_data = state
        .hmac_cd
        .take()
        .ok_or_else(|| anyhow::anyhow!("missing ShadowTLS client data HMAC"))?;
    let hmac_server_random = state
        .hmac_sr
        .take()
        .ok_or_else(|| anyhow::anyhow!("missing ShadowTLS server random HMAC"))?;
    let remaining = std::mem::take(&mut state.raw_read);
    drop(state);

    let mut stream = ShadowTlsStream::new(
        carrier,
        hmac_server_data,
        hmac_client_data,
        Some(hmac_server_random),
    );
    if !remaining.is_empty() {
        stream.feed_initial_read_data(&remaining)?;
    }
    Ok(Box::new(stream))
}

/// Wraps a Shadowsocks transport stream with ShadowTLS v3 (`plugin: shadow-tls`).
pub(crate) async fn wrap_shadow_tls_plugin(
    node_name: &str,
    carrier: Box<dyn AsyncReadWrite>,
    host: &str,
    password: &str,
    connect_timeout: Duration,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    let tls_opts = TlsOptions {
        enabled: true,
        sni: Some(host.to_string()),
        ..Default::default()
    };
    wrap_shadow_tls_plugin_with_tls(
        node_name,
        carrier,
        &tls_opts,
        host,
        password,
        connect_timeout,
    )
    .await
}

async fn wrap_shadow_tls_plugin_with_tls(
    node_name: &str,
    carrier: Box<dyn AsyncReadWrite>,
    tls_opts: &TlsOptions,
    host: &str,
    password: &str,
    connect_timeout: Duration,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    let connector =
        crate::tls::build_connector_from_tls(node_name, tls_opts, None, false, false, true)?;
    tokio::time::timeout(
        connect_timeout,
        connect_shadow_tls_stream(carrier, &connector, host, password),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "ShadowTLS handshake timeout"))?
}

#[async_trait]
impl TcpOutbound for ShadowTlsHandler {
    async fn dial(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        node.validate_protocol()?;
        let addr = format!("{}:{}", node.host(), node.port);
        debug!(
            "ShadowTLS: connecting to {} (SNI {})",
            addr,
            node.tls_server_name()
        );
        let tcp = crate::dialer::OutboundDialer::from_node(node, connect_timeout)
            .connect_proxy_tcp(&addr)
            .await?;
        crate::runtime::flow_observation::milestone(
            crate::runtime::flow_observation::Milestone::TransportReady,
        );
        Self::dial_carrier(
            node,
            Box::new(tcp),
            target,
            target_domain,
            connect_timeout,
            true,
        )
        .await
    }

    async fn dial_with_tcp(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        server: TcpStream,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        crate::runtime::flow_observation::milestone(
            crate::runtime::flow_observation::Milestone::TransportReady,
        );
        Self::dial_carrier(
            node,
            Box::new(server),
            target,
            target_domain,
            connect_timeout,
            true,
        )
        .await
    }

    async fn dial_over(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        carrier: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        target_domain: Option<&str>,
        options: TunnelDialOptions,
    ) -> anyhow::Result<ProxyStream> {
        Self::dial_carrier(
            runtime.node.as_ref(),
            carrier,
            target,
            target_domain,
            options.connect_timeout,
            false,
        )
        .await
    }
}

#[async_trait]
impl ProbeableOutbound for ShadowTlsHandler {}
