//! ShadowTLS v3 server inbound.
//!
//! 1. Reads the initial TLS ClientHello and checks the 4-byte HMAC-SHA1 tag at
//!    `body[67..71]` (`SESSION_ID_OFFSET + 28..32`).
//! 2. Unauthenticated probes are spliced transparently to `handshake_dest`.
//! 3. Authenticated clients complete a genuine TLS 1.3 handshake with
//!    `handshake_dest` (including HelloRetryRequest support and arbitrary
//!    record splitting; server `APPLICATION_DATA` records are XOR-masked with
//!    `SHA256(password || server_random)` and prefixed with 4-byte `hmac_sr`),
//!    then transition into ShadowTLS v3 HMAC-authenticated data framing forwarded
//!    to `inner_dest` (e.g., a local `ss` or `snell` inbound).

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hmac::{Hmac, KeyInit as _, Mac as _};
use honk_config::inbound::{ShadowTlsInboundConfig, WildcardSni};
use sha1::Sha1;
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

const TLS_HEADER_LEN: usize = 5;
const TLS_CONTENT_CHANGE_CIPHER_SPEC: u8 = 0x14;
const TLS_CONTENT_ALERT: u8 = 0x15;
const TLS_CONTENT_HANDSHAKE: u8 = 0x16;
const TLS_CONTENT_APPLICATION_DATA: u8 = 0x17;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const TLS_HANDSHAKE_SERVER_HELLO: u8 = 0x02;
const SESSION_ID_OFFSET: usize = 39;
const SESSION_ID_LEN: usize = 32;
const MAX_TLS_RECORD_LEN: usize = 16 * 1024 + 256;
const MAX_WRITE_PAYLOAD_LEN: usize = 16 * 1024 - 4;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// RFC 8446 §4.1.3 HelloRetryRequest magic `server_random`
/// (`SHA-256("HelloRetryRequest")`).
const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum HandshakeTarget {
    /// Operator-configured static target (`default_handshake` or `handshake_for_server_name`).
    Configured(Arc<str>),
    /// Client-supplied wildcard SNI hostname (strictly validated DNS name, port 443,
    /// resolved and filtered against non-public IPs before dialing).
    WildcardSni(String),
}

#[derive(Clone)]
struct ShadowTlsPolicy {
    passwords: Arc<Vec<(String, String)>>,
    default_handshake: Option<Arc<str>>,
    handshake_for_server_name: Arc<HashMap<String, Arc<str>>>,
    strict_mode: bool,
    wildcard_sni: WildcardSni,
    inner_dest: Arc<str>,
}

impl ShadowTlsPolicy {
    fn resolve_handshake_dest(&self, sni: Option<&str>, authed: bool) -> Option<HandshakeTarget> {
        if let Some(name) = sni.map(str::trim).filter(|s| !s.is_empty()) {
            let key = name.to_ascii_lowercase();
            if let Some(target) = self.handshake_for_server_name.get(&key) {
                return Some(HandshakeTarget::Configured(Arc::clone(target)));
            }
            if matches!(self.wildcard_sni, WildcardSni::All)
                || (authed && matches!(self.wildcard_sni, WildcardSni::Authed))
            {
                if is_valid_wildcard_sni(&key) {
                    return Some(HandshakeTarget::WildcardSni(key));
                }
                debug!(sni = %key, "shadowtls rejected invalid wildcard SNI hostname");
            }
        }
        self.default_handshake
            .as_ref()
            .map(|d| HandshakeTarget::Configured(Arc::clone(d)))
    }
}

/// Validate a client-supplied wildcard SNI strictly as an RFC 1035/1123 public DNS hostname.
///
/// Rejects IP literals, ports/colons, control characters, single-label hostnames,
/// trailing/leading dots, empty labels, labels >63 bytes, total length >253 bytes,
/// and all-numeric TLDs.
fn is_valid_wildcard_sni(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.parse::<IpAddr>().is_ok() {
        return false;
    }
    if host.contains(':') || !host.contains('.') {
        return false;
    }
    let mut last_label = "";
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return false;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return false;
        }
        last_label = label;
    }
    // Reject all-numeric TLDs (blocks decimal/octal IPv4 literals like 127.0.0.1 or 0177.0.0.1).
    last_label.bytes().any(|b| b.is_ascii_alphabetic())
}

/// Returns `true` only for globally routable public IP addresses.
///
/// Rejects loopback, RFC 1918 private, link-local, CGNAT (100.64.0.0/10),
/// ULA (fc00::/7), unspecified, multicast, broadcast, documentation,
/// benchmarking, reserved, and IPv4-mapped IPv6 encodings of any non-public IPv4.
fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if o[0] == 0 // 0.0.0.0/8 ("this network", includes 0.0.0.0)
                || v4.is_loopback() // 127.0.0.0/8
                || v4.is_private() // 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
                || v4.is_link_local() // 169.254.0.0/16 (cloud IMDS)
                || v4.is_multicast() // 224.0.0.0/4
                || v4.is_broadcast() // 255.255.255.255
                || v4.is_documentation() // 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
                || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // 100.64.0.0/10 CGNAT
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF protocol
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 benchmarking
                || o[0] >= 240
            // 240.0.0.0/4 reserved
            {
                return false;
            }
            true
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_ip(IpAddr::V4(v4));
            }
            let s = v6.segments();
            // Only global unicast 2000::/3 is publicly routable; this excludes
            // ::, ::1, ::/96, 100::/64, 64:ff9b::/96, fc00::/7 (ULA), fe80::/10
            // (link-local), fec0::/10 (site-local), and ff00::/8 (multicast).
            if (s[0] & 0xe000) != 0x2000 {
                return false;
            }
            // Exclude special-purpose allocations inside 2000::/3:
            // - 2001:db8::/32 (documentation)
            // - 2001:2::/48 (benchmarking)
            // - 2001:0::/32 (Teredo)
            // - 2002::/16 (6to4, can embed private IPv4)
            if (s[0] == 0x2001 && s[1] == 0x0db8)
                || (s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0x0000)
                || (s[0] == 0x2001 && s[1] == 0x0000)
                || s[0] == 0x2002
            {
                return false;
            }
            true
        }
    }
}

/// Fail-closed check over resolved wildcard SNI addresses: rejects if empty or
/// if any resolved IP is non-public.
fn validate_resolved_addrs(addrs: Vec<SocketAddr>) -> io::Result<Vec<SocketAddr>> {
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "shadowtls wildcard_sni resolved to no addresses",
        ));
    }
    if let Some(blocked) = addrs.iter().find(|addr| !is_public_ip(addr.ip())) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "shadowtls wildcard_sni blocked non-public resolved IP {}",
                blocked.ip()
            ),
        ));
    }
    Ok(addrs)
}

async fn resolve_public_wildcard_addrs(host: &str) -> io::Result<Vec<SocketAddr>> {
    if !is_valid_wildcard_sni(host) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "shadowtls invalid wildcard_sni hostname",
        ));
    }
    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host, 443)).await?.collect();
    validate_resolved_addrs(resolved)
}

async fn connect_handshake_target(target: &HandshakeTarget) -> io::Result<TcpStream> {
    match target {
        HandshakeTarget::Configured(dest) => {
            let stream = TcpStream::connect(dest.as_ref()).await?;
            let _ = stream.set_nodelay(true);
            Ok(stream)
        }
        HandshakeTarget::WildcardSni(host) => {
            let addrs = resolve_public_wildcard_addrs(host).await?;
            let mut last_err = None;
            for addr in addrs {
                match TcpStream::connect(addr).await {
                    Ok(stream) => {
                        let _ = stream.set_nodelay(true);
                        return Ok(stream);
                    }
                    Err(err) => last_err = Some(err),
                }
            }
            Err(last_err.unwrap_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "shadowtls wildcard_sni resolved to no reachable public address",
                )
            }))
        }
    }
}

fn constant_time_eq_4(a: &[u8], b: &[u8; 4]) -> bool {
    if a.len() != 4 {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Clone)]
struct StlsHmac {
    mac: Hmac<Sha1>,
}

impl StlsHmac {
    fn new(key: &[u8]) -> Self {
        Self {
            mac: Hmac::<Sha1>::new_from_slice(key).expect("HMAC-SHA1 accepts any key"),
        }
    }

    fn update(&mut self, data: &[u8]) {
        self.mac.update(data);
    }

    fn digest(&self) -> [u8; 4] {
        let out = self.mac.clone().finalize().into_bytes();
        [out[0], out[1], out[2], out[3]]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TlsRecord {
    content_type: u8,
    version: [u8; 2],
    payload: Vec<u8>,
}

impl TlsRecord {
    async fn write_to<W: AsyncWrite + Unpin>(&self, w: &mut W) -> io::Result<()> {
        let len = u16::try_from(self.payload.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "TLS record overflow"))?;
        let mut hdr = [0u8; TLS_HEADER_LEN];
        hdr[0] = self.content_type;
        hdr[1] = self.version[0];
        hdr[2] = self.version[1];
        hdr[3..5].copy_from_slice(&len.to_be_bytes());
        w.write_all(&hdr).await?;
        w.write_all(&self.payload).await?;
        Ok(())
    }
}

/// Cancel-safe TLS record reader backed by an internal byte buffer so it can be
/// polled inside `tokio::select!` without losing partial record bytes.
struct TlsRecordReader {
    buf: Vec<u8>,
}

impl TlsRecordReader {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(4096),
        }
    }

    async fn read_record<R: AsyncRead + Unpin>(&mut self, r: &mut R) -> io::Result<TlsRecord> {
        loop {
            if self.buf.len() >= TLS_HEADER_LEN {
                let rlen = u16::from_be_bytes([self.buf[3], self.buf[4]]) as usize;
                if rlen > MAX_TLS_RECORD_LEN {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "shadowtls oversized TLS record",
                    ));
                }
                let total = TLS_HEADER_LEN + rlen;
                if self.buf.len() >= total {
                    let content_type = self.buf[0];
                    let version = [self.buf[1], self.buf[2]];
                    let payload = self.buf[TLS_HEADER_LEN..total].to_vec();
                    self.buf.drain(..total);
                    return Ok(TlsRecord {
                        content_type,
                        version,
                        payload,
                    });
                }
            }
            let mut tmp = [0u8; 4096];
            let n = r.read(&mut tmp).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF while reading TLS record",
                ));
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandshakePhase {
    /// Sent ClientHello #1 to handshake server; waiting for ServerHello or HelloRetryRequest.
    AwaitingServerHello,
    /// Received HelloRetryRequest from server and forwarded to client;
    /// relaying optional CCS and waiting for client's 2nd ClientHello.
    AwaitingSecondClientHello,
    /// Forwarded client's 2nd ClientHello to server; waiting for real ServerHello.
    AwaitingRealServerHello,
    /// Real ServerHello forwarded and keys derived; bidirectionally relaying
    /// server encrypted handshake records (XOR + hmac_sr) and client handshake records
    /// until client sends its first hmac_cd-authenticated ShadowTLS v3 data frame.
    RelayingEncryptedFlight,
}

struct HandshakeOutcome {
    hmac_cd: StlsHmac,
    hmac_sd: StlsHmac,
    first_client_payload: Vec<u8>,
    client_reader: TlsRecordReader,
}

async fn run_tls13_handshake<CR, CW, SR, SW>(
    c_r: &mut CR,
    c_w: &mut CW,
    s_r: &mut SR,
    s_w: &mut SW,
    password: &str,
    strict_mode: bool,
    timeout: Duration,
) -> io::Result<HandshakeOutcome>
where
    CR: AsyncRead + Unpin,
    CW: AsyncWrite + Unpin,
    SR: AsyncRead + Unpin,
    SW: AsyncWrite + Unpin,
{
    tokio::time::timeout(
        timeout,
        run_tls13_handshake_inner(c_r, c_w, s_r, s_w, password, strict_mode),
    )
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "shadowtls TLS 1.3 handshake timed out",
        )
    })?
}

async fn run_tls13_handshake_inner<CR, CW, SR, SW>(
    c_r: &mut CR,
    c_w: &mut CW,
    s_r: &mut SR,
    s_w: &mut SW,
    password: &str,
    strict_mode: bool,
) -> io::Result<HandshakeOutcome>
where
    CR: AsyncRead + Unpin,
    CW: AsyncWrite + Unpin,
    SR: AsyncRead + Unpin,
    SW: AsyncWrite + Unpin,
{
    let mut phase = HandshakePhase::AwaitingServerHello;
    let mut client_reader = TlsRecordReader::new();
    let mut server_reader = TlsRecordReader::new();
    let mut hmac_sr: Option<StlsHmac> = None;
    let mut hmac_cd: Option<StlsHmac> = None;
    let mut hmac_sd: Option<StlsHmac> = None;
    let mut xor_mask: Option<[u8; 32]> = None;
    let mut saw_server_app_data = false;
    let mut server_eof = false;

    loop {
        tokio::select! {
            res = server_reader.read_record(s_r), if !server_eof => {
                let rec = match res {
                    Ok(rec) => rec,
                    Err(err)
                        if err.kind() == io::ErrorKind::UnexpectedEof
                            && phase == HandshakePhase::RelayingEncryptedFlight
                            && saw_server_app_data =>
                    {
                        server_eof = true;
                        continue;
                    }
                    Err(err) => return Err(err),
                };
                match phase {
                    HandshakePhase::AwaitingServerHello
                    | HandshakePhase::AwaitingRealServerHello => match rec.content_type {
                        TLS_CONTENT_HANDSHAKE => {
                            if rec.payload.len() >= 38
                                && rec.payload[0] == TLS_HANDSHAKE_SERVER_HELLO
                            {
                                let sr: [u8; 32] = rec.payload[6..38]
                                    .try_into()
                                    .expect("32-byte server_random");
                                if sr == HRR_RANDOM {
                                    if phase == HandshakePhase::AwaitingRealServerHello {
                                        return Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            "shadowtls server sent duplicate HelloRetryRequest",
                                        ));
                                    }
                                    rec.write_to(c_w).await?;
                                    phase = HandshakePhase::AwaitingSecondClientHello;
                                    continue;
                                }
                                if strict_mode && !server_hello_is_tls13(&rec.payload) {
                                    return Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "shadowtls strict_mode rejected non-TLS 1.3 ServerHello",
                                    ));
                                }
                                let mut sr_mac = StlsHmac::new(password.as_bytes());
                                sr_mac.update(&sr);
                                let mut cd_mac = sr_mac.clone();
                                cd_mac.update(b"C");
                                let mut sd_mac = sr_mac.clone();
                                sd_mac.update(b"S");

                                let mut sha = Sha256::new();
                                sha.update(password.as_bytes());
                                sha.update(sr);
                                let mask: [u8; 32] = sha.finalize().into();

                                hmac_sr = Some(sr_mac);
                                hmac_cd = Some(cd_mac);
                                hmac_sd = Some(sd_mac);
                                xor_mask = Some(mask);
                                rec.write_to(c_w).await?;
                                phase = HandshakePhase::RelayingEncryptedFlight;
                            } else {
                                rec.write_to(c_w).await?;
                            }
                        }
                        TLS_CONTENT_CHANGE_CIPHER_SPEC => {
                            rec.write_to(c_w).await?;
                        }
                        TLS_CONTENT_ALERT => {
                            let _ = rec.write_to(c_w).await;
                            return Err(io::Error::new(
                                io::ErrorKind::ConnectionAborted,
                                "shadowtls handshake server sent TLS alert",
                            ));
                        }
                        _ => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "shadowtls unexpected server record before ServerHello",
                            ));
                        }
                    },
                    HandshakePhase::AwaitingSecondClientHello => match rec.content_type {
                        TLS_CONTENT_CHANGE_CIPHER_SPEC => {
                            rec.write_to(c_w).await?;
                        }
                        TLS_CONTENT_ALERT => {
                            let _ = rec.write_to(c_w).await;
                            return Err(io::Error::new(
                                io::ErrorKind::ConnectionAborted,
                                "shadowtls handshake server sent TLS alert after HRR",
                            ));
                        }
                        _ => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "shadowtls unexpected server record while awaiting second ClientHello",
                            ));
                        }
                    },
                    HandshakePhase::RelayingEncryptedFlight => match rec.content_type {
                        TLS_CONTENT_APPLICATION_DATA => {
                            saw_server_app_data = true;
                            let mut payload = rec.payload;
                            if let Some(mask) = &xor_mask {
                                for (i, b) in payload.iter_mut().enumerate() {
                                    *b ^= mask[i % 32];
                                }
                            }
                            let sr_mac = hmac_sr
                                .as_mut()
                                .expect("hmac_sr initialized after ServerHello");
                            sr_mac.update(&payload);
                            let tag = sr_mac.digest();
                            let new_len = u16::try_from(payload.len() + 4).map_err(|_| {
                                io::Error::new(io::ErrorKind::InvalidData, "record overflow")
                            })?;
                            let mut out = Vec::with_capacity(TLS_HEADER_LEN + 4 + payload.len());
                            out.extend_from_slice(&[TLS_CONTENT_APPLICATION_DATA, 0x03, 0x03]);
                            out.extend_from_slice(&new_len.to_be_bytes());
                            out.extend_from_slice(&tag);
                            out.extend_from_slice(&payload);
                            c_w.write_all(&out).await?;
                        }
                        TLS_CONTENT_ALERT => {
                            let _ = rec.write_to(c_w).await;
                            return Err(io::Error::new(
                                io::ErrorKind::ConnectionAborted,
                                "shadowtls handshake server sent TLS alert",
                            ));
                        }
                        _ => {
                            rec.write_to(c_w).await?;
                        }
                    },
                }
            }
            res = client_reader.read_record(c_r) => {
                let rec = res?;
                if rec.content_type == TLS_CONTENT_ALERT {
                    if !server_eof {
                        let _ = rec.write_to(s_w).await;
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "shadowtls client sent TLS alert during handshake",
                    ));
                }
                match phase {
                    HandshakePhase::AwaitingSecondClientHello => {
                        rec.write_to(s_w).await?;
                        if rec.content_type == TLS_CONTENT_HANDSHAKE
                            && rec.payload.first() == Some(&TLS_HANDSHAKE_CLIENT_HELLO)
                        {
                            phase = HandshakePhase::AwaitingRealServerHello;
                        }
                    }
                    HandshakePhase::RelayingEncryptedFlight => {
                        if rec.content_type == TLS_CONTENT_APPLICATION_DATA
                            && rec.payload.len() >= 4
                            && let Some(base_cd) = hmac_cd.as_ref()
                        {
                            let received_tag = &rec.payload[..4];
                            let payload = &rec.payload[4..];
                            let mut candidate = base_cd.clone();
                            candidate.update(payload);
                            let expected_tag = candidate.digest();
                            if constant_time_eq_4(received_tag, &expected_tag) {
                                candidate.update(&expected_tag);
                                return Ok(HandshakeOutcome {
                                    hmac_cd: candidate,
                                    hmac_sd: hmac_sd
                                        .expect("hmac_sd initialized after ServerHello"),
                                    first_client_payload: payload.to_vec(),
                                    client_reader,
                                });
                            }
                        }
                        if !server_eof && rec.write_to(s_w).await.is_err() {
                            if saw_server_app_data {
                                server_eof = true;
                            } else {
                                return Err(io::Error::new(
                                    io::ErrorKind::BrokenPipe,
                                    "shadowtls handshake server closed before encrypted flight",
                                ));
                            }
                        }
                    }
                    HandshakePhase::AwaitingServerHello
                    | HandshakePhase::AwaitingRealServerHello => {
                        rec.write_to(s_w).await?;
                    }
                }
            }
        }
    }
}

pub async fn spawn(
    cfg: ShadowTlsInboundConfig,
    listen: SocketAddr,
) -> anyhow::Result<JoinHandle<()>> {
    let passwords: Arc<Vec<(String, String)>> = Arc::new(
        cfg.effective_users()
            .into_iter()
            .map(|u| (u.name, u.credential))
            .collect(),
    );
    if passwords.is_empty() {
        anyhow::bail!("shadowtls inbound requires at least one password/user");
    }
    let resolved_handshake = cfg.effective_handshake_dest();
    if cfg.wildcard_sni != WildcardSni::All && resolved_handshake.is_none() {
        anyhow::bail!("shadowtls inbound requires handshake/handshake_dest");
    }
    if cfg.wildcard_sni == WildcardSni::All {
        warn!(
            inbound = %cfg.tag,
            "shadowtls inbound configured with wildcard_sni = all; unauthenticated probes will trigger outbound DNS+TCP connections to client-supplied SNI (restricted to public IPs)"
        );
    }
    let default_handshake = resolved_handshake.map(Arc::<str>::from);
    let mut sni_map = HashMap::new();
    for (sni, hs) in &cfg.handshake_for_server_name {
        if let Some(hp) = hs.to_host_port() {
            sni_map.insert(sni.trim().to_ascii_lowercase(), Arc::<str>::from(hp));
        }
    }
    let inner_dest = Arc::<str>::from(
        cfg.inner_dest
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("shadowtls inbound requires inner_dest"))?,
    );
    let policy = ShadowTlsPolicy {
        passwords,
        default_handshake,
        handshake_for_server_name: Arc::new(sni_map),
        strict_mode: cfg.strict_mode,
        wildcard_sni: cfg.wildcard_sni,
        inner_dest,
    };

    let listener = crate::bind_tcp_listener(listen).await?;
    let name = cfg.tag.clone();

    Ok(tokio::spawn(async move {
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(pair) => pair,
                Err(err) => {
                    debug!(inbound = %name, error = %err, "shadowtls accept error");
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            let policy = policy.clone();
            let name = name.clone();
            tokio::spawn(async move {
                if let Err(err) = handle_client(stream, &policy).await {
                    debug!(inbound = %name, %peer, error = %err, "shadowtls client ended");
                }
            });
        }
    }))
}

async fn handle_client(mut client: TcpStream, policy: &ShadowTlsPolicy) -> io::Result<()> {
    let mut header = [0u8; TLS_HEADER_LEN];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut header))
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "shadowtls ClientHello header timed out",
            )
        })??;
    let body_len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if header[0] != TLS_CONTENT_HANDSHAKE || body_len == 0 || body_len > MAX_TLS_RECORD_LEN {
        let Some(dest) = policy.default_handshake.as_ref() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "shadowtls non-TLS connection with no default handshake",
            ));
        };
        let target = HandshakeTarget::Configured(Arc::clone(dest));
        return splice_fallback(client, &header, &target).await;
    }
    let mut body = vec![0u8; body_len];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut body))
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "shadowtls ClientHello body timed out",
            )
        })??;

    let mut ch_record = Vec::with_capacity(TLS_HEADER_LEN + body_len);
    ch_record.extend_from_slice(&header);
    ch_record.extend_from_slice(&body);

    let (sni, supports_tls13) = inspect_client_hello(&body);

    let matched_pw = if body.len() >= SESSION_ID_OFFSET + SESSION_ID_LEN
        && body[0] == TLS_HANDSHAKE_CLIENT_HELLO
        && body[38] == SESSION_ID_LEN as u8
    {
        let received = &body[67..71];
        let mut zeroed = body.clone();
        zeroed[67..71].fill(0);
        policy.passwords.iter().find_map(|(uname, pw)| {
            let mut check = StlsHmac::new(pw.as_bytes());
            check.update(&zeroed);
            if constant_time_eq_4(received, &check.digest()) {
                debug!(user = %uname, "shadowtls user authenticated");
                Some(pw.as_str())
            } else {
                None
            }
        })
    } else {
        None
    };

    let Some(password) = matched_pw else {
        let Some(target) = policy.resolve_handshake_dest(sni.as_deref(), false) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "shadowtls missing handshake destination for probe",
            ));
        };
        return splice_fallback(client, &ch_record, &target).await;
    };
    if policy.strict_mode && !supports_tls13 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "shadowtls strict_mode requires TLS 1.3 ClientHello",
        ));
    }
    let Some(handshake_target) = policy.resolve_handshake_dest(sni.as_deref(), true) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "shadowtls missing handshake destination",
        ));
    };

    // Proxy the real TLS 1.3 handshake with `handshake_target` and tag its
    // server APPLICATION_DATA records with `hmac_sr` + XOR mask.
    let mut hs_remote = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        connect_handshake_target(&handshake_target),
    )
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "shadowtls handshake destination connect timed out",
        )
    })??;
    tokio::time::timeout(HANDSHAKE_TIMEOUT, hs_remote.write_all(&ch_record))
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "shadowtls ClientHello forward timed out",
            )
        })??;

    let (mut c_r, mut c_w) = client.into_split();
    let (mut s_r, mut s_w) = hs_remote.into_split();
    let outcome = run_tls13_handshake(
        &mut c_r,
        &mut c_w,
        &mut s_r,
        &mut s_w,
        password,
        policy.strict_mode,
        HANDSHAKE_TIMEOUT,
    )
    .await?;
    drop((s_r, s_w));

    let HandshakeOutcome {
        mut hmac_cd,
        mut hmac_sd,
        first_client_payload,
        mut client_reader,
    } = outcome;

    let inner = TcpStream::connect(policy.inner_dest.as_ref()).await?;
    let _ = inner.set_nodelay(true);
    let (mut i_r, mut i_w) = inner.into_split();
    if !first_client_payload.is_empty() {
        i_w.write_all(&first_client_payload).await?;
    }

    // Client -> Inner: unwrap HMAC-tagged AppData records.
    let c2i = async move {
        while let Ok(rec) = client_reader.read_record(&mut c_r).await {
            if rec.content_type == TLS_CONTENT_ALERT {
                break;
            }
            if rec.content_type != TLS_CONTENT_APPLICATION_DATA || rec.payload.len() < 4 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "shadowtls unexpected record in client data stream",
                ));
            }
            let received_tag = &rec.payload[..4];
            let payload = &rec.payload[4..];
            let mut candidate = hmac_cd.clone();
            candidate.update(payload);
            let expected_tag = candidate.digest();
            if !constant_time_eq_4(received_tag, &expected_tag) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "shadowtls client data HMAC verification failed",
                ));
            }
            candidate.update(&expected_tag);
            hmac_cd = candidate;
            i_w.write_all(payload).await?;
        }
        let _ = i_w.shutdown().await;
        Ok::<(), io::Error>(())
    };

    // Inner -> Client: wrap plaintext in HMAC-tagged TLS APPLICATION_DATA records.
    let i2c = async move {
        let mut buf = vec![0u8; MAX_WRITE_PAYLOAD_LEN];
        let mut out = Vec::with_capacity(MAX_WRITE_PAYLOAD_LEN + TLS_HEADER_LEN + 4);
        loop {
            let n = i_r.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            let payload = &buf[..n];
            hmac_sd.update(payload);
            let tag = hmac_sd.digest();
            hmac_sd.update(&tag);
            let frame_len = (n + 4) as u16;
            out.clear();
            out.extend_from_slice(&[TLS_CONTENT_APPLICATION_DATA, 0x03, 0x03]);
            out.extend_from_slice(&frame_len.to_be_bytes());
            out.extend_from_slice(&tag);
            out.extend_from_slice(payload);
            c_w.write_all(&out).await?;
        }
        let _ = c_w.shutdown().await;
        Ok::<(), io::Error>(())
    };

    let _ = tokio::try_join!(c2i, i2c);
    Ok(())
}

async fn splice_fallback(
    mut client: TcpStream,
    initial: &[u8],
    target: &HandshakeTarget,
) -> io::Result<()> {
    let mut remote = connect_handshake_target(target).await?;
    remote.write_all(initial).await?;
    let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
    Ok(())
}

/// Inspect TLS ClientHello handshake body for `(sni, supports_tls13)`.
fn inspect_client_hello(body: &[u8]) -> (Option<String>, bool) {
    if body.len() < 40 || body[0] != TLS_HANDSHAKE_CLIENT_HELLO {
        return (None, false);
    }
    let mut pos = 38;
    let sid_len = body[pos] as usize;
    pos += 1;
    if pos + sid_len + 2 > body.len() {
        return (None, false);
    }
    pos += sid_len;
    let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if pos + cs_len + 1 > body.len() {
        return (None, false);
    }
    pos += cs_len;
    let comp_len = body[pos] as usize;
    pos += 1;
    if pos + comp_len + 2 > body.len() {
        return (None, false);
    }
    pos += comp_len;
    let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(body.len());

    let mut sni = None;
    let mut tls13 = false;
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        let ext_data = &body[pos..pos + ext_len];
        if ext_type == 0x0000 && sni.is_none() && ext_data.len() >= 5 {
            let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
            let list_end = (2 + list_len).min(ext_data.len());
            let mut ep = 2;
            while ep + 3 <= list_end {
                let kind = ext_data[ep];
                let name_len = u16::from_be_bytes([ext_data[ep + 1], ext_data[ep + 2]]) as usize;
                ep += 3;
                if ep + name_len > list_end {
                    break;
                }
                if kind == 0x00
                    && let Ok(host) = std::str::from_utf8(&ext_data[ep..ep + name_len])
                    && !host.is_empty()
                {
                    sni = Some(host.to_owned());
                    break;
                }
                ep += name_len;
            }
        } else if ext_type == 0x002b && ext_data.len() >= 3 {
            let vlen = ext_data[0] as usize;
            let vslice = &ext_data[1..(1 + vlen).min(ext_data.len())];
            if vslice.as_chunks::<2>().0.contains(&[0x03, 0x04]) {
                tls13 = true;
            }
        }
        pos += ext_len;
    }
    (sni, tls13)
}

fn server_hello_is_tls13(body: &[u8]) -> bool {
    if body.len() < 42 || body[0] != TLS_HANDSHAKE_SERVER_HELLO {
        return false;
    }
    let mut pos = 38;
    let sid_len = body[pos] as usize;
    pos += 1;
    if pos + sid_len + 3 > body.len() {
        return false;
    }
    pos += sid_len + 3; // cipher_suite (2) + compression (1)
    if pos + 2 > body.len() {
        return false;
    }
    let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(body.len());
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x002b && ext_len == 2 && body[pos..pos + 2] == [0x03, 0x04] {
            return true;
        }
        pos += ext_len;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_client_hello(sni: Option<&str>, tls13: bool) -> Vec<u8> {
        let mut exts = Vec::new();
        if let Some(host) = sni {
            let hb = host.as_bytes();
            let entry_len = 1 + 2 + hb.len();
            let list_len = 2 + entry_len;
            exts.extend_from_slice(&0x0000u16.to_be_bytes());
            exts.extend_from_slice(&(list_len as u16).to_be_bytes());
            exts.extend_from_slice(&(entry_len as u16).to_be_bytes());
            exts.push(0x00);
            exts.extend_from_slice(&(hb.len() as u16).to_be_bytes());
            exts.extend_from_slice(hb);
        }
        if tls13 {
            exts.extend_from_slice(&0x002bu16.to_be_bytes());
            exts.extend_from_slice(&3u16.to_be_bytes());
            exts.push(2);
            exts.extend_from_slice(&[0x03, 0x04]);
        }
        let mut body = Vec::new();
        body.push(TLS_HANDSHAKE_CLIENT_HELLO);
        body.extend_from_slice(&[0, 0, 0]);
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0x11; 32]);
        body.push(32);
        body.extend_from_slice(&[0x22; 32]);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let msg_len = (body.len() - 4) as u32;
        body[1..4].copy_from_slice(&msg_len.to_be_bytes()[1..4]);
        body
    }

    fn synthetic_server_hello(server_random: [u8; 32], tls13: bool) -> TlsRecord {
        let mut exts = Vec::new();
        if tls13 {
            exts.extend_from_slice(&0x002bu16.to_be_bytes());
            exts.extend_from_slice(&2u16.to_be_bytes());
            exts.extend_from_slice(&[0x03, 0x04]);
        }
        let mut body = Vec::new();
        body.push(TLS_HANDSHAKE_SERVER_HELLO);
        body.extend_from_slice(&[0, 0, 0]);
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&server_random);
        body.push(32);
        body.extend_from_slice(&[0x33; 32]);
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(0);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let msg_len = (body.len() - 4) as u32;
        body[1..4].copy_from_slice(&msg_len.to_be_bytes()[1..4]);
        TlsRecord {
            content_type: TLS_CONTENT_HANDSHAKE,
            version: [0x03, 0x03],
            payload: body,
        }
    }

    fn build_client_stls_frame(hmac_cd: &mut StlsHmac, payload: &[u8]) -> TlsRecord {
        hmac_cd.update(payload);
        let tag = hmac_cd.digest();
        hmac_cd.update(&tag);
        let mut framed = Vec::with_capacity(4 + payload.len());
        framed.extend_from_slice(&tag);
        framed.extend_from_slice(payload);
        TlsRecord {
            content_type: TLS_CONTENT_APPLICATION_DATA,
            version: [0x03, 0x03],
            payload: framed,
        }
    }

    fn verify_and_unmask_server_app_data(
        rec: &TlsRecord,
        hmac_sr: &mut StlsHmac,
        xor_mask: &[u8; 32],
    ) -> Vec<u8> {
        assert_eq!(rec.content_type, TLS_CONTENT_APPLICATION_DATA);
        assert!(rec.payload.len() >= 4);
        let tag = &rec.payload[..4];
        let masked = &rec.payload[4..];
        hmac_sr.update(masked);
        assert_eq!(tag, hmac_sr.digest().as_slice());
        let mut plain = masked.to_vec();
        for (i, b) in plain.iter_mut().enumerate() {
            *b ^= xor_mask[i % 32];
        }
        plain
    }

    #[test]
    fn client_hello_sni_and_policy_routing() {
        let ch = synthetic_client_hello(Some("Example.COM"), true);
        let (sni, tls13) = inspect_client_hello(&ch);
        assert_eq!(sni.as_deref(), Some("Example.COM"));
        assert!(tls13);

        let mut map = HashMap::new();
        map.insert("example.com".into(), Arc::from("93.184.216.34:443"));
        let policy = ShadowTlsPolicy {
            passwords: Arc::new(vec![("u".into(), "pw".into())]),
            default_handshake: Some(Arc::from("fallback.example:443")),
            handshake_for_server_name: Arc::new(map),
            strict_mode: true,
            wildcard_sni: WildcardSni::Authed,
            inner_dest: Arc::from("127.0.0.1:8388"),
        };

        assert_eq!(
            policy.resolve_handshake_dest(Some("Example.COM"), false),
            Some(HandshakeTarget::Configured(Arc::from("93.184.216.34:443")))
        );
        assert_eq!(
            policy.resolve_handshake_dest(Some("wild.org"), false),
            Some(HandshakeTarget::Configured(Arc::from(
                "fallback.example:443"
            )))
        );
        assert_eq!(
            policy.resolve_handshake_dest(Some("wild.org"), true),
            Some(HandshakeTarget::WildcardSni("wild.org".into()))
        );
    }

    #[tokio::test]
    async fn handshake_relays_small_split_records_without_truncation() {
        let password = "secret-password";
        let server_random = [0x42u8; 32];
        let (client_end, proxy_client_end) = tokio::io::duplex(64 * 1024);
        let (proxy_server_end, server_end) = tokio::io::duplex(64 * 1024);

        let proxy_task = tokio::spawn(async move {
            let (mut c_r, mut c_w) = tokio::io::split(proxy_client_end);
            let (mut s_r, mut s_w) = tokio::io::split(proxy_server_end);
            run_tls13_handshake(
                &mut c_r,
                &mut c_w,
                &mut s_r,
                &mut s_w,
                password,
                true,
                Duration::from_secs(5),
            )
            .await
        });

        let server_chunks: Vec<Vec<u8>> = vec![
            vec![0xA1; 48],  // EncryptedExtensions (<1024B)
            vec![0xB2; 320], // Certificate (<1024B)
            vec![0xC3; 128], // CertificateVerify (<1024B)
            vec![0xD4; 52],  // Finished (<1024B)
        ];
        let expected_chunks = server_chunks.clone();

        let server_task = tokio::spawn(async move {
            let (mut r, mut w) = tokio::io::split(server_end);
            let mut reader = TlsRecordReader::new();
            synthetic_server_hello(server_random, true)
                .write_to(&mut w)
                .await
                .unwrap();
            TlsRecord {
                content_type: TLS_CONTENT_CHANGE_CIPHER_SPEC,
                version: [0x03, 0x03],
                payload: vec![0x01],
            }
            .write_to(&mut w)
            .await
            .unwrap();
            for chunk in server_chunks {
                TlsRecord {
                    content_type: TLS_CONTENT_APPLICATION_DATA,
                    version: [0x03, 0x03],
                    payload: chunk,
                }
                .write_to(&mut w)
                .await
                .unwrap();
            }
            // Expect client CCS + client Finished relayed to handshake server.
            let ccs = reader.read_record(&mut r).await.unwrap();
            assert_eq!(ccs.content_type, TLS_CONTENT_CHANGE_CIPHER_SPEC);
            let fin = reader.read_record(&mut r).await.unwrap();
            assert_eq!(fin.content_type, TLS_CONTENT_APPLICATION_DATA);
            assert_eq!(fin.payload, b"client-tls-finished");
        });

        let (mut cr, mut cw) = tokio::io::split(client_end);
        let mut creader = TlsRecordReader::new();
        let sh = creader.read_record(&mut cr).await.unwrap();
        assert_eq!(sh.content_type, TLS_CONTENT_HANDSHAKE);
        assert_eq!(&sh.payload[6..38], &server_random);
        let ccs = creader.read_record(&mut cr).await.unwrap();
        assert_eq!(ccs.content_type, TLS_CONTENT_CHANGE_CIPHER_SPEC);

        let mut expected_hmac_sr = StlsHmac::new(password.as_bytes());
        expected_hmac_sr.update(&server_random);
        let mut expected_hmac_cd = expected_hmac_sr.clone();
        expected_hmac_cd.update(b"C");
        let mut sha = Sha256::new();
        sha.update(password.as_bytes());
        sha.update(server_random);
        let xor_mask: [u8; 32] = sha.finalize().into();

        // All 4 small records must arrive intact without premature break.
        for expected in &expected_chunks {
            let rec = creader.read_record(&mut cr).await.unwrap();
            let plain = verify_and_unmask_server_app_data(&rec, &mut expected_hmac_sr, &xor_mask);
            assert_eq!(&plain, expected);
        }

        // Send client CCS + unauthenticated client Finished + first ShadowTLS data frame.
        TlsRecord {
            content_type: TLS_CONTENT_CHANGE_CIPHER_SPEC,
            version: [0x03, 0x03],
            payload: vec![0x01],
        }
        .write_to(&mut cw)
        .await
        .unwrap();
        TlsRecord {
            content_type: TLS_CONTENT_APPLICATION_DATA,
            version: [0x03, 0x03],
            payload: b"client-tls-finished".to_vec(),
        }
        .write_to(&mut cw)
        .await
        .unwrap();
        build_client_stls_frame(&mut expected_hmac_cd, b"hello-inner")
            .write_to(&mut cw)
            .await
            .unwrap();

        server_task.await.unwrap();
        let outcome = proxy_task.await.unwrap().unwrap();
        assert_eq!(outcome.first_client_payload, b"hello-inner");
    }

    #[tokio::test]
    async fn handshake_handles_single_large_record_without_session_ticket() {
        let password = "large-record-pw";
        let server_random = [0x77u8; 32];
        let (client_end, proxy_client_end) = tokio::io::duplex(64 * 1024);
        let (proxy_server_end, server_end) = tokio::io::duplex(64 * 1024);

        let proxy_task = tokio::spawn(async move {
            let (mut c_r, mut c_w) = tokio::io::split(proxy_client_end);
            let (mut s_r, mut s_w) = tokio::io::split(proxy_server_end);
            run_tls13_handshake(
                &mut c_r,
                &mut c_w,
                &mut s_r,
                &mut s_w,
                password,
                true,
                Duration::from_secs(5),
            )
            .await
        });

        let large_flight = vec![0x5Au8; 2048];
        let expected_flight = large_flight.clone();

        let server_task = tokio::spawn(async move {
            let (mut r, mut w) = tokio::io::split(server_end);
            let mut reader = TlsRecordReader::new();
            synthetic_server_hello(server_random, true)
                .write_to(&mut w)
                .await
                .unwrap();
            // Single >1024B encrypted handshake flight, no session ticket follows.
            TlsRecord {
                content_type: TLS_CONTENT_APPLICATION_DATA,
                version: [0x03, 0x03],
                payload: large_flight,
            }
            .write_to(&mut w)
            .await
            .unwrap();
            let fin = reader.read_record(&mut r).await.unwrap();
            assert_eq!(fin.content_type, TLS_CONTENT_APPLICATION_DATA);
            assert_eq!(fin.payload, b"client-fin");
        });

        let (mut cr, mut cw) = tokio::io::split(client_end);
        let mut creader = TlsRecordReader::new();
        let sh = creader.read_record(&mut cr).await.unwrap();
        assert_eq!(sh.content_type, TLS_CONTENT_HANDSHAKE);

        let mut expected_hmac_sr = StlsHmac::new(password.as_bytes());
        expected_hmac_sr.update(&server_random);
        let mut expected_hmac_cd = expected_hmac_sr.clone();
        expected_hmac_cd.update(b"C");
        let mut sha = Sha256::new();
        sha.update(password.as_bytes());
        sha.update(server_random);
        let xor_mask: [u8; 32] = sha.finalize().into();

        let rec = creader.read_record(&mut cr).await.unwrap();
        let plain = verify_and_unmask_server_app_data(&rec, &mut expected_hmac_sr, &xor_mask);
        assert_eq!(plain, expected_flight);

        TlsRecord {
            content_type: TLS_CONTENT_APPLICATION_DATA,
            version: [0x03, 0x03],
            payload: b"client-fin".to_vec(),
        }
        .write_to(&mut cw)
        .await
        .unwrap();
        build_client_stls_frame(&mut expected_hmac_cd, b"after-large")
            .write_to(&mut cw)
            .await
            .unwrap();

        server_task.await.unwrap();
        let outcome = proxy_task.await.unwrap().unwrap();
        assert_eq!(outcome.first_client_payload, b"after-large");
    }

    #[tokio::test]
    async fn handshake_handles_hello_retry_request_then_real_server_hello() {
        let password = "hrr-password";
        let real_random = [0x99u8; 32];
        let (client_end, proxy_client_end) = tokio::io::duplex(64 * 1024);
        let (proxy_server_end, server_end) = tokio::io::duplex(64 * 1024);

        let proxy_task = tokio::spawn(async move {
            let (mut c_r, mut c_w) = tokio::io::split(proxy_client_end);
            let (mut s_r, mut s_w) = tokio::io::split(proxy_server_end);
            run_tls13_handshake(
                &mut c_r,
                &mut c_w,
                &mut s_r,
                &mut s_w,
                password,
                true,
                Duration::from_secs(5),
            )
            .await
        });

        let server_task = tokio::spawn(async move {
            let (mut r, mut w) = tokio::io::split(server_end);
            let mut reader = TlsRecordReader::new();
            // 1. Send HelloRetryRequest + optional CCS.
            synthetic_server_hello(HRR_RANDOM, true)
                .write_to(&mut w)
                .await
                .unwrap();
            TlsRecord {
                content_type: TLS_CONTENT_CHANGE_CIPHER_SPEC,
                version: [0x03, 0x03],
                payload: vec![0x01],
            }
            .write_to(&mut w)
            .await
            .unwrap();

            // 2. Receive client's CCS + 2nd ClientHello.
            let c_ccs = reader.read_record(&mut r).await.unwrap();
            assert_eq!(c_ccs.content_type, TLS_CONTENT_CHANGE_CIPHER_SPEC);
            let ch2 = reader.read_record(&mut r).await.unwrap();
            assert_eq!(ch2.content_type, TLS_CONTENT_HANDSHAKE);
            assert_eq!(ch2.payload[0], TLS_HANDSHAKE_CLIENT_HELLO);

            // 3. Send real ServerHello + encrypted handshake flight.
            synthetic_server_hello(real_random, true)
                .write_to(&mut w)
                .await
                .unwrap();
            TlsRecord {
                content_type: TLS_CONTENT_APPLICATION_DATA,
                version: [0x03, 0x03],
                payload: b"real-server-flight".to_vec(),
            }
            .write_to(&mut w)
            .await
            .unwrap();

            // 4. Receive client Finished.
            let fin = reader.read_record(&mut r).await.unwrap();
            assert_eq!(fin.content_type, TLS_CONTENT_APPLICATION_DATA);
            assert_eq!(fin.payload, b"hrr-client-finished");
        });

        let (mut cr, mut cw) = tokio::io::split(client_end);
        let mut creader = TlsRecordReader::new();

        // Client receives HRR + CCS unmodified.
        let hrr = creader.read_record(&mut cr).await.unwrap();
        assert_eq!(hrr.content_type, TLS_CONTENT_HANDSHAKE);
        assert_eq!(&hrr.payload[6..38], &HRR_RANDOM);
        let s_ccs = creader.read_record(&mut cr).await.unwrap();
        assert_eq!(s_ccs.content_type, TLS_CONTENT_CHANGE_CIPHER_SPEC);

        // Client sends CCS + 2nd ClientHello.
        TlsRecord {
            content_type: TLS_CONTENT_CHANGE_CIPHER_SPEC,
            version: [0x03, 0x03],
            payload: vec![0x01],
        }
        .write_to(&mut cw)
        .await
        .unwrap();
        TlsRecord {
            content_type: TLS_CONTENT_HANDSHAKE,
            version: [0x03, 0x03],
            payload: synthetic_client_hello(Some("example.com"), true),
        }
        .write_to(&mut cw)
        .await
        .unwrap();

        // Client receives real ServerHello + XOR/HMAC-tagged encrypted flight derived from real_random.
        let sh = creader.read_record(&mut cr).await.unwrap();
        assert_eq!(sh.content_type, TLS_CONTENT_HANDSHAKE);
        assert_eq!(&sh.payload[6..38], &real_random);

        let mut expected_hmac_sr = StlsHmac::new(password.as_bytes());
        expected_hmac_sr.update(&real_random);
        let mut expected_hmac_cd = expected_hmac_sr.clone();
        expected_hmac_cd.update(b"C");
        let mut sha = Sha256::new();
        sha.update(password.as_bytes());
        sha.update(real_random);
        let xor_mask: [u8; 32] = sha.finalize().into();

        let rec = creader.read_record(&mut cr).await.unwrap();
        let plain = verify_and_unmask_server_app_data(&rec, &mut expected_hmac_sr, &xor_mask);
        assert_eq!(plain, b"real-server-flight");

        // Client sends Finished + first ShadowTLS v3 data frame.
        TlsRecord {
            content_type: TLS_CONTENT_APPLICATION_DATA,
            version: [0x03, 0x03],
            payload: b"hrr-client-finished".to_vec(),
        }
        .write_to(&mut cw)
        .await
        .unwrap();
        build_client_stls_frame(&mut expected_hmac_cd, b"after-hrr")
            .write_to(&mut cw)
            .await
            .unwrap();

        server_task.await.unwrap();
        let outcome = proxy_task.await.unwrap().unwrap();
        assert_eq!(outcome.first_client_payload, b"after-hrr");
    }

    #[tokio::test]
    async fn handshake_rejects_timeout() {
        let (_client_end, proxy_client_end) = tokio::io::duplex(4096);
        let (proxy_server_end, _server_end) = tokio::io::duplex(4096);
        let (mut c_r, mut c_w) = tokio::io::split(proxy_client_end);
        let (mut s_r, mut s_w) = tokio::io::split(proxy_server_end);

        let err = run_tls13_handshake(
            &mut c_r,
            &mut c_w,
            &mut s_r,
            &mut s_w,
            "timeout-pw",
            true,
            Duration::from_millis(50),
        )
        .await
        .err()
        .expect("stalled handshake must time out");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn wildcard_sni_validation_rejects_malformed_and_ip_literals() {
        for valid in [
            "example.com",
            "sub-1.example.co.uk",
            "xn--bcher-kva.example",
            "a.b",
            "cdn01.example.org",
        ] {
            assert!(is_valid_wildcard_sni(valid), "expected valid SNI: {valid}");
        }

        let too_long_label = format!("{}.com", "a".repeat(64));
        let too_long_host = format!(
            "{}.{}.{}.{}.com",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(63)
        );
        for invalid in [
            "",
            "localhost",
            "metadata",
            "127.0.0.1",
            "169.254.169.254",
            "0177.0.0.1",
            "::1",
            "[::1]",
            "example.com:443",
            "example.com.",
            ".example.com",
            "a..b.com",
            "-bad.example.com",
            "bad-.example.com",
            "bad\x00.example.com",
            "bad space.example.com",
            "bad_underscore.example.com",
            too_long_label.as_str(),
            too_long_host.as_str(),
        ] {
            assert!(
                !is_valid_wildcard_sni(invalid),
                "expected invalid SNI to be rejected: {invalid:?}"
            );
        }

        // Verify policy with WildcardSni::All refuses invalid SNIs when no default is set.
        let policy = ShadowTlsPolicy {
            passwords: Arc::new(vec![("u".into(), "pw".into())]),
            default_handshake: None,
            handshake_for_server_name: Arc::new(HashMap::new()),
            strict_mode: true,
            wildcard_sni: WildcardSni::All,
            inner_dest: Arc::from("127.0.0.1:8388"),
        };
        assert_eq!(
            policy.resolve_handshake_dest(Some("127.0.0.1"), false),
            None
        );
        assert_eq!(
            policy.resolve_handshake_dest(Some("localhost"), false),
            None
        );
        assert_eq!(
            policy.resolve_handshake_dest(Some("169.254.169.254"), false),
            None
        );
        assert_eq!(
            policy.resolve_handshake_dest(Some("example.com"), false),
            Some(HandshakeTarget::WildcardSni("example.com".into()))
        );
    }

    #[test]
    fn public_ip_filter_rejects_internal_and_mapped_addresses() {
        for public in [
            "93.184.216.34",
            "1.1.1.1",
            "8.8.8.8",
            "2606:4700:4700::1111",
            "::ffff:93.184.216.34",
        ] {
            let ip: IpAddr = public.parse().unwrap();
            assert!(is_public_ip(ip), "expected public IP: {public}");
        }

        for blocked in [
            // IPv4 unspecified / loopback / RFC1918 / link-local / CGNAT / multicast / reserved
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.255.254",
            "192.0.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            // IPv6 unspecified / loopback / link-local / ULA / multicast / documentation
            "::",
            "::1",
            "fe80::1",
            "fc00::1",
            "fd12:3456:789a::1",
            "ff02::1",
            "2001:db8::1",
            "2002:7f00:0001::1",
            // IPv4-mapped IPv6 encoding internal IPv4
            "::ffff:0.0.0.0",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:192.168.1.1",
            "::ffff:100.64.0.1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(
                !is_public_ip(ip),
                "expected non-public IP rejected: {blocked}"
            );
        }

        assert!(validate_resolved_addrs(vec![]).is_err());
        assert!(
            validate_resolved_addrs(vec![
                "93.184.216.34:443".parse().unwrap(),
                "127.0.0.1:443".parse().unwrap(),
            ])
            .is_err()
        );
        assert!(
            validate_resolved_addrs(vec![
                "93.184.216.34:443".parse().unwrap(),
                "[2606:4700:4700::1111]:443".parse().unwrap(),
            ])
            .is_ok()
        );
    }
}
