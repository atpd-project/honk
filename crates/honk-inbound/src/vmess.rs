//! VMess AEAD (`alterId=0`) server inbound (AES-128-GCM, ChaCha20-Poly1305, None,
//! SHAKE128 chunk masking, full stream transports & TLS/REALITY).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::Aes128Gcm;
use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::aes::cipher::BlockCipherDecrypt;
use boring::aead::{AeadCtx, Algorithm as BoringAeadAlgorithm};
use honk_config::inbound::VmessInboundConfig;
use md5::Md5;
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::task::JoinHandle;
use tracing::debug;

use crate::{InboundMeta, InboundRouter, TargetAddr};

const VMESS_VERSION: u8 = 1;
const CMD_TCP: u8 = 1;
const CMD_UDP: u8 = 2;

const OPT_CHUNK_MASKING: u8 = 0x04;

const SEC_AES_128_GCM: u8 = 3;
const SEC_CHACHA20_POLY1305: u8 = 4;
const SEC_NONE: u8 = 5;

const ATYP_IPV4: u8 = 1;
const ATYP_DOMAIN: u8 = 2;
const ATYP_IPV6: u8 = 3;

const GCM_TAG_LEN: usize = 16;
const MAX_CHUNK_PLAIN: usize = 16 * 1024 - GCM_TAG_LEN - 2;
const AUTH_TIMESTAMP_SKEW_SECS: u64 = 120;

const VMESS_UUID_MAGIC: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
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

#[derive(Clone)]
struct VmessUserKey {
    name: String,
    cmd_key: [u8; 16],
    auth_id_key: [u8; 16],
}

fn parse_uuid_bytes(raw: &str) -> anyhow::Result<[u8; 16]> {
    let hex: String = raw.trim().chars().filter(|&c| c != '-').collect();
    if hex.len() != 32 {
        anyhow::bail!("invalid VMess UUID '{raw}'");
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|_| anyhow::anyhow!("invalid VMess UUID '{raw}'"))?;
    }
    Ok(out)
}

fn derive_cmd_key(uuid: &[u8; 16]) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(uuid);
    hasher.update(VMESS_UUID_MAGIC);
    hasher.finalize().into()
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    use hmac::Mac;
    let mut mac = <hmac::Hmac<Sha256>>::new_from_slice(key).expect("HMAC key length");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

fn hmac_pads(key: &[u8]) -> ([u8; 64], [u8; 64]) {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for (i, &b) in key.iter().enumerate() {
        ipad[i] ^= b;
        opad[i] ^= b;
    }
    (ipad, opad)
}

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
    kdf(key, salt, extra)[..16].try_into().expect("kdf16")
}

fn kdf12(key: &[u8], salt: &[u8], extra: &[&[u8]]) -> [u8; 12] {
    kdf(key, salt, extra)[..12].try_into().expect("kdf12")
}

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

fn fnv1a32(data: &[u8]) -> u32 {
    let mut h = 0x811C_9DC5u32;
    for &b in data {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

fn chacha20_key_from_16(key: &[u8; 16]) -> [u8; 32] {
    let k1: [u8; 16] = Md5::digest(key).into();
    let k2: [u8; 16] = Md5::digest(k1).into();
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&k1);
    out[16..].copy_from_slice(&k2);
    out
}

struct ShakeMask {
    reader: shake::ShakeReader<168>,
}

impl ShakeMask {
    fn new(iv: &[u8; 16]) -> Self {
        use sha3::digest::{ExtendableOutput as _, Update as _};
        let mut h = shake::Shake128::default();
        h.update(iv);
        Self {
            reader: h.finalize_xof(),
        }
    }

    fn next_u16(&mut self) -> u16 {
        use sha3::digest::XofReader as _;
        let mut b = [0u8; 2];
        self.reader.read(&mut b);
        u16::from_be_bytes(b)
    }
}

enum BodyCipher {
    Encrypted {
        ctx: AeadCtx,
        iv: [u8; 16],
        next: Option<u16>,
    },
    None,
}

impl BodyCipher {
    fn new(security: u8, key: &[u8; 16], iv: &[u8; 16]) -> io::Result<Self> {
        match security {
            SEC_AES_128_GCM => {
                let ctx = AeadCtx::new_default_tag(&BoringAeadAlgorithm::aes_128_gcm(), key)
                    .map_err(|e| io::Error::other(format!("VMess AES-GCM init failed: {e}")))?;
                Ok(Self::Encrypted {
                    ctx,
                    iv: *iv,
                    next: Some(0),
                })
            }
            SEC_CHACHA20_POLY1305 => {
                let k = chacha20_key_from_16(key);
                let ctx = AeadCtx::new_default_tag(&BoringAeadAlgorithm::chacha20_poly1305(), &k)
                    .map_err(|e| {
                    io::Error::other(format!("VMess ChaCha20 init failed: {e}"))
                })?;
                Ok(Self::Encrypted {
                    ctx,
                    iv: *iv,
                    next: Some(0),
                })
            }
            SEC_NONE => Ok(Self::None),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported VMess security {other}"),
            )),
        }
    }

    fn tag_len(&self) -> usize {
        match self {
            Self::None => 0,
            Self::Encrypted { .. } => GCM_TAG_LEN,
        }
    }

    fn decrypt_in_place(&mut self, buf: &mut Vec<u8>) -> io::Result<()> {
        match self {
            Self::None => Ok(()),
            Self::Encrypted { ctx, iv, next } => {
                if buf.len() < GCM_TAG_LEN {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "VMess chunk shorter than AEAD tag",
                    ));
                }
                let count = next.ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "VMess AEAD chunk counter exhausted",
                    )
                })?;
                *next = count.checked_add(1);
                let mut nonce = [0u8; 12];
                nonce[..2].copy_from_slice(&count.to_be_bytes());
                nonce[2..12].copy_from_slice(&iv[2..12]);
                let payload_len = buf.len() - GCM_TAG_LEN;
                let (body, tag) = buf.split_at_mut(payload_len);
                ctx.open_in_place(&nonce, body, tag, b"").map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "VMess AEAD decrypt failed")
                })?;
                buf.truncate(payload_len);
                Ok(())
            }
        }
    }

    fn seal_into(&mut self, plain: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        match self {
            Self::None => {
                out.extend_from_slice(plain);
                Ok(())
            }
            Self::Encrypted { ctx, iv, next } => {
                let count =
                    next.ok_or_else(|| io::Error::other("VMess AEAD chunk counter exhausted"))?;
                *next = count.checked_add(1);
                let mut nonce = [0u8; 12];
                nonce[..2].copy_from_slice(&count.to_be_bytes());
                nonce[2..12].copy_from_slice(&iv[2..12]);
                let start = out.len();
                out.extend_from_slice(plain);
                let mut tag = [0u8; GCM_TAG_LEN];
                ctx.seal_in_place(&nonce, &mut out[start..], &mut tag, b"")
                    .map_err(|_| io::Error::other("VMess AEAD encrypt failed"))?;
                out.extend_from_slice(&tag);
                Ok(())
            }
        }
    }
}

struct ParsedRequest {
    user_name: String,
    req_key: [u8; 16],
    req_iv: [u8; 16],
    resp_key: [u8; 16],
    resp_iv: [u8; 16],
    resp_header: u8,
    security: u8,
    chunk_masking: bool,
    command: u8,
    target: TargetAddr,
}

fn seal_response_header(resp_key: &[u8; 16], resp_iv: &[u8; 16], resp_header: u8) -> Vec<u8> {
    let plain = [resp_header, 0u8, 0u8, 0u8];
    let len_key = kdf16(resp_key, KDF_SALT_RESP_LEN_KEY, &[]);
    let len_nonce = kdf12(resp_iv, KDF_SALT_RESP_LEN_IV, &[]);
    let hdr_key = kdf16(resp_key, KDF_SALT_RESP_KEY, &[]);
    let hdr_nonce = kdf12(resp_iv, KDF_SALT_RESP_IV, &[]);

    let mut enc_len = (plain.len() as u16).to_be_bytes().to_vec();
    Aes128Gcm::new_from_slice(&len_key)
        .expect("len key")
        .encrypt_in_place((&len_nonce).into(), b"", &mut enc_len)
        .expect("encrypt resp len");

    let mut enc_hdr = plain.to_vec();
    Aes128Gcm::new_from_slice(&hdr_key)
        .expect("hdr key")
        .encrypt_in_place((&hdr_nonce).into(), b"", &mut enc_hdr)
        .expect("encrypt resp hdr");

    let mut out = Vec::with_capacity(enc_len.len() + enc_hdr.len());
    out.extend_from_slice(&enc_len);
    out.extend_from_slice(&enc_hdr);
    out
}

async fn read_aead_request<R: AsyncRead + Unpin>(
    reader: &mut R,
    users: &[VmessUserKey],
    now_secs: u64,
) -> io::Result<ParsedRequest> {
    let mut prefix = [0u8; 42];
    reader.read_exact(&mut prefix).await?;
    let auth_id: [u8; 16] = prefix[..16].try_into().expect("auth_id");
    let enc_len = &prefix[16..34];
    let conn_nonce: [u8; 8] = prefix[34..42].try_into().expect("conn_nonce");

    let mut matched_user: Option<&VmessUserKey> = None;
    for user in users {
        let mut block = auth_id;
        let cipher = aes_gcm::aes::Aes128::new_from_slice(&user.auth_id_key).expect("aes128 key");
        cipher.decrypt_block((&mut block).into());
        let expected_crc = u32::from_be_bytes(block[12..16].try_into().expect("crc"));
        if crc32_ieee(&block[..12]) != expected_crc {
            continue;
        }
        let ts = u64::from_be_bytes(block[..8].try_into().expect("ts"));
        if ts.abs_diff(now_secs) <= AUTH_TIMESTAMP_SKEW_SECS {
            matched_user = Some(user);
            break;
        }
    }
    let Some(user) = matched_user else {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "VMess AEAD authentication failed",
        ));
    };

    let extra: [&[u8]; 2] = [&auth_id, &conn_nonce];
    let len_key = kdf16(&user.cmd_key, KDF_SALT_HEADER_LEN_KEY, &extra);
    let len_nonce = kdf12(&user.cmd_key, KDF_SALT_HEADER_LEN_IV, &extra);
    let mut len_buf = enc_len.to_vec();
    Aes128Gcm::new_from_slice(&len_key)
        .expect("len key")
        .decrypt_in_place((&len_nonce).into(), &auth_id, &mut len_buf)
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "VMess header length decrypt failed",
            )
        })?;
    if len_buf.len() != 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "VMess header length invalid",
        ));
    }
    let hdr_len = u16::from_be_bytes([len_buf[0], len_buf[1]]) as usize;
    if !(42..=4096).contains(&hdr_len) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("VMess header length out of range: {hdr_len}"),
        ));
    }

    let mut hdr_buf = vec![0u8; hdr_len + GCM_TAG_LEN];
    reader.read_exact(&mut hdr_buf).await?;
    let hdr_key = kdf16(&user.cmd_key, KDF_SALT_HEADER_KEY, &extra);
    let hdr_nonce = kdf12(&user.cmd_key, KDF_SALT_HEADER_IV, &extra);
    Aes128Gcm::new_from_slice(&hdr_key)
        .expect("hdr key")
        .decrypt_in_place((&hdr_nonce).into(), &auth_id, &mut hdr_buf)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "VMess header decrypt failed"))?;

    if hdr_buf.len() < 42 || hdr_buf[0] != VMESS_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "VMess header version mismatch",
        ));
    }
    let body_end = hdr_buf.len() - 4;
    let expected_fnv = u32::from_be_bytes(hdr_buf[body_end..].try_into().expect("fnv"));
    if fnv1a32(&hdr_buf[..body_end]) != expected_fnv {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "VMess header FNV checksum mismatch",
        ));
    }

    let req_iv: [u8; 16] = hdr_buf[1..17].try_into().expect("iv");
    let req_key: [u8; 16] = hdr_buf[17..33].try_into().expect("key");
    let resp_header = hdr_buf[33];
    let options = hdr_buf[34];
    let security = hdr_buf[35] & 0x0f;
    let command = hdr_buf[37];

    let port = u16::from_be_bytes([hdr_buf[38], hdr_buf[39]]);
    let atyp = hdr_buf[40];
    let target = match atyp {
        ATYP_IPV4 => {
            if body_end < 45 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated IPv4"));
            }
            let ip = Ipv4Addr::new(hdr_buf[41], hdr_buf[42], hdr_buf[43], hdr_buf[44]);
            TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port))
        }
        ATYP_DOMAIN => {
            if body_end < 42 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated domain len",
                ));
            }
            let dlen = hdr_buf[41] as usize;
            if body_end < 42 + dlen {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated domain",
                ));
            }
            let domain = std::str::from_utf8(&hdr_buf[42..42 + dlen])
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 domain"))?
                .to_owned();
            TargetAddr::Domain(domain, port)
        }
        ATYP_IPV6 => {
            if body_end < 57 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated IPv6"));
            }
            let octets: [u8; 16] = hdr_buf[41..57].try_into().expect("ipv6");
            TargetAddr::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported VMess ATYP {other}"),
            ));
        }
    };

    let resp_key: [u8; 16] = Sha256::digest(req_key)[..16].try_into().expect("resp_key");
    let resp_iv: [u8; 16] = Sha256::digest(req_iv)[..16].try_into().expect("resp_iv");

    Ok(ParsedRequest {
        user_name: user.name.clone(),
        req_key,
        req_iv,
        resp_key,
        resp_iv,
        resp_header,
        security,
        chunk_masking: (options & OPT_CHUNK_MASKING) != 0,
        command,
        target,
    })
}

pub async fn spawn(
    cfg: VmessInboundConfig,
    listen: SocketAddr,
    router: Arc<dyn InboundRouter>,
) -> anyhow::Result<JoinHandle<()>> {
    let mut users = Vec::new();
    for u in cfg.effective_users() {
        let uuid = parse_uuid_bytes(&u.credential)?;
        let cmd_key = derive_cmd_key(&uuid);
        let auth_id_key = kdf16(&cmd_key, KDF_SALT_AUTH_ID, &[]);
        users.push(VmessUserKey {
            name: u.name,
            cmd_key,
            auth_id_key,
        });
    }
    if users.is_empty() {
        anyhow::bail!("vmess inbound requires at least one uuid/user");
    }
    let users = Arc::new(users);
    let tls_acceptor = crate::tls::ServerTlsAcceptor::from_tls_config(cfg.tls.as_ref(), "vmess")?;
    let server_transport = crate::transport::ServerTransport::from_config(cfg.transport.as_ref())?;
    let listener = crate::bind_tcp_listener(listen).await?;
    let name = cfg.tag.clone();

    Ok(tokio::spawn(async move {
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(pair) => pair,
                Err(err) => {
                    debug!(inbound = %name, error = %err, "vmess accept error");
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            let tls_acceptor = tls_acceptor.clone();
            let server_transport = server_transport.clone();
            let router = Arc::clone(&router);
            let users = Arc::clone(&users);
            let name = name.clone();
            tokio::spawn(async move {
                let carrier: Box<dyn honk_adapter::AsyncReadWrite> = match tls_acceptor {
                    Some(acceptor) => match acceptor.accept(stream).await {
                        Ok(Some(crate::tls::AcceptedTlsStream::Standard(s))) => Box::new(s),
                        Ok(Some(crate::tls::AcceptedTlsStream::Reality(s))) => Box::new(s),
                        Ok(None) => return,
                        Err(err) => {
                            debug!(inbound = %name, %peer, error = %err, "vmess TLS accept failed");
                            return;
                        }
                    },
                    None => Box::new(stream),
                };
                let handler_name = name.clone();
                let handler: crate::transport::StreamHandler = Arc::new(move |logical| {
                    let users = Arc::clone(&users);
                    let router = Arc::clone(&router);
                    let name = handler_name.clone();
                    Box::pin(async move {
                        if let Err(err) = handle_client(logical, peer, &users, &name, router).await
                        {
                            debug!(inbound = %name, %peer, error = %err, "vmess client ended");
                        }
                    })
                });
                if let Err(err) = server_transport.serve_connection(carrier, handler).await {
                    debug!(inbound = %name, %peer, error = %err, "vmess transport ended");
                }
            });
        }
    }))
}

async fn read_chunk_into<R: AsyncRead + Unpin>(
    reader: &mut R,
    cipher: &mut BodyCipher,
    mask: &mut Option<ShakeMask>,
    buf: &mut Vec<u8>,
) -> io::Result<bool> {
    let mut len_bytes = [0u8; 2];
    match reader.read_exact(&mut len_bytes).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
        Err(e) => return Err(e),
    }
    let raw_len = u16::from_be_bytes(len_bytes);
    let len = match mask.as_mut() {
        Some(m) => (raw_len ^ m.next_u16()) as usize,
        None => raw_len as usize,
    };
    if len == 0 || len == cipher.tag_len() {
        if len > 0 {
            buf.resize(len, 0);
            reader.read_exact(buf).await?;
            let _ = cipher.decrypt_in_place(buf);
        }
        return Ok(false);
    }
    if len < cipher.tag_len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "VMess chunk shorter than AEAD tag",
        ));
    }
    buf.resize(len, 0);
    reader.read_exact(buf).await?;
    cipher.decrypt_in_place(buf)?;
    Ok(true)
}

fn encode_chunk_into(
    cipher: &mut BodyCipher,
    mask: &mut Option<ShakeMask>,
    plain: &[u8],
    out: &mut Vec<u8>,
) -> io::Result<()> {
    let raw_len = (plain.len() + cipher.tag_len()) as u16;
    let encoded_len = match mask.as_mut() {
        Some(m) => raw_len ^ m.next_u16(),
        None => raw_len,
    };
    out.extend_from_slice(&encoded_len.to_be_bytes());
    cipher.seal_into(plain, out)
}

async fn handle_client<S>(
    stream: S,
    peer: SocketAddr,
    users: &[VmessUserKey],
    inbound_name: &str,
    router: Arc<dyn InboundRouter>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let (mut client_r, mut client_w) = tokio::io::split(stream);
    let req = read_aead_request(&mut client_r, users, now_secs).await?;
    debug!(inbound = inbound_name, user = %req.user_name, %peer, "vmess authenticated");

    let mut req_cipher = BodyCipher::new(req.security, &req.req_key, &req.req_iv)?;
    let mut resp_cipher = BodyCipher::new(req.security, &req.resp_key, &req.resp_iv)?;
    let mut req_mask = req.chunk_masking.then(|| ShakeMask::new(&req.req_iv));
    let mut resp_mask = req.chunk_masking.then(|| ShakeMask::new(&req.resp_iv));

    let meta = InboundMeta {
        inbound_name: inbound_name.to_owned(),
        inbound_type: "vmess",
        protocol: "vmess",
        auth_user: Some(req.user_name),
        src_addr: peer,
    };

    match req.command {
        CMD_TCP => {
            let outbound = router.open_tcp(&meta, &req.target).await?;
            let resp_hdr = seal_response_header(&req.resp_key, &req.resp_iv, req.resp_header);
            client_w.write_all(&resp_hdr).await?;
            client_w.flush().await?;

            let mut client_r = tokio::io::BufReader::with_capacity(64 * 1024, client_r);
            let (mut out_r, mut out_w) = tokio::io::split(outbound);
            let up = async move {
                let mut chunk = Vec::with_capacity(16 * 1024);
                while read_chunk_into(&mut client_r, &mut req_cipher, &mut req_mask, &mut chunk)
                    .await?
                {
                    if !chunk.is_empty() {
                        out_w.write_all(&chunk).await?;
                    }
                }
                let _ = out_w.shutdown().await;
                Ok::<_, io::Error>(())
            };
            let down = async move {
                let mut plain_buf = vec![0u8; 64 * 1024];
                let mut wire_buf = Vec::with_capacity(64 * 1024 + 256);
                loop {
                    let n = out_r.read(&mut plain_buf).await?;
                    if n == 0 {
                        wire_buf.clear();
                        if encode_chunk_into(&mut resp_cipher, &mut resp_mask, &[], &mut wire_buf)
                            .is_ok()
                        {
                            let _ = client_w.write_all(&wire_buf).await;
                            let _ = client_w.flush().await;
                        }
                        let _ = client_w.shutdown().await;
                        return Ok::<_, io::Error>(());
                    }
                    wire_buf.clear();
                    for part in plain_buf[..n].chunks(MAX_CHUNK_PLAIN) {
                        encode_chunk_into(&mut resp_cipher, &mut resp_mask, part, &mut wire_buf)?;
                    }
                    client_w.write_all(&wire_buf).await?;
                }
            };
            let (r1, r2) = tokio::join!(up, down);
            r1.or(r2)
        }
        CMD_UDP => {
            let transport = router.open_udp(&meta, &req.target).await?;
            let resp_hdr = seal_response_header(&req.resp_key, &req.resp_iv, req.resp_header);
            client_w.write_all(&resp_hdr).await?;
            client_w.flush().await?;

            let t_rx = Arc::clone(&transport);
            let up = async move {
                let mut pkt = Vec::with_capacity(16 * 1024);
                while read_chunk_into(&mut client_r, &mut req_cipher, &mut req_mask, &mut pkt)
                    .await?
                {
                    if !pkt.is_empty() {
                        transport.send_packet(&pkt).await?;
                    }
                }
                Ok::<_, io::Error>(())
            };
            let down = async move {
                let mut buf = vec![0u8; MAX_CHUNK_PLAIN];
                let mut wire_buf = Vec::with_capacity(MAX_CHUNK_PLAIN + 32);
                loop {
                    let (n, _from) = t_rx.recv_packet(&mut buf).await?;
                    wire_buf.clear();
                    encode_chunk_into(&mut resp_cipher, &mut resp_mask, &buf[..n], &mut wire_buf)?;
                    client_w.write_all(&wire_buf).await?;
                    client_w.flush().await?;
                }
            };
            tokio::select! {
                r = up => r,
                r = down => r,
            }
        }
        other => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported VMess command {other}"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::aes::cipher::BlockCipherEncrypt;
    use async_trait::async_trait;

    struct EchoRouter;

    #[async_trait]
    impl InboundRouter for EchoRouter {
        async fn open_tcp(
            &self,
            _meta: &InboundMeta,
            _target: &TargetAddr,
        ) -> io::Result<Box<dyn honk_adapter::AsyncReadWrite>> {
            let (client, mut server) = tokio::io::duplex(8192);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = server.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if server.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
            Ok(Box::new(client))
        }

        async fn open_udp(
            &self,
            _meta: &InboundMeta,
            _target: &TargetAddr,
        ) -> io::Result<Arc<dyn honk_adapter::PacketTransport>> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "unused"))
        }
    }

    fn build_aead_request(
        cmd_key: &[u8; 16],
        now_secs: u64,
        req_key: [u8; 16],
        req_iv: [u8; 16],
        resp_header: u8,
        security: u8,
        chunk_masking: bool,
    ) -> Vec<u8> {
        let mut auth_block = [0u8; 16];
        auth_block[..8].copy_from_slice(&now_secs.to_be_bytes());
        auth_block[8..12].copy_from_slice(&[1, 2, 3, 4]);
        let crc = crc32_ieee(&auth_block[..12]);
        auth_block[12..16].copy_from_slice(&crc.to_be_bytes());
        let auth_key = kdf16(cmd_key, KDF_SALT_AUTH_ID, &[]);
        aes_gcm::aes::Aes128::new_from_slice(&auth_key)
            .unwrap()
            .encrypt_block((&mut auth_block).into());

        let conn_nonce = [9u8; 8];
        let mut plain = Vec::new();
        plain.push(VMESS_VERSION);
        plain.extend_from_slice(&req_iv);
        plain.extend_from_slice(&req_key);
        plain.push(resp_header);
        plain.push(0x01 | if chunk_masking { OPT_CHUNK_MASKING } else { 0 });
        plain.push(security);
        plain.push(0);
        plain.push(CMD_TCP);
        plain.extend_from_slice(&443u16.to_be_bytes());
        plain.push(ATYP_DOMAIN);
        plain.push(11);
        plain.extend_from_slice(b"example.com");
        plain.extend_from_slice(&fnv1a32(&plain).to_be_bytes());

        let extra: [&[u8]; 2] = [&auth_block, &conn_nonce];
        let len_key = kdf16(cmd_key, KDF_SALT_HEADER_LEN_KEY, &extra);
        let len_nonce = kdf12(cmd_key, KDF_SALT_HEADER_LEN_IV, &extra);
        let hdr_key = kdf16(cmd_key, KDF_SALT_HEADER_KEY, &extra);
        let hdr_nonce = kdf12(cmd_key, KDF_SALT_HEADER_IV, &extra);

        let mut enc_len = (plain.len() as u16).to_be_bytes().to_vec();
        Aes128Gcm::new_from_slice(&len_key)
            .unwrap()
            .encrypt_in_place((&len_nonce).into(), &auth_block, &mut enc_len)
            .unwrap();
        let mut enc_hdr = plain;
        Aes128Gcm::new_from_slice(&hdr_key)
            .unwrap()
            .encrypt_in_place((&hdr_nonce).into(), &auth_block, &mut enc_hdr)
            .unwrap();

        let mut out = Vec::new();
        out.extend_from_slice(&auth_block);
        out.extend_from_slice(&enc_len);
        out.extend_from_slice(&conn_nonce);
        out.extend_from_slice(&enc_hdr);
        out
    }

    #[tokio::test]
    async fn vmess_aead_gcm_and_chacha20_roundtrip_echo() {
        let uuid = parse_uuid_bytes("b831381d-6324-4d53-ad4f-8cda48b30811").unwrap();
        let cmd_key = derive_cmd_key(&uuid);
        let auth_id_key = kdf16(&cmd_key, KDF_SALT_AUTH_ID, &[]);
        let users = vec![VmessUserKey {
            name: "alice".to_owned(),
            cmd_key,
            auth_id_key,
        }];
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        for (security, masking) in [(SEC_AES_128_GCM, true), (SEC_CHACHA20_POLY1305, false)] {
            let (mut client, server) = tokio::io::duplex(64 * 1024);
            let users_srv = users.clone();
            let peer: SocketAddr = "127.0.0.1:47000".parse().unwrap();
            let srv_task = tokio::spawn(async move {
                handle_client(server, peer, &users_srv, "vmess-in", Arc::new(EchoRouter)).await
            });

            let req_key = [0x11u8; 16];
            let req_iv = [0x22u8; 16];
            let resp_key: [u8; 16] = Sha256::digest(req_key)[..16].try_into().unwrap();
            let resp_iv: [u8; 16] = Sha256::digest(req_iv)[..16].try_into().unwrap();
            let resp_hdr_byte = 0x5au8;

            let wire_req = build_aead_request(
                &cmd_key,
                now,
                req_key,
                req_iv,
                resp_hdr_byte,
                security,
                masking,
            );
            client.write_all(&wire_req).await.unwrap();

            let mut c_up = BodyCipher::new(security, &req_key, &req_iv).unwrap();
            let mut c_up_mask = masking.then(|| ShakeMask::new(&req_iv));
            let mut wire = Vec::new();
            encode_chunk_into(&mut c_up, &mut c_up_mask, b"hello-vmess-aead", &mut wire).unwrap();
            encode_chunk_into(&mut c_up, &mut c_up_mask, &[], &mut wire).unwrap();
            client.write_all(&wire).await.unwrap();
            client.flush().await.unwrap();

            // Read & verify 38-byte AEAD response header
            let mut resp_wire = [0u8; 38];
            client.read_exact(&mut resp_wire).await.unwrap();
            let mut len_plain = resp_wire[..18].to_vec();
            let resp_len_nonce = kdf12(&resp_iv, KDF_SALT_RESP_LEN_IV, &[]);
            Aes128Gcm::new_from_slice(&kdf16(&resp_key, KDF_SALT_RESP_LEN_KEY, &[]))
                .unwrap()
                .decrypt_in_place((&resp_len_nonce).into(), b"", &mut len_plain)
                .unwrap();
            assert_eq!(u16::from_be_bytes([len_plain[0], len_plain[1]]), 4);
            let mut hdr_plain = resp_wire[18..38].to_vec();
            let resp_hdr_nonce = kdf12(&resp_iv, KDF_SALT_RESP_IV, &[]);
            Aes128Gcm::new_from_slice(&kdf16(&resp_key, KDF_SALT_RESP_KEY, &[]))
                .unwrap()
                .decrypt_in_place((&resp_hdr_nonce).into(), b"", &mut hdr_plain)
                .unwrap();
            assert_eq!(hdr_plain[0], resp_hdr_byte);

            let mut c_down = BodyCipher::new(security, &resp_key, &resp_iv).unwrap();
            let mut c_down_mask = masking.then(|| ShakeMask::new(&resp_iv));
            let mut echoed = Vec::new();
            assert!(
                read_chunk_into(&mut client, &mut c_down, &mut c_down_mask, &mut echoed)
                    .await
                    .unwrap()
            );
            assert_eq!(echoed, b"hello-vmess-aead");

            drop(client);
            srv_task.await.unwrap().unwrap();
        }
    }

    #[test]
    fn body_cipher_exhausts_after_u16_max_without_wrapping() {
        let key = [0x33u8; 16];
        let iv = [0x44u8; 16];
        for security in [SEC_AES_128_GCM, SEC_CHACHA20_POLY1305] {
            let mut enc = BodyCipher::new(security, &key, &iv).unwrap();
            let mut dec = BodyCipher::new(security, &key, &iv).unwrap();
            if let BodyCipher::Encrypted { next, .. } = &mut enc {
                *next = Some(u16::MAX);
            }
            if let BodyCipher::Encrypted { next, .. } = &mut dec {
                *next = Some(u16::MAX);
            }

            // Chunk 65535 (u16::MAX) must succeed on both seal and decrypt.
            let mut sealed = Vec::new();
            enc.seal_into(b"last-valid-chunk", &mut sealed).unwrap();
            dec.decrypt_in_place(&mut sealed).unwrap();
            assert_eq!(sealed, b"last-valid-chunk");

            // Chunk 65536 must fail instead of wrapping counter to 0.
            let mut extra = Vec::new();
            let seal_err = enc.seal_into(b"overflow", &mut extra).unwrap_err();
            assert!(
                seal_err.to_string().contains("exhausted"),
                "unexpected seal error: {seal_err}"
            );

            // Even a chunk encrypted with counter 0 must be rejected rather than decrypted.
            let mut fresh_enc = BodyCipher::new(security, &key, &iv).unwrap();
            let mut wrapped_zero = Vec::new();
            fresh_enc
                .seal_into(b"wrapped-zero", &mut wrapped_zero)
                .unwrap();
            let dec_err = dec.decrypt_in_place(&mut wrapped_zero).unwrap_err();
            assert_eq!(dec_err.kind(), io::ErrorKind::InvalidData);
            assert!(
                dec_err.to_string().contains("exhausted"),
                "unexpected decrypt error: {dec_err}"
            );
        }
    }
}
