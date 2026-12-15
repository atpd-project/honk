//! ShadowTLS v3 server inbound.
//!
//! 1. Reads the initial TLS ClientHello and checks the 4-byte HMAC-SHA1 tag at
//!    `body[67..71]` (`SESSION_ID_OFFSET + 28..32`).
//! 2. Unauthenticated probes are spliced transparently to `handshake_dest`.
//! 3. Authenticated clients complete a genuine TLS 1.3 handshake with
//!    `handshake_dest` (server `APPLICATION_DATA` records are XOR-masked with
//!    `SHA256(password || server_random)` and prefixed with 4-byte `hmac_sr`),
//!    then transition into ShadowTLS v3 HMAC-authenticated data framing forwarded
//!    to `inner_dest` (e.g., a local `ss` or `snell` inbound).

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use hmac::{Hmac, KeyInit as _, Mac as _};
use honk_config::inbound::{InboundConfig, WildcardSni};
use sha1::Sha1;
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tracing::debug;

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
    fn resolve_handshake_dest(&self, sni: Option<&str>, authed: bool) -> Option<Arc<str>> {
        if let Some(name) = sni.map(str::trim).filter(|s| !s.is_empty()) {
            let key = name.to_ascii_lowercase();
            if let Some(target) = self.handshake_for_server_name.get(&key) {
                return Some(Arc::clone(target));
            }
            if matches!(self.wildcard_sni, WildcardSni::All)
                || (authed && matches!(self.wildcard_sni, WildcardSni::Authed))
            {
                let formatted = if key.contains(':') && !key.starts_with('[') {
                    format!("[{key}]:443")
                } else {
                    format!("{key}:443")
                };
                return Some(Arc::from(formatted));
            }
        }
        self.default_handshake.as_ref().map(Arc::clone)
    }
}

const TLS_CONTENT_CHANGE_CIPHER_SPEC: u8 = 0x14;
const TLS_CONTENT_HANDSHAKE: u8 = 0x16;
const TLS_CONTENT_APPLICATION_DATA: u8 = 0x17;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const TLS_HANDSHAKE_SERVER_HELLO: u8 = 0x02;
const SESSION_ID_OFFSET: usize = 39;
const SESSION_ID_LEN: usize = 32;
const MAX_TLS_RECORD_LEN: usize = 16 * 1024 + 256;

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

pub async fn spawn(cfg: InboundConfig, listen: SocketAddr) -> anyhow::Result<JoinHandle<()>> {
    let passwords: Arc<Vec<(String, String)>> = Arc::new(
        cfg.effective_users()
            .into_iter()
            .map(|u| (u.name, u.credential))
            .collect(),
    );
    if passwords.is_empty() {
        anyhow::bail!("shadowtls inbound requires at least one password/user");
    }
    if cfg.wildcard_sni != WildcardSni::All
        && cfg
            .handshake_dest
            .as_deref()
            .is_none_or(|d| d.trim().is_empty())
    {
        anyhow::bail!("shadowtls inbound requires handshake/handshake_dest");
    }
    let default_handshake = cfg
        .handshake_dest
        .as_deref()
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .map(Arc::<str>::from);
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

    let listener = TcpListener::bind(listen).await?;
    let name = cfg.name.clone();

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
    let mut header = [0u8; 5];
    client.read_exact(&mut header).await?;
    let body_len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if header[0] != TLS_CONTENT_HANDSHAKE || body_len == 0 || body_len > MAX_TLS_RECORD_LEN {
        let Some(dest) = policy.default_handshake.as_ref() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "shadowtls non-TLS connection with no default handshake",
            ));
        };
        return splice_fallback(client, &header, dest).await;
    }
    let mut body = vec![0u8; body_len];
    client.read_exact(&mut body).await?;

    let mut ch_record = Vec::with_capacity(5 + body_len);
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
            if received == check.digest() {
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
        let Some(dest) = policy.resolve_handshake_dest(sni.as_deref(), false) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "shadowtls missing handshake destination for probe",
            ));
        };
        return splice_fallback(client, &ch_record, &dest).await;
    };
    if policy.strict_mode && !supports_tls13 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "shadowtls strict_mode requires TLS 1.3 ClientHello",
        ));
    }
    let Some(handshake_dest) = policy.resolve_handshake_dest(sni.as_deref(), true) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "shadowtls missing handshake destination",
        ));
    };
    let initial_hmac = StlsHmac::new(password.as_bytes());

    // Proxy the real TLS 1.3 handshake with `handshake_dest` and tag its
    // server APPLICATION_DATA records with `hmac_sr` + XOR mask.
    let mut hs_remote = TcpStream::connect(handshake_dest.as_ref()).await?;
    let _ = hs_remote.set_nodelay(true);
    hs_remote.write_all(&ch_record).await?;

    let mut hmac_sr = initial_hmac.clone();
    let mut server_random: Option<[u8; 32]> = None;
    let mut xor_mask: Option<[u8; 32]> = None;

    // Read server flight until we have relayed ServerHello + encrypted handshake.
    let mut rec_hdr = [0u8; 5];
    let mut rec_buf = Vec::new();
    let mut saw_server_app_data = false;
    loop {
        hs_remote.read_exact(&mut rec_hdr).await?;
        let rlen = u16::from_be_bytes([rec_hdr[3], rec_hdr[4]]) as usize;
        if rlen > MAX_TLS_RECORD_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "shadowtls oversized handshake record",
            ));
        }
        rec_buf.resize(rlen, 0);
        hs_remote.read_exact(&mut rec_buf).await?;

        match rec_hdr[0] {
            TLS_CONTENT_HANDSHAKE => {
                if rec_buf.len() >= 38 && rec_buf[0] == TLS_HANDSHAKE_SERVER_HELLO {
                    if policy.strict_mode && !server_hello_is_tls13(&rec_buf) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "shadowtls strict_mode rejected non-TLS 1.3 ServerHello",
                        ));
                    }
                    let sr: [u8; 32] = rec_buf[6..38].try_into().expect("32B server_random");
                    hmac_sr.update(&sr);
                    let mut sha = Sha256::new();
                    sha.update(password.as_bytes());
                    sha.update(sr);
                    let digest = sha.finalize();
                    let mut mask = [0u8; 32];
                    mask.copy_from_slice(&digest);
                    xor_mask = Some(mask);
                    server_random = Some(sr);
                }
                client.write_all(&rec_hdr).await?;
                client.write_all(&rec_buf).await?;
            }
            TLS_CONTENT_CHANGE_CIPHER_SPEC => {
                client.write_all(&rec_hdr).await?;
                client.write_all(&rec_buf).await?;
            }
            TLS_CONTENT_APPLICATION_DATA => {
                saw_server_app_data = true;
                let mut payload = rec_buf.clone();
                if let Some(mask) = &xor_mask {
                    for (i, b) in payload.iter_mut().enumerate() {
                        *b ^= mask[i % 32];
                    }
                }
                hmac_sr.update(&payload);
                let tag = hmac_sr.digest();
                let new_len = u16::try_from(payload.len() + 4)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "record overflow"))?;
                let mut out = Vec::with_capacity(5 + 4 + payload.len());
                out.extend_from_slice(&[TLS_CONTENT_APPLICATION_DATA, 0x03, 0x03]);
                out.extend_from_slice(&new_len.to_be_bytes());
                out.extend_from_slice(&tag);
                out.extend_from_slice(&payload);
                client.write_all(&out).await?;
                // TLS 1.3 server flight typically completes after encrypted Finished.
                if server_random.is_some() && rec_buf.len() < 1024 {
                    break;
                }
            }
            _ => {
                client.write_all(&rec_hdr).await?;
                client.write_all(&rec_buf).await?;
                if saw_server_app_data {
                    break;
                }
            }
        }
    }
    drop(hs_remote);

    let sr = server_random
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing TLS ServerHello"))?;
    let mut hmac_cd = StlsHmac::new(password.as_bytes());
    hmac_cd.update(&sr);
    hmac_cd.update(b"C");
    let mut hmac_sd = StlsHmac::new(password.as_bytes());
    hmac_sd.update(&sr);
    hmac_sd.update(b"S");

    let inner = TcpStream::connect(policy.inner_dest.as_ref()).await?;
    let _ = inner.set_nodelay(true);
    let (mut c_r, mut c_w) = client.into_split();
    let (mut i_r, mut i_w) = inner.into_split();

    // Client -> Inner: skip client CCS / handshake Finished, unwrap HMAC-tagged AppData.
    let c2i = async move {
        let mut hdr = [0u8; 5];
        let mut buf = Vec::new();
        while c_r.read_exact(&mut hdr).await.is_ok() {
            let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            if rlen > MAX_TLS_RECORD_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "shadowtls oversized client frame",
                ));
            }
            buf.resize(rlen, 0);
            c_r.read_exact(&mut buf).await?;
            if hdr[0] != TLS_CONTENT_APPLICATION_DATA || buf.len() < 4 {
                continue;
            }
            let received_tag = &buf[..4];
            let payload = &buf[4..];
            let mut candidate = hmac_cd.clone();
            candidate.update(payload);
            if received_tag != candidate.digest() {
                // Unauthenticated client TLS Finished record — ignore and keep waiting.
                continue;
            }
            hmac_cd = candidate;
            i_w.write_all(payload).await?;
        }
        let _ = i_w.shutdown().await;
        Ok::<(), io::Error>(())
    };

    // Inner -> Client: wrap plaintext in HMAC-tagged TLS APPLICATION_DATA records.
    let i2c = async move {
        let mut buf = vec![0u8; 16 * 1024];
        let mut out = Vec::with_capacity(16 * 1024 + 16);
        loop {
            let n = i_r.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            let payload = &buf[..n];
            hmac_sd.update(payload);
            let tag = hmac_sd.digest();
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

async fn splice_fallback(mut client: TcpStream, initial: &[u8], dest: &str) -> io::Result<()> {
    let mut remote = TcpStream::connect(dest).await?;
    let _ = remote.set_nodelay(true);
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
            policy
                .resolve_handshake_dest(Some("Example.COM"), false)
                .as_deref(),
            Some("93.184.216.34:443")
        );
        assert_eq!(
            policy
                .resolve_handshake_dest(Some("wild.org"), false)
                .as_deref(),
            Some("fallback.example:443")
        );
        assert_eq!(
            policy
                .resolve_handshake_dest(Some("wild.org"), true)
                .as_deref(),
            Some("wild.org:443")
        );
    }
}
