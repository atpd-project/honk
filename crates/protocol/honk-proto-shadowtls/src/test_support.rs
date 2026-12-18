//! Loopback ShadowTLS v3 test server helpers.

use std::io::{self, Cursor};
use std::sync::Arc;

use honk_config::node::{Node, OutboundConfig, ShadowTlsConfig, TlsOptions};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::hmac::ShadowTlsHmac;
use crate::{
    SESSION_ID_LEN, SESSION_ID_OFFSET, ShadowTlsStream, TLS_CONTENT_ALERT,
    TLS_CONTENT_APPLICATION_DATA, TLS_CONTENT_HANDSHAKE, TLS_HANDSHAKE_CLIENT_HELLO,
    TLS_HANDSHAKE_SERVER_HELLO, apply_handshake_xor_mask,
};

pub fn tls13_server_config_with_pin() -> (Arc<tokio_rustls::rustls::ServerConfig>, String) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let pin: String = boring::x509::X509::from_der(cert.cert.der())
        .unwrap()
        .digest(boring::hash::MessageDigest::sha256())
        .unwrap()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
    let cfg = tokio_rustls::rustls::ServerConfig::builder_with_provider(
        tokio_rustls::rustls::crypto::ring::default_provider().into(),
    )
    .with_protocol_versions(&[&tokio_rustls::rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.cert.der().clone()], key)
    .unwrap();
    (Arc::new(cfg), pin)
}

pub fn tls13_server_config() -> Arc<tokio_rustls::rustls::ServerConfig> {
    tls13_server_config_with_pin().0
}

pub fn shadow_tls_node(port: u16, password: &str, sni: &str, skip_cert_verify: bool) -> Node {
    let mut node = Node {
        name: "shadowtls-test".into(),
        address: format!("127.0.0.1:{port}"),
        host: "127.0.0.1".into(),
        port,
        outbound: OutboundConfig::ShadowTls(ShadowTlsConfig {
            version: Some(3),
            password: Some(password.to_owned()),
            tls: TlsOptions {
                enabled: true,
                sni: Some(sni.to_owned()),
                skip_cert_verify,
                ..Default::default()
            },
            strict_mode: false,
        }),
        ..Default::default()
    };
    node.id = node.derive_id();
    node
}

pub async fn accept_shadow_tls_server(
    stream: tokio::net::TcpStream,
    server_password: &str,
) -> io::Result<ShadowTlsStream> {
    accept_shadow_tls_server_with_config(stream, server_password, tls13_server_config()).await
}

pub async fn accept_shadow_tls_server_with_config(
    stream: tokio::net::TcpStream,
    server_password: &str,
    server_config: Arc<tokio_rustls::rustls::ServerConfig>,
) -> io::Result<ShadowTlsStream> {
    accept_shadow_tls_server_with_mode(stream, server_password, server_config, true).await
}

fn encode_server_handshake_app_data(
    hmac_sr: &mut ShadowTlsHmac,
    xor_mask: Option<&[u8; 32]>,
    payload: &[u8],
    auth_ok: bool,
    out: &mut Vec<u8>,
) {
    let mut wire_payload = payload.to_vec();
    if let Some(mask) = xor_mask {
        apply_handshake_xor_mask(mask, &mut wire_payload);
    }
    hmac_sr.update(&wire_payload);
    let mut tag = hmac_sr.digest();
    if !auth_ok {
        tag[0] ^= 0xff;
    }
    let tagged_len = (wire_payload.len() + 4) as u16;
    out.extend_from_slice(&[TLS_CONTENT_APPLICATION_DATA, 0x03, 0x03]);
    out.extend_from_slice(&tagged_len.to_be_bytes());
    out.extend_from_slice(&tag);
    out.extend_from_slice(&wire_payload);
}

pub async fn accept_shadow_tls_server_with_mode(
    mut stream: tokio::net::TcpStream,
    server_password: &str,
    server_config: Arc<tokio_rustls::rustls::ServerConfig>,
    xor_handshake: bool,
) -> io::Result<ShadowTlsStream> {
    let mut header = [0u8; 5];
    stream.read_exact(&mut header).await?;
    if header[0] != TLS_CONTENT_HANDSHAKE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected ClientHello record",
        ));
    }
    let body_len = u16::from_be_bytes([header[3], header[4]]) as usize;
    let mut body = vec![0u8; body_len];
    stream.read_exact(&mut body).await?;

    let mut frame = Vec::with_capacity(5 + body_len);
    frame.extend_from_slice(&header);
    frame.extend_from_slice(&body);

    let initial_hmac = ShadowTlsHmac::new(server_password.as_bytes());
    let auth_ok = if body.len() >= SESSION_ID_OFFSET + SESSION_ID_LEN
        && body[0] == TLS_HANDSHAKE_CLIENT_HELLO
        && body[38] == SESSION_ID_LEN as u8
    {
        let received = body[67..71].to_vec();
        let mut zeroed = body.clone();
        zeroed[67..71].fill(0);
        let mut check = initial_hmac.clone();
        check.update(&zeroed);
        ShadowTlsHmac::authenticates_tag(&received, &check.digest())
    } else {
        false
    };

    let mut tls = tokio_rustls::rustls::ServerConnection::new(server_config)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    tls.read_tls(&mut Cursor::new(&frame))?;
    tls.process_new_packets()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut resp = Vec::new();
    while tls.wants_write() {
        tls.write_tls(&mut resp)?;
    }

    let mut pos = 0usize;
    let mut hmac_sr = initial_hmac.clone();
    let mut hmac_cd = None;
    let mut hmac_sd = None;
    let mut server_app_data_xor: Option<[u8; 32]> = None;
    let mut out = Vec::new();
    while pos + 5 <= resp.len() {
        let rec_len = u16::from_be_bytes([resp[pos + 3], resp[pos + 4]]) as usize;
        let rec_end = pos + 5 + rec_len;
        let rec = &resp[pos..rec_end];
        if rec[0] == TLS_CONTENT_HANDSHAKE && rec.len() > 43 && rec[5] == TLS_HANDSHAKE_SERVER_HELLO
        {
            hmac_sr.update(&rec[11..43]);
            let mut cd = hmac_sr.clone();
            cd.update(b"C");
            let mut sd = hmac_sr.clone();
            sd.update(b"S");
            hmac_cd = Some(cd);
            hmac_sd = Some(sd);
            if xor_handshake {
                let mut xor_hasher = Sha256::new();
                xor_hasher.update(server_password.as_bytes());
                xor_hasher.update(&rec[11..43]);
                server_app_data_xor = Some(xor_hasher.finalize().into());
            }
            out.extend_from_slice(rec);
        } else if rec[0] == TLS_CONTENT_APPLICATION_DATA {
            encode_server_handshake_app_data(
                &mut hmac_sr,
                server_app_data_xor.as_ref(),
                &rec[5..],
                auth_ok,
                &mut out,
            );
        } else {
            out.extend_from_slice(rec);
        }
        pos = rec_end;
    }

    stream.write_all(&out).await?;
    stream.flush().await?;
    if !auth_ok {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "ClientHello HMAC mismatch",
        ));
    }

    while tls.is_handshaking() {
        let mut rec_hdr = [0u8; 5];
        stream.read_exact(&mut rec_hdr).await?;
        let rec_len = u16::from_be_bytes([rec_hdr[3], rec_hdr[4]]) as usize;
        let mut rec_body = vec![0u8; rec_len];
        stream.read_exact(&mut rec_body).await?;
        if rec_hdr[0] == TLS_CONTENT_ALERT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "client sent TLS alert during ShadowTLS handshake",
            ));
        }
        let mut rec = Vec::with_capacity(5 + rec_len);
        rec.extend_from_slice(&rec_hdr);
        rec.extend_from_slice(&rec_body);
        tls.read_tls(&mut Cursor::new(&rec))?;
        tls.process_new_packets()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    }
    assert!(!tls.is_handshaking());

    let mut ticket_raw = Vec::new();
    while tls.wants_write() {
        tls.write_tls(&mut ticket_raw)?;
    }
    if !ticket_raw.is_empty() {
        let mut ticket_pos = 0usize;
        let mut ticket_out = Vec::new();
        while ticket_pos + 5 <= ticket_raw.len() {
            let rec_len =
                u16::from_be_bytes([ticket_raw[ticket_pos + 3], ticket_raw[ticket_pos + 4]])
                    as usize;
            let rec_end = ticket_pos + 5 + rec_len;
            let rec = &ticket_raw[ticket_pos..rec_end];
            if rec[0] == TLS_CONTENT_APPLICATION_DATA {
                encode_server_handshake_app_data(
                    &mut hmac_sr,
                    server_app_data_xor.as_ref(),
                    &rec[5..],
                    true,
                    &mut ticket_out,
                );
            } else {
                ticket_out.extend_from_slice(rec);
            }
            ticket_pos = rec_end;
        }
        stream.write_all(&ticket_out).await?;
        stream.flush().await?;
    }

    Ok(ShadowTlsStream::new(
        Box::new(stream),
        hmac_cd.expect("ServerHello sets client data HMAC"),
        hmac_sd.expect("ServerHello sets server data HMAC"),
        Some(hmac_sr),
    ))
}
