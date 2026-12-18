//! VLESS request header wire framing.

use std::net::SocketAddr;

use crate::cool::VLESS_MUX_COMMAND;

pub const VLESS_VERSION: u8 = 0x00;
pub const CMD_TCP: u8 = 0x01;
pub const CMD_UDP: u8 = 0x02;
/// Xray bounds command-UDP frames to 8192 bytes including the u16 length.
pub const MAX_NATIVE_PACKET_SIZE: usize = 8190;

pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x02;
pub const ATYP_IPV6: u8 = 0x03;

pub fn parse_uuid(uuid_str: &str) -> anyhow::Result<[u8; 16]> {
    let uuid = uuid::Uuid::parse_str(uuid_str)?;
    Ok(*uuid.as_bytes())
}

pub fn build_request_header(
    uuid_bytes: &[u8; 16],
    command: u8,
    target: Option<SocketAddr>,
    target_domain: Option<&str>,
    flow: Option<&str>,
) -> anyhow::Result<Vec<u8>> {
    let flow = match flow.filter(|flow| !flow.is_empty()) {
        None => None,
        Some("xtls-rprx-vision") => Some("xtls-rprx-vision"),
        Some(_) => anyhow::bail!("VLESS: unsupported flow"),
    };
    anyhow::ensure!(
        matches!(
            (command, target),
            (CMD_TCP, Some(_)) | (CMD_UDP, Some(_)) | (VLESS_MUX_COMMAND, None)
        ),
        "VLESS: invalid command target"
    );
    anyhow::ensure!(
        target.is_some() || target_domain.is_none(),
        "VLESS: command-Mux carries no target"
    );
    let addon_len = flow.map_or(0, |flow| 2 + flow.len());
    let encoded_address_len = match (target, target_domain) {
        (None, _) => 0,
        (Some(_), Some(domain)) => {
            anyhow::ensure!(
                domain.len() <= u8::MAX as usize,
                "VLESS: target domain exceeds 255 bytes"
            );
            1 + 1 + domain.len()
        }
        (Some(target), None) if target.is_ipv6() => 1 + 16,
        (Some(_), None) => 1 + 4,
    };
    let mut buf = Vec::with_capacity(1 + 16 + 1 + addon_len + 1 + 2 + encoded_address_len);

    buf.push(VLESS_VERSION);
    buf.extend_from_slice(uuid_bytes);
    buf.push(addon_len as u8);
    if let Some(flow) = flow {
        buf.push(0x0a);
        buf.push(flow.len() as u8);
        buf.extend_from_slice(flow.as_bytes());
    }
    buf.push(command);
    let Some(target) = target else {
        return Ok(buf);
    };
    buf.extend_from_slice(&target.port().to_be_bytes());
    if let Some(domain) = target_domain {
        buf.push(ATYP_DOMAIN);
        buf.push(domain.len() as u8);
        buf.extend_from_slice(domain.as_bytes());
    } else {
        match target {
            SocketAddr::V4(address) => {
                buf.push(ATYP_IPV4);
                buf.extend_from_slice(&address.ip().octets());
            }
            SocketAddr::V6(address) => {
                buf.push(ATYP_IPV6);
                buf.extend_from_slice(&address.ip().octets());
            }
        }
    }
    Ok(buf)
}
