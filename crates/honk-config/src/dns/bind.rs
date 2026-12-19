use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use thiserror::Error;
use url::Host;

/// Transports served by a standalone DNS bind endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsBindTransport {
    Udp,
    Tcp,
    TcpUdp,
}

/// A validated standalone DNS bind endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsBindEndpoint {
    transport: DnsBindTransport,
    host: String,
    port: u16,
}

/// Error returned when `dns.bind` is not a supported bind endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("invalid dns.bind {value:?}: {reason}")]
pub struct DnsBindError {
    value: String,
    reason: &'static str,
}

impl DnsBindError {
    fn new(value: &str, reason: &'static str) -> Self {
        Self {
            value: value.to_string(),
            reason,
        }
    }
}

impl DnsBindEndpoint {
    /// Parse one non-empty `dns.bind` value.
    pub fn parse(value: &str) -> Result<Self, DnsBindError> {
        if value.is_empty() {
            return Err(DnsBindError::new(value, "an endpoint value is required"));
        }

        let Some((scheme, authority)) = value.split_once("://") else {
            let address = value.parse::<SocketAddr>().map_err(|_| {
                DnsBindError::new(value, "a bare endpoint must be a numeric IP socket address")
            })?;
            return Ok(Self {
                transport: DnsBindTransport::Udp,
                host: address.ip().to_string(),
                port: address.port(),
            });
        };

        let transport = if scheme.eq_ignore_ascii_case("udp") {
            DnsBindTransport::Udp
        } else if scheme.eq_ignore_ascii_case("tcp") {
            DnsBindTransport::Tcp
        } else if scheme.eq_ignore_ascii_case("tcp+udp") {
            DnsBindTransport::TcpUdp
        } else {
            return Err(DnsBindError::new(
                value,
                "unsupported scheme (expected udp://, tcp://, or tcp+udp://)",
            ));
        };

        if authority
            .chars()
            .any(|character| matches!(character, '/' | '?' | '#' | '@' | '\\' | '%'))
        {
            return Err(DnsBindError::new(
                value,
                "the endpoint must contain only a host and port",
            ));
        }

        let (host, port) = parse_bind_authority(value, authority)?;
        Ok(Self {
            transport,
            host,
            port,
        })
    }

    pub fn tcp_enabled(&self) -> bool {
        matches!(
            self.transport,
            DnsBindTransport::Tcp | DnsBindTransport::TcpUdp
        )
    }

    pub fn udp_enabled(&self) -> bool {
        matches!(
            self.transport,
            DnsBindTransport::Udp | DnsBindTransport::TcpUdp
        )
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }
}

fn parse_bind_authority(value: &str, authority: &str) -> Result<(String, u16), DnsBindError> {
    let (host, port, bracketed) = if let Some(bracketed) = authority.strip_prefix('[') {
        let close = bracketed
            .find(']')
            .ok_or_else(|| DnsBindError::new(value, "malformed bracketed IPv6 host"))?;
        let host = &bracketed[..close];
        let suffix = &bracketed[close + 1..];
        let port = suffix
            .strip_prefix(':')
            .ok_or_else(|| DnsBindError::new(value, "an explicit port is required"))?;
        (host, port, true)
    } else {
        let (host, port) = authority
            .rsplit_once(':')
            .ok_or_else(|| DnsBindError::new(value, "an explicit port is required"))?;
        if host.contains(':') || host.contains('[') || host.contains(']') {
            return Err(DnsBindError::new(value, "IPv6 hosts must use brackets"));
        }
        (host, port, false)
    };

    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(DnsBindError::new(
            value,
            "the port must be an explicit decimal u16",
        ));
    }
    let port = port
        .parse::<u16>()
        .map_err(|_| DnsBindError::new(value, "the port must be an explicit decimal u16"))?;

    let host = if bracketed {
        host.parse::<Ipv6Addr>()
            .map(|address| address.to_string())
            .map_err(|_| DnsBindError::new(value, "malformed bracketed IPv6 host"))?
    } else if host.is_empty() {
        String::new()
    } else if let Ok(address) = host.parse::<IpAddr>() {
        address.to_string()
    } else {
        match Host::parse(host) {
            Ok(Host::Domain(domain)) => domain,
            _ => return Err(DnsBindError::new(value, "invalid host")),
        }
    };

    Ok((host, port))
}
