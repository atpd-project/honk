use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::TlsOptions;
use crate::node::{XhttpOptions, headers};

#[derive(Debug, Clone, PartialEq)]
pub struct StreamTransportOptions {
    pub transport: String,
    pub ws_path: Option<String>,
    pub ws_host: Option<String>,
    /// Additional WebSocket/HTTPUpgrade upgrade headers (`Host` stays in [`Self::ws_host`]).
    pub ws_headers: BTreeMap<String, String>,
    /// WebSocket 0-RTT early data byte limit (`0` disables early data).
    pub ws_max_early_data: u32,
    /// HTTP header carrying base64url early data (e.g. `sec-websocket-protocol`), or `None` for URI path mode.
    pub ws_early_data_header: Option<String>,
    pub grpc_service: Option<String>,
    /// HTTP stream transport method (`PUT`/`GET`/`POST`, empty = `PUT` per V2Ray HTTP).
    pub http_method: Option<String>,
    pub xhttp: Option<XhttpOptions>,
}

impl Default for StreamTransportOptions {
    fn default() -> Self {
        Self {
            transport: "tcp".to_string(),
            ws_path: None,
            ws_host: None,
            ws_headers: BTreeMap::new(),
            ws_max_early_data: 0,
            ws_early_data_header: None,
            grpc_service: None,
            http_method: None,
            xhttp: None,
        }
    }
}

impl StreamTransportOptions {
    pub const MAX_EARLY_DATA: u32 = 65_535;

    pub fn is_xhttp(&self) -> bool {
        self.transport == "xhttp"
    }

    pub fn validate(&self) -> Result<(), (&'static str, &'static str)> {
        self.check()
    }

    /// Extract Xray-style `?ed=<N>` early data parameter from [`Self::ws_path`].
    pub fn extract_ws_ed_query(&mut self) -> Result<(), &'static str> {
        let Some(path) = self.ws_path.as_deref() else {
            return Ok(());
        };
        let Some((base, query)) = path.split_once('?') else {
            return Ok(());
        };
        let mut kept = Vec::new();
        let mut parsed_ed: Option<u32> = None;
        for pair in query.split('&') {
            if let Some((key, value)) = pair.split_once('=')
                && key == "ed"
            {
                let value: u32 = value
                    .parse()
                    .ok()
                    .filter(|&n| n <= Self::MAX_EARLY_DATA)
                    .ok_or("WebSocket ed early data limit must be 0..=65535")?;
                if parsed_ed.replace(value).is_some_and(|prev| prev != value) {
                    return Err("conflicting WebSocket ed early data parameters");
                }
            } else if !pair.is_empty() {
                kept.push(pair);
            }
        }
        if let Some(ed) = parsed_ed {
            self.ws_path = Some(if kept.is_empty() {
                base.to_owned()
            } else {
                format!("{base}?{}", kept.join("&"))
            });
            if ed > 0 && self.ws_max_early_data == 0 {
                self.ws_max_early_data = ed;
                if self.ws_early_data_header.is_none() {
                    self.ws_early_data_header = Some("sec-websocket-protocol".to_owned());
                }
            }
        }
        Ok(())
    }

    pub fn normalize(&mut self) -> Result<(), (&'static str, &'static str)> {
        let kind = crate::options::vocab::xhttp_stream_transport(&self.transport)
            .map_err(|message| ("transport", message))?;
        if kind == "xhttp" {
            self.transport = "xhttp".into();
            self.xhttp
                .get_or_insert_with(Default::default)
                .normalize()
                .map_err(|message| ("xhttp", message))?;
        }
        self.ws_early_data_header = self
            .ws_early_data_header
            .take()
            .map(|value| value.trim().to_ascii_lowercase())
            .filter(|value| !value.is_empty());
        self.http_method = self
            .http_method
            .take()
            .map(|value| value.trim().to_ascii_uppercase())
            .filter(|value| !value.is_empty());
        headers::normalize(&mut self.ws_headers).map_err(|message| ("ws_headers", message))?;
        self.check()
    }

    /// Headers tungstenite writes or verifies itself, plus ones that would
    /// alter framing.
    const MANAGED_WS_HEADERS: &[&str] = &[
        "host",
        "connection",
        "upgrade",
        "sec-websocket-key",
        "sec-websocket-version",
        "sec-websocket-extensions",
        "sec-websocket-accept",
        "sec-websocket-protocol",
        "content-length",
        "transfer-encoding",
    ];

    /// Headers reserved for HTTP framing or WebSocket handshake integrity, excluding
    /// `sec-websocket-protocol` which carries early data in Xray/sing-box configs.
    const FORBIDDEN_EARLY_DATA_HEADERS: &[&str] = &[
        "host",
        "connection",
        "upgrade",
        "sec-websocket-key",
        "sec-websocket-version",
        "sec-websocket-extensions",
        "sec-websocket-accept",
        "content-length",
        "transfer-encoding",
    ];

    pub(in crate::node) fn check(&self) -> Result<(), (&'static str, &'static str)> {
        let kind = crate::options::vocab::xhttp_stream_transport(&self.transport)
            .map_err(|message| ("transport", message))?;
        if kind == "xhttp" {
            if !self.is_xhttp() {
                return Err((
                    "transport",
                    "XHTTP transport must be normalized before admission",
                ));
            }
            self.xhttp
                .as_ref()
                .ok_or(("xhttp", "XHTTP requires canonical options"))?
                .validate()
                .map_err(|message| ("xhttp", message))?;
            if self.ws_path.is_some()
                || self.ws_host.is_some()
                || !self.ws_headers.is_empty()
                || self.ws_max_early_data > 0
                || self.ws_early_data_header.is_some()
                || self.grpc_service.is_some()
            {
                return Err(("xhttp", "XHTTP cannot use WebSocket or gRPC options"));
            }
        } else if self.xhttp.is_some() {
            return Err(("xhttp", "XHTTP options require XHTTP transport"));
        }
        if kind == "quic"
            && (self.xhttp.is_some()
                || self.ws_path.is_some()
                || self.ws_host.is_some()
                || !self.ws_headers.is_empty()
                || self.ws_max_early_data > 0
                || self.ws_early_data_header.is_some()
                || self.grpc_service.is_some())
        {
            return Err((
                "transport",
                "QUIC transport cannot use WebSocket, gRPC or XHTTP options",
            ));
        }
        if !self.ws_headers.is_empty() {
            if !matches!(kind, "ws" | "httpupgrade" | "http") {
                return Err((
                    "ws_headers",
                    "headers require WebSocket, HTTPUpgrade, or HTTP transport",
                ));
            }
            headers::validate(&self.ws_headers, Self::MANAGED_WS_HEADERS)
                .map_err(|message| ("ws_headers", message))?;
        }
        if let Some(method) = self.http_method.as_deref() {
            if kind != "http" {
                return Err(("transport", "http method requires HTTP transport"));
            }
            if !matches!(
                method,
                "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS"
            ) {
                return Err(("transport", "unsupported HTTP transport method"));
            }
        }
        if self.ws_max_early_data > 0 || self.ws_early_data_header.is_some() {
            if kind != "ws" {
                return Err((
                    "ws_max_early_data",
                    "WebSocket early data requires WebSocket transport",
                ));
            }
            if self.ws_max_early_data == 0 || self.ws_max_early_data > Self::MAX_EARLY_DATA {
                return Err((
                    "ws_max_early_data",
                    "WebSocket max early data must be 1..=65535 when enabled",
                ));
            }
            if let Some(header) = self.ws_early_data_header.as_deref() {
                let normalized = header.to_ascii_lowercase();
                if http::header::HeaderName::from_bytes(normalized.as_bytes()).is_err() {
                    return Err((
                        "ws_early_data_header",
                        "invalid WebSocket early data header name",
                    ));
                }
                if Self::FORBIDDEN_EARLY_DATA_HEADERS.contains(&normalized.as_str()) {
                    return Err((
                        "ws_early_data_header",
                        "reserved WebSocket early data header name",
                    ));
                }
                if self.ws_headers.contains_key(&normalized) {
                    return Err((
                        "ws_early_data_header",
                        "WebSocket early data header collides with ws_headers",
                    ));
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct QuicOptions {
    pub tls: TlsOptions,
    pub mtu: Option<u16>,
    pub disable_mtu_discovery: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum MultiplexProtocol {
    #[default]
    H2Mux,
    Smux,
    Yamux,
}

impl MultiplexProtocol {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::H2Mux => "h2mux",
            Self::Smux => "smux",
            Self::Yamux => "yamux",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct MultiplexBrutalOptions {
    pub enabled: bool,
    pub up_mbps: u32,
    pub down_mbps: u32,
}

impl MultiplexBrutalOptions {
    pub const MIN_SPEED_BPS: u64 = 65_536;

    pub fn normalize(&mut self) {
        if !self.enabled {
            *self = Self::default();
        }
    }

    pub fn send_bps(&self) -> u64 {
        u64::from(self.up_mbps).saturating_mul(1_000_000)
    }

    pub fn receive_bps(&self) -> u64 {
        u64::from(self.down_mbps).saturating_mul(1_000_000)
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if !self.enabled {
            return Ok(());
        }
        if self.send_bps() < Self::MIN_SPEED_BPS {
            return Err("multiplex brutal upload speed must be at least 1 Mbps");
        }
        if self.receive_bps() < Self::MIN_SPEED_BPS {
            return Err("multiplex brutal download speed must be at least 1 Mbps");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct MultiplexOptions {
    pub enabled: bool,
    pub protocol: MultiplexProtocol,
    pub max_connections: u16,
    pub min_streams: u16,
    pub max_streams: u16,
    pub padding: bool,
    pub brutal: MultiplexBrutalOptions,
}

impl MultiplexOptions {
    pub fn normalize(&mut self) {
        if !self.enabled {
            *self = Self::default();
        } else {
            self.brutal.normalize();
        }
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if !self.enabled {
            return Ok(());
        }
        if self.max_connections > 128 {
            return Err("multiplex max_connections must be at most 128");
        }
        if self.min_streams > 1024 || self.max_streams > 1024 {
            return Err("multiplex min_streams/max_streams must be at most 1024");
        }
        if self.max_streams > 0 && (self.max_connections > 0 || self.min_streams > 0) {
            return Err("multiplex max_streams cannot combine with max_connections or min_streams");
        }
        self.brutal.validate()?;
        Ok(())
    }

    pub(in crate::node) fn fingerprint_into(&self, out: &mut String) {
        if !self.enabled {
            return;
        }
        use std::fmt::Write;
        let _ = write!(
            out,
            "|mux:{},{},{},{},{}",
            self.protocol.as_str(),
            self.max_connections,
            self.min_streams,
            self.max_streams,
            u8::from(self.padding)
        );
        if self.brutal.enabled {
            let _ = write!(
                out,
                ",brutal:{}:{}",
                self.brutal.up_mbps, self.brutal.down_mbps
            );
        }
    }
}
