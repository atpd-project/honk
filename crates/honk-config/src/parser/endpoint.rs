use super::cursor::{BodySyntax, Segment};
use super::diagnostics::ParserDiagnostics;
use super::read::{self, Text};
use super::scalars::scalar_error;
use crate::endpoint::{EndpointConfig, EndpointPeer, EndpointType};

pub(super) fn parse_endpoint_section(
    section: &[Segment<'_, '_>],
    diagnostics: &mut ParserDiagnostics<'_>,
) -> Result<Vec<EndpointConfig>, super::ParseFailure> {
    let mut endpoints = Vec::new();
    let mut entry_index = 0usize;

    for root in section {
        let Some(body) = root.body_with(BodySyntax::Entries) else {
            continue;
        };
        for child in body {
            let Some(header) = read::block_header(&child) else {
                continue;
            };
            let name_text = match header.kv() {
                Some((tag, val)) if val.raw().is_empty() => tag,
                _ => header,
            };
            let name = name_text.unquote().raw().trim().to_owned();
            if name.is_empty() {
                return Err(scalar_error(
                    Text::segment(&child),
                    "invalid-endpoint-name",
                    "endpoint",
                    "endpoint block must have a non-empty name",
                )
                .into());
            }
            entry_index += 1;
            diagnostics.at_section("endpoint", Text::segment(&child));
            diagnostics.entry_text(Text::segment(&child).trim(), entry_index);

            let mut kind: Option<EndpointType> = None;
            let mut listen = String::new();
            let mut local_address: Vec<String> = Vec::new();
            let mut private_key: Option<String> = None;
            let mut peers: Vec<EndpointPeer> = Vec::new();
            let mut mtu: Option<u16> = None;
            let mut advertise_routes: Vec<String> = Vec::new();
            let mut tls_cert: Option<String> = None;
            let mut tls_key: Option<String> = None;
            let mut path: Option<String> = None;
            let mut username: Option<String> = None;
            let mut password: Option<String> = None;

            for line in read::child_statements(&child, diagnostics, BodySyntax::Statements) {
                if line.has_error() {
                    continue;
                }
                let Some((key_text, val_text)) = line.kv() else {
                    continue;
                };
                let key = key_text.raw();
                let unquoted = val_text.unquote().raw().trim().to_owned();
                match key {
                    "type" | "protocol" => {
                        kind = Some(EndpointType::parse(&unquoted).ok_or_else(|| {
                            scalar_error(
                                val_text,
                                "invalid-endpoint-type",
                                "endpoint.type",
                                "endpoint type must be wireguard or masque",
                            )
                        })?);
                    }
                    "listen" | "address" => listen = unquoted,
                    "local_address" => {
                        local_address.extend(
                            unquoted
                                .split(',')
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_owned),
                        );
                    }
                    "private_key" => private_key = (!unquoted.is_empty()).then_some(unquoted),
                    "peer" | "peer_public_key" => {
                        if !unquoted.is_empty() {
                            peers.push(parse_peer_spec(&unquoted));
                        }
                    }
                    "mtu" => {
                        mtu = Some(unquoted.parse::<u16>().map_err(|_| {
                            scalar_error(
                                val_text,
                                "invalid-endpoint-mtu",
                                "endpoint.mtu",
                                "endpoint mtu must be an integer between 1280 and 9000",
                            )
                        })?);
                    }
                    "advertise_routes" => {
                        advertise_routes.extend(
                            unquoted
                                .split(',')
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_owned),
                        );
                    }
                    "tls_cert" | "cert" => tls_cert = (!unquoted.is_empty()).then_some(unquoted),
                    "tls_key" | "key" => tls_key = (!unquoted.is_empty()).then_some(unquoted),
                    "path" => path = (!unquoted.is_empty()).then_some(unquoted),
                    "username" => username = (!unquoted.is_empty()).then_some(unquoted),
                    "password" => password = (!unquoted.is_empty()).then_some(unquoted),
                    _ => {
                        return Err(scalar_error(
                            key_text,
                            "unknown-endpoint-setting",
                            "endpoint",
                            "unknown endpoint setting",
                        )
                        .into());
                    }
                }
            }

            let Some(kind) = kind else {
                return Err(scalar_error(
                    Text::segment(&child),
                    "missing-endpoint-type",
                    "endpoint.type",
                    "endpoint block requires type (wireguard or masque)",
                )
                .into());
            };

            let cfg = EndpointConfig {
                name,
                kind,
                listen,
                local_address,
                private_key,
                peers,
                mtu,
                advertise_routes,
                tls_cert,
                tls_key,
                path,
                username,
                password,
            };
            if cfg.validate().is_err() {
                return Err(scalar_error(
                    Text::segment(&child),
                    "invalid-endpoint-config",
                    "endpoint",
                    "invalid endpoint configuration",
                )
                .into());
            }
            endpoints.push(cfg);
        }
    }

    Ok(endpoints)
}

/// Parse compact peer string `<public_key_b64>[@<host:port>]`.
fn parse_peer_spec(raw: &str) -> EndpointPeer {
    let (pub_key, endpoint) = match raw.split_once('@') {
        Some((k, ep)) => (k.trim().to_owned(), Some(ep.trim().to_owned())),
        None => (raw.trim().to_owned(), None),
    };
    EndpointPeer {
        public_key: pub_key,
        preshared_key: None,
        endpoint,
        allowed_ips: Vec::new(),
        persistent_keepalive: None,
    }
}
