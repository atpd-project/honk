use super::cursor::{BodySyntax, Segment};
use super::diagnostics::ParserDiagnostics;
use super::read::{self, Text};
use super::scalars::{scalar_error, strict_bool};
use crate::inbound::{InboundConfig, InboundType};

pub(super) fn parse_inbound_section(
    section: &[Segment<'_, '_>],
    diagnostics: &mut ParserDiagnostics<'_>,
) -> Result<Vec<InboundConfig>, super::ParseFailure> {
    let mut inbounds = Vec::new();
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
                    "invalid-inbound-name",
                    "inbound",
                    "inbound block must have a non-empty name",
                )
                .into());
            }
            entry_index += 1;
            diagnostics.at_section("inbound", Text::segment(&child));
            diagnostics.entry_text(Text::segment(&child).trim(), entry_index);

            let mut kind: Option<InboundType> = None;
            let mut listen = String::new();
            let mut username: Option<String> = None;
            let mut password: Option<String> = None;
            let mut method: Option<String> = None;
            let mut uuid: Option<String> = None;
            let mut flow: Option<String> = None;
            let mut udp = true;
            let mut tls_cert: Option<String> = None;
            let mut tls_key: Option<String> = None;
            let mut reality_dest: Option<String> = None;
            let mut reality_private_key: Option<String> = None;
            let mut reality_short_ids: Vec<String> = Vec::new();
            let mut reality_server_names: Vec<String> = Vec::new();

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
                        kind = Some(InboundType::parse(&unquoted).ok_or_else(|| {
                            scalar_error(
                                val_text,
                                "invalid-inbound-type",
                                "inbound.type",
                                "inbound type must be mixed, ss, hysteria2, vless, trojan, or snell",
                            )
                        })?);
                    }
                    "listen" | "address" => listen = unquoted,
                    "username" => username = (!unquoted.is_empty()).then_some(unquoted),
                    "password" | "psk" => password = (!unquoted.is_empty()).then_some(unquoted),
                    "method" | "cipher" => method = (!unquoted.is_empty()).then_some(unquoted),
                    "uuid" => uuid = (!unquoted.is_empty()).then_some(unquoted),
                    "flow" => flow = (!unquoted.is_empty()).then_some(unquoted),
                    "udp" => {
                        udp = strict_bool(&unquoted).ok_or_else(|| {
                            scalar_error(
                                val_text,
                                "invalid-inbound-bool",
                                "inbound.udp",
                                "udp must be true or false",
                            )
                        })?;
                    }
                    "tls_cert" | "cert" => tls_cert = (!unquoted.is_empty()).then_some(unquoted),
                    "tls_key" | "key" => tls_key = (!unquoted.is_empty()).then_some(unquoted),
                    "reality_dest" | "dest" => {
                        reality_dest = (!unquoted.is_empty()).then_some(unquoted)
                    }
                    "reality_private_key" => {
                        reality_private_key = (!unquoted.is_empty()).then_some(unquoted)
                    }
                    "reality_short_ids" | "short_ids" => {
                        reality_short_ids = unquoted
                            .split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .collect();
                    }
                    "reality_server_names" | "server_names" => {
                        reality_server_names = unquoted
                            .split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .collect();
                    }
                    _ => {
                        return Err(scalar_error(
                            key_text,
                            "unknown-inbound-setting",
                            "inbound",
                            "unknown inbound setting",
                        )
                        .into());
                    }
                }
            }

            let Some(kind) = kind else {
                return Err(scalar_error(
                    Text::segment(&child),
                    "missing-inbound-type",
                    "inbound.type",
                    "inbound block requires type (mixed, ss, hysteria2, or vless)",
                )
                .into());
            };
            let cfg = InboundConfig {
                name,
                kind,
                listen,
                username,
                password,
                method,
                uuid,
                flow,
                udp,
                tls_cert,
                tls_key,
                reality_dest,
                reality_private_key,
                reality_short_ids,
                reality_server_names,
            };
            if cfg.validate().is_err() {
                return Err(scalar_error(
                    Text::segment(&child),
                    "invalid-inbound-config",
                    "inbound",
                    "invalid inbound configuration (check listen address, credentials, and TLS files)",
                )
                .into());
            }
            inbounds.push(cfg);
        }
    }

    Ok(inbounds)
}
