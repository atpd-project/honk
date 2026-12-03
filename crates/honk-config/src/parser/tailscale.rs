use super::cursor::{BodySyntax, Segment};
use super::diagnostics::ParserDiagnostics;
use super::read::{self, Text};
use super::scalars::{scalar_error, strict_bool};
use crate::tailscale::{DEFAULT_TAILSCALE_CONTROL_URL, TailscaleConfig};

fn parse_bool_field(
    field: &'static str,
    val_text: Text<'_, '_>,
    raw: &str,
    message: &'static str,
) -> Result<bool, crate::error::DetailedConfigError> {
    strict_bool(raw).ok_or_else(|| scalar_error(val_text, "invalid-tailscale-bool", field, message))
}

pub(super) fn parse_tailscale_section(
    section: &[Segment<'_, '_>],
    diagnostics: &mut ParserDiagnostics<'_>,
) -> Result<Vec<TailscaleConfig>, super::ParseFailure> {
    let mut instances = Vec::new();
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
                    "invalid-tailscale-name",
                    "tailscale",
                    "tailscale instance block must have a non-empty name",
                )
                .into());
            }
            entry_index += 1;
            diagnostics.at_section("tailscale", Text::segment(&child));
            diagnostics.entry_text(Text::segment(&child).trim(), entry_index);

            let mut control_url = DEFAULT_TAILSCALE_CONTROL_URL.to_owned();
            let mut auth_key: Option<String> = None;
            let mut hostname: Option<String> = None;
            let mut ephemeral = false;
            let mut accept_routes = false;
            let mut detour: Option<String> = None;
            let mut exit_node: Option<String> = None;
            let mut advertise_exit_node = false;
            let mut advertise_routes: Vec<ipnet::IpNet> = Vec::new();
            let mut advertise_tags: Vec<String> = Vec::new();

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
                    "control_url" => control_url = unquoted,
                    "auth_key" => auth_key = Some(unquoted),
                    "hostname" => hostname = Some(unquoted),
                    "detour" => detour = (!unquoted.is_empty()).then_some(unquoted),
                    "exit_node" => exit_node = (!unquoted.is_empty()).then_some(unquoted),
                    "ephemeral" => {
                        ephemeral = parse_bool_field(
                            "tailscale.ephemeral",
                            val_text,
                            &unquoted,
                            "ephemeral must be true or false",
                        )?;
                    }
                    "accept_routes" => {
                        accept_routes = parse_bool_field(
                            "tailscale.accept_routes",
                            val_text,
                            &unquoted,
                            "accept_routes must be true or false",
                        )?;
                    }
                    "advertise_exit_node" => {
                        advertise_exit_node = parse_bool_field(
                            "tailscale.advertise_exit_node",
                            val_text,
                            &unquoted,
                            "advertise_exit_node must be true or false",
                        )?;
                    }
                    "advertise_routes" => {
                        for part in unquoted.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                            let net = part.parse::<ipnet::IpNet>().map_err(|_| {
                                scalar_error(
                                    val_text,
                                    "invalid-tailscale-route",
                                    "tailscale.advertise_routes",
                                    "advertise_routes entries must be valid IPv4/IPv6 CIDRs",
                                )
                            })?;
                            if !advertise_routes.contains(&net) {
                                advertise_routes.push(net);
                            }
                        }
                    }
                    "advertise_tags" => {
                        for part in unquoted.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                            let owned = part.to_owned();
                            if !advertise_tags.contains(&owned) {
                                advertise_tags.push(owned);
                            }
                        }
                    }
                    _ => {
                        return Err(scalar_error(
                            key_text,
                            "unknown-tailscale-setting",
                            "tailscale",
                            "unknown tailscale instance setting",
                        )
                        .into());
                    }
                }
            }

            let id = TailscaleConfig::derive_id(
                &name,
                &control_url,
                hostname.as_deref(),
                ephemeral,
                detour.as_deref(),
            );
            instances.push(TailscaleConfig {
                name,
                control_url,
                auth_key,
                hostname,
                ephemeral,
                detour,
                accept_routes,
                exit_node,
                advertise_exit_node,
                advertise_routes,
                advertise_tags,
                id,
            });
        }
    }

    Ok(instances)
}
