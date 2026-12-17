//! Parse sing-box outbounds and MASQUE endpoints directly into canonical [`Node`] values.

use std::collections::BTreeMap;

use honk_config::node::{
    AnyTlsConfig, HttpConfig, Hysteria2Config, MasqueConfig, MultiplexBrutalOptions,
    MultiplexOptions, MultiplexProtocol, NaiveConfig, Node, OutboundConfig, QuicOptions,
    ShadowTlsConfig, ShadowsocksConfig, SnellConfig, Socks5Config, SocksVersion,
    StreamTransportOptions, TlsOptions, TrojanConfig, TuicConfig, VlessConfig, VlessMultiplex,
    VlessUdpEncoding, VmessConfig, WireGuardConfig,
};
use honk_config::options::vocab::{
    http_version, optional_flow, optional_text, packet_network, snell_cipher, stream_transport,
    vmess_cipher, vmess_packet_encoding,
};
use honk_config::types::NodeProtocol;
use serde_json::{Map, Value};

use super::super::clash::fields::{
    parse_duration_range_secs_str, parse_duration_secs_str, parse_rate_mbps_str,
};
use super::super::clash::finalize_imported_node;
use super::{
    NodeResult, NormalizedEntry, parse_json_headers, take_nonempty_string,
    take_optional_credential, take_optional_string, validate_ss_plugin,
};

mod ech;

#[cfg(test)]
pub(super) fn normalize(value: Value) -> Result<NormalizedEntry, &'static str> {
    normalize_with(value, None).map_err(|(_, message)| message)
}

pub(super) fn normalize_with(value: Value, subscription_id: Option<uuid::Uuid>) -> NodeResult {
    let entry_error = |message| (None, message);
    let Value::Object(mut source) = value else {
        return Err(entry_error("sing-box outbound must be an object"));
    };
    let Some(Value::String(kind)) = source.remove("type") else {
        return Err(entry_error("sing-box outbound type is missing or invalid"));
    };
    let protocol = match kind.as_str() {
        "shadowsocks" | "ss" => NodeProtocol::SS,
        "socks" | "socks5" => NodeProtocol::Socks5,
        "vmess" => NodeProtocol::VMess,
        "vless" => NodeProtocol::VLess,
        "trojan" => NodeProtocol::Trojan,
        "hysteria2" | "hy2" => NodeProtocol::Hysteria2,
        "tuic" => NodeProtocol::Tuic,
        "anytls" => NodeProtocol::AnyTLS,
        "snell" => NodeProtocol::Snell,
        "http" => NodeProtocol::Http,
        "naive" => NodeProtocol::Naive,
        "shadowtls" => NodeProtocol::ShadowTls,
        "wireguard" => NodeProtocol::WireGuard,
        "masque" | "masque-client" => NodeProtocol::Masque,
        "selector" | "urltest" | "direct" | "block" | "dns" => {
            return Ok(NormalizedEntry::Profile(
                "sing-box non-proxy profile outbound",
            ));
        }
        _ => {
            return Ok(NormalizedEntry::Unsupported(
                "sing-box outbound type is unsupported",
            ));
        }
    };
    if protocol == NodeProtocol::VLess && source.contains_key("vless_mode") {
        return Err(entry_error("VLESS vless_mode was removed"));
    }
    if source.remove("detour").is_some_and(|value| active(&value)) {
        return Err(entry_error("sing-box detour chaining is unsupported"));
    }

    let tag = take_nonempty_string(&mut source, "tag").map_err(entry_error)?;
    let mut server = take_nonempty_string(&mut source, "server").map_err(entry_error)?;
    let mut port = parse_server_port(&mut source).map_err(entry_error)?;
    let mut node = Node {
        outbound: OutboundConfig::from_protocol(protocol),
        subscription_id,
        ..Default::default()
    };

    parse_protocol(
        protocol,
        &mut source,
        &mut server,
        &mut port,
        &mut node.outbound,
    )
    .map_err(entry_error)?;

    let server = server.ok_or_else(|| entry_error("proxy server is missing"))?;
    let port = port.ok_or_else(|| entry_error("proxy port is invalid"))?;
    node.name = tag.unwrap_or_else(|| format!("{kind}-{server}:{port}"));
    node.host = server.clone();
    node.port = port;
    node.address = format!("{server}:{port}");

    finalize_imported_node(node).map(|node| NormalizedEntry::Node(Box::new(node)))
}

fn parse_server_port(source: &mut Map<String, Value>) -> Result<Option<u16>, &'static str> {
    match source.remove("server_port") {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .and_then(|port| u16::try_from(port).ok())
            .filter(|&port| port > 0)
            .map(Some)
            .ok_or("sing-box outbound port must be an integer"),
    }
}

fn parse_protocol(
    protocol: NodeProtocol,
    source: &mut Map<String, Value>,
    server: &mut Option<String>,
    port: &mut Option<u16>,
    outbound: &mut OutboundConfig,
) -> Result<(), &'static str> {
    let mut tuic_alpn = None;
    match outbound {
        OutboundConfig::Shadowsocks(config) => parse_shadowsocks(source, config)?,
        OutboundConfig::Socks5(config) => parse_socks5(source, config)?,
        OutboundConfig::Http(config) => parse_http(source, config)?,
        OutboundConfig::Naive(config) => parse_naive(source, config)?,
        OutboundConfig::ShadowTls(config) => parse_shadowtls(source, config)?,
        OutboundConfig::WireGuard(config) => parse_wireguard(source, server, port, config)?,
        OutboundConfig::Masque(config) => parse_masque(source, server, port, config)?,
        OutboundConfig::Vmess(config) => parse_vmess(source, config)?,
        OutboundConfig::Vless(config) => parse_vless(source, config)?,
        OutboundConfig::Trojan(config) => parse_trojan(source, config)?,
        OutboundConfig::Hysteria2(config) => parse_hysteria2(source, port, config)?,
        OutboundConfig::Tuic(config) => tuic_alpn = parse_tuic(source, config)?,
        OutboundConfig::AnyTls(config) => parse_anytls(source, config)?,
        OutboundConfig::Snell(config) => parse_snell(source, config)?,
        OutboundConfig::Direct
        | OutboundConfig::Block
        | OutboundConfig::Chain(_)
        | OutboundConfig::Tailscale => unreachable!(),
    }

    if let Some(alpn) = tuic_alpn
        && let OutboundConfig::Tuic(config) = outbound
    {
        config.alpn = Some(alpn);
    }

    let mandatory_tls = matches!(
        protocol,
        NodeProtocol::Trojan
            | NodeProtocol::Hysteria2
            | NodeProtocol::Tuic
            | NodeProtocol::AnyTLS
            | NodeProtocol::Naive
            | NodeProtocol::ShadowTls
    );
    if mandatory_tls && !outbound.tls().is_some_and(|tls| tls.enabled) {
        return Err("this imported protocol requires TLS");
    }
    Ok(())
}

fn parse_shadowsocks(
    source: &mut Map<String, Value>,
    config: &mut ShadowsocksConfig,
) -> Result<(), &'static str> {
    config.encryption = take_nonempty_string(source, "method")?;
    config.password = take_optional_credential(source, "password")?;
    config.plugin = take_nonempty_string(source, "plugin")?;
    config.plugin_opts = take_nonempty_string(source, "plugin_opts")?;
    validate_ss_plugin(config)?;
    if config.plugin.is_none() {
        config.plugin_opts = None;
    }

    if let Some(enabled) = parse_packet_network(source)? {
        config.network = Some(if enabled { "tcp,udp" } else { "tcp" }.into());
    }
    config.udp_over_tcp = parse_uot(source, NodeProtocol::SS)?;
    config.multiplex = parse_multiplex(source, true)?;
    if config.udp_over_tcp && config.multiplex.enabled {
        return Err("Shadowsocks multiplex and udp-over-tcp cannot both be enabled");
    }
    parse_transport(source, NodeProtocol::SS, &mut config.transport)?;
    parse_tls(source, &mut config.tls, NodeProtocol::SS, false)?;
    Ok(())
}

fn parse_socks5(
    source: &mut Map<String, Value>,
    config: &mut Socks5Config,
) -> Result<(), &'static str> {
    if let Some(version) = source.remove("version") {
        let is_v5 =
            matches!(&version, Value::String(value) if value == "5") || version.as_u64() == Some(5);
        if !is_v5 {
            return Err("only SOCKS5 sing-box outbounds are supported");
        }
    }
    config.version = SocksVersion::V5;
    config.username = take_optional_credential(source, "username")?;
    config.password = take_optional_credential(source, "password")?;
    reject_packet_network(source)?;
    config.udp_over_tcp = parse_uot(source, NodeProtocol::Socks5)?;
    reject_active_key(
        source,
        "tls",
        "TLS settings are unsupported for this protocol",
    )?;
    Ok(())
}

fn parse_http(
    source: &mut Map<String, Value>,
    config: &mut HttpConfig,
) -> Result<(), &'static str> {
    config.username = take_optional_credential(source, "username")?;
    config.password = take_optional_credential(source, "password")?;
    parse_json_headers(source.remove("headers").filter(active), &mut config.headers)?;
    if let Some(version) = source.remove("version")
        && !version.is_null()
    {
        let raw = match version.as_u64() {
            Some(0) => None,
            Some(1) => Some("http/1.1"),
            Some(2) => Some("h2"),
            _ => return Err("unsupported sing-box HTTP proxy version"),
        };
        if let Some(raw) = raw {
            config.http_version = http_version(raw)
                .map_err(|_| "unsupported sing-box HTTP proxy version")?
                .map(str::to_owned);
        }
    }
    if let Some(path) = take_optional_string(source, "path")?
        && !path.is_empty()
    {
        return Err("sing-box HTTP proxy path is unsupported");
    }
    parse_tls(source, &mut config.tls, NodeProtocol::Http, false)?;
    Ok(())
}

fn parse_naive(
    source: &mut Map<String, Value>,
    config: &mut NaiveConfig,
) -> Result<(), &'static str> {
    config.username = take_optional_credential(source, "username")?;
    config.password = take_optional_credential(source, "password")?;
    parse_json_headers(
        source.remove("extra_headers").filter(active),
        &mut config.headers,
    )?;
    if let Some(concurrency) = source.remove("insecure_concurrency")
        && !concurrency.is_null()
    {
        let Some(n) = concurrency.as_u64() else {
            return Err("sing-box NaiveProxy insecure_concurrency must be an integer");
        };
        if !(1..=255).contains(&n) {
            return Err("sing-box NaiveProxy insecure_concurrency must be 1..=255");
        }
        config.insecure_concurrency = Some(n as u8);
    }
    if take_bool(source, "quic")? == Some(true) {
        return Err("sing-box NaiveProxy QUIC mode is unsupported");
    }
    config.udp_over_tcp = parse_uot(source, NodeProtocol::Naive)?;
    source.remove("quic_congestion_control");
    source.remove("quic_session_receive_window");
    source.remove("stream_receive_window");
    parse_tls(source, &mut config.tls, NodeProtocol::Naive, false)?;
    Ok(())
}

fn parse_shadowtls(
    source: &mut Map<String, Value>,
    config: &mut ShadowTlsConfig,
) -> Result<(), &'static str> {
    config.password = take_optional_credential(source, "password")?;
    if let Some(version) = source.remove("version")
        && !version.is_null()
    {
        let Some(n) = version.as_u64() else {
            return Err("sing-box ShadowTLS version must be an integer");
        };
        if n != 3 {
            return Err("only ShadowTLS version 3 is supported");
        }
        config.version = Some(3);
    }
    config.strict_mode = take_bool(source, "strict_mode")?.unwrap_or(false);
    parse_tls(source, &mut config.tls, NodeProtocol::ShadowTls, false)?;
    Ok(())
}

fn parse_wireguard(
    source: &mut Map<String, Value>,
    server: &mut Option<String>,
    port: &mut Option<u16>,
    config: &mut WireGuardConfig,
) -> Result<(), &'static str> {
    config.private_key = take_optional_credential(source, "private_key")?;
    let peer_public_key = take_optional_credential(source, "peer_public_key")?;
    let public_key = take_optional_credential(source, "public_key")?;
    config.public_key = public_key.or(peer_public_key);
    config.preshared_key = take_optional_credential(source, "pre_shared_key")?;
    if let Some(addrs) = source
        .remove("local_address")
        .or_else(|| source.remove("address"))
        && !addrs.is_null()
    {
        parse_address_list(
            addrs,
            &mut config.local_address,
            "WireGuard local-address must contain strings",
            "WireGuard local-address must be a string or list",
        )?;
    }
    if let Some(mtu) = source.remove("mtu")
        && !mtu.is_null()
    {
        config.mtu = Some(
            mtu.as_u64()
                .and_then(|v| u16::try_from(v).ok())
                .ok_or("WireGuard mtu is invalid")?,
        );
    }
    if let Some(keepalive) = source.remove("persistent_keepalive_interval")
        && !keepalive.is_null()
    {
        config.persistent_keepalive = Some(
            keepalive
                .as_u64()
                .and_then(|v| u16::try_from(v).ok())
                .ok_or("WireGuard persistent-keepalive is invalid")?,
        );
    }
    if let Some(reserved) = source.remove("reserved")
        && !reserved.is_null()
    {
        config.reserved = Some(parse_wg_reserved(reserved)?);
    }
    if let Some(peers) = source.remove("peers")
        && !peers.is_null()
    {
        let Value::Array(mut seq) = peers else {
            return Err("sing-box WireGuard peers must be an array");
        };
        if seq.len() > 1 {
            return Err("multiple WireGuard peers are unsupported");
        }
        if let Some(first) = seq.drain(..).next() {
            let Value::Object(mut peer) = first else {
                return Err("sing-box WireGuard peer must be an object");
            };
            if server.is_none() {
                *server = take_nonempty_string(&mut peer, "address")?
                    .or(take_nonempty_string(&mut peer, "server")?);
            }
            if port.is_none()
                && let Some(raw_port) = peer
                    .remove("port")
                    .or_else(|| peer.remove("server_port"))
                    .filter(|v| !v.is_null())
            {
                *port = raw_port
                    .as_u64()
                    .and_then(|p| u16::try_from(p).ok())
                    .filter(|&p| p > 0)
                    .ok_or("proxy port is invalid")
                    .map(Some)?;
            }
            if let Some(pk) = take_optional_credential(&mut peer, "public_key")? {
                config.public_key = Some(pk);
            }
            if let Some(psk) = take_optional_credential(&mut peer, "pre_shared_key")? {
                config.preshared_key = Some(psk);
            }
            if let Some(reserved) = peer.remove("reserved")
                && !reserved.is_null()
            {
                config.reserved = Some(parse_wg_reserved(reserved)?);
            }
            if let Some(keepalive) = peer.remove("persistent_keepalive_interval")
                && !keepalive.is_null()
            {
                config.persistent_keepalive = Some(
                    keepalive
                        .as_u64()
                        .and_then(|v| u16::try_from(v).ok())
                        .ok_or("WireGuard persistent-keepalive is invalid")?,
                );
            }
        }
    }
    if let Some(enabled) = parse_packet_network(source)? {
        config.network = Some(if enabled { "tcp,udp" } else { "tcp" }.into());
    }
    reject_active_key(
        source,
        "tls",
        "TLS settings are unsupported for this protocol",
    )?;
    Ok(())
}

fn parse_masque(
    source: &mut Map<String, Value>,
    server: &mut Option<String>,
    port: &mut Option<u16>,
    config: &mut MasqueConfig,
) -> Result<(), &'static str> {
    config.username = take_optional_credential(source, "username")?;
    config.password = take_optional_credential(source, "password")?;
    let explicit_path = take_nonempty_string(source, "path")?;
    if let Some(uri) = take_optional_string(source, "uri")?
        && !uri.trim().is_empty()
    {
        let parsed = url::Url::parse(uri.trim()).map_err(|_| "sing-box MASQUE uri is invalid")?;
        if server.is_none()
            && let Some(host) = parsed.host_str().filter(|h| !h.is_empty())
        {
            *server = Some(host.to_owned());
        }
        if port.is_none()
            && let Some(default_port) = parsed.port_or_known_default()
        {
            *port = Some(default_port);
        }
        let uri_path = match parsed.query() {
            Some(q) => format!("{}?{q}", parsed.path()),
            None => parsed.path().to_owned(),
        };
        if !uri_path.is_empty() && explicit_path.is_none() {
            config.path = Some(uri_path);
        }
    }
    if let Some(path) = explicit_path {
        config.path = Some(path);
    }
    if let Some(addrs) = source
        .remove("local_address")
        .or_else(|| source.remove("address"))
        && !addrs.is_null()
    {
        parse_address_list(
            addrs,
            &mut config.local_address,
            "MASQUE local-address must contain strings",
            "MASQUE local-address must be a string or list",
        )?;
    }
    if let Some(mtu) = source.remove("mtu")
        && !mtu.is_null()
    {
        config.mtu = Some(
            mtu.as_u64()
                .and_then(|v| u16::try_from(v).ok())
                .ok_or("MASQUE mtu is invalid")?,
        );
    }
    if let Some(version) = source
        .remove("version")
        .or_else(|| source.remove("http_version"))
        && !version.is_null()
    {
        config.version = Some(
            version
                .as_u64()
                .and_then(|v| u8::try_from(v).ok())
                .ok_or("MASQUE version is invalid")?,
        );
    }
    config.disable_version_fallback =
        take_bool(source, "disable_version_fallback")?.unwrap_or(false);
    parse_json_headers(source.remove("headers").filter(active), &mut config.headers)?;
    config.congestion = take_nonempty_string(source, "congestion_control")?;
    if let Some(enabled) = parse_packet_network(source)? {
        config.network = Some(if enabled { "tcp,udp" } else { "tcp" }.into());
    }
    parse_tls(source, &mut config.tls, NodeProtocol::Masque, false)?;
    Ok(())
}

fn parse_vmess(
    source: &mut Map<String, Value>,
    config: &mut VmessConfig,
) -> Result<(), &'static str> {
    config.uuid = take_optional_credential(source, "uuid")?;
    if let Some(value) = take_optional_string(source, "security")?
        && let Some(cipher) = vmess_cipher([value.as_str()])?
    {
        config.encryption = Some(cipher.to_owned());
    }
    if source
        .remove("alter_id")
        .is_some_and(|value| !value.is_null() && value.as_u64() != Some(0))
    {
        return Err("legacy sing-box VMess alter IDs are unsupported");
    }
    config.global_padding = take_bool(source, "global_padding")?.unwrap_or(false);
    config.authenticated_length = take_bool(source, "authenticated_length")?.unwrap_or(false);
    let packet_encoding = match source.remove("packet_encoding") {
        None | Some(Value::Null) => None,
        Some(Value::String(value)) => vmess_packet_encoding([value.as_str()])?,
        Some(_) => return Err("sing-box VMess packet encoding must be a string"),
    };
    if let Some(false) = parse_packet_network(source)? {
        config.network = Some("tcp".into());
    }
    let multiplex = parse_multiplex(source, true)?;
    let uot = parse_uot(source, NodeProtocol::VMess)?;
    if let Some(packet_encoding) = packet_encoding {
        if uot {
            return Err("sing-box VMess packet encoding conflicts with udp_over_tcp");
        }
        if multiplex.enabled && packet_encoding == "xudp" {
            return Err("VMess XUDP cannot combine with multiplex");
        }
        config.packet_encoding = Some(packet_encoding.to_owned());
    }
    if multiplex.enabled && uot {
        return Err("VMess multiplex and udp-over-tcp cannot both be enabled");
    }
    if config.global_padding && uot {
        return Err("sing-box VMess global padding conflicts with udp_over_tcp");
    }
    if config.authenticated_length && uot {
        return Err("sing-box VMess authenticated length conflicts with udp_over_tcp");
    }
    config.multiplex = multiplex;
    config.udp_over_tcp = uot;
    parse_transport(source, NodeProtocol::VMess, &mut config.transport)?;
    parse_tls(source, &mut config.tls, NodeProtocol::VMess, false)?;
    Ok(())
}

fn parse_vless(
    source: &mut Map<String, Value>,
    config: &mut VlessConfig,
) -> Result<(), &'static str> {
    config.uuid = take_optional_credential(source, "uuid")?;
    let flow = take_optional_string(source, "flow")?;
    config.flow = optional_flow(flow.as_deref())
        .map_err(|_| "VLESS flow is unsupported")?
        .map(str::to_owned);
    if let Some(enabled) = parse_packet_network(source)? {
        config.network = Some(if enabled { "tcp,udp" } else { "tcp" }.into());
    }
    let packet_encoding = source.remove("packet_encoding");
    let multiplex = parse_multiplex(source, false)?;
    let uot = parse_uot(source, NodeProtocol::VLess)?;

    let parsed_packet_encoding = match packet_encoding {
        None | Some(Value::Null) => None,
        Some(Value::String(value)) => match value.as_str() {
            "" => Some(VlessUdpEncoding::Native),
            "xudp" => Some(VlessUdpEncoding::Xudp),
            "packetaddr" => Some(VlessUdpEncoding::PacketAddr),
            _ => return Err("unsupported sing-box VLESS packet encoding"),
        },
        Some(_) => return Err("sing-box VLESS packet encoding must be a string"),
    };

    if uot {
        config.udp_encoding = VlessUdpEncoding::UotV2;
    } else if multiplex.enabled {
        config.multiplex = VlessMultiplex::H2 {
            padding: multiplex.padding,
        };
    } else {
        config.udp_encoding = parsed_packet_encoding.unwrap_or(VlessUdpEncoding::Xudp);
    }

    parse_transport(source, NodeProtocol::VLess, &mut config.transport)?;
    parse_tls(source, &mut config.tls, NodeProtocol::VLess, false)?;
    Ok(())
}

fn parse_trojan(
    source: &mut Map<String, Value>,
    config: &mut TrojanConfig,
) -> Result<(), &'static str> {
    config.password = take_optional_credential(source, "password")?;
    if let Some(enabled) = parse_packet_network(source)? {
        config.network = Some(if enabled { "tcp,udp" } else { "tcp" }.into());
    }
    config.multiplex = parse_multiplex(source, true)?;
    reject_enabled(source, "udp_over_tcp", "sing-box Trojan UoT is unsupported")?;
    parse_transport(source, NodeProtocol::Trojan, &mut config.transport)?;
    parse_tls(source, &mut config.tls, NodeProtocol::Trojan, false)?;
    Ok(())
}

fn parse_hysteria2(
    source: &mut Map<String, Value>,
    port: &mut Option<u16>,
    config: &mut Hysteria2Config,
) -> Result<(), &'static str> {
    let hopping_port = parse_server_ports(source, config)?;
    if port.is_none() {
        *port = hopping_port;
    }
    config.auth = take_optional_credential(source, "password")?;
    reject_packet_network(source)?;
    if source.remove("realm").is_some_and(|value| active(&value)) {
        return Err("sing-box Hysteria2 realm routing is unsupported");
    }
    config.up_mbps = parse_mbps_field(source, "up_mbps")?;
    config.down_mbps = parse_mbps_field(source, "down_mbps")?;
    if let Some(profile) = take_optional_string(source, "bbr_profile")? {
        config.bbr_profile =
            honk_config::options::vocab::hysteria2_bbr_profile(Some(&profile))?.map(str::to_owned);
    }
    let hop_range = parse_hop_interval_field(source)?;
    let explicit_max = parse_duration_secs_value(source.remove("hop_interval_max"))?;
    let (hop_min, range_max) = match hop_range {
        Some((min, max)) => (Some(min), max),
        None => (None, None),
    };
    if let (Some(rm), Some(em)) = (range_max, explicit_max)
        && rm != em
    {
        return Err("conflicting Hysteria2 hop interval max aliases");
    }
    config.hop_interval = hop_min;
    config.hop_interval_max = explicit_max.or(range_max);
    parse_hysteria2_obfs(source, config)?;
    let (stream_win, conn_win) = parse_quic_fields(source, &mut config.quic)?;
    config.init_stream_recv_window = stream_win;
    config.init_conn_recv_window = conn_win;
    parse_tls(source, &mut config.quic.tls, NodeProtocol::Hysteria2, true)?;
    Ok(())
}

fn parse_tuic(
    source: &mut Map<String, Value>,
    config: &mut TuicConfig,
) -> Result<Option<String>, &'static str> {
    if source.remove("token").is_some_and(|value| active(&value)) {
        return Err("legacy TUIC tokens are unsupported");
    }
    config.uuid = take_optional_credential(source, "uuid")?;
    config.password = take_optional_credential(source, "password")?;
    let relay_mode = take_optional_string(source, "udp_relay_mode")?;
    let udp_over_stream = source
        .remove("udp_over_stream")
        .is_some_and(|value| active(&value));
    if udp_over_stream && relay_mode.as_deref().is_some_and(|m| !m.trim().is_empty()) {
        return Err("conflicting sing-box TUIC UDP relay options");
    }
    if udp_over_stream {
        config.udp_over_stream = true;
    } else if let Some(mode) = relay_mode {
        match mode.trim() {
            "" | "native" => {}
            "quic" => config.udp_relay_mode = Some("quic".into()),
            _ => return Err("unsupported sing-box TUIC UDP relay mode"),
        }
    }
    config.zero_rtt = source
        .remove("zero_rtt_handshake")
        .is_some_and(|value| active(&value));
    if let Some(value) = source.remove("heartbeat").filter(active) {
        config.heartbeat_interval =
            parse_duration_secs_value(Some(value))?.filter(|&secs| secs > 0);
    }
    reject_packet_network(source)?;
    if let Some(congestion) = take_optional_string(source, "congestion_control")? {
        if !matches!(congestion.as_str(), "" | "cubic" | "new_reno" | "bbr") {
            return Err("unsupported sing-box TUIC congestion control");
        }
        if !congestion.trim().is_empty() {
            config.congestion = Some(congestion);
        }
    }
    let (stream_win, conn_win) = parse_quic_fields(source, &mut config.quic)?;
    config.init_stream_recv_window = stream_win;
    config.init_conn_recv_window = conn_win;
    let tuic_alpn = parse_tls(source, &mut config.quic.tls, NodeProtocol::Tuic, true)?;
    Ok(tuic_alpn)
}

fn parse_anytls(
    source: &mut Map<String, Value>,
    config: &mut AnyTlsConfig,
) -> Result<(), &'static str> {
    config.password = take_optional_credential(source, "password")?;
    if let Some(network) = source.remove("network") {
        match network {
            Value::Null => {}
            Value::String(network) => {
                if packet_network(&network)?.is_some() {
                    config.network = Some(network);
                }
            }
            _ => return Err("sing-box packet network must be a string"),
        }
    }
    if let Some(value) = source.remove("min_idle_session").filter(active) {
        let count = value
            .as_u64()
            .and_then(|v| usize::try_from(v).ok())
            .ok_or("AnyTLS session count is too large")?;
        config.min_idle_session = Some(count);
    }
    config.idle_session_check_interval =
        parse_duration_secs_value(source.remove("idle_session_check_interval"))?;
    config.idle_session_timeout = parse_duration_secs_value(source.remove("idle_session_timeout"))?;
    if let Some(scheme) = source.remove("padding_scheme")
        && !scheme.is_null()
    {
        config.padding_scheme = parse_padding_scheme(scheme)?;
    }
    config.disable_reuse = take_bool(source, "disable_reuse")?.unwrap_or(false);
    if source
        .remove("client_metadata")
        .is_some_and(|value| active(&value))
    {
        return Err("sing-box AnyTLS client metadata is unsupported");
    }
    reject_enabled(
        source,
        "multiplex",
        "sing-box AnyTLS multiplex settings are unsupported",
    )?;
    parse_tls(source, &mut config.tls, NodeProtocol::AnyTLS, false)?;
    Ok(())
}

fn parse_snell(
    source: &mut Map<String, Value>,
    config: &mut SnellConfig,
) -> Result<(), &'static str> {
    config.psk = take_optional_credential(source, "psk")?;
    if let Some(version) = source.remove("version")
        && !version.is_null()
    {
        config.version = Some(
            version
                .as_u64()
                .and_then(|v| u8::try_from(v).ok())
                .ok_or("Snell version must be 3, 4, 5, or 6")?,
        );
    }
    config.reuse = take_bool(source, "reuse")?;
    if let Some(cipher) = take_optional_string(source, "cipher")?
        && let Some(cipher) = snell_cipher([cipher.as_str()])?
    {
        config.cipher = Some(cipher.to_owned());
    }
    if let Some(userkey) = take_optional_string(source, "userkey")?
        && !userkey.is_empty()
    {
        config.userkey = Some(userkey);
    }
    if let Some(mode) = take_optional_string(source, "mode")?
        && !mode.trim().is_empty()
    {
        config.mode = Some(mode);
    }
    if let Some(obfs_opts) = source
        .remove("obfs_opts")
        .or_else(|| source.remove("obfs-opts"))
        && !obfs_opts.is_null()
    {
        let Value::Object(mut opts) = obfs_opts else {
            return Err("Snell obfs-opts must be a mapping");
        };
        let mode = match opts.remove("mode") {
            None | Some(Value::Null) => None,
            Some(Value::String(mode)) => match mode.trim().to_ascii_lowercase().as_str() {
                "" | "off" | "none" => None,
                "http" => Some("http".to_owned()),
                "tls" => Some("tls".to_owned()),
                _ => return Err("Snell obfs mode must be off, http or tls"),
            },
            Some(_) => return Err("Snell obfs mode must be off, http or tls"),
        };
        if let Some(mode) = mode {
            config.obfs = Some(mode);
            config.obfs_host = take_nonempty_string(&mut opts, "host")?
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            config.obfs_uri = take_nonempty_string(&mut opts, "uri")?
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
        }
    }
    if let Some(enabled) = parse_packet_network(source)? {
        config.network = Some(if enabled { "tcp,udp" } else { "tcp" }.into());
    }
    reject_active_key(
        source,
        "tls",
        "TLS settings are unsupported for this protocol",
    )?;
    Ok(())
}

fn parse_address_list(
    value: Value,
    out: &mut Vec<String>,
    elem_err: &'static str,
    type_err: &'static str,
) -> Result<(), &'static str> {
    match value {
        Value::String(s) => {
            for item in s.split(',').map(str::trim).filter(|item| !item.is_empty()) {
                out.push(item.to_owned());
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                let Some(s) = item.as_str().map(str::trim).filter(|item| !item.is_empty()) else {
                    return Err(elem_err);
                };
                out.push(s.to_owned());
            }
            Ok(())
        }
        _ => Err(type_err),
    }
}

fn parse_wg_reserved(reserved: Value) -> Result<[u8; 3], &'static str> {
    use base64::Engine as _;
    match reserved {
        Value::Array(bytes) => {
            if bytes.len() != 3 {
                return Err("WireGuard reserved must contain 3 integers");
            }
            let mut out = [0u8; 3];
            for (slot, item) in out.iter_mut().zip(bytes) {
                *slot = item
                    .as_u64()
                    .and_then(|v| u8::try_from(v).ok())
                    .ok_or("WireGuard reserved bytes must be 0..=255")?;
            }
            Ok(out)
        }
        Value::String(encoded) => {
            let raw = base64::engine::general_purpose::STANDARD
                .decode(encoded.trim())
                .map_err(|_| "sing-box WireGuard reserved string must be base64")?;
            raw.try_into()
                .map_err(|_| "sing-box WireGuard reserved must decode to 3 bytes")
        }
        _ => Err("sing-box WireGuard reserved must be a 3-byte array or base64 string"),
    }
}

fn parse_padding_scheme(value: Value) -> Result<Option<String>, &'static str> {
    match value {
        Value::String(s) => Ok((!s.trim().is_empty()).then_some(s)),
        Value::Array(items) => {
            let lines = items
                .iter()
                .map(|item| {
                    item.as_str()
                        .ok_or("AnyTLS padding_scheme list must contain strings")
                })
                .collect::<Result<Vec<_>, _>>()?;
            let joined = lines.join("\n");
            Ok((!joined.trim().is_empty()).then_some(joined))
        }
        _ => Err("AnyTLS padding_scheme must be a string or list"),
    }
}

fn parse_mbps_field(
    source: &mut Map<String, Value>,
    key: &str,
) -> Result<Option<u32>, &'static str> {
    let Some(value) = source.remove(key).filter(active) else {
        return Ok(None);
    };
    match value {
        Value::Number(n) => {
            let mbps = n
                .as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .filter(|&v| v > 0)
                .ok_or("Hysteria2 bandwidth is invalid")?;
            Ok(Some(mbps))
        }
        Value::String(s) => parse_rate_mbps_str(&s).map(Some),
        _ => Err("Hysteria2 bandwidth must be a number or string"),
    }
}

fn parse_duration_secs_value(value: Option<Value>) -> Result<Option<u64>, &'static str> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .ok_or("duration setting must be a non-negative integer")
            .map(Some),
        Some(Value::String(s)) => parse_duration_secs_str(&s).map(Some),
        Some(_) => Err("duration setting must be an integer or string"),
    }
}

fn parse_hop_interval_field(
    source: &mut Map<String, Value>,
) -> Result<Option<(u64, Option<u64>)>, &'static str> {
    match source.remove("hop_interval") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .map(|min| Some((min, None)))
            .ok_or("Hysteria2 hop_interval must be a non-negative integer"),
        Some(Value::String(s)) => parse_duration_range_secs_str(&s).map(Some),
        Some(_) => Err("Hysteria2 hop_interval must be an integer or string"),
    }
}

fn parse_packet_network(source: &mut Map<String, Value>) -> Result<Option<bool>, &'static str> {
    let network = match source.remove("network") {
        None | Some(Value::Null) => return Ok(None),
        Some(network) => network,
    };
    let Value::String(network) = network else {
        return Err("sing-box packet network must be a string");
    };
    packet_network(&network)
}

fn reject_packet_network(source: &mut Map<String, Value>) -> Result<(), &'static str> {
    let Some(network) = source.remove("network") else {
        return Ok(());
    };
    if matches!(&network, Value::String(value) if value.is_empty()) {
        return Ok(());
    }
    Err("sing-box packet network restriction is unsupported for this protocol")
}

fn parse_multiplex(
    source: &mut Map<String, Value>,
    allow_all_protocols: bool,
) -> Result<MultiplexOptions, &'static str> {
    let Some(value) = source.remove("multiplex") else {
        return Ok(MultiplexOptions::default());
    };
    if value.is_null() {
        return Ok(MultiplexOptions::default());
    }
    let Value::Object(mut multiplex) = value else {
        return Err("sing-box multiplex settings must be an object");
    };
    if !take_bool(&mut multiplex, "enabled")?.unwrap_or(false) {
        return Ok(MultiplexOptions::default());
    }
    let protocol = match multiplex.remove("protocol") {
        None => MultiplexProtocol::H2Mux,
        Some(Value::String(protocol)) if protocol.is_empty() || protocol == "h2mux" => {
            MultiplexProtocol::H2Mux
        }
        Some(Value::String(protocol))
            if allow_all_protocols && matches!(protocol.as_str(), "smux" | "yamux") =>
        {
            match protocol.as_str() {
                "smux" => MultiplexProtocol::Smux,
                _ => MultiplexProtocol::Yamux,
            }
        }
        Some(Value::String(_)) => return Err("unsupported sing-box multiplex protocol"),
        Some(_) => return Err("sing-box multiplex protocol must be a string"),
    };
    reject_unknown_active(
        &multiplex,
        &[
            "padding",
            "brutal",
            "max_connections",
            "min_streams",
            "max_streams",
        ],
        "unsupported sing-box multiplex setting",
    )?;
    let brutal = match multiplex.remove("brutal") {
        None | Some(Value::Null) | Some(Value::Bool(false)) => MultiplexBrutalOptions::default(),
        Some(Value::Object(mut brutal)) => {
            if !take_bool(&mut brutal, "enabled")?.unwrap_or(false) {
                MultiplexBrutalOptions::default()
            } else {
                let up_mbps = match brutal.remove("up_mbps") {
                    Some(v) => v
                        .as_u64()
                        .and_then(|n| u32::try_from(n).ok())
                        .ok_or("multiplex brutal.up_mbps must be an integer")?,
                    None => 0,
                };
                let down_mbps = match brutal.remove("down_mbps") {
                    Some(v) => v
                        .as_u64()
                        .and_then(|n| u32::try_from(n).ok())
                        .ok_or("multiplex brutal.down_mbps must be an integer")?,
                    None => 0,
                };
                reject_active_remainder(&brutal, "unsupported sing-box multiplex brutal setting")?;
                MultiplexBrutalOptions {
                    enabled: true,
                    up_mbps,
                    down_mbps,
                }
            }
        }
        Some(_) => return Err("sing-box multiplex brutal must be an object"),
    };
    let parse_u16 = |map: &mut Map<String, Value>, key: &str| -> Result<u16, &'static str> {
        match map.remove(key) {
            None | Some(Value::Null) => Ok(0),
            Some(value) => value
                .as_u64()
                .and_then(|v| u16::try_from(v).ok())
                .ok_or("multiplex limit out of range"),
        }
    };
    let mut parsed = MultiplexOptions {
        enabled: true,
        protocol,
        max_connections: parse_u16(&mut multiplex, "max_connections")?,
        min_streams: parse_u16(&mut multiplex, "min_streams")?,
        max_streams: parse_u16(&mut multiplex, "max_streams")?,
        padding: take_bool(&mut multiplex, "padding")?.unwrap_or(false),
        brutal,
    };
    parsed.normalize();
    parsed.validate()?;
    Ok(parsed)
}

fn parse_uot(
    source: &mut Map<String, Value>,
    protocol: NodeProtocol,
) -> Result<bool, &'static str> {
    let Some(value) = source.remove("udp_over_tcp") else {
        return Ok(false);
    };
    match value {
        Value::Bool(false) | Value::Null => Ok(false),
        Value::Bool(true) => Ok(true),
        Value::Object(mut options) => {
            if !take_bool(&mut options, "enabled")?.unwrap_or(false) {
                return Ok(false);
            }
            if let Some(version) = options.remove("version")
                && version.as_u64() != Some(2)
            {
                return Err("only sing-box UoT version 2 is supported");
            }
            if options
                .values()
                .any(|value| protocol == NodeProtocol::VMess || active(value))
            {
                return Err("unsupported sing-box UoT setting");
            }
            Ok(true)
        }
        _ => Err("sing-box UoT settings must be boolean or an object"),
    }
}

fn parse_transport(
    source: &mut Map<String, Value>,
    protocol: NodeProtocol,
    out: &mut StreamTransportOptions,
) -> Result<(), &'static str> {
    let Some(value) = source.remove("transport") else {
        return Ok(());
    };
    if value.is_null() {
        return Ok(());
    }
    let Value::Object(mut transport) = value else {
        return Err("sing-box transport settings must be an object");
    };
    let kind = match transport.remove("type") {
        Some(Value::String(kind)) => kind,
        Some(_) => return Err("sing-box transport type must be a string"),
        None if transport.values().all(|value| !active(value)) => return Ok(()),
        None => return Err("sing-box transport type is missing"),
    };
    let normalized = stream_transport(&kind)?;
    if kind.is_empty() {
        return if transport.values().any(active) {
            Err("sing-box raw TCP transport has unsupported settings")
        } else {
            Ok(())
        };
    }
    if normalized == "xhttp" && protocol == NodeProtocol::SS {
        return Err("Shadowsocks does not support XHTTP transport");
    }
    match normalized {
        "tcp" => {
            reject_active_remainder(
                &transport,
                "sing-box raw TCP transport has unsupported settings",
            )?;
            out.transport = kind;
            Ok(())
        }
        "ws" => parse_ws_transport(transport, out),
        "httpupgrade" => parse_httpupgrade_transport(transport, out),
        "grpc" => parse_grpc_transport(transport, out),
        _ => unreachable!("stream_transport returned an unknown transport"),
    }
}

fn parse_ws_transport(
    mut transport: Map<String, Value>,
    out: &mut StreamTransportOptions,
) -> Result<(), &'static str> {
    out.transport = "ws".into();
    out.ws_path = take_nonempty_string(&mut transport, "path")?;
    let (host, headers) = parse_ws_headers(transport.remove("headers"), None, "WebSocket")?;
    out.ws_host = host;
    out.ws_headers = headers;
    if let Some(max_early_data) = transport.remove("max_early_data")
        && !max_early_data.is_null()
    {
        let Some(value) = max_early_data.as_u64().and_then(|n| u32::try_from(n).ok()) else {
            return Err("sing-box WebSocket max_early_data must be an unsigned 32-bit integer");
        };
        out.ws_max_early_data = value;
    }
    out.ws_early_data_header = take_nonempty_string(&mut transport, "early_data_header_name")?;
    reject_active_remainder(&transport, "unsupported sing-box WebSocket settings")?;
    Ok(())
}

fn parse_httpupgrade_transport(
    mut transport: Map<String, Value>,
    out: &mut StreamTransportOptions,
) -> Result<(), &'static str> {
    out.transport = "httpupgrade".into();
    out.ws_path = take_nonempty_string(&mut transport, "path")?;
    let host = take_optional_string(&mut transport, "host")?;
    let (ws_host, headers) =
        parse_ws_headers(transport.remove("headers"), host.as_deref(), "HTTPUpgrade")?;
    out.ws_host = ws_host;
    out.ws_headers = headers;
    reject_active_remainder(&transport, "unsupported sing-box HTTPUpgrade settings")?;
    Ok(())
}

fn parse_ws_headers(
    headers: Option<Value>,
    host: Option<&str>,
    label: &str,
) -> Result<(Option<String>, BTreeMap<String, String>), &'static str> {
    let mut ws_host = host
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .map(str::to_owned);
    let mut normalized = BTreeMap::new();
    let Some(headers) = headers.filter(|v| !v.is_null()) else {
        return Ok((ws_host, normalized));
    };
    let Value::Object(headers) = headers else {
        return Err(if label == "HTTPUpgrade" {
            "sing-box HTTPUpgrade headers must be an object"
        } else {
            "sing-box WebSocket headers must be an object"
        });
    };
    for (key, value) in headers {
        if key.eq_ignore_ascii_case("host") {
            let Some(host_val) = value.as_str() else {
                return Err("sing-box WebSocket Host header must be a string");
            };
            if ws_host.replace(host_val.to_owned()).is_some() {
                return Err("duplicate sing-box WebSocket Host headers");
            }
        } else if !value.is_null() {
            let Some(val) = value.as_str() else {
                return Err("sing-box WebSocket header values must be strings");
            };
            normalized.insert(key, val.to_owned());
        }
    }
    Ok((ws_host, normalized))
}

fn parse_grpc_transport(
    mut transport: Map<String, Value>,
    out: &mut StreamTransportOptions,
) -> Result<(), &'static str> {
    out.transport = "grpc".into();
    out.grpc_service =
        Some(take_optional_string(&mut transport, "service_name")?.unwrap_or_default());
    reject_active_remainder(&transport, "unsupported sing-box gRPC settings")?;
    Ok(())
}

fn parse_tls(
    source: &mut Map<String, Value>,
    out: &mut TlsOptions,
    protocol: NodeProtocol,
    is_quic: bool,
) -> Result<Option<String>, &'static str> {
    let Some(value) = source.remove("tls") else {
        out.enabled = false;
        return Ok(None);
    };
    let Value::Object(mut tls) = value else {
        return Err("sing-box TLS settings must be an object");
    };
    let enabled = take_bool(&mut tls, "enabled")?.unwrap_or(false);
    let mut server_name = take_optional_string(&mut tls, "server_name")?;
    if optional_text([server_name.as_deref()])?.is_none() {
        server_name = None;
    }
    let disable_sni = take_bool(&mut tls, "disable_sni")?.unwrap_or(false);
    let insecure = take_bool(&mut tls, "insecure")?.unwrap_or(false);
    let min_version = take_optional_string(&mut tls, "min_version")?
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let max_version = take_optional_string(&mut tls, "max_version")?
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let cipher_suites = match tls.remove("cipher_suites") {
        None | Some(Value::Null) => Vec::new(),
        Some(value) => parse_string_or_list(
            &value,
            "sing-box TLS cipher_suites must be a string or string array",
        )?,
    };
    let certificate = match tls.remove("certificate") {
        None | Some(Value::Null) => Vec::new(),
        Some(value) => parse_pem_string_or_list(
            &value,
            "sing-box TLS certificate must be a string or string array",
        )?,
    };
    let certificate_path = take_optional_string(&mut tls, "certificate_path")?
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let client_certificate = match tls.remove("client_certificate") {
        None | Some(Value::Null) => Vec::new(),
        Some(value) => parse_pem_string_or_list(
            &value,
            "sing-box TLS client_certificate must be a string or string array",
        )?,
    };
    let client_certificate_path = take_optional_string(&mut tls, "client_certificate_path")?
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let client_key = match tls.remove("client_key") {
        None | Some(Value::Null) => Vec::new(),
        Some(value) => parse_pem_string_or_list(
            &value,
            "sing-box TLS client_key must be a string or string array",
        )?,
    };
    let client_key_path = take_optional_string(&mut tls, "client_key_path")?
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let reality = tls.remove("reality");
    let alpn = tls.remove("alpn");
    let ech = tls.remove("ech");
    if let Some(engine) = take_optional_string(&mut tls, "engine")?
        && !matches!(engine.as_str(), "" | "go")
    {
        return Err("unsupported sing-box TLS engine");
    }
    let utls_fingerprint = match tls.remove("utls") {
        None | Some(Value::Null) => None,
        Some(Value::Object(mut utls)) => {
            let utls_enabled = take_bool(&mut utls, "enabled")?.unwrap_or(false);
            let fp = take_optional_string(&mut utls, "fingerprint")?
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            reject_active_remainder(&utls, "unsupported sing-box uTLS settings")?;
            if utls_enabled {
                Some(fp.unwrap_or_else(|| "chrome".to_owned()))
            } else {
                None
            }
        }
        Some(_) => return Err("sing-box uTLS settings must be an object"),
    };
    if !enabled
        && (server_name.is_some()
            || disable_sni
            || insecure
            || min_version.is_some()
            || max_version.is_some()
            || !cipher_suites.is_empty()
            || !certificate.is_empty()
            || certificate_path.is_some()
            || !client_certificate.is_empty()
            || client_certificate_path.is_some()
            || !client_key.is_empty()
            || client_key_path.is_some()
            || reality.as_ref().is_some_and(active)
            || alpn.as_ref().is_some_and(active)
            || ech.as_ref().is_some_and(ech::active_ech))
    {
        return Err("disabled sing-box TLS has active TLS-only settings");
    }
    reject_active_remainder(&tls, "unsupported sing-box TLS settings")?;

    out.enabled = enabled;
    out.sni = server_name;
    out.disable_sni = disable_sni;
    out.skip_cert_verify = insecure;
    out.min_version = min_version;
    out.max_version = max_version;
    out.cipher_suites = cipher_suites;
    out.certificate = certificate;
    out.certificate_path = certificate_path;
    out.client_certificate = client_certificate;
    out.client_certificate_path = client_certificate_path;
    out.client_key = client_key;
    out.client_key_path = client_key_path;
    out.utls_fingerprint = utls_fingerprint;
    if let Some(reality) = reality {
        parse_reality(reality, protocol, enabled, out)?;
    }
    let mut tuic_alpn = None;
    if let Some(alpn) = alpn.filter(|value| !value.is_null()) {
        if protocol == NodeProtocol::Tuic {
            tuic_alpn = Some(match &alpn {
                Value::String(s) => s.clone(),
                Value::Array(items) => {
                    let parts = items
                        .iter()
                        .map(|item| {
                            item.as_str()
                                .map(str::trim)
                                .ok_or("sing-box TLS ALPN must be a string or string array")
                        })
                        .collect::<Result<Vec<_>, _>>()?;
                    parts.join(",")
                }
                _ => return Err("sing-box TLS ALPN must be a string or string array"),
            });
        } else {
            let items =
                parse_string_or_list(&alpn, "sing-box TLS ALPN must be a string or string array")?;
            if protocol == NodeProtocol::Hysteria2 {
                if !items.is_empty() && !items.iter().all(|v| v == "h3") {
                    return Err("unsupported fixed QUIC ALPN");
                }
            } else if !is_quic {
                out.alpn = items;
            }
        }
    }
    if enabled && let Some(ech) = ech {
        ech::apply(ech, out)?;
    }
    Ok(tuic_alpn)
}

fn parse_reality(
    value: Value,
    protocol: NodeProtocol,
    tls_enabled: bool,
    out: &mut TlsOptions,
) -> Result<(), &'static str> {
    if value.is_null() {
        return Ok(());
    }
    let Value::Object(mut reality) = value else {
        return Err("sing-box REALITY settings must be an object");
    };
    if !take_bool(&mut reality, "enabled")?.unwrap_or(false) {
        return Ok(());
    }
    if !matches!(
        protocol,
        NodeProtocol::VMess | NodeProtocol::VLess | NodeProtocol::Trojan
    ) {
        return Err("REALITY is unsupported for this protocol");
    }
    if !tls_enabled {
        return Err("REALITY conflicts with tls=false");
    }
    let Some(public_key) =
        take_optional_string(&mut reality, "public_key")?.filter(|value| !value.trim().is_empty())
    else {
        return Err("sing-box REALITY public key is missing");
    };
    let short_id = take_optional_string(&mut reality, "short_id")?;
    let mldsa65_verify = take_optional_string(&mut reality, "mldsa65_verify")?;
    let cipher_suites = match reality.remove("cipher_suites") {
        None | Some(Value::Null) => Vec::new(),
        Some(value) => {
            parse_string_or_list(&value, "sing-box TLS ALPN must be a string or string array")?
        }
    };
    reject_active_remainder(&reality, "unsupported sing-box REALITY settings")?;
    out.reality_public_key = Some(public_key);
    out.reality_short_id = short_id;
    out.reality_mldsa65_verify = mldsa65_verify;
    out.reality_cipher_suites = cipher_suites;
    Ok(())
}

fn parse_string_or_list(value: &Value, err: &'static str) -> Result<Vec<String>, &'static str> {
    match value {
        Value::String(s) => Ok(s.split(',').map(|item| item.trim().to_owned()).collect()),
        Value::Array(items) => items
            .iter()
            .map(|item| item.as_str().map(|s| s.trim().to_owned()).ok_or(err))
            .collect(),
        _ => Err(err),
    }
}

fn parse_pem_string_or_list(value: &Value, err: &'static str) -> Result<Vec<String>, &'static str> {
    match value {
        Value::String(s) => {
            if s.trim().is_empty() {
                Ok(Vec::new())
            } else {
                Ok(vec![s.clone()])
            }
        }
        Value::Array(items) => items
            .iter()
            .map(|item| item.as_str().map(str::to_owned).ok_or(err))
            .collect(),
        _ => Err(err),
    }
}

fn parse_hysteria2_obfs(
    source: &mut Map<String, Value>,
    config: &mut Hysteria2Config,
) -> Result<(), &'static str> {
    let Some(value) = source.remove("obfs") else {
        return Ok(());
    };
    if value.is_null() {
        return Ok(());
    }
    let Value::Object(mut obfs) = value else {
        return Err("sing-box Hysteria2 obfs settings must be an object");
    };
    let Some(obfs_type) =
        take_optional_string(&mut obfs, "type")?.filter(|value| !value.trim().is_empty())
    else {
        if obfs.values().any(active) {
            return Err("sing-box Hysteria2 obfs type is missing");
        }
        return Ok(());
    };
    if obfs_type != "salamander" && obfs_type != "gecko" {
        return Err("unsupported sing-box Hysteria2 obfs type");
    }
    let Some(password) =
        take_optional_string(&mut obfs, "password")?.filter(|value| !value.trim().is_empty())
    else {
        return Err("sing-box Hysteria2 obfs password is missing");
    };
    if obfs_type == "gecko" {
        let min_packet_size = match obfs.remove("min_packet_size") {
            None | Some(Value::Null) => None,
            Some(v) => Some(
                v.as_u64()
                    .and_then(|n| u16::try_from(n).ok())
                    .ok_or("invalid sing-box Hysteria2 gecko min_packet_size")?,
            ),
        };
        let max_packet_size = match obfs.remove("max_packet_size") {
            None | Some(Value::Null) => None,
            Some(v) => Some(
                v.as_u64()
                    .and_then(|n| u16::try_from(n).ok())
                    .ok_or("invalid sing-box Hysteria2 gecko max_packet_size")?,
            ),
        };
        reject_active_remainder(&obfs, "unsupported sing-box Hysteria2 obfs settings")?;
        config.obfs = Some(password);
        config.obfs_type = Some("gecko".to_owned());
        config.obfs_gecko_min_packet_size = min_packet_size;
        config.obfs_gecko_max_packet_size = max_packet_size;
        return Ok(());
    }
    reject_active_remainder(&obfs, "unsupported sing-box Hysteria2 obfs settings")?;
    config.obfs = Some(password);
    Ok(())
}

fn parse_server_ports(
    source: &mut Map<String, Value>,
    config: &mut Hysteria2Config,
) -> Result<Option<u16>, &'static str> {
    let Some(value) = source.remove("server_ports") else {
        return Ok(None);
    };
    let values = match value {
        Value::Null => return Ok(None),
        Value::String(value) => vec![value],
        Value::Array(values) => values
            .into_iter()
            .map(|value| match value {
                Value::String(value) => Ok(value),
                _ => Err("sing-box Hysteria2 server ports must be strings"),
            })
            .collect::<Result<Vec<_>, _>>()?,
        _ => return Err("sing-box Hysteria2 server ports must be a string array"),
    };
    if values.is_empty() || (values.len() == 1 && values[0].trim().is_empty()) {
        return Ok(None);
    }
    if values.iter().any(|value| value.trim().is_empty()) {
        return Err("sing-box Hysteria2 server ports must not contain empty entries");
    }
    let ports = values
        .into_iter()
        .map(|value| value.replace(':', "-"))
        .collect::<Vec<_>>()
        .join(",");
    let mut first_port = None;
    for range in ports.split(',') {
        let (start, end) = range
            .split_once('-')
            .map_or((range, range), |(start, end)| (start, end));
        let start = start.trim().parse::<u16>().ok().filter(|port| *port > 0);
        let end = end.trim().parse::<u16>().ok().filter(|port| *port > 0);
        let (Some(start), Some(end)) = (start, end) else {
            return Err("sing-box Hysteria2 server ports are invalid");
        };
        if start > end {
            return Err("sing-box Hysteria2 server ports are invalid");
        }
        first_port.get_or_insert(start);
    }
    config.port_hopping = Some(ports);
    Ok(first_port)
}

fn parse_quic_fields(
    source: &mut Map<String, Value>,
    quic: &mut QuicOptions,
) -> Result<(Option<u64>, Option<u64>), &'static str> {
    let stream_window = take_alias(
        source,
        &[
            "initial_stream_receive_window",
            "init_stream_receive_window",
        ],
        "conflicting sing-box QUIC stream window fields",
    )?
    .filter(active)
    .map(|v| {
        v.as_u64()
            .filter(|&w| w > 0)
            .ok_or("QUIC stream window is invalid")
    })
    .transpose()?;
    let conn_window = take_alias(
        source,
        &[
            "initial_connection_receive_window",
            "initial_conn_receive_window",
        ],
        "conflicting sing-box QUIC connection window fields",
    )?
    .filter(active)
    .map(|v| {
        v.as_u64()
            .filter(|&w| w > 0)
            .ok_or("QUIC connection window is invalid")
    })
    .transpose()?;
    if let Some(mtu) = source.remove("initial_packet_size").filter(active) {
        let mtu = mtu
            .as_u64()
            .and_then(|v| u16::try_from(v).ok())
            .filter(|&m| (1200..=65527).contains(&m))
            .ok_or("QUIC MTU is invalid")?;
        quic.mtu = Some(mtu);
    }
    if let Some(disable_mtu) = take_alias(
        source,
        &["disable_path_mtu_discovery", "disable_mtu_discovery"],
        "conflicting sing-box QUIC MTU discovery fields",
    )? {
        let Value::Bool(disabled) = disable_mtu else {
            return Err("sing-box QUIC MTU discovery setting must be boolean");
        };
        quic.disable_mtu_discovery = disabled;
    }
    for key in [
        "stream_receive_window",
        "connection_receive_window",
        "max_concurrent_streams",
    ] {
        reject_active_key(
            source,
            key,
            "unsupported sing-box QUIC flow-control setting",
        )?;
    }
    Ok((stream_window, conn_window))
}

fn reject_enabled(
    source: &mut Map<String, Value>,
    key: &str,
    error: &'static str,
) -> Result<(), &'static str> {
    let Some(value) = source.remove(key) else {
        return Ok(());
    };
    let enabled = match value {
        Value::Null | Value::Bool(false) => false,
        Value::Bool(true) => true,
        Value::Object(mut options) => take_bool(&mut options, "enabled")?.unwrap_or(false),
        _ => return Err("sing-box feature settings must be boolean or an object"),
    };
    if enabled { Err(error) } else { Ok(()) }
}

fn reject_active_key(
    map: &mut Map<String, Value>,
    key: &str,
    error: &'static str,
) -> Result<(), &'static str> {
    if map.remove(key).is_some_and(|value| active(&value)) {
        Err(error)
    } else {
        Ok(())
    }
}

fn reject_active_remainder(
    map: &Map<String, Value>,
    error: &'static str,
) -> Result<(), &'static str> {
    if map.values().any(active) {
        Err(error)
    } else {
        Ok(())
    }
}

fn reject_unknown_active(
    map: &Map<String, Value>,
    allowed: &[&str],
    error: &'static str,
) -> Result<(), &'static str> {
    if map
        .iter()
        .any(|(key, value)| active(value) && !allowed.contains(&key.as_str()))
    {
        Err(error)
    } else {
        Ok(())
    }
}

pub(super) fn active(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(value) => value.as_f64() != Some(0.0),
        Value::String(value) => !value.trim().is_empty(),
        Value::Array(value) => !value.is_empty(),
        Value::Object(value) => value.values().any(active),
    }
}

pub(super) fn take_bool(
    map: &mut Map<String, Value>,
    key: &str,
) -> Result<Option<bool>, &'static str> {
    match map.remove(key) {
        Some(Value::Bool(value)) => Ok(Some(value)),
        Some(Value::Null) | None => Ok(None),
        Some(_) => Err("sing-box boolean setting has an invalid type"),
    }
}

fn take_alias(
    source: &mut Map<String, Value>,
    keys: &[&str],
    conflict: &'static str,
) -> Result<Option<Value>, &'static str> {
    let mut value = None;
    for key in keys {
        if let Some(found) = source.remove(*key) {
            if value.is_some() {
                return Err(conflict);
            }
            value = Some(found);
        }
    }
    Ok(value)
}
