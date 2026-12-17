//! Build typed nodes from the shared Clash-shaped import vocabulary.

pub(super) mod fields;
pub(super) mod options;
mod xhttp;

use honk_config::node::{
    Node, OutboundConfig, ShadowsocksConfig, ShadowsocksPlugin, SimpleObfsMode,
    TrojanShadowsocksConfig,
};
use honk_config::options::vocab::{optional_flow, packet_network, xhttp_stream_transport};
use honk_config::types::NodeProtocol;
use serde_yaml::Mapping;

use self::fields::{
    active as yaml_active, active_for_key as yaml_active_for_key, bool_alias as yaml_bool_alias,
    duration_alias as yaml_duration_alias, duration_range_alias as yaml_duration_range_alias,
    list_alias as yaml_list_alias, newline_list_alias, optional_text_alias, port_hopping_alias,
    rate_alias as yaml_rate_alias, text as yaml_text, text_alias as yaml_text_alias,
    u64_alias as yaml_u64_alias,
};
pub(super) use self::fields::{
    duration_range_secs as parse_feed_duration_range_secs,
    duration_secs as parse_feed_duration_secs,
};
use super::yaml_value;

const STREAM_WINDOW_KEYS: &[&str] = &[
    "initial-stream-receive-window",
    "initial_stream_receive_window",
    "init-stream-receive-window",
    "init_stream_receive_window",
    "initStreamReceiveWindow",
];
const CONN_WINDOW_KEYS: &[&str] = &[
    "initial-conn-receive-window",
    "initial_conn_receive_window",
    "init-conn-receive-window",
    "init_conn_receive_window",
    "initConnReceiveWindow",
];
const QUIC_MTU_KEYS: &[&str] = &["mtu", "quic-mtu", "quic_mtu"];
const QUIC_DISABLE_MTU_DISCOVERY_KEYS: &[&str] = &[
    "disable-mtu-discovery",
    "disable_mtu_discovery",
    "disable-path-mtu-discovery",
    "disable_path_mtu_discovery",
    "disablePathMTUDiscovery",
];

struct ProxySource {
    protocol: NodeProtocol,
    name: String,
    server: String,
    port: u16,
    udp: Option<bool>,
    tls_explicit: Option<bool>,
    tls_enabled: bool,
}

fn supports_tls(protocol: NodeProtocol) -> bool {
    matches!(
        protocol,
        NodeProtocol::SS
            | NodeProtocol::Trojan
            | NodeProtocol::VMess
            | NodeProtocol::VLess
            | NodeProtocol::Hysteria2
            | NodeProtocol::Tuic
            | NodeProtocol::AnyTLS
            | NodeProtocol::Http
            | NodeProtocol::Naive
            | NodeProtocol::ShadowTls
            | NodeProtocol::Masque
    )
}

fn supports_stream(protocol: NodeProtocol) -> bool {
    matches!(
        protocol,
        NodeProtocol::SS | NodeProtocol::Trojan | NodeProtocol::VMess | NodeProtocol::VLess
    )
}

fn supports_quic(protocol: NodeProtocol) -> bool {
    matches!(protocol, NodeProtocol::Hysteria2 | NodeProtocol::Tuic)
}

fn has_active(mapping: &Mapping, keys: &[&str]) -> bool {
    keys.iter()
        .any(|key| yaml_value(mapping, key).is_some_and(yaml_active))
}

fn has_active_for_key(mapping: &Mapping, keys: &[&str]) -> bool {
    keys.iter()
        .any(|key| yaml_value(mapping, key).is_some_and(|value| yaml_active_for_key(key, value)))
}

fn reject_active_unless(
    mapping: &Mapping,
    keys: &[&str],
    supported: bool,
    error: &'static str,
) -> Result<(), &'static str> {
    if !supported && has_active(mapping, keys) {
        Err(error)
    } else {
        Ok(())
    }
}

fn protocol_from_name(proxy_type: &str) -> Result<NodeProtocol, &'static str> {
    if proxy_type.eq_ignore_ascii_case("socks5") {
        Ok(NodeProtocol::Socks5)
    } else if proxy_type.eq_ignore_ascii_case("ss")
        || proxy_type.eq_ignore_ascii_case("shadowsocks")
    {
        Ok(NodeProtocol::SS)
    } else if proxy_type.eq_ignore_ascii_case("trojan") {
        Ok(NodeProtocol::Trojan)
    } else if proxy_type.eq_ignore_ascii_case("vmess") {
        Ok(NodeProtocol::VMess)
    } else if proxy_type.eq_ignore_ascii_case("vless") {
        Ok(NodeProtocol::VLess)
    } else if proxy_type.eq_ignore_ascii_case("hysteria2")
        || proxy_type.eq_ignore_ascii_case("hysteria")
    {
        Ok(NodeProtocol::Hysteria2)
    } else if proxy_type.eq_ignore_ascii_case("tuic") {
        Ok(NodeProtocol::Tuic)
    } else if proxy_type.eq_ignore_ascii_case("anytls") {
        Ok(NodeProtocol::AnyTLS)
    } else if proxy_type.eq_ignore_ascii_case("snell") {
        Ok(NodeProtocol::Snell)
    } else if proxy_type.eq_ignore_ascii_case("http") || proxy_type.eq_ignore_ascii_case("https") {
        Ok(NodeProtocol::Http)
    } else if proxy_type.eq_ignore_ascii_case("naive")
        || proxy_type.eq_ignore_ascii_case("naive+https")
    {
        Ok(NodeProtocol::Naive)
    } else if proxy_type.eq_ignore_ascii_case("shadowtls")
        || proxy_type.eq_ignore_ascii_case("shadow-tls")
    {
        Ok(NodeProtocol::ShadowTls)
    } else if proxy_type.eq_ignore_ascii_case("wireguard") || proxy_type.eq_ignore_ascii_case("wg")
    {
        Ok(NodeProtocol::WireGuard)
    } else if proxy_type.eq_ignore_ascii_case("masque") {
        Ok(NodeProtocol::Masque)
    } else {
        Err("unsupported proxy type")
    }
}

fn validate_source(mapping: &Mapping) -> Result<ProxySource, &'static str> {
    let proxy_type = yaml_text_alias(mapping, &["type"])?.ok_or("proxy type is missing")?;
    let protocol = protocol_from_name(&proxy_type)?;
    if protocol == NodeProtocol::VLess && yaml_value(mapping, "vless_mode").is_some() {
        return Err("VLESS vless_mode was removed");
    }
    if yaml_value(mapping, "xhttp-opts").is_some()
        && (!supports_stream(protocol) || protocol == NodeProtocol::SS)
    {
        return Err("XHTTP options require a stream protocol");
    }

    if protocol != NodeProtocol::SS {
        reject_active_unless(
            mapping,
            &["plugin", "plugin-opts", "plugin_opts"],
            false,
            "proxy plugins are unsupported",
        )?;
    }
    if !supports_tls(protocol)
        && has_active_for_key(
            mapping,
            &[
                "tls",
                "servername",
                "server-name",
                "sni",
                "alpn",
                "skip-cert-verify",
                "skip_cert_verify",
                "insecure",
                "pin-sha256",
                "pin_sha256",
                "fingerprint",
                "reality-opts",
                "ech-opts",
            ],
        )
    {
        return Err("TLS settings are unsupported for this protocol");
    }
    reject_active_unless(
        mapping,
        &[
            "ws-opts",
            "ws-path",
            "ws-host",
            "ws-headers",
            "grpc-opts",
            "grpc-service",
        ],
        supports_stream(protocol),
        "stream transport settings are unsupported for this protocol",
    )?;
    reject_active_unless(
        mapping,
        &["network"],
        supports_stream(protocol)
            || matches!(
                protocol,
                NodeProtocol::AnyTLS | NodeProtocol::WireGuard | NodeProtocol::Masque
            ),
        "network settings are unsupported for this protocol",
    )?;
    reject_active_unless(
        mapping,
        &["flow"],
        supports_stream(protocol),
        "VLESS flow is unsupported for this protocol",
    )?;
    reject_active_unless(
        mapping,
        &["cipher", "encryption"],
        matches!(
            protocol,
            NodeProtocol::SS | NodeProtocol::VMess | NodeProtocol::VLess
        ),
        "encryption settings are unsupported for this protocol",
    )?;
    if !matches!(protocol, NodeProtocol::VLess | NodeProtocol::VMess)
        && has_active_for_key(mapping, &["packet-encoding", "packet_encoding"])
    {
        return Err("packet encoding is unsupported for this protocol");
    }
    if protocol != NodeProtocol::VLess
        && has_active_for_key(mapping, &["packet-addr", "packet_addr", "xudp", "mux"])
    {
        return Err("VLESS packet wrappers are unsupported for this protocol");
    }
    if !matches!(
        protocol,
        NodeProtocol::VLess | NodeProtocol::VMess | NodeProtocol::Trojan | NodeProtocol::SS
    ) && has_active_for_key(mapping, &["smux", "multiplex"])
    {
        return Err("VLESS packet wrappers are unsupported for this protocol");
    }
    reject_active_unless(
        mapping,
        &["ss-opts", "ss_opts"],
        protocol == NodeProtocol::Trojan,
        "Trojan ss-opts are unsupported for this protocol",
    )?;
    reject_active_unless(
        mapping,
        &["udp-over-tcp", "udp_over_tcp"],
        matches!(
            protocol,
            NodeProtocol::VMess
                | NodeProtocol::VLess
                | NodeProtocol::SS
                | NodeProtocol::Socks5
                | NodeProtocol::Naive
        ),
        "UDP-over-TCP is unsupported for this protocol",
    )?;

    let udp = yaml_bool_alias(mapping, &["udp"])?;
    let udp_restrictable = matches!(
        protocol,
        NodeProtocol::SS
            | NodeProtocol::Trojan
            | NodeProtocol::VMess
            | NodeProtocol::VLess
            | NodeProtocol::AnyTLS
            | NodeProtocol::Snell
            | NodeProtocol::WireGuard
            | NodeProtocol::Masque
    );
    if udp == Some(false) && !udp_restrictable {
        return Err("UDP restriction is unsupported for this protocol");
    }

    reject_active_unless(
        mapping,
        &[
            "obfs",
            "obfs-password",
            "obfs_password",
            "ports",
            "mport",
            "port-hopping",
            "port_hopping",
            "up",
            "down",
            "upload-bandwidth",
            "download-bandwidth",
            "up-speed",
            "down-speed",
            "up_mbps",
            "down_mbps",
            "hop-interval",
            "hop_interval",
            "mhop",
            "hop-interval-max",
            "hop_interval_max",
            "mhop-max",
            "mhop_max",
        ],
        protocol == NodeProtocol::Hysteria2,
        "Hysteria2 options are unsupported for this protocol",
    )?;
    reject_active_unless(
        mapping,
        QUIC_DISABLE_MTU_DISCOVERY_KEYS,
        supports_quic(protocol),
        "QUIC MTU discovery options are unsupported for this protocol",
    )?;
    let quic_mtu_only = matches!(protocol, NodeProtocol::WireGuard | NodeProtocol::Masque)
        && has_active(mapping, &["mtu"])
        && !has_active(mapping, &["quic-mtu", "quic_mtu"]);
    if !supports_quic(protocol)
        && ((has_active(mapping, QUIC_MTU_KEYS) && !quic_mtu_only)
            || has_active(mapping, STREAM_WINDOW_KEYS)
            || has_active(mapping, CONN_WINDOW_KEYS))
    {
        return Err("QUIC options are unsupported for this protocol");
    }

    let server = yaml_text_alias(mapping, &["server"])?
        .filter(|value| !value.trim().is_empty())
        .ok_or("proxy server is missing")?;
    let port = yaml_u64_alias(mapping, &["port"])?
        .and_then(|value| u16::try_from(value).ok())
        .ok_or("proxy port is invalid")?;
    let name = yaml_text_alias(mapping, &["name"])?
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| format!("{proxy_type}-{server}:{port}"));
    let tls_explicit = yaml_bool_alias(mapping, &["tls"])?;
    let mandatory_tls = matches!(
        protocol,
        NodeProtocol::Trojan
            | NodeProtocol::Hysteria2
            | NodeProtocol::Tuic
            | NodeProtocol::AnyTLS
            | NodeProtocol::Naive
            | NodeProtocol::ShadowTls
    );
    let https_default_tls =
        proxy_type.eq_ignore_ascii_case("https") || protocol == NodeProtocol::Masque;
    if proxy_type.eq_ignore_ascii_case("https") && tls_explicit == Some(false) {
        return Err("https proxy conflicts with tls=false");
    }
    let tls_enabled = tls_explicit.unwrap_or(mandatory_tls || https_default_tls);
    if mandatory_tls && !tls_enabled {
        return Err("this imported protocol requires TLS");
    }

    Ok(ProxySource {
        protocol,
        name,
        server,
        port,
        udp,
        tls_explicit,
        tls_enabled,
    })
}

fn parse_yaml_headers(
    mapping: &Mapping,
    keys: &[&str],
    out: &mut std::collections::BTreeMap<String, String>,
) -> Result<(), &'static str> {
    for key in keys {
        let Some(headers) = yaml_value(mapping, key).filter(|value| yaml_active(value)) else {
            continue;
        };
        let headers = headers
            .as_mapping()
            .ok_or("HTTP headers must be a mapping")?;
        for (name, value) in headers {
            let name = name.as_str().ok_or("HTTP header name is invalid")?;
            if let Some(value) = yaml_text(value)? {
                out.insert(name.to_owned(), value);
            }
        }
        break;
    }
    Ok(())
}

fn apply_protocol(mapping: &Mapping, node: &mut Node) -> Result<(), &'static str> {
    let username = yaml_text_alias(mapping, &["username"])?;
    let password = yaml_text_alias(mapping, &["password"])?;
    let cipher = yaml_text_alias(mapping, &["cipher"])?;

    match &mut node.outbound {
        OutboundConfig::Shadowsocks(config) => {
            config.password = password;
            config.encryption = cipher;
            apply_shadowsocks_plugin(mapping, config)?;
            config.udp_over_tcp = options::parse_uot(mapping, NodeProtocol::SS)?;
            config.multiplex = options::parse_stream_multiplex(mapping)?;
            if config.udp_over_tcp && config.multiplex.enabled {
                return Err("Shadowsocks multiplex and udp-over-tcp cannot both be enabled");
            }
        }
        OutboundConfig::Socks5(config) => {
            config.username = username;
            config.password = password;
            config.udp_over_tcp = options::parse_uot(mapping, NodeProtocol::Socks5)?;
        }
        OutboundConfig::Http(config) => {
            config.username = username;
            config.password = password;
            config.resolve_hostname =
                yaml_bool_alias(mapping, &["resolve-hostname", "resolve_hostname"])?
                    .unwrap_or(false);
            if let Some(raw_version) = yaml_text_alias(mapping, &["http-version", "http_version"])?
            {
                let version = honk_config::options::vocab::http_version(&raw_version)?;
                config.http_version = version.map(str::to_owned);
            }
            parse_yaml_headers(mapping, &["headers"], &mut config.headers)?;
        }
        OutboundConfig::Naive(config) => {
            config.username = username;
            config.password = password;
            config.padding = yaml_bool_alias(mapping, &["padding"])?;
            config.insecure_concurrency =
                yaml_u64_alias(mapping, &["insecure-concurrency", "insecure_concurrency"])?
                    .map(|value| {
                        u8::try_from(value)
                            .map_err(|_| "NaiveProxy insecure-concurrency must be 1..=255")
                    })
                    .transpose()?;
            config.udp_over_tcp = options::parse_uot(mapping, NodeProtocol::Naive)?;
            parse_yaml_headers(
                mapping,
                &["extra-headers", "extra_headers", "headers"],
                &mut config.headers,
            )?;
        }
        OutboundConfig::ShadowTls(config) => {
            config.password = password;
            config.version = yaml_u64_alias(mapping, &["version"])?
                .map(|v| u8::try_from(v).map_err(|_| "ShadowTLS version must be 3"))
                .transpose()?;
            config.strict_mode =
                yaml_bool_alias(mapping, &["strict-mode", "strict_mode"])?.unwrap_or(false);
        }
        OutboundConfig::WireGuard(config) => {
            config.private_key = yaml_text_alias(mapping, &["private-key", "private_key"])?;
            config.public_key = yaml_text_alias(
                mapping,
                &[
                    "public-key",
                    "public_key",
                    "peer-public-key",
                    "peer_public_key",
                ],
            )?;
            config.preshared_key = yaml_text_alias(
                mapping,
                &[
                    "pre-shared-key",
                    "pre_shared_key",
                    "preshared-key",
                    "preshared_key",
                ],
            )?;
            if let Some(ip) = yaml_text_alias(mapping, &["ip"])? {
                config.local_address.push(ip);
            }
            if let Some(ipv6) = yaml_text_alias(mapping, &["ipv6"])? {
                config.local_address.push(ipv6);
            }
            if let Some(raw_addrs) = yaml_value(mapping, "local-address")
                .or_else(|| yaml_value(mapping, "local_address"))
            {
                match raw_addrs {
                    serde_yaml::Value::String(s) => {
                        for item in s.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                            config.local_address.push(item.to_owned());
                        }
                    }
                    serde_yaml::Value::Sequence(seq) => {
                        for item in seq {
                            let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty())
                            else {
                                return Err("WireGuard local-address must contain strings");
                            };
                            config.local_address.push(s.to_owned());
                        }
                    }
                    serde_yaml::Value::Null => {}
                    _ => return Err("WireGuard local-address must be a string or list"),
                }
            }
            if let Some(mtu) = yaml_u64_alias(mapping, &["mtu"])? {
                let mtu = u16::try_from(mtu).map_err(|_| "WireGuard mtu is invalid")?;
                config.mtu = Some(mtu);
            }
            if let Some(raw_reserved) = yaml_value(mapping, "reserved")
                && !matches!(raw_reserved, serde_yaml::Value::Null)
            {
                let seq = raw_reserved
                    .as_sequence()
                    .filter(|s| s.len() == 3)
                    .ok_or("WireGuard reserved must be a 3-byte array")?;
                let b0 = seq[0]
                    .as_u64()
                    .and_then(|v| u8::try_from(v).ok())
                    .ok_or("WireGuard reserved bytes must be 0..=255")?;
                let b1 = seq[1]
                    .as_u64()
                    .and_then(|v| u8::try_from(v).ok())
                    .ok_or("WireGuard reserved bytes must be 0..=255")?;
                let b2 = seq[2]
                    .as_u64()
                    .and_then(|v| u8::try_from(v).ok())
                    .ok_or("WireGuard reserved bytes must be 0..=255")?;
                config.reserved = Some([b0, b1, b2]);
            }
            config.persistent_keepalive = yaml_u64_alias(
                mapping,
                &[
                    "keepalive",
                    "persistent-keepalive",
                    "persistent_keepalive",
                    "persistent-keepalive-interval",
                    "persistent_keepalive_interval",
                ],
            )?
            .map(|v| u16::try_from(v).map_err(|_| "WireGuard persistent-keepalive is invalid"))
            .transpose()?;
        }
        OutboundConfig::Masque(config) => {
            config.username = username;
            config.password = password;
            if let Some(raw_addrs) = yaml_value(mapping, "local-address")
                .or_else(|| yaml_value(mapping, "local_address"))
            {
                match raw_addrs {
                    serde_yaml::Value::String(s) => {
                        for item in s.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                            config.local_address.push(item.to_owned());
                        }
                    }
                    serde_yaml::Value::Sequence(seq) => {
                        for item in seq {
                            let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty())
                            else {
                                return Err("MASQUE local-address must contain strings");
                            };
                            config.local_address.push(s.to_owned());
                        }
                    }
                    serde_yaml::Value::Null => {}
                    _ => return Err("MASQUE local-address must be a string or list"),
                }
            }
            config.path = yaml_text_alias(mapping, &["path", "masque-path", "masque_path"])?;
            parse_yaml_headers(
                mapping,
                &["headers", "masque-headers", "masque_headers"],
                &mut config.headers,
            )?;
            if let Some(version) =
                yaml_u64_alias(mapping, &["version", "masque-version", "masque_version"])?
            {
                config.version =
                    Some(u8::try_from(version).map_err(|_| "MASQUE version must be 1, 2, or 3")?);
            }
            config.disable_version_fallback = yaml_bool_alias(
                mapping,
                &["disable-version-fallback", "disable_version_fallback"],
            )?
            .unwrap_or(false);
            if let Some(mtu) = yaml_u64_alias(mapping, &["mtu", "masque-mtu", "masque_mtu"])? {
                let mtu = u16::try_from(mtu).map_err(|_| "MASQUE mtu is invalid")?;
                config.mtu = Some(mtu);
            }
            config.congestion = yaml_text_alias(
                mapping,
                &[
                    "congestion-control",
                    "congestion_control",
                    "masque-congestion",
                    "masque_congestion",
                ],
            )?;
            config.network = yaml_text_alias(mapping, &["network"])?;
            config.normalize().map_err(|(_, msg)| msg)?;
        }
        OutboundConfig::Trojan(config) => {
            config.password = password;
            config.shadowsocks = apply_trojan_ss_opts(mapping)?;
            config.multiplex = options::parse_stream_multiplex(mapping)?;
        }
        OutboundConfig::Vmess(config) => {
            config.uuid = yaml_text_alias(mapping, &["uuid"])?.or(password);
            config.encryption = fields::vmess_cipher_alias(mapping, &["encryption", "cipher"])?;
            config.udp_over_tcp = options::parse_uot(mapping, NodeProtocol::VMess)?;
            config.multiplex = options::parse_stream_multiplex(mapping)?;
            if let Some(raw_encoding) =
                yaml_text_alias(mapping, &["packet-encoding", "packet_encoding"])?
            {
                let encoding =
                    honk_config::options::vocab::vmess_packet_encoding([raw_encoding.as_str()])?;
                if let Some(encoding) = encoding {
                    if config.udp_over_tcp {
                        return Err("unsupported VMess packet-encoding with udp-over-tcp");
                    }
                    if config.multiplex.enabled && encoding == "xudp" {
                        return Err("VMess XUDP cannot combine with multiplex");
                    }
                    config.packet_encoding = Some(encoding.to_owned());
                }
            }
            if config.multiplex.enabled && config.udp_over_tcp {
                return Err("VMess multiplex and udp-over-tcp cannot both be enabled");
            }
            if config.udp_over_tcp
                && yaml_u64_alias(mapping, &["alterId", "alter_id", "alter-id"])?
                    .is_some_and(|id| id != 0)
            {
                return Err("unsupported legacy VMess alterId with udp-over-tcp");
            }
        }
        OutboundConfig::Vless(config) => {
            config.uuid = yaml_text_alias(mapping, &["uuid"])?.or(password);
            config.encryption = yaml_text_alias(mapping, &["encryption"])?.or(cipher);
            let flow = optional_text_alias(mapping, &["flow"])?;
            config.flow = optional_flow(flow.as_deref())
                .map_err(|_| "VLESS flow is unsupported")?
                .map(str::to_owned);
            let (udp_encoding, multiplex, udp_enabled) =
                options::parse_vless_external_options(mapping)?;
            config.udp_encoding = udp_encoding;
            config.multiplex = multiplex;
            if !udp_enabled {
                config.network = Some("tcp".into());
            }
        }
        OutboundConfig::Hysteria2(config) => {
            config.auth = yaml_text_alias(mapping, &["auth"])?.or(password);
            if let Some(obfs) = yaml_text_alias(mapping, &["obfs"])? {
                if !obfs.eq_ignore_ascii_case("salamander") {
                    return Err("unsupported Hysteria2 obfuscation algorithm");
                }
                config.obfs = yaml_text_alias(mapping, &["obfs-password", "obfs_password"])?
                    .filter(|password| !password.trim().is_empty())
                    .ok_or("Hysteria2 salamander password is missing")
                    .map(Some)?;
            } else if ["obfs-password", "obfs_password"].iter().any(|key| {
                yaml_value(mapping, key)
                    .is_some_and(|value| !matches!(value, serde_yaml::Value::Null))
            }) {
                return Err("Hysteria2 obfs-password requires salamander");
            }
        }
        OutboundConfig::Tuic(config) => {
            config.uuid = yaml_text_alias(mapping, &["uuid"])?.or(username);
            config.password = password;
        }
        OutboundConfig::AnyTls(config) => {
            config.password = password;
            config.min_idle_session =
                yaml_u64_alias(mapping, &["min-idle-session", "min_idle_session"])?
                    .map(|value| {
                        usize::try_from(value).map_err(|_| "AnyTLS session count is too large")
                    })
                    .transpose()?;
            config.idle_session_check_interval = yaml_duration_alias(
                mapping,
                &["idle-session-check-interval", "idle_session_check_interval"],
            )?;
            config.idle_session_timeout =
                yaml_duration_alias(mapping, &["idle-session-timeout", "idle_session_timeout"])?;
            config.padding_scheme =
                newline_list_alias(mapping, &["padding-scheme", "padding_scheme"])?;
            config.disable_reuse =
                yaml_bool_alias(mapping, &["disable-reuse", "disable_reuse"])?.unwrap_or(false);
        }
        OutboundConfig::Snell(config) => {
            config.psk = yaml_text_alias(mapping, &["psk"])?.or(password);
            config.version = yaml_u64_alias(mapping, &["version"])?
                .map(|v| u8::try_from(v).map_err(|_| "Snell version must be 3, 4, 5, or 6"))
                .transpose()?;
            config.cipher = yaml_text_alias(mapping, &["cipher"])?
                .as_deref()
                .map(|value| honk_config::options::vocab::snell_cipher([value]))
                .transpose()?
                .flatten()
                .map(str::to_owned);
            config.userkey = yaml_text_alias(mapping, &["userkey", "user-key", "user_key"])?;
            config.mode = yaml_text_alias(mapping, &["mode"])?;
            config.reuse = yaml_bool_alias(mapping, &["reuse"])?;
            config.quic_proxy = yaml_bool_alias(
                mapping,
                &[
                    "quic-proxy",
                    "quic_proxy",
                    "quic-proxy-mode",
                    "quic_proxy_mode",
                ],
            )?
            .unwrap_or(false);

            match yaml_value(mapping, "obfs-opts") {
                None | Some(serde_yaml::Value::Null) => {}
                Some(serde_yaml::Value::Mapping(opts)) => {
                    let mode = match yaml_value(opts, "mode") {
                        None | Some(serde_yaml::Value::Null) => None,
                        Some(serde_yaml::Value::String(mode)) => {
                            let trimmed = mode.trim();
                            let lower = trimmed.to_ascii_lowercase();
                            match lower.as_str() {
                                "" | "off" | "none" => None,
                                "http" | "tls" => Some(lower),
                                _ => return Err("Snell obfs mode must be off, http or tls"),
                            }
                        }
                        Some(_) => return Err("Snell obfs mode must be off, http or tls"),
                    };
                    if let Some(mode) = mode {
                        config.obfs = Some(mode);
                        config.obfs_host = match yaml_value(opts, "host") {
                            Some(serde_yaml::Value::String(host)) => {
                                let trimmed = host.trim();
                                if trimmed.is_empty() {
                                    None
                                } else {
                                    Some(trimmed.to_string())
                                }
                            }
                            _ => None,
                        };
                        config.obfs_uri = match yaml_value(opts, "uri") {
                            None | Some(serde_yaml::Value::Null) => None,
                            Some(serde_yaml::Value::String(uri)) => {
                                let trimmed = uri.trim();
                                if trimmed.is_empty() {
                                    None
                                } else {
                                    Some(trimmed.to_string())
                                }
                            }
                            Some(_) => return Err("Snell obfs-opts.uri must be a string"),
                        };
                    }
                }
                Some(_) => return Err("Snell obfs mode must be off, http or tls"),
            }
        }
        OutboundConfig::Direct
        | OutboundConfig::Block
        | OutboundConfig::Chain(_)
        | OutboundConfig::Tailscale => {
            unreachable!()
        }
    }
    Ok(())
}

fn apply_trojan_ss_opts(
    mapping: &Mapping,
) -> Result<Option<TrojanShadowsocksConfig>, &'static str> {
    let mut selected = None;
    for key in ["ss-opts", "ss_opts"] {
        let Some(value) = yaml_value(mapping, key).filter(|value| yaml_active(value)) else {
            continue;
        };
        if let Some(prev) = selected {
            if prev != value {
                return Err("Trojan ss-opts aliases must agree");
            }
        } else {
            selected = Some(value);
        }
    }
    let Some(value) = selected else {
        return Ok(None);
    };
    let opts = value
        .as_mapping()
        .ok_or("Trojan ss-opts must be a mapping")?;
    let enabled = yaml_bool_alias(opts, &["enabled"])?.unwrap_or(false);
    if !enabled {
        return Ok(None);
    }
    for (key, value) in opts {
        if !matches!(key.as_str(), Some("enabled" | "method" | "password")) && yaml_active(value) {
            return Err("unsupported Trojan ss-opts setting");
        }
    }
    let method = yaml_text_alias(opts, &["method"])?
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "aes-128-gcm".to_string());
    let password = yaml_text_alias(opts, &["password"])?.unwrap_or_default();
    let mut ss = TrojanShadowsocksConfig { method, password };
    ss.normalize();
    ss.validate()?;
    Ok(Some(ss))
}

fn apply_shadowsocks_plugin(
    mapping: &Mapping,
    config: &mut ShadowsocksConfig,
) -> Result<(), &'static str> {
    let plugin = yaml_text_alias(mapping, &["plugin"])?;
    let mut selected_opts = None;
    for key in ["plugin-opts", "plugin_opts"] {
        let Some(value) = yaml_value(mapping, key).filter(|value| yaml_active(value)) else {
            continue;
        };
        if let Some(previous) = selected_opts {
            if previous != value {
                return Err("plugin-opts aliases must agree");
            }
        } else {
            selected_opts = Some(value);
        }
    }
    let Some(plugin) = plugin else {
        if selected_opts.is_some() {
            return Err("proxy plugins are unsupported");
        }
        return Ok(());
    };
    let lower_plugin = plugin.trim().to_ascii_lowercase();
    let is_obfs = matches!(lower_plugin.as_str(), "obfs" | "obfs-local" | "simple-obfs");
    let is_shadow_tls = matches!(lower_plugin.as_str(), "shadow-tls" | "shadowtls");
    let is_v2ray = lower_plugin == "v2ray-plugin";
    if !is_obfs && !is_shadow_tls && !is_v2ray {
        return Err("proxy plugins are unsupported");
    }
    config.plugin = Some(plugin);
    config.plugin_opts = match selected_opts {
        None => None,
        Some(serde_yaml::Value::String(value)) => Some(value.clone()),
        Some(serde_yaml::Value::Mapping(opts)) if is_shadow_tls => {
            Some(clash_shadow_tls_mapping_to_opts(opts)?)
        }
        Some(serde_yaml::Value::Mapping(opts)) if is_v2ray => {
            Some(clash_v2ray_plugin_mapping_to_opts(opts)?)
        }
        Some(serde_yaml::Value::Mapping(opts)) => Some(clash_simple_obfs_mapping_to_opts(opts)?),
        Some(_) => return Err("plugin-opts must be a string or mapping"),
    };
    match config.resolve_plugin() {
        Ok(
            ShadowsocksPlugin::SimpleObfs(_)
            | ShadowsocksPlugin::ShadowTls(_)
            | ShadowsocksPlugin::V2Ray(_),
        ) => Ok(()),
        Ok(ShadowsocksPlugin::None | ShadowsocksPlugin::Unsupported) => {
            Err("proxy plugins are unsupported")
        }
        Err(reason) => Err(reason),
    }
}

fn clash_v2ray_plugin_mapping_to_opts(opts: &Mapping) -> Result<String, &'static str> {
    let mut parts = Vec::new();
    for (key, value) in opts {
        let key = key.as_str().ok_or("plugin-opts key must be a string")?;
        if matches!(value, serde_yaml::Value::Null) {
            continue;
        }
        match key.trim().to_ascii_lowercase().as_str() {
            "mode" => {
                let text = yaml_text(value)?.ok_or("v2ray-plugin mode must be a string")?;
                parts.push(format!("mode={}", text.trim()));
            }
            "host" => {
                if let Some(text) = yaml_text(value)?
                    && !text.trim().is_empty()
                {
                    parts.push(format!("host={}", text.trim()));
                }
            }
            "path" => {
                if let Some(text) = yaml_text(value)?
                    && !text.trim().is_empty()
                {
                    parts.push(format!("path={}", text.trim()));
                }
            }
            "tls" => {
                let enabled = match value {
                    serde_yaml::Value::Bool(b) => *b,
                    _ => {
                        let text = yaml_text(value)?.ok_or("v2ray-plugin tls must be a boolean")?;
                        honk_config::options::vocab::verification_text(&text)
                            .map_err(|_| "shadowsocks: invalid v2ray-plugin tls boolean")?
                    }
                };
                if enabled {
                    parts.push("tls".to_owned());
                } else {
                    parts.push("tls=false".to_owned());
                }
            }
            "mux" => {
                let enabled = match value {
                    serde_yaml::Value::Bool(b) => {
                        Some(if *b { "1".to_owned() } else { "0".to_owned() })
                    }
                    _ => yaml_text(value)?.map(|s| s.trim().to_owned()),
                };
                if let Some(val) = enabled.filter(|s| !s.is_empty()) {
                    parts.push(format!("mux={val}"));
                }
            }
            "cert" => {
                if let Some(text) = yaml_text(value)?
                    && !text.trim().is_empty()
                {
                    parts.push(format!("cert={}", text.trim()));
                }
            }
            "certraw" => {
                if let Some(text) = yaml_text(value)?
                    && !text.trim().is_empty()
                {
                    parts.push(format!("certRaw={}", text.trim()));
                }
            }
            "fast-open" | "loglevel" | "skip-cert-verify" => {}
            _ => return Err("shadowsocks: unsupported v2ray-plugin option"),
        }
    }
    Ok(parts.join(";"))
}

fn clash_shadow_tls_mapping_to_opts(opts: &Mapping) -> Result<String, &'static str> {
    let mut parts = Vec::new();
    for (key, value) in opts {
        let key = key.as_str().ok_or("plugin-opts key must be a string")?;
        if matches!(value, serde_yaml::Value::Null) {
            continue;
        }
        match key.trim().to_ascii_lowercase().as_str() {
            "version" | "ver" => {
                let text = yaml_text(value)?.ok_or("shadow-tls version must be scalar")?;
                parts.push(format!("version={}", text.trim()));
            }
            "password" | "passwd" | "psk" => {
                let text = yaml_text(value)?.ok_or("shadow-tls password must be a string")?;
                if text.contains(';') {
                    return Err("shadow-tls password cannot contain ';'");
                }
                parts.push(format!("password={text}"));
            }
            "host" | "sni" => {
                if let Some(text) = yaml_text(value)?
                    && !text.trim().is_empty()
                {
                    parts.push(format!("host={}", text.trim()));
                }
            }
            _ => return Err("shadowsocks: unsupported shadow-tls option"),
        }
    }
    Ok(parts.join(";"))
}

fn clash_simple_obfs_mapping_to_opts(opts: &Mapping) -> Result<String, &'static str> {
    let mut mode = None;
    let mut host: Option<String> = None;
    for (key, value) in opts {
        let key = key.as_str().ok_or("plugin-opts key must be a string")?;
        if matches!(value, serde_yaml::Value::Null) {
            continue;
        }
        match key.trim().to_ascii_lowercase().as_str() {
            "mode" | "obfs" => {
                let text = yaml_text(value)?.ok_or("simple-obfs mode must be a string")?;
                let parsed = match text.trim().to_ascii_lowercase().as_str() {
                    "http" => SimpleObfsMode::Http,
                    "tls" => SimpleObfsMode::Tls,
                    _ => return Err("shadowsocks: simple-obfs mode must be http or tls"),
                };
                if mode.is_some_and(|existing| existing != parsed) {
                    return Err("shadowsocks: conflicting simple-obfs modes");
                }
                mode = Some(parsed);
            }
            "host" | "obfs-host" => {
                let text = yaml_text(value)?;
                if let Some(trimmed) = text
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                {
                    if host.as_deref().is_some_and(|existing| existing != trimmed) {
                        return Err("shadowsocks: conflicting simple-obfs hosts");
                    }
                    host = Some(trimmed.to_string());
                }
            }
            _ => return Err("unsupported Shadowsocks simple-obfs option"),
        }
    }
    let mode = mode.ok_or("shadowsocks: simple-obfs requires obfs mode (http or tls)")?;
    Ok(ShadowsocksConfig::format_simple_obfs_opts(
        mode,
        host.as_deref(),
    ))
}
fn resolve_anytls_network(
    mapping: &Mapping,
    udp: Option<bool>,
) -> Result<Option<String>, &'static str> {
    let mut selected = None::<(&str, bool)>;
    for key in ["anytls-network", "network"] {
        let Some(value) = yaml_value(mapping, key) else {
            continue;
        };
        if matches!(value, serde_yaml::Value::Null) {
            continue;
        }
        let serde_yaml::Value::String(value) = value else {
            return Err("AnyTLS network must be a string");
        };
        let Some(network_udp) = packet_network(value)? else {
            continue;
        };
        match selected {
            None => selected = Some((value, network_udp)),
            Some((_, previous)) if previous == network_udp => {}
            Some(_) => return Err("AnyTLS network aliases conflict"),
        }
    }
    if let (Some((_, network_udp)), Some(udp)) = (selected, udp)
        && network_udp != udp
    {
        return Err("AnyTLS network conflicts with udp");
    }
    if let Some((value, _)) = selected {
        return Ok(Some(value.to_owned()));
    }
    Ok(udp.map(|udp| if udp { "tcp,udp" } else { "tcp" }.to_owned()))
}

fn max_early_data_value(value: &serde_yaml::Value) -> Result<u32, &'static str> {
    let raw = match value {
        serde_yaml::Value::Number(n) => n.as_u64(),
        serde_yaml::Value::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
    .and_then(|n| u32::try_from(n).ok())
    .filter(|&n| n <= honk_config::node::StreamTransportOptions::MAX_EARLY_DATA)
    .ok_or("ws-opts max-early-data must be 0..=65535")?;
    Ok(raw)
}

fn apply_stream(mapping: &Mapping, node: &mut Node, udp: Option<bool>) -> Result<(), &'static str> {
    if let Some(config) = node.anytls_mut() {
        config.network = resolve_anytls_network(mapping, udp)?;
    } else {
        if let Some(network) =
            yaml_text_alias(mapping, &["network"])?.filter(|network| !network.trim().is_empty())
        {
            let protocol = node.protocol();
            if let Some(transport) = node.transport_mut() {
                let normalized = xhttp_stream_transport(&network)?;
                if normalized == "xhttp" && protocol == NodeProtocol::SS {
                    return Err("Shadowsocks does not support XHTTP transport");
                }
                transport.transport = normalized.to_string();
            }
        }
        if let Some(udp) = udp {
            let network = if udp { "tcp,udp" } else { "tcp" }.to_string();
            match &mut node.outbound {
                OutboundConfig::Shadowsocks(config) => config.network = Some(network),
                OutboundConfig::Trojan(config) => config.network = Some(network),
                // A general UDP capability claim does not opt a VMess peer into UoT.
                OutboundConfig::Vmess(config) if !udp => config.network = Some(network),
                OutboundConfig::Vless(config) => config.network = Some(network),
                OutboundConfig::Snell(config) => config.network = Some(network),
                OutboundConfig::WireGuard(config) => config.network = Some(network),
                OutboundConfig::Masque(config) => config.network = Some(network),
                _ => {}
            }
        }
    }

    if let Some(transport) = node.transport() {
        if !matches!(transport.transport.as_str(), "ws" | "httpupgrade")
            && has_active(mapping, &["ws-opts", "ws-path", "ws-host", "ws-headers"])
        {
            return Err("websocket options require websocket or httpupgrade transport");
        }
        if transport.transport != "grpc"
            && has_active(mapping, &["grpc-opts", "grpc-service", "grpc_service"])
        {
            return Err("gRPC options require gRPC transport");
        }
    }
    if let Some(value) = yaml_value(mapping, "xhttp-opts") {
        let transport = node
            .transport_mut()
            .ok_or("XHTTP options require XHTTP transport")?;
        if !transport.is_xhttp() {
            return Err("XHTTP options require XHTTP transport");
        }
        transport.xhttp = Some(xhttp::options(value)?);
    }
    if let Some(transport) = node.transport_mut() {
        if let Some(options) = yaml_value(mapping, "ws-opts").filter(|value| yaml_active(value)) {
            let options = options.as_mapping().ok_or("ws-opts must be a mapping")?;
            transport.ws_path = yaml_text_alias(options, &["path"])?;
            if let Some(max_ed) = yaml_value(options, "max-early-data")
                .or_else(|| yaml_value(options, "max_early_data"))
                .filter(|v| !matches!(v, serde_yaml::Value::Null))
            {
                let value = max_early_data_value(max_ed)?;
                transport.ws_max_early_data = value;
            }
            transport.ws_early_data_header = yaml_text_alias(
                options,
                &["early-data-header-name", "early_data_header_name"],
            )?;
            if let Some(headers) = yaml_value(options, "headers") {
                let headers = headers
                    .as_mapping()
                    .ok_or("ws-opts.headers must be a mapping")?;
                let mut ws_host = None;
                for (key, value) in headers {
                    let key = key.as_str().ok_or("websocket header name is invalid")?;
                    if key.eq_ignore_ascii_case("host") {
                        if ws_host.is_none() {
                            ws_host = yaml_text(value)
                                .ok()
                                .flatten()
                                .filter(|value| !value.trim().is_empty());
                        }
                    } else if let Some(value) = yaml_text(value)? {
                        transport.ws_headers.insert(key.to_owned(), value);
                    }
                }
                transport.ws_host = ws_host;
            }
        }
        transport.ws_path = transport
            .ws_path
            .take()
            .or(yaml_text_alias(mapping, &["ws-path"])?.filter(|value| !value.trim().is_empty()));
        if transport.ws_host.is_none() {
            transport.ws_host =
                yaml_text_alias(mapping, &["ws-headers"])?.filter(|value| !value.trim().is_empty());
        }
        if transport.ws_host.is_none() {
            transport.ws_host =
                yaml_text_alias(mapping, &["ws-host"])?.filter(|value| !value.trim().is_empty());
        }
        if let Some(options) = yaml_value(mapping, "grpc-opts").filter(|value| yaml_active(value)) {
            let options = options.as_mapping().ok_or("grpc-opts must be a mapping")?;
            transport.grpc_service =
                yaml_text_alias(options, &["grpc-service-name", "grpc_service_name"])?;
        }
        transport.grpc_service = transport
            .grpc_service
            .take()
            .or(yaml_text_alias(mapping, &["grpc-service", "grpc_service"])?);
    }
    Ok(())
}

fn apply_reality(
    mapping: &Mapping,
    node: &mut Node,
    protocol: NodeProtocol,
    tls_explicit: Option<bool>,
) -> Result<(), &'static str> {
    let Some(value) = yaml_value(mapping, "reality-opts") else {
        return Ok(());
    };
    if !yaml_active(value) {
        return Ok(());
    }
    if !supports_stream(protocol) || protocol == NodeProtocol::SS {
        return Err("REALITY is unsupported for this protocol");
    }
    if tls_explicit == Some(false) {
        return Err("REALITY conflicts with tls=false");
    }
    let reality = value.as_mapping().ok_or("reality-opts must be a mapping")?;
    let public_key = yaml_text_alias(reality, &["public-key", "public_key"])?
        .filter(|value| !value.trim().is_empty())
        .ok_or("REALITY public key is missing")?;
    let short_id = yaml_text_alias(reality, &["short-id", "short_id"])?;
    let spider_x = yaml_text_alias(reality, &["spider-x", "spider_x"])?
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "/".to_string());
    let mldsa65_verify = yaml_text_alias(reality, &["mldsa65-verify", "mldsa65_verify", "pqv"])?
        .filter(|value| !value.trim().is_empty());
    let cipher_suites = match yaml_value(reality, "cipher-suites")
        .or_else(|| yaml_value(reality, "cipher_suites"))
    {
        Some(value) => fields::alpn_list(value)?,
        None => Vec::new(),
    };
    let tls = node.tls_mut().ok_or("REALITY requires TLS")?;
    tls.enabled = true;
    tls.reality_public_key = Some(public_key);
    tls.reality_short_id = short_id;
    tls.reality_spider_x = Some(spider_x);
    tls.reality_mldsa65_verify = mldsa65_verify;
    tls.reality_cipher_suites = cipher_suites;
    Ok(())
}

fn apply_ech(mapping: &Mapping, node: &mut Node) -> Result<(), &'static str> {
    let Some(value) = yaml_value(mapping, "ech-opts") else {
        return Ok(());
    };
    if matches!(value, serde_yaml::Value::Null) {
        return Ok(());
    }
    let opts = value.as_mapping().ok_or("ech-opts must be a mapping")?;
    match yaml_value(opts, "enable") {
        None | Some(serde_yaml::Value::Null | serde_yaml::Value::Bool(false)) => return Ok(()),
        Some(serde_yaml::Value::Bool(true)) => {}
        Some(_) => return Err("ech-opts.enable must be boolean"),
    }
    if !node.tls().is_some_and(|tls| tls.enabled) {
        return Err("ECH conflicts with tls=false");
    }
    for (key, value) in opts {
        let known = matches!(
            key.as_str(),
            Some("enable" | "config" | "query-server-name")
        );
        if !known && yaml_active(value) {
            return Err("unsupported Clash ech-opts setting");
        }
    }
    let config = match yaml_value(opts, "config") {
        None | Some(serde_yaml::Value::Null) => None,
        Some(serde_yaml::Value::String(value)) => {
            let trimmed = value.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        }
        Some(_) => return Err("ech-opts.config must be a string"),
    };
    let query_server_name = match yaml_value(opts, "query-server-name") {
        None | Some(serde_yaml::Value::Null) => None,
        Some(serde_yaml::Value::String(value)) => {
            let trimmed = value.trim();
            (!trimmed.is_empty()).then_some(trimmed)
        }
        Some(_) => return Err("ech-opts.query-server-name must be a string"),
    };
    if config.is_none() && query_server_name.is_some() {
        return Err("unsupported Clash ech-opts query-server-name");
    }
    let tls = node.tls_mut().ok_or("ECH requires TLS")?;
    tls.ech_enabled = true;
    tls.ech_config = config;
    Ok(())
}

fn apply_tls(
    mapping: &Mapping,
    node: &mut Node,
    protocol: NodeProtocol,
    tls_explicit: Option<bool>,
    tls_enabled: bool,
) -> Result<(), &'static str> {
    if yaml_bool_alias(mapping, &["disable-sni", "disable_sni"])? == Some(true) {
        return Err("disable-sni is unsupported");
    }
    if let Some(tls) = node.tls_mut() {
        tls.enabled = tls_enabled;
        tls.sni = optional_text_alias(mapping, &["servername", "server-name", "sni"])?;
        tls.skip_cert_verify = yaml_bool_alias(
            mapping,
            &["skip-cert-verify", "skip_cert_verify", "insecure"],
        )?
        .unwrap_or(false);
        tls.pin_sha256 = yaml_text_alias(mapping, &["pin-sha256", "pin_sha256", "fingerprint"])?;
        if !supports_quic(protocol)
            && let Some(alpn) = yaml_value(mapping, "alpn")
        {
            tls.alpn = fields::alpn_list(alpn)?;
        }
    }
    apply_reality(mapping, node, protocol, tls_explicit)?;
    apply_ech(mapping, node)
}

fn apply_quic(
    mapping: &Mapping,
    node: &mut Node,
    tuic_default_alpn: Option<&str>,
) -> Result<(), &'static str> {
    let protocol = node.protocol();
    if protocol == NodeProtocol::Hysteria2 && yaml_value(mapping, "alpn").is_some_and(yaml_active) {
        let alpn = yaml_list_alias(mapping, &["alpn"])?.unwrap_or_default();
        if !alpn.split(',').all(|value| value.trim() == "h3") {
            return Err("unsupported fixed QUIC ALPN");
        }
    }
    let tuic_relay_mode = fields::tuic_relay_alias(mapping)?;
    if tuic_relay_mode.is_some() && protocol != NodeProtocol::Tuic {
        return Err("unsupported TUIC UDP relay mode");
    }

    match &mut node.outbound {
        OutboundConfig::Hysteria2(config) => {
            config.up_mbps =
                yaml_rate_alias(mapping, &["up", "upload-bandwidth", "up-speed", "up_mbps"])?;
            config.down_mbps = yaml_rate_alias(
                mapping,
                &["down", "download-bandwidth", "down-speed", "down_mbps"],
            )?;
            config.port_hopping = port_hopping_alias(mapping)?;
            let hop_range =
                yaml_duration_range_alias(mapping, &["hop-interval", "hop_interval", "mhop"])?;
            let explicit_max = yaml_duration_alias(
                mapping,
                &[
                    "hop-interval-max",
                    "hop_interval_max",
                    "mhop-max",
                    "mhop_max",
                ],
            )?;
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
            config.init_stream_recv_window = yaml_u64_alias(mapping, STREAM_WINDOW_KEYS)?;
            config.init_conn_recv_window = yaml_u64_alias(mapping, CONN_WINDOW_KEYS)?;
        }
        OutboundConfig::Tuic(config) => {
            config.congestion = yaml_text_alias(
                mapping,
                &[
                    "congestion-controller",
                    "congestion-control",
                    "congestion_control",
                    "congestion",
                ],
            )?;
            config.alpn = yaml_list_alias(mapping, &["alpn"])?
                .or_else(|| tuic_default_alpn.map(str::to_owned));
            config.udp_relay_mode = tuic_relay_mode.flatten().map(str::to_owned);
            config.zero_rtt = yaml_bool_alias(
                mapping,
                &[
                    "reduce-rtt",
                    "reduce_rtt",
                    "zero-rtt",
                    "zero_rtt",
                    "zero-rtt-handshake",
                    "zero_rtt_handshake",
                ],
            )?
            .unwrap_or(false);
            config.heartbeat_interval = yaml_duration_alias(
                mapping,
                &["heartbeat", "heartbeat-interval", "heartbeat_interval"],
            )?
            .filter(|secs| *secs > 0);
            config.init_stream_recv_window = yaml_u64_alias(mapping, STREAM_WINDOW_KEYS)?;
            config.init_conn_recv_window = yaml_u64_alias(mapping, CONN_WINDOW_KEYS)?;
        }
        _ => {}
    }

    if let Some(quic) = node.quic_mut() {
        if let Some(disabled) = yaml_bool_alias(mapping, QUIC_DISABLE_MTU_DISCOVERY_KEYS)? {
            quic.disable_mtu_discovery = disabled;
        }
        if let Some(mtu) = yaml_u64_alias(mapping, QUIC_MTU_KEYS)? {
            let mtu = u16::try_from(mtu).map_err(|_| "QUIC MTU is invalid")?;
            if !(1200..=65527).contains(&mtu) {
                return Err("QUIC MTU is invalid");
            }
            quic.mtu = Some(mtu);
        }
    }
    Ok(())
}

fn validate_imported_node(node: &Node) -> Result<(), &'static str> {
    fn nonempty(value: Option<&String>) -> Result<&String, &'static str> {
        value
            .filter(|value| !value.trim().is_empty())
            .ok_or("required proxy credential is missing")
    }

    match &node.outbound {
        OutboundConfig::Shadowsocks(config) => {
            nonempty(config.password.as_ref())?;
            nonempty(config.encryption.as_ref())?;
        }
        OutboundConfig::Trojan(config) => {
            nonempty(config.password.as_ref())?;
        }
        OutboundConfig::AnyTls(config) => {
            nonempty(config.password.as_ref())?;
        }
        OutboundConfig::ShadowTls(config) => {
            nonempty(config.password.as_ref())?;
        }
        OutboundConfig::Snell(config) => {
            nonempty(config.psk.as_ref())?;
        }
        OutboundConfig::WireGuard(config) => {
            nonempty(config.private_key.as_ref())?;
            nonempty(config.public_key.as_ref())?;
            if config.local_address.is_empty() {
                return Err("WireGuard requires local_address");
            }
        }
        _ => {}
    }
    Ok(())
}

pub(super) fn parse_clash_proxy(
    mapping: &Mapping,
    subscription_id: Option<uuid::Uuid>,
    tuic_default_alpn: Option<&str>,
) -> Result<Node, (Option<&'static str>, &'static str)> {
    let entry_error = |message| (None, message);
    let ProxySource {
        protocol,
        name,
        server,
        port,
        udp,
        tls_explicit,
        tls_enabled,
    } = validate_source(mapping).map_err(entry_error)?;
    let mut node = Node {
        name,
        address: format!("{server}:{port}"),
        host: server,
        port,
        outbound: OutboundConfig::from_protocol(protocol),
        subscription_id,
        ..Default::default()
    };

    apply_protocol(mapping, &mut node).map_err(entry_error)?;
    apply_stream(mapping, &mut node, udp).map_err(entry_error)?;
    apply_tls(mapping, &mut node, protocol, tls_explicit, tls_enabled).map_err(entry_error)?;
    apply_quic(mapping, &mut node, tuic_default_alpn).map_err(entry_error)?;
    finalize_imported_node(node)
}

pub(in crate::subscription) fn finalize_imported_node(
    mut node: Node,
) -> Result<Node, (Option<&'static str>, &'static str)> {
    node.normalize_stream_transport()
        .map_err(|(field, message)| (Some(field), message))?;
    if let Some(config) = node.vless_mut() {
        config.normalize();
    }
    validate_imported_node(&node).map_err(|message| (None, message))?;
    node.validate()
        .map_err(|_| (None, "invalid imported node protocol settings"))?;
    node.id = node.derive_id();
    Ok(node)
}

#[cfg(test)]
mod tests {
    use honk_config::subscription::Subscription;
    use honk_config::types::SubscriptionType;

    use super::super::parse_subscription_content;

    #[test]
    fn public_parser_compares_aliases_by_their_typed_meaning() {
        let subscription = Subscription {
            sub_type: SubscriptionType::Clash,
            ..Default::default()
        };
        let nodes = parse_subscription_content(
            &subscription,
            r#"
proxies:
  - name: conflicting-text
    type: trojan
    server: text.example
    port: 443
    password: secret
    servername: "001"
    server-name: "1"
  - name: equivalent-integers
    type: hysteria2
    server: integer.example
    port: 443
    mtu: "1200"
    quic-mtu: 1200
"#,
        )
        .unwrap();

        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].name, "equivalent-integers");
        assert_eq!(nodes[0].hysteria2().unwrap().quic.mtu, Some(1200));
    }

    #[test]
    fn parse_snell_clash_proxies() {
        use honk_config::types::NodeProtocol;

        let subscription = Subscription {
            sub_type: SubscriptionType::Clash,
            ..Default::default()
        };
        let nodes = parse_subscription_content(
            &subscription,
            r#"
proxies:
  - name: snell-v4
    type: snell
    server: 1.2.3.4
    port: 8388
    psk: secret4
    udp: true
    version: 4
    reuse: true
  - name: snell-v6
    type: snell
    server: 1.2.3.4
    port: 8389
    psk: secret6
    version: 6
    mode: unshaped
  - name: snell-v3
    type: snell
    server: 1.2.3.4
    port: 8387
    psk: secret3
    udp: false
    version: 3
"#,
        )
        .unwrap();

        assert_eq!(nodes.len(), 3);
        assert_eq!(nodes[0].name, "snell-v4");
        assert_eq!(nodes[0].protocol(), NodeProtocol::Snell);
        let snell0 = nodes[0].snell().unwrap();
        assert_eq!(snell0.psk.as_deref(), Some("secret4"));
        assert_eq!(snell0.version, Some(4));
        assert_eq!(snell0.reuse, Some(true));
        assert_eq!(snell0.network.as_deref(), Some("tcp,udp"));
        assert_eq!(nodes[0].network(), Some("tcp,udp"));

        assert_eq!(nodes[1].name, "snell-v6");
        assert_eq!(nodes[1].protocol(), NodeProtocol::Snell);
        let snell1 = nodes[1].snell().unwrap();
        assert_eq!(snell1.psk.as_deref(), Some("secret6"));
        assert_eq!(snell1.version, Some(6));
        assert_eq!(snell1.mode.as_deref(), Some("unshaped"));
        assert_eq!(snell1.network.as_deref(), None);
        assert_eq!(nodes[1].network(), None);

        assert_eq!(nodes[2].name, "snell-v3");
        assert_eq!(nodes[2].protocol(), NodeProtocol::Snell);
        let snell2 = nodes[2].snell().unwrap();
        assert_eq!(snell2.psk.as_deref(), Some("secret3"));
        assert_eq!(snell2.version, Some(3));
        assert_eq!(snell2.network.as_deref(), Some("tcp"));
        assert_eq!(nodes[2].network(), Some("tcp"));
    }

    #[test]
    fn parse_snell_rejects_unsupported_options() {
        let subscription = Subscription {
            sub_type: SubscriptionType::Clash,
            ..Default::default()
        };
        for extra in [
            "obfs-opts:\n      mode: 1",
            "obfs-opts:\n      mode: socks",
            "version: 6\n    obfs-opts:\n      mode: http",
            "version: 3\n    reuse: true",
            "version: 300",
            "up: 100",
        ] {
            let content = format!(
                "proxies:\n  - name: snell\n    type: snell\n    server: 1.2.3.4\n    port: 8388\n    psk: secret\n    {extra}\n"
            );
            assert!(
                parse_subscription_content(&subscription, &content).is_err(),
                "{extra} must be rejected"
            );
        }
        let content = "proxies:\n  - name: snell\n    type: snell\n    server: 1.2.3.4\n    port: 8388\n    psk: secret\n    obfs-opts:\n      mode: off\n";
        assert_eq!(
            parse_subscription_content(&subscription, content)
                .unwrap()
                .len(),
            1
        );
        let content = "proxies:\n  - name: snell\n    type: snell\n    server: 1.2.3.4\n    port: 8388\n    psk: secret\n    version: 4\n    obfs-opts:\n      mode: tls\n      host: bing.com\n";
        let nodes = parse_subscription_content(&subscription, content).unwrap();
        assert_eq!(nodes.len(), 1);
        let snell = nodes[0].snell().unwrap();
        assert_eq!(snell.obfs.as_deref(), Some("tls"));
        assert_eq!(snell.obfs_host.as_deref(), Some("bing.com"));
    }
}
