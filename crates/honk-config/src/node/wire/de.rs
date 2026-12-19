use std::collections::BTreeMap;

use super::de_structs::{NodeMeta, OutboundWireDe, SocksOutboundDe};
use super::format_host_port;
use super::parse::{
    parse_duration_val, parse_headers, parse_mbps, parse_padding_scheme, parse_server_ports,
    parse_stream_multiplex, parse_string_list, parse_u8_val, parse_uot, parse_vless_multiplex,
    parse_wg_reserved,
};
use super::tls::WireTls;
use crate::diagnostic::{SettingPath, SourceRef};
use crate::node::validation::semantic_error;
use crate::node::{
    AnyTlsConfig, ChainConfig, HttpConfig, Hysteria2Config, MasqueConfig, NaiveConfig, Node,
    OutboundConfig, QuicOptions, ShadowTlsConfig, ShadowsocksConfig, SnellConfig, Socks5Config,
    SocksVersion, StreamTransportOptions, TrojanConfig, TuicConfig, VlessConfig, VlessMultiplex,
    VlessUdpEncoding, VmessConfig, WireGuardConfig,
};
use crate::options::vocab::{coalesce_equal, optional_flow, packet_network};
use crate::types::NodeProtocol;

impl OutboundWireDe {
    pub(super) fn into_node(
        self,
        source: &SourceRef,
        setting: &SettingPath,
    ) -> Result<Node, crate::error::DetailedConfigError> {
        let (meta, host, port, outbound) = match self {
            Self::Shadowsocks(mut c) => {
                let meta = c.take_meta();
                let (host, port) = extract_host_port(&meta);
                let network = normalize_network(c.network, source, setting)?;
                let transport = match c.transport {
                    Some(t) => t.into_options(NodeProtocol::SS, source, setting)?,
                    None => StreamTransportOptions::default(),
                };
                let multiplex = parse_stream_multiplex(c.multiplex, source, setting)?;
                let outbound = OutboundConfig::Shadowsocks(ShadowsocksConfig {
                    password: c.password,
                    encryption: c.method,
                    plugin: c.plugin,
                    plugin_opts: c.plugin_opts,
                    network,
                    udp_over_tcp: parse_uot(c.udp_over_tcp, source, setting)?,
                    multiplex,
                    transport,
                    tls: c.tls.map(WireTls::into_options).unwrap_or_default(),
                });
                (meta, host, port, outbound)
            }
            Self::Socks(c) => parse_socks(c, None, source, setting)?,
            Self::Socks4(c) => parse_socks(c, Some(SocksVersion::V4), source, setting)?,
            Self::Socks4a(c) => parse_socks(c, Some(SocksVersion::V4a), source, setting)?,
            Self::Trojan(mut c) => {
                let meta = c.take_meta();
                let (host, port) = extract_host_port(&meta);
                let network = normalize_network(c.network, source, setting)?;
                let transport = match c.transport {
                    Some(t) => t.into_options(NodeProtocol::Trojan, source, setting)?,
                    None => StreamTransportOptions::default(),
                };
                let multiplex = parse_stream_multiplex(c.multiplex, source, setting)?;
                let mut tls = c.tls.map(WireTls::into_options).unwrap_or_default();
                tls.enabled = true;
                let shadowsocks = c.ss_opts.map(|mut ss| {
                    ss.normalize();
                    ss
                });
                let outbound = OutboundConfig::Trojan(TrojanConfig {
                    password: c.password,
                    network,
                    shadowsocks,
                    multiplex,
                    transport,
                    tls,
                });
                (meta, host, port, outbound)
            }
            Self::Vmess(mut c) => {
                let meta = c.take_meta();
                let (host, port) = extract_host_port(&meta);
                let network = normalize_network(c.network, source, setting)?;
                let transport = match c.transport {
                    Some(t) => t.into_options(NodeProtocol::VMess, source, setting)?,
                    None => StreamTransportOptions::default(),
                };
                let multiplex = parse_stream_multiplex(c.multiplex, source, setting)?;
                let encryption = crate::options::vocab::vmess_cipher(c.security.as_deref())
                    .map_err(|msg| semantic_error(source, setting.clone().field("security"), msg))?
                    .map(str::to_owned);
                let packet_encoding = match c.packet_encoding {
                    None => None,
                    Some(raw) => crate::options::vocab::vmess_packet_encoding([raw.as_str()])
                        .map_err(|msg| {
                            semantic_error(source, setting.clone().field("packet_encoding"), msg)
                        })?
                        .map(str::to_owned),
                };
                let uuid = coalesce_equal(
                    [Ok(c.uuid), Ok(c.password)],
                    "credential aliases must agree",
                )
                .map_err(|msg| semantic_error(source, setting.clone().field("uuid"), msg))?;
                let outbound = OutboundConfig::Vmess(VmessConfig {
                    uuid,
                    encryption,
                    global_padding: c.global_padding.unwrap_or(false),
                    authenticated_length: c.authenticated_length.unwrap_or(false),
                    network,
                    udp_over_tcp: parse_uot(c.udp_over_tcp, source, setting)?,
                    packet_encoding,
                    multiplex,
                    transport,
                    tls: c.tls.map(WireTls::into_options).unwrap_or_default(),
                });
                (meta, host, port, outbound)
            }
            Self::Vless(mut c) => {
                let meta = c.take_meta();
                let (host, port) = extract_host_port(&meta);
                let network = normalize_network(c.network, source, setting)?;
                let transport = match c.transport {
                    Some(t) => t.into_options(NodeProtocol::VLess, source, setting)?,
                    None => StreamTransportOptions::default(),
                };
                let flow = optional_flow(c.flow.as_deref())
                    .map_err(|msg| semantic_error(source, setting.clone().field("flow"), msg))?
                    .map(str::to_owned);
                let uot = parse_uot(c.udp_over_tcp, source, setting)?;
                let multiplex = match c.multiplex.filter(|v| !v.is_null()) {
                    Some(raw) => parse_vless_multiplex(raw, source, setting)?,
                    None => VlessMultiplex::Off,
                };
                let udp_encoding = if uot {
                    VlessUdpEncoding::UotV2
                } else {
                    match c.packet_encoding.as_deref().map(str::trim) {
                        None => VlessUdpEncoding::Auto,
                        Some("" | "none" | "native") => VlessUdpEncoding::Native,
                        Some("xudp") => VlessUdpEncoding::Xudp,
                        Some("uot-v2") => VlessUdpEncoding::UotV2,
                        Some("packetaddr") => VlessUdpEncoding::PacketAddr,
                        Some(_) => {
                            return Err(semantic_error(
                                source,
                                setting.clone().field("packet_encoding"),
                                "unsupported VLESS packet_encoding",
                            ));
                        }
                    }
                };
                let uuid = coalesce_equal(
                    [Ok(c.uuid), Ok(c.password)],
                    "credential aliases must agree",
                )
                .map_err(|msg| semantic_error(source, setting.clone().field("uuid"), msg))?;
                let outbound = OutboundConfig::Vless(VlessConfig {
                    uuid,
                    encryption: c.encryption,
                    udp_encoding,
                    multiplex,
                    flow,
                    network,
                    transport,
                    tls: c.tls.map(WireTls::into_options).unwrap_or_default(),
                });
                (meta, host, port, outbound)
            }
            Self::Hysteria2(mut c) => {
                let meta = c.take_meta();
                let (host, mut port) = extract_host_port(&meta);
                let (port_hopping, hopping_first) =
                    parse_server_ports(c.server_ports, source, setting)?;
                if port.is_none() {
                    port = hopping_first;
                }
                let (obfs, obfs_type, obfs_gecko_min_packet_size, obfs_gecko_max_packet_size) =
                    match c.obfs {
                        None => (None, None, None, None),
                        Some(obfs) => match obfs.kind.as_deref().map(str::trim) {
                            None | Some("") => (None, None, None, None),
                            Some(kind)
                                if kind.eq_ignore_ascii_case("salamander")
                                    || kind.eq_ignore_ascii_case("gecko") =>
                            {
                                let is_gecko = kind.eq_ignore_ascii_case("gecko");
                                if !is_gecko
                                    && (obfs.min_packet_size.is_some()
                                        || obfs.max_packet_size.is_some())
                                {
                                    return Err(semantic_error(
                                        source,
                                        setting.clone().field("obfs"),
                                        "Hysteria2 salamander does not accept packet size bounds",
                                    ));
                                }
                                let pw = obfs
                                    .password
                                    .filter(|p| !p.trim().is_empty())
                                    .ok_or_else(|| {
                                        semantic_error(
                                            source,
                                            setting.clone().field("obfs").field("password"),
                                            "Hysteria2 obfs password is missing",
                                        )
                                    })?;
                                (
                                    Some(pw),
                                    is_gecko.then(|| "gecko".to_owned()),
                                    obfs.min_packet_size,
                                    obfs.max_packet_size,
                                )
                            }
                            Some(_) => {
                                return Err(semantic_error(
                                    source,
                                    setting.clone().field("obfs").field("type"),
                                    "unsupported Hysteria2 obfuscation algorithm",
                                ));
                            }
                        },
                    };
                let bbr_profile =
                    crate::options::vocab::hysteria2_bbr_profile(c.bbr_profile.as_deref())
                        .map_err(|msg| {
                            semantic_error(source, setting.clone().field("bbr_profile"), msg)
                        })?
                        .map(str::to_owned);
                let mut tls = c.tls.map(WireTls::into_options).unwrap_or_default();
                tls.alpn.clear();
                let outbound = OutboundConfig::Hysteria2(Hysteria2Config {
                    auth: c.password,
                    obfs,
                    obfs_type,
                    obfs_gecko_min_packet_size,
                    obfs_gecko_max_packet_size,
                    up_mbps: parse_mbps(c.up_mbps, source, setting, "up_mbps")?,
                    down_mbps: parse_mbps(c.down_mbps, source, setting, "down_mbps")?,
                    bbr_profile,
                    port_hopping,
                    hop_interval: parse_duration_val(
                        c.hop_interval,
                        source,
                        setting,
                        "hop_interval",
                    )?,
                    hop_interval_max: parse_duration_val(
                        c.hop_interval_max,
                        source,
                        setting,
                        "hop_interval_max",
                    )?,
                    init_stream_recv_window: c.initial_stream_receive_window,
                    init_conn_recv_window: c.initial_connection_receive_window,
                    quic: QuicOptions {
                        tls,
                        mtu: c.initial_packet_size,
                        disable_mtu_discovery: c.disable_mtu_discovery.unwrap_or(false),
                    },
                });
                (meta, host, port, outbound)
            }
            Self::Tuic(mut c) => {
                let meta = c.take_meta();
                let (host, port) = extract_host_port(&meta);
                let mut tls = c.tls.map(WireTls::into_options).unwrap_or_default();
                let alpn = if tls.alpn.is_empty() {
                    None
                } else {
                    Some(std::mem::take(&mut tls.alpn).join(","))
                };
                let udp_over_stream = c.udp_over_stream.unwrap_or(false);
                let udp_relay_mode = c
                    .udp_relay_mode
                    .filter(|m| !m.trim().is_empty() && m != "native");
                if udp_over_stream && udp_relay_mode.is_some() {
                    return Err(semantic_error(
                        source,
                        setting.clone().field("udp_over_stream"),
                        "tuic: udp_over_stream cannot combine with udp_relay_mode",
                    ));
                }
                let outbound = OutboundConfig::Tuic(TuicConfig {
                    uuid: c.uuid,
                    password: c.password,
                    congestion: c.congestion_control,
                    alpn,
                    udp_relay_mode,
                    udp_over_stream,
                    zero_rtt: c.zero_rtt_handshake.unwrap_or(false),
                    heartbeat_interval: parse_duration_val(
                        c.heartbeat,
                        source,
                        setting,
                        "heartbeat",
                    )?
                    .filter(|&v| v > 0),
                    init_stream_recv_window: c.initial_stream_receive_window,
                    init_conn_recv_window: c.initial_connection_receive_window,
                    quic: QuicOptions {
                        tls,
                        mtu: c.initial_packet_size,
                        disable_mtu_discovery: c.disable_mtu_discovery.unwrap_or(false),
                    },
                });
                (meta, host, port, outbound)
            }
            Self::AnyTls(mut c) => {
                let meta = c.take_meta();
                let (host, port) = extract_host_port(&meta);
                let network = normalize_network(c.network, source, setting)?;
                let mut tls = c.tls.map(WireTls::into_options).unwrap_or_default();
                tls.enabled = true;
                let padding_scheme = parse_padding_scheme(c.padding_scheme, source, setting)?;
                let outbound = OutboundConfig::AnyTls(AnyTlsConfig {
                    password: c.password,
                    network,
                    min_idle_session: c.min_idle_session,
                    idle_session_check_interval: parse_duration_val(
                        c.idle_session_check_interval,
                        source,
                        setting,
                        "idle_session_check_interval",
                    )?,
                    idle_session_timeout: parse_duration_val(
                        c.idle_session_timeout,
                        source,
                        setting,
                        "idle_session_timeout",
                    )?,
                    padding_scheme,
                    disable_reuse: c.disable_reuse.unwrap_or(false),
                    tls,
                });
                (meta, host, port, outbound)
            }
            Self::Snell(mut c) => {
                let meta = c.take_meta();
                let (host, port) = extract_host_port(&meta);
                let network = normalize_network(c.network, source, setting)?;
                let psk =
                    coalesce_equal([Ok(c.psk), Ok(c.password)], "credential aliases must agree")
                        .map_err(|msg| semantic_error(source, setting.clone().field("psk"), msg))?;
                let cipher = c
                    .cipher
                    .as_deref()
                    .map(|v| crate::options::vocab::snell_cipher([v]))
                    .transpose()
                    .map_err(|msg| semantic_error(source, setting.clone().field("cipher"), msg))?
                    .flatten()
                    .map(str::to_owned);
                let version = parse_u8_val(c.version, source, setting, "version")?;
                let (obfs, obfs_host, obfs_uri) = match c.obfs_opts {
                    Some(opts) => {
                        let mode = opts
                            .mode
                            .as_deref()
                            .map(|m| m.trim().to_ascii_lowercase())
                            .filter(|m| !matches!(m.as_str(), "" | "off" | "none"));
                        (
                            mode,
                            opts.host.filter(|h| !h.trim().is_empty()),
                            opts.uri.filter(|u| !u.trim().is_empty()),
                        )
                    }
                    None => (None, None, None),
                };
                let outbound = OutboundConfig::Snell(SnellConfig {
                    psk,
                    version,
                    cipher,
                    userkey: c.userkey,
                    mode: c.mode,
                    network,
                    reuse: c.reuse,
                    obfs,
                    obfs_host,
                    obfs_uri,
                    quic_proxy: c.quic_proxy.unwrap_or(false),
                });
                (meta, host, port, outbound)
            }
            Self::Http(mut c) => {
                let meta = c.take_meta();
                let (host, port) = extract_host_port(&meta);
                let mut headers = BTreeMap::new();
                parse_headers(c.headers, &mut headers, source, setting, "headers")?;
                let version = match c.version {
                    Some(serde_json::Value::Number(n)) => match n.as_u64() {
                        Some(0) => None,
                        Some(1) => Some("http/1.1".to_owned()),
                        Some(2) => Some("h2".to_owned()),
                        Some(3) => Some("h3".to_owned()),
                        _ => {
                            return Err(semantic_error(
                                source,
                                setting.clone().field("version"),
                                "unsupported HTTP proxy version",
                            ));
                        }
                    },
                    Some(serde_json::Value::String(s)) => Some(s),
                    Some(_) => {
                        return Err(semantic_error(
                            source,
                            setting.clone().field("version"),
                            "HTTP version must be an integer or string",
                        ));
                    }
                    None => c.http_version,
                };
                let mut config = HttpConfig {
                    username: c.username,
                    password: c.password,
                    tls: c.tls.map(WireTls::into_options).unwrap_or_default(),
                    headers,
                    http_version: version,
                    disable_version_fallback: c.disable_version_fallback.unwrap_or(false),
                    h3_congestion_control: c.h3_congestion_control,
                    resolve_hostname: c.resolve_hostname.unwrap_or(false),
                };
                config.normalize().map_err(|(field, message)| {
                    semantic_error(source, setting.clone().field(field), message)
                })?;
                (meta, host, port, OutboundConfig::Http(config))
            }
            Self::Naive(mut c) => {
                let meta = c.take_meta();
                let (host, port) = extract_host_port(&meta);
                let mut headers = BTreeMap::new();
                parse_headers(
                    c.extra_headers.or(c.headers),
                    &mut headers,
                    source,
                    setting,
                    "extra_headers",
                )?;
                let mut tls = c.tls.map(WireTls::into_options).unwrap_or_default();
                tls.enabled = true;
                let mut config = NaiveConfig {
                    username: c.username,
                    password: c.password,
                    tls,
                    headers,
                    insecure_concurrency: c.insecure_concurrency,
                    padding: c.padding,
                    udp_over_tcp: parse_uot(c.udp_over_tcp, source, setting)?,
                    quic: c.quic.unwrap_or(false),
                    quic_congestion_control: c.quic_congestion_control,
                };
                config.normalize().map_err(|(field, message)| {
                    semantic_error(source, setting.clone().field(field), message)
                })?;
                (meta, host, port, OutboundConfig::Naive(config))
            }
            Self::ShadowTls(mut c) => {
                let meta = c.take_meta();
                let (host, port) = extract_host_port(&meta);
                let mut tls = c.tls.map(WireTls::into_options).unwrap_or_default();
                tls.enabled = true;
                let version = parse_u8_val(c.version, source, setting, "version")?;
                let outbound = OutboundConfig::ShadowTls(ShadowTlsConfig {
                    version,
                    password: c.password,
                    tls,
                    strict_mode: c.strict_mode.unwrap_or(false),
                });
                (meta, host, port, outbound)
            }
            Self::WireGuard(mut c) => {
                let meta = c.take_meta();
                let (mut host, mut port) = extract_host_port(&meta);
                let network = normalize_network(c.network, source, setting)?;
                let local_address =
                    parse_string_list(c.local_address, source, setting, "local_address")?;
                let mut public_key = c.public_key.or(c.peer_public_key);
                let mut preshared_key = c.pre_shared_key;
                let mut reserved = c
                    .reserved
                    .map(|v| parse_wg_reserved(v, source, setting))
                    .transpose()?;
                let mut persistent_keepalive = c.persistent_keepalive_interval;
                if let Some(peers) = c.peers {
                    if peers.len() > 1 {
                        return Err(semantic_error(
                            source,
                            setting.clone().field("peers"),
                            "multiple WireGuard peers are unsupported",
                        ));
                    }
                    if let Some(peer) = peers.into_iter().next() {
                        if host.is_none() {
                            host = peer
                                .address
                                .or(peer.server)
                                .map(|s| s.trim().to_owned())
                                .filter(|s| !s.is_empty());
                        }
                        if port.is_none() {
                            port = peer.port.or(peer.server_port).filter(|&p| p > 0);
                        }
                        if public_key.is_none() {
                            public_key = peer.public_key;
                        }
                        if preshared_key.is_none() {
                            preshared_key = peer.pre_shared_key;
                        }
                        if reserved.is_none()
                            && let Some(r) = peer.reserved
                        {
                            reserved = Some(parse_wg_reserved(r, source, setting)?);
                        }
                        if persistent_keepalive.is_none() {
                            persistent_keepalive = peer.persistent_keepalive_interval;
                        }
                    }
                }
                let outbound = OutboundConfig::WireGuard(WireGuardConfig {
                    private_key: c.private_key,
                    public_key,
                    preshared_key,
                    local_address,
                    mtu: c.mtu,
                    reserved,
                    persistent_keepalive,
                    network,
                });
                (meta, host, port, outbound)
            }
            Self::Masque(mut c) => {
                let meta = c.take_meta();
                let (mut host, mut port) = extract_host_port(&meta);
                let network = normalize_network(c.network, source, setting)?;
                let explicit_tls = c.tls.is_some();
                let mut tls = c.tls.map(WireTls::into_options).unwrap_or_default();
                let mut path = c.path;
                if let Some(uri) = c.uri.filter(|u| !u.trim().is_empty()) {
                    let parsed = url::Url::parse(uri.trim()).map_err(|_| {
                        semantic_error(
                            source,
                            setting.clone().field("uri"),
                            "MASQUE uri is invalid",
                        )
                    })?;
                    if host.is_none() {
                        host = parsed
                            .host_str()
                            .map(str::to_owned)
                            .filter(|s| !s.is_empty());
                    }
                    if port.is_none() {
                        port = parsed.port_or_known_default();
                    }
                    if path.is_none() {
                        let uri_path = match parsed.query() {
                            Some(q) => format!("{}?{q}", parsed.path()),
                            None => parsed.path().to_owned(),
                        };
                        if !uri_path.is_empty() {
                            path = Some(uri_path);
                        }
                    }
                    if !explicit_tls {
                        tls.enabled = parsed.scheme() != "http";
                    }
                } else if !explicit_tls {
                    tls.enabled = true;
                }
                let local_address =
                    parse_string_list(c.local_address, source, setting, "local_address")?;
                let mut headers = BTreeMap::new();
                parse_headers(c.headers, &mut headers, source, setting, "headers")?;
                let version = parse_u8_val(c.version, source, setting, "version")?;
                let mut config = MasqueConfig {
                    username: c.username,
                    password: c.password,
                    local_address,
                    path,
                    headers,
                    version,
                    disable_version_fallback: c.disable_version_fallback.unwrap_or(false),
                    http2_connect_mode: c.http2_connect_mode,
                    capsule_include_context_id: c.capsule_include_context_id,
                    address_mode: c.address_mode,
                    advertise_routes: c.advertise_routes.unwrap_or_default(),
                    mtu: c.mtu,
                    congestion: c.congestion_control,
                    warp: c.warp.unwrap_or(false),
                    private_key: c.private_key,
                    peer_public_key: c.peer_public_key.or(c.public_key),
                    network,
                    tls,
                };
                config.normalize().map_err(|(field, message)| {
                    semantic_error(source, setting.clone().field(field), message)
                })?;
                (meta, host, port, OutboundConfig::Masque(config))
            }
            Self::Chain(mut c) => {
                let meta = c.take_meta();
                let (host, port) = extract_host_port(&meta);
                (
                    meta,
                    host,
                    port,
                    OutboundConfig::Chain(ChainConfig::new(c.hops)),
                )
            }
        };

        let is_chain = matches!(outbound, OutboundConfig::Chain(_));
        let host_str = host.unwrap_or_default();
        let port_num = port.unwrap_or(0);
        let address = if is_chain || host_str.is_empty() || port_num == 0 {
            host_str.clone()
        } else {
            format_host_port(&host_str, port_num)
        };

        let inet4_bind_address = meta
            .inet4_bind_address
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|raw| {
                raw.parse::<std::net::Ipv4Addr>().map_err(|_| {
                    semantic_error(
                        source,
                        setting.clone().field("inet4_bind_address"),
                        "inet4_bind_address must be a valid IPv4 address",
                    )
                })
            })
            .transpose()?;
        let inet6_bind_address = meta
            .inet6_bind_address
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|raw| {
                raw.parse::<std::net::Ipv6Addr>().map_err(|_| {
                    semantic_error(
                        source,
                        setting.clone().field("inet6_bind_address"),
                        "inet6_bind_address must be a valid IPv6 address",
                    )
                })
            })
            .transpose()?;
        let dialer = crate::node::DialerOptions {
            detour: meta.detour.filter(|s| !s.trim().is_empty()),
            bind_interface: meta
                .bind_interface
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            inet4_bind_address,
            inet6_bind_address,
            routing_mark: meta.routing_mark,
            connect_timeout: meta.connect_timeout.filter(|s| !s.trim().is_empty()),
            tcp_fast_open: meta.tcp_fast_open,
            tcp_multi_path: meta.tcp_multi_path,
            udp_fragment: meta.udp_fragment,
            resolved_detour: None,
        };

        let mut node = Node {
            id: meta.id,
            name: meta.tag,
            address,
            host: host_str,
            port: port_num,
            outbound,
            dialer,
            mark: meta.mark,
            tags: meta.tags,
            subscription_id: meta.subscription_id,
            group_id: meta.group_id,
            created_at: meta.created_at,
            updated_at: meta.updated_at,
        };
        node.normalize_stream_transport()
            .map_err(|(field, message)| {
                semantic_error(source, setting.clone().field(field), message)
            })?;
        node.validate_detailed_at(source, setting)?;
        if let Some(config) = node.vless_mut() {
            config.normalize();
        }
        Ok(node)
    }
}

fn extract_host_port(meta: &NodeMeta) -> (Option<String>, Option<u16>) {
    let host = meta
        .server
        .as_deref()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let port = meta.server_port.filter(|&p| p > 0);
    (host, port)
}

fn normalize_network(
    network: Option<String>,
    source: &SourceRef,
    setting: &SettingPath,
) -> Result<Option<String>, crate::error::DetailedConfigError> {
    let Some(value) = network else {
        return Ok(None);
    };
    if packet_network(&value)
        .map_err(|_| {
            semantic_error(
                source,
                setting.clone().field("network"),
                "packet network must contain only tcp or udp tokens",
            )
        })?
        .is_none()
    {
        return Ok(None);
    }
    Ok(Some(value))
}

fn parse_socks(
    mut c: SocksOutboundDe,
    socks_hint: Option<SocksVersion>,
    source: &SourceRef,
    setting: &SettingPath,
) -> Result<
    (NodeMeta, Option<String>, Option<u16>, OutboundConfig),
    crate::error::DetailedConfigError,
> {
    let meta = c.take_meta();
    let (host, port) = extract_host_port(&meta);
    let version = if let Some(v) = c.version {
        let text = match &v {
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Number(n) => n.to_string(),
            _ => {
                return Err(semantic_error(
                    source,
                    setting.clone().field("version"),
                    "SOCKS version must be 4, 4a, or 5",
                ));
            }
        };
        SocksVersion::parse(&text).ok_or_else(|| {
            semantic_error(
                source,
                setting.clone().field("version"),
                "SOCKS version must be 4, 4a, or 5",
            )
        })?
    } else {
        socks_hint.unwrap_or(SocksVersion::V5)
    };
    let outbound = OutboundConfig::Socks5(Socks5Config {
        version,
        username: c.username,
        password: c.password,
        udp_over_tcp: parse_uot(c.udp_over_tcp, source, setting)?,
    });
    Ok((meta, host, port, outbound))
}
