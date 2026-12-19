use std::collections::BTreeMap;

use serde::Serialize;

use super::de_structs::{WireHy2Obfs, WireSnellObfs};
use super::tls::WireTls;
use super::transport::TransportWireSer;
use super::{is_false, is_zero_u16, slice_is_empty};
use crate::node::{
    MultiplexOptions, Node, OutboundConfig, SocksVersion, TrojanShadowsocksConfig, VlessMultiplex,
    VlessUdpEncoding,
};

macro_rules! outbound_ser_struct {
    (
        struct $name:ident<'a> {
            $(
                $(#[$fmeta:meta])*
                $field:ident : $ty:ty
            ),* $(,)?
        }
    ) => {
        #[derive(Serialize)]
        pub(super) struct $name<'a> {
            #[serde(skip_serializing_if = "uuid::Uuid::is_nil")]
            id: uuid::Uuid,
            tag: &'a str,
            #[serde(skip_serializing_if = "str::is_empty")]
            server: &'a str,
            #[serde(skip_serializing_if = "is_zero_u16")]
            server_port: u16,
            $(
                $(#[$fmeta])*
                $field: $ty,
            )*
            #[serde(skip_serializing_if = "Option::is_none")]
            mark: Option<u32>,
            #[serde(skip_serializing_if = "Option::is_none")]
            detour: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            bind_interface: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            inet4_bind_address: Option<std::net::Ipv4Addr>,
            #[serde(skip_serializing_if = "Option::is_none")]
            inet6_bind_address: Option<std::net::Ipv6Addr>,
            #[serde(skip_serializing_if = "Option::is_none")]
            routing_mark: Option<u32>,
            #[serde(skip_serializing_if = "Option::is_none")]
            connect_timeout: Option<&'a str>,
            #[serde(skip_serializing_if = "is_false")]
            tcp_fast_open: bool,
            #[serde(skip_serializing_if = "is_false")]
            tcp_multi_path: bool,
            #[serde(skip_serializing_if = "Option::is_none")]
            udp_fragment: Option<bool>,
            #[serde(skip_serializing_if = "slice_is_empty")]
            tags: &'a [String],
            #[serde(skip_serializing_if = "Option::is_none")]
            subscription_id: Option<uuid::Uuid>,
            #[serde(skip_serializing_if = "Option::is_none")]
            group_id: Option<uuid::Uuid>,
            created_at: chrono::DateTime<chrono::Utc>,
            updated_at: chrono::DateTime<chrono::Utc>,
        }
    };
}

macro_rules! ser_outbound {
    ($ty:ident, $node:expr $(, $field:ident : $val:expr )* $(,)?) => {
        $ty {
            id: $node.id,
            tag: &$node.name,
            server: &$node.host,
            server_port: $node.port,
            $( $field: $val, )*
            mark: $node.mark,
            detour: $node.dialer.detour.as_deref(),
            bind_interface: $node.dialer.bind_interface.as_deref(),
            inet4_bind_address: $node.dialer.inet4_bind_address,
            inet6_bind_address: $node.dialer.inet6_bind_address,
            routing_mark: $node.dialer.routing_mark,
            connect_timeout: $node.dialer.connect_timeout.as_deref(),
            tcp_fast_open: $node.dialer.tcp_fast_open,
            tcp_multi_path: $node.dialer.tcp_multi_path,
            udp_fragment: $node.dialer.udp_fragment,
            tags: &$node.tags,
            subscription_id: $node.subscription_id,
            group_id: $node.group_id,
            created_at: $node.created_at,
            updated_at: $node.updated_at,
        }
    };
}

outbound_ser_struct! {
    struct ShadowsocksOutboundSer<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        method: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        plugin: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        plugin_opts: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        network: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        udp_over_tcp: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        multiplex: Option<&'a MultiplexOptions>,
        #[serde(skip_serializing_if = "Option::is_none")]
        transport: Option<TransportWireSer<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls: Option<WireTls>,
    }
}

outbound_ser_struct! {
    struct SocksOutboundSer<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        version: Option<&'static str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        username: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        udp_over_tcp: Option<bool>,
    }
}

outbound_ser_struct! {
    struct TrojanOutboundSer<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        network: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        ss_opts: Option<&'a TrojanShadowsocksConfig>,
        #[serde(skip_serializing_if = "Option::is_none")]
        multiplex: Option<&'a MultiplexOptions>,
        #[serde(skip_serializing_if = "Option::is_none")]
        transport: Option<TransportWireSer<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls: Option<WireTls>,
    }
}

outbound_ser_struct! {
    struct VmessOutboundSer<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        uuid: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        security: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        global_padding: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        authenticated_length: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        network: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        udp_over_tcp: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        packet_encoding: Option<&'static str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        multiplex: Option<&'a MultiplexOptions>,
        #[serde(skip_serializing_if = "Option::is_none")]
        transport: Option<TransportWireSer<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls: Option<WireTls>,
    }
}

outbound_ser_struct! {
    struct VlessOutboundSer<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        uuid: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        encryption: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        flow: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        network: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        udp_over_tcp: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        packet_encoding: Option<&'static str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        multiplex: Option<&'a VlessMultiplex>,
        #[serde(skip_serializing_if = "Option::is_none")]
        transport: Option<TransportWireSer<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls: Option<WireTls>,
    }
}

outbound_ser_struct! {
    struct Hysteria2OutboundSer<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        obfs: Option<WireHy2Obfs>,
        #[serde(skip_serializing_if = "Option::is_none")]
        up_mbps: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        down_mbps: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        bbr_profile: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        server_ports: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        hop_interval: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        hop_interval_max: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        initial_stream_receive_window: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        initial_connection_receive_window: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        initial_packet_size: Option<u16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        disable_mtu_discovery: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls: Option<WireTls>,
    }
}

outbound_ser_struct! {
    struct TuicOutboundSer<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        uuid: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        congestion_control: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        udp_relay_mode: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        udp_over_stream: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        zero_rtt_handshake: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        heartbeat: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        initial_stream_receive_window: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        initial_connection_receive_window: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        initial_packet_size: Option<u16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        disable_mtu_discovery: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls: Option<WireTls>,
    }
}

outbound_ser_struct! {
    struct AnyTlsOutboundSer<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        network: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        min_idle_session: Option<usize>,
        #[serde(skip_serializing_if = "Option::is_none")]
        idle_session_check_interval: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        idle_session_timeout: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        padding_scheme: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        disable_reuse: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls: Option<WireTls>,
    }
}

outbound_ser_struct! {
    struct SnellOutboundSer<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        psk: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        version: Option<u8>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cipher: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        userkey: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        mode: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        network: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        reuse: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        obfs_opts: Option<WireSnellObfs>,
        #[serde(skip_serializing_if = "Option::is_none")]
        quic_proxy: Option<bool>,
    }
}

outbound_ser_struct! {
    struct HttpOutboundSer<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        username: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        headers: Option<&'a BTreeMap<String, String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        http_version: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        disable_version_fallback: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        h3_congestion_control: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        resolve_hostname: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls: Option<WireTls>,
    }
}

outbound_ser_struct! {
    struct NaiveOutboundSer<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        username: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        extra_headers: Option<&'a BTreeMap<String, String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        insecure_concurrency: Option<u8>,
        #[serde(skip_serializing_if = "Option::is_none")]
        padding: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        udp_over_tcp: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        quic: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        quic_congestion_control: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls: Option<WireTls>,
    }
}

outbound_ser_struct! {
    struct ShadowTlsOutboundSer<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        version: Option<u8>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        strict_mode: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls: Option<WireTls>,
    }
}

outbound_ser_struct! {
    struct WireGuardOutboundSer<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        private_key: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        public_key: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pre_shared_key: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        local_address: Option<&'a [String]>,
        #[serde(skip_serializing_if = "Option::is_none")]
        mtu: Option<u16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        reserved: Option<[u8; 3]>,
        #[serde(skip_serializing_if = "Option::is_none")]
        persistent_keepalive_interval: Option<u16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        network: Option<&'a str>,
    }
}

outbound_ser_struct! {
    struct MasqueOutboundSer<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        username: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        local_address: Option<&'a [String]>,
        #[serde(skip_serializing_if = "Option::is_none")]
        path: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        headers: Option<&'a BTreeMap<String, String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        version: Option<u8>,
        #[serde(skip_serializing_if = "Option::is_none")]
        disable_version_fallback: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        http2_connect_mode: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        capsule_include_context_id: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        address_mode: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        advertise_routes: Option<&'a [String]>,
        #[serde(skip_serializing_if = "Option::is_none")]
        mtu: Option<u16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        congestion_control: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        warp: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        private_key: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        peer_public_key: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        network: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tls: Option<WireTls>,
    }
}

outbound_ser_struct! {
    struct ChainOutboundSer<'a> {
        hops: &'a [String],
    }
}

outbound_ser_struct! {
    struct BuiltinOutboundSer<'a> {}
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub(super) enum OutboundWireSer<'a> {
    Shadowsocks(ShadowsocksOutboundSer<'a>),
    Socks(SocksOutboundSer<'a>),
    Trojan(TrojanOutboundSer<'a>),
    Vmess(VmessOutboundSer<'a>),
    Vless(VlessOutboundSer<'a>),
    Hysteria2(Hysteria2OutboundSer<'a>),
    Tuic(TuicOutboundSer<'a>),
    AnyTls(AnyTlsOutboundSer<'a>),
    Snell(SnellOutboundSer<'a>),
    Http(HttpOutboundSer<'a>),
    Naive(NaiveOutboundSer<'a>),
    ShadowTls(ShadowTlsOutboundSer<'a>),
    WireGuard(WireGuardOutboundSer<'a>),
    Masque(MasqueOutboundSer<'a>),
    Chain(ChainOutboundSer<'a>),
    Direct(BuiltinOutboundSer<'a>),
    Block(BuiltinOutboundSer<'a>),
    Tailscale(BuiltinOutboundSer<'a>),
}

impl<'a> OutboundWireSer<'a> {
    pub(super) fn from_node(node: &'a Node) -> Self {
        match &node.outbound {
            OutboundConfig::Shadowsocks(c) => Self::Shadowsocks(ser_outbound!(
                ShadowsocksOutboundSer,
                node,
                method: c.encryption.as_deref(),
                password: c.password.as_deref(),
                plugin: c.plugin.as_deref(),
                plugin_opts: c.plugin_opts.as_deref(),
                network: c.network.as_deref(),
                udp_over_tcp: c.udp_over_tcp.then_some(true),
                multiplex: c.multiplex.enabled.then_some(&c.multiplex),
                transport: TransportWireSer::from_options(&c.transport),
                tls: WireTls::from_options(&c.tls, None),
            )),
            OutboundConfig::Socks5(c) => Self::Socks(ser_outbound!(
                SocksOutboundSer,
                node,
                version: (c.version != SocksVersion::V5).then_some(c.version.as_str()),
                username: c.username.as_deref(),
                password: c.password.as_deref(),
                udp_over_tcp: c.udp_over_tcp.then_some(true),
            )),
            OutboundConfig::Trojan(c) => Self::Trojan(ser_outbound!(
                TrojanOutboundSer,
                node,
                password: c.password.as_deref(),
                network: c.network.as_deref(),
                ss_opts: c.shadowsocks.as_ref(),
                multiplex: c.multiplex.enabled.then_some(&c.multiplex),
                transport: TransportWireSer::from_options(&c.transport),
                tls: WireTls::from_options(&c.tls, None),
            )),
            OutboundConfig::Vmess(c) => Self::Vmess(ser_outbound!(
                VmessOutboundSer,
                node,
                uuid: c.uuid.as_deref(),
                security: c.encryption.as_deref(),
                global_padding: c.global_padding.then_some(true),
                authenticated_length: c.authenticated_length.then_some(true),
                network: c.network.as_deref(),
                udp_over_tcp: c.udp_over_tcp.then_some(true),
                packet_encoding: c.packet_encoding.as_deref().map(|e| match e {
                    "xudp" => "xudp",
                    "packetaddr" => "packetaddr",
                    _ => "native",
                }),
                multiplex: c.multiplex.enabled.then_some(&c.multiplex),
                transport: TransportWireSer::from_options(&c.transport),
                tls: WireTls::from_options(&c.tls, None),
            )),
            OutboundConfig::Vless(c) => {
                let (packet_encoding, udp_over_tcp) = match c.udp_encoding {
                    VlessUdpEncoding::Auto => (None, None),
                    VlessUdpEncoding::Native => (Some(""), None),
                    VlessUdpEncoding::Xudp => (Some("xudp"), None),
                    VlessUdpEncoding::UotV2 => (None, Some(true)),
                    VlessUdpEncoding::PacketAddr => (Some("packetaddr"), None),
                };
                Self::Vless(ser_outbound!(
                    VlessOutboundSer,
                    node,
                    uuid: c.uuid.as_deref(),
                    encryption: c.encryption.as_deref(),
                    flow: c.flow.as_deref(),
                    network: c.network.as_deref(),
                    udp_over_tcp: udp_over_tcp,
                    packet_encoding: packet_encoding,
                    multiplex: (c.multiplex != VlessMultiplex::Off).then_some(&c.multiplex),
                    transport: TransportWireSer::from_options(&c.transport),
                    tls: WireTls::from_options(&c.tls, None),
                ))
            }
            OutboundConfig::Hysteria2(c) => Self::Hysteria2(ser_outbound!(
                Hysteria2OutboundSer,
                node,
                password: c.auth.as_deref(),
                obfs: c.obfs.as_ref().map(|pw| WireHy2Obfs {
                    kind: Some(c.obfs_kind().unwrap_or("salamander").to_owned()),
                    password: Some(pw.clone()),
                    min_packet_size: c.obfs_gecko_min_packet_size,
                    max_packet_size: c.obfs_gecko_max_packet_size,
                }),
                up_mbps: c.up_mbps,
                down_mbps: c.down_mbps,
                bbr_profile: c.bbr_profile.as_deref(),
                server_ports: c.port_hopping.as_ref().map(|ports| {
                    ports
                        .split(',')
                        .map(|s| s.trim().replace('-', ":"))
                        .collect()
                }),
                hop_interval: c.hop_interval,
                hop_interval_max: c.hop_interval_max,
                initial_stream_receive_window: c.init_stream_recv_window,
                initial_connection_receive_window: c.init_conn_recv_window,
                initial_packet_size: c.quic.mtu,
                disable_mtu_discovery: c.quic.disable_mtu_discovery.then_some(true),
                tls: WireTls::from_options(&c.quic.tls, None),
            )),
            OutboundConfig::Tuic(c) => Self::Tuic(ser_outbound!(
                TuicOutboundSer,
                node,
                uuid: c.uuid.as_deref(),
                password: c.password.as_deref(),
                congestion_control: c.congestion.as_deref(),
                udp_relay_mode: c.udp_relay_mode.as_deref(),
                udp_over_stream: c.udp_over_stream.then_some(true),
                zero_rtt_handshake: c.zero_rtt.then_some(true),
                heartbeat: c.heartbeat_interval,
                initial_stream_receive_window: c.init_stream_recv_window,
                initial_connection_receive_window: c.init_conn_recv_window,
                initial_packet_size: c.quic.mtu,
                disable_mtu_discovery: c.quic.disable_mtu_discovery.then_some(true),
                tls: WireTls::from_options(&c.quic.tls, c.alpn.as_deref()),
            )),
            OutboundConfig::AnyTls(c) => Self::AnyTls(ser_outbound!(
                AnyTlsOutboundSer,
                node,
                password: c.password.as_deref(),
                network: c.network.as_deref(),
                min_idle_session: c.min_idle_session,
                idle_session_check_interval: c.idle_session_check_interval,
                idle_session_timeout: c.idle_session_timeout,
                padding_scheme: c.padding_scheme.as_deref(),
                disable_reuse: c.disable_reuse.then_some(true),
                tls: WireTls::from_options(&c.tls, None),
            )),
            OutboundConfig::Snell(c) => Self::Snell(ser_outbound!(
                SnellOutboundSer,
                node,
                psk: c.psk.as_deref(),
                version: c.version,
                cipher: c.cipher.as_deref(),
                userkey: c.userkey.as_deref(),
                mode: c.mode.as_deref(),
                network: c.network.as_deref(),
                reuse: c.reuse,
                obfs_opts: (c.obfs.is_some() || c.obfs_host.is_some() || c.obfs_uri.is_some())
                    .then(|| WireSnellObfs {
                        mode: c.obfs.clone(),
                        host: c.obfs_host.clone(),
                        uri: c.obfs_uri.clone(),
                    }),
                quic_proxy: c.quic_proxy.then_some(true),
            )),
            OutboundConfig::Http(c) => Self::Http(ser_outbound!(
                HttpOutboundSer,
                node,
                username: c.username.as_deref(),
                password: c.password.as_deref(),
                headers: (!c.headers.is_empty()).then_some(&c.headers),
                http_version: c.http_version.as_deref(),
                disable_version_fallback: c.disable_version_fallback.then_some(true),
                h3_congestion_control: c.h3_congestion_control.as_deref(),
                resolve_hostname: c.resolve_hostname.then_some(true),
                tls: WireTls::from_options(&c.tls, None),
            )),
            OutboundConfig::Naive(c) => Self::Naive(ser_outbound!(
                NaiveOutboundSer,
                node,
                username: c.username.as_deref(),
                password: c.password.as_deref(),
                extra_headers: (!c.headers.is_empty()).then_some(&c.headers),
                insecure_concurrency: c.insecure_concurrency,
                padding: c.padding,
                udp_over_tcp: c.udp_over_tcp.then_some(true),
                quic: c.quic.then_some(true),
                quic_congestion_control: c.quic_congestion_control.as_deref(),
                tls: WireTls::from_options(&c.tls, None),
            )),
            OutboundConfig::ShadowTls(c) => Self::ShadowTls(ser_outbound!(
                ShadowTlsOutboundSer,
                node,
                version: c.version,
                password: c.password.as_deref(),
                strict_mode: c.strict_mode.then_some(true),
                tls: WireTls::from_options(&c.tls, None),
            )),
            OutboundConfig::WireGuard(c) => Self::WireGuard(ser_outbound!(
                WireGuardOutboundSer,
                node,
                private_key: c.private_key.as_deref(),
                public_key: c.public_key.as_deref(),
                pre_shared_key: c.preshared_key.as_deref(),
                local_address: (!c.local_address.is_empty()).then_some(&c.local_address),
                mtu: c.mtu,
                reserved: c.reserved,
                persistent_keepalive_interval: c.persistent_keepalive,
                network: c.network.as_deref(),
            )),
            OutboundConfig::Masque(c) => Self::Masque(ser_outbound!(
                MasqueOutboundSer,
                node,
                username: c.username.as_deref(),
                password: c.password.as_deref(),
                local_address: (!c.local_address.is_empty()).then_some(&c.local_address),
                path: c.path.as_deref(),
                headers: (!c.headers.is_empty()).then_some(&c.headers),
                version: c.version,
                disable_version_fallback: c.disable_version_fallback.then_some(true),
                http2_connect_mode: c.http2_connect_mode.as_deref(),
                capsule_include_context_id: c.capsule_include_context_id,
                address_mode: c.address_mode.as_deref(),
                advertise_routes: (!c.advertise_routes.is_empty()).then_some(&c.advertise_routes),
                mtu: c.mtu,
                congestion_control: c.congestion.as_deref(),
                warp: c.warp.then_some(true),
                private_key: c.private_key.as_deref(),
                peer_public_key: c.peer_public_key.as_deref(),
                network: c.network.as_deref(),
                tls: if c.tls.enabled {
                    WireTls::from_options(&c.tls, None)
                } else {
                    Some(WireTls {
                        enabled: false,
                        ..Default::default()
                    })
                },
            )),
            OutboundConfig::Chain(c) => Self::Chain(ser_outbound!(
                ChainOutboundSer,
                node,
                hops: &c.hops,
            )),
            OutboundConfig::Direct => Self::Direct(ser_outbound!(BuiltinOutboundSer, node)),
            OutboundConfig::Block => Self::Block(ser_outbound!(BuiltinOutboundSer, node)),
            OutboundConfig::Tailscale => Self::Tailscale(ser_outbound!(BuiltinOutboundSer, node)),
        }
    }
}
