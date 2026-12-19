use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::tls::WireTls;
use super::transport::TransportWire;
use crate::node::TrojanShadowsocksConfig;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct WireHy2Obfs {
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub(super) kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) min_packet_size: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) max_packet_size: Option<u16>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct WireSnellObfs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) uri: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct WireWgPeer {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) server_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) pre_shared_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) reserved: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) persistent_keepalive_interval: Option<u16>,
}

pub(super) struct NodeMeta {
    pub(super) id: uuid::Uuid,
    pub(super) tag: String,
    pub(super) server: Option<String>,
    pub(super) server_port: Option<u16>,
    pub(super) mark: Option<u32>,
    pub(super) detour: Option<String>,
    pub(super) bind_interface: Option<String>,
    pub(super) inet4_bind_address: Option<String>,
    pub(super) inet6_bind_address: Option<String>,
    pub(super) routing_mark: Option<u32>,
    pub(super) connect_timeout: Option<String>,
    pub(super) tcp_fast_open: bool,
    pub(super) tcp_multi_path: bool,
    pub(super) udp_fragment: Option<bool>,
    pub(super) tags: Vec<String>,
    pub(super) subscription_id: Option<uuid::Uuid>,
    pub(super) group_id: Option<uuid::Uuid>,
    pub(super) created_at: chrono::DateTime<chrono::Utc>,
    pub(super) updated_at: chrono::DateTime<chrono::Utc>,
}

macro_rules! outbound_de_struct {
    (
        struct $name:ident {
            $(
                $(#[$fmeta:meta])*
                $field:ident : $ty:ty
            ),* $(,)?
        }
    ) => {
        #[derive(Debug, Clone, Deserialize)]
        #[serde(deny_unknown_fields)]
        pub(super) struct $name {
            #[serde(default)]
            id: uuid::Uuid,
            tag: String,
            #[serde(default)]
            server: Option<String>,
            #[serde(default)]
            server_port: Option<u16>,
            $(
                $(#[$fmeta])*
                pub(super) $field: $ty,
            )*
            #[serde(default)]
            mark: Option<u32>,
            #[serde(default)]
            detour: Option<String>,
            #[serde(default)]
            bind_interface: Option<String>,
            #[serde(default)]
            inet4_bind_address: Option<String>,
            #[serde(default)]
            inet6_bind_address: Option<String>,
            #[serde(default)]
            routing_mark: Option<u32>,
            #[serde(default)]
            connect_timeout: Option<String>,
            #[serde(default)]
            tcp_fast_open: bool,
            #[serde(default)]
            tcp_multi_path: bool,
            #[serde(default)]
            udp_fragment: Option<bool>,
            #[serde(default)]
            tags: Vec<String>,
            #[serde(default)]
            subscription_id: Option<uuid::Uuid>,
            #[serde(default)]
            group_id: Option<uuid::Uuid>,
            #[serde(default = "chrono::Utc::now")]
            created_at: chrono::DateTime<chrono::Utc>,
            #[serde(default = "chrono::Utc::now")]
            updated_at: chrono::DateTime<chrono::Utc>,
        }

        impl $name {
            pub(super) fn take_meta(&mut self) -> NodeMeta {
                NodeMeta {
                    id: self.id,
                    tag: std::mem::take(&mut self.tag),
                    server: self.server.take(),
                    server_port: self.server_port.take(),
                    mark: self.mark.take(),
                    detour: self.detour.take(),
                    bind_interface: self.bind_interface.take(),
                    inet4_bind_address: self.inet4_bind_address.take(),
                    inet6_bind_address: self.inet6_bind_address.take(),
                    routing_mark: self.routing_mark.take(),
                    connect_timeout: self.connect_timeout.take(),
                    tcp_fast_open: self.tcp_fast_open,
                    tcp_multi_path: self.tcp_multi_path,
                    udp_fragment: self.udp_fragment.take(),
                    tags: std::mem::take(&mut self.tags),
                    subscription_id: self.subscription_id.take(),
                    group_id: self.group_id.take(),
                    created_at: self.created_at,
                    updated_at: self.updated_at,
                }
            }
        }
    };
}

outbound_de_struct! {
    struct ShadowsocksOutboundDe {
        #[serde(default)]
        method: Option<String>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        plugin: Option<String>,
        #[serde(default)]
        plugin_opts: Option<String>,
        #[serde(default)]
        network: Option<String>,
        #[serde(default)]
        udp_over_tcp: Option<serde_json::Value>,
        #[serde(default)]
        multiplex: Option<serde_json::Value>,
        #[serde(default)]
        transport: Option<TransportWire>,
        #[serde(default)]
        tls: Option<WireTls>,
    }
}

outbound_de_struct! {
    struct SocksOutboundDe {
        #[serde(default)]
        version: Option<serde_json::Value>,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        udp_over_tcp: Option<serde_json::Value>,
    }
}

outbound_de_struct! {
    struct TrojanOutboundDe {
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        network: Option<String>,
        #[serde(default)]
        ss_opts: Option<TrojanShadowsocksConfig>,
        #[serde(default)]
        multiplex: Option<serde_json::Value>,
        #[serde(default)]
        transport: Option<TransportWire>,
        #[serde(default)]
        tls: Option<WireTls>,
    }
}

outbound_de_struct! {
    struct VmessOutboundDe {
        #[serde(default)]
        uuid: Option<String>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        security: Option<String>,
        #[serde(default)]
        global_padding: Option<bool>,
        #[serde(default)]
        authenticated_length: Option<bool>,
        #[serde(default)]
        network: Option<String>,
        #[serde(default)]
        udp_over_tcp: Option<serde_json::Value>,
        #[serde(default)]
        packet_encoding: Option<String>,
        #[serde(default)]
        multiplex: Option<serde_json::Value>,
        #[serde(default)]
        transport: Option<TransportWire>,
        #[serde(default)]
        tls: Option<WireTls>,
    }
}

outbound_de_struct! {
    struct VlessOutboundDe {
        #[serde(default)]
        uuid: Option<String>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        encryption: Option<String>,
        #[serde(default)]
        flow: Option<String>,
        #[serde(default)]
        network: Option<String>,
        #[serde(default)]
        udp_over_tcp: Option<serde_json::Value>,
        #[serde(default)]
        packet_encoding: Option<String>,
        #[serde(default)]
        multiplex: Option<serde_json::Value>,
        #[serde(default)]
        transport: Option<TransportWire>,
        #[serde(default)]
        tls: Option<WireTls>,
    }
}

outbound_de_struct! {
    struct Hysteria2OutboundDe {
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        obfs: Option<WireHy2Obfs>,
        #[serde(default)]
        up_mbps: Option<serde_json::Value>,
        #[serde(default)]
        down_mbps: Option<serde_json::Value>,
        #[serde(default)]
        bbr_profile: Option<String>,
        #[serde(default)]
        server_ports: Option<serde_json::Value>,
        #[serde(default)]
        hop_interval: Option<serde_json::Value>,
        #[serde(default)]
        hop_interval_max: Option<serde_json::Value>,
        #[serde(default, alias = "init_stream_receive_window")]
        initial_stream_receive_window: Option<u64>,
        #[serde(default, alias = "initial_conn_receive_window")]
        initial_connection_receive_window: Option<u64>,
        #[serde(default, alias = "mtu")]
        initial_packet_size: Option<u16>,
        #[serde(default, alias = "disable_path_mtu_discovery")]
        disable_mtu_discovery: Option<bool>,
        #[serde(default)]
        tls: Option<WireTls>,
    }
}

outbound_de_struct! {
    struct TuicOutboundDe {
        #[serde(default)]
        uuid: Option<String>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        congestion_control: Option<String>,
        #[serde(default)]
        udp_relay_mode: Option<String>,
        #[serde(default)]
        udp_over_stream: Option<bool>,
        #[serde(default)]
        zero_rtt_handshake: Option<bool>,
        #[serde(default)]
        heartbeat: Option<serde_json::Value>,
        #[serde(default, alias = "init_stream_receive_window")]
        initial_stream_receive_window: Option<u64>,
        #[serde(default, alias = "initial_conn_receive_window")]
        initial_connection_receive_window: Option<u64>,
        #[serde(default, alias = "mtu")]
        initial_packet_size: Option<u16>,
        #[serde(default, alias = "disable_path_mtu_discovery")]
        disable_mtu_discovery: Option<bool>,
        #[serde(default)]
        tls: Option<WireTls>,
    }
}

outbound_de_struct! {
    struct AnyTlsOutboundDe {
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        network: Option<String>,
        #[serde(default)]
        min_idle_session: Option<usize>,
        #[serde(default)]
        idle_session_check_interval: Option<serde_json::Value>,
        #[serde(default)]
        idle_session_timeout: Option<serde_json::Value>,
        #[serde(default)]
        padding_scheme: Option<serde_json::Value>,
        #[serde(default)]
        disable_reuse: Option<bool>,
        #[serde(default)]
        tls: Option<WireTls>,
    }
}

outbound_de_struct! {
    struct SnellOutboundDe {
        #[serde(default)]
        psk: Option<String>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        version: Option<serde_json::Value>,
        #[serde(default)]
        cipher: Option<String>,
        #[serde(default)]
        userkey: Option<String>,
        #[serde(default)]
        mode: Option<String>,
        #[serde(default)]
        network: Option<String>,
        #[serde(default)]
        reuse: Option<bool>,
        #[serde(default, alias = "obfs-opts")]
        obfs_opts: Option<WireSnellObfs>,
        #[serde(default)]
        quic_proxy: Option<bool>,
    }
}

outbound_de_struct! {
    struct HttpOutboundDe {
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        headers: Option<BTreeMap<String, serde_json::Value>>,
        #[serde(default)]
        version: Option<serde_json::Value>,
        #[serde(default)]
        http_version: Option<String>,
        #[serde(default)]
        disable_version_fallback: Option<bool>,
        #[serde(default)]
        h3_congestion_control: Option<String>,
        #[serde(default)]
        resolve_hostname: Option<bool>,
        #[serde(default)]
        tls: Option<WireTls>,
    }
}

outbound_de_struct! {
    struct NaiveOutboundDe {
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        extra_headers: Option<BTreeMap<String, serde_json::Value>>,
        #[serde(default)]
        headers: Option<BTreeMap<String, serde_json::Value>>,
        #[serde(default)]
        insecure_concurrency: Option<u8>,
        #[serde(default)]
        padding: Option<bool>,
        #[serde(default)]
        udp_over_tcp: Option<serde_json::Value>,
        #[serde(default)]
        quic: Option<bool>,
        #[serde(default)]
        quic_congestion_control: Option<String>,
        #[serde(default)]
        tls: Option<WireTls>,
    }
}

outbound_de_struct! {
    struct ShadowTlsOutboundDe {
        #[serde(default)]
        version: Option<serde_json::Value>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        strict_mode: Option<bool>,
        #[serde(default)]
        tls: Option<WireTls>,
    }
}

outbound_de_struct! {
    struct WireGuardOutboundDe {
        #[serde(default)]
        private_key: Option<String>,
        #[serde(default)]
        public_key: Option<String>,
        #[serde(default)]
        peer_public_key: Option<String>,
        #[serde(default)]
        pre_shared_key: Option<String>,
        #[serde(default, alias = "address")]
        local_address: Option<serde_json::Value>,
        #[serde(default, alias = "initial_packet_size")]
        mtu: Option<u16>,
        #[serde(default)]
        reserved: Option<serde_json::Value>,
        #[serde(default)]
        persistent_keepalive_interval: Option<u16>,
        #[serde(default)]
        peers: Option<Vec<WireWgPeer>>,
        #[serde(default)]
        network: Option<String>,
    }
}

outbound_de_struct! {
    struct MasqueOutboundDe {
        #[serde(default)]
        uri: Option<String>,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default, alias = "address")]
        local_address: Option<serde_json::Value>,
        #[serde(default)]
        path: Option<String>,
        #[serde(default)]
        headers: Option<BTreeMap<String, serde_json::Value>>,
        #[serde(default)]
        version: Option<serde_json::Value>,
        #[serde(default)]
        disable_version_fallback: Option<bool>,
        #[serde(default)]
        http2_connect_mode: Option<String>,
        #[serde(default)]
        capsule_include_context_id: Option<bool>,
        #[serde(default)]
        address_mode: Option<String>,
        #[serde(default)]
        advertise_routes: Option<Vec<String>>,
        #[serde(default, alias = "initial_packet_size")]
        mtu: Option<u16>,
        #[serde(default)]
        congestion_control: Option<String>,
        #[serde(default)]
        warp: Option<bool>,
        #[serde(default)]
        private_key: Option<String>,
        #[serde(default)]
        peer_public_key: Option<String>,
        #[serde(default)]
        public_key: Option<String>,
        #[serde(default)]
        network: Option<String>,
        #[serde(default)]
        tls: Option<WireTls>,
    }
}

outbound_de_struct! {
    struct ChainOutboundDe {
        #[serde(default)]
        hops: Vec<String>,
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub(super) enum OutboundWireDe {
    #[serde(alias = "ss")]
    Shadowsocks(ShadowsocksOutboundDe),
    #[serde(alias = "socks5")]
    Socks(SocksOutboundDe),
    Socks4(SocksOutboundDe),
    Socks4a(SocksOutboundDe),
    Trojan(TrojanOutboundDe),
    Vmess(VmessOutboundDe),
    Vless(VlessOutboundDe),
    #[serde(alias = "hy2")]
    Hysteria2(Hysteria2OutboundDe),
    Tuic(TuicOutboundDe),
    AnyTls(AnyTlsOutboundDe),
    Snell(SnellOutboundDe),
    Http(HttpOutboundDe),
    Naive(NaiveOutboundDe),
    #[serde(alias = "shadow-tls")]
    ShadowTls(ShadowTlsOutboundDe),
    #[serde(alias = "wg")]
    WireGuard(WireGuardOutboundDe),
    #[serde(alias = "masque-client")]
    Masque(MasqueOutboundDe),
    Chain(ChainOutboundDe),
}
