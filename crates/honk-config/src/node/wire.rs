use std::collections::BTreeMap;

use serde::de::{DeserializeSeed, Error as _};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::validation::{ValidationFailure, semantic_error};
use super::xhttp::deserialize_xhttp;
use crate::diagnostic::{
    DetailedDiagnostic, DiagnosticSources, SafeValue, SettingPath, SourceRef,
    report_detailed_diagnostics,
};
use crate::options::vocab::{coalesce_equal, optional_flow, packet_network};
use crate::types::NodeProtocol;

use super::{
    AnyTlsConfig, HttpConfig, Hysteria2Config, JuicityConfig, MasqueConfig, MultiplexOptions,
    NaiveConfig, Node, OutboundConfig, QuicOptions, ShadowTlsConfig, ShadowsocksConfig,
    SnellConfig, Socks5Config, StreamTransportOptions, TlsOptions, TrojanConfig,
    TrojanShadowsocksConfig, TuicConfig, VlessConfig, VlessMultiplex, VlessUdpEncoding,
    VmessConfig, WireGuardConfig,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum RawVlessMode {
    #[default]
    Missing,
    Null,
    Legacy,
    Incompatible,
}

impl<'de> Deserialize<'de> for RawVlessMode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'value> serde::de::Visitor<'value> for Visitor {
            type Value = RawVlessMode;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a legacy VLESS mode string or null")
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                match value {
                    "legacy" => Ok(RawVlessMode::Legacy),
                    "auto" | "native" | "uot-v2" | "h2mux" | "h2mux-padded" | "xudp"
                    | "mux-cool" => Ok(RawVlessMode::Incompatible),
                    _ => Err(E::unknown_variant(
                        value,
                        &[
                            "legacy",
                            "auto",
                            "native",
                            "uot-v2",
                            "h2mux",
                            "h2mux-padded",
                            "xudp",
                            "mux-cool",
                        ],
                    )),
                }
            }

            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(RawVlessMode::Null)
            }

            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(RawVlessMode::Null)
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
struct FlatNode {
    #[serde(default)]
    id: uuid::Uuid,
    name: String,
    protocol: NodeProtocol,
    address: String,
    #[serde(default)]
    host: String,
    port: u16,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    encryption: Option<String>,
    #[serde(default)]
    vless_mode: RawVlessMode,
    #[serde(default)]
    packet_encoding: Option<VlessUdpEncoding>,
    #[serde(default)]
    udp_over_tcp: bool,
    #[serde(default)]
    multiplex: Option<serde_json::Value>,
    #[serde(default)]
    trojan_ss_method: Option<String>,
    #[serde(default)]
    trojan_ss_password: Option<String>,
    #[serde(default)]
    plugin: Option<String>,
    #[serde(default)]
    plugin_opts: Option<String>,
    #[serde(default = "super::default_transport")]
    transport: String,
    #[serde(default, deserialize_with = "deserialize_xhttp")]
    xhttp: Option<super::XhttpOptions>,
    #[serde(default)]
    sudoku_mask: Option<super::SudokuMaskOptions>,
    #[serde(default)]
    tls: Option<bool>,
    #[serde(default)]
    sni: Option<String>,
    #[serde(default)]
    tls_alpn: Vec<String>,
    #[serde(default)]
    tls_key_exchange_groups: Vec<String>,
    #[serde(default)]
    skip_cert_verify: bool,
    #[serde(default)]
    ech_enabled: bool,
    #[serde(default)]
    ech_config: Option<String>,
    #[serde(default)]
    ech_config_path: Option<String>,
    #[serde(default)]
    reality_public_key: Option<String>,
    #[serde(default)]
    reality_short_id: Option<String>,
    #[serde(default)]
    reality_spider_x: Option<String>,
    #[serde(default)]
    reality_mldsa65_verify: Option<String>,
    #[serde(default)]
    reality_cipher_suites: Vec<String>,
    #[serde(default)]
    flow: Option<String>,
    #[serde(default)]
    network: Option<String>,
    #[serde(default)]
    ws_path: Option<String>,
    #[serde(default)]
    ws_host: Option<String>,
    #[serde(default)]
    ws_headers: BTreeMap<String, String>,
    #[serde(default)]
    ws_max_early_data: u32,
    #[serde(default)]
    ws_early_data_header: Option<String>,
    #[serde(default)]
    grpc_service: Option<String>,
    #[serde(default)]
    hy2_auth: Option<String>,
    #[serde(default)]
    hy2_obfs: Option<String>,
    #[serde(default)]
    hy2_up_mbps: Option<u32>,
    #[serde(default)]
    hy2_down_mbps: Option<u32>,
    #[serde(default)]
    hy2_port_hopping: Option<String>,
    #[serde(default)]
    hy2_hop_interval: Option<u64>,
    #[serde(default)]
    hy2_hop_interval_max: Option<u64>,
    #[serde(default)]
    tls_pin_sha256: Option<String>,
    #[serde(default)]
    hy2_init_stream_recv_window: Option<u64>,
    #[serde(default)]
    hy2_init_conn_recv_window: Option<u64>,
    #[serde(default)]
    hy2_disable_mtu_discovery: Option<bool>,
    #[serde(default)]
    quic_disable_mtu_discovery: Option<bool>,
    #[serde(default)]
    quic_mtu: Option<u16>,
    #[serde(default)]
    tuic_uuid: Option<String>,
    #[serde(default)]
    tuic_password: Option<String>,
    #[serde(default)]
    tuic_congestion: Option<String>,
    #[serde(default)]
    tuic_alpn: Option<String>,
    #[serde(default)]
    tuic_udp_relay_mode: Option<String>,
    #[serde(default)]
    tuic_zero_rtt: Option<bool>,
    #[serde(default)]
    tuic_heartbeat_interval: Option<u64>,
    #[serde(default)]
    tuic_init_stream_recv_window: Option<u64>,
    #[serde(default)]
    tuic_init_conn_recv_window: Option<u64>,
    #[serde(default)]
    juicity_uuid: Option<String>,
    #[serde(default)]
    juicity_password: Option<String>,
    #[serde(default)]
    anytls_password: Option<String>,
    #[serde(default)]
    anytls_min_idle_session: Option<usize>,
    #[serde(default)]
    anytls_idle_session_check_interval: Option<u64>,
    #[serde(default)]
    anytls_idle_session_timeout: Option<u64>,
    #[serde(default)]
    anytls_padding_scheme: Option<String>,
    #[serde(default)]
    anytls_disable_reuse: Option<bool>,
    #[serde(default)]
    snell_psk: Option<String>,
    #[serde(default)]
    snell_version: Option<u8>,
    #[serde(default)]
    snell_cipher: Option<String>,
    #[serde(default)]
    snell_userkey: Option<String>,
    #[serde(default)]
    snell_mode: Option<String>,
    #[serde(default)]
    snell_reuse: Option<bool>,
    #[serde(default)]
    snell_obfs: Option<String>,
    #[serde(default)]
    snell_obfs_host: Option<String>,
    #[serde(default)]
    snell_obfs_uri: Option<String>,
    #[serde(default)]
    snell_quic_proxy: Option<bool>,
    #[serde(default)]
    http_headers: BTreeMap<String, String>,
    #[serde(default)]
    http_version: Option<String>,
    #[serde(default)]
    http_resolve_hostname: bool,
    #[serde(default)]
    naive_headers: BTreeMap<String, String>,
    #[serde(default)]
    naive_insecure_concurrency: Option<u8>,
    #[serde(default)]
    naive_padding: Option<bool>,
    #[serde(default)]
    shadowtls_version: Option<u8>,
    #[serde(default)]
    shadowtls_strict_mode: Option<bool>,
    #[serde(default)]
    wg_private_key: Option<String>,
    #[serde(default)]
    wg_public_key: Option<String>,
    #[serde(default)]
    wg_preshared_key: Option<String>,
    #[serde(default)]
    wg_local_address: Vec<String>,
    #[serde(default)]
    wg_mtu: Option<u16>,
    #[serde(default)]
    wg_reserved: Option<[u8; 3]>,
    #[serde(default)]
    wg_persistent_keepalive: Option<u16>,
    #[serde(default)]
    masque_local_address: Vec<String>,
    #[serde(default)]
    masque_path: Option<String>,
    #[serde(default)]
    masque_headers: BTreeMap<String, String>,
    #[serde(default)]
    masque_version: Option<u8>,
    #[serde(default)]
    masque_disable_version_fallback: bool,
    #[serde(default)]
    masque_mtu: Option<u16>,
    #[serde(default)]
    masque_congestion: Option<String>,
    #[serde(default)]
    masque_warp: bool,
    #[serde(default)]
    masque_private_key: Option<String>,
    #[serde(default)]
    masque_peer_public_key: Option<String>,
    #[serde(default)]
    hops: Vec<String>,
    #[serde(default)]
    mark: Option<u32>,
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

impl FlatNode {
    fn resolve_credential_aliases(&mut self) -> Result<(), ValidationFailure> {
        fn resolve(
            field: &'static str,
            dedicated: Option<String>,
            generic: Option<String>,
        ) -> Result<Option<String>, ValidationFailure> {
            coalesce_equal(
                [Ok(dedicated), Ok(generic)],
                "credential aliases must agree",
            )
            .map_err(|message| ValidationFailure::new(Some(field), message))
        }

        match self.protocol {
            NodeProtocol::Hysteria2 => {
                self.hy2_auth = resolve("hy2_auth", self.hy2_auth.take(), self.password.take())?;
            }
            NodeProtocol::Tuic => {
                self.tuic_uuid = resolve("tuic_uuid", self.tuic_uuid.take(), self.username.take())?;
                self.tuic_password = resolve(
                    "tuic_password",
                    self.tuic_password.take(),
                    self.password.take(),
                )?;
            }
            NodeProtocol::Juicity => {
                self.juicity_uuid = resolve(
                    "juicity_uuid",
                    self.juicity_uuid.take(),
                    self.username.take(),
                )?;
                self.juicity_password = resolve(
                    "juicity_password",
                    self.juicity_password.take(),
                    self.password.take(),
                )?;
            }
            NodeProtocol::AnyTLS => {
                self.anytls_password = resolve(
                    "anytls_password",
                    self.anytls_password.take(),
                    self.password.take(),
                )?;
            }
            NodeProtocol::Snell => {
                self.snell_psk = resolve("snell_psk", self.snell_psk.take(), self.password.take())?;
            }
            _ => {}
        }
        Ok(())
    }

    fn strip_protocol_incompatible_fields(
        &mut self,
        diagnostics: &mut Vec<DetailedDiagnostic>,
        source: &SourceRef,
        setting: &SettingPath,
    ) {
        let stream = matches!(
            self.protocol,
            NodeProtocol::SS | NodeProtocol::Trojan | NodeProtocol::VMess | NodeProtocol::VLess
        );
        let tls = matches!(
            self.protocol,
            NodeProtocol::SS
                | NodeProtocol::Trojan
                | NodeProtocol::VMess
                | NodeProtocol::VLess
                | NodeProtocol::Hysteria2
                | NodeProtocol::Tuic
                | NodeProtocol::Juicity
                | NodeProtocol::AnyTLS
                | NodeProtocol::Http
                | NodeProtocol::Naive
                | NodeProtocol::ShadowTls
                | NodeProtocol::Masque
        );
        let reality = matches!(
            self.protocol,
            NodeProtocol::Trojan | NodeProtocol::VMess | NodeProtocol::VLess
        );
        let unused_username_credential = if self.username.is_some() {
            match self.protocol {
                NodeProtocol::Trojan | NodeProtocol::VLess
                    if self.password.as_deref().is_none_or(str::is_empty) =>
                {
                    Some("password")
                }
                NodeProtocol::Hysteria2
                    if self
                        .hy2_auth
                        .as_deref()
                        .or(self.password.as_deref())
                        .is_none_or(str::is_empty) =>
                {
                    Some("hy2_auth/password")
                }
                NodeProtocol::AnyTLS
                    if self
                        .password
                        .as_deref()
                        .or(self.anytls_password.as_deref())
                        .is_none_or(str::is_empty) =>
                {
                    Some("password/anytls_password")
                }
                NodeProtocol::Snell
                    if self
                        .password
                        .as_deref()
                        .or(self.snell_psk.as_deref())
                        .is_none_or(str::is_empty) =>
                {
                    Some("password/snell_psk")
                }
                _ => None,
            }
        } else {
            None
        };
        let mut dropped = Vec::new();
        macro_rules! strip {
            ($condition:expr, $field:ident) => {
                if $condition {
                    let _ = std::mem::take(&mut self.$field);
                    dropped.push(stringify!($field));
                }
            };
        }

        strip!(
            self.username.is_some()
                && (unused_username_credential.is_some()
                    || !matches!(
                        self.protocol,
                        NodeProtocol::Socks5
                            | NodeProtocol::Http
                            | NodeProtocol::Naive
                            | NodeProtocol::Trojan
                            | NodeProtocol::VLess
                            | NodeProtocol::Hysteria2
                            | NodeProtocol::Tuic
                            | NodeProtocol::Juicity
                            | NodeProtocol::AnyTLS
                            | NodeProtocol::Masque
                    )),
            username
        );
        strip!(
            self.password.is_some()
                && matches!(
                    self.protocol,
                    NodeProtocol::Direct
                        | NodeProtocol::Block
                        | NodeProtocol::Chain
                        | NodeProtocol::Tailscale
                        | NodeProtocol::WireGuard
                ),
            password
        );
        strip!(
            self.encryption.is_some()
                && !matches!(
                    self.protocol,
                    NodeProtocol::SS | NodeProtocol::VMess | NodeProtocol::VLess
                ),
            encryption
        );
        strip!(
            self.vless_mode == RawVlessMode::Incompatible && self.protocol != NodeProtocol::VLess,
            vless_mode
        );
        strip!(
            !matches!(self.protocol, NodeProtocol::VLess | NodeProtocol::VMess)
                && self
                    .packet_encoding
                    .is_some_and(|encoding| encoding != VlessUdpEncoding::Auto),
            packet_encoding
        );
        strip!(
            self.udp_over_tcp
                && !matches!(
                    self.protocol,
                    NodeProtocol::VMess
                        | NodeProtocol::SS
                        | NodeProtocol::Socks5
                        | NodeProtocol::Naive
                ),
            udp_over_tcp
        );
        strip!(
            !matches!(
                self.protocol,
                NodeProtocol::VLess | NodeProtocol::VMess | NodeProtocol::Trojan | NodeProtocol::SS
            ) && self.multiplex.as_ref().is_some_and(|multiplex| {
                !multiplex.is_null()
                    && serde_json::from_value::<VlessMultiplex>(multiplex.clone()).ok()
                        != Some(VlessMultiplex::Off)
                    && serde_json::from_value::<MultiplexOptions>(multiplex.clone())
                        .ok()
                        .is_none_or(|m| m.enabled)
            }),
            multiplex
        );
        strip!(
            self.trojan_ss_method.is_some() && self.protocol != NodeProtocol::Trojan,
            trojan_ss_method
        );
        strip!(
            self.trojan_ss_password.is_some() && self.protocol != NodeProtocol::Trojan,
            trojan_ss_password
        );
        strip!(
            self.plugin.is_some() && self.protocol != NodeProtocol::SS,
            plugin
        );
        strip!(
            !self.hops.is_empty() && self.protocol != NodeProtocol::Chain,
            hops
        );
        strip!(
            self.plugin_opts.is_some() && self.protocol != NodeProtocol::SS,
            plugin_opts
        );
        strip!(self.transport != "tcp" && !stream, transport);
        strip!(self.tls.unwrap_or(false) && !tls, tls);
        strip!(self.sni.is_some() && !tls, sni);
        strip!(self.skip_cert_verify && !tls, skip_cert_verify);
        strip!(self.ech_enabled && !tls, ech_enabled);
        strip!(self.ech_config.is_some() && !tls, ech_config);
        strip!(self.ech_config_path.is_some() && !tls, ech_config_path);
        strip!(
            self.reality_public_key.is_some() && !reality,
            reality_public_key
        );
        strip!(
            self.reality_short_id.is_some() && !reality,
            reality_short_id
        );
        strip!(
            self.reality_spider_x.is_some() && !reality,
            reality_spider_x
        );
        strip!(
            self.reality_mldsa65_verify.is_some() && !reality,
            reality_mldsa65_verify
        );
        strip!(
            !self.reality_cipher_suites.is_empty() && !reality,
            reality_cipher_suites
        );
        strip!(
            self.flow.is_some() && self.protocol != NodeProtocol::VLess,
            flow
        );
        strip!(
            self.network.is_some()
                && !matches!(
                    self.protocol,
                    NodeProtocol::SS
                        | NodeProtocol::Trojan
                        | NodeProtocol::VMess
                        | NodeProtocol::VLess
                        | NodeProtocol::AnyTLS
                        | NodeProtocol::Snell
                        | NodeProtocol::WireGuard
                        | NodeProtocol::Masque
                ),
            network
        );
        strip!(self.ws_path.is_some() && !stream, ws_path);
        strip!(self.ws_host.is_some() && !stream, ws_host);
        strip!(!self.ws_headers.is_empty() && !stream, ws_headers);
        strip!(self.ws_max_early_data > 0 && !stream, ws_max_early_data);
        strip!(
            self.ws_early_data_header.is_some() && !stream,
            ws_early_data_header
        );
        strip!(self.grpc_service.is_some() && !stream, grpc_service);
        strip!(
            self.sudoku_mask.is_some()
                && !stream
                && !matches!(
                    self.protocol,
                    NodeProtocol::Socks5 | NodeProtocol::Http | NodeProtocol::Snell
                ),
            sudoku_mask
        );

        let hy2 = self.protocol == NodeProtocol::Hysteria2;
        strip!(self.hy2_auth.is_some() && !hy2, hy2_auth);
        strip!(self.hy2_obfs.is_some() && !hy2, hy2_obfs);
        strip!(self.hy2_up_mbps.is_some() && !hy2, hy2_up_mbps);
        strip!(self.hy2_down_mbps.is_some() && !hy2, hy2_down_mbps);
        strip!(self.hy2_port_hopping.is_some() && !hy2, hy2_port_hopping);
        strip!(self.hy2_hop_interval.is_some() && !hy2, hy2_hop_interval);
        strip!(
            self.hy2_hop_interval_max.is_some() && !hy2,
            hy2_hop_interval_max
        );
        strip!(
            self.hy2_init_stream_recv_window.is_some() && !hy2,
            hy2_init_stream_recv_window
        );
        strip!(
            self.hy2_init_conn_recv_window.is_some() && !hy2,
            hy2_init_conn_recv_window
        );
        strip!(
            self.hy2_disable_mtu_discovery.is_some() && !hy2,
            hy2_disable_mtu_discovery
        );

        let quic = matches!(
            self.protocol,
            NodeProtocol::Hysteria2 | NodeProtocol::Tuic | NodeProtocol::Juicity
        );
        strip!(self.tls_pin_sha256.is_some() && !tls, tls_pin_sha256);
        strip!(self.quic_mtu.is_some() && !quic, quic_mtu);
        strip!(
            self.quic_disable_mtu_discovery.is_some() && !quic,
            quic_disable_mtu_discovery
        );

        let tuic = self.protocol == NodeProtocol::Tuic;
        strip!(self.tuic_uuid.is_some() && !tuic, tuic_uuid);
        strip!(self.tuic_password.is_some() && !tuic, tuic_password);
        strip!(self.tuic_congestion.is_some() && !tuic, tuic_congestion);
        strip!(self.tuic_alpn.is_some() && !tuic, tuic_alpn);
        strip!(
            self.tuic_udp_relay_mode.is_some() && !tuic,
            tuic_udp_relay_mode
        );
        strip!(self.tuic_zero_rtt.is_some() && !tuic, tuic_zero_rtt);
        strip!(
            self.tuic_heartbeat_interval.is_some() && !tuic,
            tuic_heartbeat_interval
        );
        strip!(
            self.tuic_init_stream_recv_window.is_some() && !tuic,
            tuic_init_stream_recv_window
        );
        strip!(
            self.tuic_init_conn_recv_window.is_some() && !tuic,
            tuic_init_conn_recv_window
        );

        let juicity = self.protocol == NodeProtocol::Juicity;
        strip!(self.juicity_uuid.is_some() && !juicity, juicity_uuid);
        strip!(
            self.juicity_password.is_some() && !juicity,
            juicity_password
        );

        let anytls = self.protocol == NodeProtocol::AnyTLS;
        strip!(self.anytls_password.is_some() && !anytls, anytls_password);
        strip!(
            self.anytls_min_idle_session.is_some() && !anytls,
            anytls_min_idle_session
        );
        strip!(
            self.anytls_idle_session_check_interval.is_some() && !anytls,
            anytls_idle_session_check_interval
        );
        strip!(
            self.anytls_idle_session_timeout.is_some() && !anytls,
            anytls_idle_session_timeout
        );
        strip!(
            self.anytls_padding_scheme.is_some() && !anytls,
            anytls_padding_scheme
        );
        strip!(
            self.anytls_disable_reuse.is_some() && !anytls,
            anytls_disable_reuse
        );

        let snell = self.protocol == NodeProtocol::Snell;
        strip!(self.snell_psk.is_some() && !snell, snell_psk);
        strip!(self.snell_version.is_some() && !snell, snell_version);
        strip!(self.snell_cipher.is_some() && !snell, snell_cipher);
        strip!(self.snell_userkey.is_some() && !snell, snell_userkey);
        strip!(self.snell_mode.is_some() && !snell, snell_mode);
        strip!(self.snell_reuse.is_some() && !snell, snell_reuse);
        strip!(self.snell_obfs.is_some() && !snell, snell_obfs);
        strip!(self.snell_obfs_host.is_some() && !snell, snell_obfs_host);
        strip!(self.snell_obfs_uri.is_some() && !snell, snell_obfs_uri);
        strip!(self.snell_quic_proxy.is_some() && !snell, snell_quic_proxy);

        let http = self.protocol == NodeProtocol::Http;
        strip!(!self.http_headers.is_empty() && !http, http_headers);
        strip!(self.http_version.is_some() && !http, http_version);
        strip!(self.http_resolve_hostname && !http, http_resolve_hostname);

        let naive = self.protocol == NodeProtocol::Naive;
        strip!(!self.naive_headers.is_empty() && !naive, naive_headers);
        strip!(
            self.naive_insecure_concurrency.is_some() && !naive,
            naive_insecure_concurrency
        );
        strip!(self.naive_padding.is_some() && !naive, naive_padding);

        let shadowtls = self.protocol == NodeProtocol::ShadowTls;
        strip!(
            self.shadowtls_version.is_some() && !shadowtls,
            shadowtls_version
        );
        strip!(
            self.shadowtls_strict_mode.is_some() && !shadowtls,
            shadowtls_strict_mode
        );

        let wireguard = self.protocol == NodeProtocol::WireGuard;
        strip!(self.wg_private_key.is_some() && !wireguard, wg_private_key);
        strip!(self.wg_public_key.is_some() && !wireguard, wg_public_key);
        strip!(
            self.wg_preshared_key.is_some() && !wireguard,
            wg_preshared_key
        );
        strip!(
            !self.wg_local_address.is_empty() && !wireguard,
            wg_local_address
        );
        strip!(self.wg_mtu.is_some() && !wireguard, wg_mtu);
        strip!(self.wg_reserved.is_some() && !wireguard, wg_reserved);
        strip!(
            self.wg_persistent_keepalive.is_some() && !wireguard,
            wg_persistent_keepalive
        );

        let masque = self.protocol == NodeProtocol::Masque;
        strip!(
            !self.masque_local_address.is_empty() && !masque,
            masque_local_address
        );
        strip!(self.masque_path.is_some() && !masque, masque_path);
        strip!(!self.masque_headers.is_empty() && !masque, masque_headers);
        strip!(self.masque_version.is_some() && !masque, masque_version);
        strip!(
            self.masque_disable_version_fallback && !masque,
            masque_disable_version_fallback
        );
        strip!(self.masque_mtu.is_some() && !masque, masque_mtu);
        strip!(
            self.masque_congestion.is_some() && !masque,
            masque_congestion
        );
        strip!(self.masque_warp && !masque, masque_warp);
        strip!(
            self.masque_private_key.is_some() && !masque,
            masque_private_key
        );
        strip!(
            self.masque_peer_public_key.is_some() && !masque,
            masque_peer_public_key
        );

        if !dropped.is_empty() {
            diagnostics.push(DetailedDiagnostic::warning(
                "incompatible-node-fields",
                source.clone(),
                setting.clone(),
                SafeValue::Fields(dropped),
                if unused_username_credential.is_some() {
                    "credential field is empty; username is not used by this protocol"
                } else {
                    "ignoring protocol-incompatible fields"
                },
            ));
        }
    }

    fn take_tls(&mut self) -> TlsOptions {
        TlsOptions {
            enabled: self.tls.unwrap_or(false),
            sni: self.sni.take(),
            skip_cert_verify: self.skip_cert_verify,
            ech_enabled: self.ech_enabled,
            ech_config: self.ech_config.take(),
            ech_config_path: self.ech_config_path.take(),
            reality_public_key: self.reality_public_key.take(),
            reality_short_id: self.reality_short_id.take(),
            reality_spider_x: self.reality_spider_x.take(),
            reality_mldsa65_verify: self.reality_mldsa65_verify.take(),
            reality_cipher_suites: std::mem::take(&mut self.reality_cipher_suites),
            pin_sha256: self.tls_pin_sha256.take(),
            alpn: std::mem::take(&mut self.tls_alpn),
            key_exchange_groups: std::mem::take(&mut self.tls_key_exchange_groups),
        }
    }

    fn take_transport(&mut self) -> StreamTransportOptions {
        StreamTransportOptions {
            transport: std::mem::take(&mut self.transport),
            ws_path: self.ws_path.take(),
            ws_host: self.ws_host.take(),
            ws_headers: std::mem::take(&mut self.ws_headers),
            ws_max_early_data: self.ws_max_early_data,
            ws_early_data_header: self.ws_early_data_header.take(),
            grpc_service: self.grpc_service.take(),
            xhttp: self.xhttp.take(),
            sudoku_mask: self.sudoku_mask.take(),
        }
    }

    fn take_quic(&mut self) -> QuicOptions {
        QuicOptions {
            tls: self.take_tls(),
            mtu: self.quic_mtu,
            disable_mtu_discovery: self.quic_disable_mtu_discovery.unwrap_or(false),
        }
    }
}

impl FlatNode {
    fn into_node(
        mut self,
        diagnostics: &mut Vec<DetailedDiagnostic>,
        source: &SourceRef,
        setting: &SettingPath,
    ) -> Result<Node, crate::error::DetailedConfigError> {
        self.resolve_credential_aliases()
            .map_err(|error| error.into_detailed(source.clone(), setting.clone()))?;
        if self.protocol == NodeProtocol::VLess && self.vless_mode != RawVlessMode::Missing {
            return Err(crate::error::DetailedConfigError::new(
                crate::error::ErrorCategory::Validation,
                "removed-vless-mode",
                source.clone(),
                setting.clone().field("vless_mode"),
                "VLESS vless_mode was removed; use packet_encoding and multiplex",
            ));
        }
        if (self.xhttp.is_some()
            || crate::options::vocab::xhttp_stream_transport(&self.transport) == Ok("xhttp"))
            && !matches!(
                self.protocol,
                NodeProtocol::Trojan | NodeProtocol::VMess | NodeProtocol::VLess
            )
        {
            return Err(semantic_error(
                source,
                setting.clone().field("xhttp"),
                "XHTTP options require a stream protocol",
            ));
        }
        if self.protocol == NodeProtocol::Hysteria2 {
            self.quic_disable_mtu_discovery = coalesce_equal(
                [
                    Ok(self.hy2_disable_mtu_discovery.take()),
                    Ok(self.quic_disable_mtu_discovery.take()),
                ],
                "MTU discovery aliases must agree",
            )
            .map_err(|message| {
                ValidationFailure::new(Some("quic_disable_mtu_discovery"), message)
                    .into_detailed(source.clone(), setting.clone())
            })?;
        }
        self.strip_protocol_incompatible_fields(diagnostics, source, setting);
        if self.protocol == NodeProtocol::VMess {
            self.encryption = crate::options::vocab::vmess_cipher(self.encryption.as_deref())
                .map_err(|_| {
                    semantic_error(
                        source,
                        setting.clone().field("encryption"),
                        "VMess cipher must be auto, aes-128-gcm, chacha20-poly1305, none, or zero; aliases must agree",
                    )
                })?
                .map(str::to_owned);
        }
        if let Some(value) = self.network.as_deref()
            && packet_network(value)
                .map_err(|_| {
                    semantic_error(
                        source,
                        setting.clone().field("network"),
                        "packet network must contain only tcp or udp tokens",
                    )
                })?
                .is_none()
        {
            self.network = None;
        }
        if self.protocol == NodeProtocol::VLess
            && optional_flow(self.flow.as_deref())
                .map_err(|_| {
                    semantic_error(
                        source,
                        setting.clone().field("flow"),
                        "VLESS flow must be absent, xtls-rprx-vision, or xtls-rprx-vision-udp443; aliases must agree",
                    )
                })?
                .is_none()
        {
            self.flow = None;
        }
        self.sni = self.sni.take().filter(|value| !value.trim().is_empty());
        let parse_stream_multiplex = |raw: Option<serde_json::Value>| -> Result<
            MultiplexOptions,
            crate::error::DetailedConfigError,
        > {
            let Some(raw) = raw.filter(|value| !value.is_null()) else {
                return Ok(MultiplexOptions::default());
            };
            let mut mux: MultiplexOptions = serde_json::from_value(raw).map_err(|_| {
                semantic_error(
                    source,
                    setting.clone().field("multiplex"),
                    "invalid multiplex options",
                )
            })?;
            mux.normalize();
            Ok(mux)
        };
        let mut flat = self;
        let outbound = match flat.protocol {
            NodeProtocol::SS => {
                let multiplex = parse_stream_multiplex(flat.multiplex.take())?;
                let transport = flat.take_transport();
                let tls = flat.take_tls();
                OutboundConfig::Shadowsocks(ShadowsocksConfig {
                    password: flat.password.take(),
                    encryption: flat.encryption.take(),
                    plugin: flat.plugin.take(),
                    plugin_opts: flat.plugin_opts.take(),
                    network: flat.network.take(),
                    udp_over_tcp: flat.udp_over_tcp,
                    multiplex,
                    transport,
                    tls,
                })
            }
            NodeProtocol::Trojan => {
                let multiplex = parse_stream_multiplex(flat.multiplex.take())?;
                let shadowsocks = match (
                    flat.trojan_ss_method
                        .take()
                        .filter(|v| !v.trim().is_empty()),
                    flat.trojan_ss_password.take().filter(|v| !v.is_empty()),
                ) {
                    (None, None) => None,
                    (Some(method), Some(password)) => {
                        let mut ss = TrojanShadowsocksConfig { method, password };
                        ss.normalize();
                        Some(ss)
                    }
                    _ => {
                        return Err(semantic_error(
                            source,
                            setting.clone().field("trojan_ss_method"),
                            "trojan ss_opts requires both method and password",
                        ));
                    }
                };
                let transport = flat.take_transport();
                let tls = flat.take_tls();
                OutboundConfig::Trojan(TrojanConfig {
                    password: flat.password.take(),
                    network: flat.network.take(),
                    shadowsocks,
                    multiplex,
                    transport,
                    tls,
                })
            }
            NodeProtocol::VMess => {
                let packet_encoding = match flat.packet_encoding.take() {
                    None | Some(VlessUdpEncoding::Auto) => None,
                    Some(VlessUdpEncoding::Native) => Some("native".to_owned()),
                    Some(VlessUdpEncoding::Xudp) => Some("xudp".to_owned()),
                    Some(VlessUdpEncoding::UotV2) => {
                        return Err(semantic_error(
                            source,
                            setting.clone().field("packet_encoding"),
                            "VMess UoT v2 must use udp_over_tcp",
                        ));
                    }
                };
                let multiplex = parse_stream_multiplex(flat.multiplex.take())?;
                let transport = flat.take_transport();
                let tls = flat.take_tls();
                OutboundConfig::Vmess(VmessConfig {
                    uuid: flat.password.take(),
                    encryption: flat.encryption.take(),
                    network: flat.network.take(),
                    udp_over_tcp: flat.udp_over_tcp,
                    packet_encoding,
                    multiplex,
                    transport,
                    tls,
                })
            }
            NodeProtocol::VLess => {
                let multiplex = match flat.multiplex.take().filter(|value| !value.is_null()) {
                    Some(raw) => serde_json::from_value(raw).map_err(|_| {
                        semantic_error(
                            source,
                            setting.clone().field("multiplex"),
                            "invalid VLESS multiplex options",
                        )
                    })?,
                    None => VlessMultiplex::Off,
                };
                let transport = flat.take_transport();
                let tls = flat.take_tls();
                OutboundConfig::Vless(VlessConfig {
                    uuid: flat.password.take(),
                    encryption: flat.encryption.take(),
                    udp_encoding: flat.packet_encoding.take().unwrap_or_default(),
                    multiplex,
                    flow: flat.flow.take(),
                    network: flat.network.take(),
                    transport,
                    tls,
                })
            }
            NodeProtocol::Socks5 => OutboundConfig::Socks5(Socks5Config {
                username: flat.username.take(),
                password: flat.password.take(),
                udp_over_tcp: flat.udp_over_tcp,
                sudoku_mask: flat.sudoku_mask.take(),
            }),
            NodeProtocol::Hysteria2 => OutboundConfig::Hysteria2(Hysteria2Config {
                auth: flat.hy2_auth.take(),
                obfs: flat.hy2_obfs.take(),
                up_mbps: flat.hy2_up_mbps,
                down_mbps: flat.hy2_down_mbps,
                port_hopping: flat.hy2_port_hopping.take(),
                hop_interval: flat.hy2_hop_interval,
                hop_interval_max: flat.hy2_hop_interval_max,
                init_stream_recv_window: flat.hy2_init_stream_recv_window,
                init_conn_recv_window: flat.hy2_init_conn_recv_window,
                quic: flat.take_quic(),
            }),
            NodeProtocol::Tuic => OutboundConfig::Tuic(TuicConfig {
                uuid: flat.tuic_uuid.take(),
                password: flat.tuic_password.take(),
                congestion: flat.tuic_congestion.take(),
                alpn: flat.tuic_alpn.take(),
                udp_relay_mode: flat.tuic_udp_relay_mode.take(),
                zero_rtt: flat.tuic_zero_rtt.unwrap_or(false),
                heartbeat_interval: flat.tuic_heartbeat_interval,
                init_stream_recv_window: flat.tuic_init_stream_recv_window,
                init_conn_recv_window: flat.tuic_init_conn_recv_window,
                quic: flat.take_quic(),
            }),
            NodeProtocol::Juicity => OutboundConfig::Juicity(JuicityConfig {
                uuid: flat.juicity_uuid.take(),
                password: flat.juicity_password.take(),
                quic: flat.take_quic(),
            }),
            NodeProtocol::AnyTLS => {
                let tls = flat.take_tls();
                OutboundConfig::AnyTls(AnyTlsConfig {
                    password: flat.anytls_password.take(),
                    network: flat.network.take(),
                    min_idle_session: flat.anytls_min_idle_session,
                    idle_session_check_interval: flat.anytls_idle_session_check_interval,
                    idle_session_timeout: flat.anytls_idle_session_timeout,
                    padding_scheme: flat.anytls_padding_scheme.take(),
                    disable_reuse: flat.anytls_disable_reuse.unwrap_or(false),
                    tls,
                })
            }
            NodeProtocol::Snell => {
                let cipher = flat
                    .snell_cipher
                    .take()
                    .as_deref()
                    .map(|c| crate::options::vocab::snell_cipher([c]))
                    .transpose()
                    .map_err(|msg| {
                        semantic_error(source, setting.clone().field("snell_cipher"), msg)
                    })?
                    .flatten()
                    .map(str::to_owned);
                OutboundConfig::Snell(SnellConfig {
                    psk: flat.snell_psk.take(),
                    version: flat.snell_version,
                    cipher,
                    userkey: flat.snell_userkey.take(),
                    mode: flat.snell_mode.take(),
                    network: flat.network.take(),
                    reuse: flat.snell_reuse,
                    obfs: flat.snell_obfs.take(),
                    obfs_host: flat.snell_obfs_host.take(),
                    obfs_uri: flat.snell_obfs_uri.take(),
                    quic_proxy: flat.snell_quic_proxy.unwrap_or(false),
                    sudoku_mask: flat.sudoku_mask.take(),
                })
            }
            NodeProtocol::Http => {
                let tls = flat.take_tls();
                let mut config = HttpConfig {
                    username: flat.username.take(),
                    password: flat.password.take(),
                    tls,
                    headers: std::mem::take(&mut flat.http_headers),
                    http_version: flat.http_version.take(),
                    resolve_hostname: flat.http_resolve_hostname,
                    sudoku_mask: flat.sudoku_mask.take(),
                };
                config.normalize().map_err(|(field, message)| {
                    semantic_error(source, setting.clone().field(field), message)
                })?;
                OutboundConfig::Http(config)
            }
            NodeProtocol::Naive => {
                let mut tls = flat.take_tls();
                tls.enabled = true;
                let mut config = NaiveConfig {
                    username: flat.username.take(),
                    password: flat.password.take(),
                    tls,
                    headers: std::mem::take(&mut flat.naive_headers),
                    insecure_concurrency: flat.naive_insecure_concurrency,
                    padding: flat.naive_padding,
                    udp_over_tcp: flat.udp_over_tcp,
                };
                config.normalize().map_err(|(field, message)| {
                    semantic_error(source, setting.clone().field(field), message)
                })?;
                OutboundConfig::Naive(config)
            }
            NodeProtocol::ShadowTls => {
                let mut tls = flat.take_tls();
                tls.enabled = true;
                OutboundConfig::ShadowTls(ShadowTlsConfig {
                    version: flat.shadowtls_version,
                    password: flat.password.take(),
                    tls,
                    strict_mode: flat.shadowtls_strict_mode.unwrap_or(false),
                })
            }
            NodeProtocol::WireGuard => OutboundConfig::WireGuard(WireGuardConfig {
                private_key: flat.wg_private_key.take(),
                public_key: flat.wg_public_key.take(),
                preshared_key: flat.wg_preshared_key.take(),
                local_address: std::mem::take(&mut flat.wg_local_address),
                mtu: flat.wg_mtu,
                reserved: flat.wg_reserved,
                persistent_keepalive: flat.wg_persistent_keepalive,
                network: flat.network.take(),
            }),
            NodeProtocol::Masque => {
                let explicit_tls = flat.tls;
                let mut tls = flat.take_tls();
                if explicit_tls.is_none() {
                    tls.enabled = true;
                }
                let mut config = MasqueConfig {
                    username: flat.username.take(),
                    password: flat.password.take(),
                    local_address: std::mem::take(&mut flat.masque_local_address),
                    path: flat.masque_path.take(),
                    headers: std::mem::take(&mut flat.masque_headers),
                    version: flat.masque_version,
                    disable_version_fallback: flat.masque_disable_version_fallback,
                    mtu: flat.masque_mtu,
                    congestion: flat.masque_congestion.take(),
                    warp: flat.masque_warp,
                    private_key: flat.masque_private_key.take(),
                    peer_public_key: flat.masque_peer_public_key.take(),
                    network: flat.network.take(),
                    tls,
                };
                config.normalize().map_err(|(field, message)| {
                    semantic_error(source, setting.clone().field(field), message)
                })?;
                OutboundConfig::Masque(config)
            }
            NodeProtocol::Direct => OutboundConfig::Direct,
            NodeProtocol::Block => OutboundConfig::Block,
            NodeProtocol::Chain => {
                OutboundConfig::Chain(super::ChainConfig::new(std::mem::take(&mut flat.hops)))
            }
            NodeProtocol::Tailscale => OutboundConfig::Tailscale,
        };
        if !flat.tls_alpn.is_empty() {
            return Err(semantic_error(
                source,
                setting.clone().field("tls_alpn"),
                "TLS ALPN requires a TLS-capable protocol",
            ));
        }
        if !flat.tls_key_exchange_groups.is_empty() {
            return Err(semantic_error(
                source,
                setting.clone().field("tls_key_exchange_groups"),
                "TLS key_exchange_groups requires a TLS-capable protocol",
            ));
        }
        let mut node = Node {
            id: flat.id,
            name: flat.name,
            address: flat.address,
            host: flat.host,
            port: flat.port,
            outbound,
            mark: flat.mark,
            tags: flat.tags,
            subscription_id: flat.subscription_id,
            group_id: flat.group_id,
            created_at: flat.created_at,
            updated_at: flat.updated_at,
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

#[derive(Serialize)]
#[serde(untagged)]
enum WireMultiplex<'a> {
    Vless(&'a VlessMultiplex),
    Stream(&'a MultiplexOptions),
}

#[derive(Default, Serialize)]
#[serde(rename = "Node")]
struct WireOptions<'a> {
    id: uuid::Uuid,
    name: &'a str,
    protocol: NodeProtocol,
    address: &'a str,
    host: &'a str,
    port: u16,
    username: Option<&'a str>,
    password: Option<&'a str>,
    encryption: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vless_mode: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    packet_encoding: Option<VlessUdpEncoding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    udp_over_tcp: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    multiplex: Option<WireMultiplex<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trojan_ss_method: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trojan_ss_password: Option<&'a str>,
    plugin: Option<&'a str>,
    plugin_opts: Option<&'a str>,
    transport: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    xhttp: Option<&'a super::XhttpOptions>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sudoku_mask: Option<&'a super::SudokuMaskOptions>,
    tls: bool,
    sni: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tls_alpn: Option<&'a [String]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tls_key_exchange_groups: Option<&'a [String]>,
    skip_cert_verify: bool,
    ech_enabled: bool,
    ech_config: Option<&'a str>,
    ech_config_path: Option<&'a str>,
    reality_public_key: Option<&'a str>,
    reality_short_id: Option<&'a str>,
    reality_spider_x: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reality_mldsa65_verify: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reality_cipher_suites: Option<&'a [String]>,
    flow: Option<&'a str>,
    network: Option<&'a str>,
    ws_path: Option<&'a str>,
    ws_host: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ws_headers: Option<&'a BTreeMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ws_max_early_data: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ws_early_data_header: Option<&'a str>,
    grpc_service: Option<&'a str>,
    hy2_auth: Option<&'a str>,
    hy2_obfs: Option<&'a str>,
    hy2_up_mbps: Option<u32>,
    hy2_down_mbps: Option<u32>,
    hy2_port_hopping: Option<&'a str>,
    hy2_hop_interval: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hy2_hop_interval_max: Option<u64>,
    tls_pin_sha256: Option<&'a str>,
    hy2_init_stream_recv_window: Option<u64>,
    hy2_init_conn_recv_window: Option<u64>,
    hy2_disable_mtu_discovery: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    quic_disable_mtu_discovery: Option<bool>,
    quic_mtu: Option<u16>,
    tuic_uuid: Option<&'a str>,
    tuic_password: Option<&'a str>,
    tuic_congestion: Option<&'a str>,
    tuic_alpn: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tuic_udp_relay_mode: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tuic_zero_rtt: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tuic_heartbeat_interval: Option<u64>,
    tuic_init_stream_recv_window: Option<u64>,
    tuic_init_conn_recv_window: Option<u64>,
    juicity_uuid: Option<&'a str>,
    juicity_password: Option<&'a str>,
    anytls_password: Option<&'a str>,
    anytls_min_idle_session: Option<usize>,
    anytls_idle_session_check_interval: Option<u64>,
    anytls_idle_session_timeout: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    anytls_padding_scheme: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    anytls_disable_reuse: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    snell_psk: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    snell_version: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    snell_cipher: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    snell_userkey: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    snell_mode: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    snell_reuse: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    snell_obfs: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    snell_obfs_host: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    snell_obfs_uri: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    snell_quic_proxy: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    http_headers: Option<&'a BTreeMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    http_version: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    http_resolve_hostname: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    naive_headers: Option<&'a BTreeMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    naive_insecure_concurrency: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    naive_padding: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    shadowtls_version: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    shadowtls_strict_mode: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wg_private_key: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wg_public_key: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wg_preshared_key: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wg_local_address: Option<&'a [String]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wg_mtu: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wg_reserved: Option<[u8; 3]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wg_persistent_keepalive: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    masque_local_address: Option<&'a [String]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    masque_path: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    masque_headers: Option<&'a BTreeMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    masque_version: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    masque_disable_version_fallback: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    masque_mtu: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    masque_congestion: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    masque_warp: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    masque_private_key: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    masque_peer_public_key: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hops: Option<&'a [String]>,
    mark: Option<u32>,
    tags: &'a [String],
    subscription_id: Option<uuid::Uuid>,
    group_id: Option<uuid::Uuid>,
    created_at: chrono::DateTime<chrono::Utc>,
    updated_at: chrono::DateTime<chrono::Utc>,
}

impl<'a> WireOptions<'a> {
    fn set_tls(&mut self, tls: &'a TlsOptions) {
        self.tls = tls.enabled;
        self.sni = tls.sni.as_deref();
        self.tls_alpn = (!tls.alpn.is_empty()).then_some(tls.alpn.as_slice());
        self.tls_key_exchange_groups =
            (!tls.key_exchange_groups.is_empty()).then_some(tls.key_exchange_groups.as_slice());
        self.skip_cert_verify = tls.skip_cert_verify;
        self.ech_enabled = tls.ech_enabled;
        self.ech_config = tls.ech_config.as_deref();
        self.ech_config_path = tls.ech_config_path.as_deref();
        self.reality_public_key = tls.reality_public_key.as_deref();
        self.reality_short_id = tls.reality_short_id.as_deref();
        self.reality_spider_x = tls.reality_spider_x.as_deref();
        self.reality_mldsa65_verify = tls.reality_mldsa65_verify.as_deref();
        self.reality_cipher_suites =
            (!tls.reality_cipher_suites.is_empty()).then_some(tls.reality_cipher_suites.as_slice());
        self.tls_pin_sha256 = tls.pin_sha256.as_deref();
    }

    fn set_transport(&mut self, transport: &'a StreamTransportOptions) {
        self.transport = &transport.transport;
        self.ws_path = transport.ws_path.as_deref();
        self.ws_host = transport.ws_host.as_deref();
        self.ws_headers = (!transport.ws_headers.is_empty()).then_some(&transport.ws_headers);
        self.ws_max_early_data =
            (transport.ws_max_early_data > 0).then_some(transport.ws_max_early_data);
        self.ws_early_data_header = transport.ws_early_data_header.as_deref();
        self.grpc_service = transport.grpc_service.as_deref();
        self.xhttp = transport.xhttp.as_ref();
        self.sudoku_mask = transport.sudoku_mask.as_ref();
    }

    fn from_node(node: &'a Node) -> Self {
        let mut wire = Self {
            id: node.id,
            name: &node.name,
            protocol: node.protocol(),
            address: &node.address,
            host: &node.host,
            port: node.port,
            vless_mode: (node.protocol() != NodeProtocol::VLess).then_some("legacy"),
            transport: "tcp",
            mark: node.mark,
            tags: &node.tags,
            subscription_id: node.subscription_id,
            group_id: node.group_id,
            created_at: node.created_at,
            updated_at: node.updated_at,
            ..Self::default()
        };
        match &node.outbound {
            OutboundConfig::Shadowsocks(config) => {
                wire.password = config.password.as_deref();
                wire.encryption = config.encryption.as_deref();
                wire.plugin = config.plugin.as_deref();
                wire.plugin_opts = config.plugin_opts.as_deref();
                wire.network = config.network.as_deref();
                wire.udp_over_tcp = config.udp_over_tcp.then_some(true);
                wire.multiplex = config
                    .multiplex
                    .enabled
                    .then_some(WireMultiplex::Stream(&config.multiplex));
                wire.set_transport(&config.transport);
                wire.set_tls(&config.tls);
            }
            OutboundConfig::Trojan(config) => {
                wire.username = config.password.as_deref();
                wire.password = config.password.as_deref();
                wire.network = config.network.as_deref();
                if let Some(ss) = &config.shadowsocks {
                    wire.trojan_ss_method = Some(&ss.method);
                    wire.trojan_ss_password = Some(&ss.password);
                }
                wire.multiplex = config
                    .multiplex
                    .enabled
                    .then_some(WireMultiplex::Stream(&config.multiplex));
                wire.set_transport(&config.transport);
                wire.set_tls(&config.tls);
            }
            OutboundConfig::Vmess(config) => {
                wire.password = config.uuid.as_deref();
                wire.encryption = config.encryption.as_deref();
                wire.network = config.network.as_deref();
                wire.udp_over_tcp = config.udp_over_tcp.then_some(true);
                wire.packet_encoding =
                    config
                        .packet_encoding
                        .as_deref()
                        .map(|encoding| match encoding {
                            "xudp" => VlessUdpEncoding::Xudp,
                            _ => VlessUdpEncoding::Native,
                        });
                wire.multiplex = config
                    .multiplex
                    .enabled
                    .then_some(WireMultiplex::Stream(&config.multiplex));
                wire.set_transport(&config.transport);
                wire.set_tls(&config.tls);
            }
            OutboundConfig::Vless(config) => {
                wire.username = config.uuid.as_deref();
                wire.password = config.uuid.as_deref();
                wire.encryption = config.encryption.as_deref();
                wire.packet_encoding = Some(config.udp_encoding);
                wire.multiplex = Some(WireMultiplex::Vless(&config.multiplex));
                wire.flow = config.wire_flow();
                wire.network = config.network.as_deref();
                wire.set_transport(&config.transport);
                wire.set_tls(&config.tls);
            }
            OutboundConfig::Socks5(config) => {
                wire.username = config.username.as_deref();
                wire.password = config.password.as_deref();
                wire.udp_over_tcp = config.udp_over_tcp.then_some(true);
                wire.sudoku_mask = config.sudoku_mask.as_ref();
            }
            OutboundConfig::Hysteria2(config) => {
                wire.username = config.auth.as_deref();
                wire.password = config.auth.as_deref();
                wire.hy2_auth = config.auth.as_deref();
                wire.hy2_obfs = config.obfs.as_deref();
                wire.hy2_up_mbps = config.up_mbps;
                wire.hy2_down_mbps = config.down_mbps;
                wire.hy2_port_hopping = config.port_hopping.as_deref();
                wire.hy2_hop_interval = config.hop_interval;
                wire.hy2_hop_interval_max = config.hop_interval_max;
                wire.hy2_init_stream_recv_window = config.init_stream_recv_window;
                wire.hy2_init_conn_recv_window = config.init_conn_recv_window;
                wire.hy2_disable_mtu_discovery = config.quic.disable_mtu_discovery.then_some(true);
            }
            OutboundConfig::Tuic(config) => {
                wire.username = config.uuid.as_deref();
                wire.password = config.password.as_deref();
                wire.tuic_uuid = config.uuid.as_deref();
                wire.tuic_password = config.password.as_deref();
                wire.tuic_congestion = config.congestion.as_deref();
                wire.tuic_alpn = config.alpn.as_deref();
                wire.tuic_udp_relay_mode = config.udp_relay_mode.as_deref();
                wire.tuic_zero_rtt = config.zero_rtt.then_some(true);
                wire.tuic_heartbeat_interval = config.heartbeat_interval;
                wire.tuic_init_stream_recv_window = config.init_stream_recv_window;
                wire.tuic_init_conn_recv_window = config.init_conn_recv_window;
            }
            OutboundConfig::Juicity(config) => {
                wire.username = config.uuid.as_deref();
                wire.password = config.password.as_deref();
                wire.juicity_uuid = config.uuid.as_deref();
                wire.juicity_password = config.password.as_deref();
            }
            OutboundConfig::AnyTls(config) => {
                wire.username = config.password.as_deref();
                wire.password = config.password.as_deref();
                wire.anytls_password = config.password.as_deref();
                wire.network = config.network.as_deref();
                wire.anytls_min_idle_session = config.min_idle_session;
                wire.anytls_idle_session_check_interval = config.idle_session_check_interval;
                wire.anytls_idle_session_timeout = config.idle_session_timeout;
                wire.anytls_padding_scheme = config.padding_scheme.as_deref();
                wire.anytls_disable_reuse = config.disable_reuse.then_some(true);
                wire.set_tls(&config.tls);
            }
            OutboundConfig::Snell(config) => {
                wire.password = config.psk.as_deref();
                wire.snell_psk = config.psk.as_deref();
                wire.snell_version = config.version;
                wire.snell_cipher = config.cipher.as_deref();
                wire.snell_userkey = config.userkey.as_deref();
                wire.snell_mode = config.mode.as_deref();
                wire.snell_reuse = config.reuse;
                wire.snell_obfs = config.obfs.as_deref();
                wire.snell_obfs_host = config.obfs_host.as_deref();
                wire.snell_obfs_uri = config.obfs_uri.as_deref();
                wire.snell_quic_proxy = config.quic_proxy.then_some(true);
                wire.network = config.network.as_deref();
                wire.sudoku_mask = config.sudoku_mask.as_ref();
            }
            OutboundConfig::Http(config) => {
                wire.username = config.username.as_deref();
                wire.password = config.password.as_deref();
                wire.http_headers = (!config.headers.is_empty()).then_some(&config.headers);
                wire.http_version = config.http_version.as_deref();
                wire.http_resolve_hostname = config.resolve_hostname.then_some(true);
                wire.sudoku_mask = config.sudoku_mask.as_ref();
                wire.set_tls(&config.tls);
            }
            OutboundConfig::Naive(config) => {
                wire.username = config.username.as_deref();
                wire.password = config.password.as_deref();
                wire.naive_headers = (!config.headers.is_empty()).then_some(&config.headers);
                wire.naive_insecure_concurrency = config.insecure_concurrency;
                wire.naive_padding = config.padding;
                wire.udp_over_tcp = config.udp_over_tcp.then_some(true);
                wire.set_tls(&config.tls);
            }
            OutboundConfig::ShadowTls(config) => {
                wire.password = config.password.as_deref();
                wire.shadowtls_version = config.version;
                wire.shadowtls_strict_mode = config.strict_mode.then_some(true);
                wire.set_tls(&config.tls);
            }
            OutboundConfig::WireGuard(config) => {
                wire.wg_private_key = config.private_key.as_deref();
                wire.wg_public_key = config.public_key.as_deref();
                wire.wg_preshared_key = config.preshared_key.as_deref();
                wire.wg_local_address =
                    (!config.local_address.is_empty()).then_some(&config.local_address);
                wire.wg_mtu = config.mtu;
                wire.wg_reserved = config.reserved;
                wire.wg_persistent_keepalive = config.persistent_keepalive;
                wire.network = config.network.as_deref();
            }
            OutboundConfig::Masque(config) => {
                wire.username = config.username.as_deref();
                wire.password = config.password.as_deref();
                wire.masque_local_address =
                    (!config.local_address.is_empty()).then_some(&config.local_address);
                wire.masque_path = config.path.as_deref();
                wire.masque_headers = (!config.headers.is_empty()).then_some(&config.headers);
                wire.masque_version = config.version;
                wire.masque_disable_version_fallback =
                    config.disable_version_fallback.then_some(true);
                wire.masque_mtu = config.mtu;
                wire.masque_congestion = config.congestion.as_deref();
                wire.masque_warp = config.warp.then_some(true);
                wire.masque_private_key = config.private_key.as_deref();
                wire.masque_peer_public_key = config.peer_public_key.as_deref();
                wire.network = config.network.as_deref();
                wire.set_tls(&config.tls);
            }
            OutboundConfig::Chain(config) => wire.hops = Some(&config.hops),
            OutboundConfig::Direct | OutboundConfig::Block | OutboundConfig::Tailscale => {}
        }
        if let Some(quic) = node.quic() {
            wire.quic_mtu = quic.mtu;
            wire.quic_disable_mtu_discovery = quic.disable_mtu_discovery.then_some(true);
            wire.set_tls(&quic.tls);
        }
        wire
    }
}

impl Serialize for Node {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        WireOptions::from_node(self).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Node {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let mut diagnostics = Vec::new();
        let result = NodeSeed {
            diagnostics: &mut diagnostics,
            source: DiagnosticSources::new(None).root(),
            setting: SettingPath::new("nodes"),
        }
        .deserialize(deserializer);
        report_detailed_diagnostics(&diagnostics);
        result
    }
}

/// Data-only serde adapter; the enclosing Config/Node attempt owns terminal reporting.
pub struct NodeSeed<'a> {
    pub diagnostics: &'a mut Vec<DetailedDiagnostic>,
    pub source: SourceRef,
    pub setting: SettingPath,
}

/// Crate-private variant used by the detailed structured loaders. It leaves the
/// decoder error intact until the format-specific owner has captured location
/// metadata and replaced the public error with a redacted terminal.
pub(crate) struct RawNodeSeed<'a> {
    pub diagnostics: &'a mut Vec<DetailedDiagnostic>,
    pub source: SourceRef,
    pub setting: SettingPath,
    pub record_semantic: bool,
}

impl<'de> DeserializeSeed<'de> for NodeSeed<'_> {
    type Value = Node;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Node, D::Error> {
        RawNodeSeed {
            diagnostics: self.diagnostics,
            source: self.source,
            setting: self.setting,
            record_semantic: false,
        }
        .deserialize(deserializer)
        .map_err(|_| D::Error::custom("invalid node fields"))
    }
}

impl<'de> DeserializeSeed<'de> for RawNodeSeed<'_> {
    type Value = Node;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Node, D::Error> {
        let RawNodeSeed {
            diagnostics,
            source,
            setting,
            record_semantic,
        } = self;
        let flat = FlatNode::deserialize(deserializer)?;
        flat.into_node(diagnostics, &source, &setting)
            .map_err(|mut error| {
                if record_semantic {
                    error.diagnostic.entry_index =
                        setting.0.iter().find_map(|segment| match segment {
                            crate::diagnostic::SettingSegment::Index(index) => Some(*index),
                            _ => None,
                        });
                    diagnostics.push(*error.diagnostic);
                }
                D::Error::custom("invalid node fields")
            })
    }
}
