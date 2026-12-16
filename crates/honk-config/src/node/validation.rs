use std::collections::HashMap;

use crate::diagnostic::{DiagnosticSources, SafeValue, SettingPath, SourceRef};
use crate::error::{DetailedConfigError, ErrorCategory};
use crate::node::{Node, OutboundConfig};
use crate::options::vocab::{
    optional_flow, packet_network, parse_port_hopping, vmess_cipher, xhttp_stream_transport,
};
use crate::types::NodeProtocol;
/// Bound chain length to limit per-connection handshake work.
pub const MAX_CHAIN_HOPS: usize = 4;

pub(super) fn semantic_error(
    source: &SourceRef,
    setting: SettingPath,
    message: &'static str,
) -> crate::error::DetailedConfigError {
    crate::error::DetailedConfigError::new(
        crate::error::ErrorCategory::Validation,
        "invalid-config-value",
        source.clone(),
        setting,
        message,
    )
}

#[derive(Debug)]
pub(super) struct ValidationFailure {
    field: Option<&'static str>,
    message: &'static str,
}

impl ValidationFailure {
    pub(super) fn new(field: Option<&'static str>, message: &'static str) -> Self {
        Self { field, message }
    }

    pub(super) fn into_detailed(
        self,
        source: SourceRef,
        mut setting: SettingPath,
    ) -> DetailedConfigError {
        if let Some(field) = self.field {
            setting = setting.field(field);
        }
        DetailedConfigError::new(
            ErrorCategory::Validation,
            "invalid-config-value",
            source,
            setting,
            self.message,
        )
    }

    fn at_node(self) -> DetailedConfigError {
        self.into_detailed(
            DiagnosticSources::new(None).root(),
            SettingPath::new("nodes"),
        )
    }

    pub(super) fn into_legacy(self) -> crate::ConfigError {
        self.at_node().into_legacy()
    }
}

impl Node {
    /// Build a chain from admitted physical nodes, entry first. A registry
    /// still verifies the binding against the full snapshot it receives.
    pub fn chain_from_nodes(name: &str, hops: &[&Self]) -> Result<Self, DetailedConfigError> {
        validate_chain_length(hops.len()).map_err(ValidationFailure::at_node)?;
        let mut node = Self::chain(name, hops.iter().map(|hop| hop.name.clone()).collect());
        node.validate_detailed()?;
        for (index, &hop) in hops.iter().enumerate() {
            validate_chain_hop_target(hop, index)
                .map_err(|message| chain_hop_error(0, index, "unsupported-chain-hop", message))?;
            validate_node_declarations(std::slice::from_ref(hop))?;
            if hops[..index].iter().any(|&earlier| {
                !std::ptr::eq(earlier, hop) && (earlier.name == hop.name || earlier.id == hop.id)
            }) {
                return Err(chain_hop_error(
                    0,
                    index,
                    "ambiguous-chain-hop-reference",
                    "supplied physical nodes share a hop name or ID",
                ));
            }
        }
        node.bind_chain(hops.iter().map(|hop| hop.id).collect());
        Ok(node)
    }

    /// Validate intrinsic node settings through the legacy error API.
    pub fn validate(&self) -> Result<(), crate::ConfigError> {
        self.validate_inner()
            .map_err(ValidationFailure::into_legacy)
    }

    pub(crate) fn validate_detailed(&self) -> Result<(), DetailedConfigError> {
        self.validate_inner().map_err(ValidationFailure::at_node)
    }

    pub(crate) fn validate_detailed_at(
        &self,
        source: &SourceRef,
        setting: &SettingPath,
    ) -> Result<(), DetailedConfigError> {
        self.validate_inner()
            .map_err(|error| error.into_detailed(source.clone(), setting.clone()))
    }

    fn validate_inner(&self) -> Result<(), ValidationFailure> {
        let invalid = ValidationFailure::new;
        if matches!(
            self.outbound,
            OutboundConfig::Direct | OutboundConfig::Block
        ) {
            let (name, id) = match self.outbound {
                OutboundConfig::Direct => ("direct", crate::config::DIRECT_NODE_ID),
                _ => ("block", crate::config::BLOCK_NODE_ID),
            };
            return if self.name == name
                && self.id == id
                && self.host.is_empty()
                && self.address.is_empty()
                && self.port == 0
            {
                Ok(())
            } else {
                Err(invalid(
                    None,
                    "node name and builtin identity must satisfy the protocol contract",
                ))
            };
        }
        if self.name.is_empty() {
            return Err(invalid(Some("name"), "node name must not be empty"));
        }
        // A tailscale node stands for its instance, which owns endpoints and dialing.
        if matches!(self.outbound, OutboundConfig::Tailscale) {
            return Ok(());
        }
        if let Some(hops) = self.chain_hops() {
            return self.validate_chain(hops);
        }
        if self.host().trim().is_empty()
            || self.port == 0
            || (self.host.is_empty() && self.address.matches(':').count() > 1)
        {
            return Err(invalid(
                None,
                "node requires an effective host and nonzero explicit port; address-only IPv6 is unsupported",
            ));
        }
        if let Some(transport) = self.transport() {
            xhttp_stream_transport(&transport.transport)
                .map_err(|message| invalid(Some("transport"), message))?;
        }
        if let Some(network) = self.network() {
            packet_network(network)
                .and_then(|network| network.ok_or("invalid packet network"))
                .map_err(|message| invalid(Some("network"), message))?;
        }
        self.dialer.validate()?;
        if self.dialer.detour.is_some()
            && matches!(
                self.protocol(),
                NodeProtocol::Direct
                    | NodeProtocol::Block
                    | NodeProtocol::Chain
                    | NodeProtocol::Tailscale
            )
        {
            return Err(invalid(
                Some("detour"),
                "detour is not supported on this outbound type",
            ));
        }
        if self
            .tls()
            .is_some_and(|tls| tls.sni.as_deref().is_some_and(|sni| sni.trim().is_empty()))
        {
            return Err(invalid(
                Some("sni"),
                "canonical TLS server name must not be empty",
            ));
        }
        let uuid = match &self.outbound {
            OutboundConfig::Vmess(config) => {
                if config.encryption.is_some() {
                    vmess_cipher(config.encryption.as_deref())
                        .and_then(|cipher| cipher.ok_or("unsupported VMess cipher"))
                        .map_err(|message| invalid(Some("encryption"), message))?;
                }
                if config.packet_encoding.is_some() {
                    if config.udp_over_tcp {
                        return Err(invalid(
                            Some("packet_encoding"),
                            "VMess packet_encoding conflicts with udp_over_tcp",
                        ));
                    }
                    crate::options::vocab::vmess_packet_encoding(config.packet_encoding.as_deref())
                        .and_then(|encoding| encoding.ok_or("unsupported VMess packet encoding"))
                        .map_err(|message| invalid(Some("packet_encoding"), message))?;
                }
                if config.multiplex.enabled && config.udp_over_tcp {
                    return Err(invalid(
                        Some("multiplex"),
                        "VMess multiplex and udp_over_tcp cannot both be enabled",
                    ));
                }
                if config.multiplex.enabled && config.packet_encoding.as_deref() == Some("xudp") {
                    return Err(invalid(
                        Some("multiplex"),
                        "VMess XUDP cannot combine with multiplex",
                    ));
                }
                if config.multiplex.enabled && config.transport.is_xhttp() {
                    return Err(invalid(
                        Some("multiplex"),
                        "VMess XHTTP cannot combine with multiplex",
                    ));
                }
                config.uuid.as_deref()
            }
            OutboundConfig::Vless(config) => {
                if let Some(flow) = config.flow.as_deref() {
                    optional_flow(Some(flow))
                        .and_then(|flow| flow.ok_or("unsupported VLESS flow"))
                        .map_err(|message| invalid(Some("flow"), message))?;
                    if !config.is_encrypted()
                        && !config.tls.enabled
                        && config.tls.reality_public_key.is_none()
                    {
                        return Err(invalid(Some("flow"), "VLESS flow requires TLS or REALITY"));
                    }
                }
                if config.encryption.as_deref().is_some_and(|value| {
                    let value = value.trim();
                    !value.is_empty()
                        && value != "none"
                        && !value.starts_with("mlkem768x25519plus.")
                }) {
                    return Err(invalid(Some("encryption"), "unsupported VLESS encryption"));
                }
                config.uuid.as_deref()
            }
            OutboundConfig::Trojan(config) => {
                if let Some(ss) = &config.shadowsocks {
                    ss.validate()
                        .map_err(|message| invalid(Some("trojan_ss_method"), message))?;
                }
                if config.multiplex.enabled && config.transport.is_xhttp() {
                    return Err(invalid(
                        Some("multiplex"),
                        "Trojan XHTTP cannot combine with multiplex",
                    ));
                }
                return self.validate_protocol_inner();
            }
            OutboundConfig::Tuic(config) => config.uuid.as_deref(),
            OutboundConfig::Shadowsocks(config) => {
                config
                    .validate_plugin()
                    .map_err(|message| invalid(Some("plugin_opts"), message))?;
                if config.transport.is_xhttp() {
                    return Err(invalid(
                        Some("transport"),
                        "Shadowsocks does not support XHTTP transport",
                    ));
                }
                if config.plugin.is_some()
                    && (config.tls.enabled
                        || !matches!(config.transport.transport.as_str(), "" | "tcp"))
                {
                    return Err(invalid(
                        Some("plugin"),
                        "Shadowsocks legacy plugin cannot combine with TLS or stream transport",
                    ));
                }
                if config.udp_over_tcp && config.multiplex.enabled {
                    return Err(invalid(
                        Some("multiplex"),
                        "Shadowsocks multiplex and udp_over_tcp cannot both be enabled",
                    ));
                }
                return self.validate_protocol_inner();
            }
            OutboundConfig::Socks5(config) => {
                if !config.version.is_v5() && config.udp_over_tcp {
                    return Err(invalid(
                        Some("udp_over_tcp"),
                        "SOCKS4/4a does not support udp_over_tcp",
                    ));
                }
                if !config.version.is_v5()
                    && config.password.as_deref().is_some_and(|p| !p.is_empty())
                {
                    return Err(invalid(
                        Some("password"),
                        "SOCKS4/4a supports username/userid only",
                    ));
                }
                return self.validate_protocol_inner();
            }
            OutboundConfig::Hysteria2(config) => {
                if config
                    .port_hopping
                    .as_deref()
                    .is_some_and(|spec| parse_port_hopping(spec).is_none())
                {
                    return Err(invalid(
                        Some("hy2_port_hopping"),
                        "hopping ports must be nonzero, valid ranges, and nonrepeating",
                    ));
                }
                if let Some(max) = config.hop_interval_max {
                    let min = config.hop_interval.unwrap_or(5);
                    if max < min {
                        return Err(invalid(
                            Some("hy2_hop_interval_max"),
                            "hop_interval_max must not be less than hop_interval",
                        ));
                    }
                }
                if let Some(kind) = config.obfs_kind() {
                    if !kind.eq_ignore_ascii_case("salamander")
                        && !kind.eq_ignore_ascii_case("gecko")
                    {
                        return Err(invalid(
                            Some("obfs"),
                            "hysteria2 obfs type must be salamander or gecko",
                        ));
                    }
                    if config
                        .obfs
                        .as_deref()
                        .map(str::trim)
                        .is_none_or(str::is_empty)
                    {
                        return Err(invalid(
                            Some("obfs"),
                            "hysteria2 obfs password must not be empty",
                        ));
                    }
                    if kind.eq_ignore_ascii_case("gecko") {
                        let min_sz = config.obfs_gecko_min_packet_size.unwrap_or(512);
                        let max_sz = config.obfs_gecko_max_packet_size.unwrap_or(1200);
                        if min_sz == 0 || min_sz > max_sz || max_sz > 2048 {
                            return Err(invalid(
                                Some("obfs"),
                                "hysteria2 gecko packet size range is invalid",
                            ));
                        }
                    }
                }
                if let Some(profile) = config.bbr_profile.as_deref() {
                    crate::options::vocab::hysteria2_bbr_profile(Some(profile))
                        .map_err(|msg| invalid(Some("bbr_profile"), msg))?;
                }
                return self.validate_protocol_inner();
            }
            OutboundConfig::Snell(config) => {
                let psk = config.psk.as_deref().unwrap_or("");
                if psk.trim().is_empty() {
                    return Err(invalid(Some("snell_psk"), "snell: psk is required"));
                }
                if let Some(v) = config.version
                    && !(3..=6).contains(&v)
                {
                    return Err(invalid(
                        Some("snell_version"),
                        "snell: version must be 3, 4, 5, or 6",
                    ));
                }
                if let Some(cipher) = &config.cipher {
                    crate::options::vocab::snell_cipher([cipher.as_str()])
                        .and_then(|normalized| normalized.ok_or("snell: cipher must not be empty"))
                        .map_err(|msg| invalid(Some("snell_cipher"), msg))?;
                    if config.version != Some(3) {
                        return Err(invalid(
                            Some("snell_cipher"),
                            "snell: cipher is only supported with version 3",
                        ));
                    }
                }
                if let Some(userkey) = &config.userkey
                    && (userkey.is_empty() || userkey.len() > 255)
                {
                    return Err(invalid(
                        Some("snell_userkey"),
                        "snell: userkey must be 1..=255 bytes",
                    ));
                }
                if config.mode.is_some() && config.version != Some(6) {
                    return Err(invalid(
                        Some("snell_mode"),
                        "snell: mode is only supported with version 6",
                    ));
                }
                if config.version.unwrap_or(4) == 3 && config.reuse == Some(true) {
                    return Err(invalid(
                        Some("snell_reuse"),
                        "snell: connection reuse requires version 4 or later",
                    ));
                }
                if let Some(obfs) = &config.obfs {
                    if !matches!(obfs.as_str(), "http" | "tls") {
                        return Err(invalid(
                            Some("snell_obfs"),
                            "snell: obfs mode must be http or tls",
                        ));
                    }
                    if config.version.unwrap_or(4) == 6 {
                        return Err(invalid(
                            Some("snell_obfs"),
                            "snell: obfs is not supported by snell v6",
                        ));
                    }
                }
                if config.obfs_host.is_some() && config.obfs.is_none() {
                    return Err(invalid(
                        Some("snell_obfs_host"),
                        "snell: obfs_host requires obfs",
                    ));
                }
                if let Some(host) = &config.obfs_host
                    && !super::is_valid_obfs_host(host)
                {
                    return Err(invalid(Some("snell_obfs_host"), "snell: invalid obfs host"));
                }
                if let Some(uri) = &config.obfs_uri {
                    if config.obfs.as_deref() != Some("http") {
                        return Err(invalid(
                            Some("snell_obfs_uri"),
                            "snell: obfs_uri requires obfs = http",
                        ));
                    }
                    if !super::is_valid_obfs_uri(uri) {
                        return Err(invalid(
                            Some("snell_obfs_uri"),
                            "snell: invalid obfs URI (must start with '/' and omit control/whitespace)",
                        ));
                    }
                }
                if config.quic_proxy && config.version.unwrap_or(4) < 5 {
                    return Err(invalid(
                        Some("snell_quic_proxy"),
                        "snell: quic_proxy requires version 5 or above",
                    ));
                }
                return self.validate_protocol_inner();
            }
            _ => return self.validate_protocol_inner(),
        };
        let uuid = uuid.ok_or_else(|| invalid(None, "protocol requires a valid UUID"))?;
        uuid::Uuid::parse_str(uuid).map_err(|_| invalid(None, "protocol requires a valid UUID"))?;
        self.validate_protocol_inner()
    }

    /// A chain owns no endpoint; its hop names bind after source assembly.
    fn validate_chain(&self, hops: &[String]) -> Result<(), ValidationFailure> {
        let invalid = ValidationFailure::new;
        if !self.host.is_empty() || !self.address.is_empty() || self.port != 0 {
            return Err(invalid(None, "chain node must not set an address or port"));
        }
        validate_chain_length(hops.len())?;
        if hops.iter().any(|hop| hop.trim().is_empty()) {
            return Err(invalid(Some("hops"), "chain hop names must not be empty"));
        }
        if hops.contains(&self.name) {
            return Err(invalid(
                Some("hops"),
                "chain node must not use itself as a hop",
            ));
        }
        Ok(())
    }

    pub fn validate_protocol(&self) -> Result<(), crate::ConfigError> {
        self.validate_protocol_inner()
            .map_err(ValidationFailure::into_legacy)
    }

    fn validate_protocol_inner(&self) -> Result<(), ValidationFailure> {
        if let Some(mux) = self.multiplex() {
            mux.validate()
                .map_err(|message| ValidationFailure::new(Some("multiplex"), message))?;
        }
        if let Some(transport) = self.transport() {
            transport
                .check()
                .map_err(|(field, message)| ValidationFailure::new(Some(field), message))?;
        }
        if let Some(config) = self.vless() {
            config.validate_fields()?;
        }
        if let OutboundConfig::Tuic(config) = &self.outbound {
            if config.udp_over_stream && config.udp_relay_mode.is_some() {
                return Err(ValidationFailure::new(
                    Some("tuic_udp_over_stream"),
                    "tuic: udp_over_stream cannot combine with udp_relay_mode",
                ));
            }
            if let Some(mode) = config.udp_relay_mode.as_deref()
                && !matches!(mode, "native" | "quic")
            {
                return Err(ValidationFailure::new(
                    Some("tuic_udp_relay_mode"),
                    "tuic: udp_relay_mode must be native or quic",
                ));
            }
            if config.heartbeat_interval == Some(0) {
                return Err(ValidationFailure::new(
                    Some("tuic_heartbeat_interval"),
                    "tuic: heartbeat interval must be positive",
                ));
            }
        }
        if let OutboundConfig::AnyTls(config) = &self.outbound
            && let Some(scheme) = config.padding_scheme.as_deref()
        {
            validate_anytls_padding_scheme(scheme)
                .map_err(|msg| ValidationFailure::new(Some("anytls_padding_scheme"), msg))?;
        }
        if let OutboundConfig::Http(config) = &self.outbound {
            config
                .check()
                .map_err(|(field, message)| ValidationFailure::new(Some(field), message))?;
        }
        if let OutboundConfig::Naive(config) = &self.outbound {
            config
                .check()
                .map_err(|(field, message)| ValidationFailure::new(Some(field), message))?;
        }
        if let OutboundConfig::ShadowTls(config) = &self.outbound {
            if config.effective_version() != 3 {
                return Err(ValidationFailure::new(
                    Some("shadowtls_version"),
                    "only ShadowTLS version 3 is supported",
                ));
            }
            if config
                .password
                .as_deref()
                .is_none_or(|password| password.trim().is_empty())
            {
                return Err(ValidationFailure::new(
                    Some("password"),
                    "ShadowTLS requires non-empty password",
                ));
            }
        }
        if let OutboundConfig::WireGuard(config) = &self.outbound {
            if config
                .private_key
                .as_deref()
                .and_then(super::decode_wireguard_key)
                .is_none()
            {
                return Err(ValidationFailure::new(
                    Some("wg_private_key"),
                    "WireGuard requires a valid 32-byte base64 private_key",
                ));
            }
            if config
                .public_key
                .as_deref()
                .and_then(super::decode_wireguard_key)
                .is_none()
            {
                return Err(ValidationFailure::new(
                    Some("wg_public_key"),
                    "WireGuard requires a valid 32-byte base64 peer public_key",
                ));
            }
            if let Some(psk) = config.preshared_key.as_deref()
                && super::decode_wireguard_key(psk).is_none()
            {
                return Err(ValidationFailure::new(
                    Some("wg_preshared_key"),
                    "WireGuard preshared_key must decode to 32 bytes",
                ));
            }
            if config.local_address.is_empty()
                || config
                    .local_address
                    .iter()
                    .any(|addr| super::parse_wireguard_local_ip(addr).is_none())
            {
                return Err(ValidationFailure::new(
                    Some("wg_local_address"),
                    "WireGuard requires at least one valid local_address IP/CIDR",
                ));
            }
            if config.mtu.is_some_and(|mtu| mtu < 576) {
                return Err(ValidationFailure::new(
                    Some("wg_mtu"),
                    "WireGuard mtu must be at least 576",
                ));
            }
        }
        if let OutboundConfig::Masque(config) = &self.outbound {
            config
                .check()
                .map_err(|(field, message)| ValidationFailure::new(Some(field), message))?;
        }
        if let OutboundConfig::Shadowsocks(config) = &self.outbound
            && matches!(
                config.resolve_plugin(),
                Ok(super::ShadowsocksPlugin::ShadowTls(_))
            )
            && (config.tls.enabled || !matches!(config.transport.transport.as_str(), "" | "tcp"))
        {
            return Err(ValidationFailure::new(
                Some("plugin"),
                "Shadowsocks shadow-tls plugin cannot combine with TLS or non-tcp transport",
            ));
        }
        let quic_stream = self
            .transport()
            .is_some_and(|transport| transport.transport == "quic");
        if quic_stream {
            if self.vless().is_some_and(|vless| vless.is_vision()) {
                return Err(ValidationFailure::new(
                    Some("transport"),
                    "VLESS Vision cannot combine with QUIC transport",
                ));
            }
            if let OutboundConfig::Shadowsocks(config) = &self.outbound
                && !matches!(config.resolve_plugin(), Ok(super::ShadowsocksPlugin::None))
            {
                return Err(ValidationFailure::new(
                    Some("plugin"),
                    "Shadowsocks plugins cannot combine with QUIC transport",
                ));
            }
        }
        let Some(tls) = self.tls() else { return Ok(()) };
        tls.validate_alpn()?;
        tls.validate_key_exchange_groups()?;
        tls.validate_fragment()?;
        tls.validate_client_options()?;
        let reality = tls
            .effective_reality_public_key()
            .map_err(|message| ValidationFailure::new(Some("reality_public_key"), message))?
            .is_some();
        if quic_stream && reality {
            return Err(ValidationFailure::new(
                Some("reality_public_key"),
                "QUIC transport cannot combine with REALITY",
            ));
        }
        if !tls.key_exchange_groups.is_empty() {
            if reality || (!self.uses_tls() && !self.uses_quic_transport()) {
                return Err(ValidationFailure::new(
                    Some("tls_key_exchange_groups"),
                    "TLS key_exchange_groups requires enabled non-REALITY TLS or QUIC",
                ));
            }
            if tls.requires_hybrid_key_exchange()
                && self.vless().is_some_and(|vless| vless.is_vision())
            {
                return Err(ValidationFailure::new(
                    Some("tls_key_exchange_groups"),
                    "hybrid-only TLS key_exchange_groups cannot combine with VLESS Vision",
                ));
            }
        }
        if reality
            && matches!(
                self.protocol(),
                NodeProtocol::SS
                    | NodeProtocol::Http
                    | NodeProtocol::Naive
                    | NodeProtocol::ShadowTls
                    | NodeProtocol::Masque
            )
        {
            return Err(ValidationFailure::new(
                Some("reality_public_key"),
                "this protocol does not support REALITY",
            ));
        }
        tls.validate_reality()?;
        if !self.uses_tls()
            && !reality
            && (tls.ech_enabled || tls.ech_config.is_some() || tls.ech_config_path.is_some())
        {
            return Err(ValidationFailure::new(
                Some("ech_config"),
                "ECH requires enabled TLS",
            ));
        }
        if let Some(encoded) = tls.ech_config.as_deref() {
            super::decode_and_validate_ech_config_list(encoded)
                .map_err(|msg| ValidationFailure::new(Some("ech_config"), msg))?;
        }
        if self.is_xhttp() {
            if let Some(view) = self.xhttp_download_view() {
                view.validate_inner()
                    .map_err(|failure| ValidationFailure::new(Some("xhttp"), failure.message))?;
            }
            if tls.alpn.is_empty() {
                return Ok(());
            }
            if tls.alpn.iter().any(|protocol| protocol == "h3") && (!tls.enabled || reality) {
                return Err(ValidationFailure::new(
                    Some("tls_alpn"),
                    "XHTTP H3 requires enabled non-REALITY TLS",
                ));
            }
            return tls
                .check_xhttp_alpn()
                .map_err(|message| ValidationFailure::new(Some("tls_alpn"), message));
        }
        if tls.alpn.is_empty() {
            return Ok(());
        }
        let raw_tcp = self.anytls().is_some()
            || self.http().is_some()
            || self.naive().is_some()
            || self.shadow_tls().is_some()
            || self.masque().is_some()
            || self.transport().is_some_and(|transport| {
                matches!(transport.transport.as_str(), "" | "tcp" | "quic")
            });
        if (!tls.enabled && !quic_stream) || reality || !raw_tcp {
            return Err(ValidationFailure::new(
                Some("tls_alpn"),
                "TLS ALPN requires enabled non-REALITY raw TCP TLS",
            ));
        }
        if self.masque().is_some()
            && !tls
                .alpn
                .iter()
                .all(|protocol| matches!(protocol.as_str(), "h3" | "h2" | "http/1.1"))
        {
            return Err(ValidationFailure::new(
                Some("tls_alpn"),
                "MASQUE tls_alpn entries must be h3, h2, or http/1.1",
            ));
        }
        Ok(())
    }
}

fn validate_anytls_padding_scheme(raw: &str) -> Result<(), &'static str> {
    let mut stop = None;
    let mut packet0 = None;
    for line in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let Some((key, value)) = line.split_once('=') else {
            return Err("anytls: padding_scheme lines must be key=value");
        };
        let (key, value) = (key.trim(), value.trim());
        if key == "stop" {
            stop = Some(match value.parse::<i64>() {
                Ok(-1) => u32::MAX,
                Ok(n) => u32::try_from(n)
                    .map_err(|_| "anytls: padding_scheme stop must be an unsigned integer or -1")?,
                Err(_) => {
                    return Err("anytls: padding_scheme stop must be an unsigned integer or -1");
                }
            });
        } else if key == "0" {
            packet0 = Some(value);
        }
    }
    if stop.is_none() {
        return Err("anytls: padding_scheme requires stop=<count>");
    }
    if packet0.is_some_and(|v| v.split(',').next().is_some_and(|p| p.trim() == "c")) {
        return Err("anytls: padding_scheme packet 0 cannot start with check mark");
    }
    Ok(())
}

fn validate_chain_length(length: usize) -> Result<(), ValidationFailure> {
    if length < 2 {
        Err(ValidationFailure::new(
            Some("hops"),
            "chain node needs at least two hops",
        ))
    } else if length > MAX_CHAIN_HOPS {
        Err(ValidationFailure::new(
            Some("hops"),
            "chain node allows at most four hops",
        ))
    } else {
        Ok(())
    }
}

fn validate_chain_hop_target(node: &Node, index: usize) -> Result<(), &'static str> {
    match node.outbound {
        OutboundConfig::Direct | OutboundConfig::Block | OutboundConfig::Tailscale => {
            Err("chain hop must be a proxy node, not a builtin")
        }
        OutboundConfig::Chain(_) => Err("chain hop must not be another chain"),
        _ if index > 0 && !node.supports_tunneled_dial() => {
            Err("chain hop after the first must support tunneled dial")
        }
        _ => Ok(()),
    }
}

fn chain_hop_error(
    node_index: usize,
    hop_index: usize,
    code: &'static str,
    message: &'static str,
) -> DetailedConfigError {
    let mut error = collection_error(node_index, code, message);
    error.diagnostic.setting = SettingPath::new("nodes")
        .index(node_index + 1)
        .field("hops")
        .index(hop_index + 1);
    error
}

fn collection_error(
    index: usize,
    code: &'static str,
    message: &'static str,
) -> DetailedConfigError {
    let ordinal = index + 1;
    let mut error = DetailedConfigError::new(
        ErrorCategory::Validation,
        code,
        DiagnosticSources::new(None).root(),
        SettingPath::new("nodes").index(ordinal),
        message,
    );
    error.diagnostic.value = SafeValue::Ordinal(ordinal);
    error.diagnostic.entry_index = Some(ordinal);
    error
}

fn validate_node_declarations(nodes: &[Node]) -> Result<(), DetailedConfigError> {
    for (index, node) in nodes.iter().enumerate() {
        if node.chain_hops().is_none() && node.id.is_nil() {
            return Err(collection_error(
                index,
                "nil-node-id",
                "node ID must not be nil",
            ));
        }
    }
    for (index, node) in nodes.iter().enumerate() {
        if let Err(error) = node.validate_inner() {
            let ordinal = index + 1;
            let mut error = error.into_detailed(
                DiagnosticSources::new(None).root(),
                SettingPath::new("nodes").index(ordinal),
            );
            error.diagnostic.value = SafeValue::Ordinal(ordinal);
            error.diagnostic.entry_index = Some(ordinal);
            return Err(error);
        }
    }
    for (index, node) in nodes.iter().enumerate() {
        if matches!(
            node.outbound,
            OutboundConfig::Direct
                | OutboundConfig::Block
                | OutboundConfig::Chain(_)
                | OutboundConfig::Tailscale
        ) {
            continue;
        }
        if node.id != node.derive_id() {
            return Err(collection_error(
                index,
                "noncanonical-node-id",
                "node ID does not match canonical identity",
            ));
        }
    }
    Ok(())
}

fn validate_unique_node_ids(
    nodes: &[Node],
    include_chains: bool,
) -> Result<(), DetailedConfigError> {
    if nodes.len() > 1 {
        let mut ids = HashMap::with_capacity(nodes.len());
        for (index, node) in nodes.iter().enumerate() {
            if !include_chains && node.chain_hops().is_some() {
                continue;
            }
            if let Some(first) = ids.insert(node.id, index) {
                let mut error = collection_error(
                    index,
                    "duplicate-node-id",
                    "node ID duplicates another node",
                );
                error.diagnostic.related_indices.push(first + 1);
                return Err(error);
            }
        }
    }
    Ok(())
}

/// Validate partial sources before their chain hops are available.
pub fn validate_partial_node_collection(nodes: &[Node]) -> Result<(), DetailedConfigError> {
    validate_node_declarations(nodes)?;
    validate_unique_node_ids(nodes, false)
}

/// Verify canonical physical IDs and chain bindings against this exact snapshot.
pub fn validate_node_collection(nodes: &[Node]) -> Result<(), DetailedConfigError> {
    validate_node_declarations(nodes)?;
    visit_resolved_chains(nodes, |index, hops| {
        let node = &nodes[index];
        if node.resolved_chain_hops() != Some(hops) {
            return Err(collection_error(
                index,
                "invalid-chain-binding",
                "chain binding does not match the assembled hops",
            ));
        }
        if node.id != node.derive_id() {
            return Err(collection_error(
                index,
                "noncanonical-node-id",
                "node ID does not match canonical identity",
            ));
        }
        Ok(())
    })?;
    visit_resolved_detours(nodes, |index, hops| {
        let node = &nodes[index];
        if node.resolved_detour_hops() != Some(hops) {
            return Err(collection_error(
                index,
                "invalid-detour-binding",
                "detour binding does not match the assembled hops",
            ));
        }
        Ok(())
    })?;
    validate_unique_node_ids(nodes, true)
}

/// Bind the final IDs and return the previous IDs of changed chains, in node order.
pub(crate) fn bind_node_collection(
    nodes: &mut [Node],
) -> Result<Vec<(usize, uuid::Uuid)>, DetailedConfigError> {
    validate_node_declarations(nodes)?;
    let mut bindings = Vec::new();
    visit_resolved_chains(nodes, |index, hops| {
        let node = &nodes[index];
        if node.resolved_chain_hops() != Some(hops) || node.id != node.derive_id() {
            bindings.push((index, std::sync::Arc::from(hops)));
        }
        Ok(())
    })?;
    let mut detour_bindings = Vec::new();
    visit_resolved_detours(nodes, |index, hops| {
        if nodes[index].resolved_detour_hops() != Some(hops) {
            detour_bindings.push((index, std::sync::Arc::from(hops)));
        }
        Ok(())
    })?;
    let changed = bindings
        .into_iter()
        .filter_map(|(index, hops)| {
            let node = &mut nodes[index];
            let previous = node.id;
            node.bind_chain(hops);
            (previous != node.id).then_some((index, previous))
        })
        .collect();
    for (index, hops) in detour_bindings {
        nodes[index].bind_detour(hops);
    }
    validate_unique_node_ids(nodes, true)?;
    Ok(changed)
}

fn detour_error(index: usize, code: &'static str, message: &'static str) -> DetailedConfigError {
    let mut error = collection_error(index, code, message);
    error.diagnostic.setting = SettingPath::new("nodes").index(index + 1).field("detour");
    error
}

fn visit_resolved_detours(
    nodes: &[Node],
    mut visit: impl FnMut(usize, &[uuid::Uuid]) -> Result<(), DetailedConfigError>,
) -> Result<(), DetailedConfigError> {
    let mut with_detour = nodes
        .iter()
        .enumerate()
        .filter(|(_, node)| node.dialer.detour.is_some())
        .peekable();
    if with_detour.peek().is_none() {
        return Ok(());
    }
    let mut by_name: HashMap<&str, Option<usize>> = HashMap::with_capacity(nodes.len());
    for (index, node) in nodes.iter().enumerate() {
        by_name
            .entry(node.name.as_str())
            .and_modify(|slot| *slot = None)
            .or_insert(Some(index));
    }
    for (start_index, start_node) in with_detour {
        if !start_node.supports_tunneled_dial() {
            return Err(detour_error(
                start_index,
                "unsupported-detour-target",
                "node with detour must support tunneled dial",
            ));
        }
        let mut chain_rev = [uuid::Uuid::nil(); MAX_CHAIN_HOPS];
        let mut len = 0usize;
        let mut visited = vec![start_index];
        let mut cur_index = start_index;
        while let Some(detour_name) = nodes[cur_index].dialer.detour.as_deref() {
            let target_idx = match by_name.get(detour_name) {
                Some(Some(idx)) => *idx,
                None if matches!(
                    detour_name,
                    crate::Config::BUILTIN_DIRECT_NODE | crate::Config::BUILTIN_BLOCK_NODE
                ) =>
                {
                    return Err(detour_error(
                        start_index,
                        "unsupported-detour-target",
                        "detour must name a proxy node, not a builtin",
                    ));
                }
                None => {
                    return Err(detour_error(
                        start_index,
                        "invalid-detour-reference",
                        "detour outbound is not an assembled node",
                    ));
                }
                Some(None) => {
                    return Err(detour_error(
                        start_index,
                        "ambiguous-detour-reference",
                        "detour name matches several assembled nodes",
                    ));
                }
            };
            if visited.contains(&target_idx) {
                return Err(detour_error(
                    start_index,
                    "detour-cycle",
                    "detour reference forms a cycle",
                ));
            }
            visited.push(target_idx);
            let target = &nodes[target_idx];
            if len + 1 >= MAX_CHAIN_HOPS {
                return Err(detour_error(
                    start_index,
                    "detour-too-deep",
                    "detour chain exceeds maximum hop depth",
                ));
            }
            if matches!(
                target.outbound,
                OutboundConfig::Direct
                    | OutboundConfig::Block
                    | OutboundConfig::Tailscale
                    | OutboundConfig::Chain(_)
            ) {
                return Err(detour_error(
                    start_index,
                    "unsupported-detour-target",
                    "detour target must be a proxy node, not a builtin or chain",
                ));
            }
            if target.dialer.detour.is_none() {
                // Outermost hop sits first; deeper upstream hops must support tunneled dial.
            } else if !target.supports_tunneled_dial() {
                return Err(detour_error(
                    start_index,
                    "unsupported-detour-target",
                    "intermediate detour hop must support tunneled dial",
                ));
            }
            chain_rev[len] = target.id;
            len += 1;
            cur_index = target_idx;
        }
        let hops = &mut chain_rev[..len];
        hops.reverse();
        visit(start_index, hops)?;
    }
    Ok(())
}

fn visit_resolved_chains(
    nodes: &[Node],
    mut visit: impl FnMut(usize, &[uuid::Uuid]) -> Result<(), DetailedConfigError>,
) -> Result<(), DetailedConfigError> {
    let mut chains = nodes
        .iter()
        .enumerate()
        .filter_map(|(index, node)| Some((index, node.chain_hops()?)))
        .peekable();
    if chains.peek().is_none() {
        return Ok(());
    }
    let mut by_name = HashMap::with_capacity(nodes.len());
    for node in nodes {
        by_name
            .entry(node.name.as_str())
            .and_modify(|unique| *unique = None)
            .or_insert(Some(node));
    }
    for (node_index, hops) in chains {
        let mut resolved = [uuid::Uuid::nil(); MAX_CHAIN_HOPS];
        for (hop_index, hop) in hops.iter().enumerate() {
            let reject = |code, message| chain_hop_error(node_index, hop_index, code, message);
            let target = match by_name.get(hop.as_str()) {
                Some(Some(target)) => *target,
                None if matches!(
                    hop.as_str(),
                    crate::Config::BUILTIN_DIRECT_NODE | crate::Config::BUILTIN_BLOCK_NODE
                ) =>
                {
                    return Err(reject(
                        "unsupported-chain-hop",
                        "chain hop must be a proxy node, not a builtin",
                    ));
                }
                None => {
                    return Err(reject(
                        "invalid-chain-hop-reference",
                        "chain hop is not an assembled node",
                    ));
                }
                Some(None) => {
                    return Err(reject(
                        "ambiguous-chain-hop-reference",
                        "chain hop name matches several assembled nodes",
                    ));
                }
            };
            validate_chain_hop_target(target, hop_index)
                .map_err(|message| reject("unsupported-chain-hop", message))?;
            resolved[hop_index] = target.id;
        }
        visit(node_index, &resolved[..hops.len()])?;
    }
    Ok(())
}
