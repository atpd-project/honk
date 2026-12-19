//! Shadowsocks AEAD and Shadowsocks 2022 outbound handler adapter delegating
//! to `honk-proto-shadowsocks`.

use async_trait::async_trait;
use honk_config::node::{
    Node, ShadowsocksPlugin, SimpleObfsMode, V2RayPluginConfig, V2RayPluginMode,
};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tracing::debug;

use super::addr;
use super::obfs::{HttpObfs, TlsObfs};
use super::{
    AsyncReadWrite, MultiTargetTransport, PacketOutbound, PacketTransport, PreparedUdpTransport,
    ProbeableOutbound, ProxyStream, SharedSourceOutbound, TcpOutbound, TunnelDialOptions,
    WarmRequirement, WarmableOutbound,
};

pub(crate) use honk_proto_shadowsocks::SsUdpTransport;
pub use honk_proto_shadowsocks::start_legacy_aead_stream;
#[cfg(test)]
pub(crate) use honk_proto_shadowsocks::{
    AeadCipher, CHUNK_MAX_LEN, CipherConf, LegacyUdpCrypto, Ss2022Method, Ss2022UdpSession,
    decrypt_chunks_in_place, hkdf_sha1_derive, increment_nonce, is_2022_method, seal_chunks_append,
    seal_chunks_into,
};

/// Shadowsocks proxy handler.
#[derive(Debug, Default, Clone, Copy)]
pub struct ShadowsocksHandler;

impl ShadowsocksHandler {
    pub fn new() -> Self {
        Self
    }

    fn uses_transport_wrap(node: &Node) -> bool {
        let config = node.shadowsocks().unwrap();
        config.tls.enabled || !matches!(config.transport.transport.as_str(), "" | "tcp")
    }

    #[cfg(test)]
    pub(crate) fn master_key(password: &str, key_len: usize) -> Vec<u8> {
        honk_proto_shadowsocks::master_key(password, key_len)
    }

    #[cfg(test)]
    pub(crate) async fn udp_transport(
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<SsUdpTransport> {
        honk_proto_shadowsocks::dial_udp_transport(node, target, target_domain, connect_timeout)
            .await
    }

    async fn wrap_v2ray_websocket(
        node: &Node,
        carrier: Box<dyn AsyncReadWrite>,
        plugin: &V2RayPluginConfig,
        connect_timeout: Duration,
    ) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
        anyhow::ensure!(
            plugin.mode == V2RayPluginMode::Websocket,
            "v2ray-plugin mode=quic cannot wrap an existing TCP carrier"
        );
        let derived = honk_proto_shadowsocks::v2ray_plugin::derived_plugin_node(node, plugin);
        let wrapped = super::transport::wrap_tunnel(
            &derived,
            carrier,
            TunnelDialOptions::new(connect_timeout),
        )
        .await?;
        if plugin.mux > 0 {
            Ok(Box::new(
                honk_proto_shadowsocks::v2ray_plugin::V2RayMuxStream::new(wrapped),
            ))
        } else {
            Ok(wrapped)
        }
    }

    async fn dial_v2ray_quic(
        node: &Node,
        plugin: &V2RayPluginConfig,
        connect_timeout: Duration,
    ) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
        anyhow::ensure!(
            plugin.mode == V2RayPluginMode::Quic,
            "expected v2ray-plugin mode=quic"
        );
        let derived = honk_proto_shadowsocks::v2ray_plugin::derived_plugin_node(node, plugin);
        super::transport::maybe_tls_wrap(&derived, None, connect_timeout).await
    }

    async fn dial_physical(
        node: &Node,
        runtime: Option<&Arc<crate::runtime::NodeRuntime>>,
        target: SocketAddr,
        target_domain: Option<&str>,
        tcp: Option<TcpStream>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        let config = node.shadowsocks().unwrap();
        honk_proto_shadowsocks::validate_dial_config(config)?;
        let handler = ShadowsocksHandler::new();
        if let Ok(ShadowsocksPlugin::V2Ray(v2ray)) = config.resolve_plugin()
            && v2ray.mode == V2RayPluginMode::Quic
        {
            anyhow::ensure!(
                tcp.is_none(),
                "Shadowsocks v2ray-plugin mode=quic cannot reuse a supplied TCP stream"
            );
            let method = config.encryption.as_deref().unwrap_or("aes-128-gcm");
            let password = config.password.as_deref().unwrap_or("");
            let header = addr::encode_address(target, target_domain)?;
            let wrapped = Self::dial_v2ray_quic(node, &v2ray, connect_timeout).await?;
            return honk_proto_shadowsocks::start_relay(
                method,
                password,
                wrapped,
                header,
                target,
                target_domain,
            )
            .await;
        }
        if Self::uses_transport_wrap(node) {
            let (carrier, preparation) =
                super::transport::prepare_transport(node, runtime, tcp, connect_timeout).await?;
            preparation.commit()?;
            return handler
                .start_node_relay(node, carrier, target, target_domain, connect_timeout)
                .await;
        }
        let server = match tcp {
            Some(server) => server,
            None => {
                let addr = format!("{}:{}", node.host(), node.port);
                debug!("Shadowsocks: connecting to {} for target {}", addr, target);
                honk_transport::dialer::OutboundDialer::from_node(node, connect_timeout)
                    .connect_proxy_tcp(&addr)
                    .await?
            }
        };
        crate::runtime::flow_observation::milestone(
            crate::runtime::flow_observation::Milestone::TransportReady,
        );
        handler
            .start_node_relay(node, server, target, target_domain, connect_timeout)
            .await
    }

    async fn dial_mux_carrier(
        runtime: Arc<crate::runtime::NodeRuntime>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
        let (mux_addr, mux_domain) = super::mux::physical_target();
        let stream = Self::dial_physical(
            &runtime.node,
            Some(&runtime),
            mux_addr,
            Some(mux_domain),
            None,
            connect_timeout,
        )
        .await?;
        Ok(stream.stream)
    }

    async fn dial_uot_transport(
        node: &Node,
        runtime: Option<&Arc<crate::runtime::NodeRuntime>>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Arc<super::uot::StreamUotTransport>> {
        if !crate::descriptor::network_allows_udp(node) {
            anyhow::bail!("Shadowsocks UDP disabled by node network setting");
        }
        let uot_addr = SocketAddr::from(([0; 4], 0));
        let request = super::uot::request(false, target, target_domain)?;
        let stream = Self::dial_physical(
            node,
            runtime,
            uot_addr,
            Some(super::uot::MAGIC_ADDRESS),
            None,
            connect_timeout,
        )
        .await?;
        Ok(Arc::new(super::uot::StreamUotTransport::new(
            stream.stream,
            target,
            target_domain.map(Box::from),
            request,
            super::chain::native_udp_writer_handoff(node),
            None,
        )))
    }

    async fn dial_runtime_inner(
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        if let Some(mux) = &runtime.mux {
            return mux
                .dial_tcp(
                    &runtime,
                    target,
                    target_domain,
                    connect_timeout,
                    Self::dial_mux_carrier,
                )
                .await;
        }
        Self::dial_physical(
            &runtime.node,
            Some(&runtime),
            target,
            target_domain,
            None,
            connect_timeout,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn prepare_udp_runtime<T: ?Sized + Send + Sync + 'static>(
        runtime: &Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
        speculative: bool,
        project_mux: fn(Arc<super::mux::MuxUdpTransport>) -> Arc<T>,
        project_uot: fn(Arc<super::uot::StreamUotTransport>) -> Arc<T>,
        project_native: fn(Arc<SsUdpTransport>) -> Arc<T>,
    ) -> anyhow::Result<PreparedUdpTransport<T>> {
        if !crate::descriptor::network_allows_udp(&runtime.node) {
            anyhow::bail!("Shadowsocks UDP disabled by node network setting");
        }
        if let Some(mux) = &runtime.mux {
            return mux
                .prepare_udp(
                    runtime,
                    target,
                    target_domain,
                    connect_timeout,
                    speculative,
                    project_mux,
                    Self::dial_mux_carrier,
                )
                .await;
        }
        if runtime.node.shadowsocks().unwrap().udp_over_tcp {
            let transport = Self::dial_uot_transport(
                &runtime.node,
                Some(runtime),
                target,
                target_domain,
                connect_timeout,
            )
            .await?;
            return Ok(PreparedUdpTransport::ready(project_uot(transport)));
        }
        let transport = honk_proto_shadowsocks::dial_udp_transport(
            &runtime.node,
            target,
            target_domain,
            connect_timeout,
        )
        .await?;
        Ok(PreparedUdpTransport::ready(project_native(Arc::new(
            transport,
        ))))
    }

    async fn start_node_relay<S: honk_proto_shadowsocks::SsTransport + AsyncReadWrite>(
        &self,
        node: &Node,
        server: S,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        let config = node.shadowsocks().unwrap();
        let method = config.encryption.as_deref().unwrap_or("aes-128-gcm");
        let password = config.password.as_deref().unwrap_or("");
        let plugin = honk_proto_shadowsocks::supported_plugin(config)?;
        let header = addr::encode_address(target, target_domain)?;
        match plugin {
            ShadowsocksPlugin::None => {
                honk_proto_shadowsocks::start_relay(
                    method,
                    password,
                    server,
                    header,
                    target,
                    target_domain,
                )
                .await
            }
            ShadowsocksPlugin::SimpleObfs(obfs) => {
                let host = obfs.host.unwrap_or_else(|| node.host().to_string());
                let wrapped: Box<dyn AsyncReadWrite> = match obfs.mode {
                    SimpleObfsMode::Http => Box::new(HttpObfs::new(server, host, node.port)?),
                    SimpleObfsMode::Tls => Box::new(TlsObfs::new(server, host)?),
                };
                honk_proto_shadowsocks::start_relay(
                    method,
                    password,
                    wrapped,
                    header,
                    target,
                    target_domain,
                )
                .await
            }
            ShadowsocksPlugin::ShadowTls(shadow_tls) => {
                let host = shadow_tls
                    .host
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| node.host());
                let wrapped = super::shadow_tls::wrap_shadow_tls_plugin(
                    &node.name,
                    Box::new(server),
                    host,
                    &shadow_tls.password,
                    connect_timeout,
                )
                .await?;
                honk_proto_shadowsocks::start_relay(
                    method,
                    password,
                    wrapped,
                    header,
                    target,
                    target_domain,
                )
                .await
            }
            ShadowsocksPlugin::V2Ray(v2ray) => {
                let wrapped =
                    Self::wrap_v2ray_websocket(node, Box::new(server), &v2ray, connect_timeout)
                        .await?;
                honk_proto_shadowsocks::start_relay(
                    method,
                    password,
                    wrapped,
                    header,
                    target,
                    target_domain,
                )
                .await
            }
            ShadowsocksPlugin::Unsupported => unreachable!("validated by supported_plugin"),
        }
    }
}

#[async_trait]
impl TcpOutbound for ShadowsocksHandler {
    async fn dial(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        let config = node.shadowsocks().unwrap();
        if config.multiplex.enabled {
            let domain = target_domain.map(str::to_owned);
            return super::mux::dial_cold_tcp(
                node,
                target,
                target_domain,
                connect_timeout,
                move |rt, target, _, timeout| {
                    let domain = domain.clone();
                    Box::pin(async move {
                        Self::dial_runtime_inner(rt, target, domain.as_deref(), timeout).await
                    })
                },
            )
            .await;
        }
        Self::dial_physical(node, None, target, target_domain, None, connect_timeout).await
    }

    async fn dial_with_tcp(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        server: TcpStream,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        anyhow::ensure!(
            !node.shadowsocks().unwrap().multiplex.enabled,
            "Shadowsocks multiplex cannot reuse supplied raw TCP"
        );
        Self::dial_physical(
            node,
            None,
            target,
            target_domain,
            Some(server),
            connect_timeout,
        )
        .await
    }

    async fn dial_runtime(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        Self::dial_runtime_inner(runtime, target, target_domain, connect_timeout).await
    }

    async fn dial_over(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        carrier: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        target_domain: Option<&str>,
        options: TunnelDialOptions,
    ) -> anyhow::Result<ProxyStream> {
        let node = &runtime.node;
        honk_proto_shadowsocks::validate_dial_config(node.shadowsocks().unwrap())?;
        let carrier = if Self::uses_transport_wrap(node) {
            super::transport::wrap_tunnel(node, carrier, options).await?
        } else {
            carrier
        };
        self.start_node_relay(
            node,
            carrier,
            target,
            target_domain,
            options.connect_timeout,
        )
        .await
    }
}

#[async_trait]
impl SharedSourceOutbound for ShadowsocksHandler {
    async fn prepare_shared_source(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
        speculative: bool,
    ) -> anyhow::Result<PreparedUdpTransport<dyn MultiTargetTransport>> {
        Self::prepare_udp_runtime(
            &runtime,
            target,
            target_domain,
            connect_timeout,
            speculative,
            |t| t as Arc<dyn MultiTargetTransport>,
            |t| t as Arc<dyn MultiTargetTransport>,
            |t| t as Arc<dyn MultiTargetTransport>,
        )
        .await
    }
}

#[async_trait]
impl PacketOutbound for ShadowsocksHandler {
    async fn dial_udp_transport(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        if node.shadowsocks().unwrap().multiplex.enabled {
            let domain = target_domain.map(str::to_owned);
            return super::mux::dial_cold_udp(
                node,
                target,
                target_domain,
                connect_timeout,
                move |rt, target, _, timeout| {
                    let domain = domain.clone();
                    Box::pin(async move {
                        Self::prepare_udp_runtime(
                            &rt,
                            target,
                            domain.as_deref(),
                            timeout,
                            false,
                            |t| t as Arc<dyn PacketTransport>,
                            |t| t as Arc<dyn PacketTransport>,
                            |t| t as Arc<dyn PacketTransport>,
                        )
                        .await?
                        .commit()
                        .await
                    })
                },
            )
            .await;
        }
        if node.shadowsocks().unwrap().udp_over_tcp {
            return Ok(Self::dial_uot_transport(
                node,
                None,
                target,
                target_domain,
                connect_timeout,
            )
            .await?);
        }
        Ok(Arc::new(
            honk_proto_shadowsocks::dial_udp_transport(
                node,
                target,
                target_domain,
                connect_timeout,
            )
            .await?,
        ))
    }

    async fn dial_udp_transport_runtime(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        self.dial_udp_transport_speculative_runtime(runtime, target, target_domain, connect_timeout)
            .await?
            .commit()
            .await
    }

    async fn dial_udp_transport_speculative_runtime(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: Duration,
    ) -> anyhow::Result<PreparedUdpTransport> {
        Self::prepare_udp_runtime(
            &runtime,
            target,
            target_domain,
            connect_timeout,
            true,
            |t| t as Arc<dyn PacketTransport>,
            |t| t as Arc<dyn PacketTransport>,
            |t| t as Arc<dyn PacketTransport>,
        )
        .await
    }
}

#[async_trait]
impl WarmableOutbound for ShadowsocksHandler {
    async fn warm(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        connect_timeout: Duration,
        _requirement: WarmRequirement,
    ) -> anyhow::Result<()> {
        let Some(mux) = &runtime.mux else {
            return Ok(());
        };
        mux.warm(&runtime, connect_timeout, Self::dial_mux_carrier)
            .await
    }
}

#[async_trait]
impl ProbeableOutbound for ShadowsocksHandler {}

#[cfg(test)]
mod aead2022 {
    pub use honk_proto_shadowsocks::aead2022::*;
    pub use honk_proto_shadowsocks::{AeadCipher, increment_nonce};
    mod tests;
}

#[cfg(test)]
mod tests;
