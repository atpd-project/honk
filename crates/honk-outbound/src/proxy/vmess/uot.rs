use super::udp::{VmessPacketTransport, packet_security};
use super::{
    CMD_MUX, CMD_UDP, Session, VmessChunkOptions, VmessHandler, VmessStream, uuid_and_security,
};
use crate::proxy::uot::{self, PACKETADDR_MAGIC_ADDRESS, PacketAddrTransport, StreamUotTransport};
use crate::proxy::{
    AsyncReadWrite, MultiTargetTransport, PacketOutbound, PacketRejection, PacketTransport,
    PreparedUdpTransport, SharedSourceOutbound, TunnelDialOptions, TunnelUnsupported, chain,
    transport,
};
use crate::runtime::NodeRuntime;
use async_trait::async_trait;
use honk_config::node::Node;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;

impl VmessStream {
    pub(super) fn start_uot(
        stream: Box<dyn AsyncReadWrite>,
        request: (Vec<u8>, Session),
        gate: Option<oneshot::Receiver<()>>,
    ) -> anyhow::Result<Self> {
        Self::spawn(stream, request, Some(Box::default()), gate)
    }

    pub(super) fn commit_uot(
        carrier: Box<dyn AsyncReadWrite>,
        header: (Vec<u8>, Session),
        publish: impl FnOnce() -> anyhow::Result<()>,
    ) -> anyhow::Result<Self> {
        let (start, gate) = oneshot::channel();
        let stream = Self::start_uot(carrier, header, Some(gate))?;
        if start.is_closed() {
            return Err(PacketRejection::Cancelled.into());
        }
        publish()?;
        start.send(()).map_err(|_| PacketRejection::Cancelled)?;
        Ok(stream)
    }
}

impl VmessHandler {
    fn uot_header(node: &Node, ambiguous_header_io: bool) -> anyhow::Result<(Vec<u8>, Session)> {
        let (uuid, security) = uuid_and_security(node)?;
        Self::request_header_with_options(
            uuid.as_bytes(),
            SocketAddr::from(([0; 4], 0)),
            Some(uot::MAGIC_ADDRESS),
            security,
            ambiguous_header_io,
            VmessChunkOptions::from_node(node),
        )
    }

    async fn prepare_uot_stream<T: ?Sized + Send + Sync + 'static>(
        node: &Node,
        runtime: Option<&Arc<NodeRuntime>>,
        target: SocketAddr,
        domain: Option<&str>,
        timeout: Duration,
        project: fn(Arc<StreamUotTransport>) -> Arc<T>,
    ) -> anyhow::Result<PreparedUdpTransport<T>> {
        anyhow::ensure!(
            node.vmess().unwrap().udp_enabled(),
            "UDP not supported for this VMess node"
        );
        let header = Self::uot_header(node, false)?;
        let request = uot::request(false, target, domain)?;
        let (carrier, preparation) =
            transport::prepare_transport(node, runtime, None, timeout).await?;
        let handoff = chain::native_udp_writer_handoff(node);
        let domain = domain.map(Box::<str>::from);
        Ok(PreparedUdpTransport::new(async move {
            let stream = VmessStream::commit_uot(carrier, header, || preparation.commit())?;
            Ok(project(Arc::new(StreamUotTransport::new(
                Box::new(stream),
                target,
                domain,
                request,
                handoff,
                None,
            ))))
        }))
    }

    async fn prepare_native_udp(
        node: &Node,
        runtime: Option<&Arc<NodeRuntime>>,
        target: SocketAddr,
        domain: Option<&str>,
        timeout: Duration,
    ) -> anyhow::Result<PreparedUdpTransport> {
        let (uuid, security) = uuid_and_security(node)?;
        let (header_wire, session) = Self::request_header_with_cmd_options(
            uuid.as_bytes(),
            CMD_UDP,
            Some(target),
            domain,
            packet_security(security),
            false,
            VmessChunkOptions::from_node(node),
        )?;
        let (carrier, preparation) =
            transport::prepare_transport(node, runtime, None, timeout).await?;
        let handoff = chain::native_udp_writer_handoff(node);
        Ok(PreparedUdpTransport::new(async move {
            preparation.commit()?;
            Ok(Arc::new(VmessPacketTransport::new(
                carrier,
                header_wire,
                session,
                target,
                handoff,
            )?) as Arc<dyn PacketTransport>)
        }))
    }

    async fn prepare_packetaddr<T: ?Sized + Send + Sync + 'static>(
        node: &Node,
        runtime: Option<&Arc<NodeRuntime>>,
        target: SocketAddr,
        domain: Option<&str>,
        timeout: Duration,
        project: fn(Arc<PacketAddrTransport>) -> Arc<T>,
    ) -> anyhow::Result<PreparedUdpTransport<T>> {
        if domain.is_some() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "packetaddr: domain destination is not supported",
            )
            .into());
        }
        let (uuid, security) = uuid_and_security(node)?;
        let (header_wire, session) = Self::request_header_with_cmd_options(
            uuid.as_bytes(),
            CMD_UDP,
            Some(SocketAddr::from(([0; 4], 0))),
            Some(PACKETADDR_MAGIC_ADDRESS),
            packet_security(security),
            false,
            VmessChunkOptions::from_node(node),
        )?;
        let (carrier, preparation) =
            transport::prepare_transport(node, runtime, None, timeout).await?;
        let handoff = chain::native_udp_writer_handoff(node);
        Ok(PreparedUdpTransport::new(async move {
            preparation.commit()?;
            let inner: Arc<dyn PacketTransport> = Arc::new(VmessPacketTransport::new(
                carrier,
                header_wire,
                session,
                target,
                handoff,
            )?);
            Ok(project(Arc::new(PacketAddrTransport::new(inner, target))))
        }))
    }

    async fn prepare_xudp(
        node: &Node,
        runtime: Option<&Arc<NodeRuntime>>,
        target: SocketAddr,
        domain: Option<&str>,
        timeout: Duration,
    ) -> anyhow::Result<PreparedUdpTransport> {
        let (uuid, security) = uuid_and_security(node)?;
        let (header_wire, session) = Self::request_header_with_cmd_options(
            uuid.as_bytes(),
            CMD_MUX,
            None,
            None,
            security,
            false,
            VmessChunkOptions::from_node(node),
        )?;
        let (carrier, preparation) =
            transport::prepare_transport(node, runtime, None, timeout).await?;
        let domain = domain.map(str::to_owned);
        Ok(PreparedUdpTransport::new(async move {
            preparation.commit()?;
            let stream = VmessStream::start(carrier, header_wire, session)?;
            Ok(super::super::vless::cool::connect_single_xudp(
                Box::new(stream),
                target,
                domain.as_deref(),
                [0; 8],
            )
            .await? as Arc<dyn PacketTransport>)
        }))
    }

    async fn prepare_packet_udp(
        node: &Node,
        runtime: Option<&Arc<NodeRuntime>>,
        target: SocketAddr,
        domain: Option<&str>,
        timeout: Duration,
        speculative: bool,
    ) -> anyhow::Result<PreparedUdpTransport> {
        let config = node.vmess().unwrap();
        anyhow::ensure!(
            config.udp_enabled(),
            "UDP not supported for this VMess node"
        );
        if let Some(mux) = runtime.and_then(|rt| rt.mux.as_ref()) {
            return mux
                .prepare_udp(
                    runtime.unwrap(),
                    target,
                    domain,
                    timeout,
                    speculative,
                    |t| t as Arc<dyn PacketTransport>,
                    Self::dial_mux_carrier,
                )
                .await;
        }
        if config.multiplex.enabled {
            let domain_owned = domain.map(str::to_owned);
            let transport = crate::proxy::mux::dial_cold_udp(
                node,
                target,
                domain,
                timeout,
                move |rt, target, _, timeout| {
                    let domain_owned = domain_owned.clone();
                    Box::pin(async move {
                        rt.mux
                            .as_ref()
                            .unwrap()
                            .prepare_udp(
                                &rt,
                                target,
                                domain_owned.as_deref(),
                                timeout,
                                false,
                                |t| t as Arc<dyn PacketTransport>,
                                Self::dial_mux_carrier,
                            )
                            .await?
                            .commit()
                            .await
                    })
                },
            )
            .await?;
            return Ok(PreparedUdpTransport::ready(transport));
        }
        match config.packet_encoding.as_deref() {
            Some("native") => {
                Self::prepare_native_udp(node, runtime, target, domain, timeout).await
            }
            Some("xudp") => Self::prepare_xudp(node, runtime, target, domain, timeout).await,
            Some("packetaddr") => {
                Self::prepare_packetaddr(node, runtime, target, domain, timeout, |t| {
                    t as Arc<dyn PacketTransport>
                })
                .await
            }
            Some(other) => anyhow::bail!("unsupported VMess packet encoding: {other}"),
            None => {
                Self::prepare_uot_stream(node, runtime, target, domain, timeout, |t| {
                    t as Arc<dyn PacketTransport>
                })
                .await
            }
        }
    }

    async fn open_native_udp_over(
        node: &Node,
        carrier: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        domain: Option<&str>,
        options: TunnelDialOptions,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        let (uuid, security) = uuid_and_security(node)?;
        let (header_wire, session) = Self::request_header_with_cmd_options(
            uuid.as_bytes(),
            CMD_UDP,
            Some(target),
            domain,
            packet_security(security),
            true,
            VmessChunkOptions::from_node(node),
        )?;
        let carrier = transport::wrap_tunnel(node, carrier, options).await?;
        let carrier = chain::locate_udp_exit_stream(carrier);
        Ok(Arc::new(VmessPacketTransport::new(
            carrier,
            header_wire,
            session,
            target,
            None,
        )?))
    }

    async fn open_packetaddr_over(
        node: &Node,
        carrier: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        domain: Option<&str>,
        options: TunnelDialOptions,
    ) -> anyhow::Result<Arc<PacketAddrTransport>> {
        if domain.is_some() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "packetaddr: domain destination is not supported",
            )
            .into());
        }
        let (uuid, security) = uuid_and_security(node)?;
        let (header_wire, session) = Self::request_header_with_cmd_options(
            uuid.as_bytes(),
            CMD_UDP,
            Some(SocketAddr::from(([0; 4], 0))),
            Some(PACKETADDR_MAGIC_ADDRESS),
            packet_security(security),
            true,
            VmessChunkOptions::from_node(node),
        )?;
        let carrier = transport::wrap_tunnel(node, carrier, options).await?;
        let carrier = chain::locate_udp_exit_stream(carrier);
        let inner: Arc<dyn PacketTransport> = Arc::new(VmessPacketTransport::new(
            carrier,
            header_wire,
            session,
            target,
            None,
        )?);
        Ok(Arc::new(PacketAddrTransport::new(inner, target)))
    }

    async fn open_uot_over(
        node: &Node,
        carrier: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        domain: Option<&str>,
        options: TunnelDialOptions,
    ) -> anyhow::Result<Arc<StreamUotTransport>> {
        if !node.supports_tunneled_udp() {
            return Err(TunnelUnsupported("vmess udp").into());
        }
        let header = Self::uot_header(node, true)?;
        let request = uot::request(false, target, domain)?;
        let carrier = transport::wrap_tunnel(node, carrier, options).await?;
        let exit = chain::UDP_EXIT_HOP.try_with(|exit| *exit).ok();
        let stream = VmessStream::start_uot(carrier, header, None)?;
        let stream = chain::locate_udp_exit_stream(Box::new(stream));
        Ok(Arc::new(StreamUotTransport::new(
            stream,
            target,
            domain.map(Box::from),
            request,
            None,
            exit,
        )))
    }
}

#[async_trait]
impl PacketOutbound for VmessHandler {
    async fn dial_udp_transport(
        &self,
        node: &Node,
        target: SocketAddr,
        domain: Option<&str>,
        timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        Self::prepare_packet_udp(node, None, target, domain, timeout, false)
            .await?
            .commit()
            .await
    }

    async fn dial_udp_transport_runtime(
        &self,
        runtime: Arc<NodeRuntime>,
        target: SocketAddr,
        domain: Option<&str>,
        timeout: Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        Self::prepare_packet_udp(
            &runtime.node,
            Some(&runtime),
            target,
            domain,
            timeout,
            false,
        )
        .await?
        .commit()
        .await
    }

    async fn dial_udp_transport_speculative_runtime(
        &self,
        runtime: Arc<NodeRuntime>,
        target: SocketAddr,
        domain: Option<&str>,
        timeout: Duration,
    ) -> anyhow::Result<PreparedUdpTransport> {
        Self::prepare_packet_udp(&runtime.node, Some(&runtime), target, domain, timeout, true).await
    }

    async fn dial_udp_over(
        &self,
        runtime: Arc<NodeRuntime>,
        carrier: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        domain: Option<&str>,
        options: TunnelDialOptions,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        if !runtime.node.supports_tunneled_udp() {
            return Err(TunnelUnsupported("vmess udp").into());
        }
        match runtime.node.vmess().unwrap().packet_encoding.as_deref() {
            Some("native") => {
                return Self::open_native_udp_over(&runtime.node, carrier, target, domain, options)
                    .await;
            }
            Some("packetaddr") => {
                return Ok(Self::open_packetaddr_over(
                    &runtime.node,
                    carrier,
                    target,
                    domain,
                    options,
                )
                .await?);
            }
            _ => {}
        }
        Ok(Self::open_uot_over(&runtime.node, carrier, target, domain, options).await?)
    }
}

#[async_trait]
impl SharedSourceOutbound for VmessHandler {
    async fn prepare_shared_source(
        &self,
        runtime: Arc<NodeRuntime>,
        target: SocketAddr,
        domain: Option<&str>,
        timeout: Duration,
        speculative: bool,
    ) -> anyhow::Result<PreparedUdpTransport<dyn MultiTargetTransport>> {
        if let Some(mux) = &runtime.mux {
            anyhow::ensure!(
                runtime.node.vmess().unwrap().udp_enabled(),
                "UDP not supported for this VMess node"
            );
            return mux
                .prepare_udp(
                    &runtime,
                    target,
                    domain,
                    timeout,
                    speculative,
                    |t| t as Arc<dyn MultiTargetTransport>,
                    Self::dial_mux_carrier,
                )
                .await;
        }
        let vmess = runtime.node.vmess().unwrap();
        if vmess.packet_encoding.as_deref() == Some("packetaddr") {
            return Self::prepare_packetaddr(
                &runtime.node,
                Some(&runtime),
                target,
                domain,
                timeout,
                |t| t as Arc<dyn MultiTargetTransport>,
            )
            .await;
        }
        if !vmess.udp_over_tcp {
            return Err(PacketRejection::Policy.into());
        }
        Self::prepare_uot_stream(
            &runtime.node,
            Some(&runtime),
            target,
            domain,
            timeout,
            |t| t as Arc<dyn MultiTargetTransport>,
        )
        .await
    }

    async fn prepare_shared_source_over(
        &self,
        runtime: Arc<NodeRuntime>,
        carrier: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        domain: Option<&str>,
        options: TunnelDialOptions,
    ) -> anyhow::Result<Arc<dyn MultiTargetTransport>> {
        let vmess = runtime.node.vmess().unwrap();
        if vmess.packet_encoding.as_deref() == Some("packetaddr") {
            return Ok(
                Self::open_packetaddr_over(&runtime.node, carrier, target, domain, options).await?,
            );
        }
        if !vmess.udp_over_tcp {
            return Err(PacketRejection::Policy.into());
        }
        Ok(Self::open_uot_over(&runtime.node, carrier, target, domain, options).await?)
    }
}
