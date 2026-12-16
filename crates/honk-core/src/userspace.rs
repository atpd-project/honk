//! Unified cross-platform userspace [`InboundRouter`] backed by
//! `honk_router::Router`, `honk_outbound::group::GroupManager`, and
//! `honk_outbound::runtime::OutboundRuntimeRegistry`.
//!
//! Shared identically by Windows Wintun (`honk-box.exe`) and Linux/Unix
//! userspace servers — eliminating the legacy `StandaloneRouter` /
//! `StandaloneRuleEngine` dual-track.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use honk_config::Config;
use honk_config::node::Node;
use honk_config::types::NodeProtocol;
use honk_endpoint::{Endpoint, EndpointManager};
use honk_inbound::{InboundMeta, InboundRouter, TargetAddr};
use honk_outbound::alive::{IpVersion, ProbeDomain};
use honk_outbound::group::GroupManager;
use honk_outbound::proxy::{AsyncReadWrite, PacketTransport, ProxyRegistry, UdpSocketTransport};
use honk_outbound::runtime::OutboundRuntimeRegistry;
use honk_router::{ConnectionInfo, Router};
use tokio::net::UdpSocket;

use crate::connection_tracker::ConnectionTracker;
use crate::dns::fakeip::FakeIpStore;
use crate::mode::{ModeState, SharedModeState};
use crate::stats::StatsManager;

/// Update the global WAN egress interface used by bypass-marked outbound sockets.
pub use honk_outbound::util::set_wan_device;

/// Optional platform hook resolving a client socket's owning process name.
pub type ProcessLookupFn = Arc<dyn Fn(SocketAddr, bool) -> Option<String> + Send + Sync>;

/// Resolved outbound decision from [`UserspaceRouter::decide`].
#[derive(Clone)]
pub enum RouteDecision {
    Direct,
    Block,
    Node(Box<Node>),
    Endpoint(Arc<dyn Endpoint>),
}

impl std::fmt::Debug for RouteDecision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Direct => f.write_str("Direct"),
            Self::Block => f.write_str("Block"),
            Self::Node(n) => f.debug_tuple("Node").field(&n.name).finish(),
            Self::Endpoint(ep) => f.debug_tuple("Endpoint").field(&ep.tag()).finish(),
        }
    }
}

/// Unified cross-platform userspace router (`honk-router` + `GroupManager` +
/// `OutboundRuntimeRegistry` + `EndpointManager` + `FakeIpStore` + `SharedModeState`).
pub struct UserspaceRouter {
    router: Router,
    groups: GroupManager,
    group_names: Vec<String>,
    rule_summaries: Vec<(String, String, String)>,
    nodes: HashMap<String, Node>,
    endpoints: Arc<EndpointManager>,
    outbound_override: Option<String>,
    needs_process_lookup: bool,
    process_lookup: Option<ProcessLookupFn>,
    registry: Arc<ProxyRegistry>,
    runtimes: Arc<OutboundRuntimeRegistry>,
    fakeip: Option<Arc<FakeIpStore>>,
    mode: SharedModeState,
    tracker: Arc<ConnectionTracker>,
    stats: Arc<StatsManager>,
    connect_timeout: Duration,
}

impl UserspaceRouter {
    pub fn from_config(
        cfg: &Config,
        outbound_override: Option<&str>,
        process_lookup: Option<ProcessLookupFn>,
    ) -> anyhow::Result<Self> {
        let mut nodes = HashMap::with_capacity(cfg.nodes.len());
        for node in &cfg.nodes {
            nodes.insert(node.name.clone(), node.clone());
        }
        let endpoints = Arc::new(EndpointManager::from_configs(&cfg.endpoints)?);
        let groups = GroupManager::new(&cfg.groups, &cfg.nodes);
        let group_names: Vec<String> = cfg.groups.iter().map(|g| g.name.clone()).collect();
        let rule_summaries: Vec<(String, String, String)> = cfg
            .routing
            .rules
            .iter()
            .map(|r| {
                let kind = if !r.condition.domain_suffix.is_empty() {
                    "DOMAIN-SUFFIX"
                } else if !r.condition.domain.is_empty() {
                    "DOMAIN"
                } else if !r.condition.dst_ip.is_empty() {
                    "IP-CIDR"
                } else if !r.condition.rule_set.is_empty() {
                    "RULE-SET"
                } else if !r.condition.process_name.is_empty() {
                    "PROCESS-NAME"
                } else {
                    "RULE"
                };
                let payload = r
                    .condition
                    .domain_suffix
                    .first()
                    .or_else(|| r.condition.domain.first())
                    .or_else(|| r.condition.dst_ip.first())
                    .or_else(|| r.condition.rule_set.first())
                    .or_else(|| r.condition.process_name.first())
                    .cloned()
                    .unwrap_or_default();
                (kind.to_owned(), payload, r.outbound.as_str().to_owned())
            })
            .collect();
        let needs_process_lookup = cfg.routing.rules.iter().any(|r| {
            !r.condition.process_name.is_empty()
                || !r.condition.not.process_name.is_empty()
                || !r.condition.rule_set.is_empty()
                || !r.condition.not.rule_set.is_empty()
        });
        let router = Router::from_config(&cfg.routing).unwrap_or_else(|err| {
            tracing::warn!(error = %err, "failed to compile honk_router::Router; falling back to default outbound");
            Router::new(&[], &cfg.routing.default_outbound).expect("empty router")
        });
        let registry = Arc::new(ProxyRegistry::default_resolver()?);
        let runtimes = Arc::new(OutboundRuntimeRegistry::build(&cfg.nodes)?);
        let fakeip = cfg
            .dns
            .fakeip
            .as_ref()
            .map(|fakeip_cfg| FakeIpStore::open(fakeip_cfg.clone(), None));
        let default_mode = cfg.experimental.clash_api.default_mode.as_str();
        let default_global = cfg.routing.default_outbound.as_str();
        let mode = Arc::new(parking_lot::RwLock::new(ModeState::new(
            default_mode,
            default_global,
        )));
        Ok(Self {
            router,
            groups,
            group_names,
            rule_summaries,
            nodes,
            endpoints,
            outbound_override: outbound_override.map(str::to_owned),
            needs_process_lookup,
            process_lookup,
            registry,
            runtimes,
            fakeip,
            mode,
            tracker: Arc::new(ConnectionTracker::new()),
            stats: Arc::new(StatsManager::new()),
            connect_timeout: Duration::from_millis(cfg.global.connect_timeout_ms.max(1000)),
        })
    }

    pub fn endpoints(&self) -> &Arc<EndpointManager> {
        &self.endpoints
    }

    pub fn connection_tracker(&self) -> &Arc<ConnectionTracker> {
        &self.tracker
    }

    pub fn stats(&self) -> &Arc<StatsManager> {
        &self.stats
    }

    pub fn fakeip_store(&self) -> Option<Arc<FakeIpStore>> {
        self.fakeip.clone()
    }

    pub fn mode_state(&self) -> &SharedModeState {
        &self.mode
    }

    pub fn groups(&self) -> &GroupManager {
        &self.groups
    }

    pub fn group_names(&self) -> &[String] {
        &self.group_names
    }

    pub fn nodes(&self) -> &HashMap<String, Node> {
        &self.nodes
    }

    pub fn rule_summaries(&self) -> &[(String, String, String)] {
        &self.rule_summaries
    }

    fn resolve_fakeip_target(&self, target: &TargetAddr) -> Option<TargetAddr> {
        let TargetAddr::Ip(addr) = target else {
            return None;
        };
        let domain = self.fakeip.as_ref()?.lookup_domain(addr.ip())?;
        Some(TargetAddr::Domain(domain, addr.port()))
    }

    pub fn decide(
        &self,
        domain: Option<&str>,
        dst_ip: Option<IpAddr>,
        dst_port: u16,
        src_addr: SocketAddr,
        protocol: &'static str,
        process_name: Option<&str>,
    ) -> RouteDecision {
        self.decide_with_meta(
            domain,
            dst_ip,
            dst_port,
            src_addr,
            protocol,
            process_name,
            None,
        )
        .0
    }

    #[allow(clippy::too_many_arguments)]
    fn decide_with_meta(
        &self,
        domain: Option<&str>,
        dst_ip: Option<IpAddr>,
        dst_port: u16,
        src_addr: SocketAddr,
        protocol: &'static str,
        process_name: Option<&str>,
        meta: Option<&InboundMeta>,
    ) -> (RouteDecision, String) {
        // Strip `.exe` suffix on Windows so rules written for `curl` match `curl.exe`.
        let normalized_pname = process_name.map(|p| {
            let trimmed = p.trim();
            if trimmed.len() > 4 && trimmed[trimmed.len() - 4..].eq_ignore_ascii_case(".exe") {
                trimmed[..trimmed.len() - 4].to_owned()
            } else {
                trimmed.to_owned()
            }
        });
        let mode_snapshot = self.mode.read().clone();
        let (inbound, inbound_type, auth_user) = match meta {
            Some(m) => (
                Some(m.inbound_name.clone()),
                Some(m.inbound_type.to_owned()),
                m.auth_user.clone(),
            ),
            None => (None, None, None),
        };
        let info = ConnectionInfo {
            domain: domain.map(str::to_owned),
            dst_ip: dst_ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            dst_port,
            src_ip: src_addr.ip(),
            src_port: src_addr.port(),
            protocol,
            process_name: normalized_pname,
            clash_mode: mode_snapshot.mode_id,
            inbound,
            inbound_type,
            auth_user,
            ..Default::default()
        };
        let (action, matched) = self.router.route_action(&info);
        let rule_desc = matched
            .as_ref()
            .map(|m| format!("{}:{}", m.rule_type, m.rule_payload))
            .unwrap_or_else(|| "Fallback".to_owned());
        let base_target = if matched.is_none()
            && let Some(ref over) = self.outbound_override
        {
            over.as_str()
        } else {
            action.outbound.as_str()
        };
        let global_sel = mode_snapshot.global_selection();
        let selection_resolvable = !global_sel.is_empty()
            && (global_sel.eq_ignore_ascii_case("direct")
                || global_sel.eq_ignore_ascii_case("block")
                || self.nodes.contains_key(global_sel)
                || self.endpoints.get(global_sel).is_some()
                || self.groups.get_group_policy(global_sel).is_some());
        let target =
            mode_snapshot.override_outbound(base_target, action.must, selection_resolvable);
        let probe_domain = if protocol.eq_ignore_ascii_case("udp") {
            ProbeDomain::DataUdp
        } else {
            ProbeDomain::Tcp
        };
        let ipver = match dst_ip {
            Some(IpAddr::V6(_)) => IpVersion::V6,
            _ => IpVersion::V4,
        };
        (
            self.resolve_outbound_name(&target, probe_domain, ipver),
            rule_desc,
        )
    }

    fn track_tcp(
        &self,
        stream: Box<dyn AsyncReadWrite>,
        meta: &InboundMeta,
        effective_target: &TargetAddr,
        proxy: String,
        rule: String,
        process: Option<String>,
    ) -> Box<dyn AsyncReadWrite> {
        let (destination, domain) = match effective_target {
            TargetAddr::Ip(addr) => (addr.to_string(), None),
            TargetAddr::Domain(host, port) => (format!("{host}:{port}"), Some(host.clone())),
        };
        self.tracker.track_stream(
            stream,
            meta.src_addr,
            destination,
            domain,
            proxy,
            rule,
            process,
        )
    }

    fn resolve_outbound_name(
        &self,
        name: &str,
        domain: ProbeDomain,
        ipver: IpVersion,
    ) -> RouteDecision {
        let trimmed = name.trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("direct")
            || trimmed.eq_ignore_ascii_case("must_direct")
        {
            return RouteDecision::Direct;
        }
        if trimmed.eq_ignore_ascii_case("block") {
            return RouteDecision::Block;
        }
        if let Some(node) = self.nodes.get(trimmed) {
            return RouteDecision::Node(Box::new(node.clone()));
        }
        if let Some(ep) = self.endpoints.get(trimmed) {
            return RouteDecision::Endpoint(ep);
        }
        if let Some(node) = self.groups.select_node_for_domain(trimmed, domain, ipver) {
            return RouteDecision::Node(Box::new(node.clone()));
        }
        RouteDecision::Direct
    }
}

#[async_trait]
impl InboundRouter for UserspaceRouter {
    async fn open_tcp(
        &self,
        meta: &InboundMeta,
        target: &TargetAddr,
    ) -> io::Result<Box<dyn AsyncReadWrite>> {
        let fakeip_target = self.resolve_fakeip_target(target);
        let effective_target = fakeip_target.as_ref().unwrap_or(target);
        let pname = if self.needs_process_lookup
            && let Some(ref lookup) = self.process_lookup
        {
            lookup(meta.src_addr, false)
        } else {
            None
        };
        let (domain, dst_ip) = match effective_target {
            TargetAddr::Domain(d, _) => (Some(d.as_str()), None),
            TargetAddr::Ip(sock) => (None, Some(sock.ip())),
        };
        let (decision, rule_desc) = self.decide_with_meta(
            domain,
            dst_ip,
            effective_target.port(),
            meta.src_addr,
            "tcp",
            pname.as_deref(),
            Some(meta),
        );
        let node = match decision {
            RouteDecision::Direct => {
                #[cfg(not(target_os = "windows"))]
                let stream = {
                    let stream = match effective_target {
                        TargetAddr::Ip(addr) => tokio::net::TcpStream::connect(*addr).await?,
                        TargetAddr::Domain(host, port) => {
                            tokio::net::TcpStream::connect((host.as_str(), *port)).await?
                        }
                    };
                    let _ = stream.set_nodelay(true);
                    stream
                };
                #[cfg(target_os = "windows")]
                let stream = match effective_target {
                    TargetAddr::Ip(addr) => {
                        honk_outbound::util::connect_marked_addr(*addr, None, self.connect_timeout)
                            .await?
                    }
                    TargetAddr::Domain(host, port) => {
                        let addrs: Vec<SocketAddr> =
                            tokio::net::lookup_host((host.as_str(), *port))
                                .await?
                                .collect();
                        honk_outbound::util::connect_marked_resolved(
                            &addrs,
                            None,
                            self.connect_timeout,
                        )
                        .await?
                    }
                };
                return Ok(self.track_tcp(
                    Box::new(stream),
                    meta,
                    effective_target,
                    "direct".to_owned(),
                    rule_desc,
                    pname,
                ));
            }
            RouteDecision::Block => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "blocked by outbound policy",
                ));
            }
            RouteDecision::Endpoint(ep) => {
                let target_addr = match effective_target {
                    TargetAddr::Ip(addr) => *addr,
                    TargetAddr::Domain(host, port) => {
                        tokio::net::lookup_host((host.as_str(), *port))
                            .await?
                            .next()
                            .ok_or_else(|| {
                                io::Error::new(io::ErrorKind::AddrNotAvailable, "DNS lookup empty")
                            })?
                    }
                };
                let ps = ep
                    .dial_tcp(target_addr, self.connect_timeout)
                    .await
                    .map_err(io::Error::other)?;
                return Ok(self.track_tcp(
                    ps.stream,
                    meta,
                    effective_target,
                    ep.tag().to_owned(),
                    rule_desc,
                    pname,
                ));
            }
            RouteDecision::Node(n) => *n,
        };
        let (dial_addr, dial_domain): (SocketAddr, Option<&str>) = match effective_target {
            TargetAddr::Ip(sock) => (*sock, None),
            TargetAddr::Domain(host, port) => {
                let addr = if matches!(
                    node.protocol(),
                    NodeProtocol::Socks5
                        | NodeProtocol::Http
                        | NodeProtocol::VLess
                        | NodeProtocol::VMess
                        | NodeProtocol::Trojan
                        | NodeProtocol::SS
                        | NodeProtocol::Hysteria2
                        | NodeProtocol::Tuic
                        | NodeProtocol::AnyTLS
                        | NodeProtocol::Snell
                        | NodeProtocol::Naive
                ) {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), *port)
                } else {
                    tokio::net::lookup_host((host.as_str(), *port))
                        .await?
                        .next()
                        .ok_or_else(|| {
                            io::Error::new(io::ErrorKind::AddrNotAvailable, "DNS lookup empty")
                        })?
                };
                (addr, Some(host.as_str()))
            }
        };
        let proxy_stream = self
            .registry
            .dial_runtime(
                Arc::clone(&self.runtimes),
                node.id,
                dial_addr,
                dial_domain,
                self.connect_timeout,
            )
            .await
            .map_err(io::Error::other)?;
        Ok(self.track_tcp(
            proxy_stream.stream,
            meta,
            effective_target,
            node.name,
            rule_desc,
            pname,
        ))
    }

    async fn open_udp(
        &self,
        meta: &InboundMeta,
        target: &TargetAddr,
    ) -> io::Result<Arc<dyn PacketTransport>> {
        let fakeip_target = self.resolve_fakeip_target(target);
        let effective_target = fakeip_target.as_ref().unwrap_or(target);
        let (resolved, domain_opt) = match effective_target {
            TargetAddr::Ip(addr) => (*addr, None),
            TargetAddr::Domain(host, port) => {
                let addr = tokio::net::lookup_host((host.as_str(), *port))
                    .await?
                    .next()
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::AddrNotAvailable, "DNS lookup empty")
                    })?;
                (addr, Some(host.as_str()))
            }
        };
        let pname = if self.needs_process_lookup
            && let Some(ref lookup) = self.process_lookup
        {
            lookup(meta.src_addr, true)
        } else {
            None
        };
        let (decision, _) = self.decide_with_meta(
            domain_opt,
            Some(resolved.ip()),
            resolved.port(),
            meta.src_addr,
            "udp",
            pname.as_deref(),
            Some(meta),
        );
        let node = match decision {
            RouteDecision::Direct => {
                let bind_addr: SocketAddr = match resolved {
                    SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
                };
                let sock = UdpSocket::bind(bind_addr).await?;
                sock.connect(resolved).await?;
                return Ok(Arc::new(UdpSocketTransport::new(Arc::new(sock), resolved)));
            }
            RouteDecision::Block => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "blocked by outbound policy",
                ));
            }
            RouteDecision::Endpoint(ep) => {
                return ep.dial_udp(resolved).await.map_err(io::Error::other);
            }
            RouteDecision::Node(n) => *n,
        };
        self.registry
            .dial_udp_transport_runtime(
                Arc::clone(&self.runtimes),
                node.id,
                resolved,
                domain_opt,
                self.connect_timeout,
            )
            .await
            .map_err(io::Error::other)
    }

    fn handle_l3_icmp(&self, packet: &[u8]) -> Option<Vec<u8>> {
        self.fakeip.as_ref()?.build_icmp_echo_reply(packet)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_by_pname_domain_cidr_and_srs() {
        let srs_bytes = honk_router::srs::SrsRuleSet::from_source_json(
            r#"{ "version": 3, "rules": [{ "domain_suffix": ["anthropic.com"] }] }"#,
        )
        .expect("build srs")
        .to_bytes()
        .expect("encode srs");
        let dir = tempfile::tempdir().unwrap();
        let srs_path = dir.path().join("ai.srs");
        std::fs::write(&srs_path, &srs_bytes).unwrap();

        let json = format!(
            r#"{{
                "outbounds": [
                    {{ "tag": "proxy_a", "type": "socks", "server": "127.0.0.1", "server_port": 1080 }},
                    {{ "tag": "g_proxy", "type": "selector", "outbounds": ["proxy_a"] }}
                ],
                "route": {{
                    "rule_set": [
                        {{ "tag": "ai-bin", "type": "local", "format": "binary", "path": "{}" }}
                    ],
                    "rules": [
                        {{ "process_name": ["curl"], "outbound": "block" }},
                        {{ "rule_set": "ai-bin", "outbound": "g_proxy" }},
                        {{ "ip_cidr": ["10.0.0.0/8"], "outbound": "direct" }}
                    ],
                    "final": "direct"
                }}
            }}"#,
            srs_path.display().to_string().replace('\\', "\\\\")
        );
        let cfg = Config::from_json_str(&json).expect("parse json");
        let router = UserspaceRouter::from_config(&cfg, None, None).expect("build router");
        let src: SocketAddr = "127.0.0.1:50000".parse().unwrap();

        assert!(matches!(
            router.decide(Some("example.com"), None, 443, src, "tcp", Some("curl.exe")),
            RouteDecision::Block
        ));
        assert!(matches!(
            router.decide(Some("api.anthropic.com"), None, 443, src, "tcp", None),
            RouteDecision::Node(n) if n.name == "proxy_a"
        ));
        assert!(matches!(
            router.decide(
                None,
                Some("10.1.2.3".parse().unwrap()),
                80,
                src,
                "tcp",
                None
            ),
            RouteDecision::Direct
        ));

        // Clash Direct mode overrides non-must proxy rules.
        *router.mode_state().write() = ModeState::new("Direct", "g_proxy");
        assert!(matches!(
            router.decide(Some("api.anthropic.com"), None, 443, src, "tcp", None),
            RouteDecision::Direct
        ));
    }

    #[test]
    fn fakeip_store_resolves_target_cross_platform() {
        let json = r#"{
            "dns": {
                "servers": [
                    { "tag": "fakeip", "type": "fakeip", "inet4_range": "198.18.0.0/24" }
                ]
            },
            "outbounds": [
                { "tag": "direct", "type": "direct" }
            ],
            "route": { "final": "direct" }
        }"#;
        let cfg = Config::from_json_str(json).expect("parse json");
        let router = UserspaceRouter::from_config(&cfg, None, None).expect("build router");
        let store = router.fakeip_store().expect("fakeip enabled");
        let ip = store.allocate("example.org", false).expect("allocate v4");
        let resolved = router
            .resolve_fakeip_target(&TargetAddr::Ip(SocketAddr::new(ip, 443)))
            .expect("reverse lookup");
        assert!(matches!(resolved, TargetAddr::Domain(d, 443) if d == "example.org"));
    }
}
