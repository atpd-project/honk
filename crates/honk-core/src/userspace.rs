//! Unified cross-platform userspace [`InboundRouter`] backed by
//! `honk_router::Router`, `honk_group::group::GroupManager`, and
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
use honk_group::alive::{AliveDialerSet, IpVersion, ProbeDomain};
use honk_group::group::{GroupManager, SelectionNetwork, SelectorNetworks};
use honk_inbound::{InboundMeta, InboundRouter, TargetAddr};
use honk_outbound::proxy::{AsyncReadWrite, PacketTransport, ProxyRegistry, UdpSocketTransport};
use honk_outbound::runtime::OutboundRuntimeRegistry;
use honk_router::{ConnectionInfo, Router};
use tokio::net::UdpSocket;

use crate::connection_tracker::ConnectionTracker;
use crate::mode::{ModeState, SharedModeState};
use crate::stats::StatsManager;
use honk_dns::DnsResolver;
use honk_dns::fakeip::FakeIpStore;
use honk_provider::state::StateDb;
use honk_provider::state::cache::CacheDb;

/// Update the global WAN egress interface used by bypass-marked outbound sockets.
pub use honk_transport::util::set_wan_device;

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

/// Atomically reloadable snapshot of routing, group, outbound runtime, and DNS state.
struct UserspaceState {
    config: Arc<Config>,
    router: Router,
    groups: Arc<GroupManager>,
    group_names: Vec<String>,
    rule_summaries: Vec<(String, String, String)>,
    nodes: Arc<HashMap<String, Node>>,
    needs_process_lookup: bool,
    runtimes: Arc<OutboundRuntimeRegistry>,
    dns_resolver: Option<Arc<DnsResolver>>,
    connect_timeout: Duration,
    check_interval: Duration,
    check_timeout: Duration,
}

impl UserspaceState {
    fn build(
        cfg: &Config,
        alive: &Arc<AliveDialerSet>,
        fakeip: &Option<Arc<FakeIpStore>>,
    ) -> anyhow::Result<Self> {
        let mut cfg_nodes = cfg.nodes_vec();
        let _ = honk_config::node::bind_node_collection(&mut cfg_nodes)?;
        let mut cfg_groups = cfg.groups_vec();
        honk_config::resolve_group_filters(&mut cfg_groups, &cfg_nodes, &cfg.subscriptions);
        let mut nodes_map = HashMap::with_capacity(cfg_nodes.len());
        for node in &cfg_nodes {
            nodes_map.insert(node.name.clone(), node.clone());
        }
        let nodes = Arc::new(nodes_map);

        let health_targets: HashMap<uuid::Uuid, (&str, Option<&str>)> = cfg_nodes
            .iter()
            .map(|n| (n.id, (n.name.as_str(), Some(n.address.as_str()))))
            .collect();
        alive.sync_registrations(health_targets);

        let group_urls: Vec<(String, String)> = cfg_groups
            .iter()
            .filter_map(|g| g.check_url.as_ref().map(|u| (g.name.clone(), u.clone())))
            .collect();
        alive.sync_group_check_urls(&group_urls);

        let groups = Arc::new(GroupManager::with_alive_set(
            &cfg_groups,
            &cfg_nodes,
            Some(Arc::clone(alive)),
        ));
        groups.publish_selected_probe_nodes();

        let check_interval = Duration::from_secs(cfg.runtime().check_interval_secs.max(10));
        let check_timeout =
            Duration::from_millis(cfg.runtime().connect_timeout_ms.clamp(1000, 10000));
        {
            let gm = Arc::clone(&groups);
            alive.set_score_feedback_factory(move |node_id, context| {
                gm.feedback_for_node(node_id, context)
                    .map(|feedback| feedback.with_probe_interval(check_interval))
            });
        }

        let group_names: Vec<String> = cfg_groups.iter().map(|g| g.name.clone()).collect();
        let rule_summaries: Vec<(String, String, String)> = cfg
            .routing
            .rules
            .iter()
            .map(|r| {
                let kind = if !r.condition.domain_suffix.is_empty() {
                    "DOMAIN-SUFFIX"
                } else if !r.condition.domain.is_empty() {
                    "DOMAIN"
                } else if !r.condition.ip.is_empty() {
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
                    .or_else(|| r.condition.ip.first())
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
        let runtimes = Arc::new(OutboundRuntimeRegistry::build(&cfg_nodes)?);
        groups.bind_transport_quality(&runtimes);

        let dns_resolver = if cfg.dns.has_upstreams() || cfg.dns.fakeip().is_some() {
            match DnsResolver::new(&cfg.dns) {
                Ok(resolver) => {
                    if let Some(store) = fakeip {
                        resolver
                            .forwarder()
                            .set_fakeip_store(Some(Arc::clone(store)));
                    }
                    Some(Arc::new(resolver))
                }
                Err(err) => {
                    tracing::warn!(error = %err, "failed to initialize cross-platform DnsResolver; falling back to OS DNS");
                    None
                }
            }
        } else {
            None
        };

        Ok(Self {
            config: Arc::new(cfg.clone()),
            router,
            groups,
            group_names,
            rule_summaries,
            nodes,
            needs_process_lookup,
            runtimes,
            dns_resolver,
            connect_timeout: Duration::from_millis(cfg.runtime().connect_timeout_ms.max(1000)),
            check_interval,
            check_timeout,
        })
    }
}

/// Unified cross-platform userspace router (`honk-router` + `GroupManager` +
/// `OutboundRuntimeRegistry` + `EndpointManager` + `FakeIpStore` + `DnsResolver` +
/// `AliveDialerSet` + `SharedModeState`).
pub struct UserspaceRouter {
    state: parking_lot::RwLock<Arc<UserspaceState>>,
    alive: Arc<AliveDialerSet>,
    endpoints: Arc<EndpointManager>,
    outbound_override: Option<String>,
    process_lookup: Option<ProcessLookupFn>,
    registry: Arc<ProxyRegistry>,
    state_db: Option<Arc<StateDb>>,
    fakeip: Option<Arc<FakeIpStore>>,
    mode: SharedModeState,
    tracker: Arc<ConnectionTracker>,
    stats: Arc<StatsManager>,
}

impl UserspaceRouter {
    pub fn from_config(
        cfg: &Config,
        outbound_override: Option<&str>,
        process_lookup: Option<ProcessLookupFn>,
    ) -> anyhow::Result<Self> {
        let endpoints = Arc::new(EndpointManager::from_configs(&cfg.endpoints)?);
        let alive = Arc::new(AliveDialerSet::new());
        let registry = Arc::new(ProxyRegistry::default_resolver()?);
        let state_db = (!cfg.runtime().data_dir.trim().is_empty()).then_some(cfg.runtime().data_dir.as_str()).and_then(|dir| {
            match StateDb::open(std::path::Path::new(dir)) {
                Ok(db) => Some(Arc::new(db)),
                Err(err) => {
                    tracing::warn!(dir, error = %err, "failed to open cross-platform StateDb; running with in-memory state");
                    None
                }
            }
        });
        let cache_db = state_db
            .as_ref()
            .and_then(|db| match CacheDb::open(Arc::clone(db)) {
                Ok(cache) => Some(Arc::new(cache)),
                Err(err) => {
                    tracing::warn!(error = %err, "failed to open cross-platform CacheDb");
                    None
                }
            });
        let fakeip = cfg.dns.fakeip().map(|fakeip_cfg| {
            FakeIpStore::open(
                fakeip_cfg.clone(),
                cache_db.map(|db| db as Arc<dyn honk_adapter::DnsCacheStore>),
            )
        });
        let initial_state = Arc::new(UserspaceState::build(cfg, &alive, &fakeip)?);
        let default_mode = cfg.experimental.clash_api.default_mode.as_str();
        let default_global = cfg.routing.default_outbound.as_str();
        let mode = Arc::new(parking_lot::RwLock::new(ModeState::new(
            default_mode,
            default_global,
        )));
        Ok(Self {
            state: parking_lot::RwLock::new(initial_state),
            alive,
            endpoints,
            outbound_override: outbound_override.map(str::to_owned),
            process_lookup,
            registry,
            state_db,
            fakeip,
            mode,
            tracker: Arc::new(ConnectionTracker::new()),
            stats: Arc::new(StatsManager::new()),
        })
    }

    fn state(&self) -> Arc<UserspaceState> {
        Arc::clone(&self.state.read())
    }

    /// Atomically reload routing rules, groups, nodes, runtimes, and DNS resolver.
    ///
    /// Fail-closed: if building the new state fails, the active configuration remains
    /// intact and the error is returned to the caller.
    pub fn reload(&self, cfg: &Config) -> anyhow::Result<()> {
        let new_state = UserspaceState::build(cfg, &self.alive, &self.fakeip)?;
        let old_state = self.state();
        for group in &old_state.group_names {
            if let Some(choice) = old_state
                .groups
                .get_selector_choice(group, SelectionNetwork::Tcp)
            {
                let _ = new_state
                    .groups
                    .set_selector_choice(group, &choice, SelectorNetworks::Tcp);
            }
            if let Some(choice) = old_state
                .groups
                .get_selector_choice(group, SelectionNetwork::Udp)
            {
                let _ = new_state
                    .groups
                    .set_selector_choice(group, &choice, SelectorNetworks::Udp);
            }
        }
        *self.state.write() = Arc::new(new_state);
        Ok(())
    }

    pub fn config(&self) -> Arc<Config> {
        Arc::clone(&self.state().config)
    }

    pub fn endpoints(&self) -> &Arc<EndpointManager> {
        &self.endpoints
    }

    pub fn alive_set(&self) -> &Arc<AliveDialerSet> {
        &self.alive
    }

    pub fn dns_resolver(&self) -> Option<Arc<DnsResolver>> {
        self.state().dns_resolver.clone()
    }

    pub fn check_schedule(&self) -> (Duration, Duration) {
        let s = self.state();
        (s.check_interval, s.check_timeout)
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

    pub fn state_db(&self) -> Option<Arc<StateDb>> {
        self.state_db.clone()
    }

    pub fn mode_state(&self) -> &SharedModeState {
        &self.mode
    }

    pub fn groups(&self) -> Arc<GroupManager> {
        Arc::clone(&self.state().groups)
    }

    pub fn group_names(&self) -> Vec<String> {
        self.state().group_names.clone()
    }

    pub fn nodes(&self) -> Arc<HashMap<String, Node>> {
        Arc::clone(&self.state().nodes)
    }

    pub fn rule_summaries(&self) -> Vec<(String, String, String)> {
        self.state().rule_summaries.clone()
    }

    async fn resolve_domain_addrs(
        state: &UserspaceState,
        host: &str,
        port: u16,
        src_addr: SocketAddr,
    ) -> io::Result<Vec<SocketAddr>> {
        if let Some(ref dns) = state.dns_resolver
            && let Ok(resolved) = dns.resolve_for_source(host, src_addr).await
        {
            let mut addrs = Vec::with_capacity(resolved.ipv4.len() + resolved.ipv6.len());
            for ip in resolved.ipv4.into_iter().chain(resolved.ipv6) {
                addrs.push(SocketAddr::new(ip, port));
            }
            if !addrs.is_empty() {
                return Ok(addrs);
            }
        }
        Ok(tokio::net::lookup_host((host, port)).await?.collect())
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
        let state = self.state();
        let (action, matched) = state.router.route_action(&info);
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
                || state.nodes.contains_key(global_sel)
                || self.endpoints.get(global_sel).is_some()
                || state.groups.get_group_policy(global_sel).is_some());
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
            self.resolve_outbound_name(&state, &target, probe_domain, ipver),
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
        state: &UserspaceState,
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
        if let Some(node) = state.nodes.get(trimmed) {
            return RouteDecision::Node(Box::new(node.clone()));
        }
        if let Some(ep) = self.endpoints.get(trimmed) {
            return RouteDecision::Endpoint(ep);
        }
        if let Some(node) = state.groups.select_node_for_domain(trimmed, domain, ipver) {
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
        let state = self.state();
        let fakeip_target = self.resolve_fakeip_target(target);
        let effective_target = fakeip_target.as_ref().unwrap_or(target);
        let pname = if state.needs_process_lookup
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
                        TargetAddr::Ip(addr) => tokio::time::timeout(
                            state.connect_timeout,
                            tokio::net::TcpStream::connect(*addr),
                        )
                        .await
                        .map_err(|_| {
                            io::Error::new(io::ErrorKind::TimedOut, "direct TCP connect timed out")
                        })??,
                        TargetAddr::Domain(host, port) => {
                            let addrs =
                                Self::resolve_domain_addrs(&state, host, *port, meta.src_addr)
                                    .await?;
                            let addr = addrs.first().copied().ok_or_else(|| {
                                io::Error::new(io::ErrorKind::AddrNotAvailable, "DNS lookup empty")
                            })?;
                            tokio::time::timeout(
                                state.connect_timeout,
                                tokio::net::TcpStream::connect(addr),
                            )
                            .await
                            .map_err(|_| {
                                io::Error::new(
                                    io::ErrorKind::TimedOut,
                                    "direct TCP connect timed out",
                                )
                            })??
                        }
                    };
                    let _ = stream.set_nodelay(true);
                    stream
                };
                #[cfg(target_os = "windows")]
                let stream = match effective_target {
                    TargetAddr::Ip(addr) => {
                        honk_transport::util::connect_marked_addr(
                            *addr,
                            None,
                            state.connect_timeout,
                        )
                        .await?
                    }
                    TargetAddr::Domain(host, port) => {
                        let addrs =
                            Self::resolve_domain_addrs(&state, host, *port, meta.src_addr).await?;
                        honk_transport::util::connect_marked_resolved(
                            &addrs,
                            None,
                            state.connect_timeout,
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
                        let addrs =
                            Self::resolve_domain_addrs(&state, host, *port, meta.src_addr).await?;
                        addrs.first().copied().ok_or_else(|| {
                            io::Error::new(io::ErrorKind::AddrNotAvailable, "DNS lookup empty")
                        })?
                    }
                };
                let ps = ep
                    .dial_tcp(target_addr, state.connect_timeout)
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
                    let addrs =
                        Self::resolve_domain_addrs(&state, host, *port, meta.src_addr).await?;
                    addrs.first().copied().ok_or_else(|| {
                        io::Error::new(io::ErrorKind::AddrNotAvailable, "DNS lookup empty")
                    })?
                };
                (addr, Some(host.as_str()))
            }
        };
        let proxy_stream = self
            .registry
            .dial_runtime(
                Arc::clone(&state.runtimes),
                node.id,
                dial_addr,
                dial_domain,
                state.connect_timeout,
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
        let state = self.state();
        let fakeip_target = self.resolve_fakeip_target(target);
        let effective_target = fakeip_target.as_ref().unwrap_or(target);
        let (resolved, domain_opt) = match effective_target {
            TargetAddr::Ip(addr) => (*addr, None),
            TargetAddr::Domain(host, port) => {
                let addrs = Self::resolve_domain_addrs(&state, host, *port, meta.src_addr).await?;
                let addr = addrs.first().copied().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::AddrNotAvailable, "DNS lookup empty")
                })?;
                (addr, Some(host.as_str()))
            }
        };
        let pname = if state.needs_process_lookup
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
                Arc::clone(&state.runtimes),
                node.id,
                resolved,
                domain_opt,
                state.connect_timeout,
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

    #[test]
    fn reload_atomically_updates_rules_and_wires_dns_resolver() {
        let cfg1 = Config::from_json_str(
            r#"{
                "dns": {
                    "servers": [{ "tag": "cf", "type": "udp", "server": "1.1.1.1" }]
                },
                "outbounds": [{ "tag": "direct", "type": "direct" }],
                "route": {
                    "rules": [{ "domain": ["blocked.example"], "outbound": "block" }],
                    "final": "direct"
                }
            }"#,
        )
        .expect("cfg1");
        let router = UserspaceRouter::from_config(&cfg1, None, None).expect("router");
        assert!(router.dns_resolver().is_some());
        let src: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        assert!(matches!(
            router.decide(Some("blocked.example"), None, 443, src, "tcp", None),
            RouteDecision::Block
        ));

        let cfg2 = Config::from_json_str(
            r#"{
                "outbounds": [{ "tag": "direct", "type": "direct" }],
                "route": {
                    "rules": [{ "domain": ["other.example"], "outbound": "block" }],
                    "final": "direct"
                }
            }"#,
        )
        .expect("cfg2");
        router.reload(&cfg2).expect("reload");
        assert!(matches!(
            router.decide(Some("blocked.example"), None, 443, src, "tcp", None),
            RouteDecision::Direct
        ));
        assert!(matches!(
            router.decide(Some("other.example"), None, 443, src, "tcp", None),
            RouteDecision::Block
        ));
    }
}
