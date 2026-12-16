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
use honk_inbound::{InboundMeta, InboundRouter, TargetAddr};
use honk_outbound::alive::{IpVersion, ProbeDomain};
use honk_outbound::group::GroupManager;
use honk_outbound::proxy::{AsyncReadWrite, PacketTransport, ProxyRegistry, UdpSocketTransport};
use honk_outbound::runtime::OutboundRuntimeRegistry;
use honk_router::{ConnectionInfo, Router};
use tokio::net::{TcpStream, UdpSocket};

/// Optional platform hook resolving a client socket's owning process name.
pub type ProcessLookupFn = Arc<dyn Fn(SocketAddr, bool) -> Option<String> + Send + Sync>;

/// Resolved outbound decision from [`UserspaceRouter::decide`].
#[derive(Debug, Clone)]
pub enum RouteDecision {
    Direct,
    Block,
    Node(Box<Node>),
}

/// Unified cross-platform userspace router (`honk-router` + `GroupManager` +
/// `OutboundRuntimeRegistry`).
pub struct UserspaceRouter {
    router: Router,
    groups: GroupManager,
    nodes: HashMap<String, Node>,
    outbound_override: Option<String>,
    needs_process_lookup: bool,
    process_lookup: Option<ProcessLookupFn>,
    registry: Arc<ProxyRegistry>,
    runtimes: Arc<OutboundRuntimeRegistry>,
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
        let groups = GroupManager::new(&cfg.groups, &cfg.nodes);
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
        Ok(Self {
            router,
            groups,
            nodes,
            outbound_override: outbound_override.map(str::to_owned),
            needs_process_lookup,
            process_lookup,
            registry,
            runtimes,
            connect_timeout: Duration::from_millis(cfg.global.connect_timeout_ms.max(1000)),
        })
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
        // Strip `.exe` suffix on Windows so rules written for `curl` match `curl.exe`.
        let normalized_pname = process_name.map(|p| {
            let trimmed = p.trim();
            if trimmed.len() > 4 && trimmed[trimmed.len() - 4..].eq_ignore_ascii_case(".exe") {
                trimmed[..trimmed.len() - 4].to_owned()
            } else {
                trimmed.to_owned()
            }
        });
        let info = ConnectionInfo {
            domain: domain.map(str::to_owned),
            dst_ip: dst_ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            dst_port,
            src_ip: src_addr.ip(),
            src_port: src_addr.port(),
            protocol,
            process_name: normalized_pname,
            ..Default::default()
        };
        let (action, matched) = self.router.route_action(&info);
        let target = if matched.is_none()
            && let Some(ref over) = self.outbound_override
        {
            over.as_str()
        } else {
            action.outbound.as_str()
        };
        let probe_domain = if protocol.eq_ignore_ascii_case("udp") {
            ProbeDomain::Udp
        } else {
            ProbeDomain::Tcp
        };
        let ipver = match dst_ip {
            Some(IpAddr::V6(_)) => IpVersion::V6,
            _ => IpVersion::V4,
        };
        self.resolve_outbound_name(target, probe_domain, ipver)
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
        let pname = if self.needs_process_lookup
            && let Some(ref lookup) = self.process_lookup
        {
            lookup(meta.src_addr, false)
        } else {
            None
        };
        let (domain, dst_ip) = match target {
            TargetAddr::Domain(d, _) => (Some(d.as_str()), None),
            TargetAddr::Ip(sock) => (None, Some(sock.ip())),
        };
        let node = match self.decide(
            domain,
            dst_ip,
            target.port(),
            meta.src_addr,
            "tcp",
            pname.as_deref(),
        ) {
            RouteDecision::Direct => {
                let stream = match target {
                    TargetAddr::Ip(addr) => TcpStream::connect(*addr).await?,
                    TargetAddr::Domain(host, port) => {
                        TcpStream::connect((host.as_str(), *port)).await?
                    }
                };
                let _ = stream.set_nodelay(true);
                return Ok(Box::new(stream));
            }
            RouteDecision::Block => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "blocked by outbound policy",
                ));
            }
            RouteDecision::Node(n) => *n,
        };
        let entry = self.registry.find(node.protocol()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unsupported outbound protocol {:?}", node.protocol()),
            )
        })?;
        let tcp = entry.tcp.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                format!("outbound {:?} does not support TCP", node.protocol()),
            )
        })?;
        let (dial_addr, dial_domain): (SocketAddr, Option<&str>) = match target {
            TargetAddr::Ip(sock) => (*sock, None),
            TargetAddr::Domain(host, port) => {
                let addr = if matches!(
                    node.protocol(),
                    NodeProtocol::Socks5
                        | NodeProtocol::Http
                        | NodeProtocol::Vless
                        | NodeProtocol::Vmess
                        | NodeProtocol::Trojan
                        | NodeProtocol::Shadowsocks
                        | NodeProtocol::Hysteria2
                        | NodeProtocol::Tuic
                        | NodeProtocol::AnyTls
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
        if let Some(runtime) = self.runtimes.get(&node.id) {
            tcp.dial_runtime(runtime, dial_addr, dial_domain, self.connect_timeout)
                .await
                .map_err(io::Error::other)
        } else {
            tcp.dial(&node, dial_addr, dial_domain, self.connect_timeout)
                .await
                .map_err(io::Error::other)
        }
    }

    async fn open_udp(
        &self,
        meta: &InboundMeta,
        target: &TargetAddr,
    ) -> io::Result<Box<dyn PacketTransport>> {
        let (resolved, domain_opt) = match target {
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
        let node = match self.decide(
            domain_opt,
            Some(resolved.ip()),
            resolved.port(),
            meta.src_addr,
            "udp",
            pname.as_deref(),
        ) {
            RouteDecision::Direct => {
                let bind_addr: SocketAddr = match resolved {
                    SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
                };
                let sock = UdpSocket::bind(bind_addr).await?;
                sock.connect(resolved).await?;
                return Ok(Box::new(UdpSocketTransport::new(sock, resolved)));
            }
            RouteDecision::Block => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "blocked by outbound policy",
                ));
            }
            RouteDecision::Node(n) => *n,
        };
        let entry = self.registry.find(node.protocol()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                format!("unsupported outbound protocol {:?}", node.protocol()),
            )
        })?;
        let packet = entry.packet.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                format!("outbound {:?} does not support UDP", node.protocol()),
            )
        })?;
        if let Some(runtime) = self.runtimes.get(&node.id) {
            packet
                .dial_udp_transport_runtime(runtime, resolved, domain_opt, self.connect_timeout)
                .await
                .map_err(io::Error::other)
        } else {
            packet
                .dial_udp_transport(&node, resolved, domain_opt, self.connect_timeout)
                .await
                .map_err(io::Error::other)
        }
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
    }
}
