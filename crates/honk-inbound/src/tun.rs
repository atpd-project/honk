//! Unified cross-platform L3 TUN inbound (`type: "tun"`), powered by `honk-tun` + `honk-netstack`.
//!
//! Bridges `honk-tun` (`Linux /dev/net/tun` multi-queue, `Android VpnService` fd,
//! `macOS utun` batch, `Windows Wintun` runtime-direct read) into [`InboundRouter`].

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use honk_config::inbound::{InboundConfig, TunInboundConfig};
use honk_outbound::proxy::PacketTransport;
use honk_tun::compat::{Address, BoxStream, FlowKey, Tasks, UdpReply};
use honk_tun::{
    Congestion, DeviceSource, FlowSink, IdRange, Prefix, TunDeps, TunOptions, TunRunner,
};
use parking_lot::Mutex;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{debug, info};

use crate::{InboundMeta, InboundRouter, TargetAddr, relay_bidirectional};

const DEFAULT_UDP_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_UDP_SESSIONS: usize = 4096;

struct UdpSession {
    transport: Arc<dyn PacketTransport>,
    last_active: Arc<Mutex<Instant>>,
    reply_task: JoinHandle<()>,
}

/// Bridges [`honk_tun::FlowSink`] TCP/UDP flows into any [`InboundRouter`].
pub struct RouterFlowSink {
    inbound_name: String,
    router: Arc<dyn InboundRouter>,
    udp_timeout: Duration,
    udp_sessions: Arc<Mutex<HashMap<(SocketAddr, SocketAddr), UdpSession>>>,
}

impl RouterFlowSink {
    pub fn new(
        inbound_name: String,
        router: Arc<dyn InboundRouter>,
        udp_timeout: Duration,
    ) -> Self {
        Self {
            inbound_name,
            router,
            udp_timeout,
            udp_sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl Drop for RouterFlowSink {
    fn drop(&mut self) {
        for (_, session) in self.udp_sessions.lock().drain() {
            session.reply_task.abort();
        }
    }
}

impl FlowSink for RouterFlowSink {
    fn tcp(&self, flow: FlowKey, stream: BoxStream) {
        let router = Arc::clone(&self.router);
        let name = self.inbound_name.clone();
        tokio::spawn(async move {
            let meta = InboundMeta {
                inbound_name: name.clone(),
                inbound_type: "tun",
                protocol: "tun",
                auth_user: None,
                src_addr: flow.src,
            };
            let target = TargetAddr::Ip(flow.dst);
            match router.open_tcp(&meta, &target).await {
                Ok(upstream) => relay_bidirectional(stream, upstream, &name).await,
                Err(err) => {
                    debug!(inbound = %name, dst = %flow.dst, error = %err, "tun TCP dial failed");
                }
            }
        });
    }

    fn udp(&self, flow: FlowKey, payload: &[u8], reply: &Arc<dyn UdpReply>) {
        let key = (flow.src, flow.dst);
        let existing = {
            let mut map = self.udp_sessions.lock();
            if map.len() >= MAX_UDP_SESSIONS {
                let cutoff = Instant::now() - self.udp_timeout;
                map.retain(|_, v| {
                    let alive = *v.last_active.lock() > cutoff;
                    if !alive {
                        v.reply_task.abort();
                    }
                    alive
                });
            }
            map.get(&key).map(|entry| {
                *entry.last_active.lock() = Instant::now();
                Arc::clone(&entry.transport)
            })
        };

        let payload = payload.to_vec();
        if let Some(transport) = existing {
            tokio::spawn(async move {
                let _ = transport.send_packet(&payload).await;
            });
            return;
        }

        let router = Arc::clone(&self.router);
        let sessions = Arc::clone(&self.udp_sessions);
        let reply = Arc::clone(reply);
        let name = self.inbound_name.clone();
        tokio::spawn(async move {
            let meta = InboundMeta {
                inbound_name: name,
                inbound_type: "tun",
                protocol: "tun",
                auth_user: None,
                src_addr: flow.src,
            };
            let target = TargetAddr::Ip(flow.dst);
            let Ok(transport) = router.open_udp(&meta, &target).await else {
                return;
            };
            let last_active = Arc::new(Mutex::new(Instant::now()));
            let reply_t = Arc::clone(&transport);
            let reply_active = Arc::clone(&last_active);
            let reply_task = tokio::spawn(async move {
                let mut buf = vec![0u8; 65535];
                while let Ok((n, remote_src)) = reply_t.recv_packet(&mut buf).await {
                    *reply_active.lock() = Instant::now();
                    if reply
                        .write_back(&buf[..n], &Address::Socket(remote_src))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            });
            let _ = transport.send_packet(&payload).await;
            let mut map = sessions.lock();
            if let Some(prev) = map.insert(
                key,
                UdpSession {
                    transport,
                    last_active,
                    reply_task,
                },
            ) {
                prev.reply_task.abort();
            }
        });
    }
}

/// Convert [`TunInboundConfig`] into [`honk_tun::TunOptions`] and [`Congestion`].
pub fn build_tun_options(
    inbound_name: &str,
    tun: &TunInboundConfig,
) -> anyhow::Result<(TunOptions, Congestion)> {
    let mut opts = TunOptions {
        device: tun.interface_name.clone(),
        inbound_name: inbound_name.to_owned(),
        auto_route: tun.auto_route,
        strict_route: tun.strict_route,
        include_interface: tun.include_interface.clone(),
        exclude_interface: tun.exclude_interface.clone(),
        dns_hijack: tun.dns_hijack.clone(),
        disable_icmp_forwarding: tun.disable_icmp_forwarding,
        ..TunOptions::default()
    };

    if tun.mtu != 0 {
        opts.mtu = tun.mtu;
    }
    if tun.iproute2_table_index != 0 {
        opts.iproute2_table_index = tun.iproute2_table_index;
    }
    if tun.iproute2_rule_index != 0 {
        opts.iproute2_rule_index = tun.iproute2_rule_index;
    }
    if let Some(max_flows) = tun.max_tcp_flows {
        opts.max_tcp_flows = max_flows;
    }
    if let Some(raw_timeout) = tun.udp_timeout.as_deref()
        && let Some(secs) = honk_config::types::parse_duration_secs(raw_timeout)
        && secs > 0
    {
        opts.udp_timeout = Duration::from_secs(secs);
    } else {
        opts.udp_timeout = DEFAULT_UDP_TIMEOUT;
    }

    for raw in &tun.address {
        let prefix = Prefix::parse(raw)
            .ok_or_else(|| anyhow::anyhow!("invalid tun address CIDR '{raw}'"))?;
        if prefix.is_ipv4() {
            opts.inet4_address.push(prefix);
        } else {
            opts.inet6_address.push(prefix);
        }
    }
    for raw in &tun.route_address {
        let prefix = Prefix::parse(raw)
            .ok_or_else(|| anyhow::anyhow!("invalid tun route_address CIDR '{raw}'"))?;
        opts.route_address.push(prefix);
    }
    for raw in &tun.route_exclude_address {
        let prefix = Prefix::parse(raw)
            .ok_or_else(|| anyhow::anyhow!("invalid tun route_exclude_address CIDR '{raw}'"))?;
        opts.route_exclude_address.push(prefix);
    }
    for &uid in &tun.include_uid {
        opts.include_uid.push(IdRange::single(uid));
    }
    for raw in &tun.include_uid_range {
        let range = IdRange::parse(raw)
            .ok_or_else(|| anyhow::anyhow!("invalid tun include_uid_range '{raw}'"))?;
        opts.include_uid.push(range);
    }
    for &uid in &tun.exclude_uid {
        opts.exclude_uid.push(IdRange::single(uid));
    }
    for raw in &tun.exclude_uid_range {
        let range = IdRange::parse(raw)
            .ok_or_else(|| anyhow::anyhow!("invalid tun exclude_uid_range '{raw}'"))?;
        opts.exclude_uid.push(range);
    }

    let congestion = match tun
        .congestion
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
    {
        Some(ref s) if s == "bbr" => Congestion::Bbr,
        Some(ref s) if s == "reno" => Congestion::Reno,
        Some(ref s) if s == "cubic" => Congestion::Cubic,
        None => Congestion::Bbr,
        Some(other) => anyhow::bail!("unsupported tun congestion controller '{other}'"),
    };

    Ok((opts, congestion))
}

pub(crate) async fn spawn(
    cfg: InboundConfig,
    router: Arc<dyn InboundRouter>,
) -> anyhow::Result<JoinHandle<()>> {
    let tun = cfg
        .tun
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("inbound '{}': missing tun options", cfg.name))?;
    let (opts, congestion) = build_tun_options(&cfg.name, tun)?;

    #[cfg(unix)]
    let source = if let Some(raw_fd) = tun.fd {
        use std::os::fd::FromRawFd;
        // SAFETY: Caller hands over ownership of a pre-opened TUN file descriptor (e.g. Android VpnService).
        DeviceSource::Adopt(unsafe { std::os::fd::OwnedFd::from_raw_fd(raw_fd) })
    } else {
        DeviceSource::Create
    };
    #[cfg(not(unix))]
    let source = DeviceSource::Create;

    let tracker = TaskTracker::new();
    let stop = CancellationToken::new();
    let tasks = Tasks::current(tracker.clone(), stop.clone());
    let sink = Arc::new(RouterFlowSink::new(
        cfg.name.clone(),
        router,
        opts.udp_timeout,
    ));
    let deps = TunDeps {
        sink,
        dns: None,
        congestion,
        exclusion: None,
        tasks,
    };

    let runner = TunRunner::start(&opts, source, deps).wait().await?;
    info!(
        inbound = %cfg.name,
        device = %runner.device_name(),
        mtu = opts.mtu,
        auto_route = opts.auto_route,
        "TUN inbound started via honk-tun"
    );

    Ok(tokio::spawn(async move {
        let _runner = runner;
        let _tracker = tracker;
        stop.cancelled().await;
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_tun_options_maps_singbox_fields_and_congestion() {
        let tun = TunInboundConfig {
            interface_name: Some("honk0".into()),
            mtu: 9000,
            address: vec!["172.19.0.1/30".into(), "fdfe:dcba:9876::1/126".into()],
            auto_route: true,
            strict_route: true,
            route_address: vec!["0.0.0.0/1".into()],
            route_exclude_address: vec!["192.168.0.0/16".into()],
            include_uid: vec![1000],
            exclude_uid_range: vec!["2000:2010".into()],
            iproute2_table_index: 2022,
            iproute2_rule_index: 9000,
            dns_hijack: vec!["any:53".into()],
            disable_icmp_forwarding: true,
            max_tcp_flows: Some(2048),
            congestion: Some("bbr".into()),
            udp_timeout: Some("2m".into()),
            ..Default::default()
        };

        let (opts, cc) = build_tun_options("tun-in", &tun).expect("valid tun options");
        assert_eq!(opts.device.as_deref(), Some("honk0"));
        assert_eq!(opts.mtu, 9000);
        assert_eq!(opts.inet4_address.len(), 1);
        assert_eq!(opts.inet6_address.len(), 1);
        assert!(opts.auto_route && opts.strict_route);
        assert_eq!(opts.route_address.len(), 1);
        assert_eq!(opts.route_exclude_address.len(), 1);
        assert_eq!(opts.include_uid.len(), 1);
        assert_eq!(opts.exclude_uid.len(), 1);
        assert_eq!(opts.max_tcp_flows, 2048);
        assert_eq!(opts.udp_timeout, Duration::from_secs(120));
        assert!(opts.disable_icmp_forwarding);
        assert_eq!(cc, Congestion::Bbr);
    }

    #[test]
    fn build_tun_options_rejects_invalid_cidr() {
        let tun = TunInboundConfig {
            address: vec!["not-a-cidr".into()],
            ..Default::default()
        };
        assert!(build_tun_options("tun-bad", &tun).is_err());
    }
}
