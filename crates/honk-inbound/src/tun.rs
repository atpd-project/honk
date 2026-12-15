//! Unified cross-platform L3 TUN inbound (`type: "tun"`), bridging OS TUN
//! adapters (`Linux /dev/net/tun` & Android `VpnService` fd, `macOS utun`,
//! `Windows wintun`) into `ShardedNetstack` + `InboundRouter`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use honk_config::inbound::{InboundConfig, TunInboundConfig};
use honk_outbound::proxy::PacketTransport;
use honk_tailscale::netstack::udp::UdpFrameCodec;
use honk_tailscale::netstack::{L3PacketSink, ShardedNetstack};
use parking_lot::Mutex;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::{debug, info};

use crate::{InboundMeta, InboundRouter, TargetAddr};

const DEFAULT_MTU: u16 = 1500;
const DEFAULT_UDP_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_UDP_SESSIONS: usize = 4096;

struct UdpEntry {
    transport: Arc<dyn PacketTransport>,
    last_active: Arc<Mutex<Instant>>,
    reply_task: JoinHandle<()>,
}

fn effective_mtu(tun: &TunInboundConfig) -> u16 {
    if tun.mtu == 0 {
        DEFAULT_MTU
    } else {
        tun.mtu.clamp(68, u32::from(u16::MAX)) as u16
    }
}

fn effective_udp_timeout(tun: &TunInboundConfig) -> Duration {
    tun.udp_timeout
        .as_deref()
        .and_then(honk_config::types::parse_duration_secs)
        .filter(|&secs| secs > 0)
        .map(Duration::from_secs)
        .unwrap_or(DEFAULT_UDP_TIMEOUT)
}

/// Core L3 packet bridge shared by all OS TUN implementations and unit tests.
/// Routes ICMP FakeIP echoes directly via `router.handle_l3_icmp`, TCP via
/// `ShardedNetstack` + `router.open_tcp`, and UDP via `router.open_udp` +
/// `UdpFrameCodec::encode`.
pub(crate) fn spawn_netstack_bridge<G: Send + 'static>(
    inbound_name: String,
    mtu: u16,
    udp_timeout: Duration,
    sink: Arc<dyn L3PacketSink>,
    mut rx_packets: mpsc::Receiver<Vec<u8>>,
    router: Arc<dyn InboundRouter>,
    device_guard: G,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let _guard = device_guard;
        let shards = std::thread::available_parallelism().map_or(4, |n| n.get().clamp(2, 16));
        let (tcp_tx, mut tcp_rx) = mpsc::channel(512);
        let (udp_tx, mut udp_rx) = mpsc::channel(2048);
        let netstack =
            ShardedNetstack::new_with_inbound(mtu, shards, Arc::clone(&sink), tcp_tx, udp_tx);

        let tcp_router = Arc::clone(&router);
        let tcp_name = inbound_name.clone();
        let tcp_task = tokio::spawn(async move {
            while let Some(conn) = tcp_rx.recv().await {
                let router = Arc::clone(&tcp_router);
                let name = tcp_name.clone();
                tokio::spawn(async move {
                    let meta = InboundMeta {
                        inbound_name: name.clone(),
                        inbound_type: "tun",
                        protocol: "tun",
                        auth_user: None,
                        src_addr: conn.src,
                    };
                    match router.open_tcp(&meta, &TargetAddr::Ip(conn.dst)).await {
                        Ok(mut upstream) => {
                            let mut local = conn.stream;
                            let _ = tokio::io::copy_bidirectional_with_sizes(
                                &mut local,
                                &mut upstream,
                                256 * 1024,
                                256 * 1024,
                            )
                            .await;
                        }
                        Err(err) => {
                            debug!(inbound = %name, dst = %conn.dst, error = %err, "tun TCP dial failed");
                        }
                    }
                });
            }
        });

        let udp_router = Arc::clone(&router);
        let udp_name = inbound_name.clone();
        let udp_sink = Arc::clone(&sink);
        let udp_task = tokio::spawn(async move {
            let sessions: Arc<Mutex<HashMap<(SocketAddr, SocketAddr), UdpEntry>>> =
                Arc::new(Mutex::new(HashMap::new()));
            while let Some(pkt) = udp_rx.recv().await {
                let key = (pkt.src, pkt.dst);
                let existing = {
                    let mut map = sessions.lock();
                    if map.len() >= MAX_UDP_SESSIONS {
                        let cutoff = Instant::now() - udp_timeout;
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
                let transport = match existing {
                    Some(t) => t,
                    None => {
                        let meta = InboundMeta {
                            inbound_name: udp_name.clone(),
                            inbound_type: "tun",
                            protocol: "tun",
                            auth_user: None,
                            src_addr: pkt.src,
                        };
                        let Ok(t) = udp_router.open_udp(&meta, &TargetAddr::Ip(pkt.dst)).await
                        else {
                            continue;
                        };
                        let last_active = Arc::new(Mutex::new(Instant::now()));
                        let reply_t = Arc::clone(&t);
                        let reply_sink = Arc::clone(&udp_sink);
                        let reply_active = Arc::clone(&last_active);
                        let client_src = pkt.src;
                        let reply_task = tokio::spawn(async move {
                            let mut buf = vec![0u8; 65535];
                            while let Ok((n, remote_src)) = reply_t.recv_packet(&mut buf).await {
                                *reply_active.lock() = Instant::now();
                                if let Ok(frame) = UdpFrameCodec::encode(
                                    remote_src.ip(),
                                    remote_src.port(),
                                    client_src,
                                    mtu,
                                    &buf[..n],
                                ) {
                                    let _ = reply_sink.send_packets(&[frame]);
                                }
                            }
                        });
                        sessions.lock().insert(
                            key,
                            UdpEntry {
                                transport: Arc::clone(&t),
                                last_active,
                                reply_task,
                            },
                        );
                        t
                    }
                };
                let _ = transport.send_packet(&pkt.payload).await;
            }
            for (_, entry) in sessions.lock().drain() {
                entry.reply_task.abort();
            }
        });

        while let Some(pkt) = rx_packets.recv().await {
            if let Some(icmp_reply) = router.handle_l3_icmp(&pkt) {
                let _ = sink.send_packets(&[Bytes::from(icmp_reply)]);
                continue;
            }
            netstack.deliver_inbound(&pkt);
        }

        tcp_task.abort();
        udp_task.abort();
        netstack.shutdown().await;
    })
}

pub(crate) async fn spawn(
    cfg: InboundConfig,
    router: Arc<dyn InboundRouter>,
) -> anyhow::Result<JoinHandle<()>> {
    let tun = cfg
        .tun
        .clone()
        .ok_or_else(|| anyhow::anyhow!("inbound '{}': missing tun options", cfg.name))?;
    let mtu = effective_mtu(&tun);
    let udp_timeout = effective_udp_timeout(&tun);
    info!(
        inbound = %cfg.name,
        ifname = tun.interface_name.as_deref().unwrap_or("auto"),
        mtu,
        auto_route = tun.auto_route,
        "Starting TUN inbound"
    );
    platform::spawn_device(cfg.name, tun, mtu, udp_timeout, router).await
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod platform {
    use std::ffi::CString;
    use std::fs::OpenOptions;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::process::Command;
    use std::sync::Arc;
    use std::time::Duration;

    use anyhow::Context;
    use bytes::Bytes;
    use honk_config::inbound::TunInboundConfig;
    use honk_tailscale::netstack::{L3PacketSink, NetstackError};
    use ipnet::IpNet;
    use tokio::io::unix::AsyncFd;
    use tokio::sync::mpsc;
    use tokio::task::JoinHandle;
    use tracing::warn;

    use super::spawn_netstack_bridge;
    use crate::InboundRouter;

    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;
    const TUNSETIFF: u64 = 0x4004_54ca;
    const AUTO_ROUTE_TABLE: &str = "20226";

    #[repr(C)]
    struct Ifreq {
        ifr_name: [u8; 16],
        ifr_flags: libc::c_short,
        _pad: [u8; 22],
    }

    struct FdSink {
        fd: Arc<AsyncFd<OwnedFd>>,
    }

    impl L3PacketSink for FdSink {
        fn send_packets(&self, pkts: &[Bytes]) -> Result<(), NetstackError> {
            let raw = self.fd.as_raw_fd();
            for pkt in pkts {
                // SAFETY: `raw` is owned by `self.fd` while `FdSink` holds an `Arc`.
                let rc =
                    unsafe { libc::write(raw, pkt.as_ptr().cast::<libc::c_void>(), pkt.len()) };
                if rc < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() != std::io::ErrorKind::WouldBlock {
                        return Err(NetstackError::Io(err));
                    }
                }
            }
            Ok(())
        }
    }

    struct TunRouteGuard {
        _fd: Arc<AsyncFd<OwnedFd>>,
        rollback_cmds: Vec<Vec<String>>,
    }

    impl Drop for TunRouteGuard {
        fn drop(&mut self) {
            for args in self.rollback_cmds.iter().rev() {
                let _ = Command::new("ip").args(args).status();
            }
        }
    }

    fn run_ip(args: &[&str]) -> anyhow::Result<()> {
        let status = Command::new("ip")
            .args(args)
            .status()
            .with_context(|| format!("execute `ip {}`", args.join(" ")))?;
        anyhow::ensure!(
            status.success(),
            "`ip {}` exited with {}",
            args.join(" "),
            status
        );
        Ok(())
    }

    fn validate_ifname(raw: Option<&str>) -> anyhow::Result<String> {
        let name = raw.unwrap_or("honk0").trim();
        anyhow::ensure!(
            !name.is_empty()
                && name.len() <= 15
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
            "invalid TUN interface name '{name}'"
        );
        Ok(name.to_owned())
    }

    fn open_tun_fd(ifname: &str) -> anyhow::Result<(OwnedFd, String)> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")
            .context("open /dev/net/tun")?;
        let raw_fd = file.as_raw_fd();
        let cname = CString::new(ifname)?;
        let mut req = Ifreq {
            ifr_name: [0; 16],
            ifr_flags: IFF_TUN | IFF_NO_PI,
            _pad: [0; 22],
        };
        let bytes = cname.as_bytes_with_nul();
        let copy_len = bytes.len().min(req.ifr_name.len());
        req.ifr_name[..copy_len].copy_from_slice(&bytes[..copy_len]);

        // SAFETY: `raw_fd` is `/dev/net/tun` and `req` is zero-padded `struct ifreq`.
        let rc = unsafe { libc::ioctl(raw_fd, TUNSETIFF as _, &raw mut req) };
        anyhow::ensure!(
            rc == 0,
            "TUNSETIFF '{}' failed: {}",
            ifname,
            std::io::Error::last_os_error()
        );
        // Set O_NONBLOCK so AsyncFd can drive async reads cleanly.
        // SAFETY: `raw_fd` is valid and owned by `file`.
        unsafe {
            let flags = libc::fcntl(raw_fd, libc::F_GETFL);
            if flags >= 0 {
                libc::fcntl(raw_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }
        let end = req
            .ifr_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(req.ifr_name.len());
        let actual_name = String::from_utf8_lossy(&req.ifr_name[..end]).into_owned();
        Ok((OwnedFd::from(file), actual_name))
    }

    pub(super) async fn spawn_device(
        inbound_name: String,
        tun: TunInboundConfig,
        mtu: u16,
        udp_timeout: Duration,
        router: Arc<dyn InboundRouter>,
    ) -> anyhow::Result<JoinHandle<()>> {
        let mut rollback_cmds: Vec<Vec<String>> = Vec::new();
        let fd = if let Some(external_fd) = tun.fd {
            // SAFETY: dup avoids closing the caller's original fd independently on early errors.
            let duped = unsafe { libc::fcntl(external_fd, libc::F_DUPFD_CLOEXEC, 0) };
            anyhow::ensure!(
                duped >= 0,
                "dup external tun fd {external_fd} failed: {}",
                std::io::Error::last_os_error()
            );
            // SAFETY: `duped` is a freshly allocated valid file descriptor.
            unsafe {
                let flags = libc::fcntl(duped, libc::F_GETFL);
                if flags >= 0 {
                    libc::fcntl(duped, libc::F_SETFL, flags | libc::O_NONBLOCK);
                }
                OwnedFd::from_raw_fd(duped)
            }
        } else {
            let desired = validate_ifname(tun.interface_name.as_deref())?;
            let (owned, actual) = open_tun_fd(&desired)?;
            let mut setup = || -> anyhow::Result<()> {
                let mtu_str = mtu.to_string();
                run_ip(&["link", "set", "dev", &actual, "mtu", &mtu_str, "up"])?;
                for raw_cidr in &tun.address {
                    let net: IpNet = raw_cidr.parse()?;
                    let net_str = net.to_string();
                    if net.addr().is_ipv6() {
                        run_ip(&["-6", "addr", "replace", &net_str, "dev", &actual])?;
                    } else {
                        run_ip(&["addr", "replace", &net_str, "dev", &actual])?;
                    }
                }
                if tun.auto_route {
                    let has_v4 = tun
                        .address
                        .iter()
                        .filter_map(|c| c.parse::<IpNet>().ok())
                        .any(|n| matches!(n, IpNet::V4(_)));
                    let has_v6 = tun
                        .address
                        .iter()
                        .filter_map(|c| c.parse::<IpNet>().ok())
                        .any(|n| matches!(n, IpNet::V6(_)));
                    if has_v4 {
                        run_ip(&[
                            "route",
                            "replace",
                            "default",
                            "dev",
                            &actual,
                            "table",
                            AUTO_ROUTE_TABLE,
                        ])?;
                        rollback_cmds.push(vec![
                            "route".into(),
                            "del".into(),
                            "default".into(),
                            "dev".into(),
                            actual.clone(),
                            "table".into(),
                            AUTO_ROUTE_TABLE.into(),
                        ]);
                        run_ip(&["rule", "add", "table", AUTO_ROUTE_TABLE, "priority", "9000"])?;
                        rollback_cmds.push(vec![
                            "rule".into(),
                            "del".into(),
                            "table".into(),
                            AUTO_ROUTE_TABLE.into(),
                            "priority".into(),
                            "9000".into(),
                        ]);
                    }
                    if has_v6 {
                        run_ip(&[
                            "-6",
                            "route",
                            "replace",
                            "default",
                            "dev",
                            &actual,
                            "table",
                            AUTO_ROUTE_TABLE,
                        ])?;
                        rollback_cmds.push(vec![
                            "-6".into(),
                            "route".into(),
                            "del".into(),
                            "default".into(),
                            "dev".into(),
                            actual.clone(),
                            "table".into(),
                            AUTO_ROUTE_TABLE.into(),
                        ]);
                        run_ip(&[
                            "-6",
                            "rule",
                            "add",
                            "table",
                            AUTO_ROUTE_TABLE,
                            "priority",
                            "9000",
                        ])?;
                        rollback_cmds.push(vec![
                            "-6".into(),
                            "rule".into(),
                            "del".into(),
                            "table".into(),
                            AUTO_ROUTE_TABLE.into(),
                            "priority".into(),
                            "9000".into(),
                        ]);
                    }
                }
                Ok(())
            };
            if let Err(err) = setup() {
                for args in rollback_cmds.iter().rev() {
                    let _ = Command::new("ip").args(args).status();
                }
                return Err(err);
            }
            owned
        };

        // SAFETY: `fd` is uniquely owned by `async_fd` for its full lifetime.
        let async_fd = Arc::new(unsafe { AsyncFd::register(fd) }?);
        let sink = Arc::new(FdSink {
            fd: Arc::clone(&async_fd),
        });
        let (pkt_tx, pkt_rx) = mpsc::channel::<Vec<u8>>(2048);

        let rx_fd = Arc::clone(&async_fd);
        let rx_name = inbound_name.clone();
        let rx_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                let Ok(mut guard) = rx_fd.readable().await else {
                    break;
                };
                match guard.try_io(|inner| {
                    let raw = inner.as_raw_fd();
                    // SAFETY: `raw` is open non-blocking TUN fd for this `AsyncFd`.
                    let n = unsafe {
                        libc::read(raw, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len())
                    };
                    if n < 0 {
                        Err(std::io::Error::last_os_error())
                    } else {
                        Ok(n as usize)
                    }
                }) {
                    Ok(Ok(n)) if n > 0 => {
                        if pkt_tx.send(buf[..n].to_vec()).await.is_err() {
                            break;
                        }
                    }
                    Ok(Ok(_)) => {}
                    Ok(Err(err)) => {
                        warn!(inbound = %rx_name, error = %err, "tun read error");
                        break;
                    }
                    Err(_would_block) => continue,
                }
            }
        });

        let guard = (
            TunRouteGuard {
                _fd: async_fd,
                rollback_cmds,
            },
            rx_task,
        );
        Ok(spawn_netstack_bridge(
            inbound_name,
            mtu,
            udp_timeout,
            sink,
            pkt_rx,
            router,
            guard,
        ))
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use std::ffi::CStr;
    use std::io;
    use std::mem::{size_of, zeroed};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::process::Command;
    use std::sync::Arc;
    use std::time::Duration;

    use anyhow::Context;
    use bytes::Bytes;
    use honk_config::inbound::TunInboundConfig;
    use honk_tailscale::netstack::{L3PacketSink, NetstackError};
    use ipnet::IpNet;
    use tokio::io::unix::AsyncFd;
    use tokio::sync::mpsc;
    use tokio::task::JoinHandle;
    use tracing::warn;

    use super::spawn_netstack_bridge;
    use crate::InboundRouter;

    const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control\0";
    const CTLIOCGINFO: libc::c_ulong = 0xc064_4e03;
    const UTUN_OPT_IFNAME: libc::c_int = 2;

    struct UtunSink {
        fd: Arc<AsyncFd<OwnedFd>>,
    }

    impl L3PacketSink for UtunSink {
        fn send_packets(&self, pkts: &[Bytes]) -> Result<(), NetstackError> {
            let raw = self.fd.as_raw_fd();
            for pkt in pkts {
                let Some(ver) = pkt.first().map(|b| b >> 4) else {
                    continue;
                };
                let af: u32 = match ver {
                    4 => libc::AF_INET as u32,
                    6 => libc::AF_INET6 as u32,
                    _ => continue,
                };
                let hdr = af.to_be_bytes();
                let mut framed = Vec::with_capacity(4 + pkt.len());
                framed.extend_from_slice(&hdr);
                framed.extend_from_slice(pkt);
                // SAFETY: `raw` is open utun fd for lifetime of `self.fd`.
                let rc = unsafe {
                    libc::write(raw, framed.as_ptr().cast::<libc::c_void>(), framed.len())
                };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() != io::ErrorKind::WouldBlock {
                        return Err(NetstackError::Io(err));
                    }
                }
            }
            Ok(())
        }
    }

    pub(super) async fn spawn_device(
        inbound_name: String,
        tun: TunInboundConfig,
        mtu: u16,
        udp_timeout: Duration,
        router: Arc<dyn InboundRouter>,
    ) -> anyhow::Result<JoinHandle<()>> {
        let unit = tun
            .interface_name
            .as_deref()
            .and_then(|s| s.strip_prefix("utun"))
            .and_then(|n| n.parse::<u32>().ok())
            .map_or(0, |n| n + 1);
        // SAFETY: macOS PF_SYSTEM utun control socket creation & ioctl.
        let (owned, ifname) = unsafe {
            let fd = libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL);
            anyhow::ensure!(fd >= 0, "utun socket: {}", io::Error::last_os_error());
            let owned = OwnedFd::from_raw_fd(fd);
            let mut info: libc::ctl_info = zeroed();
            info.ctl_name[..UTUN_CONTROL_NAME.len()]
                .copy_from_slice(&*(UTUN_CONTROL_NAME.as_ptr() as *const [libc::c_char; 27]));
            anyhow::ensure!(
                libc::ioctl(fd, CTLIOCGINFO, &raw mut info) == 0,
                "utun CTLIOCGINFO failed: {}",
                io::Error::last_os_error()
            );
            let mut addr: libc::sockaddr_ctl = zeroed();
            addr.sc_len = size_of::<libc::sockaddr_ctl>() as u8;
            addr.sc_family = libc::AF_SYSTEM as u8;
            addr.ss_sysaddr = libc::AF_SYS_CONTROL as u16;
            addr.sc_id = info.ctl_id;
            addr.sc_unit = unit;
            anyhow::ensure!(
                libc::connect(
                    fd,
                    (&raw const addr).cast::<libc::sockaddr>(),
                    size_of::<libc::sockaddr_ctl>() as libc::socklen_t
                ) == 0,
                "utun connect failed: {}",
                io::Error::last_os_error()
            );
            let mut name_buf = [0 as libc::c_char; 64];
            let mut name_len = name_buf.len() as libc::socklen_t;
            anyhow::ensure!(
                libc::getsockopt(
                    fd,
                    libc::SYSPROTO_CONTROL,
                    UTUN_OPT_IFNAME,
                    name_buf.as_mut_ptr().cast::<libc::c_void>(),
                    &raw mut name_len,
                ) == 0,
                "utun getsockopt(UTUN_OPT_IFNAME) failed"
            );
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags >= 0 {
                libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
            let ifname = CStr::from_ptr(name_buf.as_ptr())
                .to_string_lossy()
                .into_owned();
            (owned, ifname)
        };

        let mtu_str = mtu.to_string();
        let _ = Command::new("ifconfig")
            .args([&ifname, "mtu", &mtu_str, "up"])
            .status();
        for cidr in &tun.address {
            let net: IpNet = cidr.parse().context("parse tun address")?;
            let ip_str = net.addr().to_string();
            match net {
                IpNet::V4(_) => {
                    let _ = Command::new("ifconfig")
                        .args([&ifname, "inet", &ip_str, &ip_str, "up"])
                        .status();
                }
                IpNet::V6(_) => {
                    let _ = Command::new("ifconfig")
                        .args([&ifname, "inet6", &cidr, "up"])
                        .status();
                }
            }
        }

        // SAFETY: `owned` is uniquely owned by `async_fd` for its full lifetime.
        let async_fd = Arc::new(unsafe { AsyncFd::register(owned) }?);
        let sink = Arc::new(UtunSink {
            fd: Arc::clone(&async_fd),
        });
        let (pkt_tx, pkt_rx) = mpsc::channel::<Vec<u8>>(2048);
        let rx_fd = Arc::clone(&async_fd);
        let rx_name = inbound_name.clone();
        let rx_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65540];
            loop {
                let Ok(mut guard) = rx_fd.readable().await else {
                    break;
                };
                match guard.try_io(|inner| {
                    let raw = inner.as_raw_fd();
                    // SAFETY: `raw` is open non-blocking utun fd.
                    let n = unsafe {
                        libc::read(raw, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len())
                    };
                    if n < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(n as usize)
                    }
                }) {
                    Ok(Ok(n)) if n > 4 => {
                        if pkt_tx.send(buf[4..n].to_vec()).await.is_err() {
                            break;
                        }
                    }
                    Ok(Ok(_)) => {}
                    Ok(Err(err)) => {
                        warn!(inbound = %rx_name, error = %err, "utun read error");
                        break;
                    }
                    Err(_would_block) => continue,
                }
            }
        });
        Ok(spawn_netstack_bridge(
            inbound_name,
            mtu,
            udp_timeout,
            sink,
            pkt_rx,
            router,
            (async_fd, rx_task),
        ))
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use anyhow::Context;
    use bytes::Bytes;
    use honk_config::inbound::TunInboundConfig;
    use honk_tailscale::netstack::{L3PacketSink, NetstackError};
    use tokio::sync::mpsc;
    use tokio::task::JoinHandle;

    use super::spawn_netstack_bridge;
    use crate::InboundRouter;

    struct WintunSink {
        session: Arc<wintun::Session>,
    }

    impl L3PacketSink for WintunSink {
        fn send_packets(&self, pkts: &[Bytes]) -> Result<(), NetstackError> {
            for pkt in pkts {
                if let Ok(mut wp) = self.session.allocate_send_packet(pkt.len() as u16) {
                    wp.bytes_mut().copy_from_slice(pkt);
                    self.session.send_packet(wp);
                }
            }
            Ok(())
        }
    }

    struct WintunGuard {
        shutdown: Arc<AtomicBool>,
        session: Arc<wintun::Session>,
        _adapter: Arc<wintun::Adapter>,
        rx_task: tokio::task::JoinHandle<()>,
    }

    impl Drop for WintunGuard {
        fn drop(&mut self) {
            self.shutdown.store(true, Ordering::Release);
            let _ = self.session.shutdown();
            self.rx_task.abort();
        }
    }

    pub(super) async fn spawn_device(
        inbound_name: String,
        tun: TunInboundConfig,
        mtu: u16,
        udp_timeout: Duration,
        router: Arc<dyn InboundRouter>,
    ) -> anyhow::Result<JoinHandle<()>> {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("."));
        let dll_path = exe_dir.join("wintun.dll");
        let wintun = if dll_path.exists() {
            unsafe { wintun::load_from_path(&dll_path)? }
        } else {
            unsafe { wintun::load()? }
        };
        let ifname = tun.interface_name.as_deref().unwrap_or("honk");
        let adapter = match wintun::Adapter::open(&wintun, ifname) {
            Ok(a) => a,
            Err(_) => wintun::Adapter::create(&wintun, ifname, "Wintun", None)
                .context("create Wintun adapter")?,
        };
        let session = Arc::new(adapter.start_session(wintun::MAX_RING_CAPACITY)?);
        let sink = Arc::new(WintunSink {
            session: Arc::clone(&session),
        });
        let (pkt_tx, pkt_rx) = mpsc::channel::<Vec<u8>>(2048);
        let shutdown = Arc::new(AtomicBool::new(false));
        let rx_flag = Arc::clone(&shutdown);
        let rx_sess = Arc::clone(&session);
        let rx_task = tokio::task::spawn_blocking(move || {
            while !rx_flag.load(Ordering::Acquire) {
                match rx_sess.receive_blocking() {
                    Ok(pkt) => {
                        if pkt_tx.blocking_send(pkt.bytes().to_vec()).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(spawn_netstack_bridge(
            inbound_name,
            mtu,
            udp_timeout,
            sink,
            pkt_rx,
            router,
            WintunGuard {
                shutdown,
                session,
                _adapter: adapter,
                rx_task,
            },
        ))
    }
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "windows"
)))]
mod platform {
    use std::sync::Arc;
    use std::time::Duration;

    use honk_config::inbound::TunInboundConfig;
    use tokio::task::JoinHandle;

    use crate::InboundRouter;

    pub(super) async fn spawn_device(
        _inbound_name: String,
        _tun: TunInboundConfig,
        _mtu: u16,
        _udp_timeout: Duration,
        _router: Arc<dyn InboundRouter>,
    ) -> anyhow::Result<JoinHandle<()>> {
        anyhow::bail!("tun inbound is not supported on this platform")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use honk_outbound::proxy::AsyncReadWrite;
    use honk_tailscale::netstack::NetstackError;
    use std::io;
    use std::net::Ipv4Addr;

    struct FakeIcmpSink {
        sent: Mutex<Vec<Bytes>>,
    }

    impl L3PacketSink for FakeIcmpSink {
        fn send_packets(&self, pkts: &[Bytes]) -> Result<(), NetstackError> {
            self.sent.lock().extend_from_slice(pkts);
            Ok(())
        }
    }

    struct EchoRouter;

    #[async_trait]
    impl InboundRouter for EchoRouter {
        async fn open_tcp(
            &self,
            _meta: &InboundMeta,
            _target: &TargetAddr,
        ) -> io::Result<Box<dyn AsyncReadWrite>> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "unused"))
        }

        async fn open_udp(
            &self,
            _meta: &InboundMeta,
            _target: &TargetAddr,
        ) -> io::Result<Arc<dyn PacketTransport>> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "unused"))
        }

        fn handle_l3_icmp(&self, packet: &[u8]) -> Option<Vec<u8>> {
            // Minimal valid echo-swap check proving the TUN bridge calls `handle_l3_icmp`.
            if packet.len() >= 28 && (packet[0] >> 4) == 4 && packet[9] == 1 && packet[20] == 8 {
                let mut reply = packet.to_vec();
                let src = [packet[12], packet[13], packet[14], packet[15]];
                let dst = [packet[16], packet[17], packet[18], packet[19]];
                reply[12..16].copy_from_slice(&dst);
                reply[16..20].copy_from_slice(&src);
                reply[20] = 0; // Echo Reply
                return Some(reply);
            }
            None
        }
    }

    #[tokio::test]
    async fn tun_bridge_answers_fakeip_icmp_echo_directly() {
        let sink = Arc::new(FakeIcmpSink {
            sent: Mutex::new(Vec::new()),
        });
        let (tx, rx) = mpsc::channel(8);
        let handle = spawn_netstack_bridge(
            "tun-test".into(),
            1500,
            Duration::from_secs(60),
            Arc::clone(&sink) as Arc<dyn L3PacketSink>,
            rx,
            Arc::new(EchoRouter),
            (),
        );

        let mut pkt = vec![0u8; 28];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 1; // ICMP
        pkt[12..16].copy_from_slice(&Ipv4Addr::new(172, 19, 0, 1).octets());
        pkt[16..20].copy_from_slice(&Ipv4Addr::new(198, 18, 0, 42).octets());
        pkt[20] = 8; // Echo Request
        tx.send(pkt).await.unwrap();
        drop(tx);

        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .unwrap()
            .unwrap();
        let sent = sink.sent.lock();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0][20], 0);
        assert_eq!(&sent[0][12..16], &Ipv4Addr::new(198, 18, 0, 42).octets());
    }
}
