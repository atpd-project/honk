//! Windows Wintun L3 TUN adapter bridged into `ShardedNetstack` -> `InboundRouter`.

use std::net::Ipv4Addr;

/// Configuration for the Windows Wintun virtual adapter.
#[derive(Debug, Clone)]
pub struct WintunConfig {
    pub adapter_name: String,
    pub ipv4_addr: Ipv4Addr,
    pub ipv4_prefix: u8,
    pub dns_server: Option<Ipv4Addr>,
    pub mtu: u16,
    pub auto_route: bool,
}

impl Default for WintunConfig {
    fn default() -> Self {
        Self {
            adapter_name: "honk".to_owned(),
            ipv4_addr: Ipv4Addr::new(198, 18, 0, 1),
            ipv4_prefix: 24,
            dns_server: Some(Ipv4Addr::new(198, 18, 0, 2)),
            mtu: 1500,
            auto_route: false,
        }
    }
}

#[cfg(windows)]
mod platform {
    use std::collections::HashMap;
    use std::net::{IpAddr, SocketAddr};
    use std::process::Command;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use bytes::Bytes;
    use honk_inbound::{InboundMeta, InboundRouter, TargetAddr};
    use honk_outbound::proxy::PacketTransport;
    use honk_tailscale::netstack::wire::{ipv4_header_checksum, l4_checksum};
    use honk_tailscale::netstack::{
        InboundTcpConn, InboundUdpPacket, L3PacketSink, NetstackError, ShardedNetstack,
    };
    use parking_lot::Mutex;
    use tokio::sync::mpsc;
    use tokio::task::JoinHandle;
    use tracing::{debug, info, warn};

    use super::WintunConfig;
    use crate::dll::resolve_wintun_dll_path;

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

    pub struct WintunBridge {
        shutdown: Arc<AtomicBool>,
        session: Arc<wintun::Session>,
        netstack: Arc<ShardedNetstack>,
        tasks: Vec<JoinHandle<()>>,
        _adapter: Arc<wintun::Adapter>,
    }

    impl WintunBridge {
        pub async fn start(
            cfg: WintunConfig,
            router: Arc<dyn InboundRouter>,
        ) -> anyhow::Result<Self> {
            let dll_path = resolve_wintun_dll_path()?;
            info!(dll = %dll_path.display(), adapter = %cfg.adapter_name, "Loading Wintun driver");
            let wintun = unsafe { wintun::load_from_path(&dll_path)? };
            let adapter = match wintun::Adapter::open(&wintun, &cfg.adapter_name) {
                Ok(a) => a,
                Err(_) => wintun::Adapter::create(&wintun, &cfg.adapter_name, "Wintun", None)?,
            };
            let session = Arc::new(adapter.start_session(wintun::MAX_RING_CAPACITY)?);

            configure_interface(&cfg);

            let (tcp_tx, mut tcp_rx) = mpsc::channel::<InboundTcpConn>(256);
            let (udp_tx, mut udp_rx) = mpsc::channel::<InboundUdpPacket>(512);
            let sink = Arc::new(WintunSink {
                session: Arc::clone(&session),
            });
            let netstack = ShardedNetstack::new_with_inbound(cfg.mtu, 4, sink, tcp_tx, udp_tx);

            let shutdown = Arc::new(AtomicBool::new(false));
            let rx_shutdown = Arc::clone(&shutdown);
            let rx_session = Arc::clone(&session);
            let rx_ns = Arc::clone(&netstack);
            let rx_task = tokio::task::spawn_blocking(move || {
                while !rx_shutdown.load(Ordering::Acquire) {
                    match rx_session.receive_blocking() {
                        Ok(packet) => {
                            rx_ns.deliver_inbound(packet.bytes());
                        }
                        Err(_) => break,
                    }
                }
            });

            let tcp_router = Arc::clone(&router);
            let tcp_name = cfg.adapter_name.clone();
            let tcp_task = tokio::spawn(async move {
                while let Some(conn) = tcp_rx.recv().await {
                    let router = Arc::clone(&tcp_router);
                    let name = tcp_name.clone();
                    tokio::spawn(async move {
                        let meta = InboundMeta {
                            inbound_name: name.clone(),
                            protocol: "wintun",
                            src_addr: conn.src,
                        };
                        match router.open_tcp(&meta, &TargetAddr::Ip(conn.dst)).await {
                            Ok(mut upstream) => {
                                let mut local = conn.stream;
                                let _ =
                                    tokio::io::copy_bidirectional(&mut local, &mut upstream).await;
                            }
                            Err(err) => {
                                debug!(adapter = %name, dst = %conn.dst, error = %err, "wintun TCP dial failed");
                            }
                        }
                    });
                }
            });

            struct UdpEntry {
                transport: Arc<dyn PacketTransport>,
                last_active: Arc<Mutex<Instant>>,
                reply_task: JoinHandle<()>,
            }

            let udp_router = router;
            let udp_name = cfg.adapter_name.clone();
            let udp_session = Arc::clone(&session);
            let udp_task = tokio::spawn(async move {
                let sessions: Arc<Mutex<HashMap<(SocketAddr, SocketAddr), UdpEntry>>> =
                    Arc::new(Mutex::new(HashMap::new()));
                while let Some(pkt) = udp_rx.recv().await {
                    let key = (pkt.src, pkt.dst);
                    let transport = {
                        let mut map = sessions.lock();
                        if map.len() > 2048 {
                            let cutoff = Instant::now() - Duration::from_secs(60);
                            map.retain(|_, v| {
                                let alive = *v.last_active.lock() > cutoff;
                                if !alive {
                                    v.reply_task.abort();
                                }
                                alive
                            });
                        }
                        map.get(&key).map(|e| {
                            *e.last_active.lock() = Instant::now();
                            Arc::clone(&e.transport)
                        })
                    };
                    let transport = match transport {
                        Some(t) => t,
                        None => {
                            let meta = InboundMeta {
                                inbound_name: udp_name.clone(),
                                protocol: "wintun",
                                src_addr: pkt.src,
                            };
                            let Ok(t) = udp_router.open_udp(&meta, &TargetAddr::Ip(pkt.dst)).await
                            else {
                                continue;
                            };
                            let last_active = Arc::new(Mutex::new(Instant::now()));
                            let reply_t = Arc::clone(&t);
                            let reply_sess = Arc::clone(&udp_session);
                            let reply_active = Arc::clone(&last_active);
                            let client_src = pkt.src;
                            let reply_task = tokio::spawn(async move {
                                let mut buf = vec![0u8; 65535];
                                while let Ok((n, remote_src)) = reply_t.recv_packet(&mut buf).await
                                {
                                    *reply_active.lock() = Instant::now();
                                    if let Some(l3) =
                                        encode_l3_udp(remote_src, client_src, &buf[..n])
                                        && let Ok(mut wp) =
                                            reply_sess.allocate_send_packet(l3.len() as u16)
                                    {
                                        wp.bytes_mut().copy_from_slice(&l3);
                                        reply_sess.send_packet(wp);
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

            Ok(Self {
                shutdown,
                session,
                netstack,
                tasks: vec![rx_task, tcp_task, udp_task],
                _adapter: adapter,
            })
        }

        pub async fn shutdown(mut self) {
            self.shutdown.store(true, Ordering::Release);
            let _ = self.session.shutdown();
            for t in self.tasks.drain(..) {
                t.abort();
            }
            self.netstack.shutdown().await;
        }
    }

    fn configure_interface(cfg: &WintunConfig) {
        let mask = prefix_to_ipv4_mask(cfg.ipv4_prefix);
        let addr_str = cfg.ipv4_addr.to_string();
        let status = Command::new("netsh")
            .args([
                "interface",
                "ip",
                "set",
                "address",
                &format!("name={}", cfg.adapter_name),
                "source=static",
                &format!("addr={addr_str}"),
                &format!("mask={mask}"),
            ])
            .status();
        if let Err(err) = status {
            warn!(error = %err, "failed to configure Wintun IPv4 address via netsh");
        }
        if let Some(dns) = cfg.dns_server {
            let _ = Command::new("netsh")
                .args([
                    "interface",
                    "ip",
                    "set",
                    "dns",
                    &format!("name={}", cfg.adapter_name),
                    "source=static",
                    &format!("addr={dns}"),
                ])
                .status();
        }
        if cfg.auto_route {
            let _ = Command::new("netsh")
                .args([
                    "interface",
                    "ipv4",
                    "add",
                    "route",
                    "0.0.0.0/1",
                    &cfg.adapter_name,
                    &addr_str,
                    "metric=1",
                ])
                .status();
            let _ = Command::new("netsh")
                .args([
                    "interface",
                    "ipv4",
                    "add",
                    "route",
                    "128.0.0.0/1",
                    &cfg.adapter_name,
                    &addr_str,
                    "metric=1",
                ])
                .status();
        }
    }

    fn prefix_to_ipv4_mask(prefix: u8) -> std::net::Ipv4Addr {
        let bits: u32 = if prefix == 0 {
            0
        } else {
            !0u32 << (32 - prefix.min(32))
        };
        std::net::Ipv4Addr::from(bits)
    }

    fn encode_l3_udp(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
        let udp_len = u16::try_from(8 + payload.len()).ok()?;
        let mut udp = Vec::with_capacity(udp_len as usize);
        udp.extend_from_slice(&src.port().to_be_bytes());
        udp.extend_from_slice(&dst.port().to_be_bytes());
        udp.extend_from_slice(&udp_len.to_be_bytes());
        udp.extend_from_slice(&[0, 0]);
        udp.extend_from_slice(payload);
        let csum = l4_checksum(src.ip(), dst.ip(), 17, &udp);
        let csum = if csum == 0 { 0xffff } else { csum };
        udp[6..8].copy_from_slice(&csum.to_be_bytes());
        match (src.ip(), dst.ip()) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                let total_len = u16::try_from(20 + udp.len()).ok()?;
                let mut pkt = Vec::with_capacity(total_len as usize);
                pkt.extend_from_slice(&[
                    0x45,
                    0x00,
                    (total_len >> 8) as u8,
                    total_len as u8,
                    0x00,
                    0x00,
                    0x40,
                    0x00,
                    64,
                    17,
                    0x00,
                    0x00,
                ]);
                pkt.extend_from_slice(&s.octets());
                pkt.extend_from_slice(&d.octets());
                let hdr_csum = ipv4_header_checksum(&pkt[..20]);
                pkt[10..12].copy_from_slice(&hdr_csum.to_be_bytes());
                pkt.extend_from_slice(&udp);
                Some(pkt)
            }
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                let mut pkt = Vec::with_capacity(40 + udp.len());
                pkt.extend_from_slice(&[
                    0x60,
                    0x00,
                    0x00,
                    0x00,
                    (udp_len >> 8) as u8,
                    udp_len as u8,
                    17,
                    64,
                ]);
                pkt.extend_from_slice(&s.octets());
                pkt.extend_from_slice(&d.octets());
                pkt.extend_from_slice(&udp);
                Some(pkt)
            }
            _ => None,
        }
    }
}

#[cfg(not(windows))]
mod platform {
    use std::sync::Arc;

    use honk_inbound::InboundRouter;

    use super::WintunConfig;

    pub struct WintunBridge;

    impl WintunBridge {
        pub async fn start(
            _cfg: WintunConfig,
            _router: Arc<dyn InboundRouter>,
        ) -> anyhow::Result<Self> {
            anyhow::bail!("Wintun TUN adapter is only available on Windows targets")
        }

        pub async fn shutdown(self) {}
    }
}

pub use platform::WintunBridge;
