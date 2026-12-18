//! Fixed-port TCP/UDP direct inbound forwarder (`type: "direct"`).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use honk_adapter::PacketTransport;
use honk_config::inbound::DirectInboundConfig;
use parking_lot::Mutex;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::{InboundMeta, InboundRouter, TargetAddr};

const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_UDP_SESSIONS: usize = 4096;

struct UdpSession {
    transport: Arc<dyn PacketTransport>,
    last_active: Arc<Mutex<Instant>>,
    reply_task: JoinHandle<()>,
}

fn normalize_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                SocketAddr::new(IpAddr::V4(v4), v6.port())
            } else {
                SocketAddr::V6(v6)
            }
        }
        v4 => v4,
    }
}

fn is_self_target(target: &TargetAddr, local_addr: SocketAddr) -> bool {
    let TargetAddr::Ip(dst) = *target else {
        return false;
    };
    let dst = normalize_socket_addr(dst);
    let local = normalize_socket_addr(local_addr);
    if dst.port() != local.port() {
        return false;
    }
    dst.ip() == local.ip()
        || (local.ip().is_unspecified() && (dst.ip().is_loopback() || dst.ip().is_unspecified()))
}

fn resolve_target(
    local_addr: SocketAddr,
    override_address: Option<&str>,
    override_port: Option<u16>,
) -> TargetAddr {
    let port = override_port.unwrap_or_else(|| local_addr.port());
    if let Some(addr) = override_address.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(ip) = addr.parse::<IpAddr>() {
            TargetAddr::Ip(SocketAddr::new(ip, port))
        } else {
            TargetAddr::Domain(addr.to_owned(), port)
        }
    } else {
        TargetAddr::Ip(SocketAddr::new(local_addr.ip(), port))
    }
}

pub(crate) async fn spawn(
    cfg: DirectInboundConfig,
    listen: SocketAddr,
    router: Arc<dyn InboundRouter>,
) -> anyhow::Result<Vec<JoinHandle<()>>> {
    let mut tasks = Vec::new();
    if cfg.allows_tcp() {
        let listener = crate::bind_tcp_listener(listen).await?;
        let bound_listen = listener.local_addr().unwrap_or(listen);
        let router = Arc::clone(&router);
        let name = cfg.tag.clone();
        let override_address = cfg.override_address.clone();
        let override_port = cfg.override_port;
        tasks.push(tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, src_addr)) => {
                        let _ = stream.set_nodelay(true);
                        let router = Arc::clone(&router);
                        let name = name.clone();
                        let override_address = override_address.clone();
                        tokio::spawn(async move {
                            let Ok(local) = stream.local_addr() else {
                                return;
                            };
                            let target =
                                resolve_target(local, override_address.as_deref(), override_port);
                            if is_self_target(&target, local)
                                || is_self_target(&target, bound_listen)
                            {
                                debug!(
                                    inbound = %name,
                                    %src_addr,
                                    %local,
                                    "rejecting direct TCP connection resolving to listener itself"
                                );
                                return;
                            }
                            let meta = InboundMeta {
                                inbound_name: name.clone(),
                                inbound_type: "direct",
                                protocol: "direct",
                                auth_user: None,
                                src_addr,
                            };
                            match router.open_tcp(&meta, &target).await {
                                Ok(upstream) => {
                                    crate::relay_bidirectional(stream, upstream, &name).await;
                                }
                                Err(err) => {
                                    debug!(inbound = %name, %src_addr, error = %err, "direct TCP dial failed");
                                }
                            }
                        });
                    }
                    Err(err) => {
                        warn!(inbound = %name, error = %err, "direct TCP accept error");
                    }
                }
            }
        }));
    }

    if cfg.allows_udp() {
        let sock = Arc::new(UdpSocket::bind(listen).await?);
        let local_addr = sock.local_addr().unwrap_or(listen);
        let target = resolve_target(
            local_addr,
            cfg.override_address.as_deref(),
            cfg.override_port,
        );
        if is_self_target(&target, local_addr) {
            anyhow::bail!(
                "inbound '{}': direct UDP target resolves to listener address {}",
                cfg.tag,
                local_addr
            );
        }
        let name = cfg.tag.clone();
        tasks.push(tokio::spawn(async move {
            let sessions: Arc<Mutex<HashMap<SocketAddr, UdpSession>>> =
                Arc::new(Mutex::new(HashMap::new()));
            let mut buf = vec![0u8; 65535];
            loop {
                let (n, src_addr) = match sock.recv_from(&mut buf).await {
                    Ok(res) => res,
                    Err(err) => {
                        warn!(inbound = %name, error = %err, "direct UDP recv error");
                        continue;
                    }
                };
                let existing = {
                    let mut map = sessions.lock();
                    if map.len() >= MAX_UDP_SESSIONS {
                        let cutoff = Instant::now() - UDP_IDLE_TIMEOUT;
                        map.retain(|_, s| {
                            let alive = *s.last_active.lock() > cutoff;
                            if !alive {
                                s.reply_task.abort();
                            }
                            alive
                        });
                    }
                    map.get(&src_addr).map(|s| {
                        *s.last_active.lock() = Instant::now();
                        Arc::clone(&s.transport)
                    })
                };
                let transport = match existing {
                    Some(t) => t,
                    None => {
                        let meta = InboundMeta {
                            inbound_name: name.clone(),
                            inbound_type: "direct",
                            protocol: "direct",
                            auth_user: None,
                            src_addr,
                        };
                        let Ok(t) = router.open_udp(&meta, &target).await else {
                            continue;
                        };
                        let last_active = Arc::new(Mutex::new(Instant::now()));
                        let reply_t = Arc::clone(&t);
                        let reply_sock = Arc::clone(&sock);
                        let reply_active = Arc::clone(&last_active);
                        let reply_task = tokio::spawn(async move {
                            let mut rbuf = vec![0u8; 65535];
                            while let Ok((rn, _)) = reply_t.recv_packet(&mut rbuf).await {
                                *reply_active.lock() = Instant::now();
                                if reply_sock.send_to(&rbuf[..rn], src_addr).await.is_err() {
                                    break;
                                }
                            }
                        });
                        sessions.lock().insert(
                            src_addr,
                            UdpSession {
                                transport: Arc::clone(&t),
                                last_active,
                                reply_task,
                            },
                        );
                        t
                    }
                };
                let _ = transport.send_packet(&buf[..n]).await;
            }
        }));
    }

    Ok(tasks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use honk_adapter::{AsyncReadWrite, UdpSocketTransport};
    use std::io;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    struct TestRouter;

    #[async_trait]
    impl InboundRouter for TestRouter {
        async fn open_tcp(
            &self,
            _meta: &InboundMeta,
            target: &TargetAddr,
        ) -> io::Result<Box<dyn AsyncReadWrite>> {
            match target {
                TargetAddr::Ip(addr) => Ok(Box::new(TcpStream::connect(*addr).await?)),
                TargetAddr::Domain(host, port) => {
                    Ok(Box::new(TcpStream::connect((host.as_str(), *port)).await?))
                }
            }
        }

        async fn open_udp(
            &self,
            _meta: &InboundMeta,
            target: &TargetAddr,
        ) -> io::Result<Arc<dyn PacketTransport>> {
            let TargetAddr::Ip(addr) = target else {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "domain"));
            };
            let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
            Ok(Arc::new(UdpSocketTransport::new(sock, *addr)))
        }
    }

    #[tokio::test]
    async fn direct_inbound_forwards_tcp_and_udp_with_override() {
        let tcp_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_target = tcp_echo.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = tcp_echo.accept().await.unwrap();
            let mut buf = [0u8; 16];
            let n = s.read(&mut buf).await.unwrap();
            s.write_all(&buf[..n]).await.unwrap();
        });

        let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_target = udp_echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let (n, peer) = udp_echo.recv_from(&mut buf).await.unwrap();
            udp_echo.send_to(&buf[..n], peer).await.unwrap();
        });

        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let listen = probe.local_addr().unwrap();
        drop(probe);

        let tcp_cfg = DirectInboundConfig {
            tag: "direct-tcp".into(),
            listen: Some(listen.to_string()),
            network: vec!["tcp".into()],
            override_address: Some(tcp_target.ip().to_string()),
            override_port: Some(tcp_target.port()),
            ..Default::default()
        };
        let tcp_tasks = spawn(tcp_cfg, listen, Arc::new(TestRouter)).await.unwrap();
        let mut client = TcpStream::connect(listen).await.unwrap();
        client.write_all(b"ping").await.unwrap();
        let mut out = [0u8; 4];
        client.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"ping");
        for t in tcp_tasks {
            t.abort();
        }

        let probe_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_listen = probe_udp.local_addr().unwrap();
        drop(probe_udp);
        let udp_cfg = DirectInboundConfig {
            tag: "direct-udp".into(),
            listen: Some(udp_listen.to_string()),
            network: vec!["udp".into()],
            override_address: Some(udp_target.ip().to_string()),
            override_port: Some(udp_target.port()),
            ..Default::default()
        };
        let udp_tasks = spawn(udp_cfg, udp_listen, Arc::new(TestRouter))
            .await
            .unwrap();
        let uclient = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        uclient.send_to(b"hello", udp_listen).await.unwrap();
        let mut uout = [0u8; 16];
        let (un, _) = tokio::time::timeout(Duration::from_secs(2), uclient.recv_from(&mut uout))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&uout[..un], b"hello");
        for t in udp_tasks {
            t.abort();
        }
    }

    #[tokio::test]
    async fn direct_inbound_rejects_self_connect_tcp_and_udp() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingRouter(AtomicUsize);

        #[async_trait]
        impl InboundRouter for CountingRouter {
            async fn open_tcp(
                &self,
                _meta: &InboundMeta,
                _target: &TargetAddr,
            ) -> io::Result<Box<dyn AsyncReadWrite>> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Err(io::Error::other("unexpected dial"))
            }

            async fn open_udp(
                &self,
                _meta: &InboundMeta,
                _target: &TargetAddr,
            ) -> io::Result<Arc<dyn PacketTransport>> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Err(io::Error::other("unexpected dial"))
            }
        }

        // TCP: target resolving to listener itself must be rejected without dialing.
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let listen = probe.local_addr().unwrap();
        drop(probe);

        let router = Arc::new(CountingRouter(AtomicUsize::new(0)));
        let tcp_cfg = DirectInboundConfig {
            tag: "direct-self-tcp".into(),
            listen: Some(listen.to_string()),
            network: vec!["tcp".into()],
            override_address: None,
            override_port: None,
            ..Default::default()
        };
        let tcp_tasks = spawn(
            tcp_cfg,
            listen,
            Arc::clone(&router) as Arc<dyn InboundRouter>,
        )
        .await
        .unwrap();
        let mut client = TcpStream::connect(listen).await.unwrap();
        let mut buf = [0u8; 8];
        let n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0, "self-connect TCP must close cleanly without relaying");
        assert_eq!(router.0.load(Ordering::SeqCst), 0);
        for t in tcp_tasks {
            t.abort();
        }

        // UDP: spawning a direct UDP inbound whose target resolves to itself must fail closed.
        let probe_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_listen = probe_udp.local_addr().unwrap();
        drop(probe_udp);
        let udp_cfg = DirectInboundConfig {
            tag: "direct-self-udp".into(),
            listen: Some(udp_listen.to_string()),
            network: vec!["udp".into()],
            override_address: None,
            override_port: None,
            ..Default::default()
        };
        assert!(
            spawn(udp_cfg, udp_listen, router as Arc<dyn InboundRouter>)
                .await
                .is_err()
        );
    }
}
