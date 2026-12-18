//! Fixtures shared by test suites of different modules in `honk-group`.

use honk_config::node::{Node, OutboundConfig};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// The test binary's allocator, counting so a test can assert that a path
/// allocates nothing. Measure in a child process: the counters are global.
#[global_allocator]
pub(crate) static ALLOCATOR: &stats_alloc::StatsAlloc<std::alloc::System> =
    &stats_alloc::INSTRUMENTED_SYSTEM;

pub(crate) fn node(name: &str, host: &str, port: u16, outbound: OutboundConfig) -> Node {
    let mut node = Node {
        name: name.into(),
        address: format!("{host}:{port}"),
        host: host.into(),
        port,
        outbound,
        ..Default::default()
    };
    node.id = node.derive_id();
    node
}

pub(crate) fn socks5(name: &str, host: &str, port: u16) -> Node {
    node(name, host, port, OutboundConfig::Socks5(Default::default()))
}

pub(crate) fn chain(hops: &[&Node]) -> Node {
    Node::chain_from_nodes("via", hops).unwrap()
}

/// A no-auth SOCKS5 server that relays CONNECT over real sockets, resolving
/// domains through `hosts`, or refuses every request with "connection
/// refused" while `refuse` is set. Records each requested target as written
/// on the wire.
#[allow(dead_code)]
pub(crate) struct Socks5Relay {
    pub(crate) addr: SocketAddr,
    pub(crate) refuse: Arc<AtomicBool>,
    requests: Arc<Mutex<Vec<String>>>,
}

#[allow(dead_code)]
impl Socks5Relay {
    pub(crate) fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

pub(crate) async fn socks5_relay(
    hosts: Vec<(&'static str, SocketAddr)>,
    refuse: bool,
) -> Socks5Relay {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&requests);
    let refuse = Arc::new(AtomicBool::new(refuse));
    let refusing = Arc::clone(&refuse);
    tokio::spawn(async move {
        loop {
            let (mut client, _) = listener.accept().await.unwrap();
            let hosts = hosts.clone();
            let log = Arc::clone(&log);
            let refuse = refusing.load(Ordering::SeqCst);
            tokio::spawn(async move {
                let mut greeting = [0u8; 2];
                client.read_exact(&mut greeting).await.unwrap();
                let mut methods = vec![0u8; greeting[1] as usize];
                client.read_exact(&mut methods).await.unwrap();
                client.write_all(&[5, 0]).await.unwrap();
                let mut head = [0u8; 4];
                client.read_exact(&mut head).await.unwrap();
                let (host, upstream) = match head[3] {
                    1 => {
                        let mut raw = [0u8; 4];
                        client.read_exact(&mut raw).await.unwrap();
                        let port = client.read_u16().await.unwrap();
                        let addr = SocketAddr::from((raw, port));
                        (addr.to_string(), addr)
                    }
                    3 => {
                        let len = client.read_u8().await.unwrap();
                        let mut domain = vec![0u8; len as usize];
                        client.read_exact(&mut domain).await.unwrap();
                        let domain = String::from_utf8(domain).unwrap();
                        let port = client.read_u16().await.unwrap();
                        let (_, upstream) = *hosts
                            .iter()
                            .find(|(name, _)| *name == domain)
                            .expect("test relay knows every domain");
                        (format!("{domain}:{port}"), upstream)
                    }
                    other => panic!("unexpected SOCKS5 address type {other}"),
                };
                log.lock().unwrap().push(host);
                if refuse {
                    client
                        .write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0])
                        .await
                        .unwrap();
                    return;
                }
                let mut upstream = TcpStream::connect(upstream).await.unwrap();
                client
                    .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                    .await
                    .unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    Socks5Relay {
        addr,
        refuse,
        requests,
    }
}
