#![recursion_limit = "256"]
#![cfg_attr(not(unix), allow(dead_code))]
// Allocation-hygiene lints guard production paths; test fixtures share Arcs freely.
// ponytail: deferred debt W-5 (~180 test sites) — fix sites, then delete this allow.
#![cfg_attr(
    test,
    allow(
        clippy::clone_on_ref_ptr,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect
    )
)]

//! Subscription/provider fetching, SQLite runtime state database (`state`),
//! marked/routed HTTP download client (`marked_http`, `download_route`), and
//! configuration diagnostics (`config_diagnostics`).

pub mod config_diagnostics;
pub mod download_route;
pub mod marked_http;
#[cfg_attr(not(unix), path = "state/non_unix.rs")]
pub mod state;
pub mod subscription;

#[cfg(test)]
pub mod test_support {
    pub const VALID_ECH_CONFIG_B64: &str =
        "AD7+DQA6AQAgACBCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQgAEAAEAAUALZXhhbXBsZS5jb20AAA==";

    pub fn run_exact_in_child(env: &str, name: &str) -> bool {
        let name = name.strip_prefix("experimental::").unwrap_or(name);
        if std::env::var(env).as_deref() == Ok(name) {
            return false;
        }
        let executable = std::env::current_exe().unwrap();
        let listed = std::process::Command::new(&executable)
            .args(["--exact", name, "--list", "--format", "terse"])
            .output()
            .unwrap();
        assert!(listed.status.success());
        assert_eq!(
            String::from_utf8(listed.stdout).unwrap().trim(),
            format!("{name}: test")
        );
        assert!(
            std::process::Command::new(executable)
                .args(["--exact", name, "--test-threads=1", "--nocapture"])
                .env(env, name)
                .status()
                .unwrap()
                .success()
        );
        true
    }

    pub struct Socks5Relay {
        pub addr: std::net::SocketAddr,
        pub requests: std::sync::Arc<parking_lot::Mutex<Vec<std::net::SocketAddr>>>,
    }

    /// A SOCKS5 relay that records every IPv4 CONNECT target it forwards.
    pub async fn socks5_relay() -> Socks5Relay {
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests: Arc<parking_lot::Mutex<Vec<_>>> = Arc::default();
        let log = Arc::clone(&requests);
        tokio::spawn(async move {
            loop {
                let (mut client, _) = listener.accept().await.unwrap();
                let log = Arc::clone(&log);
                tokio::spawn(async move {
                    let mut greeting = [0u8; 2];
                    client.read_exact(&mut greeting).await.unwrap();
                    let mut methods = vec![0u8; greeting[1] as usize];
                    client.read_exact(&mut methods).await.unwrap();
                    client.write_all(&[5, 0]).await.unwrap();
                    let mut request = [0u8; 10];
                    client.read_exact(&mut request).await.unwrap();
                    assert_eq!(request[..4], [5, 1, 0, 1], "IPv4 CONNECT");
                    let target = std::net::SocketAddr::from((
                        [request[4], request[5], request[6], request[7]],
                        u16::from_be_bytes([request[8], request[9]]),
                    ));
                    log.lock().push(target);
                    let mut upstream = tokio::net::TcpStream::connect(target).await.unwrap();
                    client
                        .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                        .await
                        .unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                });
            }
        });
        Socks5Relay { addr, requests }
    }

    /// `[chain, front, land]` SOCKS5 nodes routed through the two relays.
    pub fn socks5_chain(front: &Socks5Relay, land: &Socks5Relay) -> [honk_config::node::Node; 3] {
        use honk_config::node::{Node, OutboundConfig};

        let socks5 = |name: &str, relay: &Socks5Relay| {
            let mut node = Node {
                name: name.into(),
                address: relay.addr.to_string(),
                port: relay.addr.port(),
                outbound: OutboundConfig::Socks5(Default::default()),
                ..Default::default()
            };
            node.id = node.derive_id();
            node
        };
        let front = socks5("front", front);
        let land = socks5("land", land);
        let via = Node::chain_from_nodes("via", &[&front, &land]).unwrap();
        [via, front, land]
    }
}
