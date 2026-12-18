use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use honk_outbound::proxy::PacketTransport;
use honk_outbound::quic::{QuicClientOptions, client_config, testutil};

use super::quic_handshake_probe;
use crate::alive::{AliveDialerSet, ProbeCancellation};

#[derive(Debug)]
struct UdpPacketTransport {
    socket: tokio::net::UdpSocket,
    remote: SocketAddr,
}

#[async_trait::async_trait]
impl PacketTransport for UdpPacketTransport {
    fn relay_addr(&self) -> SocketAddr {
        self.remote
    }

    async fn send_packet(&self, data: &[u8]) -> io::Result<()> {
        self.socket.send(data).await?;
        Ok(())
    }

    async fn recv_packet(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let len = self.socket.recv(buf).await?;
        Ok((len, self.remote))
    }
}

/// One successful probe through the adapter against a local QUIC server.
async fn probe_local_server() {
    let (server, remote) = testutil::server_endpoint(&[b"h3"], true).unwrap();
    let server_task = tokio::spawn(async move {
        server.accept().await.unwrap().await.unwrap();
    });
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(remote).await.unwrap();
    let mut node = honk_config::node::Node {
        outbound: honk_config::node::OutboundConfig::Hysteria2(Default::default()),
        ..Default::default()
    };
    let tls = node.tls_mut().unwrap();
    tls.sni = Some("localhost".into());
    tls.skip_cert_verify = true;
    let config = client_config(&node, &[b"h3"], QuicClientOptions::default())
        .await
        .unwrap();

    quic_handshake_probe(
        Arc::new(UdpPacketTransport { socket, remote }),
        remote,
        "localhost",
        &config,
        Duration::from_secs(5),
        ProbeCancellation::default(),
    )
    .await
    .unwrap();
    server_task.await.unwrap();
}

#[tokio::test]
async fn handshake_crosses_packet_transport_adapter() {
    probe_local_server().await;
}

const TEARDOWN_LOG_CHILD: &str = "HONK_QUIC_TEARDOWN_LOG_CHILD";

struct EndpointErrors(Arc<AtomicUsize>);

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for EndpointErrors {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        let metadata = event.metadata();
        if metadata.target() == "quinn::endpoint" && *metadata.level() == tracing::Level::ERROR {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
}

/// Closing after a successful probe is intentional; quinn must not see it as
/// a broken socket, which it logs at ERROR.
#[tokio::test]
async fn successful_probe_close_logs_no_endpoint_error() {
    if std::env::var_os(TEARDOWN_LOG_CHILD).is_some() {
        use tracing_subscriber::prelude::*;
        let errors = Arc::new(AtomicUsize::new(0));
        tracing::subscriber::set_global_default(
            tracing_subscriber::registry().with(EndpointErrors(Arc::clone(&errors))),
        )
        .unwrap();
        for _ in 0..3 {
            probe_local_server().await;
        }
        assert_eq!(errors.load(Ordering::SeqCst), 0);
        return;
    }

    // The child owns the global subscriber, so parallel tests cannot share
    // its callsite interest.
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "alive::quic_probe::tests::successful_probe_close_logs_no_endpoint_error",
            "--nocapture",
        ])
        .env(TEARDOWN_LOG_CHILD, "1")
        .output()
        .expect("isolated teardown log test");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains(" 1 passed"),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test(start_paused = true)]
async fn silent_handshake_timeout_does_not_retire_health_owner() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote = peer.local_addr().unwrap();
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(remote).await.unwrap();
        let transport = Arc::new(UdpPacketTransport { socket, remote });
        let retained = Arc::downgrade(&transport);
        let node = honk_config::node::Node {
            outbound: honk_config::node::OutboundConfig::Hysteria2(Default::default()),
            ..Default::default()
        };
        let mut config = client_config(&node, &[b"h3"], QuicClientOptions::default())
            .await
            .unwrap();
        let mut timing = quinn::TransportConfig::default();
        timing.initial_rtt(Duration::from_secs(1));
        config.transport_config(Arc::new(timing));
        let owner = Arc::new(AliveDialerSet::new());
        let request = tokio::spawn({
            let owner = Arc::clone(&owner);
            async move {
                owner
                    .run_external_probe(move |cancel| async move {
                        quic_handshake_probe(
                            transport,
                            remote,
                            "localhost",
                            &config,
                            Duration::from_millis(10),
                            cancel,
                        )
                        .await
                    })
                    .await
            }
        });
        let mut initial = [0; 1500];
        let (received, _) = peer.recv_from(&mut initial).await.unwrap();
        assert!(
            received >= 1200,
            "a real QUIC Initial reached the silent peer"
        );
        let error = request.await.unwrap().unwrap().unwrap_err();
        assert!(error.to_string().contains("QUIC handshake timeout"));
        assert!(
            retained.upgrade().is_none(),
            "measurement completion must join the transport workers"
        );
        assert_eq!(owner.run_external_probe(|_| async { 42 }).await, Ok(42));
        owner.shutdown_health_checks().await.unwrap();
    })
    .await
    .unwrap();
}
