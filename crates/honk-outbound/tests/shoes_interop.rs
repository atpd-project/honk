//! End-to-end interoperability matrix between `honk-outbound` clients and a
//! live `shoes` server process across aligned and newly-added protocols.
//!
//! Run with:
//! `SHOES_BIN=/path/to/shoes cargo test -p honk-outbound --features rprx --test shoes_interop -- --ignored --nocapture --test-threads=1`

#![cfg(all(target_os = "linux", feature = "rprx"))]

use std::fs::{self, File};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose};
#[cfg(feature = "tailscale")]
use honk_config::node::MasqueConfig;
use honk_config::node::{
    AnyTlsConfig, HttpConfig, Hysteria2Config, NaiveConfig, Node, OutboundConfig, QuicOptions,
    ShadowTlsConfig, ShadowsocksConfig, SnellConfig, Socks5Config, SudokuMaskOptions, TlsOptions,
    TrojanConfig, TuicConfig, VlessConfig, VmessConfig,
};
use honk_outbound::proxy::{PacketTransport, ProxyRegistry};
use honk_outbound::runtime::OutboundRuntimeRegistry;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::{sleep, timeout};

const STARTUP: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const UUID: &str = "b5bc10a6-5c72-4fd0-9f62-15c2b9f8a7d3";
const PASSWORD: &str = "honk-shoes-interop-pw";
const OBFS_PW: &str = "salamander-secret";
const SUDOKU_PW: &str = "sudoku-secret";
const SHADOWTLS_PW: &str = "shadowtls-secret";
const SS2022_KEY: &str = "AAECAwQFBgcICQoLDA0ODw==";

fn executable(variable: &str) -> Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt as _;

    let path = std::env::var_os(variable).with_context(|| format!("set {variable}"))?;
    let path = fs::canonicalize(path).with_context(|| format!("resolve {variable}"))?;
    let metadata = fs::metadata(&path)?;
    ensure!(
        metadata.is_file() && metadata.permissions().mode() & 0o111 != 0,
        "{variable} must name an executable file"
    );
    Ok(path)
}

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Result<Self> {
        let path = std::env::temp_dir().join(format!("honk-shoes-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&path)?;
        Ok(Self(fs::canonicalize(path)?))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Credentials {
    cert: PathBuf,
    key: PathBuf,
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
    reality_private: String,
    reality_public: String,
}

impl Credentials {
    fn new(directory: &Path) -> Result<Self> {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        let cert_path = directory.join("cert.pem");
        let key_path = directory.join("key.pem");
        fs::write(&cert_path, cert.pem())?;
        fs::write(&key_path, signing_key.serialize_pem())?;
        let key = boring::pkey::PKey::generate(boring::pkey::Id::X25519)?;
        let mut raw = [0; 32];
        Ok(Self {
            cert: cert_path,
            key: key_path,
            cert_der: cert.der().to_vec(),
            key_der: signing_key.serialize_der(),
            reality_private: general_purpose::URL_SAFE_NO_PAD
                .encode(key.raw_private_key(&mut raw)?),
            reality_public: general_purpose::URL_SAFE_NO_PAD.encode(key.raw_public_key(&mut raw)?),
        })
    }
}

fn free_tcp_port() -> u16 {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn free_udp_port() -> u16 {
    std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct ShoesProcess {
    child: Child,
    log: PathBuf,
}

impl ShoesProcess {
    fn start(bin: &Path, directory: &Path, config: Value) -> Result<Self> {
        let config_path = directory.join("shoes.yaml");
        fs::write(&config_path, serde_json::to_string_pretty(&config)?)?;
        let log = directory.join("shoes.log");
        let file = File::create(&log)?;
        let child = Command::new(bin)
            .current_dir(directory)
            .arg("--no-reload")
            .arg(&config_path)
            .stdin(Stdio::null())
            .stdout(file.try_clone()?)
            .stderr(file)
            .spawn()
            .with_context(|| format!("start shoes ({})", bin.display()))?;
        Ok(Self { child, log })
    }

    fn logs(&self) -> String {
        fs::read_to_string(&self.log).unwrap_or_default()
    }

    fn assert_alive(&mut self) -> Result<()> {
        if let Some(status) = self.child.try_wait()? {
            anyhow::bail!("shoes exited with {status}\n{}", self.logs());
        }
        Ok(())
    }

    async fn wait_ready(&mut self, tcp_ports: &[u16], ready_logs: &[String]) -> Result<()> {
        timeout(STARTUP, async {
            loop {
                self.assert_alive()?;
                let log_text = self.logs();
                let logs_ok = ready_logs.iter().all(|needle| log_text.contains(needle));
                let mut tcp_ok = logs_ok;
                if tcp_ok {
                    for &port in tcp_ports {
                        if TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                            .await
                            .is_err()
                        {
                            tcp_ok = false;
                            break;
                        }
                    }
                }
                if tcp_ok {
                    return self.assert_alive();
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .with_context(|| format!("shoes listeners failed to become ready\n{}", self.logs()))?
    }
}

impl Drop for ShoesProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn start_tcp_echo() -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    Ok((addr, handle))
}

async fn start_udp_echo() -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?);
    let addr = socket.local_addr()?;
    let handle = tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&buf[..n], peer).await;
        }
    });
    Ok((addr, handle))
}

async fn start_tls_cover_server(
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let mut tls_config = tokio_rustls::rustls::ServerConfig::builder_with_provider(
        tokio_rustls::rustls::crypto::ring::default_provider().into(),
    )
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(
        vec![tokio_rustls::rustls::pki_types::CertificateDer::from(
            cert_der,
        )],
        tokio_rustls::rustls::pki_types::PrivateKeyDer::Pkcs8(key_der.into()),
    )?;
    tls_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_config));
    let v4 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = v4.local_addr()?;
    let v6 = TcpListener::bind((Ipv6Addr::LOCALHOST, addr.port()))
        .await
        .ok();
    let handle = tokio::spawn(async move {
        loop {
            let stream = match &v6 {
                Some(v6) => tokio::select! {
                    res = v4.accept() => res.map(|(s, _)| s),
                    res = v6.accept() => res.map(|(s, _)| s),
                },
                None => v4.accept().await.map(|(s, _)| s),
            };
            let Ok(stream) = stream else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(stream).await {
                    let mut buf = [0u8; 256];
                    let _ = tls.read(&mut buf).await;
                }
            });
        }
    });
    Ok((addr, handle))
}

fn tls_opts() -> TlsOptions {
    TlsOptions {
        enabled: true,
        sni: Some("localhost".into()),
        skip_cert_verify: true,
        ..Default::default()
    }
}

fn sudoku_opts() -> SudokuMaskOptions {
    SudokuMaskOptions {
        password: SUDOKU_PW.into(),
        ascii: "prefer_ascii".into(),
        padding_min: 5,
        padding_max: 15,
        ..Default::default()
    }
}

fn make_node(name: &str, port: u16, outbound: OutboundConfig) -> Result<Node> {
    let mut node = Node {
        name: name.into(),
        address: format!("127.0.0.1:{port}"),
        host: "127.0.0.1".into(),
        port,
        outbound,
        ..Default::default()
    };
    node.normalize_stream_transport()
        .map_err(|(field, msg)| anyhow::anyhow!("{name} ({field}): {msg}"))?;
    node.validate()?;
    node.id = node.derive_id();
    Ok(node)
}

async fn verify_tcp(
    registry: &ProxyRegistry,
    generation: &Arc<OutboundRuntimeRegistry>,
    node: &Node,
    target: SocketAddr,
    tag: &str,
) -> Result<()> {
    let payload = format!("tcp-{tag}-{}", node.name);
    let mut dialed = registry
        .dial_runtime(Arc::clone(generation), node.id, target, None, IO_TIMEOUT)
        .await
        .with_context(|| format!("{}: dial TCP", node.name))?;
    dialed.stream.write_all(payload.as_bytes()).await?;
    dialed.stream.flush().await?;
    let mut reply = vec![0u8; payload.len()];
    timeout(IO_TIMEOUT, dialed.stream.read_exact(&mut reply))
        .await
        .with_context(|| format!("{}: read TCP reply timed out", node.name))??;
    ensure!(
        reply == payload.as_bytes(),
        "{}: TCP payload mismatch",
        node.name
    );
    let _ = dialed.stream.shutdown().await;
    Ok(())
}

async fn verify_udp(
    registry: &ProxyRegistry,
    generation: &Arc<OutboundRuntimeRegistry>,
    node: &Node,
    target: SocketAddr,
) -> Result<()> {
    let transport: Arc<dyn PacketTransport> = registry
        .dial_udp_transport_runtime(Arc::clone(generation), node.id, target, None, IO_TIMEOUT)
        .await
        .with_context(|| format!("{}: dial UDP", node.name))?;
    let payload = format!("udp-{}", node.name);
    transport.send_packet(payload.as_bytes()).await?;
    let mut buf = vec![0u8; 4096];
    let (n, peer) = timeout(IO_TIMEOUT, transport.recv_packet(&mut buf))
        .await
        .with_context(|| format!("{}: read UDP reply timed out", node.name))??;
    ensure!(peer == target, "{}: unexpected UDP peer {peer}", node.name);
    ensure!(
        &buf[..n] == payload.as_bytes(),
        "{}: UDP payload mismatch",
        node.name
    );
    Ok(())
}

struct Case {
    node: Node,
    test_udp: bool,
    reuse_tcp: bool,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SHOES_BIN pointing to a built shoes executable"]
async fn honk_outbound_matrix_interoperates_with_shoes_server() -> Result<()> {
    let shoes_bin = executable("SHOES_BIN")?;
    let dir = TempDir::new()?;
    let creds = Credentials::new(&dir.0)?;
    let (tcp_echo, tcp_handle) = start_tcp_echo().await?;
    let (udp_echo, udp_handle) = start_udp_echo().await?;
    let (cover_addr, cover_handle) =
        start_tls_cover_server(creds.cert_der.clone(), creds.key_der.clone()).await?;

    let cert = creds.cert.display().to_string();
    let key = creds.key.display().to_string();

    let hy2_port = free_udp_port();
    let tuic_port = free_udp_port();
    let naive_port = free_tcp_port();
    let sudoku_snell_port = free_tcp_port();
    let sudoku_socks_port = free_tcp_port();
    let sudoku_http_port = free_tcp_port();
    let shadowtls_port = free_tcp_port();
    let anytls_port = free_tcp_port();
    let reality_port = free_tcp_port();
    let vmess_port = free_tcp_port();
    let ss2022_port = free_tcp_port();
    let trojan_port = free_tcp_port();
    let masque_h3_port = free_udp_port();
    let masque_tls_port = free_tcp_port();
    let masque_plain_port = free_tcp_port();

    let shoes_config = json!([
        {
            "address": format!("127.0.0.1:{hy2_port}"),
            "transport": "quic",
            "quic_settings": { "cert": cert, "key": key, "alpn_protocols": ["h3"], "num_endpoints": 1 },
            "protocol": {
                "type": "hysteria2",
                "password": PASSWORD,
                "udp_enabled": true,
                "obfs": { "type": "salamander", "password": OBFS_PW }
            }
        },
        {
            "address": format!("127.0.0.1:{tuic_port}"),
            "transport": "quic",
            "quic_settings": { "cert": cert, "key": key, "alpn_protocols": ["h3"], "num_endpoints": 1 },
            "protocol": { "type": "tuicv5", "uuid": UUID, "password": PASSWORD }
        },
        {
            "address": format!("127.0.0.1:{naive_port}"),
            "protocol": {
                "type": "tls",
                "tls_targets": {
                    "localhost": {
                        "cert": cert, "key": key, "alpn_protocols": ["h2"],
                        "protocol": {
                            "type": "naiveproxy",
                            "padding": true,
                            "udp_enabled": true,
                            "users": [{ "name": "alice", "username": "alice", "password": PASSWORD }]
                        }
                    }
                }
            }
        },
        {
            "address": format!("127.0.0.1:{sudoku_snell_port}"),
            "protocol": {
                "type": "sudoku_mask",
                "password": SUDOKU_PW,
                "ascii": "prefer_ascii",
                "padding_min": 5,
                "padding_max": 15,
                "protocol": {
                    "type": "snell",
                    "cipher": "aes-128-gcm",
                    "password": PASSWORD,
                    "version": "v4",
                    "udp_enabled": true
                }
            }
        },
        {
            "address": format!("127.0.0.1:{sudoku_socks_port}"),
            "protocol": {
                "type": "sudoku_mask",
                "password": SUDOKU_PW,
                "ascii": "prefer_ascii",
                "padding_min": 5,
                "padding_max": 15,
                "protocol": {
                    "type": "socks",
                    "username": "alice",
                    "password": PASSWORD,
                    "udp_enabled": true
                }
            }
        },
        {
            "address": format!("127.0.0.1:{sudoku_http_port}"),
            "protocol": {
                "type": "sudoku_mask",
                "password": SUDOKU_PW,
                "ascii": "prefer_ascii",
                "padding_min": 5,
                "padding_max": 15,
                "protocol": { "type": "http", "username": "alice", "password": PASSWORD }
            }
        },
        {
            "address": format!("127.0.0.1:{shadowtls_port}"),
            "protocol": {
                "type": "tls",
                "shadowtls_targets": {
                    "localhost": {
                        "password": SHADOWTLS_PW,
                        "handshake": { "cert": cert, "key": key },
                        "protocol": {
                            "type": "shadowsocks",
                            "cipher": "aes-128-gcm",
                            "password": PASSWORD,
                            "udp_enabled": false
                        }
                    }
                }
            }
        },
        {
            "address": format!("127.0.0.1:{anytls_port}"),
            "protocol": {
                "type": "tls",
                "tls_targets": {
                    "localhost": {
                        "cert": cert, "key": key,
                        "protocol": {
                            "type": "anytls",
                            "udp_enabled": true,
                            "users": [{ "name": "alice", "password": PASSWORD }]
                        }
                    }
                }
            }
        },
        {
            "address": format!("127.0.0.1:{reality_port}"),
            "protocol": {
                "type": "tls",
                "reality_targets": {
                    "localhost": {
                        "private_key": creds.reality_private,
                        "short_ids": ["a1b2"],
                        "dest": format!("localhost:{}", cover_addr.port()),
                        "vision": true,
                        "protocol": {
                            "type": "vless",
                            "user_id": UUID,
                            "udp_enabled": true
                        }
                    }
                }
            }
        },
        {
            "address": format!("127.0.0.1:{vmess_port}"),
            "protocol": {
                "type": "vmess",
                "cipher": "aes-128-gcm",
                "user_id": UUID,
                "udp_enabled": true
            }
        },
        {
            "address": format!("127.0.0.1:{ss2022_port}"),
            "protocol": {
                "type": "shadowsocks",
                "cipher": "2022-blake3-aes-128-gcm",
                "password": SS2022_KEY,
                "udp_enabled": true
            }
        },
        {
            "address": format!("127.0.0.1:{trojan_port}"),
            "protocol": {
                "type": "tls",
                "tls_targets": {
                    "localhost": {
                        "cert": cert, "key": key,
                        "protocol": { "type": "trojan", "password": PASSWORD, "udp_enabled": true }
                    }
                }
            }
        },
        {
            "address": format!("127.0.0.1:{masque_h3_port}"),
            "transport": "quic",
            "quic_settings": { "cert": cert, "key": key, "alpn_protocols": ["h3"], "num_endpoints": 1 },
            "protocol": {
                "type": "masque",
                "users": [{ "username": "alice", "password": PASSWORD }],
                "ip_enabled": true,
                "tunnel_addresses": ["10.99.1.1/24"]
            }
        },
        {
            "address": format!("127.0.0.1:{masque_tls_port}"),
            "protocol": {
                "type": "tls",
                "tls_targets": {
                    "localhost": {
                        "cert": cert,
                        "key": key,
                        "alpn_protocols": ["h2", "http/1.1"],
                        "protocol": {
                            "type": "masque",
                            "users": [{ "username": "alice", "password": PASSWORD }],
                            "ip_enabled": true,
                            "tunnel_addresses": ["10.99.2.1/24"]
                        }
                    }
                }
            }
        },
        {
            "address": format!("127.0.0.1:{masque_plain_port}"),
            "protocol": {
                "type": "masque",
                "allow_insecure_http": true,
                "users": [{ "username": "alice", "password": PASSWORD }],
                "ip_enabled": true,
                "tunnel_addresses": ["10.99.3.1/24"]
            }
        }
    ]);

    let mut shoes = ShoesProcess::start(&shoes_bin, &dir.0, shoes_config)?;
    shoes
        .wait_ready(
            &[
                naive_port,
                sudoku_snell_port,
                sudoku_socks_port,
                sudoku_http_port,
                shadowtls_port,
                anytls_port,
                reality_port,
                vmess_port,
                ss2022_port,
                trojan_port,
                masque_tls_port,
                masque_plain_port,
            ],
            &[
                format!("Starting Hysteria2 QUIC server at 127.0.0.1:{hy2_port}"),
                format!("Starting TuicV5 QUIC server at 127.0.0.1:{tuic_port}"),
                format!("Starting MASQUE QUIC server at 127.0.0.1:{masque_h3_port}"),
            ],
        )
        .await?;

    let mut naive_tls = tls_opts();
    naive_tls.alpn = vec!["h2".into()];

    let st_hop0 = make_node(
        "shadowtls-hop",
        shadowtls_port,
        OutboundConfig::ShadowTls(ShadowTlsConfig {
            version: Some(3),
            password: Some(SHADOWTLS_PW.into()),
            tls: tls_opts(),
            ..Default::default()
        }),
    )?;
    let st_hop1 = make_node(
        "ss-over-shadowtls",
        80,
        OutboundConfig::Shadowsocks(ShadowsocksConfig {
            encryption: Some("aes-128-gcm".into()),
            password: Some(PASSWORD.into()),
            ..Default::default()
        }),
    )?;
    let st_chain = Node::chain_from_nodes("shadowtls-v3-ss", &[&st_hop0, &st_hop1])?;

    let cases = vec![
        Case {
            node: make_node(
                "hy2-salamander",
                hy2_port,
                OutboundConfig::Hysteria2(Hysteria2Config {
                    auth: Some(PASSWORD.into()),
                    obfs: Some(OBFS_PW.into()),
                    quic: QuicOptions {
                        tls: tls_opts(),
                        ..Default::default()
                    },
                    ..Default::default()
                }),
            )?,
            test_udp: true,
            reuse_tcp: false,
        },
        Case {
            node: make_node(
                "naive-uot-v2",
                naive_port,
                OutboundConfig::Naive(NaiveConfig {
                    username: Some("alice".into()),
                    password: Some(PASSWORD.into()),
                    padding: Some(true),
                    udp_over_tcp: true,
                    tls: naive_tls,
                    ..Default::default()
                }),
            )?,
            test_udp: true,
            reuse_tcp: true,
        },
        Case {
            node: make_node(
                "sudoku-snell-v4",
                sudoku_snell_port,
                OutboundConfig::Snell(SnellConfig {
                    psk: Some(PASSWORD.into()),
                    version: Some(4),
                    reuse: Some(true),
                    sudoku_mask: Some(sudoku_opts()),
                    ..Default::default()
                }),
            )?,
            test_udp: true,
            reuse_tcp: true,
        },
        Case {
            node: make_node(
                "sudoku-socks5-uot",
                sudoku_socks_port,
                OutboundConfig::Socks5(Socks5Config {
                    username: Some("alice".into()),
                    password: Some(PASSWORD.into()),
                    udp_over_tcp: true,
                    sudoku_mask: Some(sudoku_opts()),
                }),
            )?,
            test_udp: true,
            reuse_tcp: false,
        },
        Case {
            node: make_node(
                "sudoku-http",
                sudoku_http_port,
                OutboundConfig::Http(HttpConfig {
                    username: Some("alice".into()),
                    password: Some(PASSWORD.into()),
                    sudoku_mask: Some(sudoku_opts()),
                    ..Default::default()
                }),
            )?,
            test_udp: false,
            reuse_tcp: false,
        },
        Case {
            node: st_chain,
            test_udp: false,
            reuse_tcp: false,
        },
        Case {
            node: make_node(
                "anytls",
                anytls_port,
                OutboundConfig::AnyTls(AnyTlsConfig {
                    password: Some(PASSWORD.into()),
                    tls: tls_opts(),
                    ..Default::default()
                }),
            )?,
            test_udp: true,
            reuse_tcp: true,
        },
        Case {
            node: make_node(
                "tuic-v5-native",
                tuic_port,
                OutboundConfig::Tuic(TuicConfig {
                    uuid: Some(UUID.into()),
                    password: Some(PASSWORD.into()),
                    alpn: Some("h3".into()),
                    udp_relay_mode: Some("native".into()),
                    quic: QuicOptions {
                        tls: tls_opts(),
                        ..Default::default()
                    },
                    ..Default::default()
                }),
            )?,
            test_udp: true,
            reuse_tcp: false,
        },
        Case {
            node: make_node(
                "tuic-v5-quic",
                tuic_port,
                OutboundConfig::Tuic(TuicConfig {
                    uuid: Some(UUID.into()),
                    password: Some(PASSWORD.into()),
                    alpn: Some("h3".into()),
                    udp_relay_mode: Some("quic".into()),
                    quic: QuicOptions {
                        tls: tls_opts(),
                        ..Default::default()
                    },
                    ..Default::default()
                }),
            )?,
            test_udp: true,
            reuse_tcp: false,
        },
        Case {
            node: make_node(
                "vless-vision-reality",
                reality_port,
                OutboundConfig::Vless(VlessConfig {
                    uuid: Some(UUID.into()),
                    flow: Some("xtls-rprx-vision".into()),
                    tls: TlsOptions {
                        sni: Some("localhost".into()),
                        reality_public_key: Some(creds.reality_public.clone()),
                        reality_short_id: Some("a1b2".into()),
                        ..Default::default()
                    },
                    ..Default::default()
                }),
            )?,
            test_udp: true,
            reuse_tcp: false,
        },
        Case {
            node: make_node(
                "vmess-aead-uot",
                vmess_port,
                OutboundConfig::Vmess(VmessConfig {
                    uuid: Some(UUID.into()),
                    encryption: Some("aes-128-gcm".into()),
                    udp_over_tcp: true,
                    ..Default::default()
                }),
            )?,
            test_udp: true,
            reuse_tcp: false,
        },
        Case {
            node: make_node(
                "ss2022-uot",
                ss2022_port,
                OutboundConfig::Shadowsocks(ShadowsocksConfig {
                    encryption: Some("2022-blake3-aes-128-gcm".into()),
                    password: Some(SS2022_KEY.into()),
                    udp_over_tcp: true,
                    ..Default::default()
                }),
            )?,
            test_udp: true,
            reuse_tcp: false,
        },
        Case {
            node: make_node(
                "trojan",
                trojan_port,
                OutboundConfig::Trojan(TrojanConfig {
                    password: Some(PASSWORD.into()),
                    tls: tls_opts(),
                    ..Default::default()
                }),
            )?,
            test_udp: true,
            reuse_tcp: false,
        },
        #[cfg(feature = "tailscale")]
        Case {
            node: make_node(
                "masque-h3",
                masque_h3_port,
                OutboundConfig::Masque(MasqueConfig {
                    username: Some("alice".into()),
                    password: Some(PASSWORD.into()),
                    version: Some(3),
                    disable_version_fallback: true,
                    tls: tls_opts(),
                    ..Default::default()
                }),
            )?,
            test_udp: true,
            reuse_tcp: false,
        },
        #[cfg(feature = "tailscale")]
        Case {
            node: make_node(
                "masque-h2",
                masque_tls_port,
                OutboundConfig::Masque(MasqueConfig {
                    username: Some("alice".into()),
                    password: Some(PASSWORD.into()),
                    version: Some(2),
                    disable_version_fallback: true,
                    tls: tls_opts(),
                    ..Default::default()
                }),
            )?,
            test_udp: true,
            reuse_tcp: false,
        },
        #[cfg(feature = "tailscale")]
        Case {
            node: make_node(
                "masque-h1",
                masque_tls_port,
                OutboundConfig::Masque(MasqueConfig {
                    username: Some("alice".into()),
                    password: Some(PASSWORD.into()),
                    version: Some(1),
                    disable_version_fallback: true,
                    tls: tls_opts(),
                    ..Default::default()
                }),
            )?,
            test_udp: true,
            reuse_tcp: false,
        },
        #[cfg(feature = "tailscale")]
        Case {
            node: make_node(
                "masque-plain-h2c",
                masque_plain_port,
                OutboundConfig::Masque(MasqueConfig {
                    username: Some("alice".into()),
                    password: Some(PASSWORD.into()),
                    version: Some(2),
                    disable_version_fallback: true,
                    tls: TlsOptions::default(),
                    ..Default::default()
                }),
            )?,
            test_udp: true,
            reuse_tcp: false,
        },
        #[cfg(feature = "tailscale")]
        Case {
            node: make_node(
                "masque-plain-h1",
                masque_plain_port,
                OutboundConfig::Masque(MasqueConfig {
                    username: Some("alice".into()),
                    password: Some(PASSWORD.into()),
                    version: Some(1),
                    disable_version_fallback: true,
                    tls: TlsOptions::default(),
                    ..Default::default()
                }),
            )?,
            test_udp: true,
            reuse_tcp: false,
        },
    ];

    let mut nodes: Vec<Node> = cases.iter().map(|c| c.node.clone()).collect();
    nodes.push(st_hop0);
    nodes.push(st_hop1);
    let generation = Arc::new(OutboundRuntimeRegistry::build(&nodes)?);
    let registry = ProxyRegistry::default_resolver()?;

    let test_result: Result<()> = async {
        for case in &cases {
            verify_tcp(&registry, &generation, &case.node, tcp_echo, "1").await?;
            if case.reuse_tcp {
                verify_tcp(&registry, &generation, &case.node, tcp_echo, "2").await?;
            }
            if case.test_udp {
                verify_udp(&registry, &generation, &case.node, udp_echo).await?;
            }
            eprintln!(
                "PASS honk <-> shoes: {:22} (tcp={}, udp={})",
                case.node.name,
                if case.reuse_tcp { "x2" } else { "ok" },
                if case.test_udp { "ok" } else { "-" }
            );
        }
        shoes.assert_alive()?;
        Ok(())
    }
    .await;

    if test_result.is_err() {
        eprintln!("shoes logs:\n{}", shoes.logs());
    }
    let _ = timeout(STARTUP, generation.shutdown()).await;
    tcp_handle.abort();
    udp_handle.abort();
    cover_handle.abort();
    test_result
}
