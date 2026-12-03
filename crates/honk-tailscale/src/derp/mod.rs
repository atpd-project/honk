//! Multi-region DERP relay pool over `TailscaleTransport` + `tokio-boring`.

pub mod codec;

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use boring::ssl::{SslConnector, SslMethod};
use boring::x509::X509;
use bytes::Bytes;
use crypto_box::SalsaBox;
use crypto_box::aead::Aead as _;
use parking_lot::RwLock;
use ring::rand::{SecureRandom as _, SystemRandom};
use thiserror::Error;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;

use crate::control::{DerpMap, DerpNode, DerpRegion};
use crate::keys::NodeIdentity;
use crate::transport::{AsyncReadWrite, TailscaleTransport};

use codec::{DerpFrame, read_frame, write_frame};

const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(45);
const RECONNECT_DELAY: Duration = Duration::from_secs(2);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Debug, Error)]
pub enum DerpError {
    #[error("DERP region {0} is not connected")]
    RegionDisconnected(u16),
    #[error("DERP I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("DERP protocol error: {0}")]
    Protocol(String),
}

struct RegionEntry {
    tx: mpsc::Sender<DerpOutbound>,
    task: JoinHandle<()>,
}

enum DerpOutbound {
    Send { dst: [u8; 32], pkt: Bytes },
    Shutdown,
}

/// Pool managing outbound/inbound DERP connections across configured regions.
pub struct DerpPool {
    identity: RwLock<NodeIdentity>,
    transport: Arc<dyn TailscaleTransport>,
    regions: RwLock<HashMap<u16, RegionEntry>>,
    last_map: RwLock<Option<DerpMap>>,
    inbound_tx: mpsc::Sender<(u16, [u8; 32], Bytes)>,
    inbound_rx: Mutex<mpsc::Receiver<(u16, [u8; 32], Bytes)>>,
    extra_roots_der: RwLock<Vec<Vec<u8>>>,
    stun_targets: RwLock<Vec<SocketAddr>>,
}

impl DerpPool {
    /// Create a new DERP pool backed by `transport`.
    pub fn new(identity: NodeIdentity, transport: Arc<dyn TailscaleTransport>) -> Self {
        let (inbound_tx, inbound_rx) = mpsc::channel(1024);
        Self {
            identity: RwLock::new(identity),
            transport,
            regions: RwLock::new(HashMap::new()),
            last_map: RwLock::new(None),
            inbound_tx,
            inbound_rx: Mutex::new(inbound_rx),
            extra_roots_der: RwLock::new(Vec::new()),
            stun_targets: RwLock::new(Vec::new()),
        }
    }

    /// Replace the node identity after rotation and reconnect DERP sessions with the new NodeKey.
    pub async fn set_identity(&self, identity: NodeIdentity) {
        *self.identity.write() = identity;
        let map = self.last_map.read().clone();
        if let Some(map) = map {
            self.shutdown().await;
            self.update_map(&map).await;
        }
    }

    /// Add extra DER-encoded CA root certificates (used by loopback TLS tests).
    pub fn add_extra_ca_der(&self, der: Vec<u8>) {
        self.extra_roots_der.write().push(der);
    }

    /// Return deduplicated STUN endpoints collected from the active [`DerpMap`].
    pub fn stun_targets(&self) -> Vec<SocketAddr> {
        self.stun_targets.read().clone()
    }

    /// Reconcile active DERP connections with a new [`DerpMap`].
    pub async fn update_map(&self, map: &DerpMap) {
        *self.last_map.write() = Some(map.clone());
        let mut stuns = Vec::new();
        for region in map.regions.values() {
            for node in &region.nodes {
                if node.stun_port == 0 {
                    continue;
                }
                for raw_ip in [node.ipv4.as_deref(), node.ipv6.as_deref()]
                    .into_iter()
                    .flatten()
                {
                    if let Ok(ip) = raw_ip.parse::<IpAddr>() {
                        let addr = SocketAddr::new(ip, node.stun_port);
                        if !stuns.contains(&addr) {
                            stuns.push(addr);
                        }
                    }
                }
            }
        }
        *self.stun_targets.write() = stuns;

        let mut stale = Vec::new();
        {
            let mut guard = self.regions.write();
            let existing_ids: Vec<u16> = guard.keys().copied().collect();
            for id in existing_ids {
                if !map.regions.contains_key(&id)
                    && let Some(entry) = guard.remove(&id)
                {
                    stale.push(entry);
                }
            }
            for (&region_id, region) in &map.regions {
                if guard.contains_key(&region_id) || region.nodes.is_empty() {
                    continue;
                }
                let (tx, rx) = mpsc::channel(256);
                let identity = self.identity.read().clone();
                let task = tokio::spawn(run_region_worker(
                    region_id,
                    region.clone(),
                    identity,
                    self.transport.clone(),
                    self.inbound_tx.clone(),
                    self.extra_roots_der.read().clone(),
                    rx,
                ));
                guard.insert(region_id, RegionEntry { tx, task });
            }
        }
        for entry in stale {
            // The worker may be blocked on a full inbound queue; aborting covers that case.
            let _ = entry.tx.try_send(DerpOutbound::Shutdown);
            entry.task.abort();
        }
    }

    /// Enqueue a WireGuard/Disco packet destined to `dst_node_key` on `region_id`.
    pub async fn send_packet(
        &self,
        region_id: u16,
        dst_node_key: [u8; 32],
        pkt: &[u8],
    ) -> Result<(), DerpError> {
        let tx = {
            let guard = self.regions.read();
            guard
                .get(&region_id)
                .map(|entry| entry.tx.clone())
                .ok_or(DerpError::RegionDisconnected(region_id))?
        };
        tx.send(DerpOutbound::Send {
            dst: dst_node_key,
            pkt: Bytes::copy_from_slice(pkt),
        })
        .await
        .map_err(|_| DerpError::RegionDisconnected(region_id))
    }

    /// Receive the next relayed packet `(region_id, src_node_key, packet)`.
    pub async fn recv_packet(&self) -> Option<(u16, [u8; 32], Bytes)> {
        self.inbound_rx.lock().await.recv().await
    }

    /// Gracefully shut down all DERP region workers.
    pub async fn shutdown(&self) {
        let entries: Vec<RegionEntry> = self.regions.write().drain().map(|(_, v)| v).collect();
        for entry in entries {
            // The worker may be blocked on a full inbound queue; aborting covers that case.
            let _ = entry.tx.try_send(DerpOutbound::Shutdown);
            entry.task.abort();
        }
    }
}

async fn run_region_worker(
    region_id: u16,
    region: DerpRegion,
    identity: NodeIdentity,
    transport: Arc<dyn TailscaleTransport>,
    inbound_tx: mpsc::Sender<(u16, [u8; 32], Bytes)>,
    extra_roots: Vec<Vec<u8>>,
    mut outbound_rx: mpsc::Receiver<DerpOutbound>,
) {
    loop {
        if let Some(node) = region.nodes.first() {
            let connect = tokio::time::timeout(
                HANDSHAKE_TIMEOUT,
                connect_and_handshake(node, &identity, transport.as_ref(), &extra_roots),
            );
            match connect.await.unwrap_or_else(|_| {
                Err(DerpError::Protocol(
                    "DERP connect/handshake timed out".into(),
                ))
            }) {
                Ok(stream) => {
                    let (mut reader, mut writer) = tokio::io::split(stream);
                    // `read_frame` is not cancel-safe, so frames are read whole in their own task.
                    let (frame_tx, mut frame_rx) = mpsc::channel(64);
                    let reader_task = AbortOnDrop(tokio::spawn(async move {
                        while let Ok(frame) = read_frame(&mut reader).await {
                            if frame_tx.send(frame).await.is_err() {
                                return;
                            }
                        }
                    }));
                    let keepalive = tokio::time::sleep(KEEP_ALIVE_INTERVAL);
                    tokio::pin!(keepalive);
                    loop {
                        tokio::select! {
                            msg = outbound_rx.recv() => {
                                match msg {
                                    Some(DerpOutbound::Send { dst, pkt }) => {
                                        if write_frame(&mut writer, &DerpFrame::SendPacket { dst_key: dst, packet: pkt }).await.is_err() {
                                            break;
                                        }
                                    }
                                    Some(DerpOutbound::Shutdown) | None => return,
                                }
                            }
                            frame = frame_rx.recv() => {
                                match frame {
                                    Some(DerpFrame::RecvPacket { src_key, packet }) => {
                                        if inbound_tx.send((region_id, src_key, packet)).await.is_err() {
                                            return;
                                        }
                                    }
                                    Some(DerpFrame::Ping(data)) => {
                                        if write_frame(&mut writer, &DerpFrame::Pong(data)).await.is_err() {
                                            break;
                                        }
                                    }
                                    Some(_) => {}
                                    None => break,
                                }
                            }
                            _ = &mut keepalive => {
                                if write_frame(&mut writer, &DerpFrame::KeepAlive).await.is_err() {
                                    break;
                                }
                                keepalive.as_mut().reset(tokio::time::Instant::now() + KEEP_ALIVE_INTERVAL);
                            }
                        }
                    }
                    drop(reader_task);
                }
                Err(err) => {
                    tracing::debug!(region = region_id, error = %err, "DERP connection failed");
                }
            }
        }
        tokio::select! {
            msg = outbound_rx.recv() => {
                if matches!(msg, Some(DerpOutbound::Shutdown) | None) {
                    return;
                }
            }
            _ = tokio::time::sleep(RECONNECT_DELAY) => {}
        }
    }
}

async fn connect_and_handshake(
    node: &DerpNode,
    identity: &NodeIdentity,
    transport: &dyn TailscaleTransport,
    extra_roots: &[Vec<u8>],
) -> Result<Box<dyn AsyncReadWrite>, DerpError> {
    let port = if node.derp_port == 0 {
        443
    } else {
        node.derp_port
    };
    let target_host = node
        .ipv4
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| node.ipv6.as_deref().filter(|s| !s.is_empty()))
        .unwrap_or(node.host_name.as_str());

    let tcp = if let Ok(ip) = target_host.parse::<std::net::IpAddr>() {
        transport
            .connect_tcp(SocketAddr::new(ip, port), DIAL_TIMEOUT)
            .await?
    } else {
        let addr = transport
            .resolve(target_host, port)
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| DerpError::Protocol(format!("unresolvable DERP host {target_host}")))?;
        transport.connect_tcp(addr, DIAL_TIMEOUT).await?
    };

    let mut stream: Box<dyn AsyncReadWrite> = {
        let mut builder = SslConnector::builder(SslMethod::tls())
            .map_err(|e| DerpError::Protocol(format!("SSL builder: {e}")))?;
        let store = builder.cert_store_mut();
        for cert in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
            if let Ok(parsed) = X509::from_der(cert) {
                let _ = store.add_cert(parsed);
            }
        }
        for cert in extra_roots {
            let parsed = X509::from_der(cert)
                .map_err(|e| DerpError::Protocol(format!("invalid test CA cert: {e}")))?;
            store
                .add_cert(parsed)
                .map_err(|e| DerpError::Protocol(format!("add test CA cert: {e}")))?;
        }
        let cfg = builder
            .build()
            .configure()
            .map_err(|e| DerpError::Protocol(format!("SSL config: {e}")))?;
        let sni = if node.host_name.is_empty() {
            target_host
        } else {
            node.host_name.as_str()
        };
        let tls = tokio_boring::connect(cfg, sni, tcp)
            .await
            .map_err(|e| DerpError::Protocol(format!("DERP TLS handshake failed: {e}")))?;
        Box::new(tls)
    };

    let upgrade_req = format!(
        "GET /derp HTTP/1.1\r\nHost: {}\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n",
        if node.host_name.is_empty() {
            target_host
        } else {
            node.host_name.as_str()
        }
    );
    stream.write_all(upgrade_req.as_bytes()).await?;
    stream.flush().await?;

    read_101_upgrade(&mut *stream).await?;

    let server_key = match read_frame(&mut *stream).await? {
        DerpFrame::ServerKey(k) => k,
        other => {
            return Err(DerpError::Protocol(format!(
                "expected DERP ServerKey frame, got {other:?}"
            )));
        }
    };

    let sealed_client_info = seal_client_info(&identity.node.private, &server_key)?;
    write_frame(
        &mut *stream,
        &DerpFrame::ClientInfo {
            client_key: identity.node.public,
            payload: sealed_client_info,
        },
    )
    .await?;

    Ok(stream)
}

/// `derp.clientInfo`, NaCl-boxed from the node key to the server key as `nonce || box`.
fn seal_client_info(client_priv: &[u8; 32], server_pub: &[u8; 32]) -> Result<Bytes, DerpError> {
    let mut nonce = [0u8; 24];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| DerpError::Protocol("RNG failed sealing DERP ClientInfo".into()))?;
    let sealed = SalsaBox::new(
        &crypto_box::PublicKey::from(*server_pub),
        &crypto_box::SecretKey::from(*client_priv),
    )
    .encrypt(&crypto_box::Nonce::from(nonce), CLIENT_INFO_JSON)
    .map_err(|_| DerpError::Protocol("DERP ClientInfo seal failed".into()))?;
    let mut out = Vec::with_capacity(nonce.len() + sealed.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    Ok(Bytes::from(out))
}

const CLIENT_INFO_JSON: &[u8] = br#"{"version":2,"CanAckPings":true}"#;

async fn read_101_upgrade<R: tokio::io::AsyncRead + Unpin + ?Sized>(
    stream: &mut R,
) -> Result<(), DerpError> {
    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(DerpError::Protocol(
                "EOF before DERP upgrade response".into(),
            ));
        }
        buf.push(tmp[0]);
        if buf.len() > 8192 {
            return Err(DerpError::Protocol("DERP HTTP header too large".into()));
        }
    }
    let head = String::from_utf8_lossy(&buf);
    if !head.starts_with("HTTP/1.1 101") {
        return Err(DerpError::Protocol(format!(
            "DERP server rejected upgrade: {}",
            head.lines().next().unwrap_or("")
        )));
    }
    Ok(())
}
