//! MASQUE (RFC 9484 `CONNECT-IP`) HTTP/3 server endpoint.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose};
use bytes::Bytes;
use honk_config::endpoint::{EndpointConfig, EndpointType};
use honk_config::node::parse_wireguard_local_ip;
use honk_inbound::InboundRouter;
use honk_outbound::proxy::hysteria2::codec::{
    h3_headers_frame, qpack_decode_field_section, qpack_encode_response_fields, read_varint_stream,
    write_varint,
};
use honk_outbound::proxy::{PacketTransport, ProxyStream};
use honk_outbound::quic::boring::BoringQuicServerConfig;
use honk_outbound::quic::congestion_factory;
use parking_lot::Mutex;
use quinn::{Endpoint as QuicEndpoint, ServerConfig, TransportConfig};
use tokio::task::JoinHandle;
use tracing::info;

use crate::bridge::L3Bridge;
use crate::{Endpoint, EndpointStartStage};

const H3_FRAME_DATA: u64 = 0x00;
const H3_FRAME_HEADERS: u64 = 0x01;
const H3_STREAM_CONTROL: u64 = 0x00;
const H3_FRAME_SETTINGS: u64 = 0x04;
const H3_SETTINGS_ENABLE_CONNECT_PROTOCOL: u64 = 0x08;
const H3_SETTINGS_H3_DATAGRAM: u64 = 0x33;
const CAPSULE_DATAGRAM: u64 = 0x00;
const CAPSULE_ADDRESS_ASSIGN: u64 = 0x01;

pub struct MasqueEndpoint {
    cfg: EndpointConfig,
    ready: AtomicBool,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl MasqueEndpoint {
    pub fn new(cfg: EndpointConfig) -> Self {
        Self {
            cfg,
            ready: AtomicBool::new(false),
            task: Mutex::new(None),
        }
    }
}

#[async_trait::async_trait]
impl Endpoint for MasqueEndpoint {
    fn tag(&self) -> &str {
        &self.cfg.name
    }

    fn kind(&self) -> EndpointType {
        EndpointType::Masque
    }

    fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    async fn start(
        &self,
        stage: EndpointStartStage,
        router: Arc<dyn InboundRouter>,
    ) -> anyhow::Result<()> {
        match stage {
            EndpointStartStage::Initialize => {
                self.cfg.validate().map_err(anyhow::Error::msg)?;
                let _ = self.cfg.listen_addr().map_err(anyhow::Error::msg)?;
                if self.cfg.tls_cert.is_none() || self.cfg.tls_key.is_none() {
                    anyhow::bail!("masque endpoint requires tls_cert and tls_key");
                }
                Ok(())
            }
            EndpointStartStage::Start => {
                let listen = self.cfg.listen_addr().map_err(anyhow::Error::msg)?;
                let cert_path = self
                    .cfg
                    .tls_cert
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("masque endpoint requires tls_cert"))?;
                let key_path = self
                    .cfg
                    .tls_key
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("masque endpoint requires tls_key"))?;

                let crypto = BoringQuicServerConfig::from_pem_files(cert_path, key_path, &[b"h3"])?;
                let mut transport = TransportConfig::default();
                transport.max_idle_timeout(Some(Duration::from_secs(120).try_into()?));
                transport.keep_alive_interval(Some(Duration::from_secs(15)));
                transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
                transport.datagram_send_buffer_size(2 * 1024 * 1024);
                transport.congestion_controller_factory(congestion_factory(Some("bbr")));

                let mut server_cfg = ServerConfig::with_crypto(Arc::new(crypto));
                server_cfg.transport_config(Arc::new(transport));

                let endpoint = QuicEndpoint::server(server_cfg, listen)?;
                let cfg = Arc::new(self.cfg.clone());
                info!(
                    endpoint = %cfg.name,
                    kind = "masque",
                    %listen,
                    "Starting bidirectional L3 endpoint"
                );

                let task = tokio::spawn(async move {
                    while let Some(incoming) = endpoint.accept().await {
                        let cfg = Arc::clone(&cfg);
                        let router = Arc::clone(&router);
                        tokio::spawn(async move {
                            if let Ok(conn) = incoming.await {
                                handle_masque_conn(conn, cfg, router).await;
                            }
                        });
                    }
                });

                *self.task.lock() = Some(task);
                self.ready.store(true, Ordering::Release);
                Ok(())
            }
            EndpointStartStage::PostStart | EndpointStartStage::Started => Ok(()),
        }
    }

    async fn close(&self) -> anyhow::Result<()> {
        self.ready.store(false, Ordering::Release);
        if let Some(task) = self.task.lock().take() {
            task.abort();
        }
        Ok(())
    }

    async fn dial_tcp(
        &self,
        _target: SocketAddr,
        _connect_timeout: Duration,
    ) -> anyhow::Result<ProxyStream> {
        anyhow::bail!(
            "masque server endpoint '{}' does not support outbound TCP dialing",
            self.cfg.name
        )
    }

    async fn dial_udp(&self, _target: SocketAddr) -> anyhow::Result<Arc<dyn PacketTransport>> {
        anyhow::bail!(
            "masque server endpoint '{}' does not support outbound UDP dialing",
            self.cfg.name
        )
    }
}

impl Drop for MasqueEndpoint {
    fn drop(&mut self) {
        self.ready.store(false, Ordering::Release);
        if let Some(task) = self.task.lock().take() {
            task.abort();
        }
    }
}

fn h3_masque_server_preface() -> Vec<u8> {
    let mut payload = Vec::new();
    for (id, val) in [
        (H3_SETTINGS_ENABLE_CONNECT_PROTOCOL, 1u64),
        (H3_SETTINGS_H3_DATAGRAM, 1u64),
    ] {
        write_varint(&mut payload, id);
        write_varint(&mut payload, val);
    }
    let mut out = Vec::with_capacity(8 + payload.len());
    write_varint(&mut out, H3_STREAM_CONTROL);
    write_varint(&mut out, H3_FRAME_SETTINGS);
    write_varint(&mut out, payload.len() as u64);
    out.extend_from_slice(&payload);
    out
}

async fn handle_masque_conn(
    conn: quinn::Connection,
    cfg: Arc<EndpointConfig>,
    router: Arc<dyn InboundRouter>,
) {
    let _control = match conn.open_uni().await {
        Ok(mut send) => {
            if send.write_all(&h3_masque_server_preface()).await.is_ok() {
                Some(send)
            } else {
                None
            }
        }
        Err(_) => None,
    };

    let uni_conn = conn.clone();
    let uni_task = tokio::spawn(async move {
        while let Ok(mut recv) = uni_conn.accept_uni().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while matches!(recv.read(&mut buf).await, Ok(Some(_))) {}
            });
        }
    });

    let expected_auth = match (&cfg.username, &cfg.password) {
        (Some(u), Some(p)) => Some(format!(
            "Basic {}",
            general_purpose::STANDARD.encode(format!("{u}:{p}").as_bytes())
        )),
        _ => None,
    };

    if let Ok((mut send, mut recv)) = conn.accept_bi().await {
        let quarter_stream_id = u64::from(send.id()) / 4;
        if let Ok(H3_FRAME_HEADERS) = read_varint_stream(&mut recv).await
            && let Ok(len) = read_varint_stream(&mut recv).await
            && len <= 64 * 1024
        {
            let mut payload = vec![0u8; len as usize];
            if recv.read_exact(&mut payload).await.is_ok()
                && let Ok(fields) = qpack_decode_field_section(&payload)
            {
                let get = |name: &str| {
                    fields
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(name))
                        .map(|(_, v)| v.as_str())
                };
                let auth_ok = expected_auth
                    .as_deref()
                    .is_none_or(|exp| get("authorization") == Some(exp));
                let method_ok =
                    get(":method") == Some("CONNECT") && get(":protocol") == Some("connect-ip");

                if !auth_ok || !method_ok {
                    let status = if !auth_ok { "407" } else { "400" };
                    let sec = qpack_encode_response_fields(&[(":status", status)]);
                    let _ = send.write_all(&h3_headers_frame(&sec)).await;
                    let _ = send.finish();
                    uni_task.abort();
                    return;
                }

                let sec =
                    qpack_encode_response_fields(&[(":status", "200"), ("capsule-protocol", "?1")]);
                if send.write_all(&h3_headers_frame(&sec)).await.is_err() {
                    uni_task.abort();
                    return;
                }

                if let Some(assign_capsule) = encode_address_assign(&cfg.local_address) {
                    let mut frame = Vec::with_capacity(8 + assign_capsule.len());
                    write_varint(&mut frame, H3_FRAME_DATA);
                    write_varint(&mut frame, assign_capsule.len() as u64);
                    frame.extend_from_slice(&assign_capsule);
                    let _ = send.write_all(&frame).await;
                }

                let mut bridge = L3Bridge::spawn(
                    cfg.effective_mtu(),
                    cfg.name.clone(),
                    "masque-endpoint",
                    router,
                );
                let mut dgram_prefix = Vec::with_capacity(8);
                write_varint(&mut dgram_prefix, quarter_stream_id);
                write_varint(&mut dgram_prefix, 0);

                loop {
                    tokio::select! {
                        dgram = conn.read_datagram() => {
                            let Ok(bytes) = dgram else { break };
                            if let Some((qsid, ctx, ip_pkt)) = decode_h3_datagram(&bytes)
                                && qsid == quarter_stream_id
                                && ctx == 0
                            {
                                bridge.netstack.deliver_inbound(ip_pkt);
                            }
                        }
                        maybe_out = bridge.out_rx.recv() => {
                            let Some(l3_out) = maybe_out else { break };
                            let mut dgram = Vec::with_capacity(dgram_prefix.len() + l3_out.len());
                            dgram.extend_from_slice(&dgram_prefix);
                            dgram.extend_from_slice(&l3_out);
                            if conn.max_datagram_size().is_some_and(|m| dgram.len() <= m) {
                                if conn.send_datagram(Bytes::from(dgram)).is_err() {
                                    break;
                                }
                            } else {
                                let mut cap = Vec::with_capacity(16 + l3_out.len());
                                write_varint(&mut cap, CAPSULE_DATAGRAM);
                                write_varint(&mut cap, (1 + l3_out.len()) as u64);
                                cap.push(0x00);
                                cap.extend_from_slice(&l3_out);
                                let mut frame = Vec::with_capacity(8 + cap.len());
                                write_varint(&mut frame, H3_FRAME_DATA);
                                write_varint(&mut frame, cap.len() as u64);
                                frame.extend_from_slice(&cap);
                                if send.write_all(&frame).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                }
                bridge.netstack.shutdown().await;
            }
        }
    }
    uni_task.abort();
}

fn read_varint_slice(buf: &mut &[u8]) -> Option<u64> {
    let &first = buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut val = u64::from(first & 0x3f);
    for &b in &buf[1..len] {
        val = (val << 8) | u64::from(b);
    }
    *buf = &buf[len..];
    Some(val)
}

fn decode_h3_datagram(mut buf: &[u8]) -> Option<(u64, u64, &[u8])> {
    let qsid = read_varint_slice(&mut buf)?;
    let ctx = read_varint_slice(&mut buf)?;
    if buf.is_empty() {
        return None;
    }
    Some((qsid, ctx, buf))
}

fn encode_address_assign(addrs: &[String]) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    for (idx, raw) in addrs.iter().enumerate() {
        let Some(ip) = parse_wireguard_local_ip(raw) else {
            continue;
        };
        write_varint(&mut body, (idx as u64) + 1);
        match ip {
            IpAddr::V4(v4) => {
                body.push(4);
                body.extend_from_slice(&v4.octets());
                body.push(32);
            }
            IpAddr::V6(v6) => {
                body.push(6);
                body.extend_from_slice(&v6.octets());
                body.push(128);
            }
        }
    }
    if body.is_empty() {
        return None;
    }
    let mut cap = Vec::with_capacity(8 + body.len());
    write_varint(&mut cap, CAPSULE_ADDRESS_ASSIGN);
    write_varint(&mut cap, body.len() as u64);
    cap.extend_from_slice(&body);
    Some(cap)
}
