//! Bidirectional L3 endpoints (`endpoint { ... }`):
//! - `wireguard`: multi-peer WireGuard Noise endpoint (`WgPeerTunn` + `ShardedNetstack`)
//! - `masque`: RFC 9484 `CONNECT-IP` HTTP/3 server endpoint (`BoringQuicServerConfig` + `ShardedNetstack`)

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::{Engine as _, engine::general_purpose};
use bytes::Bytes;
use honk_config::endpoint::{EndpointConfig, EndpointType};
use honk_config::node::{decode_wireguard_key, parse_wireguard_local_ip};
use honk_outbound::proxy::PacketTransport;
use honk_outbound::proxy::hysteria2::codec::{
    h3_headers_frame, qpack_decode_field_section, qpack_encode_response_fields, read_varint_stream,
    write_varint,
};
use honk_outbound::quic::boring::BoringQuicServerConfig;
use honk_outbound::quic::congestion_factory;
use honk_tailscale::netstack::wire::{ipv4_header_checksum, l4_checksum};
use honk_tailscale::netstack::{
    InboundTcpConn, InboundUdpPacket, L3PacketSink, NetstackError, ShardedNetstack,
};
use honk_tailscale::wg::timers::{TunnResult, WgPeerTunn};
use parking_lot::Mutex;
use quinn::{Endpoint as QuicEndpoint, ServerConfig, TransportConfig};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::{debug, info};

use honk_inbound::{InboundMeta, InboundRouter, TargetAddr, relay_bidirectional};

const NETSTACK_SHARDS: usize = 4;
const L3_QUEUE_CAP: usize = 1024;
const WG_TIMER_TICK: Duration = Duration::from_millis(250);
const H3_FRAME_DATA: u64 = 0x00;
const H3_FRAME_HEADERS: u64 = 0x01;
const H3_STREAM_CONTROL: u64 = 0x00;
const H3_FRAME_SETTINGS: u64 = 0x04;
const H3_SETTINGS_ENABLE_CONNECT_PROTOCOL: u64 = 0x08;
const H3_SETTINGS_H3_DATAGRAM: u64 = 0x33;
const CAPSULE_DATAGRAM: u64 = 0x00;
const CAPSULE_ADDRESS_ASSIGN: u64 = 0x01;

/// Manages active bidirectional L3 endpoints and aborts them cleanly on drop.
pub struct EndpointServer {
    tasks: Vec<JoinHandle<()>>,
}

impl EndpointServer {
    pub async fn start(
        endpoints: &[EndpointConfig],
        router: Arc<dyn InboundRouter>,
    ) -> anyhow::Result<Self> {
        let mut tasks = Vec::new();
        for cfg in endpoints {
            cfg.validate().map_err(anyhow::Error::msg)?;
            let listen = cfg.listen_addr().map_err(anyhow::Error::msg)?;
            info!(
                endpoint = %cfg.name,
                kind = cfg.kind.as_str(),
                %listen,
                "Starting bidirectional L3 endpoint"
            );
            match cfg.kind {
                EndpointType::WireGuard => {
                    tasks.push(spawn_wireguard(cfg.clone(), listen, Arc::clone(&router)).await?);
                }
                EndpointType::Masque => {
                    tasks.push(spawn_masque(cfg.clone(), listen, Arc::clone(&router)).await?);
                }
            }
        }
        Ok(Self { tasks })
    }

    pub fn shutdown(mut self) {
        for task in self.tasks.drain(..) {
            task.abort();
        }
    }
}

impl Drop for EndpointServer {
    fn drop(&mut self) {
        for task in self.tasks.drain(..) {
            task.abort();
        }
    }
}

// ---------------------------------------------------------------------------
// Shared ShardedNetstack -> InboundRouter bridge
// ---------------------------------------------------------------------------

struct ChannelSink {
    tx: mpsc::Sender<Bytes>,
}

impl L3PacketSink for ChannelSink {
    fn send_packets(&self, pkts: &[Bytes]) -> Result<(), NetstackError> {
        for pkt in pkts {
            if self.tx.try_send(pkt.clone()).is_err() {
                debug!("endpoint L3 outbound queue full; dropping packet");
            }
        }
        Ok(())
    }
}

struct L3Bridge {
    netstack: Arc<ShardedNetstack>,
    out_rx: mpsc::Receiver<Bytes>,
    tasks: Vec<JoinHandle<()>>,
}

impl L3Bridge {
    fn spawn(
        mtu: u16,
        endpoint_name: String,
        protocol: &'static str,
        router: Arc<dyn InboundRouter>,
    ) -> Self {
        let (out_tx, out_rx) = mpsc::channel::<Bytes>(L3_QUEUE_CAP);
        let (tcp_tx, mut tcp_rx) = mpsc::channel::<InboundTcpConn>(256);
        let (udp_tx, mut udp_rx) = mpsc::channel::<InboundUdpPacket>(512);

        let sink = Arc::new(ChannelSink { tx: out_tx.clone() });
        let netstack =
            ShardedNetstack::new_with_inbound(mtu, NETSTACK_SHARDS, sink, tcp_tx, udp_tx);

        let tcp_router = Arc::clone(&router);
        let tcp_name = endpoint_name.clone();
        let tcp_task = tokio::spawn(async move {
            while let Some(conn) = tcp_rx.recv().await {
                let router = Arc::clone(&tcp_router);
                let name = tcp_name.clone();
                tokio::spawn(async move {
                    let meta = InboundMeta {
                        inbound_name: name.clone(),
                        inbound_type: protocol,
                        protocol,
                        auth_user: None,
                        src_addr: conn.src,
                    };
                    let target = TargetAddr::Ip(conn.dst);
                    match router.open_tcp(&meta, &target).await {
                        Ok(upstream) => relay_bidirectional(conn.stream, upstream, &name).await,
                        Err(err) => {
                            debug!(endpoint = %name, dst = %conn.dst, error = %err, "endpoint TCP dial failed");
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
        let udp_name = endpoint_name;
        let udp_out = out_tx;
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
                    map.get(&key).map(|entry| {
                        *entry.last_active.lock() = Instant::now();
                        Arc::clone(&entry.transport)
                    })
                };

                let transport = match transport {
                    Some(t) => t,
                    None => {
                        let meta = InboundMeta {
                            inbound_name: udp_name.clone(),
                            inbound_type: protocol,
                            protocol,
                            auth_user: None,
                            src_addr: pkt.src,
                        };
                        let target = TargetAddr::Ip(pkt.dst);
                        let Ok(t) = udp_router.open_udp(&meta, &target).await else {
                            continue;
                        };
                        let last_active = Arc::new(Mutex::new(Instant::now()));
                        let reply_t = Arc::clone(&t);
                        let reply_out = udp_out.clone();
                        let reply_active = Arc::clone(&last_active);
                        let client_src = pkt.src;
                        let reply_task = tokio::spawn(async move {
                            let mut buf = vec![0u8; 65535];
                            while let Ok((n, remote_src)) = reply_t.recv_packet(&mut buf).await {
                                *reply_active.lock() = Instant::now();
                                if let Some(l3) =
                                    encode_l3_udp_packet(remote_src, client_src, &buf[..n])
                                {
                                    let _ = reply_out.try_send(Bytes::from(l3));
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

        Self {
            netstack,
            out_rx,
            tasks: vec![tcp_task, udp_task],
        }
    }
}

impl Drop for L3Bridge {
    fn drop(&mut self) {
        for t in self.tasks.drain(..) {
            t.abort();
        }
    }
}

fn encode_l3_udp_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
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

// ---------------------------------------------------------------------------
// WireGuard bidirectional multi-peer endpoint
// ---------------------------------------------------------------------------

struct WgPeerState {
    tunn: WgPeerTunn,
    endpoint: Option<SocketAddr>,
    last_src_ip: Option<IpAddr>,
}

async fn spawn_wireguard(
    cfg: EndpointConfig,
    listen: SocketAddr,
    router: Arc<dyn InboundRouter>,
) -> anyhow::Result<JoinHandle<()>> {
    let priv_raw = decode_wireguard_key(cfg.private_key.as_deref().unwrap_or_default())
        .ok_or_else(|| anyhow::anyhow!("invalid wireguard private_key"))?;

    let mut peers = Vec::with_capacity(cfg.peers.len());
    for peer in &cfg.peers {
        let pub_raw = decode_wireguard_key(&peer.public_key)
            .ok_or_else(|| anyhow::anyhow!("invalid wireguard peer public_key"))?;
        let psk = peer.preshared_key.as_deref().and_then(decode_wireguard_key);
        let endpoint = peer
            .endpoint
            .as_deref()
            .and_then(|s| s.parse::<SocketAddr>().ok());
        peers.push(WgPeerState {
            tunn: WgPeerTunn::from_raw_keys(
                priv_raw,
                pub_raw,
                psk,
                peer.persistent_keepalive,
                false,
            ),
            endpoint,
            last_src_ip: None,
        });
    }

    let socket = Arc::new(UdpSocket::bind(listen).await?);
    let mtu = cfg.effective_mtu();
    let name = cfg.name.clone();

    Ok(tokio::spawn(async move {
        let mut bridge = L3Bridge::spawn(mtu, name.clone(), "wireguard-endpoint", router);
        let mut recv_buf = vec![0u8; 65535];
        let mut timer = tokio::time::interval(WG_TIMER_TICK);

        loop {
            tokio::select! {
                recv_res = socket.recv_from(&mut recv_buf) => {
                    let Ok((n, peer_addr)) = recv_res else { continue };
                    let pkt = &recv_buf[..n];
                    for peer in &mut peers {
                        match peer.tunn.handle_incoming_packet(pkt) {
                            TunnResult::WriteToNetwork(reply) => {
                                peer.endpoint = Some(peer_addr);
                                let _ = socket.send_to(&reply, peer_addr).await;
                                for queued in peer.tunn.drain_queued_packets() {
                                    let _ = socket.send_to(&queued, peer_addr).await;
                                }
                                break;
                            }
                            TunnResult::WriteToTunnel(l3) => {
                                peer.endpoint = Some(peer_addr);
                                if let Some(src_ip) = extract_src_ip(&l3) {
                                    peer.last_src_ip = Some(src_ip);
                                }
                                bridge.netstack.deliver_inbound(&l3);
                                break;
                            }
                            TunnResult::Done => {
                                peer.endpoint = Some(peer_addr);
                                break;
                            }
                            TunnResult::Err(_) => {}
                        }
                    }
                }
                maybe_out = bridge.out_rx.recv() => {
                    let Some(l3_out) = maybe_out else { break };
                    let dst_ip = extract_dst_ip(&l3_out);
                    let target_idx = peers
                        .iter()
                        .position(|p| p.last_src_ip.is_some() && p.last_src_ip == dst_ip)
                        .or_else(|| peers.iter().position(|p| p.endpoint.is_some()));
                    if let Some(idx) = target_idx
                        && let Some(ep) = peers[idx].endpoint
                        && let Some(enc) = peers[idx].tunn.handle_outgoing_packet(l3_out)
                    {
                        let _ = socket.send_to(&enc, ep).await;
                    }
                }
                _ = timer.tick() => {
                    for peer in &mut peers {
                        if let Ok(Some(pkt)) = peer.tunn.update_timers()
                            && let Some(ep) = peer.endpoint
                        {
                            let _ = socket.send_to(&pkt, ep).await;
                        }
                    }
                }
            }
        }
        bridge.netstack.shutdown().await;
    }))
}

fn extract_src_ip(pkt: &[u8]) -> Option<IpAddr> {
    match pkt.first()? >> 4 {
        4 if pkt.len() >= 20 => Some(IpAddr::V4(std::net::Ipv4Addr::new(
            pkt[12], pkt[13], pkt[14], pkt[15],
        ))),
        6 if pkt.len() >= 40 => {
            let bytes: [u8; 16] = pkt[8..24].try_into().ok()?;
            Some(IpAddr::V6(std::net::Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

fn extract_dst_ip(pkt: &[u8]) -> Option<IpAddr> {
    match pkt.first()? >> 4 {
        4 if pkt.len() >= 20 => Some(IpAddr::V4(std::net::Ipv4Addr::new(
            pkt[16], pkt[17], pkt[18], pkt[19],
        ))),
        6 if pkt.len() >= 40 => {
            let bytes: [u8; 16] = pkt[24..40].try_into().ok()?;
            Some(IpAddr::V6(std::net::Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// MASQUE (RFC 9484 CONNECT-IP) HTTP/3 server endpoint
// ---------------------------------------------------------------------------

async fn spawn_masque(
    cfg: EndpointConfig,
    listen: SocketAddr,
    router: Arc<dyn InboundRouter>,
) -> anyhow::Result<JoinHandle<()>> {
    let cert_path = cfg
        .tls_cert
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("masque endpoint requires tls_cert"))?;
    let key_path = cfg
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
    let cfg = Arc::new(cfg);

    Ok(tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let cfg = Arc::clone(&cfg);
            let router = Arc::clone(&router);
            tokio::spawn(async move {
                if let Ok(conn) = incoming.await {
                    handle_masque_conn(conn, cfg, router).await;
                }
            });
        }
    }))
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

                // Send ADDRESS_ASSIGN capsule if local_address is configured.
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
                write_varint(&mut dgram_prefix, 0); // context_id = 0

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
                                // Capsule fallback when packet exceeds QUIC datagram MTU.
                                let mut cap = Vec::with_capacity(16 + l3_out.len());
                                write_varint(&mut cap, CAPSULE_DATAGRAM);
                                write_varint(&mut cap, (1 + l3_out.len()) as u64);
                                cap.push(0x00); // context_id = 0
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
