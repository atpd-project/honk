use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::bbr::{BbrPhase, BbrState};
use super::udp::{IPV4_UDP_HDR_LEN, IPV6_UDP_HDR_LEN, UdpFrameCodec};
use super::wire::{
    DecodedPacket, TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN, TcpOptions, TcpPacketSpec,
    encode_tcp_packet, parse_ip_packet, seq_ge, seq_gt, seq_le, seq_lt,
};
use super::*;

#[derive(Default)]
struct BusConfig {
    drop_every_n: usize,
    reorder_pair: bool,
    force_zero_window_remaining: usize,
    reopen_after_probes: usize,
    one_way_delay: Duration,
    peer_fin_first: bool,
    echo_mode: bool,
}

struct SimRemoteTcpPeer {
    peer_ip: IpAddr,
    peer_port: u16,
    client_ip: IpAddr,
    client_port: u16,
    established: bool,
    snd_nxt: u32,
    rcv_nxt: u32,
    ooo: BTreeMap<u32, Vec<u8>>,
    received: Vec<u8>,
    remote_fin_seen: bool,
    local_fin_sent: bool,
}

struct SimBus {
    cfg: Mutex<BusConfig>,
    tx_count: AtomicUsize,
    probe_seen: AtomicUsize,
    reorder_hold: Mutex<Option<Vec<u8>>>,
    netstack: Mutex<Option<Arc<ShardedNetstack>>>,
    peer: Mutex<Option<SimRemoteTcpPeer>>,
}

impl SimBus {
    fn new(cfg: BusConfig) -> Arc<Self> {
        Arc::new(Self {
            cfg: Mutex::new(cfg),
            tx_count: AtomicUsize::new(0),
            probe_seen: AtomicUsize::new(0),
            reorder_hold: Mutex::new(None),
            netstack: Mutex::new(None),
            peer: Mutex::new(None),
        })
    }

    fn deliver_to_peer(&self, pkt: &[u8]) {
        let Some(ns) = self.netstack.lock().clone() else {
            return;
        };
        let mut cfg = self.cfg.lock();
        let idx = self.tx_count.fetch_add(1, Ordering::Relaxed);
        let delay = cfg.one_way_delay;

        // Parse packet to allow impairment at data segment level cleanly
        let Some(DecodedPacket::Tcp { src, dst, tcp }) = parse_ip_packet(pkt) else {
            return;
        };
        let is_data = !tcp.payload.is_empty();

        // Zero-window probe counter
        if cfg.force_zero_window_remaining > 0 && is_data && (tcp.flags & TCP_SYN) == 0 {
            cfg.force_zero_window_remaining -= 1;
            let p_state = self.peer.lock();
            if let Some(p) = p_state.as_ref()
                && let Some(ack_pkt) = encode_tcp_packet(&TcpPacketSpec {
                    src_ip: dst,
                    dst_ip: src,
                    src_port: tcp.dst_port,
                    dst_port: tcp.src_port,
                    seq: p.snd_nxt,
                    ack: p.rcv_nxt,
                    flags: TCP_ACK,
                    window: 0,
                    options: &TcpOptions::default(),
                    payload: &[],
                })
            {
                drop(p_state);
                drop(cfg);
                tokio::spawn(async move {
                    if !delay.is_zero() {
                        tokio::time::sleep(delay * 2).await;
                    }
                    ns.deliver_inbound(&ack_pkt);
                });
                return;
            }
        } else if cfg.reopen_after_probes > 0
            && !is_data
            && (tcp.flags & TCP_SYN) == 0
            && (tcp.flags & TCP_FIN) == 0
        {
            let cnt = self.probe_seen.fetch_add(1, Ordering::Relaxed) + 1;
            if cnt >= cfg.reopen_after_probes {
                cfg.reopen_after_probes = 0;
                let p_state = self.peer.lock();
                if let Some(p) = p_state.as_ref()
                    && let Some(ack_pkt) = encode_tcp_packet(&TcpPacketSpec {
                        src_ip: dst,
                        dst_ip: src,
                        src_port: tcp.dst_port,
                        dst_port: tcp.src_port,
                        seq: p.snd_nxt,
                        ack: p.rcv_nxt,
                        flags: TCP_ACK,
                        window: 65535,
                        options: &TcpOptions::default(),
                        payload: &[],
                    })
                {
                    drop(p_state);
                    drop(cfg);
                    tokio::spawn(async move {
                        if !delay.is_zero() {
                            tokio::time::sleep(delay * 2).await;
                        }
                        ns.deliver_inbound(&ack_pkt);
                    });
                    return;
                }
            }
        }

        if cfg.drop_every_n > 0 && is_data && (idx % cfg.drop_every_n == 1) {
            // Drop this packet deterministically
            return;
        }

        if cfg.reorder_pair && is_data {
            let mut hold = self.reorder_hold.lock();
            if hold.is_none() {
                *hold = Some(pkt.to_vec());
                return;
            } else if let Some(prev) = hold.take() {
                let pkt_vec = pkt.to_vec();
                drop(hold);
                let peer_first = cfg.peer_fin_first;
                let echo_mode = cfg.echo_mode;
                drop(cfg);
                // Process second packet first, then delayed earlier packet!
                let mut responses = self.process_peer_segment(&pkt_vec, peer_first, echo_mode);
                responses.extend(self.process_peer_segment(&prev, peer_first, echo_mode));
                tokio::spawn(async move {
                    if !delay.is_zero() {
                        tokio::time::sleep(delay * 2).await;
                    }
                    for resp in responses {
                        ns.deliver_inbound(&resp);
                    }
                });
                return;
            }
        }

        let peer_first = cfg.peer_fin_first;
        let echo_mode = cfg.echo_mode;
        drop(cfg);
        let responses = self.process_peer_segment(pkt, peer_first, echo_mode);
        tokio::spawn(async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay * 2).await;
            }
            for resp in responses {
                ns.deliver_inbound(&resp);
            }
        });
    }

    fn process_peer_segment(
        &self,
        pkt: &[u8],
        peer_fin_first: bool,
        echo_mode: bool,
    ) -> Vec<Vec<u8>> {
        let Some(DecodedPacket::Tcp { src, dst, tcp }) = parse_ip_packet(pkt) else {
            return Vec::new();
        };
        let mut peer_guard = self.peer.lock();
        let mut out = Vec::new();
        if (tcp.flags & TCP_SYN) != 0 {
            let iss: u32 = 0x1020_3040;
            let p = SimRemoteTcpPeer {
                peer_ip: dst,
                peer_port: tcp.dst_port,
                client_ip: src,
                client_port: tcp.src_port,
                established: true,
                snd_nxt: iss.wrapping_add(1),
                rcv_nxt: tcp.seq.wrapping_add(1),
                ooo: BTreeMap::new(),
                received: Vec::new(),
                remote_fin_seen: false,
                local_fin_sent: false,
            };
            if let Some(syn_ack) = encode_tcp_packet(&TcpPacketSpec {
                src_ip: dst,
                dst_ip: src,
                src_port: tcp.dst_port,
                dst_port: tcp.src_port,
                seq: iss,
                ack: p.rcv_nxt,
                flags: TCP_SYN | TCP_ACK,
                window: 65535,
                options: &TcpOptions {
                    mss: Some(1240),
                    window_scale: Some(0),
                    sack_permitted: true,
                    ..Default::default()
                },
                payload: &[],
            }) {
                out.push(syn_ack);
            }
            *peer_guard = Some(p);
            return out;
        }

        let Some(p) = peer_guard.as_mut() else {
            return out;
        };
        if !p.established {
            return out;
        }
        if peer_fin_first && !p.local_fin_sent {
            p.local_fin_sent = true;
            let data = b"peer-first-payload";
            let seq = p.snd_nxt;
            p.snd_nxt = p.snd_nxt.wrapping_add(data.len() as u32 + 1);
            if let Some(fin_pkt) = encode_tcp_packet(&TcpPacketSpec {
                src_ip: p.peer_ip,
                dst_ip: p.client_ip,
                src_port: p.peer_port,
                dst_port: p.client_port,
                seq,
                ack: p.rcv_nxt,
                flags: TCP_FIN | TCP_PSH | TCP_ACK,
                window: 65535,
                options: &TcpOptions::default(),
                payload: data,
            }) {
                out.push(fin_pkt);
            }
        }

        let mut ack_needed = false;
        if !tcp.payload.is_empty() {
            ack_needed = true;
            if tcp.seq == p.rcv_nxt {
                p.received.extend_from_slice(tcp.payload);
                p.rcv_nxt = p.rcv_nxt.wrapping_add(tcp.payload.len() as u32);
                loop {
                    let next_k = p.ooo.keys().copied().find(|&k| seq_le(k, p.rcv_nxt));
                    let Some(k) = next_k else { break };
                    let seg = p.ooo.remove(&k).unwrap();
                    let skip = p.rcv_nxt.wrapping_sub(k) as usize;
                    if skip < seg.len() {
                        p.received.extend_from_slice(&seg[skip..]);
                        p.rcv_nxt = p.rcv_nxt.wrapping_add((seg.len() - skip) as u32);
                    }
                }
            } else if seq_gt(tcp.seq, p.rcv_nxt) {
                p.ooo.insert(tcp.seq, tcp.payload.to_vec());
            }
        }
        if (tcp.flags & TCP_FIN) != 0 {
            let fin_pos = tcp.seq.wrapping_add(tcp.payload.len() as u32);
            if seq_ge(p.rcv_nxt, fin_pos) {
                if !p.remote_fin_seen {
                    p.rcv_nxt = fin_pos.wrapping_add(1);
                    p.remote_fin_seen = true;
                }
                ack_needed = true;
            }
        }

        if echo_mode
            && !tcp.payload.is_empty()
            && tcp.seq == p.rcv_nxt.wrapping_sub(tcp.payload.len() as u32)
        {
            let seq = p.snd_nxt;
            p.snd_nxt = p.snd_nxt.wrapping_add(tcp.payload.len() as u32);
            if let Some(echo_pkt) = encode_tcp_packet(&TcpPacketSpec {
                src_ip: p.peer_ip,
                dst_ip: p.client_ip,
                src_port: p.peer_port,
                dst_port: p.client_port,
                seq,
                ack: p.rcv_nxt,
                flags: TCP_ACK | TCP_PSH,
                window: 65535,
                options: &TcpOptions::default(),
                payload: tcp.payload,
            }) {
                out.push(echo_pkt);
            }
        }

        if ack_needed {
            let mut sacks: Vec<(u32, u32)> = p
                .ooo
                .iter()
                .filter(|&(&s, _)| seq_gt(s, p.rcv_nxt))
                .map(|(&s, b)| (s, s.wrapping_add(b.len() as u32)))
                .collect();
            sacks.truncate(3);
            if let Some(ack_pkt) = encode_tcp_packet(&TcpPacketSpec {
                src_ip: p.peer_ip,
                dst_ip: p.client_ip,
                src_port: p.peer_port,
                dst_port: p.client_port,
                seq: p.snd_nxt,
                ack: p.rcv_nxt,
                flags: TCP_ACK,
                window: 65535,
                options: &TcpOptions {
                    sack_blocks: sacks,
                    ..Default::default()
                },
                payload: &[],
            }) {
                out.push(ack_pkt);
            }
        }

        if p.remote_fin_seen && !p.local_fin_sent {
            p.local_fin_sent = true;
            let seq = p.snd_nxt;
            p.snd_nxt = p.snd_nxt.wrapping_add(1);
            if let Some(fin_pkt) = encode_tcp_packet(&TcpPacketSpec {
                src_ip: p.peer_ip,
                dst_ip: p.client_ip,
                src_port: p.peer_port,
                dst_port: p.client_port,
                seq,
                ack: p.rcv_nxt,
                flags: TCP_FIN | TCP_ACK,
                window: 65535,
                options: &TcpOptions::default(),
                payload: &[],
            }) {
                out.push(fin_pkt);
            }
        }

        out
    }
}

struct BusSink(Arc<SimBus>);
impl L3PacketSink for BusSink {
    fn send_packets(&self, pkts: &[Bytes]) -> Result<(), NetstackError> {
        for pkt in pkts {
            self.0.deliver_to_peer(pkt);
        }
        Ok(())
    }
}

#[tokio::test]
async fn tcp_lifecycle_ipv4_ipv6_and_half_close() {
    for (src_ip, dst) in [
        (
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)), 8080),
        ),
        (
            IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1)),
            SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 2)),
                8080,
            ),
        ),
    ] {
        // 1. Echo + drain before FIN
        let bus = SimBus::new(BusConfig {
            echo_mode: true,
            ..Default::default()
        });
        let ns = ShardedNetstack::new(1280, 4, Arc::new(BusSink(bus.clone())));
        *bus.netstack.lock() = Some(ns.clone());

        let mut stream = ns
            .dial_tcp(src_ip, dst, Duration::from_secs(2))
            .await
            .unwrap();
        let payload = vec![0xab; 16 * 1024];
        stream.write_all(&payload).await.unwrap();
        stream.shutdown().await.unwrap();

        let mut echoed = Vec::new();
        stream.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, payload);
        assert_eq!(bus.peer.lock().as_ref().unwrap().received, payload);

        // Wait for TimeWait timer to finish cleanly -> 0 leaked timers
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(ns.active_timer_count(), 0);
        ns.shutdown().await;

        // 2. Peer-first half-close: remote sends FIN first, local still reads all then writes & shuts down
        let bus2 = SimBus::new(BusConfig {
            peer_fin_first: true,
            ..Default::default()
        });
        let ns2 = ShardedNetstack::new(1280, 4, Arc::new(BusSink(bus2.clone())));
        *bus2.netstack.lock() = Some(ns2.clone());
        let mut s2 = ns2
            .dial_tcp(src_ip, dst, Duration::from_secs(2))
            .await
            .unwrap();
        s2.write_all(b"after-peer-fin").await.unwrap();
        let mut peer_msg = Vec::new();
        s2.read_to_end(&mut peer_msg).await.unwrap();
        assert_eq!(peer_msg, b"peer-first-payload");
        s2.write_all(b"-tail").await.unwrap();
        s2.shutdown().await.unwrap();
        assert_eq!(
            bus2.peer.lock().as_ref().unwrap().received,
            b"after-peer-fin-tail"
        );
        ns2.shutdown().await;
    }
}

#[tokio::test]
async fn tcp_recovers_from_loss_reordering_and_zero_window() {
    let bus = SimBus::new(BusConfig {
        drop_every_n: 20, // ~5% packet loss on data segments
        reorder_pair: true,
        force_zero_window_remaining: 2,
        reopen_after_probes: 1,
        ..Default::default()
    });
    let ns = ShardedNetstack::new(1280, 4, Arc::new(BusSink(bus.clone())));
    *bus.netstack.lock() = Some(ns.clone());

    let src = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1));
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)), 9000);
    let mut stream = ns.dial_tcp(src, dst, Duration::from_secs(3)).await.unwrap();

    let data: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 251) as u8).collect();
    stream.write_all(&data).await.unwrap();
    stream.shutdown().await.unwrap();

    assert_eq!(bus.peer.lock().as_ref().unwrap().received, data);
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(ns.active_timer_count(), 0);
    ns.shutdown().await;
}

#[tokio::test]
async fn tcp_bbr_enters_probe_bw_and_paces_high_bdp_link() {
    // 1. Direct BBR state machine verification over 80ms RTT, bandwidth-capped rounds + 1% loss
    let mss = 1220;
    let mut bbr = BbrState::new(mss, 0);
    assert_eq!(bbr.phase, BbrPhase::Startup);

    let mut now = 0u64;
    let mut saw_drain = false;
    let mut saw_probe_bw = false;
    // Simulate stabilized bottleneck ~100 KB per 80ms round (~1.25 MB/s) across 10 rounds
    for round in 0..12 {
        now += 80;
        let delivered = if round < 4 {
            40_000 + round * 15_000
        } else {
            100_000
        };
        bbr.on_ack(delivered, Some(80), 200_000, now);
        if bbr.phase == BbrPhase::Drain {
            saw_drain = true;
            // Once inflight drains below BDP
            bbr.on_ack(10_000, Some(80), 40_000, now + 10);
        }
        if bbr.phase == BbrPhase::ProbeBw {
            saw_probe_bw = true;
            break;
        }
    }
    assert!(
        saw_drain && saw_probe_bw,
        "expected Startup -> Drain -> ProbeBw"
    );
    assert!(bbr.pacing_rate_bps() <= bbr.btl_bw_bps * 1.26);

    // 2. Live ShardedNetstack transfer over an 80ms RTT virtual-time link with periodic loss
    let bus = SimBus::new(BusConfig {
        one_way_delay: Duration::from_millis(40), // 80ms RTT
        drop_every_n: 100,                        // 1% packet drop
        ..Default::default()
    });
    let ns = ShardedNetstack::new(1280, 4, Arc::new(BusSink(bus.clone())));
    *bus.netstack.lock() = Some(ns.clone());

    let src = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1));
    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)), 443);
    let mut stream = ns.dial_tcp(src, dst, Duration::from_secs(5)).await.unwrap();

    let big_payload: Vec<u8> = (0..(512 * 1024)).map(|i| (i % 199) as u8).collect();
    stream.write_all(&big_payload).await.unwrap();
    stream.shutdown().await.unwrap();
    assert_eq!(bus.peer.lock().as_ref().unwrap().received, big_payload);
    ns.shutdown().await;
}

#[tokio::test]
async fn udp_direct_codec_roundtrip_and_mtu_rejection() {
    struct LoopbackSink {
        ns: Mutex<Option<Arc<ShardedNetstack>>>,
    }
    impl L3PacketSink for LoopbackSink {
        fn send_packets(&self, pkts: &[Bytes]) -> Result<(), NetstackError> {
            let guard = self.ns.lock();
            if let Some(ns) = guard.as_ref() {
                for pkt in pkts {
                    // Swap src/dst IP and port cleanly on wire to reflect back into local socket
                    if let Some(DecodedPacket::Udp { src, dst, udp }) = parse_ip_packet(pkt) {
                        let reflected = UdpFrameCodec::encode(
                            dst,
                            udp.dst_port,
                            SocketAddr::new(src, udp.src_port),
                            1280,
                            udp.payload,
                        )?;
                        ns.deliver_inbound(&reflected);
                    }
                }
            }
            Ok(())
        }
    }

    let sink = Arc::new(LoopbackSink {
        ns: Mutex::new(None),
    });
    let ns = ShardedNetstack::new(1280, 4, sink.clone());
    *sink.ns.lock() = Some(ns.clone());

    for (src_ip, dst, hdr_len) in [
        (
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)), 5353),
            IPV4_UDP_HDR_LEN,
        ),
        (
            IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1)),
            SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 2)),
                5353,
            ),
            IPV6_UDP_HDR_LEN,
        ),
    ] {
        let sock = ns.open_udp(src_ip, dst).unwrap();
        assert_eq!(sock.remote_addr(), dst);

        // Max MTU payload succeeds
        let max_payload = vec![0x5au8; 1280 - hdr_len];
        sock.send(&max_payload).await.unwrap();
        let echoed = sock.recv().await.unwrap();
        assert_eq!(&echoed[..], &max_payload[..]);

        // Exceeding MTU rejects with InvalidSize
        let oversize = vec![0x5au8; 1280 - hdr_len + 1];
        let err = sock.send(&oversize).await.unwrap_err();
        assert!(matches!(err, NetstackError::InvalidSize { .. }));
    }

    // Silence unused helper warnings cleanly
    let _ = (seq_lt(1, 2), AtomicBool::new(false), VecDeque::<u8>::new());
    ns.shutdown().await;
}

#[tokio::test]
async fn passive_tcp_accept_and_inbound_udp_reply_roundtrip() {
    struct PipeSink {
        peer_ns: Mutex<Option<Arc<ShardedNetstack>>>,
    }

    impl L3PacketSink for PipeSink {
        fn send_packets(&self, pkts: &[Bytes]) -> Result<(), NetstackError> {
            let guard = self.peer_ns.lock();
            if let Some(peer) = guard.as_ref() {
                for p in pkts {
                    peer.deliver_inbound(p);
                }
            }
            Ok(())
        }
    }

    let sink_client = Arc::new(PipeSink {
        peer_ns: Mutex::new(None),
    });
    let sink_server = Arc::new(PipeSink {
        peer_ns: Mutex::new(None),
    });
    let (tcp_tx, mut tcp_rx) = tokio::sync::mpsc::channel(16);
    let (udp_tx, mut udp_rx) = tokio::sync::mpsc::channel(16);

    let ns_client = ShardedNetstack::new(1280, 4, sink_client.clone());
    let ns_server = ShardedNetstack::new_with_inbound(1280, 4, sink_server.clone(), tcp_tx, udp_tx);
    *sink_client.peer_ns.lock() = Some(ns_server.clone());
    *sink_server.peer_ns.lock() = Some(ns_client.clone());

    let client_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10));
    let exit_dst: SocketAddr = "93.184.216.34:8080".parse().unwrap();

    let server_task = tokio::spawn(async move {
        let mut conn = tcp_rx.recv().await.unwrap();
        assert_eq!(conn.dst, exit_dst);
        assert_eq!(conn.src.ip(), client_ip);
        let mut buf = [0u8; 11];
        tokio::io::AsyncReadExt::read_exact(&mut conn.stream, &mut buf)
            .await
            .unwrap();
        assert_eq!(&buf, b"hello-exit!");
        tokio::io::AsyncWriteExt::write_all(&mut conn.stream, b"reply-exit!")
            .await
            .unwrap();
        tokio::io::AsyncWriteExt::shutdown(&mut conn.stream)
            .await
            .unwrap();
    });

    let mut client_stream = ns_client
        .dial_tcp(client_ip, exit_dst, Duration::from_secs(2))
        .await
        .unwrap();
    tokio::io::AsyncWriteExt::write_all(&mut client_stream, b"hello-exit!")
        .await
        .unwrap();
    let mut reply = [0u8; 11];
    tokio::io::AsyncReadExt::read_exact(&mut client_stream, &mut reply)
        .await
        .unwrap();
    assert_eq!(&reply, b"reply-exit!");
    server_task.await.unwrap();

    let udp_sock = ns_client.open_udp(client_ip, exit_dst).unwrap();
    udp_sock.send(b"udp-ping").await.unwrap();
    let inbound = udp_rx.recv().await.unwrap();
    assert_eq!(inbound.dst, exit_dst);
    assert_eq!(&inbound.payload[..], b"udp-ping");
    ns_server
        .send_udp_packet(inbound.dst, inbound.src, b"udp-pong")
        .unwrap();
    let pong = udp_sock.recv().await.unwrap();
    assert_eq!(&pong[..], b"udp-pong");

    ns_client.shutdown().await;
    ns_server.shutdown().await;
}

#[derive(Default)]
struct CaptureSink {
    pkts: Mutex<Vec<Bytes>>,
}

impl L3PacketSink for CaptureSink {
    fn send_packets(&self, pkts: &[Bytes]) -> Result<(), NetstackError> {
        self.pkts.lock().extend_from_slice(pkts);
        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
struct SegInfo {
    seq: u32,
    ack: u32,
    flags: u8,
    window_scale: Option<u8>,
}

impl CaptureSink {
    fn segments(&self) -> Vec<SegInfo> {
        self.pkts
            .lock()
            .iter()
            .filter_map(|p| match parse_ip_packet(p) {
                Some(DecodedPacket::Tcp { tcp, .. }) => Some(SegInfo {
                    seq: tcp.seq,
                    ack: tcp.ack,
                    flags: tcp.flags,
                    window_scale: tcp.options.window_scale,
                }),
                _ => None,
            })
            .collect()
    }
}

const H_CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1));
const H_PEER: IpAddr = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2));
const H_PEER_ISS: u32 = 7_000;

fn peer_segment(local_port: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    encode_tcp_packet(&TcpPacketSpec {
        src_ip: H_PEER,
        dst_ip: H_CLIENT,
        src_port: 80,
        dst_port: local_port,
        seq,
        ack,
        flags,
        window: 65535,
        options: &TcpOptions::default(),
        payload,
    })
    .unwrap()
}

async fn wait_for(sink: &CaptureSink, pred: impl Fn(&SegInfo) -> bool) -> SegInfo {
    for _ in 0..2000 {
        if let Some(s) = sink.segments().into_iter().rev().find(|s| pred(s)) {
            return s;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("expected segment never emitted");
}

/// Dial through a capture sink and complete the handshake by hand; returns (stream, client ISS).
async fn hand_established(
    ns: &Arc<ShardedNetstack>,
    sink: &CaptureSink,
) -> (NetstackTcpStream, u32) {
    let ns2 = ns.clone();
    let dial = tokio::spawn(async move {
        ns2.dial_tcp(
            H_CLIENT,
            SocketAddr::new(H_PEER, 80),
            Duration::from_secs(5),
        )
        .await
    });
    let syn = wait_for(sink, |s| s.flags == TCP_SYN).await;
    let port = {
        let pkts = sink.pkts.lock();
        match parse_ip_packet(&pkts[0]) {
            Some(DecodedPacket::Tcp { tcp, .. }) => tcp.src_port,
            _ => unreachable!(),
        }
    };
    ns.deliver_inbound(&peer_segment(
        port,
        H_PEER_ISS,
        syn.seq.wrapping_add(1),
        TCP_SYN | TCP_ACK,
        &[],
    ));
    match dial.await.unwrap() {
        Ok(stream) => (stream, syn.seq),
        Err(e) => panic!("dial failed: {e}"),
    }
}

#[tokio::test(start_paused = true)]
async fn syn_is_unscaled_and_retries_are_bounded() {
    let sink = Arc::new(CaptureSink::default());
    let ns = ShardedNetstack::new(1280, 1, sink.clone());
    let err = ns
        .dial_tcp(
            H_CLIENT,
            SocketAddr::new(H_PEER, 80),
            Duration::from_secs(120),
        )
        .await
        .err()
        .expect("dial must fail");
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    let segs = sink.segments();
    let syns = segs.iter().filter(|s| s.flags == TCP_SYN).count();
    assert_eq!(syns, 7, "one SYN plus six bounded retries");
    assert!(
        segs.iter()
            .all(|s| s.flags != TCP_SYN || s.window_scale == Some(0))
    );
    assert_eq!(ns.active_timer_count(), 0);
    ns.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn lost_fin_is_retransmitted_until_acked() {
    let sink = Arc::new(CaptureSink::default());
    let ns = ShardedNetstack::new(1280, 1, sink.clone());
    let (mut stream, iss) = hand_established(&ns, &sink).await;
    let port = stream.local_port();
    let shutdown = tokio::spawn(async move {
        stream.shutdown().await.unwrap();
        stream
    });
    let fin_seq = iss.wrapping_add(1);
    wait_for(&sink, |s| s.flags & TCP_FIN != 0).await;
    sink.pkts.lock().clear();
    // First FIN is "lost"; the RTO path must send it again.
    let again = wait_for(&sink, |s| s.flags & TCP_FIN != 0).await;
    assert_eq!(again.seq, fin_seq);
    ns.deliver_inbound(&peer_segment(
        port,
        H_PEER_ISS.wrapping_add(1),
        fin_seq.wrapping_add(1),
        TCP_ACK,
        &[],
    ));
    let _stream = shutdown.await.unwrap();
    ns.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn rst_requires_exact_sequence() {
    let sink = Arc::new(CaptureSink::default());
    let ns = ShardedNetstack::new(1280, 1, sink.clone());
    let (mut stream, iss) = hand_established(&ns, &sink).await;
    let port = stream.local_port();
    let rcv_nxt = H_PEER_ISS.wrapping_add(1);
    sink.pkts.lock().clear();
    ns.deliver_inbound(&peer_segment(
        port,
        rcv_nxt.wrapping_add(1000),
        0,
        TCP_RST,
        &[],
    ));
    let challenge = wait_for(&sink, |s| s.flags == TCP_ACK).await;
    assert_eq!(challenge.ack, rcv_nxt);
    stream.write_all(b"still-alive").await.unwrap();
    wait_for(&sink, |s| {
        s.seq == iss.wrapping_add(1) && s.flags & TCP_PSH != 0
    })
    .await;

    ns.deliver_inbound(&peer_segment(port, rcv_nxt, 0, TCP_RST, &[]));
    let mut buf = [0u8; 4];
    let err = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
    ns.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn unknown_tuple_gets_reset_and_shutdown_after_reset_completes() {
    let sink = Arc::new(CaptureSink::default());
    let ns = ShardedNetstack::new(1280, 1, sink.clone());
    let (mut stream, _) = hand_established(&ns, &sink).await;
    let port = stream.local_port();
    ns.deliver_inbound(&peer_segment(
        port,
        H_PEER_ISS.wrapping_add(1),
        0,
        TCP_RST,
        &[],
    ));
    let err = tokio::time::timeout(Duration::from_secs(1), stream.shutdown())
        .await
        .expect("poll_shutdown must not hang after RST")
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);

    sink.pkts.lock().clear();
    ns.deliver_inbound(&peer_segment(port, 1, 4242, TCP_ACK, b"x"));
    let rst = wait_for(&sink, |s| s.flags & TCP_RST != 0).await;
    assert_eq!(rst.seq, 4242);
    ns.shutdown().await;
}

#[tokio::test]
async fn udp_socket_only_accepts_its_connected_peer() {
    let sink = Arc::new(CaptureSink::default());
    let (tcp_tx, _tcp_rx) = tokio::sync::mpsc::channel(4);
    let (udp_tx, mut udp_rx) = tokio::sync::mpsc::channel(4);
    let ns = ShardedNetstack::new_with_inbound(1280, 1, sink.clone(), tcp_tx, udp_tx);
    let peer = SocketAddr::new(H_PEER, 53);
    let sock = ns.open_udp(H_CLIENT, peer).unwrap();
    let local = SocketAddr::new(H_CLIENT, sock.local_port());
    let intruder = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 9)), 53);

    let forged =
        UdpFrameCodec::encode(intruder.ip(), intruder.port(), local, 1280, b"forged").unwrap();
    ns.deliver_inbound(&forged);
    let genuine = UdpFrameCodec::encode(peer.ip(), peer.port(), local, 1280, b"genuine").unwrap();
    ns.deliver_inbound(&genuine);

    assert_eq!(&sock.recv().await.unwrap()[..], b"genuine");
    let fallback = udp_rx.recv().await.unwrap();
    assert_eq!(fallback.src, intruder);
}

#[test]
fn ipv4_fragments_are_not_parsed() {
    let dst = SocketAddr::new(H_CLIENT, 9);
    let mut pkt = UdpFrameCodec::encode(H_PEER, 9, dst, 1280, b"frag")
        .unwrap()
        .to_vec();
    assert!(parse_ip_packet(&pkt).is_some());
    pkt[6] = 0x20; // MF, clearing DF
    pkt[10] = 0;
    pkt[11] = 0;
    let ck = super::wire::ipv4_header_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ck.to_be_bytes());
    assert!(parse_ip_packet(&pkt).is_none());
}

#[test]
fn out_of_order_reassembly_is_bounded() {
    let mut ring = super::ring::RecvRing::new(0, 65_535);
    for i in 0..1000u32 {
        ring.insert_segment(10 + i * 2, b"x", false);
    }
    assert_eq!(ring.advertised_window(), 65_535 - 64);
    let mut ring = super::ring::RecvRing::new(0, 100);
    let out = ring.insert_segment(1 + 500, b"", true);
    assert!(!out.fin_reached);
    ring.insert_segment(1, b"abc", false);
    assert!(!ring.is_eof(), "FIN beyond the window must be ignored");
}

#[tokio::test(start_paused = true)]
async fn syn_ack_window_is_not_scaled() {
    let sink = Arc::new(CaptureSink::default());
    let ns = ShardedNetstack::new(1280, 1, sink.clone());
    let ns2 = ns.clone();
    let dial = tokio::spawn(async move {
        ns2.dial_tcp(
            H_CLIENT,
            SocketAddr::new(H_PEER, 80),
            Duration::from_secs(5),
        )
        .await
    });
    let syn = wait_for(&sink, |s| s.flags == TCP_SYN).await;
    let port = match parse_ip_packet(&sink.pkts.lock()[0]) {
        Some(DecodedPacket::Tcp { tcp, .. }) => tcp.src_port,
        _ => unreachable!(),
    };
    let syn_ack = encode_tcp_packet(&TcpPacketSpec {
        src_ip: H_PEER,
        dst_ip: H_CLIENT,
        src_port: 80,
        dst_port: port,
        seq: H_PEER_ISS,
        ack: syn.seq.wrapping_add(1),
        flags: TCP_SYN | TCP_ACK,
        window: 1000,
        options: &TcpOptions {
            mss: Some(1200),
            window_scale: Some(7),
            ..Default::default()
        },
        payload: &[],
    })
    .unwrap();
    ns.deliver_inbound(&syn_ack);
    let mut stream = dial.await.unwrap().unwrap();
    sink.pkts.lock().clear();
    let _writer = tokio::spawn(async move {
        let _ = stream.write_all(&[0u8; 16 * 1024]).await;
        stream
    });
    // Short of any RTO, so only the first flight is counted.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let sent: usize = sink
        .pkts
        .lock()
        .iter()
        .filter_map(|p| match parse_ip_packet(p) {
            Some(DecodedPacket::Tcp { tcp, .. }) => Some(tcp.payload.len()),
            _ => None,
        })
        .sum();
    assert!(sent <= 1000, "sent {sent} bytes into a 1000-byte window");
    ns.shutdown().await;
}

#[test]
fn pacer_is_not_limited_to_one_segment_per_millisecond() {
    let mss = 1240;
    let mut bbr = BbrState::new(mss, 0);
    let mut sent = 0usize;
    for now_ms in 0..100 {
        while bbr.check_and_consume_pacing(mss, now_ms).is_none() {
            sent += 1;
        }
    }
    let expected = bbr.pacing_rate_bps() * 0.1 / mss as f64;
    assert!(
        sent as f64 >= expected * 0.9,
        "sent {sent}, rate allows {expected:.0}"
    );
}

#[test]
fn duplicate_segments_are_acked_again() {
    let mut ring = super::ring::RecvRing::new(0, 1000);
    assert!(ring.insert_segment(1, b"abc", false).ack_needed);
    assert!(ring.insert_segment(1, b"abc", false).ack_needed);
}

#[test]
fn rto_retransmits_a_fully_sacked_flight() {
    let mut ring = super::ring::SendRing::new(0, 4096);
    ring.push_data(b"abcdef");
    let (seq, data) = ring.take_new_segment(6, 0).unwrap();
    let end = seq.wrapping_add(data.len() as u32);
    ring.on_ack(seq, &[(seq, end)], 1, 0);
    assert!(ring.next_retransmit(1000, 100).is_none());
    ring.on_rto();
    assert_eq!(ring.next_retransmit(1000, 100).map(|(s, _)| s), Some(seq));
}

#[tokio::test]
async fn dial_after_shutdown_fails_immediately() {
    let ns = ShardedNetstack::new(1280, 1, Arc::new(CaptureSink::default()));
    ns.shutdown().await;
    let err = tokio::time::timeout(
        Duration::from_secs(1),
        ns.dial_tcp(
            H_CLIENT,
            SocketAddr::new(H_PEER, 80),
            Duration::from_secs(30),
        ),
    )
    .await
    .expect("dial must not wait for its connect timeout")
    .err()
    .expect("dial after shutdown must fail");
    assert_eq!(err.kind(), io::ErrorKind::NotConnected);
}
