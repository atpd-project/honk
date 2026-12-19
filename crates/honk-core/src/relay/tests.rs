use super::copy::{
    Park, RELAY_BUF_IDLE_SHRINK, RELAY_BUF_MIN, RELAY_BUF_SIZE, copy_phase, copy_way,
};
use super::drain::CopyProgress;
use super::*;
use futures::FutureExt;
use std::pin::Pin;
use std::sync::atomic::AtomicBool;
use std::sync::{
    Arc,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

#[tokio::test]
async fn saturated_relay_keeps_large_frames_and_partial_write_integrity() {
    struct FramedWriter {
        bytes: Vec<u8>,
        sizes: Vec<usize>,
        limit: usize,
        pending: bool,
    }

    impl AsyncWrite for FramedWriter {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.pending = !self.pending;
            if self.pending {
                cx.waker().wake_by_ref();
                return std::task::Poll::Pending;
            }
            let n = buf.len().min(self.limit);
            self.bytes.extend_from_slice(&buf[..n]);
            self.sizes.push(n);
            std::task::Poll::Ready(Ok(n))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    let payload: Vec<u8> = (0..3 * RELAY_BUF_SIZE).map(|n| n as u8).collect();
    for limit in [RELAY_BUF_SIZE, 4093] {
        let mut source = payload.as_slice();
        let mut writer = FramedWriter {
            bytes: Vec::new(),
            sizes: Vec::new(),
            limit,
            pending: false,
        };
        let progress = CopyProgress::default();
        copy_way(
            &mut source,
            &mut writer,
            &progress,
            &tokio::sync::Notify::new(),
            true,
            None,
            true,
        )
        .await
        .unwrap();
        assert_eq!(writer.bytes, payload);
        let len = payload.len() as u64;
        assert_eq!(progress.snapshot(), (len, len));
        if limit == RELAY_BUF_SIZE {
            // One small frame while the flow proves itself bulk, then full ones.
            let sizes = &writer.sizes;
            assert_eq!(sizes[0], RELAY_BUF_MIN);
            assert!(
                sizes[1..sizes.len() - 1]
                    .iter()
                    .all(|&size| size == RELAY_BUF_SIZE),
                "saturated data must not fragment into small frames: {sizes:?}"
            );
        }
    }
}

/// Reports the buffer room each `poll_read` is offered and serves scripted
/// reads: a size, or `FILL` to saturate whatever room it gets.
struct Scripted {
    reads: std::collections::VecDeque<usize>,
    offered: Vec<usize>,
}

const FILL: usize = usize::MAX;

impl AsyncRead for Scripted {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.offered.push(buf.remaining());
        if let Some(read) = self.reads.pop_front() {
            let read = read.min(buf.remaining());
            buf.put_slice(&vec![7; read]);
        }
        std::task::Poll::Ready(Ok(()))
    }
}

async fn offered_room(reads: &[usize]) -> Vec<usize> {
    let mut source = Scripted {
        reads: reads.iter().copied().collect(),
        offered: Vec::new(),
    };
    copy_way(
        &mut source,
        &mut tokio::io::sink(),
        &CopyProgress::default(),
        &tokio::sync::Notify::new(),
        true,
        None,
        true,
    )
    .await
    .unwrap();
    source.offered
}

#[tokio::test]
async fn chatty_flows_keep_the_small_buffer_and_bulk_flows_grow_once() {
    let chatty = offered_room(&[1000; 50]).await;
    assert!(
        chatty.iter().all(|&room| room == RELAY_BUF_MIN),
        "{chatty:?}"
    );

    let bulk = offered_room(&[FILL, 100, 100]).await;
    assert_eq!(bulk[0], RELAY_BUF_MIN);
    assert!(
        bulk[1..].iter().all(|&room| room == RELAY_BUF_SIZE),
        "{bulk:?}"
    );
}

const IDLE: Duration = RELAY_BUF_IDLE_SHRINK;

struct RoomReader(tokio::io::DuplexStream, Arc<AtomicUsize>);

impl AsyncRead for RoomReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let room = buf.remaining();
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.0).poll_read(cx, buf);
        if matches!(poll, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.1.store(room, Ordering::Relaxed);
        }
        poll
    }
}

struct Feeder {
    tx: tokio::io::DuplexStream,
    room: Arc<AtomicUsize>,
    sent: Vec<u8>,
}

impl Feeder {
    fn new() -> (Self, RoomReader) {
        let (tx, rx) = tokio::io::duplex(RELAY_BUF_SIZE);
        let room = Arc::new(AtomicUsize::new(0));
        let reader = RoomReader(rx, room.clone());
        (
            Self {
                tx,
                room,
                sent: Vec::new(),
            },
            reader,
        )
    }

    async fn send<T>(&mut self, fut: Pin<&mut impl Future<Output = T>>, len: usize) -> usize {
        let start = self.sent.len();
        self.sent.extend((start..start + len).map(|i| i as u8));
        self.tx.write_all(&self.sent[start..]).await.unwrap();
        assert!(futures::poll!(fut).is_pending());
        self.room.swap(0, Ordering::Relaxed)
    }

    fn eof(self) -> Vec<u8> {
        self.sent
    }
}

async fn wait<T>(fut: Pin<&mut impl Future<Output = T>>, duration: Duration) {
    tokio::select! {
        biased;
        () = tokio::time::sleep(duration) => {}
        _ = fut => panic!("future ended before {duration:?}"),
    }
}

async fn run_copy_way<W: AsyncWrite + Unpin>(mut rd: RoomReader, mut wr: W) -> W {
    copy_way(
        &mut rd,
        &mut wr,
        &CopyProgress::default(),
        &tokio::sync::Notify::new(),
        true,
        None,
        true,
    )
    .await
    .unwrap();
    wr
}

#[tokio::test(start_paused = true)]
async fn expanded_buffer_shrinks_after_idle_window_and_reexpands_on_bulk_read() {
    // 59 s idle must not shrink prematurely.
    {
        let (mut feed, rd) = Feeder::new();
        let copy = run_copy_way(rd, Vec::new());
        tokio::pin!(copy);

        assert_eq!(feed.send(copy.as_mut(), RELAY_BUF_MIN).await, RELAY_BUF_MIN);
        wait(copy.as_mut(), IDLE - Duration::from_secs(1)).await;
        assert_eq!(feed.send(copy.as_mut(), 16).await, RELAY_BUF_SIZE);
        let sent = feed.eof();
        assert_eq!(copy.await, sent);
    }

    // 60 s idle shrinks in place; a small read stays small; a full read re-expands.
    {
        let (mut feed, rd) = Feeder::new();
        let copy = run_copy_way(rd, Vec::new());
        tokio::pin!(copy);

        assert_eq!(feed.send(copy.as_mut(), RELAY_BUF_MIN).await, RELAY_BUF_MIN);
        wait(copy.as_mut(), IDLE + Duration::from_millis(1)).await;
        assert_eq!(feed.send(copy.as_mut(), 100).await, RELAY_BUF_MIN);
        assert_eq!(feed.send(copy.as_mut(), RELAY_BUF_MIN).await, RELAY_BUF_MIN);
        assert_eq!(feed.send(copy.as_mut(), 100).await, RELAY_BUF_SIZE);
        let sent = feed.eof();
        assert_eq!(copy.await, sent);
    }
}

#[tokio::test(start_paused = true)]
async fn active_expanded_flow_keeps_large_buffer_and_rearms_waker_for_later_idle() {
    let (mut feed, rd) = Feeder::new();
    let copy = run_copy_way(rd, Vec::new());
    tokio::pin!(copy);

    assert_eq!(feed.send(copy.as_mut(), RELAY_BUF_MIN).await, RELAY_BUF_MIN);
    for _ in 0..6 {
        wait(copy.as_mut(), IDLE / 2 + Duration::from_millis(1)).await;
        assert_eq!(feed.send(copy.as_mut(), 64).await, RELAY_BUF_SIZE);
    }
    wait(copy.as_mut(), IDLE * 2 + Duration::from_millis(10)).await;
    assert_eq!(feed.send(copy.as_mut(), 16).await, RELAY_BUF_MIN);
    let sent = feed.eof();
    assert_eq!(copy.await, sent);
}

#[tokio::test(start_paused = true)]
async fn idle_shrink_respects_pending_flush_vision_park_and_eof_drain() {
    // Pending flush blocks shrink without losing buffered bytes or the timer wakeup.
    {
        let (mut feed, rd) = Feeder::new();
        let (dst, mut out) = tokio::io::duplex(RELAY_BUF_MIN);
        let copy = run_copy_way(rd, BufWriter::with_capacity(64, dst));
        tokio::pin!(copy);

        assert_eq!(feed.send(copy.as_mut(), RELAY_BUF_MIN).await, RELAY_BUF_MIN);
        assert_eq!(feed.send(copy.as_mut(), 16).await, RELAY_BUF_SIZE);
        wait(copy.as_mut(), IDLE * 2 + Duration::from_millis(2)).await;

        let mut received = vec![0; RELAY_BUF_MIN];
        out.read_exact(&mut received).await.unwrap();
        assert!(out.read_u8().now_or_never().is_none());
        assert!(futures::poll!(copy.as_mut()).is_pending());
        let mut held = [0; 16];
        out.read_exact(&mut held).await.unwrap();
        received.extend_from_slice(&held);

        assert_eq!(feed.send(copy.as_mut(), 16).await, RELAY_BUF_SIZE);
        wait(copy.as_mut(), IDLE * 2 + Duration::from_millis(2)).await;
        assert_eq!(feed.send(copy.as_mut(), 16).await, RELAY_BUF_MIN);
        let sent = feed.eof();
        copy.await;
        out.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, sent);
    }

    // Vision Park handoff succeeds after in-place shrink with waiting preserved.
    {
        let ready = AtomicBool::new(false);
        let gate = || ready.load(Ordering::Relaxed);
        let park = Park {
            gate: &gate,
            waiting: Default::default(),
            taken: AtomicBool::new(false),
        };
        let (mut feed, rd) = Feeder::new();
        let (mut app_rx, client_wr) = tokio::io::duplex(64);
        let (mut proxy, mut peer) = tokio::io::duplex(16 * 1024);
        let mut client = tokio::io::join(rd, client_wr);
        let p = copy_phase(&mut client, &mut proxy, Some(&park));
        tokio::pin!(p);

        assert_eq!(feed.send(p.as_mut(), RELAY_BUF_MIN).await, RELAY_BUF_MIN);
        wait(p.as_mut(), IDLE + Duration::from_millis(1)).await;
        assert!(park.waiting[Park::side(true)].load(Ordering::Relaxed) && !park.taken());

        ready.store(true, Ordering::Relaxed);
        peer.write_all(b"down").await.unwrap();
        let stats = timeout(Duration::from_secs(1), p).await.unwrap().unwrap();
        assert_eq!(stats, (RELAY_BUF_MIN as u64, 4));
        assert!(park.taken());
        let (mut reply, mut uploaded) = ([0; 4], vec![0; RELAY_BUF_MIN]);
        app_rx.read_exact(&mut reply).await.unwrap();
        peer.read_exact(&mut uploaded).await.unwrap();
        assert_eq!((&reply[..], uploaded), (&b"down"[..], feed.eof()));
    }

    // EOF after idle shrink still bounds a silent peer via drain_copy_idle.
    {
        let (mut feed, rd) = Feeder::new();
        let (_app_rx, client_wr) = tokio::io::duplex(64);
        let (mut proxy, mut peer) = tokio::io::duplex(16 * 1024);
        let mut client = tokio::io::join(rd, client_wr);
        let p = copy_phase(&mut client, &mut proxy, None);
        tokio::pin!(p);

        assert_eq!(feed.send(p.as_mut(), RELAY_BUF_MIN).await, RELAY_BUF_MIN);
        wait(p.as_mut(), IDLE + Duration::from_millis(1)).await;
        assert_eq!(feed.send(p.as_mut(), 100).await, RELAY_BUF_MIN);

        let eof_at = tokio::time::Instant::now();
        let sent = feed.eof();
        let stats = timeout(DRAIN_DEADLINE * 3, p).await.unwrap().unwrap();
        assert_eq!(stats, (sent.len() as u64, 0));
        let drained = eof_at.elapsed();
        assert!(
            (DRAIN_DEADLINE..DRAIN_DEADLINE * 2).contains(&drained),
            "{drained:?}"
        );
        let mut received = Vec::new();
        peer.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, sent);
    }
}

#[tokio::test]
async fn relay_tcp_flushes_buffered_request_without_client_eof() {
    tokio::time::timeout(Duration::from_secs(2), async {
        let (mut client, relay_client) = tokio::io::duplex(64);
        let (relay_proxy, mut peer) = tokio::io::duplex(64);
        let address = "127.0.0.1:1".parse().unwrap();
        let (stats, (), ()) = tokio::join!(
            relay_tcp(
                BufWriter::new(relay_client),
                BufWriter::new(relay_proxy),
                address,
                address,
            ),
            async move {
                client.write_all(b"ping").await.unwrap();
                let mut reply = [0; 4];
                client.read_exact(&mut reply).await.unwrap();
                assert_eq!(&reply, b"pong");
                client.shutdown().await.unwrap();
            },
            async move {
                let mut request = [0; 4];
                peer.read_exact(&mut request).await.unwrap();
                assert_eq!(&request, b"ping");
                peer.write_all(b"pong").await.unwrap();
                peer.shutdown().await.unwrap();
            },
        );
        let stats = stats.unwrap();
        assert_eq!(stats.client_to_proxy, 4);
        assert_eq!(stats.proxy_to_client, 4);
    })
    .await
    .expect("buffered request/response stalled before client EOF");
}

async fn trojan_grpc_request_response(sniffed: bool) {
    use honk_config::node::{Node, OutboundConfig, TrojanConfig};
    use honk_outbound::proxy::{TcpOutbound, trojan::TrojanHandler};

    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut connection = h2::server::handshake(tcp).await.unwrap();
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            let response = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let mut response = respond.send_response(response, false).unwrap();
            response
                .send_data(bytes::Bytes::from_static(b"\0\0\0\0\x07\x0a\x05ready"), false)
                .unwrap();
            let exchange = async move {
                // Empty-password Trojan CONNECT to 1.2.3.4:53, then one request.
                let expected = b"\0\0\0\0\x46\x0a\x44d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f\r\n\x01\x01\x01\x02\x03\x04\0\x35\r\n\0\0\0\0\x06\x0a\x04ping";
                let mut body = request.into_body();
                let mut received = Vec::new();
                while received.len() < expected.len() {
                    let data = body.data().await.unwrap().unwrap();
                    received.extend_from_slice(&data);
                    body.flow_control().release_capacity(data.len()).unwrap();
                }
                assert_eq!(received, expected);
                assert!(!body.is_end_stream(), "request must arrive before client EOF");
                response
                    .send_data(bytes::Bytes::from_static(b"\0\0\0\0\x06\x0a\x04pong"), true)
                    .unwrap();
                drop(response);
                while let Some(data) = body.data().await {
                    assert!(data.unwrap().is_empty(), "request must not be replayed");
                }
            };
            tokio::join!(exchange, async move {
                while connection.accept().await.is_some() {}
            });
        };
        let client = async move {
            let mut node = Node {
                address: address.ip().to_string(),
                port: address.port(),
                outbound: OutboundConfig::Trojan(TrojanConfig::default()),
                ..Default::default()
            };
            node.transport_mut().unwrap().transport = "grpc".into();
            let target = "1.2.3.4:53".parse().unwrap();
            let tcp = TcpStream::connect(address).await.unwrap();
            let mut proxy = TrojanHandler::new()
                .dial_with_tcp(&node, target, None, tcp, Duration::from_secs(2))
                .await
                .unwrap();
            // Consume startup SETTINGS before queuing the request: its ACK
            // must not accidentally flush application bytes for the relay.
            let mut ready = [0; 5];
            proxy.stream.read_exact(&mut ready).await.unwrap();
            assert_eq!(&ready, b"ready");

            let (mut client, mut relay_client) = tokio::io::duplex(64);
            client.write_all(b"ping").await.unwrap();
            if sniffed {
                let mut prefix = [0; 4];
                relay_client.read_exact(&mut prefix).await.unwrap();
                proxy.stream.write_all(&prefix).await.unwrap();
            }
            let upload = Arc::new(AtomicU64::new(0));
            let download = Arc::new(AtomicU64::new(0));
            let responses = Arc::new(AtomicUsize::new(0));
            let first_response = responses.clone();
            let (stats, ()) = tokio::join!(
                splice::relay_auto(
                    relay_client,
                    proxy.stream,
                    address,
                    target,
                    Some(RelayProgress {
                        upload: upload.clone(),
                        download: download.clone(),
                        outbound_upload: None,
                        outbound_download: None,
                        first_response: Some(Arc::new(move || {
                            first_response.fetch_add(1, Ordering::Relaxed);
                        })),
                        on_transfer: None,
                    }),
                ),
                async move {
                    let mut reply = [0; 4];
                    client.read_exact(&mut reply).await.unwrap();
                    assert_eq!(&reply, b"pong");
                    client.shutdown().await.unwrap();
                },
            );
            let stats = stats.unwrap();
            let copied_upload = if sniffed { 0 } else { 4 };
            assert_eq!(stats.client_to_proxy, copied_upload);
            assert_eq!(stats.proxy_to_client, 4);
            assert_eq!(upload.load(Ordering::Relaxed), copied_upload);
            assert_eq!(download.load(Ordering::Relaxed), 4);
            assert_eq!(responses.load(Ordering::Relaxed), 1);
        };
        tokio::join!(server, client);
    })
    .await
    .expect("Trojan gRPC request stalled before client EOF");
}

#[tokio::test]
async fn relay_auto_flushes_trojan_grpc_request_without_client_eof() {
    trojan_grpc_request_response(false).await;
}

#[tokio::test]
async fn relay_auto_flushes_trojan_grpc_sniff_prefix_without_more_input() {
    trojan_grpc_request_response(true).await;
}

/// A silent peer must not pin the copy relay forever either: after the
/// client EOFs, the surviving direction is cut at the drain deadline.
#[tokio::test]
async fn test_relay_tcp_drain_deadline_reaps_silent_peer() {
    // Blackhole: accept and hold the socket, never read or write.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            std::mem::forget(stream);
        }
    });
    let front_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let front = front_listener.local_addr().unwrap();
    let relay = tokio::spawn(async move {
        let (client, client_addr) = front_listener.accept().await.unwrap();
        let upstream = TcpStream::connect(backend).await.unwrap();
        relay_tcp(client, upstream, client_addr, backend)
            .await
            .unwrap()
    });

    let mut client = TcpStream::connect(front).await.unwrap();
    let payload = vec![7u8; 64 * 1024];
    client.write_all(&payload).await.unwrap();
    client.shutdown().await.unwrap();

    let stats = tokio::time::timeout(std::time::Duration::from_secs(5), relay)
        .await
        .expect("relay pinned by silent peer")
        .unwrap();
    assert_eq!(stats.client_to_proxy, payload.len() as u64);
}

/// A survivor that keeps making progress past the deadline must not be
/// cut: the deadline counts idle time, not total time.
#[tokio::test]
async fn test_relay_tcp_drain_tolerates_slow_active_survivor() {
    const CHUNKS: usize = 6;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut sink = Vec::new();
        stream.read_to_end(&mut sink).await.unwrap();
        // Outlast several drain deadlines (500ms in tests) while always
        // staying within one deadline of the previous chunk.
        for _ in 0..CHUNKS {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            stream.write_all(&[9u8; 1024]).await.unwrap();
        }
    });
    let front_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let front = front_listener.local_addr().unwrap();
    let relay = tokio::spawn(async move {
        let (client, client_addr) = front_listener.accept().await.unwrap();
        let upstream = TcpStream::connect(backend).await.unwrap();
        relay_tcp(client, upstream, client_addr, backend)
            .await
            .unwrap()
    });

    let mut client = TcpStream::connect(front).await.unwrap();
    client.write_all(&[7u8; 4096]).await.unwrap();
    client.shutdown().await.unwrap();

    let stats = tokio::time::timeout(std::time::Duration::from_secs(10), relay)
        .await
        .expect("active survivor was cut at the deadline")
        .unwrap();
    assert_eq!(stats.proxy_to_client, (CHUNKS * 1024) as u64);
}

/// When the drain does cut a stalled survivor, the stats keep the
/// bytes it moved before stalling instead of reporting zero.
#[tokio::test]
async fn test_relay_tcp_drain_cut_reports_progress_bytes() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut sink = Vec::new();
        stream.read_to_end(&mut sink).await.unwrap();
        stream.write_all(&[9u8; 4096]).await.unwrap();
        // Then go silent forever: the drain must cut us, not pin.
        std::mem::forget(stream);
    });
    let front_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let front = front_listener.local_addr().unwrap();
    let relay = tokio::spawn(async move {
        let (client, client_addr) = front_listener.accept().await.unwrap();
        let upstream = TcpStream::connect(backend).await.unwrap();
        relay_tcp(client, upstream, client_addr, backend)
            .await
            .unwrap()
    });

    let mut client = TcpStream::connect(front).await.unwrap();
    client.write_all(&[7u8; 1024]).await.unwrap();
    client.shutdown().await.unwrap();

    let stats = tokio::time::timeout(std::time::Duration::from_secs(5), relay)
        .await
        .expect("relay pinned by stalled survivor")
        .unwrap();
    assert_eq!(stats.proxy_to_client, 4096);
}

#[tokio::test]
async fn native_copy_accounting_survives_error_and_cancellation() {
    use std::sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    };
    for cancel in [false, true] {
        let (mut client, relayed_client) = tokio::io::duplex(64);
        let (upstream, mut peer) = tokio::io::duplex(64);
        let upload = Arc::new(AtomicU64::new(0));
        let aggregate = Arc::new(AtomicU64::new(17));
        let progress = RelayProgress {
            upload: upload.clone(),
            download: Arc::new(AtomicU64::new(0)),
            outbound_upload: Some(aggregate.clone().into()),
            outbound_download: None,
            first_response: None,
            on_transfer: None,
        };
        client.write_all(b"abcdef").await.unwrap();
        let mut peer = if cancel {
            Some(&mut peer)
        } else {
            drop(peer);
            None
        };
        let task = tokio::spawn(splice::relay_auto(
            relayed_client,
            upstream,
            "127.0.0.1:1".parse().unwrap(),
            "127.0.0.1:2".parse().unwrap(),
            Some(progress),
        ));
        if let Some(peer) = peer.as_mut() {
            let mut received = [0; 6];
            peer.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, b"abcdef");
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
        } else {
            assert!(task.await.unwrap().is_err());
        }
        assert_eq!(upload.load(Ordering::Relaxed), 6);
        assert_eq!(aggregate.load(Ordering::Relaxed), 23);
    }
}
