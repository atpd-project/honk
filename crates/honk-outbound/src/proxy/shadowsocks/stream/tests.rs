use super::*;
use crate::proxy::shadowsocks::{
    CipherConf, ShadowsocksHandler, hkdf_sha1_derive, increment_nonce,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const METHOD: &str = "aes-128-gcm";
const PASSWORD: &str = "test-password";

fn ciphers(master: &[u8], c2s_salt: &[u8], s2c_salt: &[u8]) -> (AeadCipher, AeadCipher) {
    let conf = CipherConf::for_method(METHOD).unwrap();
    let mut c2s_subkey = vec![0u8; conf.key_len];
    hkdf_sha1_derive(master, c2s_salt, &mut c2s_subkey);
    let mut s2c_subkey = vec![0u8; conf.key_len];
    hkdf_sha1_derive(master, s2c_salt, &mut s2c_subkey);
    (
        AeadCipher::new(METHOD, &c2s_subkey).unwrap(),
        AeadCipher::new(METHOD, &s2c_subkey).unwrap(),
    )
}

fn legacy_stream(
    server: TcpStream,
    send_cipher: AeadCipher,
    recv_cipher: AeadCipher,
) -> SsStream<TcpStream> {
    SsStream::new(
        server,
        send_cipher,
        vec![0u8; 12],
        recv_cipher,
        vec![0u8; 12],
    )
}

#[tokio::test]
async fn authenticated_stream_corruption_is_a_node_failure() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    let conf = CipherConf::for_method(METHOD).unwrap();
    let master = ShadowsocksHandler::master_key(PASSWORD, conf.key_len);
    let (send, recv) = ciphers(&master, &[7; 16], &[9; 16]);
    let mut stream = legacy_stream(client, send, recv);
    peer.write_all(&[0; 18]).await.unwrap();
    let error = tokio::time::timeout(std::time::Duration::from_secs(1), stream.read(&mut [0; 1]))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(
        crate::group::ScoreOutcome::from_io_error(&error),
        crate::group::ScoreOutcome::NodeFailure
    );
}

/// AsyncWrite contract: a peer that accepts only a few bytes at a time
/// (forcing Pending flushes) must still receive a byte-exact stream,
/// and a write issued after a Pending must not lose or duplicate data.
#[tokio::test]
async fn poll_write_contract_under_backpressure() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let conf = CipherConf::for_method(METHOD).unwrap();
    let master = ShadowsocksHandler::master_key(PASSWORD, conf.key_len);
    let c2s_salt = vec![7u8; conf.salt_len];
    let s2c_salt = vec![9u8; conf.salt_len];
    let (send_cipher, peer_read_cipher) = ciphers(&master, &c2s_salt, &s2c_salt);

    let peer_salt = c2s_salt;
    let peer = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        // Slow reader: tiny reads with a delay so the writer's flush
        // path repeatedly hits Pending.
        let mut plain_seen = Vec::new();
        let mut buf = vec![0u8; RECV_BUF_CAP];
        let mut carry = 0usize;
        let mut pending_len = None;
        let mut nonce = vec![0u8; 12];
        let conf = CipherConf::for_method(METHOD).unwrap();
        let m = ShadowsocksHandler::master_key(PASSWORD, conf.key_len);
        let mut subkey = vec![0u8; conf.key_len];
        hkdf_sha1_derive(&m, &peer_salt, &mut subkey);
        let read_cipher = AeadCipher::new(METHOD, &subkey).unwrap();
        loop {
            let end = (carry + 977).min(buf.len());
            let n = sock.read(&mut buf[carry..end]).await.unwrap();
            if n == 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
            let total = carry + n;
            let (out_len, rest) = decrypt_chunks_in_place(
                &read_cipher,
                &mut nonce,
                &mut pending_len,
                &mut buf,
                total,
                conf.tag_len,
            )
            .unwrap();
            plain_seen.extend_from_slice(&buf[..out_len]);
            if rest > 0 {
                buf.copy_within(out_len..out_len + rest, 0);
            }
            carry = rest;
            if plain_seen.len() >= 300_000 {
                break;
            }
        }
        let expected: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        assert_eq!(plain_seen, expected);
    });

    let client = TcpStream::connect(addr).await.unwrap();
    let mut stream = legacy_stream(client, send_cipher, peer_read_cipher);
    let payload: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    // Many writes of varying size; write_all retries transparently.
    let mut off = 0;
    for chunk in [100_000usize, 1, 77, 150_000, 49_922] {
        let end = (off + chunk).min(payload.len());
        stream.write_all(&payload[off..end]).await.unwrap();
        off = end;
    }
    assert_eq!(off, payload.len());
    stream.flush().await.unwrap();
    drop(stream);
    peer.await.unwrap();
}

/// Legacy AEAD: a server that sends its response salt only AFTER the
/// first client payload chunk (the strictest valid behavior) must not
/// deadlock dial() and must receive that first chunk.
#[tokio::test]
async fn legacy_deferred_response_salt() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let conf = CipherConf::for_method(METHOD).unwrap();

    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let m = ShadowsocksHandler::master_key(PASSWORD, conf.key_len);
        // Client salt, then the header chunk (sealed).
        let mut c2s_salt = vec![0u8; conf.salt_len];
        sock.read_exact(&mut c2s_salt).await.unwrap();
        let mut subkey = vec![0u8; conf.key_len];
        hkdf_sha1_derive(&m, &c2s_salt, &mut subkey);
        let c2s_cipher = AeadCipher::new(METHOD, &subkey).unwrap();
        let mut c2s_nonce = vec![0u8; conf.nonce_len];

        // Read until BOTH the header chunk and the first payload chunk
        // have arrived (they may share one TCP segment).
        let mut buf = vec![0u8; 8192];
        let mut carry = 0usize;
        let mut pending_len = None;
        let mut plain_seen: Vec<u8> = Vec::new();
        let header_len = 4usize; // "t:80"
        while plain_seen.len() < header_len + 4 {
            let n = sock.read(&mut buf[carry..]).await.unwrap();
            if n == 0 {
                panic!("client closed before first payload");
            }
            let total = carry + n;
            let (out_len, rest) = decrypt_chunks_in_place(
                &c2s_cipher,
                &mut c2s_nonce,
                &mut pending_len,
                &mut buf,
                total,
                conf.tag_len,
            )
            .unwrap();
            plain_seen.extend_from_slice(&buf[..out_len]);
            if rest > 0 {
                buf.copy_within(out_len..out_len + rest, 0);
            }
            carry = rest;
        }
        assert_eq!(&plain_seen[..header_len], b"t:80");
        assert_eq!(&plain_seen[header_len..header_len + 4], b"ping");
        sock.write_all(&[9u8; 16]).await.unwrap();
        let mut s2c_subkey = vec![0u8; conf.key_len];
        hkdf_sha1_derive(&m, &[9u8; 16], &mut s2c_subkey);
        let s2c_cipher = AeadCipher::new(METHOD, &s2c_subkey).unwrap();
        let mut s2c_nonce = vec![0u8; conf.nonce_len];
        let mut sealed = Vec::new();
        seal_chunks_into(&s2c_cipher, &mut s2c_nonce, b"pong", &mut sealed).unwrap();
        sock.write_all(&sealed).await.unwrap();
    });

    let node_server = TcpStream::connect(addr).await.unwrap();
    let send_master = ShadowsocksHandler::master_key(PASSWORD, conf.key_len);
    let c2s_salt = vec![7u8; conf.salt_len];
    let mut send_subkey = vec![0u8; conf.key_len];
    hkdf_sha1_derive(&send_master, &c2s_salt, &mut send_subkey);
    let send_cipher = AeadCipher::new(METHOD, &send_subkey).unwrap();

    let mut server = node_server;
    server.write_all(&c2s_salt).await.unwrap();
    let mut send_nonce = vec![0u8; conf.nonce_len];
    write_all_sealed(&mut server, &send_cipher, &mut send_nonce, b"t:80")
        .await
        .unwrap();

    let prologue = LegacyPrologue {
        conf,
        master_key: send_master,
        method: METHOD.to_string(),
    };
    // Emulate the handler's legacy dial tail through its production constructor.
    let mut stream = SsStream::new_legacy(server, send_cipher, send_nonce, prologue);
    // The payload goes out BEFORE the server salt exists anywhere.
    stream.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.read_exact(&mut buf),
    )
    .await
    .expect("response timed out")
    .unwrap();
    assert_eq!(&buf, b"pong");
}

/// EOF with a truncated chunk tail is UnexpectedEof, not a clean close.
#[tokio::test]
async fn truncated_tail_is_unexpected_eof() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let conf = CipherConf::for_method(METHOD).unwrap();
    let master = ShadowsocksHandler::master_key(PASSWORD, conf.key_len);
    let c2s_salt = vec![7u8; conf.salt_len];
    let s2c_salt = vec![9u8; conf.salt_len];
    let (send_cipher, peer_read_cipher) = ciphers(&master, &c2s_salt, &s2c_salt);

    tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        // Close immediately after a partial write (garbage tail).
        drop(sock);
    });

    let client = TcpStream::connect(addr).await.unwrap();
    let mut stream = legacy_stream(client, send_cipher, peer_read_cipher);
    // Manually place a truncated chunk into the recv path: seal a chunk
    // with the peer's cipher, feed only half of it via the socket.
    let mut sealed = Vec::new();
    let peer_master = ShadowsocksHandler::master_key(PASSWORD, conf.key_len);
    let mut sub = vec![0u8; conf.key_len];
    hkdf_sha1_derive(&peer_master, &s2c_salt, &mut sub);
    let s2c = AeadCipher::new(METHOD, &sub).unwrap();
    let mut nonce = vec![0u8; 12];
    seal_chunks_into(&s2c, &mut nonce, b"hello-tail", &mut sealed).unwrap();
    stream.ensure_recv_buf(sealed.len() / 2);
    stream.recv_buf[..sealed.len() / 2].copy_from_slice(&sealed[..sealed.len() / 2]);
    stream.carry = sealed.len() / 2;
    let mut buf = [0u8; 64];
    let err = stream
        .read(&mut buf)
        .await
        .expect_err("must fail on truncated tail");
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
}

#[tokio::test]
async fn tcp_carrier_samples_transport_pressure() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    let quality = std::sync::Arc::new(crate::transport_quality::TransportQuality::default());
    quality.enable();
    let conf = CipherConf::for_method(METHOD).unwrap();
    let master = ShadowsocksHandler::master_key(PASSWORD, conf.key_len);
    let (send, recv) = ciphers(&master, &[7; 16], &[9; 16]);
    let mut stream = quality
        .scope(async move { legacy_stream(client, send, recv) })
        .await;
    assert!(stream.pressure.delivered_sample().is_none());

    let started = std::time::Instant::now();
    stream.write_all(b"ping").await.unwrap();
    stream.flush().await.unwrap();
    let flushed = std::time::Instant::now();
    let mut sealed = [0; 2 + 16 + 4 + 16];
    peer.read_exact(&mut sealed).await.unwrap();

    let sample = stream
        .pressure
        .delivered_sample()
        .expect("the authenticated write samples the socket");
    assert!((started..=flushed).contains(&sample.at));
}

#[tokio::test]
async fn poll_write_pipelines_partial_flushes_without_reordering() {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    struct PartialFlushTransport {
        sent: Vec<u8>,
        max_per_write: usize,
        block_next: bool,
    }

    impl AsyncRead for PartialFlushTransport {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for PartialFlushTransport {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.block_next {
                self.block_next = false;
                return Poll::Pending;
            }
            let take = buf.len().min(self.max_per_write);
            self.sent.extend_from_slice(&buf[..take]);
            self.block_next = true;
            Poll::Ready(Ok(take))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl SsTransport for PartialFlushTransport {
        type Read = tokio::io::ReadHalf<tokio::io::DuplexStream>;
        type Write = Self;

        fn into_parts(
            self,
        ) -> (
            Self::Read,
            Self::Write,
            crate::transport_quality::tcp::TcpPressure,
        ) {
            let (duplex, _) = tokio::io::duplex(64);
            let (rd, _) = tokio::io::split(duplex);
            (
                rd,
                self,
                crate::transport_quality::tcp::TcpPressure::default(),
            )
        }

        fn socket(_: &Self::Write) -> Option<&TcpStream> {
            None
        }
    }

    let conf = CipherConf::for_method(METHOD).unwrap();
    let master = ShadowsocksHandler::master_key(PASSWORD, conf.key_len);
    let c2s_salt = vec![7u8; conf.salt_len];
    let s2c_salt = vec![9u8; conf.salt_len];
    let (send_cipher, dummy_recv) = ciphers(&master, &c2s_salt, &s2c_salt);
    let (verify_cipher, _) = ciphers(&master, &c2s_salt, &s2c_salt);

    let transport = PartialFlushTransport {
        sent: Vec::new(),
        max_per_write: 16_384,
        block_next: false,
    };
    let mut stream = SsStream::<PartialFlushTransport> {
        write_half: transport,
        pressure: crate::transport_quality::tcp::TcpPressure::default(),
        peer_authenticated: true,
        read_half: None,
        send_cipher,
        send_nonce: vec![0u8; 12],
        send_buf: Vec::with_capacity(SEND_BUF_CAP),
        send_off: 0,
        recv_cipher: Some(dummy_recv),
        recv_nonce: vec![0u8; 12],
        recv_prologue: None,
        recv_pending_len: None,
        recv_buf: Vec::new(),
        plain_start: 0,
        plain_end: 0,
        carry: 0,
        pending_error: None,
        recv_failed: false,
        tx_pipeline: None,
        tx_pipeline_tried: false,
        bulk_tx_bytes: 0,
        is_2022: false,
    };

    let part1 = vec![0xABu8; 32 * 1024];
    let part2 = vec![0xCDu8; 24 * 1024];
    let mut cx = Context::from_waker(std::task::Waker::noop());

    // First write seals 32 KiB, flushes 16 KiB, and stops on Pending leaving ~16 KiB unsent.
    let w1 = Pin::new(&mut stream).poll_write(&mut cx, &part1);
    assert!(matches!(w1, Poll::Ready(Ok(n)) if n == part1.len()));
    assert!(stream.send_buf.len() > 16_384);

    // Second write drains another 16 KiB before Pending (send_off > 0), so it compacts and
    // pipelines part2 right away without blocking until send_buf hits empty.
    stream.write_half.block_next = false;
    let w2 = Pin::new(&mut stream).poll_write(&mut cx, &part2);
    assert!(matches!(w2, Poll::Ready(Ok(n)) if n == part2.len()));

    // Drain remaining ciphertext through poll_flush.
    for _ in 0..16 {
        stream.write_half.block_next = false;
        if Pin::new(&mut stream).poll_flush(&mut cx).is_ready() {
            break;
        }
    }
    assert!(stream.send_buf.is_empty());

    let mut wire = stream.write_half.sent;
    let mut nonce = vec![0u8; 12];
    let mut pending_len = None;
    let total = wire.len();
    let (plain_len, rest) = decrypt_chunks_in_place(
        &verify_cipher,
        &mut nonce,
        &mut pending_len,
        &mut wire,
        total,
        conf.tag_len,
    )
    .unwrap();
    assert_eq!(rest, 0);
    let mut expected = Vec::with_capacity(part1.len() + part2.len());
    expected.extend_from_slice(&part1);
    expected.extend_from_slice(&part2);
    assert_eq!(&wire[..plain_len], expected.as_slice());
}

#[tokio::test]
async fn idle_ss_stream_defers_batch_allocations_and_seals_aligned_batch() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accept = tokio::spawn(async move { listener.accept().await.unwrap().0 });
    let client = TcpStream::connect(addr).await.unwrap();
    let mut server_sock = accept.await.unwrap();

    let conf = CipherConf::for_method(METHOD).unwrap();
    let master = ShadowsocksHandler::master_key(PASSWORD, conf.key_len);
    let (send, recv) = ciphers(&master, &[7; 16], &[9; 16]);
    let mut stream = legacy_stream(client, send, recv);

    assert_eq!(stream.send_buf.capacity(), 0);
    assert_eq!(stream.recv_buf.capacity(), 0);

    let payload: Vec<u8> = (0..RELAY_BATCH).map(|i| (i % 251) as u8).collect();
    let expected = payload.clone();
    let reader = tokio::spawn(async move {
        let mut wire = Vec::new();
        let mut tmp = vec![0u8; 32 * 1024];
        loop {
            let n = server_sock.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            wire.extend_from_slice(&tmp[..n]);
        }
        wire
    });

    stream.write_all(&payload).await.unwrap();
    stream.flush().await.unwrap();
    drop(stream);

    let mut wire = reader.await.unwrap();
    // 16 exact max-size chunks (no trailing runt chunk).
    assert_eq!(wire.len(), RELAY_BATCH + 16 * (2 + 2 * conf.tag_len));
    let mut verify_nonce = vec![0u8; 12];
    let mut pending_len = None;
    let (verify_cipher, _) = ciphers(&master, &[7; 16], &[9; 16]);
    let total = wire.len();
    let (plain_len, rest) = decrypt_chunks_in_place(
        &verify_cipher,
        &mut verify_nonce,
        &mut pending_len,
        &mut wire,
        total,
        conf.tag_len,
    )
    .unwrap();
    assert_eq!(rest, 0);
    assert_eq!(&wire[..plain_len], expected.as_slice());
}

#[tokio::test]
async fn poll_write_pipelines_when_flush_pends_at_zero_offset() {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    struct BlockingFirstWrite {
        sent: Vec<u8>,
        pending: bool,
    }

    impl AsyncRead for BlockingFirstWrite {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for BlockingFirstWrite {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.pending {
                return Poll::Pending;
            }
            self.sent.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl SsTransport for BlockingFirstWrite {
        type Read = tokio::io::ReadHalf<tokio::io::DuplexStream>;
        type Write = Self;

        fn into_parts(
            self,
        ) -> (
            Self::Read,
            Self::Write,
            crate::transport_quality::tcp::TcpPressure,
        ) {
            let (duplex, _) = tokio::io::duplex(64);
            let (rd, _) = tokio::io::split(duplex);
            (
                rd,
                self,
                crate::transport_quality::tcp::TcpPressure::default(),
            )
        }

        fn socket(_: &Self::Write) -> Option<&TcpStream> {
            None
        }
    }

    let conf = CipherConf::for_method(METHOD).unwrap();
    let master = ShadowsocksHandler::master_key(PASSWORD, conf.key_len);
    let (send_cipher, dummy_recv) = ciphers(&master, &[7; 16], &[9; 16]);
    let (verify_cipher, _) = ciphers(&master, &[7; 16], &[9; 16]);

    let mut stream = SsStream::<BlockingFirstWrite> {
        write_half: BlockingFirstWrite {
            sent: Vec::new(),
            pending: true,
        },
        pressure: crate::transport_quality::tcp::TcpPressure::default(),
        peer_authenticated: true,
        read_half: None,
        send_cipher,
        send_nonce: vec![0u8; 12],
        send_buf: Vec::with_capacity(SEND_BUF_CAP),
        send_off: 0,
        recv_cipher: Some(dummy_recv),
        recv_nonce: vec![0u8; 12],
        recv_prologue: None,
        recv_pending_len: None,
        recv_buf: Vec::new(),
        plain_start: 0,
        plain_end: 0,
        carry: 0,
        pending_error: None,
        recv_failed: false,
        tx_pipeline: None,
        tx_pipeline_tried: false,
        bulk_tx_bytes: 0,
        is_2022: false,
    };

    let waker = std::task::Waker::noop();
    let mut cx = Context::from_waker(waker);
    let first = vec![0x11u8; 64 * 1024];
    let second = vec![0x22u8; 64 * 1024];

    // First batch seals even when write_half pends at offset 0.
    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut cx, &first),
        Poll::Ready(Ok(n)) if n == first.len()
    ));
    assert_eq!(stream.send_off, 0);
    // Second batch must still pipeline into SEND_BUF_CAP instead of stalling.
    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut cx, &second),
        Poll::Ready(Ok(n)) if n == second.len()
    ));

    stream.write_half.pending = false;
    assert!(matches!(
        Pin::new(&mut stream).poll_flush(&mut cx),
        Poll::Ready(Ok(()))
    ));

    let mut wire = stream.write_half.sent;
    let total = wire.len();
    let mut verify_nonce = vec![0u8; 12];
    let mut pending_len = None;
    let (plain_len, rest) = decrypt_chunks_in_place(
        &verify_cipher,
        &mut verify_nonce,
        &mut pending_len,
        &mut wire,
        total,
        conf.tag_len,
    )
    .unwrap();
    assert_eq!(rest, 0);
    assert_eq!(plain_len, first.len() + second.len());
    assert_eq!(&wire[..first.len()], first.as_slice());
    assert_eq!(&wire[first.len()..plain_len], second.as_slice());
}

/// SS-2022 servers (honk, sing-box, meow-rs) legally emit TCP chunks up to
/// 0xFFFF (65,535 B, 65,569 B on the wire). When the caller reads with a small
/// buffer, `poll_read` must expand its staging target to the pending chunk
/// length and keep reading instead of returning `Poll::Pending` without a
/// registered waker.
#[tokio::test]
async fn ss2022_64k_chunks_with_small_caller_buffer_do_not_stall() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let conf = CipherConf::for_method(METHOD).unwrap();
    let master = ShadowsocksHandler::master_key(PASSWORD, conf.key_len);
    let c2s_salt = vec![7u8; conf.salt_len];
    let s2c_salt = vec![9u8; conf.salt_len];
    let (send_cipher, recv_cipher) = ciphers(&master, &c2s_salt, &s2c_salt);
    let (_, peer_send_cipher) = ciphers(&master, &c2s_salt, &s2c_salt);

    let chunk_size = u16::MAX as usize; // 65,535 B (SS-2022 max chunk)
    let expected: Vec<u8> = (0..(chunk_size * 3))
        .map(|i| ((i * 31 + 7) % 251) as u8)
        .collect();
    let expected_server = expected.clone();

    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut nonce = vec![0u8; 12];
        let mut wire = Vec::with_capacity(expected_server.len() + 256);
        for chunk in expected_server.chunks(chunk_size) {
            let len_bytes = (chunk.len() as u16).to_be_bytes();
            peer_send_cipher
                .seal_into(&nonce, &len_bytes, &mut wire)
                .unwrap();
            increment_nonce(&mut nonce);
            peer_send_cipher
                .seal_into(&nonce, chunk, &mut wire)
                .unwrap();
            increment_nonce(&mut nonce);
        }
        sock.write_all(&wire).await.unwrap();
        sock.shutdown().await.unwrap();
    });

    let client = TcpStream::connect(addr).await.unwrap();
    let mut stream = legacy_stream(client, send_cipher, recv_cipher);

    let mut got = Vec::with_capacity(expected.len());
    let mut small = [0u8; 8 * 1024];
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let n = stream.read(&mut small).await.unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&small[..n]);
        }
    })
    .await
    .expect("SS-2022 65535-byte chunk read stalled");

    assert_eq!(got.len(), expected.len());
    assert_eq!(got, expected);
    server.await.unwrap();
}

#[tokio::test]
async fn carry_fast_path_decrypts_unaligned_chunks_and_detects_truncated_eof() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let conf = CipherConf::for_method(METHOD).unwrap();
    let master = ShadowsocksHandler::master_key(PASSWORD, conf.key_len);
    let c2s_salt = vec![3u8; conf.salt_len];
    let s2c_salt = vec![5u8; conf.salt_len];
    let (send_cipher, recv_cipher) = ciphers(&master, &c2s_salt, &s2c_salt);
    let (_, peer_send_cipher) = ciphers(&master, &c2s_salt, &s2c_salt);

    let chunk_size = u16::MAX as usize;
    let expected: Vec<u8> = (0..(chunk_size * 5 + 1234))
        .map(|i| ((i * 19 + 3) % 251) as u8)
        .collect();
    let expected_server = expected.clone();

    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut nonce = vec![0u8; 12];
        let mut wire = Vec::with_capacity(expected_server.len() + 512);
        for chunk in expected_server.chunks(chunk_size) {
            let len_bytes = (chunk.len() as u16).to_be_bytes();
            peer_send_cipher
                .seal_into(&nonce, &len_bytes, &mut wire)
                .unwrap();
            increment_nonce(&mut nonce);
            peer_send_cipher
                .seal_into(&nonce, chunk, &mut wire)
                .unwrap();
            increment_nonce(&mut nonce);
        }
        // Deliver in 100 KiB slices so every read leaves a non-zero carry tail.
        for part in wire.chunks(100 * 1024) {
            sock.write_all(part).await.unwrap();
            tokio::task::yield_now().await;
        }
        sock.shutdown().await.unwrap();
    });

    let client = TcpStream::connect(addr).await.unwrap();
    let mut stream = legacy_stream(client, send_cipher, recv_cipher);
    let mut got = Vec::with_capacity(expected.len());
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = stream.read(&mut buf).await.unwrap();
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
    }
    assert_eq!(got, expected);
    server.await.unwrap();

    // Truncated tail with non-zero carry must surface UnexpectedEof on fast path.
    let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let (send2, recv2) = ciphers(&master, &c2s_salt, &s2c_salt);
    let (_, peer_send2) = ciphers(&master, &c2s_salt, &s2c_salt);
    let server2 = tokio::spawn(async move {
        let (mut sock, _) = listener2.accept().await.unwrap();
        let mut nonce = vec![0u8; 12];
        let mut wire = Vec::new();
        let first = vec![0x5Au8; 1024];
        peer_send2
            .seal_into(&nonce, &(first.len() as u16).to_be_bytes(), &mut wire)
            .unwrap();
        increment_nonce(&mut nonce);
        peer_send2.seal_into(&nonce, &first, &mut wire).unwrap();
        increment_nonce(&mut nonce);
        // Append only 10 bytes of a truncated second chunk.
        wire.extend_from_slice(&[0xAA; 10]);
        sock.write_all(&wire).await.unwrap();
        sock.shutdown().await.unwrap();
    });

    let client2 = TcpStream::connect(addr2).await.unwrap();
    let mut stream2 = legacy_stream(client2, send2, recv2);
    let mut buf2 = vec![0u8; 64 * 1024];
    let n1 = stream2.read(&mut buf2).await.unwrap();
    assert_eq!(n1, 1024);
    let err = stream2.read(&mut buf2).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    server2.await.unwrap();
}

#[tokio::test]
async fn ss2022_direct_decrypt_handles_fragmentation_zero_len_and_truncated_eof() {
    let conf = CipherConf::for_method(METHOD).unwrap();
    let master = ShadowsocksHandler::master_key(PASSWORD, conf.key_len);
    let c2s_salt = vec![11u8; conf.salt_len];
    let s2c_salt = vec![13u8; conf.salt_len];

    // 1. Multi-chunk 64 KiB stream with an embedded zero-length chunk, delivered
    // in fragmented slices (7 B to hit mid-length Pending, 10 KiB to hit
    // mid-payload Pending, and full chunks to hit the zero-copy direct path).
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (send_cipher, recv_cipher) = ciphers(&master, &c2s_salt, &s2c_salt);
    let (_, peer_send) = ciphers(&master, &c2s_salt, &s2c_salt);
    let chunk_size = u16::MAX as usize;
    let expected: Vec<u8> = (0..(chunk_size * 3 + 777))
        .map(|i| ((i * 29 + 7) % 251) as u8)
        .collect();
    let expected_server = expected.clone();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut nonce = vec![0u8; 12];
        let mut wire = Vec::with_capacity(expected_server.len() + 512);
        for (idx, chunk) in expected_server.chunks(chunk_size).enumerate() {
            if idx == 1 {
                // Valid zero-length chunk between payload chunks.
                peer_send
                    .seal_into(&nonce, &0u16.to_be_bytes(), &mut wire)
                    .unwrap();
                increment_nonce(&mut nonce);
                peer_send.seal_into(&nonce, &[], &mut wire).unwrap();
                increment_nonce(&mut nonce);
            }
            peer_send
                .seal_into(&nonce, &(chunk.len() as u16).to_be_bytes(), &mut wire)
                .unwrap();
            increment_nonce(&mut nonce);
            peer_send.seal_into(&nonce, chunk, &mut wire).unwrap();
            increment_nonce(&mut nonce);
        }
        // Fragment first chunk across length + payload boundaries, then send bulk.
        let mut off = 0usize;
        for step in [7usize, 11, 500, 10_000, wire.len()] {
            if off >= wire.len() {
                break;
            }
            let end = (off + step).min(wire.len());
            sock.write_all(&wire[off..end]).await.unwrap();
            off = end;
            tokio::task::yield_now().await;
        }
        sock.shutdown().await.unwrap();
    });

    let client = TcpStream::connect(addr).await.unwrap();
    let mut stream = legacy_stream(client, send_cipher, recv_cipher);
    stream.is_2022 = true;
    let mut got = Vec::with_capacity(expected.len());
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = stream.read(&mut buf).await.unwrap();
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
    }
    assert_eq!(got, expected);
    server.await.unwrap();

    // 2. Truncated EOF mid-length header and mid-payload must both return UnexpectedEof.
    for truncate_at in [9usize, 18 + 500] {
        let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let (send2, recv2) = ciphers(&master, &c2s_salt, &s2c_salt);
        let (_, peer_send2) = ciphers(&master, &c2s_salt, &s2c_salt);
        let server2 = tokio::spawn(async move {
            let (mut sock, _) = listener2.accept().await.unwrap();
            let mut nonce = vec![0u8; 12];
            let mut wire = Vec::new();
            let payload = vec![0x42u8; 2048];
            peer_send2
                .seal_into(&nonce, &(payload.len() as u16).to_be_bytes(), &mut wire)
                .unwrap();
            increment_nonce(&mut nonce);
            peer_send2.seal_into(&nonce, &payload, &mut wire).unwrap();
            increment_nonce(&mut nonce);
            sock.write_all(&wire[..truncate_at]).await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let client2 = TcpStream::connect(addr2).await.unwrap();
        let mut stream2 = legacy_stream(client2, send2, recv2);
        stream2.is_2022 = true;
        let mut buf2 = vec![0u8; 256 * 1024];
        let err = stream2.read(&mut buf2).await.unwrap_err();
        assert_eq!(
            err.kind(),
            io::ErrorKind::UnexpectedEof,
            "truncate_at={truncate_at}"
        );
        server2.await.unwrap();
    }
}

#[test]
fn poll_read_coalesces_bulk_chunks_and_preserves_trailing_errors() {
    use std::collections::VecDeque;
    use std::task::{Context, Poll};

    struct ScriptedRead {
        reads: VecDeque<Poll<io::Result<Vec<u8>>>>,
    }

    impl AsyncRead for ScriptedRead {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            match self.reads.pop_front() {
                None => Poll::Ready(Ok(())),
                Some(Poll::Pending) => Poll::Pending,
                Some(Poll::Ready(Err(e))) => Poll::Ready(Err(e)),
                Some(Poll::Ready(Ok(mut chunk))) => {
                    let take = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk[..take]);
                    if take < chunk.len() {
                        self.reads
                            .push_front(Poll::Ready(Ok(chunk.split_off(take))));
                    }
                    Poll::Ready(Ok(()))
                }
            }
        }
    }

    impl AsyncWrite for ScriptedRead {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl SsTransport for ScriptedRead {
        type Read = Self;
        type Write = tokio::io::Sink;

        fn into_parts(
            self,
        ) -> (
            Self::Read,
            Self::Write,
            crate::transport_quality::tcp::TcpPressure,
        ) {
            (
                self,
                tokio::io::sink(),
                crate::transport_quality::tcp::TcpPressure::default(),
            )
        }

        fn socket(_: &Self::Write) -> Option<&TcpStream> {
            None
        }
    }

    let seal_seq = |cipher: &AeadCipher, parts: &[&[u8]]| -> Vec<Vec<u8>> {
        let mut nonce = vec![0u8; 12];
        parts
            .iter()
            .map(|p| {
                let mut wire = Vec::new();
                cipher
                    .seal_into(&nonce, &(p.len() as u16).to_be_bytes(), &mut wire)
                    .unwrap();
                increment_nonce(&mut nonce);
                cipher.seal_into(&nonce, p, &mut wire).unwrap();
                increment_nonce(&mut nonce);
                wire
            })
            .collect()
    };

    let conf = CipherConf::for_method(METHOD).unwrap();
    let master = ShadowsocksHandler::master_key(PASSWORD, conf.key_len);
    let mut cx = Context::from_waker(std::task::Waker::noop());

    // 1. Legacy copy_direct coalesces two 16,383-byte chunks and surfaces a trailing error after progress.
    let (send1, recv1) = ciphers(&master, &[1; 16], &[2; 16]);
    let (_, peer1) = ciphers(&master, &[1; 16], &[2; 16]);
    let p1 = vec![0x11u8; CHUNK_MAX_LEN];
    let p2 = vec![0x22u8; CHUNK_MAX_LEN];
    let p3 = vec![0x33u8; 500];
    let wires = seal_seq(&peer1, &[&p1, &p2, &p3]);
    let mut s1 = SsStream::new(
        ScriptedRead {
            reads: VecDeque::from([
                Poll::Ready(Ok(wires[0].clone())),
                Poll::Ready(Ok(wires[1].clone())),
                Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset))),
            ]),
        },
        send1,
        vec![0u8; 12],
        recv1,
        vec![0u8; 12],
    );
    let mut out1 = vec![0u8; 256 * 1024];
    let mut rb1 = tokio::io::ReadBuf::new(&mut out1);
    assert!(matches!(
        Pin::new(&mut s1).poll_read(&mut cx, &mut rb1),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(rb1.filled().len(), p1.len() + p2.len());
    assert_eq!(&rb1.filled()[..p1.len()], p1.as_slice());
    assert_eq!(&rb1.filled()[p1.len()..], p2.as_slice());
    let mut rb_err = tokio::io::ReadBuf::new(&mut out1);
    assert!(matches!(
        Pin::new(&mut s1).poll_read(&mut cx, &mut rb_err),
        Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::ConnectionReset
    ));

    // Short (<16 KiB) payload returns immediately without polling further reads.
    let (send_short, recv_short) = ciphers(&master, &[3; 16], &[4; 16]);
    let (_, peer_short) = ciphers(&master, &[3; 16], &[4; 16]);
    let short_wire = seal_seq(&peer_short, &[&p3]);
    let mut s_short = SsStream::new(
        ScriptedRead {
            reads: VecDeque::from([
                Poll::Ready(Ok(short_wire[0].clone())),
                Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe))),
            ]),
        },
        send_short,
        vec![0u8; 12],
        recv_short,
        vec![0u8; 12],
    );
    let mut out_short = vec![0u8; 256 * 1024];
    let mut rb_short = tokio::io::ReadBuf::new(&mut out_short);
    assert!(matches!(
        Pin::new(&mut s_short).poll_read(&mut cx, &mut rb_short),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(rb_short.filled(), p3.as_slice());

    // 2. SS-2022 direct path coalesces two 65,535-byte chunks and retains a truncated tail error.
    let (send2, recv2) = ciphers(&master, &[5; 16], &[6; 16]);
    let (_, peer2) = ciphers(&master, &[5; 16], &[6; 16]);
    let c1 = vec![0x44u8; u16::MAX as usize];
    let c2 = vec![0x55u8; u16::MAX as usize];
    let c3 = vec![0x66u8; 100];
    let mut wires2 = seal_seq(&peer2, &[&c1, &c2, &c3]);
    let truncated = wires2[2][..10].to_vec();
    let mut s2 = SsStream::new(
        ScriptedRead {
            reads: VecDeque::from([
                Poll::Ready(Ok(wires2.remove(0))),
                Poll::Ready(Ok(wires2.remove(0))),
                Poll::Ready(Ok(truncated)),
            ]),
        },
        send2,
        vec![0u8; 12],
        recv2,
        vec![0u8; 12],
    );
    s2.is_2022 = true;
    let mut out2 = vec![0u8; 256 * 1024];
    let mut rb2 = tokio::io::ReadBuf::new(&mut out2);
    assert!(matches!(
        Pin::new(&mut s2).poll_read(&mut cx, &mut rb2),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(rb2.filled().len(), c1.len() + c2.len());
    let mut rb2_err = tokio::io::ReadBuf::new(&mut out2);
    assert!(matches!(
        Pin::new(&mut s2).poll_read(&mut cx, &mut rb2_err),
        Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::UnexpectedEof
    ));
    let mut rb2_after = tokio::io::ReadBuf::new(&mut out2);
    assert!(matches!(
        Pin::new(&mut s2).poll_read(&mut cx, &mut rb2_after),
        Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::BrokenPipe
    ));

    // 3. Deferred decryption failure leaves the stream permanently failed.
    let (send3, recv3) = ciphers(&master, &[7; 16], &[8; 16]);
    let (_, peer3) = ciphers(&master, &[7; 16], &[8; 16]);
    let mut corrupt = seal_seq(&peer3, &[&p1, &p2]);
    let last_idx = corrupt[1].len() - 1;
    corrupt[1][last_idx] ^= 0xff;
    let mut s3 = SsStream::new(
        ScriptedRead {
            reads: VecDeque::from([
                Poll::Ready(Ok(corrupt[0].clone())),
                Poll::Ready(Ok(corrupt[1].clone())),
                Poll::Ready(Ok(wires[2].clone())),
            ]),
        },
        send3,
        vec![0u8; 12],
        recv3,
        vec![0u8; 12],
    );
    let mut out3 = vec![0u8; 256 * 1024];
    let mut rb3 = tokio::io::ReadBuf::new(&mut out3);
    assert!(matches!(
        Pin::new(&mut s3).poll_read(&mut cx, &mut rb3),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(rb3.filled(), p1.as_slice());
    let mut rb3_err = tokio::io::ReadBuf::new(&mut out3);
    assert!(matches!(
        Pin::new(&mut s3).poll_read(&mut cx, &mut rb3_err),
        Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::InvalidData
    ));
    let mut rb3_after = tokio::io::ReadBuf::new(&mut out3);
    assert!(matches!(
        Pin::new(&mut s3).poll_read(&mut cx, &mut rb3_after),
        Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::BrokenPipe
    ));

    // 4. Split 64 KiB SS-2022 chunk across Pending completes in fast path without staging copy.
    let (send4, recv4) = ciphers(&master, &[1; 16], &[2; 16]);
    let (_, peer4) = ciphers(&master, &[1; 16], &[2; 16]);
    let payload: Vec<u8> = (0..65_535usize).map(|i| (i % 251) as u8).collect();
    let wire = seal_seq(&peer4, &[&payload]).remove(0);
    let split_at = 40_000usize;
    let mut s4 = SsStream::new(
        ScriptedRead {
            reads: VecDeque::from([
                Poll::Ready(Ok(wire[..split_at].to_vec())),
                Poll::Pending,
                Poll::Ready(Ok(wire[split_at..].to_vec())),
            ]),
        },
        send4,
        vec![0u8; 12],
        recv4,
        vec![0u8; 12],
    );
    s4.is_2022 = true;
    let mut out4 = vec![0u8; 288 * 1024];
    let mut rb4 = tokio::io::ReadBuf::new(&mut out4);
    assert!(matches!(
        Pin::new(&mut s4).poll_read(&mut cx, &mut rb4),
        Poll::Pending
    ));
    assert_eq!(s4.carry, split_at);
    assert_eq!(s4.recv_pending_len, Some(payload.len() as u16));
    let mut rb4_next = tokio::io::ReadBuf::new(&mut out4);
    assert!(matches!(
        Pin::new(&mut s4).poll_read(&mut cx, &mut rb4_next),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(rb4_next.filled(), payload.as_slice());
    assert_eq!(s4.carry, 0);
    assert_eq!(s4.plain_start, s4.plain_end);
}
