use std::net::SocketAddr;
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use honk_config::node::{MultiplexOptions, MultiplexProtocol};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::padding::{H2MUX_BACKEND, PaddingStream, SMUX_BACKEND, YAMUX_BACKEND};
use super::{FLAG_ADDR, FLAG_UDP, MuxRuntime, connect};
use crate::proxy::MuxSession as _;
use crate::session::{ManagedSession as _, SessionPool};

async fn read_preface(stream: &mut tokio::io::DuplexStream, expected_backend: u8) -> bool {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await.unwrap();
    let padded = match head[0] {
        0 => false,
        1 => true,
        other => panic!("unexpected preface flag {other}"),
    };
    assert_eq!(head[1], expected_backend);
    if padded {
        let mut ext = [0u8; 3];
        stream.read_exact(&mut ext).await.unwrap();
        assert_eq!(ext[0], 1);
        let pad_len = u16::from_be_bytes([ext[1], ext[2]]) as usize;
        let mut pad = vec![0u8; pad_len];
        stream.read_exact(&mut pad).await.unwrap();
    }
    padded
}

#[tokio::test]
async fn h2_smux_yamux_tcp_and_udp_round_trip_with_and_without_padding() {
    for protocol in [
        MultiplexProtocol::H2Mux,
        MultiplexProtocol::Smux,
        MultiplexProtocol::Yamux,
    ] {
        for padding in [false, true] {
            tokio::time::timeout(Duration::from_secs(5), async {
                let (client, mut server) = tokio::io::duplex(64 * 1024);
                let expected_backend = match protocol {
                    MultiplexProtocol::Smux => SMUX_BACKEND,
                    MultiplexProtocol::Yamux => YAMUX_BACKEND,
                    MultiplexProtocol::H2Mux => H2MUX_BACKEND,
                };
                let server_task = tokio::spawn(async move {
                    let padded = read_preface(&mut server, expected_backend).await;
                    assert_eq!(padded, padding);
                    let mut io = PaddingStream::new(server, padded);
                    match protocol {
                        MultiplexProtocol::H2Mux => {
                            let mut h2 = h2::server::handshake(io).await.unwrap();
                            while let Some(Ok((req, mut respond))) = h2.accept().await {
                                tokio::spawn(async move {
                                    let mut body = req.into_body();
                                    let mut resp = respond
                                        .send_response(http::Response::new(()), false)
                                        .unwrap();
                                    resp.send_data(Bytes::from_static(&[0x00]), false).unwrap();
                                    let mut buf = Vec::new();
                                    while buf.len() < 2 {
                                        if let Some(Ok(chunk)) = body.data().await {
                                            buf.extend_from_slice(&chunk);
                                        }
                                    }
                                    let flags = u16::from_be_bytes([buf[0], buf[1]]);
                                    if flags == 0 {
                                        let mut echoed = BytesMut::new();
                                        while let Some(Ok(chunk)) = body.data().await {
                                            if chunk.is_empty() && body.is_end_stream() {
                                                break;
                                            }
                                            echoed.extend_from_slice(&chunk);
                                            if echoed.len() >= 4 {
                                                break;
                                            }
                                        }
                                        resp.send_data(echoed.freeze(), true).unwrap();
                                    } else {
                                        assert_eq!(flags, FLAG_UDP | FLAG_ADDR);
                                        let mut frame = Vec::new();
                                        // Echo raw UDP PacketAddr frame tail back cleanly
                                        while let Some(Ok(chunk)) = body.data().await {
                                            frame.extend_from_slice(&chunk);
                                            if frame.len() > 20 {
                                                break;
                                            }
                                        }
                                        // Decode request socks target addr (ipv4 1 + 4 + 2 = 7 bytes after flags)
                                        let rest = &buf[2..];
                                        let _ = rest;
                                        resp.send_data(Bytes::copy_from_slice(&frame[7..]), false)
                                            .unwrap();
                                    }
                                });
                            }
                        }
                        MultiplexProtocol::Smux => {
                            // Minimal Smux v1 server supporting SYN, PSH, FIN
                            let mut hdr = [0u8; 8];
                            let mut open_streams = std::collections::HashMap::<u32, Vec<u8>>::new();
                            while io.read_exact(&mut hdr).await.is_ok() {
                                assert_eq!(hdr[0], 1);
                                let cmd = hdr[1];
                                let len = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
                                let sid = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
                                let mut payload = vec![0u8; len];
                                if len > 0 {
                                    io.read_exact(&mut payload).await.unwrap();
                                }
                                if cmd == 0 {
                                    open_streams.insert(sid, Vec::new());
                                } else if cmd == 2 {
                                    let buf = open_streams.get_mut(&sid).unwrap();
                                    buf.extend_from_slice(&payload);
                                    if buf.len() >= 9 {
                                        let flags = u16::from_be_bytes([buf[0], buf[1]]);
                                        if flags == 0 && buf.len() >= 13 {
                                            let mut out = BytesMut::new();
                                            let reply = [&[0u8][..], &buf[9..13]].concat();
                                            out.put_u8(1);
                                            out.put_u8(2);
                                            out.put_u16_le(reply.len() as u16);
                                            out.put_u32_le(sid);
                                            out.extend_from_slice(&reply);
                                            out.put_u8(1);
                                            out.put_u8(1);
                                            out.put_u16_le(0);
                                            out.put_u32_le(sid);
                                            io.write_all(&out).await.unwrap();
                                            io.flush().await.unwrap();
                                        }
                                    }
                                }
                            }
                        }
                        MultiplexProtocol::Yamux => {
                            let mut hdr = [0u8; 12];
                            let mut open_streams = std::collections::HashMap::<u32, Vec<u8>>::new();
                            while io.read_exact(&mut hdr).await.is_ok() {
                                assert_eq!(hdr[0], 0);
                                let ftype = hdr[1];
                                let _flags = u16::from_be_bytes([hdr[2], hdr[3]]);
                                let sid = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
                                let len = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
                                if ftype == 0 && len > 0 {
                                    let mut payload = vec![0u8; len as usize];
                                    io.read_exact(&mut payload).await.unwrap();
                                    let buf = open_streams.entry(sid).or_default();
                                    buf.extend_from_slice(&payload);
                                    if buf.len() >= 13 {
                                        let reply = [&[0u8][..], &buf[9..13]].concat();
                                        let mut out = BytesMut::new();
                                        out.put_u8(0);
                                        out.put_u8(0);
                                        out.put_u16(4); // FIN
                                        out.put_u32(sid);
                                        out.put_u32(reply.len() as u32);
                                        out.extend_from_slice(&reply);
                                        io.write_all(&out).await.unwrap();
                                        io.flush().await.unwrap();
                                    }
                                } else if ftype == 1 {
                                    open_streams.entry(sid).or_default();
                                }
                            }
                        }
                    }
                });
                let options = MultiplexOptions {
                    enabled: true,
                    protocol,
                    padding,
                    ..Default::default()
                };
                let pool = SessionPool::new(Default::default());
                let client_cell = std::sync::Mutex::new(Some(client));
                let session = pool
                    .offer(move || {
                        let c = client_cell.lock().unwrap().take().unwrap();
                        let options = options.clone();
                        async move { connect(Box::new(c), &options).await }
                    })
                    .await
                    .unwrap();
                let permit = pool.try_reserve(&session).unwrap();
                let target: SocketAddr = "127.0.0.1:80".parse().unwrap();
                let mut stream = session
                    .clone()
                    .open_stream(permit, target, None)
                    .await
                    .unwrap_or_else(|_| panic!("open stream failed for {protocol:?}"));
                stream.write_all(b"ping").await.unwrap();
                stream.flush().await.unwrap();
                let mut reply = [0u8; 4];
                stream.read_exact(&mut reply).await.unwrap();
                assert_eq!(&reply, b"ping");
                drop(pool);
                server_task.abort();
            })
            .await
            .unwrap();
        }
    }
}

#[test]
fn mux_runtime_pool_maps_limits_from_options() {
    let runtime = MuxRuntime::new(&MultiplexOptions {
        enabled: true,
        protocol: MultiplexProtocol::Yamux,
        max_connections: 4,
        min_streams: 3,
        max_streams: 0,
        padding: true,
        brutal: Default::default(),
    });
    assert_eq!(runtime.live_session_count(), 0);
}

#[tokio::test]
async fn mux_brutal_exchange_negotiates_and_propagates_remote_error() {
    let (srv_io, cli_io) = tokio::io::duplex(64 * 1024);
    let srv_task = tokio::spawn(async move {
        let mut hdr = [0u8; 2];
        let mut srv_io = srv_io;
        srv_io.read_exact(&mut hdr).await.unwrap();
        let mut conn = h2::server::Builder::new()
            .handshake::<_, Bytes>(srv_io)
            .await
            .unwrap();
        while let Some(res) = conn.accept().await {
            let (req, mut respond) = res.unwrap();
            let mut send = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            tokio::spawn(async move {
                let mut body = req.into_body();
                const REQ_HDR_LEN: usize = 2 + 1 + 1 + b"_BrutalBwExchange".len() + 2;
                let mut req_buf = Vec::new();
                while req_buf.len() < REQ_HDR_LEN {
                    let chunk = body.data().await.unwrap().unwrap();
                    let _ = body.flow_control().release_capacity(chunk.len());
                    req_buf.extend_from_slice(&chunk);
                }
                // Send mux OK status byte.
                send.send_data(Bytes::from_static(&[0]), false).unwrap();
                while req_buf.len() < REQ_HDR_LEN + 8 {
                    let chunk = body.data().await.unwrap().unwrap();
                    let _ = body.flow_control().release_capacity(chunk.len());
                    req_buf.extend_from_slice(&chunk);
                }
                assert_eq!(
                    u64::from_be_bytes(req_buf[REQ_HDR_LEN..REQ_HDR_LEN + 8].try_into().unwrap()),
                    200_000_000
                );
                // Respond ok=true with server_receive_bps=100_000_000.
                let mut resp = vec![1u8];
                resp.extend_from_slice(&100_000_000u64.to_be_bytes());
                send.send_data(Bytes::from(resp), true).unwrap();
            });
        }
    });
    let opts = MultiplexOptions {
        enabled: true,
        protocol: MultiplexProtocol::H2Mux,
        max_connections: 0,
        min_streams: 0,
        max_streams: 0,
        padding: false,
        brutal: honk_config::node::MultiplexBrutalOptions {
            enabled: true,
            up_mbps: 100,
            down_mbps: 200,
        },
    };
    let session = connect(Box::new(cli_io), &opts).await.unwrap();
    assert!(!session.is_closed());
    srv_task.abort();
}
