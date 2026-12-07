//! Sudoku 4x4 grid byte-masking transport wrapper (`sudoku_mask`).

mod codec;
mod go_rng;
mod layout;
mod stream;
mod table;

use std::{fmt, io, sync::Arc};

use honk_config::node::SudokuMaskOptions;

use self::{layout::Layout, stream::SudokuStream, table::Mapping};
use crate::proxy::AsyncReadWrite;

pub(crate) struct Prepared {
    mapping: Mapping,
    layouts: Vec<Layout>,
    classic_alphabet: Option<layout::ClassicAlphabet>,
    padding_min: u8,
    padding_max: u8,
}

impl fmt::Debug for Prepared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SudokuMask")
            .field("layouts", &self.layouts.len())
            .field("padding_min", &self.padding_min)
            .field("padding_max", &self.padding_max)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Role {
    Client,
    #[allow(dead_code)]
    Server,
}

pub(crate) fn prepare(options: &SudokuMaskOptions) -> io::Result<Arc<Prepared>> {
    let layouts = build_layouts(options)?;
    let padding_min = options.padding_min.min(100) as u8;
    let padding_max = options.padding_max.min(100).max(padding_min.into()) as u8;
    Ok(Arc::new(Prepared {
        mapping: Mapping::new(&options.password),
        classic_alphabet: layout::ClassicAlphabet::for_layouts(&layouts),
        layouts,
        padding_min,
        padding_max,
    }))
}

pub(crate) fn wrap_client_stream(
    options: &SudokuMaskOptions,
    inner: Box<dyn AsyncReadWrite>,
) -> io::Result<Box<dyn AsyncReadWrite>> {
    let prepared = prepare(options)?;
    Ok(Box::new(SudokuStream::new(inner, prepared, Role::Client)))
}

pub(crate) fn wrap_if_configured(
    node: &honk_config::node::Node,
    inner: Box<dyn AsyncReadWrite>,
) -> io::Result<Box<dyn AsyncReadWrite>> {
    match node.sudoku_mask() {
        Some(options) => wrap_client_stream(options, inner),
        None => Ok(inner),
    }
}

fn build_layouts(options: &SudokuMaskOptions) -> io::Result<Vec<Layout>> {
    match options.ascii.trim().to_ascii_lowercase().as_str() {
        "ascii" | "prefer_ascii" => return Ok(vec![Layout::ascii()]),
        "" | "entropy" | "prefer_entropy" => {}
        _ => return Err(invalid("invalid sudoku ascii mode")),
    }
    let single = options.custom_table.clone().unwrap_or_default();
    let patterns = if options.custom_tables.is_empty() {
        std::slice::from_ref(&single)
    } else {
        &options.custom_tables
    };
    let mut seen = Vec::new();
    let mut layouts = Vec::new();
    for pattern in patterns {
        let normalized = pattern.trim().to_ascii_lowercase().replace(' ', "");
        if seen.contains(&normalized) {
            continue;
        }
        layouts.push(if normalized.is_empty() {
            Layout::entropy()
        } else {
            Layout::custom(&normalized)?
        });
        seen.push(normalized);
    }
    if layouts.is_empty() {
        layouts.push(Layout::entropy());
    }
    Ok(layouts)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn classic_alphabet_and_custom_layouts_validate_cleanly() {
        let ascii = prepare(&SudokuMaskOptions {
            ascii: "prefer_ascii".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(ascii.classic_alphabet, Some(layout::ClassicAlphabet::Ascii));

        let custom = prepare(&SudokuMaskOptions {
            password: "pw".into(),
            custom_tables: vec!["xpxvvpvv".into(), "xpvxvpvv".into()],
            ..Default::default()
        })
        .unwrap();
        assert_eq!(custom.layouts.len(), 2);
        assert_eq!(custom.classic_alphabet, None);

        assert!(
            prepare(&SudokuMaskOptions {
                custom_table: Some("invalid".into()),
                ..Default::default()
            })
            .is_err()
        );
    }

    #[tokio::test]
    async fn sudoku_stream_round_trips_ascii_entropy_and_custom_tables() {
        let configs = [
            SudokuMaskOptions {
                password: "test-password".into(),
                ascii: "prefer_ascii".into(),
                padding_min: 5,
                padding_max: 15,
                ..Default::default()
            },
            SudokuMaskOptions {
                password: "test-password".into(),
                ascii: "prefer_entropy".into(),
                padding_min: 10,
                padding_max: 25,
                ..Default::default()
            },
            SudokuMaskOptions {
                password: "rot-password".into(),
                custom_tables: vec!["xpxvvpvv".into(), "pxvxpvvv".into()],
                padding_min: 0,
                padding_max: 20,
                ..Default::default()
            },
        ];

        for cfg in configs {
            let prepared = prepare(&cfg).unwrap();
            let (client_io, server_io) = tokio::io::duplex(128 * 1024);
            let mut client = SudokuStream::new(Box::new(client_io), prepared.clone(), Role::Client);
            let mut server = SudokuStream::new(Box::new(server_io), prepared, Role::Server);

            let outbound_msg: Vec<u8> = (0..12_000).map(|i| (i % 251) as u8).collect();
            let inbound_msg: Vec<u8> = (0..12_000).map(|i| ((i * 7) % 256) as u8).collect();
            let expected_out = outbound_msg.clone();
            let server_in = inbound_msg.clone();

            let srv = tokio::spawn(async move {
                let mut got = vec![0u8; expected_out.len()];
                server.read_exact(&mut got).await.unwrap();
                assert_eq!(got, expected_out);
                server.write_all(&server_in).await.unwrap();
                server.flush().await.unwrap();
                server.shutdown().await.unwrap();
            });

            client.write_all(&outbound_msg).await.unwrap();
            client.flush().await.unwrap();
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, inbound_msg);
            srv.await.unwrap();
        }
    }

    #[tokio::test]
    async fn sudoku_server_rejects_corrupted_hint_tuple() {
        let prepared = prepare(&SudokuMaskOptions {
            password: "pw".into(),
            ascii: "ascii".into(),
            ..Default::default()
        })
        .unwrap();
        let (mut raw, server_io) = tokio::io::duplex(1024);
        let mut server = SudokuStream::new(Box::new(server_io), prepared, Role::Server);
        // Repeating the exact same hint byte 4 times produces an ambiguous/invalid tuple.
        raw.write_all(b"@@@@").await.unwrap();
        raw.flush().await.unwrap();
        let mut out = [0u8; 8];
        let err = server.read(&mut out).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn trojan_tcp_dial_wraps_connection_with_sudoku_mask() {
        use crate::proxy::TcpOutbound;
        use honk_config::node::{Node, OutboundConfig, StreamTransportOptions, TrojanConfig};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mask_cfg = SudokuMaskOptions {
            password: "trojan-mask".into(),
            ascii: "ascii".into(),
            padding_min: 5,
            padding_max: 10,
            ..Default::default()
        };
        let prepared = prepare(&mask_cfg).unwrap();
        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut masked = SudokuStream::new(Box::new(tcp), prepared, Role::Server);
            // Trojan sends SHA224(password) (56 hex chars) + CRLF + command header.
            let mut head = [0u8; 64];
            let n = masked.read(&mut head).await.unwrap();
            assert!(n >= 58);
            assert_eq!(&head[56..58], b"\r\n");
            masked.write_all(b"masked-reply").await.unwrap();
            masked.flush().await.unwrap();
        });

        let mut node = Node {
            name: "trojan-sudoku".into(),
            address: addr.to_string(),
            host: "127.0.0.1".into(),
            port: addr.port(),
            outbound: OutboundConfig::Trojan(TrojanConfig {
                password: Some("trojan-pw".into()),
                transport: StreamTransportOptions {
                    transport: "tcp".into(),
                    sudoku_mask: Some(mask_cfg),
                    ..Default::default()
                },
                ..Default::default()
            }),
            ..Default::default()
        };
        node.id = node.derive_id();
        let target = "127.0.0.1:80".parse().unwrap();
        let mut ps = crate::proxy::trojan::TrojanHandler::new()
            .dial(&node, target, None, std::time::Duration::from_secs(5))
            .await
            .unwrap();
        let mut reply = [0u8; 12];
        ps.stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"masked-reply");
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn socks5_http_and_snell_tcp_dial_wrap_connection_with_sudoku_mask() {
        use crate::proxy::TcpOutbound;
        use crate::proxy::snell::protocol::{COMMAND_CONNECT, HEADER_VERSION, RESPONSE_TUNNEL};
        use crate::proxy::snell::v4::V4Conn;
        use honk_config::node::{HttpConfig, Node, OutboundConfig, SnellConfig, Socks5Config};

        let mask_cfg = SudokuMaskOptions {
            password: "tcp-mask-secret".into(),
            ascii: "ascii".into(),
            padding_min: 3,
            padding_max: 6,
            ..Default::default()
        };
        let prepared = prepare(&mask_cfg).unwrap();
        let target: std::net::SocketAddr = "127.0.0.1:80".parse().unwrap();

        // 1. SOCKS5 + sudoku_mask
        let s5_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let s5_addr = s5_listener.local_addr().unwrap();
        let s5_prep = Arc::clone(&prepared);
        let s5_server = tokio::spawn(async move {
            let (tcp, _) = s5_listener.accept().await.unwrap();
            let mut masked = SudokuStream::new(Box::new(tcp), s5_prep, Role::Server);
            let mut greeting = [0u8; 3];
            masked.read_exact(&mut greeting).await.unwrap();
            assert_eq!(&greeting, &[0x05, 0x01, 0x00]);
            masked.write_all(&[0x05, 0x00]).await.unwrap();
            masked.flush().await.unwrap();
            let mut req = [0u8; 10];
            masked.read_exact(&mut req).await.unwrap();
            assert_eq!(&req[..4], &[0x05, 0x01, 0x00, 0x01]);
            masked
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            masked.flush().await.unwrap();
            let mut msg = [0u8; 4];
            masked.read_exact(&mut msg).await.unwrap();
            assert_eq!(&msg, b"ping");
            masked.write_all(b"s5ok").await.unwrap();
            masked.flush().await.unwrap();
        });
        let s5_node = Node {
            name: "s5-sudoku".into(),
            address: s5_addr.to_string(),
            host: "127.0.0.1".into(),
            port: s5_addr.port(),
            outbound: OutboundConfig::Socks5(Socks5Config {
                sudoku_mask: Some(mask_cfg.clone()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut s5_ps = crate::proxy::socks5::Socks5Handler::new()
            .dial(&s5_node, target, None, std::time::Duration::from_secs(5))
            .await
            .unwrap();
        s5_ps.stream.write_all(b"ping").await.unwrap();
        s5_ps.stream.flush().await.unwrap();
        let mut s5_reply = [0u8; 4];
        s5_ps.stream.read_exact(&mut s5_reply).await.unwrap();
        assert_eq!(&s5_reply, b"s5ok");
        s5_server.await.unwrap();

        // 2. HTTP CONNECT + sudoku_mask
        let http_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr = http_listener.local_addr().unwrap();
        let http_prep = Arc::clone(&prepared);
        let http_server = tokio::spawn(async move {
            let (tcp, _) = http_listener.accept().await.unwrap();
            let mut masked = SudokuStream::new(Box::new(tcp), http_prep, Role::Server);
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                masked.read_exact(&mut byte).await.unwrap();
                head.push(byte[0]);
            }
            assert!(
                std::str::from_utf8(&head)
                    .unwrap()
                    .starts_with("CONNECT 127.0.0.1:80 HTTP/1.1\r\n")
            );
            masked
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            masked.flush().await.unwrap();
            let mut msg = [0u8; 4];
            masked.read_exact(&mut msg).await.unwrap();
            assert_eq!(&msg, b"ping");
            masked.write_all(b"htok").await.unwrap();
            masked.flush().await.unwrap();
        });
        let http_node = Node {
            name: "http-sudoku".into(),
            address: http_addr.to_string(),
            host: "127.0.0.1".into(),
            port: http_addr.port(),
            outbound: OutboundConfig::Http(HttpConfig {
                sudoku_mask: Some(mask_cfg.clone()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut http_ps = crate::proxy::http::HttpProxyHandler::new()
            .dial(&http_node, target, None, std::time::Duration::from_secs(5))
            .await
            .unwrap();
        http_ps.stream.write_all(b"ping").await.unwrap();
        http_ps.stream.flush().await.unwrap();
        let mut http_reply = [0u8; 4];
        http_ps.stream.read_exact(&mut http_reply).await.unwrap();
        assert_eq!(&http_reply, b"htok");
        http_server.await.unwrap();

        // 3. Snell v4 + sudoku_mask
        let snell_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let snell_addr = snell_listener.local_addr().unwrap();
        let snell_prep = prepared;
        let snell_server = tokio::spawn(async move {
            let (tcp, _) = snell_listener.accept().await.unwrap();
            let masked = SudokuStream::new(Box::new(tcp), snell_prep, Role::Server);
            let mut conn = V4Conn::new(masked, Arc::from(b"snell-secret".as_slice()));
            let mut prefix = [0u8; 4];
            conn.read_exact(&mut prefix).await.unwrap();
            assert_eq!(prefix[0], HEADER_VERSION);
            assert_eq!(prefix[1], COMMAND_CONNECT);
            assert_eq!(prefix[2], 0);
            let mut host_port = vec![0u8; usize::from(prefix[3]) + 2];
            conn.read_exact(&mut host_port).await.unwrap();
            conn.write_all(&[RESPONSE_TUNNEL]).await.unwrap();
            conn.flush().await.unwrap();
            let mut msg = [0u8; 4];
            conn.read_exact(&mut msg).await.unwrap();
            assert_eq!(&msg, b"snll");
            conn.write_all(b"snok").await.unwrap();
            conn.flush().await.unwrap();
        });
        let snell_node = Node {
            name: "snell-sudoku".into(),
            address: snell_addr.to_string(),
            host: "127.0.0.1".into(),
            port: snell_addr.port(),
            outbound: OutboundConfig::Snell(SnellConfig {
                psk: Some("snell-secret".into()),
                version: Some(4),
                sudoku_mask: Some(mask_cfg),
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut snell_ps = crate::proxy::snell::SnellHandler::new()
            .dial(&snell_node, target, None, std::time::Duration::from_secs(5))
            .await
            .unwrap();
        snell_ps.stream.write_all(b"snll").await.unwrap();
        snell_ps.stream.flush().await.unwrap();
        let mut snell_reply = [0u8; 4];
        snell_ps.stream.read_exact(&mut snell_reply).await.unwrap();
        assert_eq!(&snell_reply, b"snok");
        snell_server.await.unwrap();
    }
}
