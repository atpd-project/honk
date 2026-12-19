//! HTTPUpgrade and HTTP/1.1 / HTTP/2 stream transport wrappers.

use std::sync::Arc;

use honk_adapter::AsyncReadWrite;
use honk_config::node::Node;

use super::{bracket_ipv6_host, encode_uri_path};

/// Upgrade an already-connected stream via V2Ray/sing-box HTTPUpgrade (`101`),
/// then pass the raw TCP/TLS byte stream directly to the inner protocol.
pub async fn wrap_httpupgrade(
    node: &Node,
    mut stream: Box<dyn AsyncReadWrite>,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    use tokio::io::AsyncWriteExt;

    let transport = node.transport().unwrap();
    let ws_path = transport.ws_path.as_deref().unwrap_or("/");
    let slash = if ws_path.starts_with('/') { "" } else { "/" };
    let target = format!("{slash}{ws_path}");
    let encoded_target = encode_uri_path(&target);
    let host = bracket_ipv6_host(node.host(), false);
    let ws_host = transport
        .ws_host
        .as_deref()
        .filter(|name| !name.is_empty())
        .map_or(host, |name| bracket_ipv6_host(name, false));

    let mut req = format!(
        "GET {encoded_target} HTTP/1.1\r\nHost: {ws_host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
    );
    for (name, value) in &transport.ws_headers {
        anyhow::ensure!(
            !name.contains(['\r', '\n']) && !value.contains(['\r', '\n']),
            "HTTPUpgrade header contains CR/LF"
        );
        req.push_str(name);
        req.push_str(": ");
        req.push_str(value);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let head = crate::stream::read_http1_head(&mut stream, "HTTPUpgrade").await?;
    anyhow::ensure!(
        head.status_code == 101,
        "HTTPUpgrade unexpected status: {}",
        head.status_line
    );
    let mut has_conn_upgrade = false;
    let mut has_upgrade_ws = false;
    for line in &head.header_lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("connection") {
            has_conn_upgrade |= value
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"));
        } else if name.eq_ignore_ascii_case("upgrade") {
            has_upgrade_ws |= value
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("websocket"));
        }
    }
    anyhow::ensure!(
        has_conn_upgrade && has_upgrade_ws,
        "HTTPUpgrade response missing Upgrade: websocket / Connection: Upgrade"
    );

    Ok(Box::new(crate::stream::PrependStream {
        head: head.trailing,
        inner: stream,
    }))
}

/// Upgrade an already-connected TCP/TLS stream via V2Ray HTTP/1.1 or HTTP/2 stream transport.
pub async fn wrap_http(
    node: &Node,
    mut stream: Box<dyn AsyncReadWrite>,
    alpn: Option<&[u8]>,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    use tokio::io::AsyncWriteExt;

    let transport = node.transport().unwrap();
    let method = transport.http_method.as_deref().unwrap_or("PUT");
    let raw_path = transport.ws_path.as_deref().unwrap_or("/");
    let slash = if raw_path.starts_with('/') { "" } else { "/" };
    let target = format!("{slash}{raw_path}");
    let encoded_target = encode_uri_path(&target).to_string();
    let default_host = bracket_ipv6_host(node.host(), false);
    let authority = transport
        .ws_host
        .as_deref()
        .filter(|name| !name.is_empty())
        .map_or(default_host, |name| bracket_ipv6_host(name, false));

    let tls_enabled = node.tls().is_some_and(|t| t.enabled);
    let use_h2 = alpn == Some(b"h2")
        || (alpn.is_none()
            && node
                .tls()
                .is_some_and(|t| t.enabled && t.alpn.iter().any(|a| a == "h2")));

    if use_h2 {
        let (tracked, flush_state) = crate::h2_connect::H2FlushTrackIo::new(stream);
        let (mut client, connection) = h2::client::handshake(tracked).await?;
        let flush_driver = Arc::clone(&flush_state);
        let driver = crate::tasks::spawn_owned(async move {
            let _guard = crate::h2_connect::H2FlushDriverGuard(flush_driver);
            let _ = connection.await;
        })
        .ok_or_else(|| anyhow::anyhow!("HTTP transport H2 driver task owner is closed"))?;
        let mut abort_guard = crate::tasks::AbortOnDrop(Some(driver));
        futures_util::future::poll_fn(|cx| client.poll_ready(cx)).await?;

        let scheme = if tls_enabled { "https" } else { "http" };
        let uri = format!("{scheme}://{authority}{encoded_target}");
        let mut builder = http::Request::builder()
            .method(method)
            .version(http::Version::HTTP_2)
            .uri(uri.as_str());
        for (name, value) in &transport.ws_headers {
            builder = builder.header(name.as_str(), value.as_str());
        }
        let req = builder.body(()).map_err(anyhow::Error::from)?;
        let (resp_fut, send) = client.send_request(req, false)?;
        let resp = resp_fut.await?;
        anyhow::ensure!(
            resp.status().is_success(),
            "HTTP/2 transport rejected with status {}",
            resp.status().as_u16()
        );
        return Ok(Box::new(crate::h2_connect::H2ConnectStream::new(
            send,
            resp.into_body(),
            Some(flush_state),
            abort_guard.0.take(),
        )));
    }

    let mut req = format!("{method} {encoded_target} HTTP/1.1\r\nHost: {authority}\r\n");
    for (name, value) in &transport.ws_headers {
        anyhow::ensure!(
            !name.contains(['\r', '\n']) && !value.contains(['\r', '\n']),
            "HTTP transport header contains CR/LF"
        );
        req.push_str(name);
        req.push_str(": ");
        req.push_str(value);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let head = crate::stream::read_http1_head(&mut stream, "HTTP transport").await?;
    anyhow::ensure!(
        (200..300).contains(&head.status_code),
        "HTTP transport rejected with status {}",
        head.status_code
    );
    Ok(Box::new(crate::stream::PrependStream {
        head: head.trailing,
        inner: stream,
    }))
}
