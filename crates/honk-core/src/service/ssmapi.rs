//! Shadowsocks Server Management API HTTP service (`services[type="ssmapi"]`).
//!
//! Exposes `/v1/servers`, `/v1/servers/{tag}/users` (`GET`/`PUT`), and
//! `/v1/servers/{tag}/stats` (`?clear=true`) backed by
//! [`honk_inbound::ss_managed::managed_registry`].

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use honk_adapter::{Service, StartStage};
use parking_lot::Mutex;
use serde::Deserialize;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tracing::{debug, info};

const MAX_REQUEST_BYTES: usize = 256 * 1024;

#[derive(Deserialize)]
struct SsmUserSpec {
    name: String,
    password: String,
}

#[derive(Deserialize)]
struct UpdateUsersBody {
    users: Vec<SsmUserSpec>,
}

/// HTTP management server for `managed: true` Shadowsocks inbounds.
pub struct SsmApiService {
    tag: String,
    listen: String,
    secret: String,
    allowed_servers: Arc<HashSet<String>>,
    ready: Arc<AtomicBool>,
    bound_addr: Arc<Mutex<Option<SocketAddr>>>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl SsmApiService {
    pub fn new(
        tag: impl Into<String>,
        listen: impl Into<String>,
        secret: impl Into<String>,
        servers: Vec<String>,
    ) -> Self {
        Self {
            tag: tag.into(),
            listen: listen.into(),
            secret: secret.into(),
            allowed_servers: Arc::new(servers.into_iter().collect()),
            ready: Arc::new(AtomicBool::new(false)),
            bound_addr: Arc::new(Mutex::new(None)),
            task: Mutex::new(None),
        }
    }

    pub fn bound_addr(&self) -> Option<SocketAddr> {
        *self.bound_addr.lock()
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn read_http_request(
    stream: &mut TcpStream,
) -> std::io::Result<Option<(String, String, Vec<(String, String)>, Vec<u8>)>> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > MAX_REQUEST_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "request header too large",
            ));
        }
    };

    let head = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "non-UTF-8 header"))?;
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("").to_owned();
    let target = parts.next().unwrap_or("").to_owned();

    let mut headers = Vec::new();
    let mut content_len = 0usize;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if key == "content-length" {
                content_len = val.parse().unwrap_or(0).min(MAX_REQUEST_BYTES);
            }
            headers.push((key, val));
        }
    }

    let mut body = buf[header_end..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
        if body.len() > MAX_REQUEST_BYTES {
            break;
        }
    }
    body.truncate(content_len);
    Ok(Some((method, target, headers, body)))
}

async fn write_json_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    payload: &serde_json::Value,
) {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes()).await;
    let _ = stream.write_all(&body).await;
    let _ = stream.shutdown().await;
}

async fn handle_client(
    mut stream: TcpStream,
    secret: Arc<str>,
    allowed_servers: Arc<HashSet<String>>,
) {
    let Ok(Some((method, target, headers, body))) = read_http_request(&mut stream).await else {
        return;
    };
    if !secret.is_empty() {
        let expected = format!("Bearer {secret}");
        let got = headers
            .iter()
            .find(|(k, _)| k == "authorization")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        if !constant_time_eq(got.as_bytes(), expected.as_bytes()) {
            write_json_response(
                &mut stream,
                401,
                "Unauthorized",
                &json!({"error": "unauthorized"}),
            )
            .await;
            return;
        }
    }

    let (path, query) = target.split_once('?').unwrap_or((target.as_str(), ""));
    let registry = honk_inbound::ss_managed::managed_registry();

    if method == "GET" && path == "/v1/servers" {
        let servers: Vec<String> = registry
            .list_tags()
            .into_iter()
            .filter(|t| allowed_servers.is_empty() || allowed_servers.contains(t))
            .collect();
        write_json_response(&mut stream, 200, "OK", &json!({"servers": servers})).await;
        return;
    }

    let segments: Vec<&str> = path.trim_matches('/').split('/').collect();
    if segments.len() == 4 && segments[0] == "v1" && segments[1] == "servers" {
        let tag = segments[2];
        if !allowed_servers.is_empty() && !allowed_servers.contains(tag) {
            write_json_response(
                &mut stream,
                404,
                "Not Found",
                &json!({"error": "server not found"}),
            )
            .await;
            return;
        }
        let Some(handle) = registry.get(tag) else {
            write_json_response(
                &mut stream,
                404,
                "Not Found",
                &json!({"error": "managed server not registered"}),
            )
            .await;
            return;
        };
        match (method.as_str(), segments[3]) {
            ("GET", "users") => {
                let users: Vec<serde_json::Value> = handle
                    .users()
                    .into_iter()
                    .map(|(name, _)| json!({"name": name}))
                    .collect();
                write_json_response(&mut stream, 200, "OK", &json!({"users": users})).await;
                return;
            }
            ("PUT", "users") => match serde_json::from_slice::<UpdateUsersBody>(&body) {
                Ok(req) => {
                    let count = req.users.len();
                    let next: Vec<(String, String)> = req
                        .users
                        .into_iter()
                        .map(|u| (u.name, u.password))
                        .collect();
                    handle.update_users(next);
                    write_json_response(&mut stream, 200, "OK", &json!({"updated": count})).await;
                    return;
                }
                Err(err) => {
                    write_json_response(
                        &mut stream,
                        400,
                        "Bad Request",
                        &json!({"error": err.to_string()}),
                    )
                    .await;
                    return;
                }
            },
            ("GET", "stats") => {
                let clear = query
                    .split('&')
                    .any(|kv| kv == "clear=true" || kv == "clear=1");
                let snap = handle.snapshot_traffic(clear);
                let users: serde_json::Map<String, serde_json::Value> = snap
                    .into_iter()
                    .map(|(k, v)| {
                        (
                            k,
                            json!({
                                "uplink_bytes": v.uplink_bytes,
                                "downlink_bytes": v.downlink_bytes,
                                "tcp_sessions": v.tcp_sessions,
                                "udp_sessions": v.udp_sessions,
                            }),
                        )
                    })
                    .collect();
                write_json_response(&mut stream, 200, "OK", &json!({"users": users})).await;
                return;
            }
            _ => {}
        }
    }

    write_json_response(
        &mut stream,
        404,
        "Not Found",
        &json!({"error": "not found"}),
    )
    .await;
}

#[async_trait]
impl Service for SsmApiService {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn kind(&self) -> &'static str {
        "ssmapi"
    }

    fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    async fn start(&self, stage: StartStage) -> anyhow::Result<()> {
        match stage {
            StartStage::Initialize => {
                let addr: SocketAddr = self.listen.parse().map_err(|_| {
                    anyhow::anyhow!("ssmapi '{}': invalid listen '{}'", self.tag, self.listen)
                })?;
                if !addr.ip().is_loopback() && self.secret.is_empty() {
                    anyhow::bail!(
                        "ssmapi '{}': non-loopback listen '{}' requires a non-empty secret",
                        self.tag,
                        self.listen
                    );
                }
                Ok(())
            }
            StartStage::Start => {
                let listener = TcpListener::bind(&self.listen).await?;
                let local = listener.local_addr()?;
                *self.bound_addr.lock() = Some(local);
                info!(service = %self.tag, %local, "ssmapi HTTP server listening");

                let secret: Arc<str> = Arc::from(self.secret.as_str());
                let allowed = Arc::clone(&self.allowed_servers);
                let tag = self.tag.clone();
                let handle = tokio::spawn(async move {
                    loop {
                        match listener.accept().await {
                            Ok((stream, _peer)) => {
                                let secret = Arc::clone(&secret);
                                let allowed = Arc::clone(&allowed);
                                tokio::spawn(handle_client(stream, secret, allowed));
                            }
                            Err(err) => {
                                debug!(service = %tag, error = %err, "ssmapi accept error");
                            }
                        }
                    }
                });
                *self.task.lock() = Some(handle);
                self.ready.store(true, Ordering::Release);
                Ok(())
            }
            StartStage::PostStart | StartStage::Started => Ok(()),
        }
    }

    async fn close(&self) -> anyhow::Result<()> {
        self.ready.store(false, Ordering::Release);
        if let Some(handle) = self.task.lock().take() {
            handle.abort();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn raw_http(addr: SocketAddr, req: &str) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        out
    }

    #[tokio::test]
    async fn ssmapi_updates_users_reads_stats_and_enforces_auth() {
        let handle = Arc::new(honk_inbound::ss_managed::ManagedShadowsocksHandle::new(
            vec![("alice".into(), "pw1".into())],
        ));
        handle.record_tcp_session("alice");
        handle.record_traffic("alice", 512, 2048);
        let tag = "ss-ssm-test";
        honk_inbound::ss_managed::managed_registry().register(tag, Arc::clone(&handle));

        let svc = SsmApiService::new("ssmapi-test", "127.0.0.1:0", "topsecret", vec![tag.into()]);
        for stage in StartStage::ALL {
            svc.start(stage).await.unwrap();
        }
        let addr = svc.bound_addr().unwrap();

        let unauth = raw_http(addr, "GET /v1/servers HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(unauth.starts_with("HTTP/1.1 401"));

        let body = r#"{"users":[{"name":"bob","password":"pw2"}]}"#;
        let put_req = format!(
            "PUT /v1/servers/{tag}/users HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer topsecret\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let put_resp = raw_http(addr, &put_req).await;
        assert!(put_resp.starts_with("HTTP/1.1 200"));
        assert_eq!(handle.users(), vec![("bob".into(), "pw2".into())]);

        let stats_req = format!(
            "GET /v1/servers/{tag}/stats?clear=true HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer topsecret\r\n\r\n"
        );
        let stats_resp = raw_http(addr, &stats_req).await;
        assert!(stats_resp.contains("\"downlink_bytes\":2048"));
        assert!(handle.snapshot_traffic(false).is_empty());

        svc.close().await.unwrap();
        honk_inbound::ss_managed::managed_registry().unregister(tag);
    }
}
