//! `honk-tool tailscale` — inspect and control Tailscale instances.
//!
//! Queries honk's Native API (`/api/v1/x-honk/tailscale*`) for live status,
//! dynamic `exit_node` switching, and on-demand NodeKey re-authentication.
//! `--config <path>` provides an offline read-only fallback that inspects
//! parsed config and `<data_dir>/state/honk.db` public keys only (never printing
//! `auth_key` or private key material).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context as _;
use clap::{Args, Subcommand};
use honk_config::Config;
use honk_provider::state::{TailscalePublicKeySummary, inspect_tailscale_state};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpStream;
use url::Url;

const API_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const API_IO_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

#[derive(Args)]
pub struct TailscaleArgs {
    #[command(subcommand)]
    pub command: TailscaleCommand,
}

#[derive(Args, Clone)]
pub struct NativeApiFlags {
    /// Native API base URL.
    #[arg(long, default_value = "http://127.0.0.1:9080", env = "HONK_NATIVE_API")]
    pub api: String,
    /// Native API Bearer token (overrides HONK_NATIVE_API_SECRET).
    #[arg(long, env = "HONK_NATIVE_API_SECRET", hide_env_values = true)]
    pub secret: Option<String>,
}

#[derive(Subcommand)]
pub enum TailscaleCommand {
    /// Show Tailscale instance status from the Native API, or offline with `--config`.
    Status {
        #[command(flatten)]
        api: NativeApiFlags,
        /// Inspect offline configuration and `<data_dir>/state/honk.db` public keys instead of calling the Native API.
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
        /// Print raw JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Dynamically switch or clear an instance's active `exit_node` via Native API.
    SetExitNode {
        #[command(flatten)]
        api: NativeApiFlags,
        /// Tailscale instance name (`tailscale { <name> { ... } }`).
        name: String,
        /// Exit node selector (MagicDNS name, short name, or tailnet IP).
        exit_node: Option<String>,
        /// Clear the configured exit node.
        #[arg(long, conflicts_with = "exit_node")]
        clear: bool,
        /// Print raw JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Force immediate NodeKey rotation and control-plane re-registration via Native API.
    Reauth {
        #[command(flatten)]
        api: NativeApiFlags,
        /// Tailscale instance name (`tailscale { <name> { ... } }`).
        name: String,
        /// Print raw JSON output.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Serialize)]
struct OfflineInstanceReport {
    name: String,
    control_url: String,
    hostname: Option<String>,
    ephemeral: bool,
    accept_routes: bool,
    exit_node: Option<String>,
    advertise_exit_node: bool,
    advertise_routes: Vec<String>,
    advertise_tags: Vec<String>,
    detour: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    persisted: Option<TailscalePublicKeySummary>,
}

#[derive(Debug, Serialize)]
struct OfflineReport {
    config: String,
    data_dir: String,
    instances: Vec<OfflineInstanceReport>,
}

pub async fn run(args: TailscaleArgs) -> anyhow::Result<()> {
    match args.command {
        TailscaleCommand::Status { api, config, json } => {
            if let Some(config_path) = config {
                let report = build_offline_report(&config_path)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    print!("{}", format_offline_report(&report));
                }
                return Ok(());
            }
            let body = http_json_request(&api, "GET", "/api/v1/x-honk/tailscale", None).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&body)?);
            } else {
                print!("{}", format_live_status(&body));
            }
        }
        TailscaleCommand::SetExitNode {
            api,
            name,
            exit_node,
            clear,
            json,
        } => {
            validate_instance_name(&name)?;
            let target = if clear {
                None
            } else {
                let Some(sel) = exit_node else {
                    anyhow::bail!("provide an <EXIT_NODE> selector or pass --clear");
                };
                Some(sel)
            };
            let path = format!("/api/v1/x-honk/tailscale/{name}/exit-node");
            let payload = json!({ "exit_node": target });
            let body = http_json_request(&api, "PUT", &path, Some(&payload)).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&body)?);
            } else {
                print!("{}", format_single_instance(&body));
            }
        }
        TailscaleCommand::Reauth { api, name, json } => {
            validate_instance_name(&name)?;
            let path = format!("/api/v1/x-honk/tailscale/{name}/reauth");
            let body = http_json_request(&api, "POST", &path, None).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&body)?);
            } else {
                println!(
                    "tailscale '{}': reauth requested ({})",
                    body["name"].as_str().unwrap_or(&name),
                    body["reauth_requested"].as_bool().unwrap_or(false)
                );
            }
        }
    }
    Ok(())
}

fn validate_instance_name(name: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        !name.is_empty()
            && name.len() <= 128
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')),
        "invalid Tailscale instance name '{name}': use ASCII alphanumeric, '-', '_', or '.'"
    );
    Ok(())
}

fn build_offline_report(config_path: &Path) -> anyhow::Result<OfflineReport> {
    let raw = std::fs::read_to_string(config_path)
        .with_context(|| format!("failed to read config {}", config_path.display()))?;
    let cfg = Config::from_json_str(&raw)
        .with_context(|| format!("failed to parse config {}", config_path.display()))?;
    let data_dir = Path::new(&cfg.runtime().data_dir);
    let persisted = inspect_tailscale_state(data_dir)
        .with_context(|| format!("failed to inspect state in {}", data_dir.display()))?;

    let mut instances = Vec::new();
    for ts in cfg.tailscales() {
        let state_entry = persisted.iter().find(|item| item.name == ts.name).cloned();
        instances.push(OfflineInstanceReport {
            name: ts.name.clone(),
            control_url: ts.effective_control_url().to_owned(),
            hostname: ts.hostname.clone(),
            ephemeral: ts.ephemeral,
            accept_routes: ts.accept_routes,
            exit_node: ts.exit_node.clone(),
            advertise_exit_node: ts.advertise_exit_node,
            advertise_routes: ts
                .advertise_routes
                .iter()
                .map(ToString::to_string)
                .collect(),
            advertise_tags: ts.advertise_tags.clone(),
            detour: ts.detour.clone(),
            persisted: state_entry,
        });
    }

    Ok(OfflineReport {
        config: config_path.display().to_string(),
        data_dir: cfg.runtime().data_dir.clone(),
        instances,
    })
}

fn format_offline_report(report: &OfflineReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "config: {} (data_dir: {})",
        report.config, report.data_dir
    );
    if report.instances.is_empty() {
        out.push_str("no tailscale instances configured\n");
        return out;
    }
    for inst in &report.instances {
        let _ = writeln!(
            out,
            "[{}] control={} ephemeral={} accept_routes={}",
            inst.name, inst.control_url, inst.ephemeral, inst.accept_routes
        );
        if let Some(exit) = &inst.exit_node {
            let _ = writeln!(out, "  exit_node: {exit}");
        }
        if !inst.advertise_tags.is_empty() {
            let _ = writeln!(out, "  advertise_tags: {}", inst.advertise_tags.join(", "));
        }
        if !inst.advertise_routes.is_empty() {
            let _ = writeln!(
                out,
                "  advertise_routes: {}",
                inst.advertise_routes.join(", ")
            );
        }
        if let Some(state) = &inst.persisted {
            let _ = writeln!(
                out,
                "  persisted: node_id={} machine={} node={} disco={}",
                state
                    .node_id
                    .map_or_else(|| "none".to_owned(), |id| id.to_string()),
                state.machine_public.as_deref().unwrap_or("none"),
                state.node_public.as_deref().unwrap_or("none"),
                state.disco_public.as_deref().unwrap_or("none"),
            );
        } else {
            out.push_str("  persisted: none\n");
        }
    }
    out
}

fn format_live_status(body: &Value) -> String {
    let Some(instances) = body.get("instances").and_then(Value::as_array) else {
        return format!("{body}\n");
    };
    if instances.is_empty() {
        return "no tailscale instances configured\n".to_owned();
    }
    let mut out = String::new();
    for inst in instances {
        out.push_str(&format_single_instance(inst));
    }
    out
}

fn format_single_instance(inst: &Value) -> String {
    let mut out = String::new();
    let name = inst["name"].as_str().unwrap_or("?");
    let ready = inst["ready"].as_bool().unwrap_or(false);
    let control = inst["control_url"].as_str().unwrap_or("-");
    let _ = writeln!(out, "[{name}] ready={ready} control={control}");

    if let Some(url) = inst["auth_url"].as_str() {
        let _ = writeln!(out, "  auth_url: {url}");
    }
    if let Some(exit) = inst["exit_node"].as_str() {
        let active = inst["exit_node_active"].as_bool().unwrap_or(false);
        let _ = writeln!(out, "  exit_node: {exit} (active={active})");
    }
    let tags = json_str_list(&inst["advertise_tags"]);
    if !tags.is_empty() {
        let _ = writeln!(out, "  advertise_tags: {}", tags.join(", "));
    }
    let self_ips = json_str_list(&inst["self_ips"]);
    if !self_ips.is_empty() {
        let _ = writeln!(out, "  self_ips: {}", self_ips.join(", "));
    }
    let eps = json_str_list(&inst["observed_endpoints"]);
    if !eps.is_empty() {
        let _ = writeln!(out, "  endpoints: {}", eps.join(", "));
    }
    if let Some(peers) = inst["peers"].as_array() {
        let _ = writeln!(out, "  peers ({}):", peers.len());
        for peer in peers {
            let pname = peer["name"].as_str().unwrap_or("?");
            let online = peer["online"].as_bool().unwrap_or(false);
            let route = peer["route"].as_str().unwrap_or("-");
            let rtt = peer["direct_rtt_ms"]
                .as_u64()
                .map_or_else(String::new, |ms| format!(" rtt={ms}ms"));
            let addrs = json_str_list(&peer["addresses"]).join(", ");
            let _ = writeln!(
                out,
                "    - {pname} online={online} route={route}{rtt} [{addrs}]"
            );
        }
    }
    out
}

fn json_str_list(v: &Value) -> Vec<&str> {
    v.as_array()
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

async fn http_json_request(
    api: &NativeApiFlags,
    method: &str,
    path: &str,
    payload: Option<&Value>,
) -> anyhow::Result<Value> {
    let base = Url::parse(api.api.trim_end_matches('/'))
        .with_context(|| format!("invalid Native API URL '{}'", api.api))?;
    anyhow::ensure!(
        base.scheme() == "http",
        "only http:// Native API URLs are supported (got '{}')",
        base.scheme()
    );
    let host_raw = base
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("Native API URL is missing a host"))?;
    let port = base.port_or_known_default().unwrap_or(9080);
    let connect_host = host_raw.trim_start_matches('[').trim_end_matches(']');
    let host_header = format!("{host_raw}:{port}");

    let base_path = base.path().trim_end_matches('/');
    let full_path = if base_path.is_empty() || base_path == "/" {
        path.to_owned()
    } else {
        format!("{base_path}{path}")
    };

    let body_bytes = payload.map(serde_json::to_vec).transpose()?;

    let mut req = format!(
        "{method} {full_path} HTTP/1.1\r\nHost: {host_header}\r\nAccept: application/json\r\nConnection: close\r\n"
    );
    if let Some(secret) = api.secret.as_deref().filter(|s| !s.is_empty()) {
        req.push_str("Authorization: Bearer ");
        req.push_str(secret);
        req.push_str("\r\n");
    }
    if let Some(bytes) = &body_bytes {
        let _ = write!(
            req,
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            bytes.len()
        );
    }
    req.push_str("\r\n");

    let stream = tokio::time::timeout(
        API_CONNECT_TIMEOUT,
        TcpStream::connect((connect_host, port)),
    )
    .await
    .context("timed out connecting to Native API")?
    .with_context(|| format!("failed to connect to Native API at {host_header}"))?;

    let (reader, mut writer) = tokio::io::split(stream);
    tokio::time::timeout(API_IO_TIMEOUT, async {
        writer.write_all(req.as_bytes()).await?;
        if let Some(bytes) = &body_bytes {
            writer.write_all(bytes).await?;
        }
        writer.flush().await?;
        Ok::<(), anyhow::Error>(())
    })
    .await
    .context("timed out writing Native API request")??;

    let mut reader = BufReader::new(reader);
    let (status, is_chunked, raw_body) =
        tokio::time::timeout(API_IO_TIMEOUT, read_http_response(&mut reader))
            .await
            .context("timed out reading Native API response")??;

    let decoded_body = if is_chunked {
        decode_chunked(&raw_body)?
    } else {
        raw_body
    };
    let parsed: Value = serde_json::from_slice(&decoded_body).with_context(|| {
        format!(
            "Native API returned non-JSON HTTP {status}: {}",
            String::from_utf8_lossy(&decoded_body)
        )
    })?;
    if !(200..300).contains(&status) {
        if let Some(err) = parsed.get("error") {
            let code = err["code"].as_str().unwrap_or("error");
            let msg = err["message"].as_str().unwrap_or("request failed");
            anyhow::bail!("Native API HTTP {status} ({code}): {msg}");
        }
        anyhow::bail!("Native API HTTP {status}: {parsed}");
    }
    Ok(parsed)
}

async fn read_http_response<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
) -> anyhow::Result<(u16, bool, Vec<u8>)> {
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    let mut status_parts = line.split_whitespace();
    anyhow::ensure!(
        matches!(status_parts.next(), Some("HTTP/1.0" | "HTTP/1.1")),
        "invalid HTTP status line: {}",
        line.trim_end()
    );
    let code = status_parts
        .next()
        .filter(|s| s.len() == 3)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| anyhow::anyhow!("invalid HTTP status code"))?;

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut header_bytes = 0usize;
    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        anyhow::ensure!(n != 0, "incomplete HTTP response headers");
        header_bytes += n;
        anyhow::ensure!(header_bytes <= 16 * 1024, "HTTP response headers too large");
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((name, val)) = line.split_once(':') {
            let name_lower = name.trim().to_ascii_lowercase();
            let val_trimmed = val.trim();
            if name_lower == "content-length" {
                content_length = Some(
                    val_trimmed
                        .parse::<usize>()
                        .context("invalid Content-Length header")?,
                );
            } else if name_lower == "transfer-encoding"
                && val_trimmed.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    if let Some(len) = content_length {
        anyhow::ensure!(
            len <= MAX_RESPONSE_BYTES,
            "Native API response ({len} bytes) exceeds {MAX_RESPONSE_BYTES}-byte limit"
        );
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).await?;
        return Ok((code, false, buf));
    }

    let mut buf = Vec::new();
    reader
        .take((MAX_RESPONSE_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .await?;
    anyhow::ensure!(
        buf.len() <= MAX_RESPONSE_BYTES,
        "Native API response exceeds {MAX_RESPONSE_BYTES}-byte limit"
    );
    Ok((code, is_chunked, buf))
}

fn decode_chunked(raw: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            anyhow::bail!("malformed chunked response");
        };
        let size_str = std::str::from_utf8(&raw[pos..pos + rel_end])?;
        let hex = size_str.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex, 16).context("invalid HTTP chunk size")?;
        pos += rel_end + 2;
        if size == 0 {
            break;
        }
        anyhow::ensure!(pos + size + 2 <= raw.len(), "truncated HTTP chunk");
        out.extend_from_slice(&raw[pos..pos + size]);
        pos += size + 2;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn offline_report_omits_auth_key_and_formats_tags() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.json");
        let state_dir = dir.path().join("state-root");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::write(
            &cfg_path,
            serde_json::json!({
                "inbounds": [{
                    "type": "ebpf",
                    "tag": "ebpf-in"
                }],
                "endpoints": [{
                    "type": "tailscale",
                    "tag": "ts-work",
                    "control_url": "https://headscale.example.com",
                    "auth_key": "tskey-auth-supersecret",
                    "hostname": "honk-work",
                    "advertise_tags": ["tag:work", "tag:exit"]
                }],
                "route": { "final": "direct" },
                "experimental": {
                    "runtime": {
                        "data_dir": state_dir.display().to_string()
                    }
                }
            })
            .to_string(),
        )
        .unwrap();

        let report = build_offline_report(&cfg_path).unwrap();
        assert_eq!(report.instances.len(), 1);
        assert_eq!(report.instances[0].name, "ts-work");
        assert_eq!(
            report.instances[0].advertise_tags,
            vec!["tag:work".to_owned(), "tag:exit".to_owned()]
        );
        let text = format_offline_report(&report);
        assert!(!text.contains("tskey-auth-supersecret"));
        let json_out = serde_json::to_string(&report).unwrap();
        assert!(!json_out.contains("tskey-auth-supersecret"));
        assert!(!json_out.contains("private"));
    }

    #[tokio::test]
    async fn cli_http_client_calls_status_set_exit_node_and_reauth() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            for expected_prefix in [
                "GET /api/v1/x-honk/tailscale ",
                "PUT /api/v1/x-honk/tailscale/ts0/exit-node ",
                "POST /api/v1/x-honk/tailscale/ts0/reauth ",
            ] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                assert!(req.starts_with(expected_prefix), "unexpected req: {req}");
                assert!(req.contains("Authorization: Bearer top-secret\r\n"));

                let resp_body = if expected_prefix.starts_with("GET") {
                    r#"{"instances":[{"name":"ts0","ready":true,"exit_node":null}]}"#
                } else if expected_prefix.starts_with("PUT") {
                    assert!(req.contains(r#"{"exit_node":"exit-jp"}"#));
                    r#"{"name":"ts0","ready":true,"exit_node":"exit-jp","exit_node_active":true}"#
                } else {
                    r#"{"name":"ts0","reauth_requested":true}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                stream.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let api = NativeApiFlags {
            api: format!("http://{addr}"),
            secret: Some("top-secret".into()),
        };

        let status = http_json_request(&api, "GET", "/api/v1/x-honk/tailscale", None)
            .await
            .unwrap();
        assert_eq!(status["instances"][0]["name"], "ts0");

        let updated = http_json_request(
            &api,
            "PUT",
            "/api/v1/x-honk/tailscale/ts0/exit-node",
            Some(&json!({ "exit_node": "exit-jp" })),
        )
        .await
        .unwrap();
        assert_eq!(updated["exit_node"], "exit-jp");

        let reauth = http_json_request(&api, "POST", "/api/v1/x-honk/tailscale/ts0/reauth", None)
            .await
            .unwrap();
        assert_eq!(reauth["reauth_requested"], true);
    }

    #[test]
    fn reject_invalid_instance_names() {
        assert!(validate_instance_name("ts-work_01.home").is_ok());
        assert!(validate_instance_name("../other").is_err());
        assert!(validate_instance_name("a/b").is_err());
        assert!(validate_instance_name("").is_err());
    }
}
