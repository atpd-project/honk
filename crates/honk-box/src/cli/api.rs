//! `honk-box api` runtime control CLI (Clash/Native API over HTTP/1.1)
//! and `honk-box tools` network diagnostics (`connect`, `dns`).

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};

pub fn run_api(args: &[String]) -> Result<()> {
    let mut endpoint = std::env::var("BOX_API_URL")
        .or_else(|_| std::env::var("HONK_API"))
        .unwrap_or_else(|_| "http://127.0.0.1:9090".to_owned());
    let mut secret = std::env::var("BOX_API_SECRET")
        .or_else(|_| std::env::var("HONK_SECRET"))
        .unwrap_or_default();
    let mut positional = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--url" | "-e" | "--endpoint" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    bail!("missing value after --url/-e");
                };
                endpoint = v.clone();
            }
            "-s" | "--secret" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    bail!("missing value after -s/--secret");
                };
                secret = v.clone();
            }
            other => {
                if let Some(v) = other
                    .strip_prefix("--url=")
                    .or_else(|| other.strip_prefix("--endpoint="))
                {
                    endpoint = v.to_owned();
                } else if let Some(v) = other.strip_prefix("--secret=") {
                    secret = v.to_owned();
                } else {
                    positional.push(other.to_owned());
                }
            }
        }
        i += 1;
    }

    let Some(cmd) = positional.first().map(String::as_str) else {
        print_api_usage();
        return Ok(());
    };

    match cmd {
        "version" => {
            let body = http_request(&endpoint, &secret, "GET", "/version", None)?;
            print_pretty_json(&body);
            Ok(())
        }
        "status" => {
            let ver = http_request(&endpoint, &secret, "GET", "/version", None)?;
            let cfg = http_request(&endpoint, &secret, "GET", "/configs", None)?;
            let conns = http_request(&endpoint, &secret, "GET", "/connections", None)?;
            let summary = serde_json::json!({
                "version": serde_json::from_str::<serde_json::Value>(&ver).unwrap_or_else(|_| serde_json::json!(ver)),
                "config": serde_json::from_str::<serde_json::Value>(&cfg).unwrap_or_else(|_| serde_json::json!(cfg)),
                "connections": serde_json::from_str::<serde_json::Value>(&conns).ok().and_then(|v| v.get("connections").and_then(|c| c.as_array()).map(Vec::len)).unwrap_or(0),
            });
            println!("{}", serde_json::to_string_pretty(&summary)?);
            Ok(())
        }
        "outbounds" => {
            let body = http_request(&endpoint, &secret, "GET", "/proxies", None)?;
            print_pretty_json(&body);
            Ok(())
        }
        "group" => run_api_group(&endpoint, &secret, &positional[1..]),
        "mode" => run_api_mode(&endpoint, &secret, &positional[1..]),
        "connection" => run_api_connection(&endpoint, &secret, &positional[1..]),
        "ebpf" => {
            #[cfg(all(unix, feature = "core"))]
            {
                let sub = &positional[1..];
                if sub.is_empty() || (sub.len() == 1 && sub[0] == "--deep") {
                    let deep = sub.first().is_some_and(|s| s == "--deep");
                    let info = serde_json::json!({
                        "deep": deep,
                        "pin_root_exists": std::path::Path::new("/sys/fs/bpf").exists(),
                        "netns_daens_exists": std::path::Path::new("/var/run/netns/daens").exists(),
                        "veth_dae0_exists": std::path::Path::new("/sys/class/net/dae0").exists(),
                    });
                    println!("{}", serde_json::to_string_pretty(&info)?);
                    Ok(())
                } else {
                    super::tool::run_ebpf(sub)
                }
            }
            #[cfg(not(all(unix, feature = "core")))]
            {
                bail!("api ebpf requires honk-box built with --features core on Unix")
            }
        }
        "tailscale" => {
            #[cfg(all(unix, feature = "core"))]
            {
                super::tool::run_tailscale(&positional[1..])
            }
            #[cfg(not(all(unix, feature = "core")))]
            {
                bail!("api tailscale requires honk-box built with --features core on Unix")
            }
        }
        "reload" => {
            let body = http_request(&endpoint, &secret, "PUT", "/configs?force=true", Some("{}"))?;
            if body.trim().is_empty() {
                println!("Reload triggered");
            } else {
                print_pretty_json(&body);
            }
            Ok(())
        }
        "-h" | "--help" | "help" => {
            print_api_usage();
            Ok(())
        }
        other => bail!("unknown api subcommand '{other}'"),
    }
}

fn run_api_group(endpoint: &str, secret: &str, args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        Some("list") | None => {
            let body = http_request(endpoint, secret, "GET", "/proxies", None)?;
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&body)
                && let Some(proxies) = val.get("proxies").and_then(|p| p.as_object())
            {
                for (name, info) in proxies {
                    if info.get("all").is_some() {
                        let kind = info.get("type").and_then(|v| v.as_str()).unwrap_or("-");
                        let now = info.get("now").and_then(|v| v.as_str()).unwrap_or("-");
                        println!("{name}\t{kind}\tnow={now}");
                    }
                }
                return Ok(());
            }
            print_pretty_json(&body);
            Ok(())
        }
        Some("show") => {
            let name = args
                .get(1)
                .ok_or_else(|| anyhow::anyhow!("usage: honk-box api group show <group>"))?;
            let path = format!("/proxies/{}", encode_segment(name));
            let body = http_request(endpoint, secret, "GET", &path, None)?;
            print_pretty_json(&body);
            Ok(())
        }
        Some("select") => {
            if args.len() < 3 {
                bail!("usage: honk-box api group select <group> <node>");
            }
            let path = format!("/proxies/{}", encode_segment(&args[1]));
            let payload = serde_json::json!({ "name": args[2] }).to_string();
            let _ = http_request(endpoint, secret, "PUT", &path, Some(&payload))?;
            println!("Selected {} -> {}", args[1], args[2]);
            Ok(())
        }
        Some("urltest") => {
            let name = args
                .get(1)
                .ok_or_else(|| anyhow::anyhow!("usage: honk-box api group urltest <group>"))?;
            let path = format!(
                "/group/{}/delay?url=https://www.gstatic.com/generate_204&timeout=5000",
                encode_segment(name)
            );
            let body = http_request(endpoint, secret, "GET", &path, None)?;
            print_pretty_json(&body);
            Ok(())
        }
        Some(other) => bail!("unknown api group subcommand '{other}'"),
    }
}

fn run_api_mode(endpoint: &str, secret: &str, args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        Some("list") | None => {
            let body = http_request(endpoint, secret, "GET", "/configs", None)?;
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&body) {
                let current = val.get("mode").and_then(|v| v.as_str()).unwrap_or("-");
                println!("current={current}");
                if let Some(modes) = val.get("mode-list").and_then(|v| v.as_array()) {
                    for m in modes {
                        if let Some(s) = m.as_str() {
                            println!("  {s}");
                        }
                    }
                }
                return Ok(());
            }
            print_pretty_json(&body);
            Ok(())
        }
        Some("set") => {
            let mode = args
                .get(1)
                .ok_or_else(|| anyhow::anyhow!("usage: honk-box api mode set <mode>"))?;
            let payload = serde_json::json!({ "mode": mode }).to_string();
            let _ = http_request(endpoint, secret, "PATCH", "/configs", Some(&payload))?;
            println!("Mode set to {mode}");
            Ok(())
        }
        Some(other) => bail!("unknown api mode subcommand '{other}'"),
    }
}

fn run_api_connection(endpoint: &str, secret: &str, args: &[String]) -> Result<()> {
    match args.first().map(String::as_str) {
        Some("list") | None => {
            let body = http_request(endpoint, secret, "GET", "/connections", None)?;
            print_pretty_json(&body);
            Ok(())
        }
        Some("close") => {
            let path = match args.get(1) {
                Some(id) => format!("/connections/{}", encode_segment(id)),
                None => "/connections".to_owned(),
            };
            let _ = http_request(endpoint, secret, "DELETE", &path, None)?;
            println!("Closed connection(s)");
            Ok(())
        }
        Some(other) => bail!("unknown api connection subcommand '{other}'"),
    }
}

pub fn run_tools(args: &[String]) -> Result<()> {
    let Some(cmd) = args.first().map(String::as_str) else {
        println!(
            "Usage:\n  honk-box tools connect <host:port>\n  honk-box tools dns <domain>\n  honk-box tools fetch <http://url>\n  honk-box tools stun [host:port]"
        );
        return Ok(());
    };
    match cmd {
        "fetch" => {
            let url = args
                .get(1)
                .ok_or_else(|| anyhow::anyhow!("usage: honk-box tools fetch <http://url>"))?;
            let stripped = url
                .strip_prefix("http://")
                .ok_or_else(|| anyhow::anyhow!("tools fetch supports plain http:// URLs"))?;
            let (host_port, path) = match stripped.split_once('/') {
                Some((h, p)) => (h, format!("/{p}")),
                None => (stripped, "/".to_owned()),
            };
            let target = if host_port.contains(':') {
                host_port.to_owned()
            } else {
                format!("{host_port}:80")
            };
            let start = Instant::now();
            let body = http_request(&format!("http://{target}"), "", "GET", &path, None)?;
            println!(
                "Fetched {url} ({} bytes) in {:.2} ms",
                body.len(),
                start.elapsed().as_secs_f64() * 1000.0
            );
            Ok(())
        }
        "stun" => {
            let server = args
                .get(1)
                .map(String::as_str)
                .unwrap_or("stun.l.google.com:19302");
            let addr = server
                .to_socket_addrs()
                .with_context(|| format!("resolve STUN server {server}"))?
                .next()
                .ok_or_else(|| anyhow::anyhow!("no address for STUN server {server}"))?;
            let bind_addr: SocketAddr = match addr {
                SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            };
            let sock = UdpSocket::bind(bind_addr)?;
            sock.set_read_timeout(Some(Duration::from_secs(5)))?;
            // RFC 5389 Binding Request (20 bytes): type 0x0001, len 0, magic cookie 0x2112A442, 12-byte txn ID.
            let mut req = [0u8; 20];
            req[0] = 0x00;
            req[1] = 0x01;
            req[4..8].copy_from_slice(&0x2112_A442u32.to_be_bytes());
            req[8..20].copy_from_slice(b"honk-boxstun");
            let start = Instant::now();
            sock.send_to(&req, addr)?;
            let mut resp = [0u8; 512];
            let n = sock.recv(&mut resp).context("STUN response timed out")?;
            let rtt_ms = start.elapsed().as_secs_f64() * 1000.0;
            let mapped = parse_stun_xor_mapped(&resp[..n])
                .ok_or_else(|| anyhow::anyhow!("STUN response missing XOR-MAPPED-ADDRESS"))?;
            println!("STUN {server}: mapped={mapped} rtt={rtt_ms:.2} ms");
            Ok(())
        }
        "connect" => {
            let target = args
                .get(1)
                .ok_or_else(|| anyhow::anyhow!("usage: honk-box tools connect <host:port>"))?;
            let addr = target
                .to_socket_addrs()
                .with_context(|| format!("resolve {target}"))?
                .next()
                .ok_or_else(|| anyhow::anyhow!("no address resolved for {target}"))?;
            let start = Instant::now();
            let _stream = TcpStream::connect_timeout(&addr, Duration::from_secs(10))
                .with_context(|| format!("connect {addr}"))?;
            println!(
                "Connected to {target} ({addr}) in {:.2} ms",
                start.elapsed().as_secs_f64() * 1000.0
            );
            Ok(())
        }
        "dns" => {
            let domain = args
                .get(1)
                .ok_or_else(|| anyhow::anyhow!("usage: honk-box tools dns <domain>"))?;
            let start = Instant::now();
            let addrs: Vec<_> = (domain.as_str(), 0)
                .to_socket_addrs()
                .with_context(|| format!("resolve {domain}"))?
                .map(|s| s.ip())
                .collect();
            for ip in &addrs {
                println!("{ip}");
            }
            println!(
                "Resolved {} record(s) in {:.2} ms",
                addrs.len(),
                start.elapsed().as_secs_f64() * 1000.0
            );
            Ok(())
        }
        other => bail!("unknown tools subcommand '{other}' (expected connect, dns, fetch, stun)"),
    }
}

fn parse_stun_xor_mapped(pkt: &[u8]) -> Option<SocketAddr> {
    if pkt.len() < 20 {
        return None;
    }
    let cookie = 0x2112_A442u32;
    let mut off = 20;
    while off + 4 <= pkt.len() {
        let attr_type = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let attr_len = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]) as usize;
        off += 4;
        if off + attr_len > pkt.len() {
            break;
        }
        // XOR-MAPPED-ADDRESS (0x0020) or MAPPED-ADDRESS (0x0001)
        if attr_type == 0x0020 && attr_len >= 8 {
            let family = pkt[off + 1];
            let xport = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]) ^ (cookie >> 16) as u16;
            if family == 0x01 {
                let xip =
                    u32::from_be_bytes([pkt[off + 4], pkt[off + 5], pkt[off + 6], pkt[off + 7]])
                        ^ cookie;
                return Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(xip)), xport));
            } else if family == 0x02 && attr_len >= 20 {
                let mut ip = [0u8; 16];
                ip.copy_from_slice(&pkt[off + 4..off + 20]);
                let mut mask = [0u8; 16];
                mask[0..4].copy_from_slice(&cookie.to_be_bytes());
                mask[4..16].copy_from_slice(&pkt[8..20]);
                for (b, m) in ip.iter_mut().zip(mask.iter()) {
                    *b ^= *m;
                }
                return Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), xport));
            }
        }
        off += (attr_len + 3) & !3;
    }
    None
}

fn print_api_usage() {
    println!(
        "Usage: honk-box api [--url http://127.0.0.1:9090] [--secret <secret>] <command>\nCommands:\n  status | version | outbounds | reload\n  group <list|show|select|urltest>\n  mode <list|set>\n  connection <list|close>\n  ebpf [--deep | diagnose | <map-cmd>]\n  tailscale <status|set-exit-node|reauth>"
    );
}

fn print_pretty_json(raw: &str) {
    match serde_json::from_str::<serde_json::Value>(raw) {
        Ok(val) => println!(
            "{}",
            serde_json::to_string_pretty(&val).unwrap_or_else(|_| raw.to_owned())
        ),
        Err(_) => println!("{raw}"),
    }
}

fn encode_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn http_request(
    endpoint: &str,
    secret: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<String> {
    let host_port = endpoint
        .trim()
        .strip_prefix("http://")
        .or_else(|| endpoint.trim().strip_prefix("https://"))
        .unwrap_or(endpoint.trim())
        .trim_end_matches('/');
    let addr = host_port
        .to_socket_addrs()
        .with_context(|| format!("resolve API endpoint '{host_port}'"))?
        .next()
        .ok_or_else(|| anyhow::anyhow!("cannot resolve API endpoint '{host_port}'"))?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .with_context(|| format!("connect API endpoint {addr}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

    let payload = body.unwrap_or("");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        payload.len()
    );
    if !secret.is_empty() {
        let _ = write!(req, "Authorization: Bearer {secret}\r\n");
    }
    req.push_str("\r\n");
    req.push_str(payload);

    stream.write_all(req.as_bytes())?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;
    let text = String::from_utf8_lossy(&raw);
    let (head, resp_body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| anyhow::anyhow!("malformed HTTP response from {endpoint}"))?;
    let status_line = head.lines().next().unwrap_or("");
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if !(200..300).contains(&status_code) {
        bail!("API {method} {path} returned HTTP {status_code}: {resp_body}");
    }
    if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        Ok(decode_chunked(resp_body))
    } else {
        Ok(resp_body.to_owned())
    }
}

fn decode_chunked(mut input: &str) -> String {
    let mut out = String::new();
    while let Some((size_hex, rest)) = input.split_once("\r\n") {
        let Ok(size) = usize::from_str_radix(size_hex.trim(), 16) else {
            break;
        };
        if size == 0 || rest.len() < size {
            break;
        }
        out.push_str(&rest[..size]);
        input = rest[size..].strip_prefix("\r\n").unwrap_or(&rest[size..]);
    }
    out
}
