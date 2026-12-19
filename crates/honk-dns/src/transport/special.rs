//! Special DNS transports: `local` (OS resolver), `resolved` (`systemd-resolved`),
//! `dhcp` (system/interface resolv.conf discovery), and `mdns` (RFC 6762 multicast).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use anyhow::Context as _;
use tokio::net::UdpSocket;

const QTYPE_A: u16 = 1;
const QTYPE_AAAA: u16 = 28;
const QCLASS_IN: u16 = 1;
const MDNS_QU_BIT: u16 = 0x8000;
const DEFAULT_LOCAL_TTL: u32 = 60;
const MAX_UDP_DNS_LEN: usize = 4096;

/// Parsed first question from a raw RFC 1035 DNS query.
struct ParsedQuestion {
    txid: u16,
    qname: String,
    qtype: u16,
    question_end: usize,
    rd: bool,
}

fn parse_question(raw: &[u8]) -> anyhow::Result<ParsedQuestion> {
    if raw.len() < 12 {
        anyhow::bail!("DNS query shorter than 12-byte header");
    }
    let txid = u16::from_be_bytes([raw[0], raw[1]]);
    let flags = u16::from_be_bytes([raw[2], raw[3]]);
    let qdcount = u16::from_be_bytes([raw[4], raw[5]]);
    if qdcount == 0 {
        anyhow::bail!("DNS query has zero questions");
    }
    let rd = (flags & 0x0100) != 0;

    let mut pos = 12usize;
    let mut labels = Vec::new();
    loop {
        if pos >= raw.len() {
            anyhow::bail!("truncated DNS qname");
        }
        let len = raw[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if (len & 0xC0) != 0 {
            anyhow::bail!("unexpected compression pointer in DNS question");
        }
        if pos + len > raw.len() {
            anyhow::bail!("truncated DNS label");
        }
        let label =
            std::str::from_utf8(&raw[pos..pos + len]).context("non-UTF-8 label in DNS question")?;
        labels.push(label);
        pos += len;
    }
    if pos + 4 > raw.len() {
        anyhow::bail!("truncated DNS qtype/qclass");
    }
    let qtype = u16::from_be_bytes([raw[pos], raw[pos + 1]]);
    let question_end = pos + 4;
    Ok(ParsedQuestion {
        txid,
        qname: labels.join("."),
        qtype,
        question_end,
        rd,
    })
}

fn synthesize_response(
    raw_query: &[u8],
    q: &ParsedQuestion,
    ips: &[IpAddr],
    rcode: u8,
    ttl: u32,
) -> Vec<u8> {
    let mut answers: Vec<(u16, &[u8])> = Vec::new();
    let mut v4_octets = Vec::new();
    let mut v6_octets = Vec::new();
    for &ip in ips {
        match (q.qtype, ip) {
            (QTYPE_A, IpAddr::V4(v4)) => v4_octets.push(v4.octets()),
            (QTYPE_AAAA, IpAddr::V6(v6)) => v6_octets.push(v6.octets()),
            _ => {}
        }
    }
    for oct in &v4_octets {
        answers.push((QTYPE_A, oct.as_slice()));
    }
    for oct in &v6_octets {
        answers.push((QTYPE_AAAA, oct.as_slice()));
    }

    let question_slice = &raw_query[12..q.question_end];
    let mut out = Vec::with_capacity(12 + question_slice.len() + answers.len() * 28);
    out.extend_from_slice(&q.txid.to_be_bytes());
    let mut flags: u16 = 0x8080 | u16::from(rcode & 0x0f); // QR=1, RA=1
    if q.rd {
        flags |= 0x0100;
    }
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&(answers.len() as u16).to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    out.extend_from_slice(question_slice);

    for (rtype, rdata) in answers {
        out.extend_from_slice(&0xC00Cu16.to_be_bytes()); // pointer to qname at offset 12
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&QCLASS_IN.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
    }
    out
}

/// Resolve a raw DNS query via the host OS resolver (`tokio::net::lookup_host`).
pub(crate) async fn query_local(raw_query: &[u8], timeout: Duration) -> anyhow::Result<Vec<u8>> {
    let q = parse_question(raw_query)?;
    if !matches!(q.qtype, QTYPE_A | QTYPE_AAAA) {
        return Ok(synthesize_response(
            raw_query,
            &q,
            &[],
            0,
            DEFAULT_LOCAL_TTL,
        ));
    }
    if q.qname.is_empty() {
        return Ok(synthesize_response(
            raw_query,
            &q,
            &[],
            3,
            DEFAULT_LOCAL_TTL,
        ));
    }
    let host_port = format!("{}:0", q.qname);
    let lookup = tokio::time::timeout(timeout, tokio::net::lookup_host(host_port))
        .await
        .map_err(|_| anyhow::anyhow!("local DNS lookup timed out for '{}'", q.qname))?;
    match lookup {
        Ok(addrs) => {
            let ips: Vec<IpAddr> = addrs.map(|sa| sa.ip()).collect();
            Ok(synthesize_response(
                raw_query,
                &q,
                &ips,
                0,
                DEFAULT_LOCAL_TTL,
            ))
        }
        Err(_) => Ok(synthesize_response(
            raw_query,
            &q,
            &[],
            3,
            DEFAULT_LOCAL_TTL,
        )),
    }
}

async fn exchange_udp_once(
    target: SocketAddr,
    raw_query: &[u8],
    timeout: Duration,
) -> anyhow::Result<Vec<u8>> {
    let bind_addr: SocketAddr = if target.is_ipv6() {
        "[::]:0".parse().expect("v6 bind")
    } else {
        "0.0.0.0:0".parse().expect("v4 bind")
    };
    let std_sock = honk_transport::util::marked_udp_socket(bind_addr)?;
    let sock = UdpSocket::from_std(std_sock)?;
    sock.connect(target).await?;
    sock.send(raw_query).await?;
    let mut buf = vec![0u8; MAX_UDP_DNS_LEN];
    let n = tokio::time::timeout(timeout, sock.recv(&mut buf))
        .await
        .map_err(|_| anyhow::anyhow!("UDP DNS exchange with {target} timed out"))??;
    buf.truncate(n);
    if buf.len() < 12 {
        anyhow::bail!("short UDP DNS response from {target} ({} bytes)", buf.len());
    }
    Ok(buf)
}

/// Query Linux `systemd-resolved` stub listener (`127.0.0.53:53`), falling back
/// to the OS resolver when the stub listener is unavailable.
pub(crate) async fn query_resolved(raw_query: &[u8], timeout: Duration) -> anyhow::Result<Vec<u8>> {
    let stub = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53)), 53);
    match exchange_udp_once(stub, raw_query, timeout).await {
        Ok(resp) => Ok(resp),
        Err(_) => query_local(raw_query, timeout).await,
    }
}

fn parse_resolv_conf_nameservers(contents: &str) -> Vec<IpAddr> {
    let mut servers = Vec::new();
    for line in contents.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        let mut parts = trimmed.split_whitespace();
        if parts.next() == Some("nameserver")
            && let Some(raw_ip) = parts.next()
            && let Ok(ip) = raw_ip.split('%').next().unwrap_or(raw_ip).parse::<IpAddr>()
            && !servers.contains(&ip)
        {
            servers.push(ip);
        }
    }
    servers
}

fn discover_dhcp_nameservers() -> Vec<SocketAddr> {
    #[cfg(unix)]
    {
        for path in ["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"] {
            if let Ok(contents) = std::fs::read_to_string(path) {
                let all = parse_resolv_conf_nameservers(&contents);
                let non_stub: Vec<SocketAddr> = all
                    .iter()
                    .copied()
                    .filter(|ip| *ip != IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53)))
                    .map(|ip| SocketAddr::new(ip, 53))
                    .collect();
                if !non_stub.is_empty() {
                    return non_stub;
                }
                if !all.is_empty() {
                    return all.into_iter().map(|ip| SocketAddr::new(ip, 53)).collect();
                }
            }
        }
    }
    Vec::new()
}

/// Query DHCP-discovered system nameservers (falling back to OS resolver when
/// none are discoverable on the current platform).
pub(crate) async fn query_dhcp(
    _interface: &str,
    raw_query: &[u8],
    timeout: Duration,
) -> anyhow::Result<Vec<u8>> {
    let servers = discover_dhcp_nameservers();
    if servers.is_empty() {
        return query_local(raw_query, timeout).await;
    }
    let mut last_err = None;
    for target in servers {
        match exchange_udp_once(target, raw_query, timeout).await {
            Ok(resp) => return Ok(resp),
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no DHCP DNS server responded")))
}

/// Build an RFC 6762 mDNS wire query with TXID=0 and the unicast-response (`QU`)
/// bit set on QCLASS so answers return directly to our ephemeral UDP socket.
fn prepare_mdns_query(raw_query: &[u8]) -> anyhow::Result<(u16, Vec<u8>)> {
    let q = parse_question(raw_query)?;
    let mut wire = raw_query.to_vec();
    wire[0] = 0;
    wire[1] = 0;
    let qclass_off = q.question_end - 2;
    let qclass = u16::from_be_bytes([wire[qclass_off], wire[qclass_off + 1]]) | MDNS_QU_BIT;
    wire[qclass_off..qclass_off + 2].copy_from_slice(&qclass.to_be_bytes());
    Ok((q.txid, wire))
}

/// Send an RFC 6762 mDNS query to `224.0.0.251:5353` requesting a unicast reply.
pub(crate) async fn query_mdns(raw_query: &[u8], timeout: Duration) -> anyhow::Result<Vec<u8>> {
    let (orig_txid, wire) = prepare_mdns_query(raw_query)?;
    let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)), 5353);
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    sock.send_to(&wire, target).await?;
    let wait = timeout.min(Duration::from_secs(2));
    let mut buf = vec![0u8; MAX_UDP_DNS_LEN];
    let (n, _) = tokio::time::timeout(wait, sock.recv_from(&mut buf))
        .await
        .map_err(|_| anyhow::anyhow!("mDNS query timed out"))??;
    buf.truncate(n);
    if buf.len() < 12 {
        anyhow::bail!("short mDNS response ({} bytes)", buf.len());
    }
    buf[0..2].copy_from_slice(&orig_txid.to_be_bytes());
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_query(txid: u16, name: &str, qtype: u16) -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(&txid.to_be_bytes());
        msg.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
        msg.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        msg.extend_from_slice(&[0u8; 6]);
        for label in name.split('.') {
            msg.push(label.len() as u8);
            msg.extend_from_slice(label.as_bytes());
        }
        msg.push(0);
        msg.extend_from_slice(&qtype.to_be_bytes());
        msg.extend_from_slice(&QCLASS_IN.to_be_bytes());
        msg
    }

    #[test]
    fn synthesize_a_and_aaaa_responses_and_mdns_qu_bit() {
        let q_bytes = build_query(0x1234, "printer.local", QTYPE_A);
        let q = parse_question(&q_bytes).unwrap();
        assert_eq!(q.txid, 0x1234);
        assert_eq!(q.qname, "printer.local");
        assert_eq!(q.qtype, QTYPE_A);

        let resp = synthesize_response(
            &q_bytes,
            &q,
            &[
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
                IpAddr::V6("::1".parse().unwrap()),
            ],
            0,
            60,
        );
        assert_eq!(&resp[0..2], &[0x12, 0x34]);
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1); // 1 A answer
        assert_eq!(&resp[resp.len() - 4..], &[192, 168, 1, 50]);

        let (orig_txid, mdns_wire) = prepare_mdns_query(&q_bytes).unwrap();
        assert_eq!(orig_txid, 0x1234);
        assert_eq!(&mdns_wire[0..2], &[0x00, 0x00]);
        let qclass =
            u16::from_be_bytes([mdns_wire[q.question_end - 2], mdns_wire[q.question_end - 1]]);
        assert_eq!(qclass, QCLASS_IN | MDNS_QU_BIT);
    }

    #[test]
    fn parse_resolv_conf_extracts_unique_nameservers() {
        let sample = "# generated\nnameserver 1.1.1.1\nnameserver 8.8.8.8 # inline\nnameserver 1.1.1.1\nnameserver fe80::1%eth0\n";
        let ips = parse_resolv_conf_nameservers(sample);
        assert_eq!(
            ips,
            vec![
                "1.1.1.1".parse::<IpAddr>().unwrap(),
                "8.8.8.8".parse::<IpAddr>().unwrap(),
                "fe80::1".parse::<IpAddr>().unwrap(),
            ]
        );
    }

    #[tokio::test]
    async fn query_local_resolves_localhost() {
        let q = build_query(0x4242, "localhost", QTYPE_A);
        let resp = query_local(&q, Duration::from_secs(3)).await.unwrap();
        assert_eq!(&resp[0..2], &[0x42, 0x42]);
        assert_eq!(resp[3] & 0x0f, 0); // NOERROR
    }
}
