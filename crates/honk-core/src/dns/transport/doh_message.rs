use base64::Engine as _;
use honk_config::dns::DohMethod;

use super::super::endpoint::DnsEndpoint;

/// A response the peer sent that cannot be a DNS answer to this query.
#[derive(Debug, thiserror::Error)]
#[error("{transport} {reason}")]
pub(super) struct DeterministicResponse {
    pub(super) transport: &'static str,
    pub(super) reason: String,
}

/// `host[:port]` authority string (brackets bare IPv6, elides default 443).
fn authority(host: &str, port: u16) -> String {
    let host_fmt = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if port == 443 {
        host_fmt
    } else {
        format!("{host_fmt}:{port}")
    }
}

/// Build the DoH/DoH3 GET or POST request for a DNS message. `include_content_length`
/// applies only on the HTTP/2 POST path; H3 and GET omit it.
pub(super) fn build_doh_request(
    endpoint: &DnsEndpoint,
    wire: &[u8],
    include_content_length: bool,
    label: &str,
) -> anyhow::Result<http::Request<()>> {
    let base_path = if endpoint.path.is_empty() {
        "/dns-query"
    } else {
        endpoint.path.as_str()
    };
    let is_get = endpoint.method == DohMethod::Get;
    let path = if is_get {
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(wire);
        let sep = if base_path.contains('?') { '&' } else { '?' };
        format!("{base_path}{sep}dns={encoded}")
    } else {
        base_path.to_owned()
    };
    let uri = format!(
        "https://{}{}",
        authority(&endpoint.host, endpoint.port),
        path
    );
    let mut builder = http::Request::builder()
        .method(if is_get {
            http::Method::GET
        } else {
            http::Method::POST
        })
        .uri(uri)
        .header("accept", "application/dns-message");
    if !is_get {
        builder = builder.header("content-type", "application/dns-message");
        if include_content_length {
            builder = builder.header("content-length", wire.len().to_string());
        }
    }
    for (name, value) in &endpoint.headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    builder
        .body(())
        .map_err(|e| anyhow::anyhow!("{label} request build: {e}"))
}

/// Judge status before reading the body: 5xx retains the query retry, while
/// other non-success responses do not justify rebuilding the session.
pub(super) fn check_doh_status(
    label: &'static str,
    status: http::StatusCode,
) -> anyhow::Result<()> {
    if status.is_success() {
        Ok(())
    } else if status.is_server_error() {
        anyhow::bail!("{label} HTTP status {status}")
    } else {
        Err(DeterministicResponse {
            transport: label,
            reason: format!("HTTP status {status}"),
        }
        .into())
    }
}

pub(super) fn finish_doh_response(
    label: &'static str,
    mut body: Vec<u8>,
    orig_id: u16,
) -> anyhow::Result<Vec<u8>> {
    if body.len() < 12 {
        return Err(DeterministicResponse {
            transport: label,
            reason: format!("response too short ({} bytes)", body.len()),
        }
        .into());
    }
    super::framing::restore_dns_id(&mut body, orig_id);
    Ok(body)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use honk_config::dns::DohMethod;
    use honk_config::types::DnsProtocol;

    use super::*;

    #[test]
    fn get_and_post_requests_respect_query_separator_and_custom_headers() {
        let headers = BTreeMap::from([("x-token".to_owned(), "abc".to_owned())]);
        let wire = [0u8, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];

        let get_ep = DnsEndpoint::parse("1.1.1.1/dns-query?foo=1", DnsProtocol::Https, None)
            .unwrap()
            .with_doh_options(DohMethod::Get, headers.clone());
        let get_req = build_doh_request(&get_ep, &wire, false, "DoH").unwrap();
        assert_eq!(get_req.method(), http::Method::GET);
        assert!(
            get_req
                .uri()
                .path_and_query()
                .unwrap()
                .as_str()
                .starts_with("/dns-query?foo=1&dns=")
        );
        assert!(get_req.headers().get("content-type").is_none());
        assert!(get_req.headers().get("content-length").is_none());
        assert_eq!(
            get_req
                .headers()
                .get("x-token")
                .and_then(|v| v.to_str().ok()),
            Some("abc")
        );

        let post_ep = DnsEndpoint::parse("1.1.1.1/dns-query", DnsProtocol::Https, None)
            .unwrap()
            .with_doh_options(DohMethod::Post, headers);
        let post_req = build_doh_request(&post_ep, &wire, true, "DoH").unwrap();
        assert_eq!(post_req.method(), http::Method::POST);
        assert_eq!(
            post_req
                .headers()
                .get("content-length")
                .and_then(|v| v.to_str().ok()),
            Some("12")
        );
        assert_eq!(
            post_req
                .headers()
                .get("x-token")
                .and_then(|v| v.to_str().ok()),
            Some("abc")
        );
    }
}
