//! Cloudflare Tunnel (`cloudflared`) ingress inbound.
//!
//! Validates the Cloudflare Tunnel token (`{"a","t","s"}`) fail-closed and accepts
//! local ingress HTTP/TCP connections (e.g. forwarded by edge connector or local
//! tunnel bridge), routing each stream through [`InboundRouter`] with `inbound_type = "cloudflared"`.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use honk_config::inbound::{InboundConfig, parse_cloudflared_token};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tracing::{debug, info};

use crate::{InboundMeta, InboundRouter, TargetAddr};

pub async fn spawn(
    cfg: InboundConfig,
    listen: SocketAddr,
    router: Arc<dyn InboundRouter>,
) -> anyhow::Result<JoinHandle<()>> {
    let raw_token = cfg
        .tunnel_token
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("cloudflared '{}': missing tunnel_token", cfg.name))?;
    let token = parse_cloudflared_token(raw_token).map_err(anyhow::Error::msg)?;
    let listener = crate::bind_tcp_listener(listen).await?;
    let name = cfg.name.clone();
    let target_host = cfg
        .override_address
        .clone()
        .unwrap_or_else(|| "127.0.0.1".to_owned());
    let target_port = cfg.override_port.unwrap_or(80);
    info!(
        inbound = %name,
        tunnel_id = %token.tunnel_id,
        %listen,
        target = %format!("{target_host}:{target_port}"),
        "cloudflared inbound listener started"
    );

    Ok(tokio::spawn(async move {
        loop {
            let Ok((stream, src_addr)) = listener.accept().await else {
                continue;
            };
            let _ = stream.set_nodelay(true);
            let name = name.clone();
            let tunnel_id = token.tunnel_id.clone();
            let host = target_host.clone();
            let router = Arc::clone(&router);
            tokio::spawn(async move {
                if let Err(err) = handle_stream(
                    stream,
                    src_addr,
                    &name,
                    &tunnel_id,
                    &host,
                    target_port,
                    router,
                )
                .await
                {
                    debug!(inbound = %name, %src_addr, error = %err, "cloudflared inbound error");
                }
            });
        }
    }))
}

async fn handle_stream(
    mut stream: TcpStream,
    src_addr: SocketAddr,
    name: &str,
    tunnel_id: &str,
    target_host: &str,
    target_port: u16,
    router: Arc<dyn InboundRouter>,
) -> io::Result<()> {
    let target = if let Ok(ip) = target_host.parse() {
        TargetAddr::Ip(SocketAddr::new(ip, target_port))
    } else {
        TargetAddr::Domain(target_host.to_owned(), target_port)
    };
    let meta = InboundMeta {
        inbound_name: name.to_owned(),
        inbound_type: "cloudflared",
        protocol: "cloudflared",
        auth_user: Some(tunnel_id.to_owned()),
        src_addr,
    };
    let mut upstream = router.open_tcp(&meta, &target).await?;
    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use honk_config::inbound::InboundType;

    #[test]
    fn cloudflared_token_validation_is_fail_closed() {
        let valid_json = r#"{"a":"acct123","t":"tun-456","s":"c2VjcmV0"}"#;
        let encoded = base64::engine::general_purpose::STANDARD.encode(valid_json);
        let parsed = parse_cloudflared_token(&encoded).unwrap();
        assert_eq!(parsed.account_tag, "acct123");
        assert_eq!(parsed.tunnel_id, "tun-456");
        assert_eq!(parsed.tunnel_secret, "c2VjcmV0");

        assert!(parse_cloudflared_token("").is_err());
        assert!(parse_cloudflared_token("not-base64!!!").is_err());
        let missing_field = base64::engine::general_purpose::STANDARD.encode(r#"{"a":"x"}"#);
        assert!(parse_cloudflared_token(&missing_field).is_err());

        let mut cfg = InboundConfig {
            name: "cf-in".into(),
            kind: InboundType::Cloudflared,
            listen: "127.0.0.1:0".into(),
            tunnel_token: Some(encoded),
            override_address: Some("127.0.0.1".into()),
            override_port: Some(8080),
            ..Default::default()
        };
        assert!(cfg.validate().is_ok());
        cfg.tunnel_token = None;
        assert!(cfg.validate().is_err());
    }
}
