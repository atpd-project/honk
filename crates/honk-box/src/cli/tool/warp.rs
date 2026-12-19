//! `honk-tool warp register`: register a Cloudflare WARP MASQUE identity and
//! emit a ready-to-paste `honk` `node { ... }` configuration block.

use anyhow::{Context as _, anyhow};
use base64::{Engine as _, engine::general_purpose};
use boring::ec::{EcGroup, EcKey};
use boring::nid::Nid;
use boring::pkey::PKey;
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};

const CF_WARP_API_BASE: &str = "https://api.cloudflareclient.com/v0a2158";
const DEFAULT_WARP_ENDPOINT: &str = "162.159.198.1:443";

#[derive(Args)]
pub struct WarpArgs {
    #[command(subcommand)]
    command: WarpCommand,
}

#[derive(Subcommand)]
enum WarpCommand {
    /// Register a fresh Cloudflare WARP ECDSA P-256 identity for MASQUE.
    Register(RegisterArgs),
}

#[derive(Args)]
struct RegisterArgs {
    /// Node name in the emitted dae config snippet.
    #[arg(long, default_value = "warp_masque")]
    name: String,
    /// Optional WARP+ license key to bind after registration.
    #[arg(long)]
    license: Option<String>,
    /// Optional Cloudflare Zero Trust team JWT (`Cf-Access-Jwt-Assertion`).
    #[arg(long)]
    jwt: Option<String>,
    /// Override MASQUE server endpoint (`host:port`).
    #[arg(long, default_value = DEFAULT_WARP_ENDPOINT)]
    endpoint: String,
    /// Print raw JSON instead of a dae `node { ... }` snippet.
    #[arg(long)]
    json: bool,
}

#[derive(Serialize)]
struct RegisterRequest<'a> {
    key: &'a str,
    install_id: &'a str,
    fcm_token: &'a str,
    tos: String,
    model: &'a str,
    serial_number: &'a str,
    locale: &'a str,
    #[serde(rename = "type")]
    device_type: &'a str,
}

#[derive(Deserialize)]
struct RegisterResponse {
    id: String,
    token: String,
    config: WarpConfigBody,
}

#[derive(Deserialize)]
struct WarpConfigBody {
    interface: WarpInterfaceBody,
    #[serde(default)]
    peers: Vec<WarpPeerBody>,
}

#[derive(Deserialize)]
struct WarpInterfaceBody {
    addresses: WarpAddresses,
}

#[derive(Deserialize)]
struct WarpAddresses {
    v4: String,
    v6: String,
}

#[derive(Deserialize)]
struct WarpPeerBody {
    public_key: String,
}

#[derive(Serialize)]
struct WarpOutput {
    id: String,
    endpoint: String,
    private_key: String,
    peer_public_key: String,
    local_address: Vec<String>,
}

pub async fn run(args: WarpArgs) -> anyhow::Result<()> {
    match args.command {
        WarpCommand::Register(opts) => register(opts).await,
    }
}

fn generate_ecdsa_p256_keypair() -> anyhow::Result<(String, String)> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let ec = EcKey::generate(&group)?;
    let pkey = PKey::from_ec_key(ec)?;
    let priv_b64 = general_purpose::STANDARD.encode(pkey.private_key_to_der_pkcs8()?);
    let pub_b64 = general_purpose::STANDARD.encode(pkey.public_key_to_der()?);
    Ok((priv_b64, pub_b64))
}

async fn register(opts: RegisterArgs) -> anyhow::Result<()> {
    let (private_key, public_key) = generate_ecdsa_p256_keypair()?;
    let client = reqwest::Client::builder()
        .user_agent("okhttp/3.12.1")
        .build()?;

    let payload = RegisterRequest {
        key: &public_key,
        install_id: "",
        fcm_token: "",
        tos: jiff::Timestamp::now()
            .strftime("%Y-%m-%dT%H:%M:%S%.3fZ")
            .to_string(),
        model: "PC",
        serial_number: "",
        locale: "en_US",
        device_type: "Android",
    };

    let mut req = client
        .post(format!("{CF_WARP_API_BASE}/reg"))
        .header("CF-Client-Version", "a-6.11-2223")
        .json(&payload);
    if let Some(jwt) = opts.jwt.as_deref() {
        req = req.header("Cf-Access-Jwt-Assertion", jwt);
    }

    let resp = req
        .send()
        .await
        .context("Cloudflare WARP registration request failed")?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(anyhow!("WARP registration failed ({status}): {body}"));
    }
    let reg: RegisterResponse = resp
        .json()
        .await
        .context("failed to decode WARP registration response")?;

    if let Some(license) = opts.license.as_deref() {
        let lic_resp = client
            .put(format!("{CF_WARP_API_BASE}/reg/{}/account", reg.id))
            .header("CF-Client-Version", "a-6.11-2223")
            .bearer_auth(&reg.token)
            .json(&serde_json::json!({ "license": license }))
            .send()
            .await
            .context("WARP+ license binding request failed")?;
        if !lic_resp.status().is_success() {
            let status = lic_resp.status();
            let body = lic_resp.text().await.unwrap_or_default();
            return Err(anyhow!("WARP+ license binding failed ({status}): {body}"));
        }
    }

    let peer_public_key = reg
        .config
        .peers
        .first()
        .map(|p| p.public_key.clone())
        .unwrap_or_default();
    let local_address = vec![
        format!("{}/32", reg.config.interface.addresses.v4),
        format!("{}/128", reg.config.interface.addresses.v6),
    ];

    let output = WarpOutput {
        id: reg.id,
        endpoint: opts.endpoint,
        private_key,
        peer_public_key,
        local_address,
    };

    if opts.json {
        println!("{}", serde_json::to_string_pretty(&output)?);
    } else {
        println!("{}", format_dae_snippet(&opts.name, &output));
    }
    Ok(())
}

fn format_dae_snippet(name: &str, out: &WarpOutput) -> String {
    let mut url = url::Url::parse(&format!("masque://{}/", out.endpoint))
        .unwrap_or_else(|_| url::Url::parse("masque://162.159.198.1:443/").expect("valid URL"));
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("masque_warp", "true");
        pairs.append_pair("masque_private_key", &out.private_key);
        if !out.peer_public_key.is_empty() {
            pairs.append_pair("masque_peer_public_key", &out.peer_public_key);
        }
        pairs.append_pair("masque_local_address", &out.local_address.join(","));
        pairs.append_pair("masque_mtu", "1280");
        pairs.append_pair("masque_congestion", "bbr");
    }
    format!(
        "# Cloudflare WARP device id: {}\nnode {{\n    {name}: '{}'\n}}",
        out.id, url
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_keypair_and_formats_parseable_masque_uri() {
        let (priv_b64, pub_b64) = generate_ecdsa_p256_keypair().unwrap();
        assert!(!priv_b64.is_empty());
        assert!(!pub_b64.is_empty());
        let out = WarpOutput {
            id: "test-id".into(),
            endpoint: DEFAULT_WARP_ENDPOINT.into(),
            private_key: priv_b64,
            peer_public_key: pub_b64,
            local_address: vec!["172.16.0.2/32".into(), "2606:4700:110::2/128".into()],
        };
        let snippet = format_dae_snippet("warp_masque", &out);
        assert!(snippet.contains("masque_warp=true"));
        assert!(snippet.contains("masque_private_key="));
        assert!(snippet.contains("masque_peer_public_key="));
    }
}
