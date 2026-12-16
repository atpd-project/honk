//! `honk-box generate` subcommand aligned with `sing-box generate`:
//! `rand`, `rand-base64`, `uuid`, `reality-keypair`, `wg-keypair`,
//! `ech-keypair`, `tls-keypair`, `warp-wireguard`, `warp-masque`, `short-id`.

use std::fmt::Write as _;

use anyhow::{Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ring::rand::{SecureRandom, SystemRandom};
use x25519_dalek::{PublicKey, StaticSecret};

pub fn run(args: &[String]) -> Result<()> {
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return Ok(());
    };
    match cmd {
        "uuid" => {
            println!("{}", uuid::Uuid::new_v4());
            Ok(())
        }
        "rand" => cmd_rand(&args[1..]),
        "rand-base64" => {
            let mut forwarded = vec!["--base64".to_owned()];
            forwarded.extend(args[1..].iter().cloned());
            cmd_rand(&forwarded)
        }
        "reality-keypair" => {
            let (secret, public) = gen_x25519()?;
            println!("PrivateKey: {}", URL_SAFE_NO_PAD.encode(secret.to_bytes()));
            println!("PublicKey: {}", URL_SAFE_NO_PAD.encode(public.as_bytes()));
            Ok(())
        }
        "wg-keypair" => {
            let (secret, public) = gen_x25519()?;
            println!("PrivateKey: {}", STANDARD.encode(secret.to_bytes()));
            println!("PublicKey: {}", STANDARD.encode(public.as_bytes()));
            Ok(())
        }
        "ech-keypair" => cmd_ech_keypair(&args[1..]),
        "tls-keypair" => cmd_tls_keypair(&args[1..]),
        "warp-wireguard" => cmd_warp_wireguard(&args[1..]),
        "warp-masque" => {
            #[cfg(all(unix, feature = "core"))]
            {
                super::tool::run_warp_masque(&args[1..])
            }
            #[cfg(not(all(unix, feature = "core")))]
            {
                bail!("generate warp-masque requires honk-box built with --features core on Unix")
            }
        }
        "short-id" => {
            let len: usize = args.get(1).map(|s| s.parse()).transpose()?.unwrap_or(8);
            if len == 0 || len > 8 {
                bail!("REALITY short-id length must be between 1 and 8 bytes");
            }
            let mut buf = vec![0u8; len];
            fill_random(&mut buf)?;
            let hex: String = buf.iter().map(|b| format!("{b:02x}")).collect();
            println!("{hex}");
            Ok(())
        }
        "-h" | "--help" | "help" => {
            print_usage();
            Ok(())
        }
        other => bail!(
            "unknown generate target '{other}' (expected rand, uuid, reality-keypair, wg-keypair, ech-keypair, tls-keypair, warp-wireguard, warp-masque)"
        ),
    }
}

fn cmd_rand(args: &[String]) -> Result<()> {
    let mut use_hex = false;
    let mut len_str: Option<&str> = None;
    for arg in args {
        match arg.as_str() {
            "--hex" => use_hex = true,
            "--base64" => use_hex = false,
            s if !s.starts_with('-') => len_str = Some(s),
            other => bail!("unknown rand flag '{other}' (expected --base64 or --hex)"),
        }
    }
    let len: usize = len_str
        .ok_or_else(|| anyhow::anyhow!("usage: honk-box generate rand [--base64|--hex] <bytes>"))?
        .parse()?;
    if len == 0 || len > 4096 {
        bail!("byte length must be between 1 and 4096");
    }
    let mut buf = vec![0u8; len];
    fill_random(&mut buf)?;
    if use_hex {
        let hex: String = buf.iter().map(|b| format!("{b:02x}")).collect();
        println!("{hex}");
    } else {
        println!("{}", STANDARD.encode(&buf));
    }
    Ok(())
}

/// Generate an RFC 9460 / TLS ECH Draft-13 (`0xfe0d`) X25519 keypair and
/// `ECHConfigList`, formatted identically to `sing-box generate ech-keypair`.
fn cmd_ech_keypair(args: &[String]) -> Result<()> {
    let public_name = args
        .first()
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("cloudflare-ech.com");
    if public_name.len() > 255 {
        bail!("ECH public_name exceeds 255 bytes");
    }
    let (secret, public) = gen_x25519()?;
    let mut config_id = [0u8; 1];
    fill_random(&mut config_id)?;

    // Build ECHConfigContents:
    // config_id(1) + kem_id(0x0020=X25519) + pub_len(2) + pub(32)
    // + cipher_suites_len(2) + [HKDF-SHA256(0x0001)+AES-128-GCM(0x0001), HKDF-SHA256(0x0001)+ChaCha20Poly1305(0x0003)]
    // + max_name_len(1) + public_name_len(1) + public_name + extensions_len(2)
    let mut contents = Vec::with_capacity(64 + public_name.len());
    contents.push(config_id[0]);
    contents.extend_from_slice(&0x0020u16.to_be_bytes());
    contents.extend_from_slice(&32u16.to_be_bytes());
    contents.extend_from_slice(public.as_bytes());
    contents.extend_from_slice(&8u16.to_be_bytes());
    contents.extend_from_slice(&0x0001u16.to_be_bytes());
    contents.extend_from_slice(&0x0001u16.to_be_bytes());
    contents.extend_from_slice(&0x0001u16.to_be_bytes());
    contents.extend_from_slice(&0x0003u16.to_be_bytes());
    contents.push(64u8);
    contents.push(public_name.len() as u8);
    contents.extend_from_slice(public_name.as_bytes());
    contents.extend_from_slice(&0u16.to_be_bytes());

    let mut config = Vec::with_capacity(4 + contents.len());
    config.extend_from_slice(&0xfe0du16.to_be_bytes());
    config.extend_from_slice(&(contents.len() as u16).to_be_bytes());
    config.extend_from_slice(&contents);

    let mut config_list = Vec::with_capacity(2 + config.len());
    config_list.extend_from_slice(&(config.len() as u16).to_be_bytes());
    config_list.extend_from_slice(&config);

    // ECHKey format (matches sing-box): u16(priv_len) + priv + u16(config_len) + config
    let mut key_blob = Vec::with_capacity(4 + 32 + config.len());
    key_blob.extend_from_slice(&32u16.to_be_bytes());
    key_blob.extend_from_slice(&secret.to_bytes());
    key_blob.extend_from_slice(&(config.len() as u16).to_be_bytes());
    key_blob.extend_from_slice(&config);

    println!("{}", encode_pem("ECH CONFIGS", &config_list));
    println!("{}", encode_pem("ECH KEYS", &key_blob));
    Ok(())
}

fn cmd_tls_keypair(args: &[String]) -> Result<()> {
    #[cfg(all(unix, feature = "core"))]
    {
        use boring::asn1::Asn1Time;
        use boring::bn::BigNum;
        use boring::ec::{EcGroup, EcKey};
        use boring::hash::MessageDigest;
        use boring::nid::Nid;
        use boring::pkey::PKey;
        use boring::x509::extension::SubjectAlternativeName;
        use boring::x509::{X509Builder, X509NameBuilder};

        let mut server_name: Option<&str> = None;
        let mut months: u32 = 3;
        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "-m" | "--months" => {
                    i += 1;
                    let Some(v) = args.get(i) else {
                        bail!("missing value after -m/--months");
                    };
                    months = v.parse()?;
                }
                s if server_name.is_none() => server_name = Some(s),
                other => bail!("unexpected argument '{other}'"),
            }
            i += 1;
        }
        let server_name = server_name.ok_or_else(|| {
            anyhow::anyhow!("usage: honk-box generate tls-keypair <server-name> [-m <months>]")
        })?;
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
        let ec_key = EcKey::generate(&group)?;
        let pkey = PKey::from_ec_key(ec_key)?;

        let mut name_builder = X509NameBuilder::new()?;
        name_builder.append_entry_by_text("CN", server_name)?;
        let name = name_builder.build();

        let mut builder = X509Builder::new()?;
        builder.set_version(2)?;
        let mut serial_bytes = [0u8; 8];
        fill_random(&mut serial_bytes)?;
        serial_bytes[0] &= 0x7f;
        let serial = BigNum::from_slice(&serial_bytes)?.to_asn1_integer()?;
        builder.set_serial_number(&serial)?;
        builder.set_subject_name(&name)?;
        builder.set_issuer_name(&name)?;
        builder.set_pubkey(&pkey)?;
        let not_before = Asn1Time::days_from_now(0)?;
        let not_after = Asn1Time::days_from_now(months.saturating_mul(30).max(1))?;
        builder.set_not_before(&not_before)?;
        builder.set_not_after(&not_after)?;
        let san = SubjectAlternativeName::new()
            .dns(server_name)
            .build(&builder.x509v3_context(None, None))?;
        builder.append_extension(&san)?;
        builder.sign(&pkey, MessageDigest::sha256())?;

        let cert_pem = String::from_utf8(builder.build().to_pem()?)?;
        let key_pem = String::from_utf8(pkey.private_key_to_pem_pkcs8()?)?;
        print!("{key_pem}{cert_pem}");
        Ok(())
    }
    #[cfg(not(all(unix, feature = "core")))]
    {
        let _ = args;
        bail!("generate tls-keypair requires honk-box built with --features core on Unix")
    }
}

fn cmd_warp_wireguard(args: &[String]) -> Result<()> {
    let mut tag = "warp".to_owned();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--tag"
            && let Some(v) = args.get(i + 1)
        {
            tag = v.clone();
            i += 2;
            continue;
        }
        i += 1;
    }
    let (secret, public) = gen_x25519()?;
    let endpoint = serde_json::json!({
        "type": "wireguard",
        "tag": tag,
        "system": false,
        "mtu": 1280,
        "address": ["172.16.0.2/32", "2606:4700:110:8a36:df92:102a:9602:fa18/128"],
        "private_key": STANDARD.encode(secret.to_bytes()),
        "peers": [{
            "address": "engage.cloudflareclient.com",
            "port": 2408,
            "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
            "allowed_ips": ["0.0.0.0/0", "::/0"]
        }],
        "_generated_public_key": STANDARD.encode(public.as_bytes())
    });
    println!("{}", serde_json::to_string_pretty(&endpoint)?);
    Ok(())
}

fn gen_x25519() -> Result<(StaticSecret, PublicKey)> {
    let mut raw = [0u8; 32];
    fill_random(&mut raw)?;
    let secret = StaticSecret::from(raw);
    let public = PublicKey::from(&secret);
    Ok((secret, public))
}

fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    let _ = write!(out, "-----END {label}-----");
    out
}

fn fill_random(buf: &mut [u8]) -> Result<()> {
    let rng = SystemRandom::new();
    rng.fill(buf)
        .map_err(|_| anyhow::anyhow!("system CSPRNG failed"))
}

fn print_usage() {
    println!(
        "Usage:\n  honk-box generate rand [--base64|--hex] <bytes>\n  honk-box generate uuid\n  honk-box generate reality-keypair\n  honk-box generate wg-keypair\n  honk-box generate ech-keypair [public-name]\n  honk-box generate tls-keypair <server-name> [-m <months>]\n  honk-box generate warp-wireguard [--tag warp]\n  honk-box generate warp-masque [args...]"
    );
}
