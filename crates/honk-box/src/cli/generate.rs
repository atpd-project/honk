//! `honk-box generate` subcommand: `uuid`, `rand-base64`, `reality-keypair`,
//! `wg-keypair`, `short-id`.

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
        "rand-base64" => {
            let len: usize = args
                .get(1)
                .ok_or_else(|| anyhow::anyhow!("usage: honk-box generate rand-base64 <bytes>"))?
                .parse()?;
            if len == 0 || len > 4096 {
                bail!("byte length must be between 1 and 4096");
            }
            let mut buf = vec![0u8; len];
            fill_random(&mut buf)?;
            println!("{}", STANDARD.encode(&buf));
            Ok(())
        }
        "reality-keypair" => {
            let mut raw = [0u8; 32];
            fill_random(&mut raw)?;
            let secret = StaticSecret::from(raw);
            let public = PublicKey::from(&secret);
            println!("PrivateKey: {}", URL_SAFE_NO_PAD.encode(secret.to_bytes()));
            println!("PublicKey: {}", URL_SAFE_NO_PAD.encode(public.as_bytes()));
            Ok(())
        }
        "wg-keypair" => {
            let mut raw = [0u8; 32];
            fill_random(&mut raw)?;
            let secret = StaticSecret::from(raw);
            let public = PublicKey::from(&secret);
            println!("PrivateKey: {}", STANDARD.encode(secret.to_bytes()));
            println!("PublicKey: {}", STANDARD.encode(public.as_bytes()));
            Ok(())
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
        "-h" | "--help" | "help" => {
            print_usage();
            Ok(())
        }
        other => bail!(
            "unknown generate target '{other}' (expected uuid, rand-base64, reality-keypair, wg-keypair, short-id, warp-masque)"
        ),
    }
}

fn fill_random(buf: &mut [u8]) -> Result<()> {
    let rng = SystemRandom::new();
    rng.fill(buf)
        .map_err(|_| anyhow::anyhow!("system CSPRNG failed"))
}

fn print_usage() {
    println!(
        "Usage:\n  honk-box generate uuid\n  honk-box generate rand-base64 <bytes>\n  honk-box generate reality-keypair\n  honk-box generate wg-keypair\n  honk-box generate short-id [1..8]\n  honk-box generate warp-masque [args...]"
    );
}
