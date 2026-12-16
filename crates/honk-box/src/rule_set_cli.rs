//! Cross-platform `honk-box rule-set` subcommand (`compile`, `match`, `inspect`).

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use honk_router::srs::{SrsMatchInput, SrsRuleSet};

/// If `argv[1] == "rule-set"`, handle the subcommand and return `Some(Result)`.
pub fn try_run_from_args() -> Option<Result<()>> {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) != Some("rule-set") {
        return None;
    }
    Some(run(&args[2..]))
}

fn run(args: &[String]) -> Result<()> {
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return Ok(());
    };
    match cmd {
        "compile" => cmd_compile(&args[1..]),
        "match" => cmd_match(&args[1..]),
        "inspect" => cmd_inspect(&args[1..]),
        "-h" | "--help" | "help" => {
            print_usage();
            Ok(())
        }
        other => bail!("unknown rule-set subcommand '{other}' (expected compile, match, inspect)"),
    }
}

fn print_usage() {
    println!(
        "Usage:\n  honk-box rule-set compile <source.json> [-o <output.srs>]\n  honk-box rule-set match <file.srs|file.json> <domain-or-ip>\n  honk-box rule-set inspect <file.srs|file.json>"
    );
}

fn load_any(path: &Path) -> Result<SrsRuleSet> {
    let bytes = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    if bytes.starts_with(&honk_router::srs::SRS_MAGIC) {
        SrsRuleSet::from_bytes(&bytes)
    } else {
        let text = std::str::from_utf8(&bytes).context("rule-set source is not valid UTF-8")?;
        SrsRuleSet::from_source_json(text)
    }
}

fn cmd_compile(args: &[String]) -> Result<()> {
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--output" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    bail!("missing value after -o/--output");
                };
                output = Some(PathBuf::from(val));
            }
            arg if input.is_none() => input = Some(PathBuf::from(arg)),
            other => bail!("unexpected argument '{other}'"),
        }
        i += 1;
    }
    let input = input.ok_or_else(|| anyhow::anyhow!("missing source JSON path"))?;
    let output = output.unwrap_or_else(|| input.with_extension("srs"));
    let text = std::fs::read_to_string(&input)
        .with_context(|| format!("read source {}", input.display()))?;
    let rule_set = SrsRuleSet::from_source_json(&text)?;
    let bytes = rule_set.to_bytes()?;
    std::fs::write(&output, &bytes)
        .with_context(|| format!("write binary {}", output.display()))?;
    println!(
        "Compiled {} -> {} (v{}, {} rule(s), {} bytes)",
        input.display(),
        output.display(),
        rule_set.version,
        rule_set.rules.len(),
        bytes.len()
    );
    Ok(())
}

fn cmd_match(args: &[String]) -> Result<()> {
    if args.len() < 2 {
        bail!("usage: honk-box rule-set match <file.srs|file.json> <domain-or-ip>");
    }
    let path = Path::new(&args[0]);
    let target = args[1].as_str();
    let rule_set = load_any(path)?;
    let input = if let Ok(ip) = target.parse::<IpAddr>() {
        SrsMatchInput {
            dst_ip: Some(ip),
            ..Default::default()
        }
    } else {
        SrsMatchInput {
            domain: Some(target),
            ..Default::default()
        }
    };
    let matched = rule_set.matches(&input);
    println!("{}", if matched { "MATCH" } else { "NO_MATCH" });
    Ok(())
}

fn cmd_inspect(args: &[String]) -> Result<()> {
    let Some(path) = args.first().map(Path::new) else {
        bail!("usage: honk-box rule-set inspect <file.srs|file.json>");
    };
    let rule_set = load_any(path)?;
    let pure_ip_cidrs = rule_set.as_pure_dst_ip_cidrs().map(|v| v.len());
    println!(
        "version={} rules={} pure_ip_ebpf_lpm={}",
        rule_set.version,
        rule_set.rules.len(),
        pure_ip_cidrs
            .map(|n| format!("yes ({n} cidrs)"))
            .unwrap_or_else(|| "no".to_owned())
    );
    Ok(())
}
