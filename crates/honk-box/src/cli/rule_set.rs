//! `honk-box rule-set` subcommand.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use honk_router::srs::{SrsHeadlessRule, SrsMatchInput, SrsRuleSet};

pub fn run_rule_set(args: &[String]) -> Result<()> {
    let Some(cmd) = args.first().map(String::as_str) else {
        print_rule_set_usage();
        return Ok(());
    };
    match cmd {
        "compile" => cmd_compile(&args[1..]),
        "decompile" => cmd_decompile(&args[1..]),
        "convert" => cmd_convert(&args[1..]),
        "upgrade" => cmd_upgrade(&args[1..]),
        "format" => cmd_format(&args[1..]),
        "match" => cmd_match(&args[1..]),
        "merge" => cmd_merge(&args[1..]),
        "inspect" => cmd_inspect(&args[1..]),
        "-h" | "--help" | "help" => {
            print_rule_set_usage();
            Ok(())
        }
        other => bail!(
            "unknown rule-set subcommand '{other}' (expected compile, decompile, convert, upgrade, format, match, merge, inspect)"
        ),
    }
}

fn print_rule_set_usage() {
    println!(
        "Usage:\n  honk-box rule-set compile <source.json> [-o <output.srs>]\n  honk-box rule-set decompile <input.srs> [-o <output.json|->]\n  honk-box rule-set convert [--type adguard] <input.txt> [-o <output.srs>]\n  honk-box rule-set upgrade <input.srs> [-o <output.srs>]\n  honk-box rule-set format <source.json> [-w]\n  honk-box rule-set match <file.srs|file.json> <domain-or-ip>\n  honk-box rule-set merge <output.srs> <input1> <input2> [...]\n  honk-box rule-set inspect <file.srs|file.json>"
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

fn cmd_decompile(args: &[String]) -> Result<()> {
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
    let input = input.ok_or_else(|| anyhow::anyhow!("missing .srs path"))?;
    let rs = SrsRuleSet::from_file(&input)?;
    if has_adguard_rule(&rs.rules) {
        bail!("unable to decompile binary AdGuard rules to rule-set.");
    }
    let json = rule_set_to_json(&rs);
    let mut rendered = serde_json::to_string_pretty(&json)?;
    rendered.push('\n');
    let out = output.unwrap_or_else(|| input.with_extension("json"));
    if out.as_os_str() == "-" {
        print!("{rendered}");
    } else {
        std::fs::write(&out, &rendered).with_context(|| format!("write {}", out.display()))?;
        println!("Decompiled {} -> {}", input.display(), out.display());
    }
    Ok(())
}

fn has_adguard_rule(rules: &[SrsHeadlessRule]) -> bool {
    rules.iter().any(|r| match r {
        SrsHeadlessRule::Default(d) => d.adguard_domain.is_some(),
        SrsHeadlessRule::Logical(l) => has_adguard_rule(&l.rules),
    })
}

fn cmd_convert(args: &[String]) -> Result<()> {
    let mut kind = "adguard".to_owned();
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-t" | "--type" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    bail!("missing value after -t/--type");
                };
                kind = val.to_ascii_lowercase();
            }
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
    if kind != "adguard" {
        bail!("unsupported convert type '{kind}' (supported: adguard)");
    }
    let input = input.ok_or_else(|| anyhow::anyhow!("missing input filter path"))?;
    let output = output.unwrap_or_else(|| input.with_extension("srs"));
    let text = std::fs::read_to_string(&input)
        .with_context(|| format!("read filter {}", input.display()))?;
    let mut suffixes = Vec::new();
    let mut exact = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with('!')
            || line.starts_with('#')
            || line.starts_with("@@")
            || line.contains('$')
            || line.contains('/')
        {
            continue;
        }
        if let Some(rest) = line.strip_prefix("||") {
            let domain = rest.trim_end_matches('^').trim_matches('.');
            if !domain.is_empty() && !domain.contains('*') {
                suffixes.push(domain.to_ascii_lowercase());
            }
        } else if let Some(rest) = line.strip_prefix('|') {
            let domain = rest.trim_end_matches('^').trim_matches('.');
            if !domain.is_empty() && !domain.contains('*') {
                exact.push(domain.to_ascii_lowercase());
            }
        }
    }
    let mut rule = serde_json::Map::new();
    if !exact.is_empty() {
        rule.insert("domain".into(), serde_json::json!(exact));
    }
    if !suffixes.is_empty() {
        rule.insert("domain_suffix".into(), serde_json::json!(suffixes));
    }
    let source = serde_json::json!({ "version": 3, "rules": [rule] });
    let rs = SrsRuleSet::from_source_json(&serde_json::to_string(&source)?)?;
    let bytes = rs.to_bytes()?;
    std::fs::write(&output, &bytes).with_context(|| format!("write {}", output.display()))?;
    println!(
        "Converted {} -> {} ({} exact, {} suffix, {} bytes)",
        input.display(),
        output.display(),
        exact.len(),
        suffixes.len(),
        bytes.len()
    );
    Ok(())
}

fn cmd_upgrade(args: &[String]) -> Result<()> {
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
    let input = input.ok_or_else(|| anyhow::anyhow!("missing .srs path"))?;
    let output = output.unwrap_or_else(|| input.clone());
    let mut rs = SrsRuleSet::from_file(&input)?;
    let old_ver = rs.version;
    rs.version = honk_router::srs::SRS_MAX_VERSION;
    let bytes = rs.to_bytes()?;
    std::fs::write(&output, &bytes).with_context(|| format!("write {}", output.display()))?;
    println!(
        "Upgraded {} (v{old_ver} -> v{}) -> {} ({} bytes)",
        input.display(),
        rs.version,
        output.display(),
        bytes.len()
    );
    Ok(())
}

fn rule_set_to_json(rs: &SrsRuleSet) -> serde_json::Value {
    serde_json::json!({
        "version": rs.version,
        "rules": rs.rules.iter().map(headless_rule_to_json).collect::<Vec<_>>(),
    })
}

fn headless_rule_to_json(rule: &SrsHeadlessRule) -> serde_json::Value {
    match rule {
        SrsHeadlessRule::Logical(l) => {
            let mut map = serde_json::Map::new();
            map.insert("type".into(), serde_json::json!("logical"));
            map.insert(
                "mode".into(),
                serde_json::json!(match l.mode {
                    honk_router::srs::SrsLogicalMode::And => "and",
                    honk_router::srs::SrsLogicalMode::Or => "or",
                }),
            );
            map.insert(
                "rules".into(),
                serde_json::Value::Array(l.rules.iter().map(headless_rule_to_json).collect()),
            );
            if l.invert {
                map.insert("invert".into(), serde_json::json!(true));
            }
            serde_json::Value::Object(map)
        }
        SrsHeadlessRule::Default(d) => {
            let mut map = serde_json::Map::new();
            if !d.query_type.is_empty() {
                map.insert("query_type".into(), serde_json::json!(d.query_type));
            }
            if !d.network.is_empty() {
                map.insert("network".into(), serde_json::json!(d.network));
            }
            if let Some(ref domain_matcher) = d.domain {
                let (domains, suffixes) = domain_matcher.dump();
                if !domains.is_empty() {
                    map.insert("domain".into(), serde_json::json!(domains));
                }
                if !suffixes.is_empty() {
                    map.insert("domain_suffix".into(), serde_json::json!(suffixes));
                }
            }
            if !d.domain_keyword.is_empty() {
                map.insert("domain_keyword".into(), serde_json::json!(d.domain_keyword));
            }
            if !d.domain_regex_raw.is_empty() {
                map.insert("domain_regex".into(), serde_json::json!(d.domain_regex_raw));
            }
            if let Some(ref ip_set) = d.ip_set {
                let cidrs: Vec<String> = ip_set
                    .to_cidrs()
                    .into_iter()
                    .map(|n| n.to_string())
                    .collect();
                if !cidrs.is_empty() {
                    map.insert("ip_cidr".into(), serde_json::json!(cidrs));
                }
            }
            if let Some(ref sip_set) = d.source_ip_set {
                let cidrs: Vec<String> = sip_set
                    .to_cidrs()
                    .into_iter()
                    .map(|n| n.to_string())
                    .collect();
                if !cidrs.is_empty() {
                    map.insert("source_ip_cidr".into(), serde_json::json!(cidrs));
                }
            }
            if !d.port.is_empty() {
                map.insert("port".into(), serde_json::json!(d.port));
            }
            if !d.port_range_raw.is_empty() {
                map.insert("port_range".into(), serde_json::json!(d.port_range_raw));
            }
            if !d.source_port.is_empty() {
                map.insert("source_port".into(), serde_json::json!(d.source_port));
            }
            if !d.source_port_range_raw.is_empty() {
                map.insert(
                    "source_port_range".into(),
                    serde_json::json!(d.source_port_range_raw),
                );
            }
            if !d.process_name.is_empty() {
                map.insert("process_name".into(), serde_json::json!(d.process_name));
            }
            if !d.process_path.is_empty() {
                map.insert("process_path".into(), serde_json::json!(d.process_path));
            }
            if !d.package_name.is_empty() {
                map.insert("package_name".into(), serde_json::json!(d.package_name));
            }
            if d.invert {
                map.insert("invert".into(), serde_json::json!(true));
            }
            serde_json::Value::Object(map)
        }
    }
}

fn cmd_format(args: &[String]) -> Result<()> {
    let write = args.iter().any(|a| a == "-w" || a == "--write");
    let path = args
        .iter()
        .find(|a| !a.starts_with('-'))
        .map(Path::new)
        .ok_or_else(|| anyhow::anyhow!("usage: honk-box rule-set format <source.json> [-w]"))?;
    let raw = std::fs::read_to_string(path)?;
    let val: serde_json::Value = serde_json::from_str(&raw)?;
    let mut formatted = serde_json::to_string_pretty(&val)?;
    formatted.push('\n');
    if write {
        std::fs::write(path, &formatted)?;
    } else {
        print!("{formatted}");
    }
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
    println!(
        "{}",
        if rule_set.matches(&input) {
            "MATCH"
        } else {
            "NO_MATCH"
        }
    );
    Ok(())
}

fn cmd_merge(args: &[String]) -> Result<()> {
    if args.len() < 3 {
        bail!("usage: honk-box rule-set merge <output.srs> <input1> <input2> [...]");
    }
    let output = Path::new(&args[0]);
    let mut version = 1u8;
    let mut rules = Vec::new();
    for src in &args[1..] {
        let rs = load_any(Path::new(src))?;
        version = version.max(rs.version);
        rules.extend(rs.rules);
    }
    let merged = SrsRuleSet { version, rules };
    let bytes = merged.to_bytes()?;
    std::fs::write(output, &bytes).with_context(|| format!("write {}", output.display()))?;
    println!(
        "Merged {} input(s) -> {} (v{}, {} rule(s), {} bytes)",
        args.len() - 1,
        output.display(),
        merged.version,
        merged.rules.len(),
        bytes.len()
    );
    Ok(())
}

fn cmd_inspect(args: &[String]) -> Result<()> {
    let Some(path) = args.first().map(Path::new) else {
        bail!("usage: honk-box rule-set inspect <file.srs|file.json>");
    };
    let rule_set = load_any(path)?;
    let pure_ip_cidrs = rule_set.pure_dst_ip_cidrs().map(|v| v.len());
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
