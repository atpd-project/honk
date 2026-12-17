//! Unified `sing-box`-compatible management CLI for `honk-box`.
//!
//! Global flags (accepted before or after the subcommand):
//! - `-D, --directory <dir>`: create if missing and switch working directory
//! - `-c, --config <path>`: configuration file path (repeatable)
//! - `-C, --config-directory <dir>`: directory of `*.json` fragments (repeatable)
//! - `--disable-color`: disable ANSI color output
//!
//! Subcommands:
//! `run`, `check`, `format`, `merge`, `version`, `schema`,
//! `rule-set`, `generate`, `geoip`, `geosite`, `api`, `tools`.

mod api;
mod generate;
mod rule_set;
#[cfg(all(unix, feature = "core"))]
pub(super) mod tool;

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use honk_config::Config;

/// Result of pre-dispatching `argv`:
/// - `Handled(Ok(()))` / `Handled(Err(_))`: management command finished; exit immediately.
/// - `Run(args)`: hand off `args` (with `-D` already applied and `-c`/`-C` merged) to the runtime.
pub enum Dispatch {
    Handled(Result<()>),
    Run(Vec<String>),
}

#[derive(Default, Debug)]
struct GlobalOpts {
    directory: Option<PathBuf>,
    config_paths: Vec<PathBuf>,
    config_dirs: Vec<PathBuf>,
    disable_color: bool,
}

const KNOWN_SUBCOMMANDS: &[&str] = &[
    "run", "check", "format", "merge", "version", "schema", "rule-set", "generate", "geoip",
    "geosite", "api", "tools",
];

pub fn dispatch_from_env() -> Dispatch {
    let args: Vec<String> = std::env::args().collect();
    dispatch_args(&args)
}

fn dispatch_args(args: &[String]) -> Dispatch {
    let program = args
        .first()
        .cloned()
        .unwrap_or_else(|| "honk-box".to_owned());
    let mut global = GlobalOpts::default();
    let mut subcommand: Option<String> = None;
    let mut rest: Vec<String> = Vec::new();

    let mut i = 1;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-D" | "--directory" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Dispatch::Handled(Err(anyhow::anyhow!(
                        "missing value after -D/--directory"
                    )));
                };
                global.directory = Some(PathBuf::from(val));
            }
            "--disable-color" => {
                global.disable_color = true;
            }
            "-c" | "--config"
                if subcommand.is_none() || is_config_subcommand(subcommand.as_deref()) =>
            {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Dispatch::Handled(Err(anyhow::anyhow!(
                        "missing value after -c/--config"
                    )));
                };
                global.config_paths.push(PathBuf::from(val));
            }
            "-C" | "--config-directory" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Dispatch::Handled(Err(anyhow::anyhow!(
                        "missing value after -C/--config-directory"
                    )));
                };
                global.config_dirs.push(PathBuf::from(val));
            }
            other if subcommand.is_none() && KNOWN_SUBCOMMANDS.contains(&other) => {
                subcommand = Some(other.to_owned());
            }
            other => {
                if let Some(val) = other.strip_prefix("--directory=") {
                    global.directory = Some(PathBuf::from(val));
                } else if let Some(val) = other.strip_prefix("-D=") {
                    global.directory = Some(PathBuf::from(val));
                } else if let Some(val) = other.strip_prefix("--config-directory=") {
                    global.config_dirs.push(PathBuf::from(val));
                } else if let Some(val) = other.strip_prefix("-C=") {
                    global.config_dirs.push(PathBuf::from(val));
                } else if (subcommand.is_none() || is_config_subcommand(subcommand.as_deref()))
                    && let Some(val) = other
                        .strip_prefix("--config=")
                        .or_else(|| other.strip_prefix("-c="))
                {
                    global.config_paths.push(PathBuf::from(val));
                } else {
                    rest.push(other.to_owned());
                }
            }
        }
        i += 1;
    }

    if let Err(err) = apply_global_opts(&global) {
        return Dispatch::Handled(Err(err));
    }

    match subcommand.as_deref() {
        Some("check") => Dispatch::Handled(cmd_check(&global)),
        Some("format") => Dispatch::Handled(cmd_format(&global, &rest)),
        Some("merge") => Dispatch::Handled(cmd_merge(&global, &rest)),
        Some("version") => {
            cmd_version();
            Dispatch::Handled(Ok(()))
        }
        Some("schema") => {
            cmd_schema();
            Dispatch::Handled(Ok(()))
        }
        Some("rule-set") => Dispatch::Handled(rule_set::run_rule_set(&rest)),
        Some("geoip") => Dispatch::Handled(rule_set::run_geoip(&rest)),
        Some("geosite") => Dispatch::Handled(rule_set::run_geosite(&rest)),
        Some("generate") => Dispatch::Handled(generate::run(&rest)),
        Some("api") => Dispatch::Handled(api::run_api(&rest)),
        Some("tools") => Dispatch::Handled(api::run_tools(&rest)),
        Some("run") | None => match build_run_args(&program, &global, &rest) {
            Ok(run_args) => Dispatch::Run(run_args),
            Err(err) => Dispatch::Handled(Err(err)),
        },
        Some(_) => unreachable!(),
    }
}

fn is_config_subcommand(sub: Option<&str>) -> bool {
    matches!(sub, Some("run" | "check" | "format" | "merge"))
}

fn apply_global_opts(global: &GlobalOpts) -> Result<()> {
    if global.disable_color {
        // SAFETY: called at process startup before spawning any worker threads.
        unsafe { std::env::set_var("NO_COLOR", "1") };
    }
    if let Some(ref dir) = global.directory {
        if !dir.exists() {
            std::fs::create_dir_all(dir)
                .with_context(|| format!("create working directory {}", dir.display()))?;
            apply_sudo_ownership(dir);
        }
        std::env::set_current_dir(dir)
            .with_context(|| format!("change working directory to {}", dir.display()))?;
    }
    Ok(())
}

#[cfg(unix)]
fn apply_sudo_ownership(path: &Path) {
    let uid = std::env::var("SUDO_UID")
        .ok()
        .and_then(|v| v.parse::<u32>().ok());
    let gid = std::env::var("SUDO_GID")
        .ok()
        .and_then(|v| v.parse::<u32>().ok());
    if let (Some(uid), Some(gid)) = (uid, gid)
        && let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
    {
        // SAFETY: `c_path` is a valid NUL-terminated path string.
        unsafe {
            let _ = libc::chown(c_path.as_ptr(), uid, gid);
        }
    }
}

#[cfg(not(unix))]
fn apply_sudo_ownership(_path: &Path) {}

fn read_config_source(path: &Path) -> Result<String> {
    if path == Path::new("stdin") {
        use std::io::Read as _;
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .context("read config from stdin")?;
        return Ok(buf);
    }
    std::fs::read_to_string(path).with_context(|| format!("read config {}", path.display()))
}

fn parse_jsonc_value(raw: &str, label: &Path) -> Result<serde_json::Value> {
    let cleaned = honk_config::strip_jsonc(raw);
    serde_json::from_str(&cleaned).with_context(|| format!("parse JSON {}", label.display()))
}

fn build_run_args(program: &str, global: &GlobalOpts, rest: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::with_capacity(rest.len() + 4);
    out.push(program.to_owned());
    let total_sources = global.config_paths.len() + global.config_dirs.len();
    let is_single_stdin = total_sources == 1
        && global.config_dirs.is_empty()
        && global.config_paths[0] == Path::new("stdin");
    if total_sources == 1 && global.config_dirs.is_empty() && !is_single_stdin {
        out.push("-c".to_owned());
        out.push(global.config_paths[0].to_string_lossy().into_owned());
    } else if total_sources > 1 || !global.config_dirs.is_empty() || is_single_stdin {
        let merged = merge_config_sources(&global.config_paths, &global.config_dirs)?;
        let merged_path =
            std::env::temp_dir().join(format!("honk-box-merged-{}.json", std::process::id()));
        let rendered = serde_json::to_string_pretty(&merged)?;
        std::fs::write(&merged_path, rendered)
            .with_context(|| format!("write merged config {}", merged_path.display()))?;
        out.push("-c".to_owned());
        out.push(merged_path.to_string_lossy().into_owned());
    } else if global.directory.is_some() {
        out.push("-c".to_owned());
        out.push("config.json".to_owned());
    }
    out.extend(rest.iter().cloned());
    Ok(out)
}

fn collect_config_files(paths: &[PathBuf], dirs: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for p in paths {
        files.push(p.clone());
    }
    for dir in dirs {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
            .with_context(|| format!("read config directory {}", dir.display()))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.is_file()
                    && p.extension()
                        .and_then(|ext| ext.to_str())
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
            })
            .collect();
        entries.sort();
        files.extend(entries);
    }
    if files.is_empty() {
        files.push(PathBuf::from("config.json"));
    }
    Ok(files)
}

/// Deep-merge multiple JSON configuration files following `sing-box merge`
/// semantics (arrays concatenate in declaration order; objects merge recursively;
/// scalars are overridden by later files).
pub fn merge_config_sources(paths: &[PathBuf], dirs: &[PathBuf]) -> Result<serde_json::Value> {
    let files = collect_config_files(paths, dirs)?;
    let mut merged = serde_json::Value::Object(serde_json::Map::new());
    for file in &files {
        let raw = read_config_source(file)?;
        let val = parse_jsonc_value(&raw, file)?;
        deep_merge(&mut merged, val);
    }
    Ok(merged)
}

fn deep_merge(dst: &mut serde_json::Value, src: serde_json::Value) {
    match (dst, src) {
        (serde_json::Value::Object(dst_map), serde_json::Value::Object(src_map)) => {
            for (k, v) in src_map {
                match dst_map.get_mut(&k) {
                    Some(existing) => deep_merge(existing, v),
                    None => {
                        dst_map.insert(k, v);
                    }
                }
            }
        }
        (serde_json::Value::Array(dst_arr), serde_json::Value::Array(mut src_arr)) => {
            dst_arr.append(&mut src_arr);
        }
        (slot, replacement) => *slot = replacement,
    }
}

fn cmd_check(global: &GlobalOpts) -> Result<()> {
    let merged = merge_config_sources(&global.config_paths, &global.config_dirs)?;
    let text = serde_json::to_string(&merged)?;
    // Single strict pass: fail closed on legacy dae sections and unknown keys,
    // then parse and validate once. `check` runs before tracing is initialized,
    // so non-terminal parse diagnostics are printed here instead of logged.
    let mut diagnostics = Vec::new();
    let parsed = Config::check_sing_box_strict_with_diagnostics(&text, &mut diagnostics);
    for line in format_check_diagnostics(&diagnostics) {
        eprintln!("{line}");
    }
    let config = parsed.map_err(|e| {
        // The operator's own keys are safe to echo in the local CLI.
        let unknown = honk_config::config::unknown_sing_box_keys(&merged);
        if unknown.is_empty() {
            anyhow::anyhow!("{}", e.into_legacy())
        } else {
            anyhow::anyhow!("{} (keys: {})", e.into_legacy(), unknown.join(", "))
        }
    })?;

    // Dry-run outbound reference check (sing-box `check` parity).
    let is_valid_outbound = |name: &str| {
        let trimmed = name.trim();
        trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("direct")
            || trimmed.eq_ignore_ascii_case("must_direct")
            || trimmed.eq_ignore_ascii_case("block")
            || config.nodes.iter().any(|n| n.name == trimmed)
            || config.groups.iter().any(|g| g.name == trimmed)
            || config.endpoints.iter().any(|e| e.name == trimmed)
            || config.tailscales.iter().any(|t| t.name == trimmed)
    };
    for (idx, rule) in config.routing.rules.iter().enumerate() {
        if !is_valid_outbound(rule.outbound.as_str()) {
            bail!(
                "route.rules[{}].outbound '{}' references an undeclared outbound, group, or endpoint",
                idx + 1,
                rule.outbound.as_str()
            );
        }
    }
    if !is_valid_outbound(&config.routing.default_outbound) {
        bail!(
            "route.final '{}' references an undeclared outbound, group, or endpoint",
            config.routing.default_outbound
        );
    }

    // Dry-run compile router + local `.srs`/source rule-sets + BoxRuntime managers.
    honk_router::Router::from_config(&config.routing)
        .map_err(|e| anyhow::anyhow!("route compilation failed: {e}"))?;
    honk_core::box_runtime::BoxRuntime::from_config(&config)
        .map_err(|e| anyhow::anyhow!("runtime assembly check failed: {e}"))?;

    println!(
        "OK: {} inbound(s), {} outbound node(s), {} group(s), {} endpoint(s), {} route rule(s), {} rule_set(s)",
        config.inbounds.len(),
        config.nodes.len(),
        config.groups.len(),
        config.endpoints.len(),
        config.routing.rules.len(),
        config.routing.rule_set.len()
    );
    Ok(())
}

/// One line per non-terminal diagnostic; terminal findings are the
/// error `check` itself returns, so they are not repeated here.
fn format_check_diagnostics(
    diagnostics: &[honk_config::diagnostic::DetailedDiagnostic],
) -> Vec<String> {
    use honk_config::diagnostic::Severity;
    diagnostics
        .iter()
        .filter(|d| !d.terminal)
        .map(|d| {
            let severity = match d.severity {
                Severity::Info => "info",
                // Non-terminal: loading continues, so even error-severity
                // findings are reported as warnings, as in the log path.
                Severity::Warning | Severity::Error => "warning",
            };
            format!("{severity} [{}] {}: {}", d.code, d.setting, d.message)
        })
        .collect()
}

fn cmd_format(global: &GlobalOpts, args: &[String]) -> Result<()> {
    let write_in_place = args.iter().any(|a| a == "-w" || a == "--write");
    let files = collect_config_files(&global.config_paths, &global.config_dirs)?;
    for file in &files {
        let raw = read_config_source(file)?;
        let val = parse_jsonc_value(&raw, file)?;
        let mut formatted = serde_json::to_string_pretty(&val)?;
        formatted.push('\n');
        if write_in_place {
            std::fs::write(file, &formatted)
                .with_context(|| format!("write {}", file.display()))?;
        } else {
            print!("{formatted}");
        }
    }
    Ok(())
}

fn cmd_merge(global: &GlobalOpts, args: &[String]) -> Result<()> {
    let output = args.first().map(Path::new);
    let merged = merge_config_sources(&global.config_paths, &global.config_dirs)?;
    let mut rendered = serde_json::to_string_pretty(&merged)?;
    rendered.push('\n');
    match output {
        Some(p) if p.as_os_str() != "-" => {
            std::fs::write(p, &rendered).with_context(|| format!("write {}", p.display()))?;
        }
        _ => print!("{rendered}"),
    }
    Ok(())
}

fn cmd_version() {
    let tags: &[&str] = &[
        #[cfg(feature = "core")]
        "core",
        #[cfg(feature = "ebpf")]
        "ebpf",
        #[cfg(feature = "server-inbounds")]
        "server-inbounds",
        #[cfg(feature = "clash-api")]
        "clash-api",
        #[cfg(feature = "native-api")]
        "native-api",
        #[cfg(feature = "native-ui")]
        "native-ui",
        #[cfg(feature = "tailscale")]
        "tailscale",
        #[cfg(feature = "mcp")]
        "mcp",
        #[cfg(all(unix, feature = "jemalloc"))]
        "jemalloc",
        #[cfg(windows)]
        "mimalloc",
    ];

    println!("honk-box version {}", env!("CARGO_PKG_VERSION"));
    println!(
        "Environment: {}/{}",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    println!("Tags: {}", tags.join(","));
}

fn cmd_schema() {
    let schema = serde_json::json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://github.com/atpd-project/honk-box/schema.json",
        "title": "honk-box configuration",
        "type": "object",
        "properties": {
            "$schema": { "type": "string" },
            "log": { "type": "object" },
            "dns": { "type": "object" },
            "ntp": { "type": "object" },
            "certificate": { "type": "object" },
            "certificate_providers": { "type": "array" },
            "http_clients": { "type": "array" },
            "network_namespaces": { "type": "array" },
            "endpoints": { "type": "array" },
            "inbounds": { "type": "array" },
            "outbounds": { "type": "array" },
            "providers": { "type": "array" },
            "route": { "type": "object" },
            "services": { "type": "array" },
            "include": { "type": "array" },
            "experimental": { "type": "object" }
        }
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&schema).expect("schema JSON")
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_multiple_config_fragments_like_sing_box() {
        let dir = std::env::temp_dir().join(format!("honk-box-merge-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let a = dir.join("01-base.json");
        let b = dir.join("02-extra.json");
        std::fs::write(
            &a,
            r#"{
                "log": { "level": "info" },
                "outbounds": [{ "type": "direct", "tag": "direct" }],
                "route": { "rules": [{ "port": 443, "outbound": "direct" }], "final": "direct" }
            }"#,
        )
        .unwrap();
        std::fs::write(
            &b,
            r#"{
                "log": { "level": "debug" },
                "outbounds": [{ "type": "socks", "tag": "p1", "server": "127.0.0.1", "server_port": 1080 }],
                "route": { "rules": [{ "domain_suffix": "example.com", "outbound": "p1" }] }
            }"#,
        )
        .unwrap();
        let merged = merge_config_sources(&[], std::slice::from_ref(&dir)).unwrap();
        let cfg = Config::from_json_str(&serde_json::to_string(&merged).unwrap()).unwrap();
        assert_eq!(cfg.global.log_level, "debug");
        assert_eq!(cfg.nodes.len(), 1);
        assert_eq!(cfg.routing.rules.len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn check_diagnostics_format_warnings_and_skip_terminal() {
        let mut diagnostics = Vec::new();
        Config::from_json_str_with_detailed_diagnostics(
            r#"{"experimental":{"cache_file":{"enabled":true,"path":"cache.db"}}}"#,
            &mut diagnostics,
        )
        .unwrap();
        let lines = format_check_diagnostics(&diagnostics);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("warning [legacy-cache-file] "));
        assert!(lines[0].contains("experimental.cache_file.path"));

        let mut terminal = diagnostics[0].clone();
        terminal.terminal = true;
        assert!(format_check_diagnostics(&[terminal]).is_empty());
    }
}
