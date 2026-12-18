//! Remote `sing-box` rule-set (`.srs` / `.json`) fetcher, `initial_path`
//! seeder, ETag cache, and `update_interval` parser.
//!
//! Aligns with `github.com/sagernet/sing-box/route/rule/rule_set_remote.go`:
//! - `path` and `initial_path` are mutually exclusive
//! - `{tag}` placeholder is expanded in `url`, `path`, and `initial_path`
//! - Startup resolution order: valid local cache -> `initial_path` seed -> remote HTTP GET
//! - ETag (`If-None-Match` / `304 Not Modified`) sidecar next to the cache file
//! - Fail-closed: downloaded bytes are decoded and validated before atomic rename

#[cfg(unix)]
use std::collections::HashMap;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
#[cfg(unix)]
use std::time::{Instant, SystemTime};

use anyhow::{Context, Result, bail};
use honk_config::Config;
use honk_config::routing::RuleSetConfig;
use honk_router::srs::SrsRuleSet;
use http::StatusCode;
use http::header::{ETAG, IF_NONE_MATCH, LOCATION};
#[cfg(unix)]
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

#[cfg(unix)]
use crate::control::ControlCommand;
#[cfg(unix)]
use crate::download_route::{self, Detour, SharedOutbounds};
use crate::marked_http;

const MAX_REMOTE_RULE_SET_BYTES: usize = 64 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;
const FETCH_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_UPDATE_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
#[cfg(unix)]
const MIN_UPDATE_INTERVAL: Duration = Duration::from_secs(60);
#[cfg(unix)]
const UPDATER_TICK_INTERVAL: Duration = Duration::from_secs(30);
#[cfg(unix)]
static RULE_SET_RELOAD_ID: AtomicU64 = AtomicU64::new(0x7000_0000);

/// Prepare all `type: "remote"` entries in `config.routing.rule_set` before
/// router compilation so every remote rule-set has a validated local cache file
/// in `rs.path`. Works identically across Linux, Windows, macOS, and Android.
pub async fn prepare_remote_rule_sets(config: &mut Config) -> Result<()> {
    let has_remote = config
        .routing
        .rule_set
        .iter()
        .any(|rs| rs.kind.eq_ignore_ascii_case("remote"));
    if !has_remote {
        return Ok(());
    }

    let data_dir = resolve_data_dir(config);
    let mut client: Option<marked_http::Client> = None;

    for rs in &mut config.routing.rule_set {
        if !rs.kind.eq_ignore_ascii_case("remote") {
            continue;
        }
        let tag = rs.tag.trim().to_owned();
        if tag.is_empty() {
            bail!("route.rule_set entry has an empty tag");
        }
        let has_path = !rs.path.trim().is_empty();
        let has_initial = !rs.initial_path.trim().is_empty();
        if has_path && has_initial {
            bail!("route.rule_set '{tag}': path and initial_path are mutually exclusive");
        }

        let cache_path = resolve_cache_path(rs, &tag, &data_dir);
        let initial_path = has_initial.then(|| PathBuf::from(expand_tag(&rs.initial_path, &tag)));

        let mut ready = false;
        if cache_path.is_file() {
            match validate_file(&cache_path, &rs.format) {
                Ok(()) => {
                    debug!(tag = %tag, path = %cache_path.display(), "using cached remote rule-set");
                    ready = true;
                }
                Err(err) => {
                    warn!(tag = %tag, path = %cache_path.display(), error = %err, "cached remote rule-set invalid; will re-seed or refetch");
                }
            }
        }

        if !ready && let Some(ref seed_path) = initial_path {
            match seed_from_initial_path(seed_path, &cache_path, &rs.format) {
                Ok(()) => {
                    info!(tag = %tag, initial_path = %seed_path.display(), cache_path = %cache_path.display(), "seeded remote rule-set from initial_path");
                    ready = true;
                }
                Err(err) => {
                    warn!(tag = %tag, initial_path = %seed_path.display(), error = %err, "failed to load rule-set initial_path; falling back to remote fetch");
                }
            }
        }

        if !ready {
            let http_client = match client.as_ref() {
                Some(c) => c,
                None => {
                    let built = marked_http::Client::new()
                        .context("failed to initialize HTTP client for remote rule-set")?;
                    client.insert(built)
                }
            };
            fetch_remote_rule_set(http_client, rs, &tag, &cache_path)
                .await
                .with_context(|| format!("initial remote rule-set '{tag}'"))?;
        }

        // Point `rs.path` at the validated cache file and clear `initial_path`
        // so downstream `load_srs_rule_sets` loads the cache deterministically.
        rs.path = cache_path.to_string_lossy().into_owned();
        rs.initial_path.clear();
    }

    Ok(())
}

/// Manually refresh a single configured `type: "remote"` rule-set by tag using
/// conditional ETag fetch and atomic cache replacement. Returns `Ok(true)` if
/// the cached payload changed, `Ok(false)` on 304 Not Modified or non-remote.
pub async fn refresh_remote_rule_set(config: &Config, tag: &str) -> Result<bool> {
    let rs = config
        .routing
        .rule_set
        .iter()
        .find(|entry| entry.tag == tag)
        .ok_or_else(|| anyhow::anyhow!("rule_set '{tag}' not found"))?;
    if !rs.kind.eq_ignore_ascii_case("remote") {
        return Ok(false);
    }
    let data_dir = resolve_data_dir(config);
    let cache_path = resolve_cache_path(rs, tag, &data_dir);
    let client = marked_http::Client::new()?;
    fetch_remote_rule_set(&client, rs, tag, &cache_path).await
}

/// Fetch one remote rule-set over HTTP(S) with ETag conditional GET, redirect
/// handling, payload decode validation, and atomic cache swap.
pub(crate) async fn fetch_remote_rule_set(
    client: &marked_http::Client,
    rs: &RuleSetConfig,
    tag: &str,
    cache_path: &Path,
) -> Result<bool> {
    let raw_url = expand_tag(&rs.url, tag);
    if raw_url.is_empty() {
        bail!("remote rule-set '{tag}' has an empty url");
    }
    let mut current_url = url::Url::parse(&raw_url)
        .with_context(|| format!("invalid remote rule-set URL '{raw_url}'"))?;

    let etag_path = etag_sidecar_path(cache_path);
    let saved_etag = if cache_path.is_file() {
        std::fs::read_to_string(&etag_path)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    } else {
        None
    };

    for hop in 0..=MAX_REDIRECTS {
        let mut headers = http::HeaderMap::new();
        if let Some(ref etag) = saved_etag
            && let Ok(val) = etag.parse()
        {
            headers.insert(IF_NONE_MATCH, val);
        }
        let response = client
            .get(&current_url, &headers, FETCH_TIMEOUT)
            .await
            .with_context(|| format!("GET {current_url}"))?;
        let status = response.status();

        if matches!(
            status,
            StatusCode::MOVED_PERMANENTLY
                | StatusCode::FOUND
                | StatusCode::SEE_OTHER
                | StatusCode::TEMPORARY_REDIRECT
                | StatusCode::PERMANENT_REDIRECT
        ) {
            if hop == MAX_REDIRECTS {
                bail!("too many redirects fetching remote rule-set '{tag}'");
            }
            let loc = response
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| anyhow::anyhow!("redirect missing Location header"))?;
            current_url = current_url
                .join(loc)
                .with_context(|| format!("invalid redirect Location '{loc}'"))?;
            continue;
        }

        if status == StatusCode::NOT_MODIFIED {
            info!(tag = %tag, "remote rule-set not modified (304)");
            return Ok(false);
        }

        if status != StatusCode::OK {
            bail!("unexpected HTTP status {status} for remote rule-set '{tag}'");
        }

        let new_etag = response
            .headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let mut body = response.into_body();
        let mut bytes = Vec::new();
        while let Some(chunk) = body.chunk().await.context("read remote rule-set body")? {
            if bytes.len().saturating_add(chunk.len()) > MAX_REMOTE_RULE_SET_BYTES {
                bail!("remote rule-set '{tag}' exceeds {MAX_REMOTE_RULE_SET_BYTES} bytes");
            }
            bytes.extend_from_slice(&chunk);
        }

        validate_bytes(&bytes, &rs.format)
            .with_context(|| format!("decode remote rule-set '{tag}'"))?;
        write_atomic(cache_path, &bytes)?;
        if let Some(etag) = new_etag {
            let _ = write_atomic(&etag_path, etag.as_bytes());
        }
        info!(tag = %tag, bytes = bytes.len(), path = %cache_path.display(), "updated remote rule-set");
        return Ok(true);
    }

    bail!("redirect loop fetching remote rule-set '{tag}'")
}

/// Fetch one remote rule-set through `download_detour` (or routing rules /
/// direct) using `download_route::Outbounds::fetch`, with ETag conditional GET,
/// redirects, decode validation, and atomic cache swap.
#[cfg(unix)]
pub(crate) async fn fetch_remote_rule_set_routed(
    outbounds: &download_route::Outbounds<'_>,
    rs: &RuleSetConfig,
    tag: &str,
    cache_path: &Path,
) -> Result<bool> {
    let raw_url = expand_tag(&rs.url, tag);
    if raw_url.is_empty() {
        bail!("remote rule-set '{tag}' has an empty url");
    }
    let mut current_url = url::Url::parse(&raw_url)
        .with_context(|| format!("invalid remote rule-set URL '{raw_url}'"))?;

    let etag_path = etag_sidecar_path(cache_path);
    let saved_etag = if cache_path.is_file() {
        std::fs::read_to_string(&etag_path)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    } else {
        None
    };

    let mut score_continuation = None;

    for hop in 0..=MAX_REDIRECTS {
        let mut headers = http::HeaderMap::new();
        if let Some(ref etag) = saved_etag
            && let Ok(val) = etag.parse()
        {
            headers.insert(IF_NONE_MATCH, val);
        }
        let deadline = marked_http::Deadline::from(tokio::time::Instant::now() + FETCH_TIMEOUT);
        let request = download_route::Request {
            url: &current_url,
            headers: &headers,
            wants_body: |status, _| status == StatusCode::OK,
            deadline,
            max_bytes: MAX_REMOTE_RULE_SET_BYTES,
            bootstrap: None,
        };
        let (reply, _group, via) = outbounds
            .fetch(
                Detour::parse(&rs.download_detour),
                "route.rule_set.download_detour",
                "rule_set",
                &request,
                &mut score_continuation,
            )
            .await
            .map_err(|err| match err {
                download_route::Failed::Route(e) => {
                    anyhow::anyhow!("route remote rule-set '{tag}': {e}")
                }
                download_route::Failed::Stage(stage, via) => match via {
                    Some(v) => anyhow::anyhow!("fetch remote rule-set '{tag}' via {v}: {stage}"),
                    None => anyhow::anyhow!("fetch remote rule-set '{tag}': {stage}"),
                },
            })?;

        if marked_http::followed_redirect(reply.status) {
            if hop == MAX_REDIRECTS {
                bail!("too many redirects fetching remote rule-set '{tag}'");
            }
            let loc = reply
                .location
                .as_ref()
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| anyhow::anyhow!("redirect missing Location header"))?;
            current_url = current_url
                .join(loc)
                .with_context(|| format!("invalid redirect Location '{loc}'"))?;
            continue;
        }

        if reply.status == StatusCode::NOT_MODIFIED {
            debug!(tag = %tag, "remote rule-set not modified (304)");
            return Ok(false);
        }

        if reply.status != StatusCode::OK {
            bail!(
                "unexpected HTTP status {} for remote rule-set '{tag}'",
                reply.status
            );
        }

        validate_bytes(&reply.body, &rs.format)
            .with_context(|| format!("decode remote rule-set '{tag}'"))?;
        write_atomic(cache_path, &reply.body)?;
        if let Some(etag) = reply
            .etag
            .as_ref()
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let _ = write_atomic(&etag_path, etag.as_bytes());
        }
        info!(
            tag = %tag,
            bytes = reply.body.len(),
            via = ?via.map(|v| v.to_string()),
            path = %cache_path.display(),
            "updated remote rule-set"
        );
        return Ok(true);
    }

    bail!("redirect loop fetching remote rule-set '{tag}'")
}

/// Spawn the background rule-set updater task:
/// - Periodically refreshes `type: "remote"` rule-sets according to
///   `update_interval` (default 24h) via `download_detour` / routing rules.
/// - Watches `type: "local"` rule-set files for on-disk modification (`len`,
///   `mtime`) and triggers an atomic `ReloadConfig` whenever any file changes.
#[cfg(unix)]
pub(crate) fn spawn_rule_set_updater(
    outbounds: SharedOutbounds,
    cmd_tx: mpsc::Sender<ControlCommand>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut last_remote_check: HashMap<String, Instant> = HashMap::new();
        let mut local_stamps: HashMap<PathBuf, (u64, Option<SystemTime>)> = HashMap::new();
        let mut ticker = tokio::time::interval(UPDATER_TICK_INTERVAL);
        // First tick fires immediately; seed stamps without triggering a spurious reload.
        ticker.tick().await;
        {
            let cfg = outbounds.config.read().await.clone();
            let now = Instant::now();
            for rs in &cfg.routing.rule_set {
                let tag = rs.tag.trim();
                if rs.kind.eq_ignore_ascii_case("remote") {
                    last_remote_check.insert(tag.to_owned(), now);
                } else if rs.kind.eq_ignore_ascii_case("local") && !rs.path.trim().is_empty() {
                    let path = PathBuf::from(expand_tag(&rs.path, tag));
                    if let Some(stamp) = file_stamp(&path) {
                        local_stamps.insert(path, stamp);
                    }
                }
            }
        }

        loop {
            ticker.tick().await;
            if cmd_tx.is_closed() {
                break;
            }
            let cfg = outbounds.config.read().await.clone();
            if cfg.routing.rule_set.is_empty() {
                continue;
            }
            let data_dir = resolve_data_dir(&cfg);
            let now = Instant::now();
            let mut changed = false;

            for rs in &cfg.routing.rule_set {
                let tag = rs.tag.trim();
                if tag.is_empty() {
                    continue;
                }
                if rs.kind.eq_ignore_ascii_case("remote") {
                    let interval =
                        parse_update_interval(&rs.update_interval).max(MIN_UPDATE_INTERVAL);
                    let due = last_remote_check
                        .get(tag)
                        .is_none_or(|prev| now.saturating_duration_since(*prev) >= interval);
                    if !due {
                        continue;
                    }
                    last_remote_check.insert(tag.to_owned(), now);
                    let cache_path = resolve_cache_path(rs, tag, &data_dir);
                    match fetch_remote_rule_set_routed(&outbounds.outbounds(), rs, tag, &cache_path)
                        .await
                    {
                        Ok(true) => changed = true,
                        Ok(false) => {}
                        Err(err) => {
                            warn!(tag = %tag, error = %err, "scheduled remote rule-set refresh failed");
                        }
                    }
                } else if rs.kind.eq_ignore_ascii_case("local") && !rs.path.trim().is_empty() {
                    let path = PathBuf::from(expand_tag(&rs.path, tag));
                    let Some(stamp) = file_stamp(&path) else {
                        continue;
                    };
                    if let Some(prev) = local_stamps.get(&path)
                        && *prev != stamp
                    {
                        if let Err(err) = validate_file(&path, &rs.format) {
                            warn!(tag = %tag, path = %path.display(), error = %err, "modified local rule-set failed validation; keeping active rules");
                        } else {
                            info!(tag = %tag, path = %path.display(), "detected local rule-set update");
                            local_stamps.insert(path, stamp);
                            changed = true;
                        }
                    } else {
                        local_stamps.entry(path).or_insert(stamp);
                    }
                }
            }

            if changed {
                let latest_cfg = (*outbounds.config.read().await).as_ref().clone();
                let request_id = RULE_SET_RELOAD_ID.fetch_add(1, Ordering::Relaxed);
                let (tx, rx) = tokio::sync::oneshot::channel();
                let cmd = ControlCommand::ReloadConfig {
                    request_id,
                    config: Box::new(latest_cfg),
                    diagnostics: Vec::new(),
                    #[cfg(feature = "native-api")]
                    sources: None,
                    #[cfg(feature = "native-api")]
                    expected_group_revision: None,
                    result: tx,
                };
                if cmd_tx.send(cmd).await.is_err() {
                    break;
                }
                match rx.await {
                    Ok(reply) => {
                        info!(outcome = ?reply.outcome, "reloaded runtime after rule-set update");
                    }
                    Err(_) => break,
                }
            }
        }
    })
}

#[cfg(unix)]
fn file_stamp(path: &Path) -> Option<(u64, Option<SystemTime>)> {
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.len(), meta.modified().ok()))
}

/// Parse a `sing-box` `update_interval` duration string (e.g. `"1d"`, `"24h"`,
/// `"12h30m"`, `"30m"`), defaulting to 24 hours when empty.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn parse_update_interval(raw: &str) -> Duration {
    let s = raw.trim();
    if s.is_empty() {
        return DEFAULT_UPDATE_INTERVAL;
    }
    let mut total_secs: u64 = 0;
    let mut num: u64 = 0;
    let mut has_digits = false;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_digit() {
            num = num.saturating_mul(10).saturating_add(u64::from(b - b'0'));
            has_digits = true;
            i += 1;
            continue;
        }
        if !has_digits {
            return DEFAULT_UPDATE_INTERVAL;
        }
        let mult = match b {
            b'd' | b'D' => 86_400,
            b'h' | b'H' => 3_600,
            b'm' | b'M' => 60,
            b's' | b'S' => 1,
            _ => return DEFAULT_UPDATE_INTERVAL,
        };
        total_secs = total_secs.saturating_add(num.saturating_mul(mult));
        num = 0;
        has_digits = false;
        i += 1;
    }
    if has_digits {
        total_secs = total_secs.saturating_add(num);
    }
    if total_secs == 0 {
        DEFAULT_UPDATE_INTERVAL
    } else {
        Duration::from_secs(total_secs)
    }
}

fn expand_tag(raw: &str, tag: &str) -> String {
    raw.trim().replace("{tag}", tag)
}

fn sanitize_tag_filename(tag: &str) -> String {
    let sanitized: String = tag
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if sanitized.is_empty() || sanitized == "." || sanitized == ".." {
        "rule_set".to_owned()
    } else {
        sanitized
    }
}

fn resolve_data_dir(config: &Config) -> PathBuf {
    if !config.runtime().data_dir.trim().is_empty() {
        PathBuf::from(config.runtime().data_dir.trim())
    } else {
        honk_config::paths::data_dir().to_path_buf()
    }
}

fn resolve_cache_path(rs: &RuleSetConfig, tag: &str, data_dir: &Path) -> PathBuf {
    if !rs.path.trim().is_empty() {
        return PathBuf::from(expand_tag(&rs.path, tag));
    }
    let ext = if rs.format.eq_ignore_ascii_case("source") {
        "json"
    } else {
        "srs"
    };
    data_dir
        .join("rule_sets")
        .join(format!("{}.{ext}", sanitize_tag_filename(tag)))
}

fn etag_sidecar_path(cache_path: &Path) -> PathBuf {
    let mut os = cache_path.as_os_str().to_os_string();
    os.push(".etag");
    PathBuf::from(os)
}

fn validate_bytes(bytes: &[u8], format: &str) -> Result<()> {
    if format.eq_ignore_ascii_case("source") {
        let text = std::str::from_utf8(bytes).context("source rule-set is not valid UTF-8")?;
        SrsRuleSet::from_source_json(text)?;
        Ok(())
    } else if format.eq_ignore_ascii_case("binary") {
        SrsRuleSet::from_bytes(bytes)?;
        Ok(())
    } else {
        bail!("unsupported rule-set format '{format}' (expected 'binary' or 'source')")
    }
}

fn validate_file(path: &Path, format: &str) -> Result<()> {
    let bytes = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    validate_bytes(&bytes, format)
}

fn seed_from_initial_path(seed_path: &Path, cache_path: &Path, format: &str) -> Result<()> {
    let bytes = std::fs::read(seed_path)
        .with_context(|| format!("read initial_path {}", seed_path.display()))?;
    validate_bytes(&bytes, format)
        .with_context(|| format!("decode initial_path {}", seed_path.display()))?;
    write_atomic(cache_path, &bytes)
}

fn write_atomic(dest: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create directory {}", parent.display()))?;
    }
    let mut tmp = dest.as_os_str().to_os_string();
    tmp.push(format!(".tmp.{}", std::process::id()));
    let tmp_path = PathBuf::from(tmp);
    std::fs::write(&tmp_path, bytes)
        .with_context(|| format!("write temp file {}", tmp_path.display()))?;
    if let Err(err) = std::fs::rename(&tmp_path, dest) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err).with_context(|| format!("rename temp file to {}", dest.display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sing_box_update_intervals() {
        assert_eq!(parse_update_interval(""), DEFAULT_UPDATE_INTERVAL);
        assert_eq!(parse_update_interval("1d"), Duration::from_secs(86_400));
        assert_eq!(parse_update_interval("12h30m"), Duration::from_secs(45_000));
        assert_eq!(parse_update_interval("90s"), Duration::from_secs(90));
    }

    #[tokio::test]
    async fn initial_path_seeds_cache_without_network_and_rejects_mutual_exclusion() {
        let dir = tempfile::tempdir().expect("tempdir");
        let seed_srs = dir.path().join("seed-cn.srs");
        let srs_bytes = SrsRuleSet::from_source_json(
            r#"{ "version": 3, "rules": [{ "domain_suffix": ["cn"] }] }"#,
        )
        .expect("build srs")
        .to_bytes()
        .expect("encode srs");
        std::fs::write(&seed_srs, &srs_bytes).expect("write seed");

        let mut cfg = Config::default();
        cfg.runtime_mut().data_dir = dir.path().join("data").to_string_lossy().into_owned();
        cfg.routing.rule_set.push(RuleSetConfig {
            tag: "seed-cn".into(),
            kind: "remote".into(),
            format: "binary".into(),
            path: String::new(),
            initial_path: dir.path().join("{tag}.srs").to_string_lossy().into_owned(),
            url: "http://127.0.0.1:1/unreachable.srs".into(),
            download_detour: String::new(),
            update_interval: "1d".into(),
            rules: Vec::new(),
        });

        prepare_remote_rule_sets(&mut cfg)
            .await
            .expect("initial_path should seed cache without hitting network");
        assert!(!cfg.routing.rule_set[0].path.is_empty());
        assert!(cfg.routing.rule_set[0].initial_path.is_empty());
        assert!(Path::new(&cfg.routing.rule_set[0].path).is_file());

        let loaded = honk_router::load_srs_rule_sets(&cfg.routing.rule_set).expect("load cache");
        assert!(loaded["seed-cn"].matches(&honk_router::srs::SrsMatchInput {
            domain: Some("www.gov.cn"),
            ..Default::default()
        }));

        // Mutual exclusion check
        let mut conflict = Config::default();
        conflict.routing.rule_set.push(RuleSetConfig {
            tag: "bad".into(),
            kind: "remote".into(),
            format: "binary".into(),
            path: "/tmp/a.srs".into(),
            initial_path: "/tmp/b.srs".into(),
            url: "https://example.com/a.srs".into(),
            ..Default::default()
        });
        assert!(prepare_remote_rule_sets(&mut conflict).await.is_err());
    }
}
