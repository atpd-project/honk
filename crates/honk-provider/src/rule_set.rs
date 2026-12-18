//! Managed runtime lifecycle for `inline`, `local`, and `remote` SRS rule-sets
//! (mirroring `sing-box` `route/rule/rule_set_{local,remote}.go`).
//!
//! Invariants:
//! - **Fail-closed**: if a remote refresh or local hot-reload fails to fetch,
//!   read, or parse, the active [`SrsRuleSet`] inside [`RuleSetHandle`] is
//!   preserved intact.
//! - **Managed lifecycle**: implements [`honk_adapter::Lifecycle`]; every
//!   background polling/refresh task is cancelled via `tokio::sync::watch` and
//!   joined in [`Lifecycle::close`].

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use honk_adapter::{Lifecycle, StartStage};
use honk_config::routing::RuleSetConfig;
use honk_router::rule_set_handle::{RuleSetFormat, RuleSetHandle, RuleSetKind};
use honk_router::srs::SrsRuleSet;
use parking_lot::{Mutex, RwLock};
use sha2::{Digest as _, Sha256};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::marked_http;
use crate::state::cache::{CacheDb, RuleSetCacheRow};

/// Default remote refresh interval (24 hours), matching `sing-box`.
pub const DEFAULT_UPDATE_INTERVAL: Duration = Duration::from_secs(24 * 3600);
/// Default local file watcher polling interval.
pub const DEFAULT_LOCAL_POLL_INTERVAL: Duration = Duration::from_secs(2);
/// Default HTTP fetch timeout for remote rule-sets.
const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum remote rule-set payload size (32 MiB).
const MAX_RULE_SET_BYTES: usize = 32 * 1024 * 1024;
/// Maximum HTTP redirect hops followed for remote rule-sets.
const MAX_REDIRECTS: usize = 5;

/// Expand `{tag}` placeholders inside a configured rule-set `path`,
/// `initial_path`, or `url`.
pub fn expand_tag_placeholder(raw: &str, tag: &str) -> String {
    raw.trim().replace("{tag}", tag)
}

/// Parse raw `.srs` (binary) or `.json` (source) bytes into an [`SrsRuleSet`].
pub fn parse_rule_set_bytes(format: RuleSetFormat, bytes: &[u8]) -> Result<SrsRuleSet> {
    match format {
        RuleSetFormat::Binary => SrsRuleSet::from_bytes(bytes),
        RuleSetFormat::Source => {
            let text =
                std::str::from_utf8(bytes).context("source rule-set payload is not valid UTF-8")?;
            SrsRuleSet::from_source_json(text)
        }
    }
}

fn sha256_hex(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(input.as_bytes());
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    out
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn parse_update_interval(raw: &str) -> Duration {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return DEFAULT_UPDATE_INTERVAL;
    }
    honk_config::types::parse_duration_secs(trimmed)
        .filter(|&secs| secs > 0)
        .map(Duration::from_secs)
        .unwrap_or(DEFAULT_UPDATE_INTERVAL)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<SystemTime>,
}

fn file_stamp(path: &Path) -> std::io::Result<FileStamp> {
    let meta = std::fs::metadata(path)?;
    Ok(FileStamp {
        len: meta.len(),
        modified: meta.modified().ok(),
    })
}

enum RemoteFetchOutcome {
    NotModified,
    Updated { body: Vec<u8>, etag: Option<String> },
}

async fn fetch_remote_bytes(
    client: &marked_http::Client,
    raw_url: &str,
    etag: Option<&str>,
    timeout: Duration,
) -> Result<RemoteFetchOutcome> {
    let mut current = url::Url::parse(raw_url)
        .with_context(|| format!("invalid remote rule-set URL '{raw_url}'"))?;
    let mut base_headers = http::HeaderMap::new();
    marked_http::normalize_url(&mut current, &mut base_headers)?;
    if let Some(tag_val) = etag
        && !tag_val.trim().is_empty()
        && let Ok(hv) = http::HeaderValue::from_str(tag_val.trim())
    {
        base_headers.insert(http::header::IF_NONE_MATCH, hv);
    }
    let deadline_at = tokio::time::Instant::now() + timeout;

    for hop in 0..=MAX_REDIRECTS {
        let remaining = deadline_at.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            bail!("remote rule-set download timed out");
        }
        let prepared = client
            .prepare(&current, &base_headers, remaining)
            .await
            .with_context(|| format!("prepare GET for remote rule-set ({current})"))?;
        let response = marked_http::send(prepared)
            .await
            .with_context(|| format!("send GET for remote rule-set ({current})"))?;
        let reply = marked_http::read(
            response,
            |status, _| status == http::StatusCode::OK,
            marked_http::Deadline::from(deadline_at),
            MAX_RULE_SET_BYTES,
        )
        .await
        .with_context(|| format!("read response for remote rule-set ({current})"))?;

        if reply.status == http::StatusCode::NOT_MODIFIED {
            return Ok(RemoteFetchOutcome::NotModified);
        }
        if reply.status == http::StatusCode::OK {
            let new_etag = reply
                .etag
                .as_ref()
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            return Ok(RemoteFetchOutcome::Updated {
                body: reply.body.to_vec(),
                etag: new_etag,
            });
        }
        if marked_http::followed_redirect(reply.status)
            && let Some(loc) = reply.location.as_ref().and_then(|v| v.to_str().ok())
        {
            if hop == MAX_REDIRECTS {
                bail!("remote rule-set exceeded {MAX_REDIRECTS} redirects");
            }
            let next = current
                .join(loc)
                .with_context(|| format!("invalid redirect location '{loc}'"))?;
            if next.origin() != current.origin() {
                base_headers.remove(http::header::AUTHORIZATION);
            }
            current = next;
            continue;
        }
        bail!(
            "remote rule-set fetch returned HTTP {}",
            reply.status.as_u16()
        );
    }
    bail!("remote rule-set redirect loop exhausted")
}

struct RemoteEntry {
    tag: String,
    url: String,
    url_hash: String,
    format: RuleSetFormat,
    update_interval: Duration,
    etag: Mutex<Option<String>>,
    last_updated_unix: Mutex<Option<u64>>,
    handle: Arc<RuleSetHandle>,
}

struct LocalEntry {
    tag: String,
    path: PathBuf,
    format: RuleSetFormat,
    initial_stamp: Option<FileStamp>,
    handle: Arc<RuleSetHandle>,
}

#[derive(Default)]
struct ManagerState {
    handles: HashMap<String, Arc<RuleSetHandle>>,
    order: Vec<String>,
    locals: Vec<Arc<LocalEntry>>,
    remotes: HashMap<String, Arc<RemoteEntry>>,
}

#[derive(Default)]
struct ManagerRuntime {
    shutdown: Option<watch::Sender<bool>>,
    tasks: Vec<JoinHandle<()>>,
}

/// Manages `inline`, `local`, and `remote` SRS rule-sets with SQLite caching,
/// ETag conditional refreshes, local hot-reload, and deterministic [`Lifecycle`]
/// shutdown.
pub struct RuleSetManager {
    configs: Vec<RuleSetConfig>,
    cache: Option<Arc<CacheDb>>,
    http_client: Arc<marked_http::Client>,
    http_timeout: Duration,
    local_poll_interval: Duration,
    state: RwLock<ManagerState>,
    runtime: Mutex<ManagerRuntime>,
}

impl RuleSetManager {
    /// Create a new manager for `configs` backed by an optional SQLite [`CacheDb`].
    pub fn new(configs: Vec<RuleSetConfig>, cache: Option<Arc<CacheDb>>) -> Result<Self> {
        let http_client = Arc::new(marked_http::Client::new()?);
        Ok(Self {
            configs,
            cache,
            http_client,
            http_timeout: DEFAULT_HTTP_TIMEOUT,
            local_poll_interval: DEFAULT_LOCAL_POLL_INTERVAL,
            state: RwLock::new(ManagerState::default()),
            runtime: Mutex::new(ManagerRuntime::default()),
        })
    }

    /// Override the HTTP client (e.g. [`marked_http::Client::plain`] for loopback tests).
    pub fn with_http_client(mut self, client: Arc<marked_http::Client>) -> Self {
        self.http_client = client;
        self
    }

    /// Override the HTTP fetch timeout for remote rule-sets.
    pub fn with_http_timeout(mut self, timeout: Duration) -> Self {
        self.http_timeout = timeout;
        self
    }

    /// Override the local file watcher polling interval.
    pub fn with_local_poll_interval(mut self, interval: Duration) -> Self {
        self.local_poll_interval = interval;
        self
    }

    /// Look up a managed [`RuleSetHandle`] by `tag`.
    pub fn get(&self, tag: &str) -> Option<Arc<RuleSetHandle>> {
        self.state.read().handles.get(tag).map(Arc::clone)
    }

    /// Return all managed [`RuleSetHandle`]s in declaration order.
    pub fn handles(&self) -> Vec<Arc<RuleSetHandle>> {
        let state = self.state.read();
        state
            .order
            .iter()
            .filter_map(|tag| state.handles.get(tag).map(Arc::clone))
            .collect()
    }

    pub fn len(&self) -> usize {
        self.state.read().order.len()
    }

    pub fn is_empty(&self) -> bool {
        self.state.read().order.is_empty()
    }

    /// Trigger an immediate conditional HTTP refresh for a `remote` rule-set.
    ///
    /// Returns `Ok(true)` if a new rule-set was validated and published,
    /// `Ok(false)` on `304 Not Modified`, or `Err` on failure (preserving the
    /// currently active rule-set).
    pub async fn refresh_remote(&self, tag: &str) -> Result<bool> {
        let entry = {
            let state = self.state.read();
            state
                .remotes
                .get(tag)
                .map(Arc::clone)
                .ok_or_else(|| anyhow::anyhow!("remote rule_set '{tag}' not found"))?
        };
        refresh_remote_entry(
            &entry,
            &self.http_client,
            self.http_timeout,
            self.cache.as_deref(),
        )
        .await
    }

    async fn initialize_all(&self) -> Result<()> {
        let mut next = ManagerState::default();

        for cfg in &self.configs {
            let tag = cfg.tag.trim();
            if tag.is_empty() {
                bail!("route.rule_set entry has an empty tag");
            }
            if next.handles.contains_key(tag) {
                bail!("duplicate route.rule_set tag '{tag}'");
            }
            let kind = RuleSetKind::from_config_str(&cfg.kind)
                .with_context(|| format!("route.rule_set '{tag}'"))?;
            let format = RuleSetFormat::from_config_str(&cfg.format)
                .with_context(|| format!("route.rule_set '{tag}'"))?;

            match kind {
                RuleSetKind::Inline => {
                    let parsed = SrsRuleSet::from_inline_rules(&cfg.rules)
                        .with_context(|| format!("compile inline rule_set '{tag}'"))?;
                    let handle = Arc::new(RuleSetHandle::with_meta(
                        tag,
                        kind,
                        format,
                        Arc::new(parsed),
                    ));
                    next.order.push(tag.to_owned());
                    next.handles.insert(tag.to_owned(), handle);
                }
                RuleSetKind::Local => {
                    if cfg.path.trim().is_empty() {
                        bail!("route.rule_set '{tag}': local path must not be empty");
                    }
                    let expanded = expand_tag_placeholder(&cfg.path, tag);
                    let path = PathBuf::from(&expanded);
                    let bytes = tokio::fs::read(&path).await.with_context(|| {
                        format!("route.rule_set '{tag}': read local {}", path.display())
                    })?;
                    let parsed = parse_rule_set_bytes(format, &bytes).with_context(|| {
                        format!("route.rule_set '{tag}': parse local {}", path.display())
                    })?;
                    let initial_stamp = file_stamp(&path).ok();
                    let handle = Arc::new(RuleSetHandle::with_meta(
                        tag,
                        kind,
                        format,
                        Arc::new(parsed),
                    ));
                    next.order.push(tag.to_owned());
                    next.handles.insert(tag.to_owned(), Arc::clone(&handle));
                    next.locals.push(Arc::new(LocalEntry {
                        tag: tag.to_owned(),
                        path,
                        format,
                        initial_stamp,
                        handle,
                    }));
                }
                RuleSetKind::Remote => {
                    let has_path = !cfg.path.trim().is_empty();
                    let has_initial = !cfg.initial_path.trim().is_empty();
                    if has_path && has_initial {
                        bail!(
                            "route.rule_set '{tag}': path and initial_path are mutually exclusive"
                        );
                    }
                    if cfg.url.trim().is_empty() {
                        bail!("route.rule_set '{tag}': remote url must not be empty");
                    }
                    let url = expand_tag_placeholder(&cfg.url, tag);
                    let url_hash = sha256_hex(&url);
                    let seed_path = if has_initial {
                        Some(PathBuf::from(expand_tag_placeholder(
                            &cfg.initial_path,
                            tag,
                        )))
                    } else if has_path {
                        Some(PathBuf::from(expand_tag_placeholder(&cfg.path, tag)))
                    } else {
                        None
                    };

                    let (loaded, etag, updated_unix) = self
                        .load_remote_cold_start(tag, &url, &url_hash, format, seed_path.as_deref())
                        .await?;

                    let handle = Arc::new(RuleSetHandle::with_meta(
                        tag,
                        kind,
                        format,
                        Arc::new(loaded),
                    ));
                    let entry = Arc::new(RemoteEntry {
                        tag: tag.to_owned(),
                        url,
                        url_hash,
                        format,
                        update_interval: parse_update_interval(&cfg.update_interval),
                        etag: Mutex::new(etag),
                        last_updated_unix: Mutex::new(updated_unix),
                        handle: Arc::clone(&handle),
                    });
                    next.order.push(tag.to_owned());
                    next.handles.insert(tag.to_owned(), handle);
                    next.remotes.insert(tag.to_owned(), entry);
                }
            }
        }

        *self.state.write() = next;
        Ok(())
    }

    /// 3-tier cold-start fallback for a `remote` rule-set:
    /// 1. SQLite `rule_set_cache` (matching `url_hash`)
    /// 2. Local `initial_path` / `path` seed file
    /// 3. Live `marked_http` GET fetch (persisted to SQLite on success)
    async fn load_remote_cold_start(
        &self,
        tag: &str,
        url: &str,
        url_hash: &str,
        format: RuleSetFormat,
        seed_path: Option<&Path>,
    ) -> Result<(SrsRuleSet, Option<String>, Option<u64>)> {
        // Tier 1: SQLite rule_set_cache
        if let Some(cache) = &self.cache {
            match cache.load_rule_set_cache(tag) {
                Ok(Some(row)) if row.url_hash == url_hash => {
                    match parse_rule_set_bytes(format, &row.body) {
                        Ok(parsed) => {
                            debug!(tag, "loaded remote rule-set from SQLite cache");
                            return Ok((parsed, row.etag, Some(row.updated_at)));
                        }
                        Err(err) => {
                            warn!(
                                tag,
                                %err,
                                "cached rule-set payload is corrupt; falling back"
                            );
                        }
                    }
                }
                Ok(Some(_)) => {
                    debug!(tag, "cached rule-set URL changed; bypassing stale cache");
                }
                Ok(None) => {}
                Err(err) => {
                    warn!(tag, %err, "failed to read SQLite rule_set_cache; falling back");
                }
            }
        }

        // Tier 2: initial_path / local seed file
        if let Some(path) = seed_path {
            match tokio::fs::read(path).await {
                Ok(bytes) => match parse_rule_set_bytes(format, &bytes) {
                    Ok(parsed) => {
                        debug!(
                            tag,
                            path = %path.display(),
                            "loaded remote rule-set from initial_path seed"
                        );
                        return Ok((parsed, None, None));
                    }
                    Err(err) => {
                        warn!(
                            tag,
                            path = %path.display(),
                            %err,
                            "initial_path rule-set is malformed; falling back to remote fetch"
                        );
                    }
                },
                Err(err) => {
                    debug!(
                        tag,
                        path = %path.display(),
                        %err,
                        "initial_path rule-set unavailable; falling back to remote fetch"
                    );
                }
            }
        }

        // Tier 3: Live HTTP fetch
        match fetch_remote_bytes(&self.http_client, url, None, self.http_timeout).await? {
            RemoteFetchOutcome::Updated { body, etag } => {
                let parsed = parse_rule_set_bytes(format, &body)
                    .with_context(|| format!("parse fetched remote rule-set '{tag}'"))?;
                let now = now_unix_secs();
                if let Some(cache) = &self.cache
                    && let Err(err) = cache.save_rule_set_cache(RuleSetCacheRow {
                        tag: tag.to_owned(),
                        url_hash: url_hash.to_owned(),
                        etag: etag.clone(),
                        updated_at: now,
                        body,
                    })
                {
                    warn!(tag, %err, "failed to persist fetched rule-set to SQLite cache");
                }
                Ok((parsed, etag, Some(now)))
            }
            RemoteFetchOutcome::NotModified => {
                bail!("remote rule-set '{tag}' returned unexpected 304 on cold start")
            }
        }
    }

    fn spawn_background_tasks(&self) {
        let (locals, remotes) = {
            let state = self.state.read();
            let locals: Vec<Arc<LocalEntry>> = state.locals.iter().map(Arc::clone).collect();
            let remotes: Vec<Arc<RemoteEntry>> = state.remotes.values().map(Arc::clone).collect();
            (locals, remotes)
        };

        let mut rt = self.runtime.lock();
        if rt.shutdown.is_some() {
            return;
        }
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        for local in locals {
            let rx = shutdown_rx.clone();
            let interval = self.local_poll_interval;
            rt.tasks
                .push(tokio::spawn(run_local_watcher(local, interval, rx)));
        }

        for remote in remotes {
            let rx = shutdown_rx.clone();
            let http = Arc::clone(&self.http_client);
            let timeout = self.http_timeout;
            let cache = self.cache.as_ref().map(Arc::clone);
            rt.tasks.push(tokio::spawn(run_remote_refresher(
                remote, http, timeout, cache, rx,
            )));
        }

        rt.shutdown = Some(shutdown_tx);
    }
}

#[async_trait::async_trait]
impl Lifecycle for RuleSetManager {
    fn name(&self) -> &str {
        "rule-set-manager"
    }

    async fn start(&self, stage: StartStage) -> Result<()> {
        match stage {
            StartStage::Initialize => self.initialize_all().await,
            StartStage::Start | StartStage::Started => Ok(()),
            StartStage::PostStart => {
                self.spawn_background_tasks();
                Ok(())
            }
        }
    }

    async fn close(&self) -> Result<()> {
        let tasks = {
            let mut rt = self.runtime.lock();
            if let Some(tx) = rt.shutdown.take() {
                let _ = tx.send(true);
            }
            std::mem::take(&mut rt.tasks)
        };
        for task in tasks {
            let _ = task.await;
        }
        Ok(())
    }
}

async fn run_local_watcher(
    entry: Arc<LocalEntry>,
    poll_interval: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut last_stamp = entry.initial_stamp;
    let mut ticker = tokio::time::interval(poll_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Consume the immediate first tick.
    ticker.tick().await;

    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            _ = ticker.tick() => {
                let Ok(stamp) = file_stamp(&entry.path) else {
                    continue;
                };
                if Some(stamp) == last_stamp {
                    continue;
                }
                // Update last_stamp so a persistent malformed edit is logged once
                // until the file changes again.
                last_stamp = Some(stamp);
                match tokio::fs::read(&entry.path).await {
                    Ok(bytes) => match parse_rule_set_bytes(entry.format, &bytes) {
                        Ok(parsed) => {
                            entry.handle.publish(Arc::new(parsed));
                            info!(tag = %entry.tag, path = %entry.path.display(), "hot-reloaded local rule-set");
                        }
                        Err(err) => {
                            // Fail-closed: preserve existing active rule-set.
                            warn!(
                                tag = %entry.tag,
                                path = %entry.path.display(),
                                %err,
                                "malformed local rule-set edit rejected; keeping active rule-set"
                            );
                        }
                    },
                    Err(err) => {
                        warn!(
                            tag = %entry.tag,
                            path = %entry.path.display(),
                            %err,
                            "failed to read updated local rule-set; keeping active rule-set"
                        );
                    }
                }
            }
        }
    }
}

async fn run_remote_refresher(
    entry: Arc<RemoteEntry>,
    http: Arc<marked_http::Client>,
    timeout: Duration,
    cache: Option<Arc<CacheDb>>,
    mut shutdown: watch::Receiver<bool>,
) {
    let initial_delay = {
        let last = *entry.last_updated_unix.lock();
        match last {
            Some(ts) => {
                let elapsed = now_unix_secs().saturating_sub(ts);
                let interval_secs = entry.update_interval.as_secs();
                Duration::from_secs(interval_secs.saturating_sub(elapsed).max(1))
            }
            None => entry.update_interval,
        }
    };

    let sleep = tokio::time::sleep(initial_delay);
    tokio::pin!(sleep);

    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            () = &mut sleep => {
                match refresh_remote_entry(&entry, &http, timeout, cache.as_deref()).await {
                    Ok(true) => {
                        info!(tag = %entry.tag, "refreshed remote rule-set");
                    }
                    Ok(false) => {
                        debug!(tag = %entry.tag, "remote rule-set unchanged (304 Not Modified)");
                    }
                    Err(err) => {
                        // Fail-closed: keep active rule-set intact.
                        warn!(
                            tag = %entry.tag,
                            %err,
                            "remote rule-set refresh failed; keeping active rule-set"
                        );
                    }
                }
                sleep
                    .as_mut()
                    .reset(tokio::time::Instant::now() + entry.update_interval);
            }
        }
    }
}

async fn refresh_remote_entry(
    entry: &RemoteEntry,
    http: &marked_http::Client,
    timeout: Duration,
    cache: Option<&CacheDb>,
) -> Result<bool> {
    let current_etag = entry.etag.lock().clone();
    match fetch_remote_bytes(http, &entry.url, current_etag.as_deref(), timeout).await? {
        RemoteFetchOutcome::NotModified => {
            let now = now_unix_secs();
            *entry.last_updated_unix.lock() = Some(now);
            if let Some(db) = cache
                && let Err(err) = db.touch_rule_set_cache(&entry.tag, now)
            {
                warn!(tag = %entry.tag, %err, "failed to touch SQLite rule_set_cache");
            }
            Ok(false)
        }
        RemoteFetchOutcome::Updated { body, etag } => {
            // Fail-closed: parse & validate BEFORE publishing or persisting.
            let parsed = parse_rule_set_bytes(entry.format, &body)
                .with_context(|| format!("parse remote rule-set '{}'", entry.tag))?;
            let now = now_unix_secs();
            entry.handle.publish(Arc::new(parsed));
            *entry.etag.lock() = etag.clone();
            *entry.last_updated_unix.lock() = Some(now);
            if let Some(db) = cache
                && let Err(err) = db.save_rule_set_cache(RuleSetCacheRow {
                    tag: entry.tag.clone(),
                    url_hash: entry.url_hash.clone(),
                    etag,
                    updated_at: now,
                    body,
                })
            {
                warn!(tag = %entry.tag, %err, "failed to save SQLite rule_set_cache");
            }
            Ok(true)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use honk_router::srs::SrsMatchInput;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    #[test]
    fn expands_tag_placeholder() {
        assert_eq!(
            expand_tag_placeholder("  /etc/honk/rules/{tag}.srs  ", "geosite-cn"),
            "/etc/honk/rules/geosite-cn.srs"
        );
        assert_eq!(
            expand_tag_placeholder("https://example.com/{tag}/{tag}.json", "ads"),
            "https://example.com/ads/ads.json"
        );
    }

    #[test]
    fn sqlite_rule_set_cache_round_trip_and_touch() {
        let dir = tempfile::tempdir().unwrap();
        let cache = CacheDb::in_dir(dir.path());
        assert_eq!(cache.load_rule_set_cache("geo-cn").unwrap(), None);

        let row = RuleSetCacheRow {
            tag: "geo-cn".to_owned(),
            url_hash: sha256_hex("https://example.com/geo-cn.srs"),
            etag: Some("\"etag-v1\"".to_owned()),
            updated_at: 1_700_000_000,
            body: b"SRS\x03payload".to_vec(),
        };
        cache.save_rule_set_cache(row.clone()).unwrap();
        assert_eq!(cache.load_rule_set_cache("geo-cn").unwrap(), Some(row));

        cache.touch_rule_set_cache("geo-cn", 1_700_003_600).unwrap();
        let touched = cache.load_rule_set_cache("geo-cn").unwrap().unwrap();
        assert_eq!(touched.updated_at, 1_700_003_600);
        assert_eq!(touched.etag.as_deref(), Some("\"etag-v1\""));
        assert_eq!(touched.body, b"SRS\x03payload");
    }

    #[tokio::test]
    async fn local_hot_reload_swaps_valid_and_preserves_old_on_malformed() {
        let dir = tempfile::tempdir().unwrap();
        let path_template = dir.path().join("{tag}.json").to_string_lossy().into_owned();
        let actual_path = dir.path().join("local-site.json");
        std::fs::write(
            &actual_path,
            r#"{ "version": 3, "rules": [ { "domain": ["v1.example"] } ] }"#,
        )
        .unwrap();

        let cfg = RuleSetConfig {
            tag: "local-site".to_owned(),
            kind: "local".to_owned(),
            format: "source".to_owned(),
            path: path_template,
            ..Default::default()
        };
        let mgr = RuleSetManager::new(vec![cfg], None)
            .unwrap()
            .with_http_client(Arc::new(marked_http::Client::plain()))
            .with_local_poll_interval(Duration::from_millis(25));

        for stage in StartStage::ALL {
            mgr.start(stage).await.unwrap();
        }
        let handle = mgr.get("local-site").expect("handle exists");
        assert!(handle.matches(&SrsMatchInput {
            domain: Some("v1.example"),
            ..Default::default()
        }));

        let updates = Arc::new(AtomicUsize::new(0));
        let updates_cb = Arc::clone(&updates);
        handle.register_callback(Arc::new(move |_| {
            updates_cb.fetch_add(1, Ordering::SeqCst);
        }));

        // Overwrite with a valid updated rule-set (different length guarantees stamp change).
        std::fs::write(
            &actual_path,
            r#"{ "version": 3, "rules": [ { "domain": ["v2-updated.example"] } ] }"#,
        )
        .unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while updates.load(Ordering::SeqCst) == 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for local hot-reload"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(handle.matches(&SrsMatchInput {
            domain: Some("v2-updated.example"),
            ..Default::default()
        }));
        assert!(!handle.matches(&SrsMatchInput {
            domain: Some("v1.example"),
            ..Default::default()
        }));

        // Overwrite with malformed JSON — must fail closed and preserve v2-updated.example.
        std::fs::write(&actual_path, "{ not valid json !!!").unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(updates.load(Ordering::SeqCst), 1);
        assert!(handle.matches(&SrsMatchInput {
            domain: Some("v2-updated.example"),
            ..Default::default()
        }));

        mgr.close().await.unwrap();
    }

    #[tokio::test]
    async fn remote_fetch_etag_304_and_fail_closed_on_malformed() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(CacheDb::in_dir(dir.path()));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // Scripted HTTP server:
        // Request 1 (cold start): 200 OK with ETag "v1"
        // Request 2 (conditional refresh with If-None-Match: "v1"): 304 Not Modified
        // Request 3 (refresh returns malformed JSON): 200 OK with garbage body -> must fail closed!
        let server = tokio::spawn(async move {
            let responses = [
                (
                    "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nContent-Type: application/json\r\n",
                    r#"{"version":3,"rules":[{"domain":["remote-v1.example"]}]}"#,
                    false,
                ),
                ("HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\n", "", true),
                (
                    "HTTP/1.1 200 OK\r\nETag: \"v2-bad\"\r\nContent-Type: application/json\r\n",
                    "<<<corrupt>>>",
                    false,
                ),
            ];
            for (head, body, expect_if_none_match) in responses {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                if expect_if_none_match {
                    assert!(
                        req.to_ascii_lowercase().contains("if-none-match: \"v1\""),
                        "expected If-None-Match header, got:\n{req}"
                    );
                }
                let resp = format!(
                    "{head}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
                let _ = sock.shutdown().await;
            }
        });

        let cfg = RuleSetConfig {
            tag: "rem-site".to_owned(),
            kind: "remote".to_owned(),
            format: "source".to_owned(),
            url: format!("http://{addr}/{{tag}}.json"),
            update_interval: "24h".to_owned(),
            ..Default::default()
        };
        let mgr = RuleSetManager::new(vec![cfg], Some(Arc::clone(&cache)))
            .unwrap()
            .with_http_client(Arc::new(marked_http::Client::plain()))
            .with_http_timeout(Duration::from_secs(5));

        for stage in StartStage::ALL {
            mgr.start(stage).await.unwrap();
        }
        let handle = mgr.get("rem-site").expect("remote handle");
        assert!(handle.matches(&SrsMatchInput {
            domain: Some("remote-v1.example"),
            ..Default::default()
        }));
        let cached = cache.load_rule_set_cache("rem-site").unwrap().unwrap();
        assert_eq!(cached.etag.as_deref(), Some("\"v1\""));

        // Request 2: 304 Not Modified -> returns Ok(false), keeps active set.
        assert!(!mgr.refresh_remote("rem-site").await.unwrap());
        assert!(handle.matches(&SrsMatchInput {
            domain: Some("remote-v1.example"),
            ..Default::default()
        }));

        // Request 3: malformed body -> returns Err, preserves active set & SQLite cache!
        assert!(mgr.refresh_remote("rem-site").await.is_err());
        assert!(handle.matches(&SrsMatchInput {
            domain: Some("remote-v1.example"),
            ..Default::default()
        }));
        let still_cached = cache.load_rule_set_cache("rem-site").unwrap().unwrap();
        assert_eq!(still_cached.etag.as_deref(), Some("\"v1\""));

        mgr.close().await.unwrap();
        server.await.unwrap();
    }
}
