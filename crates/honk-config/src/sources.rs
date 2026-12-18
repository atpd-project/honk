//! Bounded JSON multi-source loader retaining exact consumed source bytes.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use serde_json::{Map, Value};

use crate::Config;
use crate::diagnostic::{
    DetailedDiagnostic, DiagnosticSources, SettingPath, SourceRef, finish_attempt,
};
use crate::error::{DetailedConfigError, ErrorCategory};

/// Maximum depth of relative `"include"` expansions from the root config file.
const MAX_INCLUDE_DEPTH: usize = 4;

/// A validated JSON source fragment retained alongside the parsed [`Config`].
#[derive(Debug, Clone)]
pub struct SourceSnapshot {
    pub path: PathBuf,
    pub content: Arc<str>,
    pub parent: Option<usize>,
    pub source: SourceRef,
    pub contains_api_secret: bool,
    pub loaded_at: SystemTime,
}

#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub config: Config,
    pub sources: Vec<SourceSnapshot>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceLimits {
    pub max_bytes: usize,
    pub max_sources: usize,
}

impl SourceLimits {
    pub const DEFAULT: Self = Self {
        max_bytes: 8 * 1024 * 1024,
        max_sources: 32,
    };
}

impl Default for SourceLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Load a bounded JSON config tree starting at `path`, applying any caller-authorized
/// `overlay` entries instead of reading disk for those paths.
pub fn load_json_sources(
    path: &Path,
    overlay: &HashMap<PathBuf, Arc<str>>,
    limits: SourceLimits,
    diagnostics: &mut Vec<DetailedDiagnostic>,
) -> Result<LoadedConfig, DetailedConfigError> {
    let table = DiagnosticSources::new(Some(path.to_path_buf()));
    let root_source = table.root();
    let mut active_overlay = HashMap::new();
    for (overlay_path, content) in overlay {
        let canonical = canonical_overlay_path(overlay_path).map_err(|_| {
            source_error(
                root_source.clone(),
                "invalid-config-source",
                "configuration overlay path is invalid",
            )
        })?;
        active_overlay.insert(canonical, content.clone());
    }

    let result = load_tree(
        path,
        &table,
        root_source,
        &active_overlay,
        limits,
        diagnostics,
        false,
    );
    finish_attempt(result, diagnostics)
}

/// Load a JSON config tree held entirely in memory inside `sources`.
pub fn load_json_sources_in_memory(
    path: &Path,
    sources: &HashMap<PathBuf, Arc<str>>,
    limits: SourceLimits,
    diagnostics: &mut Vec<DetailedDiagnostic>,
) -> Result<LoadedConfig, DetailedConfigError> {
    let table = DiagnosticSources::new(Some(path.to_path_buf()));
    let root_source = table.root();
    let mut normalized = HashMap::new();
    for (source_path, content) in sources {
        let key = lexical_source_path(source_path).map_err(|_| {
            source_error(
                root_source.clone(),
                "invalid-config-source",
                "in-memory configuration path is invalid",
            )
        })?;
        normalized.insert(key, content.clone());
    }

    let result = load_tree(
        path,
        &table,
        root_source,
        &normalized,
        limits,
        diagnostics,
        true,
    );
    finish_attempt(result, diagnostics)
}

/// Parse ordered standalone JSON sources (root first, then additional fragments)
/// without resolving disk includes.
pub fn parse_json_sources(
    inputs: &[(PathBuf, Arc<str>)],
    limits: SourceLimits,
    diagnostics: &mut Vec<DetailedDiagnostic>,
) -> Result<LoadedConfig, DetailedConfigError> {
    let table = DiagnosticSources::new(inputs.first().map(|(path, _)| path.clone()));
    let result = (|| -> Result<LoadedConfig, DetailedConfigError> {
        let mut seen = HashSet::new();
        let mut bytes = 0usize;
        let mut sources = Vec::new();
        let mut values = Vec::new();

        for (index, (path, content)) in inputs.iter().enumerate() {
            let source = if index == 0 {
                table.root()
            } else {
                table.add(Some(path.clone()), None)
            };
            if !seen.insert(path) {
                return Err(source_error(
                    source,
                    "duplicate-config-source",
                    "configuration sources must be distinct",
                ));
            }
            check_budget(limits, index, bytes, content.len(), &source)?;
            bytes += content.len();
            let loaded_at = SystemTime::now();
            let value = parse_json_fragment(content, &source)?;
            let contains_api_secret = value_contains_api_secret(&value);
            sources.push(SourceSnapshot {
                path: path.clone(),
                content: content.clone(),
                parent: None,
                source,
                contains_api_secret,
                loaded_at,
            });
            values.push(value);
        }

        let subscription_sources = collect_subscription_sources(&values, &sources);
        let merged = merge_json_values(values, &table.root())?;
        let mut config =
            crate::config::parse_json_value_detailed(merged, diagnostics, table.root())?;
        attach_subscription_sources(&mut config, subscription_sources);
        Ok(LoadedConfig { config, sources })
    })();
    finish_attempt(result, diagnostics)
}

/// Check that a submitted JSON fragment parses cleanly and validates its include
/// declarations without expanding includes or reading disk.
pub fn check_json_source(path: &Path, content: &str) -> Result<(), DetailedConfigError> {
    let source = DiagnosticSources::new(Some(path.to_path_buf())).root();
    let value = parse_json_fragment(content, &source)?;
    let _ = extract_include_paths(&value, path, &source)?;
    Ok(())
}

fn load_tree(
    root_path: &Path,
    table: &DiagnosticSources,
    root_source: SourceRef,
    overlay: &HashMap<PathBuf, Arc<str>>,
    limits: SourceLimits,
    diagnostics: &mut Vec<DetailedDiagnostic>,
    memory_only: bool,
) -> Result<LoadedConfig, DetailedConfigError> {
    let root_canon = if memory_only {
        lexical_source_path(root_path).map_err(|_| {
            source_error(
                root_source.clone(),
                "invalid-config-source",
                "configuration root path must be normalized and absolute",
            )
        })?
    } else if root_path.is_absolute() {
        canonical_overlay_path(root_path).unwrap_or_else(|_| lexical_normalize(root_path))
    } else {
        std::fs::canonicalize(root_path).map_err(|err| {
            DetailedConfigError::from_config_error(err.into(), root_source.clone())
        })?
    };

    let base_dir = root_canon
        .parent()
        .unwrap_or_else(|| Path::new("/"))
        .to_path_buf();
    let mut visited = HashSet::new();
    let mut sources = Vec::new();
    let mut values = Vec::new();
    let mut total_bytes = 0usize;

    struct Frame {
        path: PathBuf,
        display_path: PathBuf,
        parent: Option<usize>,
        depth: usize,
        source: SourceRef,
    }

    let mut stack = vec![Frame {
        path: root_canon,
        display_path: root_path.to_path_buf(),
        parent: None,
        depth: 0,
        source: root_source.clone(),
    }];

    while let Some(frame) = stack.pop() {
        if !visited.insert(frame.path.clone()) {
            return Err(source_error(
                frame.source,
                "duplicate-config-source",
                "configuration include cycle or duplicate source detected",
            ));
        }
        let count = sources.len();
        let remaining = limits.max_bytes.saturating_sub(total_bytes);
        let content = if let Some(overlaid) = overlay.get(&frame.path) {
            check_budget(limits, count, total_bytes, overlaid.len(), &frame.source)?;
            overlaid.clone()
        } else if memory_only {
            return Err(source_error(
                frame.source,
                "missing-config-source",
                "referenced configuration source missing from in-memory tree",
            ));
        } else {
            if count >= limits.max_sources {
                return Err(source_error(
                    frame.source,
                    "config-source-limit",
                    "configuration source count exceeds the limit",
                ));
            }
            read_source(&frame.path, remaining, &frame.source)?
        };
        total_bytes += content.len();
        let loaded_at = SystemTime::now();
        let value = parse_json_fragment(&content, &frame.source)?;
        let includes = extract_include_paths(&value, &base_dir, &frame.source)?;
        if !includes.is_empty() && frame.depth >= MAX_INCLUDE_DEPTH {
            return Err(source_error(
                frame.source,
                "config-include-depth",
                "configuration include nesting exceeds the maximum depth",
            ));
        }

        let contains_api_secret = value_contains_api_secret(&value);
        let idx = sources.len();
        sources.push(SourceSnapshot {
            path: frame.display_path,
            content,
            parent: frame.parent,
            source: frame.source.clone(),
            contains_api_secret,
            loaded_at,
        });
        values.push(value);

        for resolved in resolve_include_paths(
            &includes,
            &frame.path,
            &base_dir,
            overlay,
            memory_only,
            &frame.source,
        )?
        .into_iter()
        .rev()
        {
            let child_source = table.add(Some(resolved.clone()), Some(idx));
            stack.push(Frame {
                path: resolved.clone(),
                display_path: resolved,
                parent: Some(idx),
                depth: frame.depth + 1,
                source: child_source,
            });
        }
    }

    let subscription_sources = collect_subscription_sources(&values, &sources);
    let merged = merge_json_values(values, &root_source)?;
    let mut config = crate::config::parse_json_value_detailed(merged, diagnostics, root_source)?;
    attach_subscription_sources(&mut config, subscription_sources);
    Ok(LoadedConfig { config, sources })
}

pub(crate) fn parse_json_fragment(
    content: &str,
    source: &SourceRef,
) -> Result<Value, DetailedConfigError> {
    let cleaned = crate::jsonc::strip_jsonc(content);
    let value: Value = serde_json::from_str(&cleaned).map_err(|err| {
        let mut out = DetailedConfigError::new(
            ErrorCategory::Parse,
            "invalid-json-syntax",
            source.clone(),
            SettingPath::new("config"),
            crate::config::safe_json_reason_pub(&err),
        );
        out.diagnostic.line = Some(err.line());
        out.diagnostic.byte_column = Some(err.column());
        out
    })?;
    if !value.is_object() {
        return Err(DetailedConfigError::new(
            ErrorCategory::Parse,
            "invalid-json-root",
            source.clone(),
            SettingPath::new("config"),
            "configuration root must be a JSON object",
        ));
    }
    Ok(value)
}

fn extract_include_paths(
    value: &Value,
    _base: &Path,
    source: &SourceRef,
) -> Result<Vec<PathBuf>, DetailedConfigError> {
    let Some(inc) = value.get("include") else {
        return Ok(Vec::new());
    };
    let Some(arr) = inc.as_array() else {
        return Err(source_error(
            source.clone(),
            "invalid-config-include",
            "include must be a JSON array of relative file paths",
        ));
    };
    let mut paths = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(raw) = item.as_str() else {
            return Err(source_error(
                source.clone(),
                "invalid-config-include",
                "include entries must be strings",
            ));
        };
        let p = Path::new(raw);
        if p.is_absolute()
            || raw.trim().is_empty()
            || p.components()
                .any(|c| matches!(c, Component::ParentDir | Component::Prefix(_)))
        {
            return Err(source_error(
                source.clone(),
                "invalid-config-include",
                "include entries must be relative paths without '..'",
            ));
        }
        if raw.contains(['*', '?', '[']) && glob::Pattern::new(raw).is_err() {
            return Err(source_error(
                source.clone(),
                "invalid-config-include",
                "invalid include glob pattern",
            ));
        }
        paths.push(p.to_path_buf());
    }
    Ok(paths)
}

fn resolve_include_paths(
    includes: &[PathBuf],
    self_path: &Path,
    base_dir: &Path,
    overlay: &HashMap<PathBuf, Arc<str>>,
    memory_only: bool,
    source: &SourceRef,
) -> Result<Vec<PathBuf>, DetailedConfigError> {
    let mut resolved_all = Vec::new();
    let match_options = glob::MatchOptions {
        case_sensitive: true,
        require_literal_separator: true,
        require_literal_leading_dot: false,
    };
    for inc in includes {
        let raw = inc.to_string_lossy();
        if raw.contains(['*', '?', '[']) {
            let pattern = glob::Pattern::new(&raw).map_err(|_| {
                source_error(
                    source.clone(),
                    "invalid-config-include",
                    "invalid include glob pattern",
                )
            })?;
            let mut matched = BTreeSet::new();
            for candidate in overlay.keys() {
                if candidate == self_path {
                    continue;
                }
                let Ok(rel) = candidate.strip_prefix(base_dir) else {
                    continue;
                };
                if candidate
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("json"))
                    && pattern.matches_path_with(rel, match_options)
                {
                    matched.insert(candidate.clone());
                }
            }
            if !memory_only {
                let abs_pattern = if base_dir == Path::new("/") {
                    format!("/{raw}")
                } else {
                    format!(
                        "{}/{raw}",
                        glob::Pattern::escape(&base_dir.to_string_lossy())
                    )
                };
                let entries = glob::glob_with(&abs_pattern, match_options).map_err(|_| {
                    source_error(
                        source.clone(),
                        "invalid-config-include",
                        "invalid include glob pattern",
                    )
                })?;
                for entry in entries {
                    let path = entry.map_err(|_| {
                        source_error(
                            source.clone(),
                            "invalid-config-include",
                            "included configuration path is unreadable",
                        )
                    })?;
                    if !path
                        .extension()
                        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
                    {
                        continue;
                    }
                    let canon = canonical_overlay_path(&path).map_err(|_| {
                        source_error(
                            source.clone(),
                            "invalid-config-include",
                            "included configuration path is invalid",
                        )
                    })?;
                    if canon == self_path {
                        continue;
                    }
                    if !canon.starts_with(base_dir) {
                        return Err(source_error(
                            source.clone(),
                            "invalid-config-include",
                            "included path escapes root configuration directory",
                        ));
                    }
                    if canon.is_file() || overlay.contains_key(&canon) {
                        matched.insert(canon);
                    }
                }
            }
            resolved_all.extend(matched);
        } else {
            let resolved = if memory_only {
                let candidate = lexical_normalize(&base_dir.join(inc));
                if !candidate.starts_with(base_dir) {
                    return Err(source_error(
                        source.clone(),
                        "invalid-config-include",
                        "included path escapes root configuration directory",
                    ));
                }
                candidate
            } else {
                let joined = base_dir.join(inc);
                let canon = canonical_overlay_path(&joined).map_err(|_| {
                    source_error(
                        source.clone(),
                        "invalid-config-include",
                        "included configuration path is invalid",
                    )
                })?;
                if !canon.starts_with(base_dir) {
                    return Err(source_error(
                        source.clone(),
                        "invalid-config-include",
                        "included path escapes root configuration directory",
                    ));
                }
                canon
            };
            resolved_all.push(resolved);
        }
    }
    Ok(resolved_all)
}

fn collect_subscription_sources(values: &[Value], sources: &[SourceSnapshot]) -> Vec<SourceRef> {
    let mut sub_sources = Vec::new();
    for (value, snapshot) in values.iter().zip(sources) {
        if let Some(arr) = value.get("providers").and_then(Value::as_array) {
            for _ in arr {
                sub_sources.push(snapshot.source.clone());
            }
        }
    }
    sub_sources
}

fn attach_subscription_sources(config: &mut Config, sub_sources: Vec<SourceRef>) {
    for (sub, src) in config.subscriptions.iter_mut().zip(sub_sources) {
        sub.source = Some(crate::subscription::DeclaringSource(src));
    }
}

pub(crate) fn merge_json_values(
    values: Vec<Value>,
    source: &SourceRef,
) -> Result<Value, DetailedConfigError> {
    let mut merged = Map::new();
    for value in values {
        let Value::Object(mut obj) = value else {
            return Err(source_error(
                source.clone(),
                "invalid-json-root",
                "configuration source must be a JSON object",
            ));
        };
        obj.remove("include");
        merge_object(&mut merged, obj);
    }
    Ok(Value::Object(merged))
}

fn merge_object(dst: &mut Map<String, Value>, src: Map<String, Value>) {
    for (k, v) in src {
        match (dst.get_mut(&k), v) {
            (Some(Value::Array(dst_arr)), Value::Array(src_arr)) => {
                dst_arr.extend(src_arr);
            }
            (Some(Value::Object(dst_obj)), Value::Object(src_obj)) => {
                merge_object(dst_obj, src_obj);
            }
            (_, val) => {
                dst.insert(k, val);
            }
        }
    }
}

pub(crate) fn value_contains_api_secret(value: &Value) -> bool {
    let Some(exp) = value.get("experimental").and_then(Value::as_object) else {
        return false;
    };
    for key in ["native_api", "clash_api"] {
        if let Some(obj) = exp.get(key).and_then(Value::as_object)
            && obj.contains_key("secret")
        {
            return true;
        }
    }
    false
}

fn source_error(
    source: SourceRef,
    code: &'static str,
    message: &'static str,
) -> DetailedConfigError {
    DetailedConfigError::new(
        ErrorCategory::Include,
        code,
        source,
        SettingPath::new("config"),
        message,
    )
}

fn check_budget(
    limits: SourceLimits,
    count: usize,
    bytes: usize,
    additional: usize,
    source: &SourceRef,
) -> Result<(), DetailedConfigError> {
    if count >= limits.max_sources {
        return Err(source_error(
            source.clone(),
            "config-source-limit",
            "configuration source count exceeds the limit",
        ));
    }
    if additional > limits.max_bytes.saturating_sub(bytes) {
        return Err(source_error(
            source.clone(),
            "config-byte-limit",
            "configuration source bytes exceed the limit",
        ));
    }
    Ok(())
}

fn read_source(
    path: &Path,
    remaining: usize,
    source: &SourceRef,
) -> Result<Arc<str>, DetailedConfigError> {
    let io_error = |error: std::io::Error| {
        DetailedConfigError::from_config_error(error.into(), source.clone())
    };
    if !std::fs::metadata(path).map_err(io_error)?.is_file() {
        return Err(source_error(
            source.clone(),
            "invalid-config-source",
            "configuration source must be a regular file",
        ));
    }
    let file = std::fs::File::open(path).map_err(io_error)?;
    let mut content = Vec::new();
    file.take((remaining as u64).saturating_add(1))
        .read_to_end(&mut content)
        .map_err(io_error)?;
    if content.len() > remaining {
        return Err(source_error(
            source.clone(),
            "config-byte-limit",
            "configuration source bytes exceed the limit",
        ));
    }
    String::from_utf8(content).map(Arc::from).map_err(|_| {
        source_error(
            source.clone(),
            "invalid-config-encoding",
            "configuration source must be UTF-8",
        )
    })
}

fn canonical_overlay_path(path: &Path) -> std::io::Result<PathBuf> {
    if !path.is_absolute()
        || path
            .components()
            .any(|part| matches!(part, Component::CurDir | Component::ParentDir))
    {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
    }
    let mut ancestor = path;
    let mut missing = Vec::new();
    let mut resolved = loop {
        match std::fs::canonicalize(ancestor) {
            Ok(resolved) => break resolved,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if std::fs::symlink_metadata(ancestor)
                    .is_ok_and(|meta| meta.file_type().is_symlink())
                {
                    return Err(error);
                }
                missing.push(ancestor.file_name().ok_or(error)?);
                ancestor = ancestor
                    .parent()
                    .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
            }
            Err(error) => return Err(error),
        }
    };
    for part in missing.into_iter().rev() {
        resolved.push(part);
    }
    Ok(resolved)
}

fn lexical_source_path(path: &Path) -> std::io::Result<PathBuf> {
    if !path.is_absolute()
        || path
            .components()
            .any(|part| matches!(part, Component::CurDir | Component::ParentDir))
    {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
    }
    Ok(path.components().collect())
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            part => normalized.push(part),
        }
    }
    normalized
}
