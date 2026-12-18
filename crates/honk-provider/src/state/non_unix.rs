//! Cross-platform (non-Unix) SQLite state database (`<data_dir>/state/honk.db`).
//!
//! Mirrors the Unix `state.rs` schema, migrations, and `StateDb` API so
//! `state::cache::CacheDb`, `FakeIpStore`, `TailscaleManager`, and subscription
//! caches run identically on Windows and other non-Unix platforms without
//! `cache_stub.rs`.

pub mod cache;

use std::path::{Path, PathBuf};
use std::time::Duration;

use parking_lot::{Mutex, MutexGuard};
use rusqlite::{Connection, OpenFlags, OptionalExtension as _};

pub const STATE_DIR: &str = "state";
pub const DB_FILE: &str = "honk.db";
pub const APPLICATION_ID: i64 = 0x686f_6e6b;
pub const SCHEMA_VERSION: i64 = 6;
const PAGE_SIZE: i64 = 4096;
const MAX_PAGE_COUNT: i64 = 28672;
const STRICT_HEADROOM_PAGES: i64 = 6144;
pub const VACUUM_PAGES: i64 = 256;
const CACHE_KIB: i64 = 256;
const BUSY_TIMEOUT: Duration = Duration::from_millis(2000);

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS revision (
  number INTEGER PRIMARY KEY AUTOINCREMENT,
  parent INTEGER REFERENCES revision(number) ON DELETE SET NULL,
  created_at INTEGER NOT NULL, principal TEXT NOT NULL,
  origin TEXT NOT NULL CHECK (origin IN ('import','write','activate')),
  root TEXT NOT NULL,
  sources TEXT NOT NULL,
  content_sha256 TEXT NOT NULL, bytes INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS head (id INTEGER PRIMARY KEY CHECK (id=1), active INTEGER NOT NULL REFERENCES revision(number));
CREATE TABLE IF NOT EXISTS listener_secret (api TEXT PRIMARY KEY CHECK (api IN ('native_api','clash_api')), value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS admin (id INTEGER PRIMARY KEY CHECK (id=1), record TEXT NOT NULL CHECK (length(record) <= 4096));
CREATE TABLE IF NOT EXISTS subscription_body (key TEXT PRIMARY KEY, fetched_at INTEGER NOT NULL,
  body BLOB NOT NULL CHECK (length(body) <= 8388608));
CREATE TABLE IF NOT EXISTS legacy_import (source TEXT PRIMARY KEY, done_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS selector (grp TEXT NOT NULL, network TEXT NOT NULL CHECK (network IN ('tcp','udp')),
  member TEXT NOT NULL, PRIMARY KEY (grp, network)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS delay_sample (node TEXT PRIMARY KEY, delay_ms INTEGER NOT NULL, measured_at INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS dns_answer (key TEXT PRIMARY KEY, expire_at INTEGER NOT NULL,
  entry BLOB NOT NULL CHECK (length(entry) <= 4096));
CREATE INDEX IF NOT EXISTS dns_answer_expiry ON dns_answer(expire_at);
CREATE TABLE IF NOT EXISTS clash_state (key TEXT PRIMARY KEY CHECK (key IN ('mode','global')), value TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS geodata_settings (id INTEGER PRIMARY KEY CHECK (id=1), record TEXT NOT NULL CHECK (length(record) <= 65536));
CREATE TABLE IF NOT EXISTS geodata_status (id INTEGER PRIMARY KEY CHECK (id=1), record TEXT NOT NULL CHECK (length(record) <= 4096));
CREATE TABLE IF NOT EXISTS tailscale_state (name TEXT PRIMARY KEY, updated_at INTEGER NOT NULL, record BLOB NOT NULL CHECK (length(record) <= 65536));
CREATE TABLE IF NOT EXISTS fakeip_meta (id INTEGER PRIMARY KEY CHECK (id=1), inet4_range TEXT NOT NULL, inet6_range TEXT NOT NULL, inet4_current TEXT NOT NULL, inet6_current TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS fakeip_entry (ip TEXT PRIMARY KEY, domain TEXT NOT NULL, is_v6 INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS fakeip_entry_domain ON fakeip_entry (domain, is_v6);
CREATE TABLE IF NOT EXISTS rule_set_cache (tag TEXT PRIMARY KEY, url_hash TEXT NOT NULL, etag TEXT, updated_at INTEGER NOT NULL, body BLOB NOT NULL);
";

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StateError {
    #[error("state database is unavailable")]
    Unavailable,
    #[error("state database is corrupt")]
    Corrupt,
    #[error("state database has a foreign application id or a newer schema")]
    Unsupported,
    #[error("state database is locked")]
    Locked,
    #[error("another honk process has the state database open")]
    InUse,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Strict,
    Cache,
}

pub struct StateDb {
    path: PathBuf,
    max_page_count: i64,
    strict: Mutex<Connection>,
}

impl StateDb {
    pub fn open(data_dir: &Path) -> Result<Self, StateError> {
        Self::open_with_ceiling(data_dir, MAX_PAGE_COUNT)
    }

    fn open_with_ceiling(data_dir: &Path, max_page_count: i64) -> Result<Self, StateError> {
        let dir = data_dir.join(STATE_DIR);
        std::fs::create_dir_all(&dir).map_err(|_| StateError::Unavailable)?;
        let path = dir.join(DB_FILE);
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(&path, flags).map_err(sql)?;
        configure(&conn, Class::Strict, max_page_count)?;
        init_schema(&conn)?;
        Ok(Self {
            path,
            max_page_count,
            strict: Mutex::new(conn),
        })
    }

    pub fn connect(&self, class: Class) -> Result<Connection, StateError> {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(&self.path, flags).map_err(sql)?;
        configure(&conn, class, self.max_page_count)?;
        Ok(conn)
    }

    pub fn cache_budget_pages(&self) -> i64 {
        self.max_page_count - STRICT_HEADROOM_PAGES
    }

    pub fn strict(&self) -> MutexGuard<'_, Connection> {
        self.strict.lock()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn open_for_test(data_dir: &Path, max_page_count: i64) -> Self {
        Self::open_with_ceiling(data_dir, max_page_count).expect("state db")
    }
}

fn configure(conn: &Connection, class: Class, max_page_count: i64) -> Result<(), StateError> {
    conn.busy_timeout(BUSY_TIMEOUT).map_err(sql)?;
    let sync = match class {
        Class::Strict => "FULL",
        Class::Cache => "NORMAL",
    };
    conn.execute_batch(&format!(
        "PRAGMA page_size = {PAGE_SIZE};
         PRAGMA auto_vacuum = INCREMENTAL;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = {sync};
         PRAGMA foreign_keys = ON;
         PRAGMA cache_size = -{CACHE_KIB};
         PRAGMA max_page_count = {max_page_count};"
    ))
    .map_err(sql)
}

fn init_schema(conn: &Connection) -> Result<(), StateError> {
    let app_id: i64 = conn
        .query_row("PRAGMA application_id", [], |row| row.get(0))
        .map_err(sql)?;
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(sql)?;
    if app_id != 0 && app_id != APPLICATION_ID {
        return Err(StateError::Unsupported);
    }
    if version > SCHEMA_VERSION {
        return Err(StateError::Unsupported);
    }
    conn.execute_batch(SCHEMA).map_err(sql)?;
    conn.execute_batch(&format!(
        "PRAGMA application_id = {APPLICATION_ID};
         PRAGMA user_version = {SCHEMA_VERSION};"
    ))
    .map_err(sql)
}

pub fn incremental_vacuum(connection: &Connection) -> rusqlite::Result<()> {
    let mut statement =
        connection.prepare(&format!("PRAGMA incremental_vacuum({VACUUM_PAGES})"))?;
    let mut rows = statement.query([])?;
    while rows.next()?.is_some() {}
    Ok(())
}

pub fn used_pages(connection: &Connection) -> rusqlite::Result<i64> {
    connection.query_row(
        "SELECT (SELECT page_count FROM pragma_page_count()) - (SELECT freelist_count FROM pragma_freelist_count())",
        [],
        |row| row.get(0),
    )
}

#[allow(dead_code)]
pub fn load_tailscale_identity(db: &StateDb, name: &str) -> Result<Option<Vec<u8>>, StateError> {
    db.strict()
        .query_row(
            "SELECT record FROM tailscale_state WHERE name = ?1",
            [name],
            |row| row.get(0),
        )
        .optional()
        .map_err(sql)
}

#[allow(dead_code)]
pub fn save_tailscale_identity(db: &StateDb, name: &str, payload: &[u8]) -> Result<(), StateError> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    db.strict()
        .execute(
            "INSERT INTO tailscale_state (name, updated_at, record) VALUES (?1, ?2, ?3)
             ON CONFLICT(name) DO UPDATE SET updated_at = excluded.updated_at, record = excluded.record",
            rusqlite::params![name, now, payload],
        )
        .map(|_| ())
        .map_err(sql)
}

fn sql(error: rusqlite::Error) -> StateError {
    match error.sqlite_error_code() {
        Some(rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase) => {
            StateError::Corrupt
        }
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
            StateError::Locked
        }
        _ => StateError::Unavailable,
    }
}
