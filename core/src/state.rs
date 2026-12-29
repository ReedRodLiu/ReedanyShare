use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::ops::DerefMut;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use uuid::Uuid;

use crate::error::{CoreError, CoreResult};

pub const SCHEMA_VERSION: i64 = 1;

#[derive(Debug, Clone, Serialize)]
pub struct RemoteWriteIntent {
    pub intent_id: String,
    pub desired_sha256: String,
    pub expected_sha256: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct VersionPublishIntent {
    pub relative_path: String,
    pub record_id: String,
    pub parent_record_id: Option<String>,
    pub sha256: String,
    pub size: i64,
    pub phase: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SyncConflict {
    pub conflict_id: i64,
    pub relative_path: String,
    pub baseline_sha256: Option<String>,
    pub local_sha256: String,
    pub remote_sha256: String,
    pub conflict_copy_path: String,
    pub detected_at: String,
    pub status: String,
    pub resolved_sha256: Option<String>,
    pub resolved_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConflictRow {
    pub conflict_id: i64,
    pub relative_path: String,
    pub baseline_sha256: Option<String>,
    pub local_sha256: String,
    pub remote_sha256: String,
    pub conflict_copy_path: String,
    pub detected_at: String,
}

const WINDOWS_RESERVED: [&str; 22] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

pub fn validate_relative_path(value: &str) -> CoreResult<String> {
    if value.is_empty() {
        return Err(CoreError::named(
            "UnsafePathError",
            "relative path must be a non-empty string",
        ));
    }
    if value.starts_with('/') || value.contains('\\') || value.contains('\0') {
        return Err(CoreError::named(
            "UnsafePathError",
            "relative path must use safe slash-separated components",
        ));
    }
    let parts: Vec<&str> = value.split('/').collect();
    if parts
        .iter()
        .any(|p| p.is_empty() || *p == "." || *p == "..")
    {
        return Err(CoreError::named(
            "UnsafePathError",
            "relative path contains an empty or traversal component",
        ));
    }
    for part in &parts {
        if part.chars().any(|c| "<>:\"|?*".contains(c)) {
            return Err(CoreError::named(
                "UnsafePathError",
                "relative path contains a Windows-invalid character",
            ));
        }
        if part.ends_with(' ') || part.ends_with('.') {
            return Err(CoreError::named(
                "UnsafePathError",
                "relative path components may not end in a dot or space",
            ));
        }
        let device_base = part.split('.').next().unwrap_or("").to_ascii_uppercase();
        if WINDOWS_RESERVED.contains(&device_base.as_str()) {
            return Err(CoreError::named(
                "UnsafePathError",
                "relative path contains a reserved Windows device name",
            ));
        }
    }
    Ok(parts.join("/"))
}

pub fn validate_sha256(value: Option<&str>) -> CoreResult<Option<String>> {
    match value {
        None => Ok(None),
        Some(v) => {
            if v.len() != 64
                || !v
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            {
                return Err(CoreError::value(
                    "SHA-256 must be 64 lowercase hexadecimal characters",
                ));
            }
            Ok(Some(v.to_string()))
        }
    }
}

pub fn validate_endpoint_identity(value: &str) -> CoreResult<String> {
    if value.trim().is_empty() || value.contains('\0') {
        return Err(CoreError::value(
            "endpoint identity must be a non-empty string",
        ));
    }
    Ok(value.to_string())
}

fn expanduser(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if s == "~" {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home);
        }
        return path.to_path_buf();
    }
    if let Some(rest) = s.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    path.to_path_buf()
}

fn absolute_path(path: &Path) -> PathBuf {
    let expanded = expanduser(path);
    let joined = if expanded.is_absolute() {
        expanded
    } else {
        std::env::current_dir().unwrap_or_default().join(expanded)
    };
    let mut out = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        out
    }
}

fn prepare_path(path: &Path, create_parent: bool) -> CoreResult<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("/"));
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut current = Some(parent.to_path_buf());
    while let Some(dir) = current {
        dirs.push(dir.clone());
        if dir == Path::new("/") {
            break;
        }
        let next = dir.parent().map(PathBuf::from);
        if next.as_ref() == Some(&dir) {
            break;
        }
        current = next;
    }
    dirs.reverse();

    for directory in &dirs {
        let info = match fs::symlink_metadata(directory) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if !create_parent {
                    return Err(CoreError::named(
                        "StateError",
                        "sync state directory disappeared",
                    ));
                }
                match fs::create_dir(directory) {
                    Ok(()) => {}
                    Err(e2) if e2.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(e2) => return Err(e2.into()),
                }
                fs::symlink_metadata(directory)?
            }
            Err(e) => return Err(e.into()),
        };
        if info.file_type().is_symlink() || !info.is_dir() {
            return Err(CoreError::named(
                "StateError",
                "sync state path contains a reparse point or non-directory",
            ));
        }
    }

    match fs::symlink_metadata(path) {
        Ok(info) => {
            if info.file_type().is_symlink() || !info.is_file() {
                return Err(CoreError::named(
                    "StateError",
                    "sync state database must be a regular non-reparse file",
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

fn sibling_database_path(path: &Path, suffix: &str) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(suffix);
    PathBuf::from(value)
}

fn utc_now() -> String {
    // use std time formatting via time crate? dependency time exists
    // We'll format manually from SystemTime
    let now = std::time::SystemTime::now();
    let dur = now
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    // Convert epoch seconds to UTC date-time without external crate using chrono? Not available.
    // Use time crate already in deps.
    let odt = time::OffsetDateTime::from_unix_timestamp(dur.as_secs() as i64)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}+00:00",
        odt.year(),
        u8::from(odt.month()),
        odt.day(),
        odt.hour(),
        odt.minute(),
        odt.second()
    )
}

// ---------------------------------------------------------------------------
// connection pool
// ---------------------------------------------------------------------------

struct Pool {
    path: PathBuf,
    max_size: usize,
    connections: Mutex<Vec<Connection>>,
}

impl Pool {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            max_size: 4,
            connections: Mutex::new(Vec::new()),
        }
    }
    fn get(pool: &Arc<Pool>) -> CoreResult<PooledConnection> {
        let mut guard = pool.connections.lock().unwrap();
        if let Some(conn) = guard.pop() {
            drop(guard);
            return Ok(PooledConnection {
                conn: Some(conn),
                pool: Arc::clone(pool),
            });
        }
        drop(guard);
        let conn = open_connection(&pool.path)?;
        Ok(PooledConnection {
            conn: Some(conn),
            pool: Arc::clone(pool),
        })
    }
}

pub struct PooledConnection {
    conn: Option<Connection>,
    pool: Arc<Pool>,
}

impl std::ops::Deref for PooledConnection {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        self.conn.as_ref().expect("connection present")
    }
}

impl std::ops::DerefMut for PooledConnection {
    fn deref_mut(&mut self) -> &mut Connection {
        self.conn.as_mut().expect("connection present")
    }
}

impl Drop for PooledConnection {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            if !conn.is_autocommit() {
                let _ = conn.execute_batch("ROLLBACK");
            }
            let mut guard = self.pool.connections.lock().unwrap();
            if guard.len() < self.pool.max_size {
                guard.push(conn);
            }
        }
    }
}

fn open_connection(path: &Path) -> CoreResult<Connection> {
    let conn = Connection::open(path)?;
    conn.execute_batch(
        "PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 30000; PRAGMA synchronous = FULL;",
    )?;
    Ok(conn)
}

// ---------------------------------------------------------------------------
// SyncState
// ---------------------------------------------------------------------------

pub struct SyncState {
    database_path: PathBuf,
    pool: Arc<Pool>,
}

impl std::fmt::Debug for SyncState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncState")
            .field("database_path", &self.database_path)
            .finish_non_exhaustive()
    }
}

impl SyncState {
    pub fn new(database_path: impl AsRef<Path>) -> CoreResult<Self> {
        let database_path = absolute_path(&expanduser(database_path.as_ref()));
        prepare_path(&database_path, true)?;
        let pool = Arc::new(Pool::new(database_path.clone()));
        let state = Self {
            database_path,
            pool,
        };
        state.initialize()?;
        Ok(state)
    }

    pub fn database_path(&self) -> &Path {
        &self.database_path
    }

    pub fn connect(&self) -> CoreResult<PooledConnection> {
        prepare_path(&self.database_path, false)?;
        Pool::get(&self.pool)
    }

    pub fn cycle<T, F>(&self, local_identity: &str, remote_identity: &str, f: F) -> CoreResult<T>
    where
        F: FnOnce(&mut SyncStateCycle) -> CoreResult<T>,
    {
        let local = validate_endpoint_identity(local_identity)?;
        let remote = validate_endpoint_identity(remote_identity)?;
        prepare_path(&self.database_path, false)?;
        let conn = self.connect()?;
        if let Err(e) = conn.execute("BEGIN IMMEDIATE", []) {
            return Err(e.into());
        }
        if let Err(e) = bind_endpoint(&conn, "local_identity", &local) {
            let _ = conn.execute("ROLLBACK", []);
            return Err(e);
        }
        if let Err(e) = bind_endpoint(&conn, "remote_identity", &remote) {
            let _ = conn.execute("ROLLBACK", []);
            return Err(e);
        }
        let mut cycle = SyncStateCycle { conn: Some(conn) };
        let result = f(&mut cycle);
        match result {
            Ok(v) => {
                if let Some(c) = cycle.conn.take() {
                    c.execute("COMMIT", []).map_err(CoreError::from)?;
                }
                Ok(v)
            }
            Err(e) => {
                if let Some(c) = cycle.conn.take() {
                    let _ = c.execute("ROLLBACK", []);
                }
                Err(e)
            }
        }
    }

    pub fn baseline_for(&self, relative_path: &str) -> CoreResult<Option<String>> {
        let path = validate_relative_path(relative_path)?;
        let conn = self.connect()?;
        let row = conn
            .query_row(
                "SELECT baseline_sha256 FROM sync_files WHERE relative_path = ?1",
                params![path],
                |r| r.get::<_, String>(0),
            )
            .optional()?;
        Ok(row)
    }

    pub fn version_base_for(&self, relative_path: &str) -> CoreResult<Option<String>> {
        let path = validate_relative_path(relative_path)?;
        let conn = self.connect()?;
        let row = conn
            .query_row(
                "SELECT value FROM sync_meta WHERE key = ?1",
                params![format!("version.base.{}", path)],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()?;
        Ok(row.flatten())
    }

    pub fn set_version_base(&self, relative_path: &str, record_id: &str) -> CoreResult<()> {
        let path = validate_relative_path(relative_path)?;
        let value = validate_sha256(Some(record_id))?
            .ok_or_else(|| CoreError::value("record_id must be a SHA-256 hex digest"))?;
        let conn = self.connect()?;
        conn.execute("BEGIN IMMEDIATE", [])?;
        if let Err(e) = conn.execute(
            "INSERT INTO sync_meta (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![format!("version.base.{}", path), value],
        ) {
            let _ = conn.execute("ROLLBACK", []);
            return Err(e.into());
        }
        conn.execute("COMMIT", []).map_err(CoreError::from)?;
        Ok(())
    }

    pub fn conflicts(&self, status: Option<&str>) -> CoreResult<Vec<SyncConflict>> {
        if let Some(s) = status {
            if s != "frozen" && s != "resolved" {
                return Err(CoreError::value(
                    "status must be 'frozen', 'resolved', or None",
                ));
            }
        }
        let conn = self.connect()?;
        let rows = if let Some(s) = status {
            let mut st = conn.prepare(
                "SELECT conflict_id, relative_path, baseline_sha256, local_sha256, remote_sha256, conflict_copy_path, detected_at, status, resolved_sha256, resolved_at FROM sync_conflicts WHERE status = ?1 ORDER BY conflict_id",
            )?;
            let collected = st
                .query_map(params![s], row_to_conflict)?
                .collect::<Result<Vec<_>, _>>()?;
            collected
        } else {
            let mut st = conn.prepare(
                "SELECT conflict_id, relative_path, baseline_sha256, local_sha256, remote_sha256, conflict_copy_path, detected_at, status, resolved_sha256, resolved_at FROM sync_conflicts ORDER BY conflict_id",
            )?;
            let collected = st
                .query_map([], row_to_conflict)?
                .collect::<Result<Vec<_>, _>>()?;
            collected
        };
        Ok(rows)
    }

    fn initialize(&self) -> CoreResult<()> {
        let existing = self.database_path.exists();
        if existing {
            let inspected = (|| -> CoreResult<(Vec<String>, i64, HashSet<String>)> {
                let conn = self.connect()?;
                let integrity: Vec<String> = conn
                    .prepare("PRAGMA integrity_check")?
                    .query_map([], |r| r.get::<_, String>(0))?
                    .collect::<Result<Vec<_>, _>>()?;
                let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
                let tables: HashSet<String> = conn
                    .prepare("SELECT name FROM sqlite_master WHERE type='table'")?
                    .query_map([], |r| r.get::<_, String>(0))?
                    .collect::<Result<HashSet<_>, _>>()?;
                Ok((integrity, version, tables))
            })();
            let (integrity, version, tables) = inspected.map_err(|_| {
                CoreError::named("StateError", "sync state database integrity check failed")
            })?;
            if integrity.len() != 1 || integrity[0] != "ok" {
                return Err(CoreError::named(
                    "StateError",
                    "sync state database integrity check was not exactly ok",
                ));
            }
            if version > SCHEMA_VERSION {
                return Err(CoreError::named(
                    "StateError",
                    "sync state database schema is newer than this program",
                ));
            }
            if version == 0 && !tables.is_empty() {
                return Err(CoreError::named(
                    "StateError",
                    "unversioned non-empty SQLite file is not a sync state database",
                ));
            }
        }

        let conn = self.connect()?;
        if let Err(e) = conn.execute("BEGIN IMMEDIATE", []) {
            return Err(e.into());
        }
        let version: i64 = match conn.query_row("PRAGMA user_version", [], |r| r.get(0)) {
            Ok(v) => v,
            Err(e) => {
                let _ = conn.execute("ROLLBACK", []);
                return Err(e.into());
            }
        };
        if version == 0 {
            let creates = [
                "CREATE TABLE sync_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
                "CREATE TABLE sync_files (relative_path TEXT PRIMARY KEY, baseline_sha256 TEXT NOT NULL, updated_at TEXT NOT NULL)",
                "CREATE TABLE sync_conflicts (conflict_id INTEGER PRIMARY KEY AUTOINCREMENT, relative_path TEXT NOT NULL, baseline_sha256 TEXT, local_sha256 TEXT NOT NULL, remote_sha256 TEXT NOT NULL, conflict_copy_path TEXT NOT NULL, detected_at TEXT NOT NULL, status TEXT NOT NULL CHECK (status IN ('frozen', 'resolved')), resolved_sha256 TEXT, resolved_at TEXT)",
                "CREATE UNIQUE INDEX one_frozen_conflict_per_path ON sync_conflicts(relative_path) WHERE status = 'frozen'",
                "CREATE INDEX sync_conflicts_by_path ON sync_conflicts(relative_path, conflict_id)",
            ];
            for sql in creates {
                if let Err(e) = conn.execute(sql, []) {
                    let _ = conn.execute("ROLLBACK", []);
                    return Err(e.into());
                }
            }
            if let Err(e) = conn.execute_batch(&format!("PRAGMA user_version = {}", SCHEMA_VERSION))
            {
                let _ = conn.execute("ROLLBACK", []);
                return Err(e.into());
            }
        } else if version != SCHEMA_VERSION {
            let _ = conn.execute("ROLLBACK", []);
            return Err(CoreError::named(
                "StateError",
                "unsupported sync state database schema",
            ));
        }
        if let Err(e) = conn.execute("COMMIT", []) {
            let _ = conn.execute("ROLLBACK", []);
            return Err(e.into());
        }
        Ok(())
    }

    fn _bind_endpoint(&self, connection: &Connection, key: &str, value: &str) -> CoreResult<()> {
        bind_endpoint(connection, key, value)
    }
}

fn row_to_conflict(row: &rusqlite::Row) -> rusqlite::Result<SyncConflict> {
    Ok(SyncConflict {
        conflict_id: row.get(0)?,
        relative_path: row.get(1)?,
        baseline_sha256: row.get(2)?,
        local_sha256: row.get(3)?,
        remote_sha256: row.get(4)?,
        conflict_copy_path: row.get(5)?,
        detected_at: row.get(6)?,
        status: row.get(7)?,
        resolved_sha256: row.get(8)?,
        resolved_at: row.get(9)?,
    })
}

fn bind_endpoint(connection: &Connection, key: &str, value: &str) -> CoreResult<()> {
    let row = connection
        .query_row(
            "SELECT value FROM sync_meta WHERE key = ?1",
            params![key],
            |r| r.get::<_, String>(0),
        )
        .optional()?;
    if let Some(existing) = row {
        if existing != value {
            return Err(CoreError::named(
                "StateError",
                "sync state is already bound to different endpoints",
            ));
        }
    } else {
        connection.execute(
            "INSERT INTO sync_meta (key, value) VALUES (?1, ?2)",
            params![key, value],
        )?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// SyncStateCycle
// ---------------------------------------------------------------------------

pub struct SyncStateCycle {
    conn: Option<PooledConnection>,
}

impl SyncStateCycle {
    fn connection(&mut self) -> &mut Connection {
        self.conn.as_mut().expect("connection present").deref_mut()
    }

    pub fn baseline_for(&mut self, relative_path: &str) -> CoreResult<Option<String>> {
        let path = validate_relative_path(relative_path)?;
        let conn = self.connection();
        let row = conn
            .query_row(
                "SELECT baseline_sha256 FROM sync_files WHERE relative_path = ?1",
                params![path],
                |r| r.get::<_, String>(0),
            )
            .optional()?;
        Ok(row)
    }

    pub fn set_baseline(&mut self, relative_path: &str, sha256: &str) -> CoreResult<()> {
        let path = validate_relative_path(relative_path)?;
        let digest = validate_sha256(Some(sha256))?
            .ok_or_else(|| CoreError::value("sha256 must be a SHA-256 hex digest"))?;
        let conn = self.connection();
        conn.execute(
            "INSERT INTO sync_files (relative_path, baseline_sha256, updated_at) VALUES (?1, ?2, ?3) ON CONFLICT(relative_path) DO UPDATE SET baseline_sha256 = excluded.baseline_sha256, updated_at = excluded.updated_at",
            params![path, digest, utc_now()],
        )?;
        Ok(())
    }

    pub fn active_conflict(&mut self, relative_path: &str) -> CoreResult<Option<ConflictRow>> {
        let path = validate_relative_path(relative_path)?;
        let conn = self.connection();
        let row = conn
            .query_row(
                "SELECT conflict_id, relative_path, baseline_sha256, local_sha256, remote_sha256, conflict_copy_path, detected_at FROM sync_conflicts WHERE relative_path = ?1 AND status = 'frozen'",
                params![path],
                |r| {
                    Ok(ConflictRow {
                        conflict_id: r.get(0)?,
                        relative_path: r.get(1)?,
                        baseline_sha256: r.get(2)?,
                        local_sha256: r.get(3)?,
                        remote_sha256: r.get(4)?,
                        conflict_copy_path: r.get(5)?,
                        detected_at: r.get(6)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn record_conflict(
        &mut self,
        relative_path: &str,
        baseline_sha256: Option<&str>,
        local_sha256: &str,
        remote_sha256: &str,
        conflict_copy_path: &str,
    ) -> CoreResult<bool> {
        let path = validate_relative_path(relative_path)?;
        let copy_path = validate_relative_path(conflict_copy_path)?;
        let baseline = validate_sha256(baseline_sha256)?;
        let local = validate_sha256(Some(local_sha256))?
            .ok_or_else(|| CoreError::value("local sha256 required"))?;
        let remote = validate_sha256(Some(remote_sha256))?
            .ok_or_else(|| CoreError::value("remote sha256 required"))?;
        if self.active_conflict(&path)?.is_some() {
            return Ok(false);
        }
        let conn = self.connection();
        conn.execute(
            "INSERT INTO sync_conflicts (relative_path, baseline_sha256, local_sha256, remote_sha256, conflict_copy_path, detected_at, status) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'frozen')",
            params![path, baseline, local, remote, copy_path, utc_now()],
        )?;
        Ok(true)
    }

    pub fn resolve_conflict(
        &mut self,
        relative_path: &str,
        shared_sha256: &str,
    ) -> CoreResult<bool> {
        let path = validate_relative_path(relative_path)?;
        let digest = validate_sha256(Some(shared_sha256))?
            .ok_or_else(|| CoreError::value("shared sha256 required"))?;
        let conn = self.connection();
        let cursor = conn.execute(
            "UPDATE sync_conflicts SET status = 'resolved', resolved_sha256 = ?1, resolved_at = ?2 WHERE relative_path = ?3 AND status = 'frozen'",
            params![digest, utc_now(), path],
        )?;
        if cursor > 0 {
            self.set_baseline(&path, &digest)?;
            return Ok(true);
        }
        Ok(false)
    }
}

// ---------------------------------------------------------------------------
// RemoteWriteIntents
// ---------------------------------------------------------------------------

pub struct RemoteWriteIntents {
    local_identity: String,
    remote_identity: String,
    state: SyncState,
}

impl RemoteWriteIntents {
    pub fn new(state: &SyncState, local_identity: &str, remote_identity: &str) -> CoreResult<Self> {
        let local = validate_endpoint_identity(local_identity)?;
        let remote = validate_endpoint_identity(remote_identity)?;
        let intents_state = SyncState::new(sibling_database_path(
            state.database_path(),
            ".remote-intents.sqlite3",
        ))?;
        let conn = intents_state.connect()?;
        conn.execute("BEGIN IMMEDIATE", [])?;
        if let Err(e) = conn.execute(
            "CREATE TABLE IF NOT EXISTS remote_write_intents (relative_path TEXT PRIMARY KEY, intent_id TEXT NOT NULL, desired_sha256 TEXT NOT NULL, expected_sha256 TEXT, created_at TEXT NOT NULL)",
            [],
        ) {
            let _ = conn.execute("ROLLBACK", []);
            return Err(e.into());
        }
        conn.execute("COMMIT", []).map_err(CoreError::from)?;
        Ok(Self {
            local_identity: local,
            remote_identity: remote,
            state: intents_state,
        })
    }

    pub fn pending(&self) -> CoreResult<BTreeMap<String, RemoteWriteIntent>> {
        let conn = self.state.connect()?;
        conn.execute("BEGIN IMMEDIATE", [])?;
        if let Err(e) = bind_endpoint(&conn, "local_identity", &self.local_identity) {
            let _ = conn.execute("ROLLBACK", []);
            return Err(e);
        }
        if let Err(e) = bind_endpoint(&conn, "remote_identity", &self.remote_identity) {
            let _ = conn.execute("ROLLBACK", []);
            return Err(e);
        }
        let rows: Vec<(String, String, String, Option<String>, String)> = {
            let mut stmt = conn.prepare(
                "SELECT relative_path, intent_id, desired_sha256, expected_sha256, created_at FROM remote_write_intents",
            )?;
            let collected = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, String>(4)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            collected
        };
        conn.execute("COMMIT", []).map_err(CoreError::from)?;
        drop(conn);

        let mut result = BTreeMap::new();
        for (path_raw, intent_id, desired_raw, expected_raw, created_at) in rows {
            let path = validate_relative_path(&path_raw)?;
            if intent_id.len() != 32
                || !intent_id
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            {
                return Err(CoreError::named(
                    "StateError",
                    "invalid remote write intent identifier",
                ));
            }
            let desired = validate_sha256(Some(&desired_raw))?
                .ok_or_else(|| CoreError::named("StateError", "invalid remote write intent"))?;
            let expected = validate_sha256(expected_raw.as_deref())?;
            result.insert(
                path,
                RemoteWriteIntent {
                    intent_id,
                    desired_sha256: desired,
                    expected_sha256: expected,
                    created_at,
                },
            );
        }
        Ok(result)
    }

    pub fn begin(&self, path: &str, desired: &str, expected: Option<&str>) -> CoreResult<String> {
        let path = validate_relative_path(path)?;
        let desired = validate_sha256(Some(desired))?.ok_or_else(|| {
            CoreError::value("SHA-256 must be 64 lowercase hexadecimal characters")
        })?;
        let expected = validate_sha256(expected)?;
        let intent_id = Uuid::new_v4().simple().to_string();
        let conn = self.state.connect()?;
        conn.execute("BEGIN IMMEDIATE", [])?;
        if let Err(e) = bind_endpoint(&conn, "local_identity", &self.local_identity) {
            let _ = conn.execute("ROLLBACK", []);
            return Err(e);
        }
        if let Err(e) = bind_endpoint(&conn, "remote_identity", &self.remote_identity) {
            let _ = conn.execute("ROLLBACK", []);
            return Err(e);
        }
        match conn.execute(
            "INSERT INTO remote_write_intents (relative_path, intent_id, desired_sha256, expected_sha256, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![path, intent_id, desired, expected, utc_now()],
        ) {
            Ok(_) => {}
            Err(e) => {
                let _ = conn.execute("ROLLBACK", []);
                if let rusqlite::Error::SqliteFailure(err, _) = &e {
                    if err.code == rusqlite::ErrorCode::ConstraintViolation {
                        return Err(CoreError::named(
                            "StateError",
                            "unresolved remote write intent already exists",
                        ));
                    }
                }
                return Err(e.into());
            }
        }
        conn.execute("COMMIT", []).map_err(CoreError::from)?;
        Ok(intent_id)
    }

    pub fn clear_confirmed(
        &self,
        confirmed: &BTreeMap<String, (String, String)>,
    ) -> CoreResult<()> {
        if confirmed.is_empty() {
            return Ok(());
        }
        let conn = self.state.connect()?;
        conn.execute("BEGIN IMMEDIATE", [])?;
        if let Err(e) = bind_endpoint(&conn, "local_identity", &self.local_identity) {
            let _ = conn.execute("ROLLBACK", []);
            return Err(e);
        }
        if let Err(e) = bind_endpoint(&conn, "remote_identity", &self.remote_identity) {
            let _ = conn.execute("ROLLBACK", []);
            return Err(e);
        }
        for (path, (intent_id, desired)) in confirmed {
            let p = validate_relative_path(path)?;
            let d = validate_sha256(Some(desired))?.ok_or_else(|| {
                CoreError::value("SHA-256 must be 64 lowercase hexadecimal characters")
            })?;
            if let Err(e) = conn.execute(
                "DELETE FROM remote_write_intents WHERE relative_path = ?1 AND intent_id = ?2 AND desired_sha256 = ?3",
                params![p, intent_id, d],
            ) {
                let _ = conn.execute("ROLLBACK", []);
                return Err(e.into());
            }
        }
        conn.execute("COMMIT", []).map_err(CoreError::from)?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// VersionPublishIntents
// ---------------------------------------------------------------------------

pub struct VersionPublishIntents {
    local_identity: String,
    remote_identity: String,
    state: SyncState,
}

impl VersionPublishIntents {
    pub fn new(state: &SyncState, local_identity: &str, remote_identity: &str) -> CoreResult<Self> {
        let local = validate_endpoint_identity(local_identity)?;
        let remote = validate_endpoint_identity(remote_identity)?;
        let intents_state = SyncState::new(sibling_database_path(
            state.database_path(),
            ".version-intents.sqlite3",
        ))?;
        let conn = intents_state.connect()?;
        conn.execute("BEGIN IMMEDIATE", [])?;
        if let Err(e) = conn.execute(
            "CREATE TABLE IF NOT EXISTS version_publish_intents (relative_path TEXT PRIMARY KEY, record_id TEXT NOT NULL, parent_record_id TEXT, sha256 TEXT NOT NULL, size INTEGER NOT NULL CHECK (size >= 0), phase TEXT NOT NULL CHECK (phase IN ('pending', 'content_uploaded', 'record_published')), created_at TEXT NOT NULL, updated_at TEXT NOT NULL)",
            [],
        ) {
            let _ = conn.execute("ROLLBACK", []);
            return Err(e.into());
        }
        conn.execute("COMMIT", []).map_err(CoreError::from)?;
        Ok(Self {
            local_identity: local,
            remote_identity: remote,
            state: intents_state,
        })
    }

    pub fn pending(&self) -> CoreResult<BTreeMap<String, VersionPublishIntent>> {
        let conn = self.state.connect()?;
        conn.execute("BEGIN IMMEDIATE", [])?;
        if let Err(e) = bind_endpoint(&conn, "local_identity", &self.local_identity) {
            let _ = conn.execute("ROLLBACK", []);
            return Err(e);
        }
        if let Err(e) = bind_endpoint(&conn, "remote_identity", &self.remote_identity) {
            let _ = conn.execute("ROLLBACK", []);
            return Err(e);
        }
        type Row = (
            String,
            String,
            Option<String>,
            String,
            i64,
            String,
            String,
            String,
        );
        let rows: Vec<Row> = {
            let mut stmt = conn.prepare(
                "SELECT relative_path, record_id, parent_record_id, sha256, size, phase, created_at, updated_at FROM version_publish_intents",
            )?;
            let collected = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, String>(7)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            collected
        };
        conn.execute("COMMIT", []).map_err(CoreError::from)?;
        drop(conn);

        let mut result = BTreeMap::new();
        for (path_raw, record_id_raw, parent_raw, sha_raw, size, phase, created_at, updated_at) in
            rows
        {
            let path = validate_relative_path(&path_raw)?;
            let record_id = validate_sha256(Some(&record_id_raw))?.ok_or_else(|| {
                CoreError::named("StateError", "invalid version publish intent row")
            })?;
            let parent = validate_sha256(parent_raw.as_deref())?;
            let digest = validate_sha256(Some(&sha_raw))?.ok_or_else(|| {
                CoreError::named("StateError", "invalid version publish intent row")
            })?;
            if size < 0
                || !["pending", "content_uploaded", "record_published"].contains(&phase.as_str())
            {
                return Err(CoreError::named(
                    "StateError",
                    "invalid version publish intent row",
                ));
            }
            result.insert(
                path.clone(),
                VersionPublishIntent {
                    relative_path: path,
                    record_id,
                    parent_record_id: parent,
                    sha256: digest,
                    size,
                    phase,
                    created_at,
                    updated_at,
                },
            );
        }
        Ok(result)
    }

    pub fn begin(
        &self,
        relative_path: &str,
        record_id: &str,
        parent_record_id: Option<&str>,
        sha256: &str,
        size: i64,
    ) -> CoreResult<()> {
        let path = validate_relative_path(relative_path)?;
        let rec = validate_sha256(Some(record_id))?.ok_or_else(|| {
            CoreError::value("SHA-256 must be 64 lowercase hexadecimal characters")
        })?;
        let parent = validate_sha256(parent_record_id)?;
        let digest = validate_sha256(Some(sha256))?.ok_or_else(|| {
            CoreError::value("SHA-256 must be 64 lowercase hexadecimal characters")
        })?;
        if size < 0 {
            return Err(CoreError::value(
                "intent size must be a non-negative integer",
            ));
        }
        // Python rejects bool for size; Rust i64 can't be bool, ok.
        let now = utc_now();
        let conn = self.state.connect()?;
        conn.execute("BEGIN IMMEDIATE", [])?;
        if let Err(e) = bind_endpoint(&conn, "local_identity", &self.local_identity) {
            let _ = conn.execute("ROLLBACK", []);
            return Err(e);
        }
        if let Err(e) = bind_endpoint(&conn, "remote_identity", &self.remote_identity) {
            let _ = conn.execute("ROLLBACK", []);
            return Err(e);
        }
        if let Err(e) = conn.execute(
            "INSERT INTO version_publish_intents (relative_path, record_id, parent_record_id, sha256, size, phase, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6, ?7) ON CONFLICT(relative_path) DO UPDATE SET record_id = excluded.record_id, parent_record_id = excluded.parent_record_id, sha256 = excluded.sha256, size = excluded.size, phase = 'pending', updated_at = excluded.updated_at",
            params![path, rec, parent, digest, size, now.clone(), now],
        ) {
            let _ = conn.execute("ROLLBACK", []);
            return Err(e.into());
        }
        conn.execute("COMMIT", []).map_err(CoreError::from)?;
        Ok(())
    }

    pub fn mark_phase(&self, relative_path: &str, record_id: &str, phase: &str) -> CoreResult<()> {
        if !["pending", "content_uploaded", "record_published"].contains(&phase) {
            return Err(CoreError::value("unsupported publish intent phase"));
        }
        let path = validate_relative_path(relative_path)?;
        let rec = validate_sha256(Some(record_id))?.ok_or_else(|| {
            CoreError::value("SHA-256 must be 64 lowercase hexadecimal characters")
        })?;
        let conn = self.state.connect()?;
        conn.execute("BEGIN IMMEDIATE", [])?;
        if let Err(e) = bind_endpoint(&conn, "local_identity", &self.local_identity) {
            let _ = conn.execute("ROLLBACK", []);
            return Err(e);
        }
        if let Err(e) = bind_endpoint(&conn, "remote_identity", &self.remote_identity) {
            let _ = conn.execute("ROLLBACK", []);
            return Err(e);
        }
        if let Err(e) = conn.execute(
            "UPDATE version_publish_intents SET phase = ?1, updated_at = ?2 WHERE relative_path = ?3 AND record_id = ?4",
            params![phase, utc_now(), path, rec],
        ) {
            let _ = conn.execute("ROLLBACK", []);
            return Err(e.into());
        }
        conn.execute("COMMIT", []).map_err(CoreError::from)?;
        Ok(())
    }

    pub fn clear(&self, relative_path: &str, record_id: &str) -> CoreResult<()> {
        let path = validate_relative_path(relative_path)?;
        let rec = validate_sha256(Some(record_id))?.ok_or_else(|| {
            CoreError::value("SHA-256 must be 64 lowercase hexadecimal characters")
        })?;
        let conn = self.state.connect()?;
        conn.execute("BEGIN IMMEDIATE", [])?;
        if let Err(e) = bind_endpoint(&conn, "local_identity", &self.local_identity) {
            let _ = conn.execute("ROLLBACK", []);
            return Err(e);
        }
        if let Err(e) = bind_endpoint(&conn, "remote_identity", &self.remote_identity) {
            let _ = conn.execute("ROLLBACK", []);
            return Err(e);
        }
        if let Err(e) = conn.execute(
            "DELETE FROM version_publish_intents WHERE relative_path = ?1 AND record_id = ?2",
            params![path, rec],
        ) {
            let _ = conn.execute("ROLLBACK", []);
            return Err(e.into());
        }
        conn.execute("COMMIT", []).map_err(CoreError::from)?;
        Ok(())
    }
}
