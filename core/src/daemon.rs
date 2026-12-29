use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use base64::Engine as _;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, watch};

use crate::anyendpoint::AnyShareEndpoint;
use crate::auth::EacSession;
use crate::config::{self, UserConfig};
use crate::contract::{
    error_codes, now_epoch_secs, AccountResponse, CatalogConflict, CatalogEntry, CatalogResponse,
    ConnectionState, EntryState, ErrorResponse, EventEnvelope, EventScope, EventType,
    HealthResponse, HealthStatus, LoginRequest, LoginResponse, PublishRequest, PublishResponse,
    RecentError, ResolveChoice, ResolveRequest, ResolveResponse, Settings, SettingsUpdate,
    ShutdownResponse, SnapshotResponse, Transfer, TransferDirection, ALL_ENTRY_STATES,
    ALL_EVENT_TYPES, CONTRACT_VERSION, DEFAULT_PORT, SUPPORTED_MAJOR_VERSIONS,
};
use crate::engine::SyncEngine;
use crate::error::{CoreError, CoreResult};
use crate::filesystem::FilesystemEndpoint;
use crate::state::{SyncState, VersionPublishIntents};
use crate::versioned::{
    conflict_copy_path, fold_path, heads, is_temp_save_path, sha256_bytes, validate_logical_path,
    VersionRecord, VersionStore, VERSION_CATALOG_SCHEMA,
};
use crate::versioned::{SyncEndpoint, VersionSyncEngine};
use url::Url;

const MAX_BODY_BYTES: usize = 256 * 1024 * 1024;
const SSE_CHANNEL_CAPACITY: usize = 1024;

// ---------------------------------------------------------------------------
// Platform paths / token management
// ---------------------------------------------------------------------------

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

pub fn resolve_data_directory() -> PathBuf {
    if let Some(value) = env_nonempty("ANYSHARE_CORE_DATA_DIR") {
        return PathBuf::from(value);
    }
    config::app_data_directory()
}

#[cfg(target_os = "macos")]
mod mac_app_group {
    use std::ffi::{c_char, c_void, CStr, CString};
    use std::path::PathBuf;

    #[link(name = "objc")]
    extern "C" {
        fn objc_getClass(name: *const c_char) -> *const c_void;
        fn sel_registerName(name: *const c_char) -> *const c_void;
        fn objc_msgSend();
        fn objc_autoreleasePoolPush() -> *mut c_void;
        fn objc_autoreleasePoolPop(pool: *mut c_void);
    }

    #[link(name = "Foundation", kind = "framework")]
    extern "C" {}

    unsafe fn send0<Ret>(receiver: *const c_void, selector: *const c_void) -> Ret {
        let call: unsafe extern "C" fn(*const c_void, *const c_void) -> Ret =
            std::mem::transmute(objc_msgSend as *const ());
        call(receiver, selector)
    }

    unsafe fn send1<Arg, Ret>(receiver: *const c_void, selector: *const c_void, arg: Arg) -> Ret {
        let call: unsafe extern "C" fn(*const c_void, *const c_void, Arg) -> Ret =
            std::mem::transmute(objc_msgSend as *const ());
        call(receiver, selector, arg)
    }

    unsafe fn selector(name: &[u8]) -> *const c_void {
        sel_registerName(name.as_ptr().cast::<c_char>())
    }

    /// Ask Foundation for the app-group container URL. Besides resolving the
    /// path, this call makes sandboxd issue a sandbox extension for the
    /// container; direct filesystem access to `Library/Group Containers/...`
    /// without it is denied by TCC on macOS 15+.
    pub fn container_url_for_app_group(identifier: &str) -> Option<PathBuf> {
        let identifier = CString::new(identifier).ok()?;
        let pool = unsafe { objc_autoreleasePoolPush() };
        let result = (|| unsafe {
            let ns_file_manager_class = objc_getClass(c"NSFileManager".as_ptr().cast());
            let ns_string_class = objc_getClass(c"NSString".as_ptr().cast());
            if ns_file_manager_class.is_null() || ns_string_class.is_null() {
                return None;
            }
            let manager: *const c_void =
                send0(ns_file_manager_class, selector(b"defaultManager\0"));
            if manager.is_null() {
                return None;
            }
            let group: *const c_void = send1(
                ns_string_class,
                selector(b"stringWithUTF8String:\0"),
                identifier.as_ptr(),
            );
            if group.is_null() {
                return None;
            }
            let url: *const c_void = send1(
                manager,
                selector(b"containerURLForSecurityApplicationGroupIdentifier:\0"),
                group,
            );
            if url.is_null() {
                return None;
            }
            let path: *const c_void = send0(url, selector(b"path\0"));
            if path.is_null() {
                return None;
            }
            let utf8: *const c_char = send0(path, selector(b"UTF8String\0"));
            if utf8.is_null() {
                return None;
            }
            CStr::from_ptr(utf8).to_str().ok().map(PathBuf::from)
        })();
        unsafe { objc_autoreleasePoolPop(pool) };
        result
    }
}

/// Obtain a process-wide sandbox extension for the bundle's app group
/// container before any code touches `Library/Group Containers/...` directly.
#[cfg(target_os = "macos")]
fn acquire_mac_app_group_access() {
    let Some(group_id) = std::env::current_exe()
        .ok()
        .and_then(|exe| resolve_mac_bundle_app_group_id_for_exe(&exe))
    else {
        return;
    };
    let _ = mac_app_group::container_url_for_app_group(&group_id);
}

#[cfg(not(target_os = "macos"))]
fn acquire_mac_app_group_access() {}

#[cfg(target_os = "macos")]
fn is_valid_bundle_app_group_id(value: &str) -> bool {
    let mut parts = value.splitn(2, '.');
    let Some(team_id) = parts.next() else {
        return false;
    };
    let Some(rest) = parts.next() else {
        return false;
    };
    if team_id.len() != 10
        || !team_id
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
    {
        return false;
    }
    if rest.is_empty()
        || rest.starts_with('.')
        || rest.ends_with('.')
        || rest.contains("..")
        || !rest
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-')
    {
        return false;
    }
    true
}

#[cfg(target_os = "macos")]
fn extract_plist_string(xml: &str, key: &str) -> Option<String> {
    let mut rest = xml;
    while let Some(start) = rest.find("<key>") {
        let after_key = &rest[start + "<key>".len()..];
        let end = after_key.find("</key>")?;
        let candidate = after_key[..end].trim();
        rest = &after_key[end + "</key>".len()..];
        if candidate != key {
            continue;
        }
        let value_section = rest.trim_start();
        let value_start = value_section.strip_prefix("<string>")?;
        let value_end = value_start.find("</string>")?;
        let raw = value_start[..value_end].trim();
        return Some(
            raw.replace("&amp;", "&")
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&quot;", "\"")
                .replace("&apos;", "'"),
        );
    }
    None
}

#[cfg(target_os = "macos")]
fn extract_string_with_plutil(plist_path: &Path, key_path: &str) -> Option<String> {
    let output = std::process::Command::new("/usr/bin/plutil")
        .args(["-extract", key_path, "raw", "-o", "-", "--"])
        .arg(plist_path)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let value = String::from_utf8(output.stdout).ok()?;
    Some(value.trim().to_string())
}

#[cfg(target_os = "macos")]
fn parse_bundle_app_group_id_from_plist_with_path(
    bytes: &[u8],
    plist_path: Option<&Path>,
) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok();
    for key in [
        "AnyShareAppGroupIdentifier",
        "NSExtensionFileProviderDocumentGroup",
    ] {
        let value = text
            .and_then(|xml| extract_plist_string(xml, key))
            .or_else(|| {
                let plist_path = plist_path?;
                let key_path = match key {
                    "AnyShareAppGroupIdentifier" => "AnyShareAppGroupIdentifier",
                    "NSExtensionFileProviderDocumentGroup" => {
                        "NSExtension.NSExtensionFileProviderDocumentGroup"
                    }
                    _ => return None,
                };
                extract_string_with_plutil(plist_path, key_path)
            });
        if let Some(value) = value {
            if is_valid_bundle_app_group_id(&value) {
                return Some(value);
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
#[cfg_attr(not(test), allow(dead_code))]
fn parse_bundle_app_group_id_from_plist(bytes: &[u8]) -> Option<String> {
    parse_bundle_app_group_id_from_plist_with_path(bytes, None)
}

#[cfg(target_os = "macos")]
fn parse_bundle_app_group_id_from_plist_path(plist_path: &Path) -> Option<String> {
    let bytes = fs::read(plist_path).ok()?;
    parse_bundle_app_group_id_from_plist_with_path(&bytes, Some(plist_path))
}

#[cfg(target_os = "macos")]
fn resolve_mac_bundle_app_group_id_for_exe(exe_path: &Path) -> Option<String> {
    let macros_dir = exe_path.parent()?;
    if macros_dir.file_name()? != "MacOS" {
        return None;
    }
    let contents_dir = macros_dir.parent()?;
    if contents_dir.file_name()? != "Contents" {
        return None;
    }
    let bundle_root = contents_dir.parent()?;
    parse_bundle_app_group_id_from_plist_path(&bundle_root.join("Contents/Info.plist"))
}

#[cfg(target_os = "macos")]
fn resolve_mac_token_path(
    token_file_override: Option<&str>,
    data_dir_override: Option<&str>,
    bundle_group_id: Option<&str>,
    home: Option<&Path>,
    default_data_dir: &Path,
) -> PathBuf {
    if let Some(value) = token_file_override {
        return PathBuf::from(value);
    }
    if data_dir_override.is_some() {
        return default_data_dir.join("core-token");
    }
    if let (Some(group_id), Some(home)) = (bundle_group_id, home) {
        return home
            .join("Library")
            .join("Group Containers")
            .join(group_id)
            .join("core-token");
    }
    default_data_dir.join("core-token")
}

#[cfg(windows)]
fn windows_localstate_dir() -> Option<PathBuf> {
    let local = env_nonempty("LOCALAPPDATA")?;
    let base = PathBuf::from(local);
    if let Some(family) = env_nonempty("ANYSHARE_CORE_PACKAGE_FAMILY") {
        return Some(base.join(family).join("LocalState"));
    }
    if let Ok(entries) = fs::read_dir(&base) {
        let mut matches: Vec<PathBuf> = entries
            .flatten()
            .filter(|entry| entry.file_type().map(|t| t.is_dir()).unwrap_or(false))
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .map(|name| name.contains("AnyShareNativeWindows"))
                    .unwrap_or(false)
            })
            .collect();
        matches.sort();
        for candidate in matches {
            let local_state = candidate.join("LocalState");
            if local_state.is_dir() {
                return Some(local_state);
            }
        }
        if base.join("AnyShareNativeWindowsSynthetic").is_dir() {
            return Some(
                base.join("AnyShareNativeWindowsSynthetic")
                    .join("LocalState"),
            );
        }
    }
    Some(
        base.join("AnyShareNativeWindowsSynthetic")
            .join("LocalState"),
    )
}

/// Resolve the bearer-token path using the platform contract locations, with
/// explicit environment overrides for hermetic tests and portable deployments.
pub fn resolve_token_path() -> PathBuf {
    acquire_mac_app_group_access();
    let token_file_override = env_nonempty("ANYSHARE_CORE_TOKEN_FILE");
    let data_dir_override = env_nonempty("ANYSHARE_CORE_DATA_DIR");
    let data_dir = resolve_data_directory();
    if let Some(value) = token_file_override.as_deref() {
        return PathBuf::from(value);
    }
    if data_dir_override.is_some() {
        return data_dir.join("core-token");
    }
    #[cfg(target_os = "macos")]
    {
        let bundle_group_id = if env_nonempty("LOCALAPPDATA").is_none() {
            std::env::current_exe()
                .ok()
                .and_then(|exe| resolve_mac_bundle_app_group_id_for_exe(&exe))
        } else {
            None
        };
        let home = env_nonempty("HOME")
            .or_else(|| env_nonempty("USERPROFILE"))
            .map(PathBuf::from);
        if let Some(group_id) = bundle_group_id.as_deref() {
            if let Some(container) = mac_app_group::container_url_for_app_group(group_id) {
                return container.join("core-token");
            }
        }
        resolve_mac_token_path(
            None,
            None,
            bundle_group_id.as_deref(),
            home.as_deref(),
            &data_dir,
        )
    }
    #[cfg(not(target_os = "macos"))]
    {
        #[cfg(windows)]
        {
            if let Some(local_state) = windows_localstate_dir() {
                return local_state.join("core-token");
            }
        }
        data_dir.join("core-token")
    }
}

pub fn resolve_port_file(data_dir: &Path) -> PathBuf {
    data_dir.join("core-port")
}

pub fn resolve_default_version_root(data_dir: &Path) -> PathBuf {
    data_dir.join("version-store")
}

fn validate_token_value(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() > 4096 {
        return None;
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace() || !ch.is_ascii())
    {
        return None;
    }
    Some(trimmed.to_string())
}

fn read_valid_token(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    validate_token_value(&raw)
}

fn write_private_file(path: &Path, bytes: &[u8]) -> CoreResult<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(CoreError::from)?;
    }
    let tmp = path.with_extension(format!("tmp-{}", uuid::Uuid::new_v4().simple()));
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        use std::io::Write;
        let mut handle = options.open(&tmp).map_err(CoreError::from)?;
        handle.write_all(bytes).map_err(CoreError::from)?;
        handle.flush().map_err(CoreError::from)?;
    }
    fs::rename(&tmp, path).map_err(CoreError::from)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn write_json_atomic(path: &Path, value: &Value, private: bool) -> CoreResult<()> {
    let data = serde_json::to_vec_pretty(value)
        .map_err(|e| CoreError::runtime(format!("failed to encode JSON: {e}")))?;
    if private {
        write_private_file(path, &data)
    } else {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(CoreError::from)?;
        }
        let tmp = path.with_extension(format!("tmp-{}", uuid::Uuid::new_v4().simple()));
        fs::write(&tmp, &data).map_err(CoreError::from)?;
        fs::rename(&tmp, path).map_err(CoreError::from)?;
        Ok(())
    }
}

fn generate_token() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

fn constant_time_eq(left: &str, right: &str) -> bool {
    let a = left.as_bytes();
    let b = right.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ---------------------------------------------------------------------------
// Persistent event store
// ---------------------------------------------------------------------------

struct EventStore {
    conn: Connection,
}

struct StoredEvent {
    id: u64,
    event_type: String,
    payload: Value,
    created_at: u64,
}

impl EventStore {
    fn open(path: &Path) -> CoreResult<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(CoreError::from)?;
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS core_contract_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                payload TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_core_contract_events_type
                ON core_contract_events(event_type, id);",
        )?;
        Ok(Self { conn })
    }

    fn last_id(&self) -> CoreResult<u64> {
        let value: i64 = self
            .conn
            .query_row(
                "SELECT COALESCE(MAX(id), 0) FROM core_contract_events",
                [],
                |row| row.get(0),
            )
            .map_err(CoreError::from)?;
        Ok(value.max(0) as u64)
    }

    fn insert(&mut self, event_type: &str, payload: &Value, created_at: u64) -> CoreResult<u64> {
        let encoded = serde_json::to_string(payload)
            .map_err(|e| CoreError::runtime(format!("failed to encode event: {e}")))?;
        self.conn.execute(
            "INSERT INTO core_contract_events(event_type, payload, created_at) VALUES (?1, ?2, ?3)",
            params![event_type, encoded, created_at as i64],
        )?;
        Ok(self.conn.last_insert_rowid().max(0) as u64)
    }

    fn after(&self, since: Option<u64>) -> CoreResult<Vec<StoredEvent>> {
        let mut statement = self.conn.prepare(
            "SELECT id, event_type, payload, created_at FROM core_contract_events
             WHERE id > ?1 ORDER BY id ASC",
        )?;
        let rows = statement
            .query_map(params![since.unwrap_or(0) as i64], |row| {
                let id: i64 = row.get(0)?;
                let event_type: String = row.get(1)?;
                let payload: String = row.get(2)?;
                let created_at: i64 = row.get(3)?;
                Ok((id, event_type, payload, created_at))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut result = Vec::with_capacity(rows.len());
        for (id, event_type, payload, created_at) in rows {
            let parsed: Value = serde_json::from_str(&payload)
                .map_err(|e| CoreError::runtime(format!("stored event payload is invalid: {e}")))?;
            result.push(StoredEvent {
                id: id.max(0) as u64,
                event_type,
                payload: parsed,
                created_at: created_at.max(0) as u64,
            });
        }
        Ok(result)
    }

    fn recent_errors(&self, limit: usize) -> CoreResult<Vec<RecentError>> {
        let mut statement = self.conn.prepare(
            "SELECT payload, created_at FROM core_contract_events
             WHERE event_type = 'error.raised' ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = statement
            .query_map(params![limit as i64], |row| {
                let payload: String = row.get(0)?;
                let created_at: i64 = row.get(1)?;
                Ok((payload, created_at))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut result = Vec::new();
        for (payload, created_at) in rows {
            if let Ok(value) = serde_json::from_str::<Value>(&payload) {
                let code = value
                    .get("code")
                    .and_then(Value::as_str)
                    .unwrap_or("validation_failed")
                    .to_string();
                let message = value
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let timestamp = value
                    .get("timestamp")
                    .and_then(Value::as_u64)
                    .unwrap_or(created_at.max(0) as u64);
                result.push(RecentError {
                    code,
                    message,
                    timestamp,
                });
            }
        }
        Ok(result)
    }
}

// ---------------------------------------------------------------------------
// Daemon state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct SessionState {
    authenticated: bool,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    server_url: Option<String>,
    #[serde(default)]
    userid: Option<String>,
    #[serde(default)]
    tokenid: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct Resolutions {
    #[serde(default)]
    selected: BTreeMap<String, String>,
}

/// Cooperative shutdown flag shared by the HTTP accept loop, the background
/// sync loop, and signal handlers. `request` is idempotent; the condvar wakes
/// the sync loop's interval wait so a shutdown never waits out a full poll
/// interval, and the `watch` channel broadcasts shutdown to async tasks (the
/// accept loop and open SSE streams).
struct ShutdownState {
    requested: AtomicBool,
    wait_lock: Mutex<()>,
    wake: Condvar,
}

impl ShutdownState {
    fn new() -> Self {
        Self {
            requested: AtomicBool::new(false),
            wait_lock: Mutex::new(()),
            wake: Condvar::new(),
        }
    }

    fn is_requested(&self) -> bool {
        self.requested.load(Ordering::SeqCst)
    }

    fn request(&self) {
        self.requested.store(true, Ordering::SeqCst);
        let _guard = self.wait_lock.lock().unwrap();
        self.wake.notify_all();
    }

    /// Sleeps up to `timeout`, returning true when shutdown was requested.
    fn wait_timeout(&self, timeout: Duration) -> bool {
        if self.is_requested() {
            return true;
        }
        let guard = self.wait_lock.lock().unwrap();
        if self.is_requested() {
            return true;
        }
        let (guard, _) = self.wake.wait_timeout(guard, timeout).unwrap();
        drop(guard);
        self.is_requested()
    }
}

struct DaemonApp {
    config_path: Option<PathBuf>,
    data_dir: PathBuf,
    token_file: PathBuf,
    version_root: PathBuf,
    local_version_root_explicit: bool,
    events: Mutex<EventStore>,
    bus: broadcast::Sender<EventEnvelope>,
    settings: Mutex<Settings>,
    session: Mutex<SessionState>,
    /// Ephemeral password from the latest daemon `/login`, kept in memory only
    /// so a token rejected mid-session can be refreshed. Restart reauth uses
    /// an explicitly stored credential (CredentialStore) when present.
    session_password: Mutex<Option<(String, String, String)>>,
    resolutions: Mutex<Resolutions>,
    token: Mutex<String>,
    paused: AtomicBool,
    transfers: Mutex<Vec<Transfer>>,
    connection: Mutex<ConnectionState>,
    version_lock: Mutex<()>,
    ready: AtomicBool,
    shutdown: ShutdownState,
    shutdown_tx: watch::Sender<bool>,
}

fn load_json_file<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn settings_path(data_dir: &Path) -> PathBuf {
    data_dir.join("settings.json")
}

fn session_path(data_dir: &Path) -> PathBuf {
    data_dir.join("session.json")
}

fn resolutions_path(data_dir: &Path) -> PathBuf {
    data_dir.join("resolutions.json")
}

fn pause_path(data_dir: &Path) -> PathBuf {
    data_dir.join("pause.json")
}

impl DaemonApp {
    /// Signals cooperative shutdown: stops the accept loop, closes SSE
    /// streams, prevents a new sync cycle from starting, and wakes the sync
    /// loop's interval wait so an in-flight cycle can finish and drain.
    fn begin_shutdown(&self) {
        self.shutdown.request();
        let _ = self.shutdown_tx.send(true);
    }

    fn current_token(&self) -> CoreResult<String> {
        let mut guard = self.token.lock().unwrap();
        if let Some(existing) = read_valid_token(&self.token_file) {
            *guard = existing.clone();
            return Ok(existing);
        }
        let fresh = generate_token();
        write_private_file(&self.token_file, fresh.as_bytes())?;
        *guard = fresh.clone();
        Ok(fresh)
    }

    fn config(&self) -> Option<UserConfig> {
        config::load_onboarding_config(self.config_path.as_deref()).ok()
    }

    fn remote_config(&self) -> Option<UserConfig> {
        if self.local_version_root_explicit {
            return None;
        }
        let mut cfg = self.config()?;
        cfg.remote_root_docid.as_ref()?;
        let session = self.session.lock().unwrap().clone();
        if !session.authenticated
            || session.server_url.as_deref() != Some(cfg.server_url.as_str())
            || session
                .tokenid
                .as_deref()
                .map(|value| value.trim().is_empty())
                .unwrap_or(true)
        {
            return None;
        }
        if let Some(username) = session.username.filter(|value| !value.trim().is_empty()) {
            cfg.username = username;
        }
        Some(cfg)
    }

    /// True when the configuration designates remote AnyShare version storage
    /// (and no explicit local version root overrides it). In that mode an
    /// unauthenticated daemon must fail closed with 401 instead of silently
    /// serving or mutating an empty local version store.
    fn remote_required(&self) -> bool {
        if self.local_version_root_explicit {
            return false;
        }
        self.config()
            .map(|cfg| cfg.remote_root_docid.is_some())
            .unwrap_or(false)
    }

    fn remote_config_or_unauthorized(&self) -> CoreResult<Option<UserConfig>> {
        if let Some(cfg) = self.remote_config() {
            return Ok(Some(cfg));
        }
        if self.remote_required() {
            return Err(CoreError::named(
                "UnauthorizedError",
                "remote AnyShare session is not authenticated; run login first",
            ));
        }
        Ok(None)
    }

    fn password_for(&self, cfg: &UserConfig) -> Option<String> {
        if let Some((server, username, password)) = self.session_password.lock().unwrap().as_ref() {
            if server == &cfg.server_url && username == &cfg.username {
                return Some(password.clone());
            }
        }
        crate::credentials::CredentialStore::new(&cfg.server_url, &cfg.username)
            .read_password()
            .ok()
            .flatten()
            .filter(|value| !value.is_empty())
    }

    fn spawn_remote<T, F>(action: F) -> CoreResult<T>
    where
        T: Send + 'static,
        F: FnOnce() -> CoreResult<T> + Send + 'static,
    {
        std::thread::spawn(action)
            .join()
            .map_err(|_| CoreError::runtime("remote operation failed unexpectedly"))?
    }

    fn remote_endpoint(
        cfg: UserConfig,
        data_dir: PathBuf,
        password: Option<String>,
    ) -> CoreResult<AnyShareEndpoint> {
        let root = cfg.remote_root_docid.clone().ok_or_else(|| {
            CoreError::value("remote root is not configured; use configure --remote-root-docid")
        })?;
        AnyShareEndpoint::new(cfg, &root, password, Some(data_dir))
    }

    /// Onboarding browses/probes/creates a dedicated root *before* one is
    /// configured, so it cannot require `remote_root_docid`. Use a stable
    /// placeholder root solely as the endpoint's session/cache identity.
    fn onboarding_endpoint(
        cfg: UserConfig,
        data_dir: PathBuf,
        password: Option<String>,
    ) -> CoreResult<AnyShareEndpoint> {
        const ONBOARDING_ROOT: &str =
            "gns://00000000000000000000000000000000/00000000000000000000000000000000";
        let root = cfg
            .remote_root_docid
            .clone()
            .unwrap_or_else(|| ONBOARDING_ROOT.to_string());
        AnyShareEndpoint::new(cfg, &root, password, Some(data_dir))
    }

    fn sync_root_setting(&self, cfg: Option<&UserConfig>) -> String {
        let saved = self.settings.lock().unwrap().sync_root.clone();
        if !saved.is_empty() {
            saved
        } else {
            cfg.map(|value| value.local_root.clone())
                .unwrap_or_default()
        }
    }

    fn effective_sync_root(&self, cfg: Option<&UserConfig>) -> PathBuf {
        let configured = self.sync_root_setting(cfg);
        if !configured.is_empty() {
            PathBuf::from(configured)
        } else {
            self.data_dir.join("sync-root")
        }
    }

    fn account_response(&self, cfg: Option<&UserConfig>) -> AccountResponse {
        let Some(cfg) = cfg else {
            return AccountResponse::unconfigured();
        };
        let session = self.session.lock().unwrap().clone();
        // A successful POST /login may specify a username that differs from the
        // default stored in config.json.  The authenticated session identity is
        // authoritative while it targets the configured server, otherwise a
        // fresh login would immediately report `authenticated: false`.
        let authenticated =
            session.authenticated && session.server_url.as_deref() == Some(cfg.server_url.as_str());
        let username = if authenticated {
            session
                .username
                .clone()
                .filter(|value| !value.trim().is_empty())
                .unwrap_or_else(|| cfg.username.clone())
        } else {
            cfg.username.clone()
        };
        AccountResponse {
            authenticated,
            configured: true,
            username: Some(username.clone()),
            account: Some(username),
            server_url: Some(cfg.server_url.clone()),
            auth_mode: Some(cfg.auth_mode.clone()),
        }
    }

    fn connection_for(&self, account: &AccountResponse) -> ConnectionState {
        if !account.authenticated {
            ConnectionState::Offline
        } else {
            *self.connection.lock().unwrap()
        }
    }

    fn save_session(&self, session: &SessionState) -> CoreResult<()> {
        *self.session.lock().unwrap() = session.clone();
        let path = session_path(&self.data_dir);
        let value = serde_json::to_value(session)
            .map_err(|e| CoreError::runtime(format!("failed to encode session: {e}")))?;
        write_json_atomic(&path, &value, true)
    }

    fn clear_session(&self) -> CoreResult<()> {
        *self.session.lock().unwrap() = SessionState::default();
        self.session_password.lock().unwrap().take();
        let path = session_path(&self.data_dir);
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(CoreError::from(error)),
        }
    }

    fn save_resolutions(&self, resolutions: &Resolutions) -> CoreResult<()> {
        let value = serde_json::to_value(resolutions)
            .map_err(|e| CoreError::runtime(format!("failed to encode resolutions: {e}")))?;
        write_json_atomic(&resolutions_path(&self.data_dir), &value, true)
    }

    fn emit(
        &self,
        event_type: EventType,
        mut fields: Map<String, Value>,
    ) -> CoreResult<EventEnvelope> {
        let timestamp = now_epoch_secs();
        fields.remove("id");
        fields.remove("type");
        fields.remove("timestamp");
        fields.remove("data");
        let payload = Value::Object(fields.clone());
        // Persist and broadcast while holding the event-store lock so
        // broadcast ordering always matches ascending persistent ids. Without
        // this, two concurrent emitters could deliver id 6 before id 5 and an
        // SSE stream that drops ids <= its watermark would silently lose id 5.
        let mut events = self.events.lock().unwrap();
        let id = events.insert(event_type.as_str(), &payload, timestamp)?;
        let mut data = fields;
        data.insert("id".into(), json!(id));
        data.insert("type".into(), json!(event_type.as_str()));
        data.insert("timestamp".into(), json!(timestamp));
        let envelope = EventEnvelope {
            id,
            event_type,
            timestamp,
            data: Value::Object(data),
        };
        let _ = self.bus.send(envelope.clone());
        drop(events);
        Ok(envelope)
    }

    fn record_error_event(
        &self,
        code: &str,
        message: &str,
        retryable: bool,
    ) -> CoreResult<EventEnvelope> {
        let mut fields = Map::new();
        fields.insert("code".into(), json!(code));
        fields.insert("message".into(), json!(message));
        fields.insert("retryable".into(), json!(retryable));
        self.emit(EventType::ErrorRaised, fields)
    }

    fn raw_records(&self) -> CoreResult<Vec<VersionRecord>> {
        if let Some(remote_cfg) = self.remote_config_or_unauthorized()? {
            let password = self.password_for(&remote_cfg);
            return Self::remote_catalog_parts(remote_cfg, self.data_dir.clone(), password)
                .map(|(_, records)| records);
        }
        let store = VersionStore::new(FilesystemEndpoint::new(&self.version_root));
        store.list_records()
    }

    fn read_version_bytes(&self, record_id: &str) -> CoreResult<(VersionRecord, Vec<u8>)> {
        if let Some(remote_cfg) = self.remote_config_or_unauthorized()? {
            let password = self.password_for(&remote_cfg);
            let record_id = record_id.to_string();
            let data_dir = self.data_dir.clone();
            return Self::spawn_remote(move || {
                let endpoint = Self::remote_endpoint(remote_cfg, data_dir, password)?;
                let store = VersionStore::new(endpoint);
                store.read_version(&record_id)
            });
        }
        let store = VersionStore::new(FilesystemEndpoint::new(&self.version_root));
        store.read_version(record_id)
    }

    fn publish_version_bytes(
        &self,
        path: &str,
        bytes: &[u8],
        parent_record_id: Option<&str>,
        selected_head: Option<&str>,
    ) -> CoreResult<VersionRecord> {
        if let Some(remote_cfg) = self.remote_config_or_unauthorized()? {
            let password = self.password_for(&remote_cfg);
            let path = path.to_string();
            let bytes = bytes.to_vec();
            let parent = parent_record_id.map(str::to_string);
            let selected = selected_head.map(str::to_string);
            let data_dir = self.data_dir.clone();
            return Self::spawn_remote(move || {
                let endpoint = Self::remote_endpoint(remote_cfg, data_dir, password)?;
                let mut store = VersionStore::new(endpoint);
                match selected.as_deref() {
                    Some(head) => store.publish(&path, &bytes, Some(head), None),
                    None => crate::versioned::publish_version_file(
                        &mut store,
                        &path,
                        &bytes,
                        parent.as_deref(),
                    ),
                }
            });
        }
        let mut store = VersionStore::new(FilesystemEndpoint::new(&self.version_root));
        match selected_head {
            Some(head) => store.publish(path, bytes, Some(head), None),
            None => {
                crate::versioned::publish_version_file(&mut store, path, bytes, parent_record_id)
            }
        }
    }

    fn transfer_fields(transfer: &Transfer) -> CoreResult<Map<String, Value>> {
        let value = serde_json::to_value(transfer)
            .map_err(|e| CoreError::runtime(format!("failed to encode transfer: {e}")))?;
        value
            .as_object()
            .cloned()
            .ok_or_else(|| CoreError::runtime("transfer did not encode as an object"))
    }

    fn start_transfer(
        &self,
        path: &str,
        direction: TransferDirection,
        bytes_total: u64,
    ) -> CoreResult<Transfer> {
        let transfer = Transfer {
            id: format!("tr-{}", uuid::Uuid::new_v4().simple()),
            path: path.to_string(),
            direction,
            bytes_done: 0,
            bytes_total,
            state: "active".to_string(),
        };
        self.transfers.lock().unwrap().push(transfer.clone());
        if let Err(error) = self.emit(
            EventType::TransferStarted,
            Self::transfer_fields(&transfer)?,
        ) {
            let mut transfers = self.transfers.lock().unwrap();
            transfers.retain(|item| item.id != transfer.id);
            return Err(error);
        }
        Ok(transfer)
    }

    fn progress_transfer(&self, id: &str, bytes_done: u64, bytes_total: u64) -> CoreResult<()> {
        let updated = {
            let mut transfers = self.transfers.lock().unwrap();
            if let Some(item) = transfers.iter_mut().find(|item| item.id == id) {
                item.bytes_done = bytes_done;
                item.bytes_total = bytes_total;
                Some(item.clone())
            } else {
                None
            }
        };
        let Some(transfer) = updated else {
            return Ok(());
        };
        self.emit(
            EventType::TransferProgress,
            Self::transfer_fields(&transfer)?,
        )?;
        Ok(())
    }

    fn complete_transfer(&self, id: &str, bytes_done: u64, bytes_total: u64) -> CoreResult<()> {
        let removed = {
            let mut transfers = self.transfers.lock().unwrap();
            if let Some(position) = transfers.iter().position(|item| item.id == id) {
                let mut item = transfers.remove(position);
                item.bytes_done = bytes_done;
                item.bytes_total = bytes_total;
                item.state = "completed".to_string();
                Some(item)
            } else {
                None
            }
        };
        let Some(transfer) = removed else {
            return Ok(());
        };
        self.emit(
            EventType::TransferCompleted,
            Self::transfer_fields(&transfer)?,
        )?;
        Ok(())
    }

    fn fail_transfer(&self, id: &str, message: &str) -> CoreResult<()> {
        let removed = {
            let mut transfers = self.transfers.lock().unwrap();
            if let Some(position) = transfers.iter().position(|item| item.id == id) {
                let mut item = transfers.remove(position);
                item.state = "failed".to_string();
                Some(item)
            } else {
                None
            }
        };
        let Some(transfer) = removed else {
            return Ok(());
        };
        let mut fields = Self::transfer_fields(&transfer)?;
        fields.insert("error".into(), json!(message));
        self.emit(EventType::TransferFailed, fields)?;
        Ok(())
    }

    fn entry_for_record(
        &self,
        record: &VersionRecord,
        cfg: Option<&UserConfig>,
        state_override: Option<EntryState>,
    ) -> CatalogEntry {
        let root = self.effective_sync_root(cfg);
        let mut local_path = root.clone();
        for segment in record.relative_path.split('/') {
            local_path.push(segment);
        }
        let mut state = EntryState::OnlineOnly;
        let mut mtime = 0u64;
        if let Ok(metadata) = fs::metadata(&local_path) {
            if metadata.is_file() {
                if let Ok(modified) = metadata.modified() {
                    if let Ok(duration) = modified.duration_since(UNIX_EPOCH) {
                        mtime = duration.as_secs();
                    }
                }
                let local_hash = fs::read(&local_path).ok().map(|bytes| sha256_bytes(&bytes));
                if local_hash.as_deref() == Some(record.sha256.as_str()) {
                    state = EntryState::Downloaded;
                } else {
                    state = EntryState::PendingUpload;
                }
            }
        }
        if mtime == 0 {
            let content_path = self.version_root.join(record.content_name());
            if let Ok(metadata) = fs::metadata(content_path) {
                if let Ok(modified) = metadata.modified() {
                    if let Ok(duration) = modified.duration_since(UNIX_EPOCH) {
                        mtime = duration.as_secs();
                    }
                }
            }
        }
        if let Some(override_state) = state_override {
            state = override_state;
        }
        CatalogEntry {
            path: record.relative_path.clone(),
            relative_path: record.relative_path.clone(),
            state,
            size: record.size,
            record_id: record.record_id.clone(),
            pinned: false,
            mtime,
            parent_record_id: record.parent_record_id.clone(),
            sha256: record.sha256.clone(),
            record_name: record.record_name(),
            content_name: record.content_name(),
        }
    }

    fn local_catalog_parts(&self) -> CoreResult<(Value, Vec<VersionRecord>)> {
        let store = VersionStore::new(FilesystemEndpoint::new(&self.version_root));
        let legacy = store.build_version_catalog()?;
        let records = store.list_records()?;
        Ok((legacy, records))
    }

    fn remote_catalog_parts(
        cfg: UserConfig,
        data_dir: PathBuf,
        password: Option<String>,
    ) -> CoreResult<(Value, Vec<VersionRecord>)> {
        Self::spawn_remote(move || {
            let endpoint = Self::remote_endpoint(cfg, data_dir, password)?;
            let store = VersionStore::new(endpoint);
            let legacy = store.build_version_catalog()?;
            let records = store.list_records()?;
            Ok((legacy, records))
        })
    }

    fn build_catalog(&self, cfg: Option<&UserConfig>) -> CoreResult<CatalogResponse> {
        if let Some(remote_cfg) = self.remote_config_or_unauthorized()? {
            let password = self.password_for(&remote_cfg);
            let (legacy, records) =
                Self::remote_catalog_parts(remote_cfg, self.data_dir.clone(), password)?;
            return self.catalog_from_parts(cfg, legacy, records);
        }
        let (legacy, records) = self.local_catalog_parts()?;
        self.catalog_from_parts(cfg, legacy, records)
    }

    fn catalog_from_parts(
        &self,
        cfg: Option<&UserConfig>,
        legacy: Value,
        records: Vec<VersionRecord>,
    ) -> CoreResult<CatalogResponse> {
        let record_by_id: HashMap<String, VersionRecord> = records
            .into_iter()
            .map(|record| (record.record_id.clone(), record.clone()))
            .collect();
        let resolutions = self.resolutions.lock().unwrap().clone();
        let mut entries: Vec<CatalogEntry> = Vec::new();
        if let Some(items) = legacy.get("entries").and_then(Value::as_array) {
            for item in items {
                let record_id = item
                    .get("record_id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                if let Some(record) = record_by_id.get(&record_id) {
                    entries.push(self.entry_for_record(record, cfg, None));
                }
            }
        }
        let mut conflicts: Vec<CatalogConflict> = Vec::new();
        if let Some(items) = legacy.get("conflicts").and_then(Value::as_array) {
            for item in items {
                let path = item
                    .get("relative_path")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let mut ids: Vec<String> = item
                    .get("head_record_ids")
                    .and_then(Value::as_array)
                    .map(|values| {
                        values
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                ids.sort();
                if let Some(selected) = resolutions.selected.get(&path) {
                    if ids.contains(selected) {
                        if let Some(record) = record_by_id.get(selected) {
                            entries.push(self.entry_for_record(record, cfg, None));
                            continue;
                        }
                    }
                }
                conflicts.push(CatalogConflict {
                    relative_path: path,
                    head_record_ids: ids,
                });
            }
        }
        entries.sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
        Ok(CatalogResponse {
            schema: VERSION_CATALOG_SCHEMA.to_string(),
            entries,
            conflicts,
        })
    }

    fn snapshot(&self) -> CoreResult<SnapshotResponse> {
        // Serialize snapshot construction with catalog-mutating operations
        // (publish, conflict resolution) so `last_event_id` always describes
        // the same catalog state as `entries`/`conflicts`.
        let _guard = self.version_lock.lock().unwrap();
        let cfg = self.config();
        let account = self.account_response(cfg.as_ref());
        // The snapshot is what the desktop shell reads before sign-in (to
        // decide whether to show the login dialog). Remote catalog endpoints
        // stay fail-closed with 401 until a session exists, but the snapshot
        // must not report the whole core as unavailable just because the
        // remote account is signed out.
        let catalog = if self.remote_required() && !account.authenticated {
            crate::contract::CatalogResponse::empty()
        } else {
            self.build_catalog(cfg.as_ref())?
        };
        let connection = self.connection_for(&account);
        let events = self.events.lock().unwrap();
        let last_event_id = events.last_id()?;
        let recent_errors = events.recent_errors(20)?;
        drop(events);
        let transfers = self.transfers.lock().unwrap().clone();
        Ok(SnapshotResponse {
            last_event_id,
            connection,
            account,
            sync_root: self.sync_root_setting(cfg.as_ref()),
            paused: self.paused.load(Ordering::SeqCst),
            entries: catalog.entries,
            conflicts: catalog.conflicts,
            transfers,
            recent_errors,
        })
    }

    fn diagnostics(&self) -> Value {
        let config_result = config::load_onboarding_config(self.config_path.as_deref());
        match config_result {
            Ok(cfg) => {
                let mut report = cfg.safe_summary();
                let obj = report.as_object_mut().expect("summary is an object");
                let cp = self
                    .config_path
                    .clone()
                    .unwrap_or_else(config::default_config_path);
                let state_path = config::default_state_path(&cfg.sync_mode);
                let log_path = config::default_log_path();
                let local_root = self.effective_sync_root(Some(&cfg));
                let state_inside_root =
                    local_root == state_path || state_path.starts_with(&local_root);
                obj.insert("config_path".into(), json!(cp.display().to_string()));
                obj.insert("sync_root".into(), json!(local_root.display().to_string()));
                obj.insert("state_path".into(), json!(state_path.display().to_string()));
                obj.insert("log_path".into(), json!(log_path.display().to_string()));
                obj.insert("local_root_exists".into(), json!(local_root.exists()));
                obj.insert("local_root_is_directory".into(), json!(local_root.is_dir()));
                // Probe real write permission with an ignored temp name instead of
                // trusting permission bits alone (ACLs/read-only mounts differ).
                let local_root_writable = if local_root.is_dir() {
                    let probe = local_root.join(format!(
                        ".anyshare-core-write-probe-{}-{}.tmp",
                        std::process::id(),
                        now_epoch_secs()
                    ));
                    match fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&probe)
                    {
                        Ok(mut file) => {
                            let wrote = std::io::Write::write_all(&mut file, b"probe").is_ok();
                            let _ = fs::remove_file(&probe);
                            wrote
                        }
                        Err(_) => false,
                    }
                } else {
                    false
                };
                obj.insert("local_root_writable".into(), json!(local_root_writable));
                let pinned_ok = cfg
                    .tls_pinned_leaf_certificate
                    .as_ref()
                    .map(|path| Path::new(path).is_file())
                    .unwrap_or(true);
                let ca_ok = cfg
                    .ca_bundle
                    .as_ref()
                    .map(|path| Path::new(path).is_file())
                    .unwrap_or(true);
                // Validate the actual pin digest/certificate and CA bundle with
                // the same rustls verifier constructors used for transport.
                let tls_validation = crate::tls::PinnedVerifier::from_config(&cfg).and_then(|_| {
                    match cfg.ca_bundle.as_deref() {
                        Some(path) => crate::tls::ca_bundle_verifier(Some(path)).map(|_| ()),
                        None => Ok(()),
                    }
                });
                let tls_ok = tls_validation.is_ok();
                let tls_error = tls_validation.err().map(|error| error.to_string());
                let pin_status = if !pinned_ok || !ca_ok {
                    "missing_file"
                } else if let Some(_error) = &tls_error {
                    "invalid"
                } else if cfg.tls_pinned_leaf_certificate.is_some() {
                    "pinned"
                } else if cfg.ca_bundle.is_some() {
                    "custom_ca"
                } else {
                    "system"
                };
                let (endpoint_reachable, endpoint_status, network_checked) =
                    if let Some(remote_cfg) = self.remote_config() {
                        let password = self.password_for(&remote_cfg);
                        let data_dir = self.data_dir.clone();
                        match Self::spawn_remote(move || {
                            let endpoint = Self::remote_endpoint(remote_cfg, data_dir, password)?;
                            endpoint.list_files()?;
                            Ok(())
                        }) {
                            Ok(()) => (Value::Bool(true), "ok".to_string(), true),
                            Err(error) => (Value::Bool(false), format!("failed: {}", error), true),
                        }
                    } else if cfg.remote_root_docid.is_some() && !self.local_version_root_explicit {
                        (Value::Null, "not_authenticated".to_string(), false)
                    } else {
                        (Value::Null, "not_checked".to_string(), false)
                    };
                obj.insert("network_checked".into(), json!(network_checked));
                obj.insert(
                    "tls".into(),
                    json!({
                        "pinned": cfg.tls_pinned_leaf_certificate.is_some(),
                        "pinned_leaf_configured": cfg.tls_pinned_leaf_certificate.is_some(),
                        "custom_ca_configured": cfg.ca_bundle.is_some(),
                        "verification": tls_ok,
                        "status": pin_status,
                        "pinned_sha256_configured": cfg.tls_pinned_leaf_sha256.is_some(),
                        "pinned_leaf_file_exists": pinned_ok,
                        "ca_bundle_file_exists": ca_ok,
                        "validation_error": tls_error
                    }),
                );
                obj.insert(
                    "endpoint".into(),
                    json!({
                        "server_url": cfg.server_url,
                        "reachable": endpoint_reachable,
                        "status": endpoint_status,
                        "network_checked": network_checked,
                        "session_present": self.session.lock().unwrap().authenticated,
                        "connect_to_host_configured": cfg.connect_to_host.is_some()
                    }),
                );
                // Verify the local catalog schema/contract actually matches the
                // constants the daemon serves. Python bridge execution is not
                // claimed here; it is explicitly reported as not checked.
                let catalog_schema_valid = contract_schema_self_check();
                obj.insert(
                    "bridge".into(),
                    json!({
                        "catalog_schema": VERSION_CATALOG_SCHEMA,
                        "compatible": catalog_schema_valid,
                        "catalog_schema_valid": catalog_schema_valid,
                        "python_bridge_checked": false,
                        "python_bridge_parity": Value::Null,
                        "entry_state_count": ALL_ENTRY_STATES.len(),
                        "event_type_count": ALL_EVENT_TYPES.len()
                    }),
                );
                obj.insert(
                    "checks".into(),
                    json!([
                        {"name": "configuration", "ok": true},
                        {"name": "state_database_location", "ok": !state_inside_root},
                        {"name": "local_root_writable", "ok": local_root_writable},
                        {"name": "tls_configuration", "ok": tls_ok, "status": pin_status, "error": tls_error},
                        {"name": "endpoint_connectivity", "ok": endpoint_reachable, "status": endpoint_status},
                        {"name": "catalog_schema_valid", "ok": catalog_schema_valid, "schema": VERSION_CATALOG_SCHEMA}
                    ]),
                );
                obj.insert("configured".into(), json!(true));
                obj.insert("contract_version".into(), json!(CONTRACT_VERSION));
                obj.insert("core_version".into(), json!(env!("CARGO_PKG_VERSION")));
                report
            }
            Err(error) => {
                let cp = self
                    .config_path
                    .clone()
                    .unwrap_or_else(config::default_config_path);
                json!({
                    "configured": false,
                    "config_path": cp.display().to_string(),
                    "state_path": config::default_state_path("direct").display().to_string(),
                    "log_path": config::default_log_path().display().to_string(),
                    "server_url": Value::Null,
                    "username_configured": false,
                    "local_root": Value::Null,
                    "auth_mode": Value::Null,
                    "sync_mode": Value::Null,
                    "versioned_sync": false,
                    "remote_root_configured": false,
                    "poll_interval_seconds": Value::Null,
                    "max_file_mib": Value::Null,
                    "tls_verification": true,
                    "custom_ca_configured": false,
                    "pinned_tls_configured": false,
                    "mapped_connect_target_configured": false,
                    "version": Value::Null,
                    "local_root_exists": false,
                    "local_root_is_directory": false,
                    "network_checked": false,
                    "tls": {"pinned": false, "verification": false, "status": "unavailable"},
                    "endpoint": {"server_url": Value::Null, "reachable": Value::Null, "status": "unavailable", "network_checked": false},
                    "bridge": {
                        "catalog_schema": VERSION_CATALOG_SCHEMA,
                        "compatible": VERSION_CATALOG_SCHEMA == "anyshare-version-catalog-v1",
                        "catalog_schema_valid": VERSION_CATALOG_SCHEMA == "anyshare-version-catalog-v1",
                        "python_bridge_checked": false,
                        "python_bridge_parity": Value::Null
                    },
                    "checks": [{"name": "configuration", "ok": false, "error_type": error.python_name()}],
                    "config_error": {
                        "type": error.python_name(),
                        "message": error.to_string()
                    },
                    "contract_version": CONTRACT_VERSION,
                    "core_version": env!("CARGO_PKG_VERSION")
                })
            }
        }
    }
}

// ---------------------------------------------------------------------------
// HTTP server helpers
// ---------------------------------------------------------------------------

struct HttpRequest {
    method: String,
    target: String,
    path: String,
    query: Vec<(String, String)>,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

struct HttpResponse {
    status: u16,
    reason: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn json(status: u16, reason: &'static str, value: &Value) -> Self {
        let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
        Self {
            status,
            reason,
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                ("Content-Length".into(), body.len().to_string()),
                ("X-Contract-Version".into(), CONTRACT_VERSION.into()),
                ("Connection".into(), "close".into()),
            ],
            body,
        }
    }

    fn bytes(status: u16, reason: &'static str, content_type: &str, body: Vec<u8>) -> Self {
        Self {
            status,
            reason,
            headers: vec![
                ("Content-Type".into(), content_type.into()),
                ("Content-Length".into(), body.len().to_string()),
                ("X-Contract-Version".into(), CONTRACT_VERSION.into()),
                ("Cache-Control".into(), "no-store".into()),
                ("Connection".into(), "close".into()),
            ],
            body,
        }
    }
}

fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        409 => "Conflict",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "OK",
    }
}

fn json_error(
    status: u16,
    code: &str,
    message: impl Into<String>,
    retryable: bool,
) -> HttpResponse {
    let body = ErrorResponse::new(code, message, retryable);
    let value = serde_json::to_value(&body).unwrap_or_else(|_| json!({"error": {}}));
    HttpResponse::json(status, status_reason(status), &value)
}

fn core_error_http(error: &CoreError) -> HttpResponse {
    let name = error.python_name();
    let message = error.to_string();
    match name {
        "UnauthorizedError" | "PermissionError" => {
            json_error(401, error_codes::UNAUTHORIZED, message, false)
        }
        "ValueError" | "UnsafePathError" => {
            json_error(400, error_codes::VALIDATION_FAILED, message, false)
        }
        "FileNotFoundError" => json_error(404, error_codes::NOT_FOUND, message, false),
        "SyncError" | "ConcurrentModificationError" => {
            json_error(409, error_codes::CONFLICT_SAME_PARENT, message, false)
        }
        "EndpointVerificationError" => {
            json_error(500, error_codes::BLOB_HASH_MISMATCH, message, false)
        }
        "ConnectionError" | "ConnectTimeout" | "Timeout" | "TimeoutError" | "RequestException" => {
            json_error(502, error_codes::ENDPOINT_UNREACHABLE, message, true)
        }
        other if other == "TlsPinChangedError" || other.contains("PinChanged") => {
            json_error(502, error_codes::TLS_PIN_CHANGED, message, false)
        }
        other if other.contains("Pin") || other.contains("TLS") || other == "SSLError" => {
            json_error(502, error_codes::TLS_PIN_FAILED, message, false)
        }
        _ => json_error(500, error_codes::VALIDATION_FAILED, message, false),
    }
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let hi = (bytes[index + 1] as char).to_digit(16);
            let lo = (bytes[index + 2] as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push(((hi << 4) | lo) as u8);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_query(raw: &str) -> Vec<(String, String)> {
    raw.split('&')
        .filter(|part| !part.is_empty())
        .map(|part| match part.split_once('=') {
            Some((key, value)) => (
                percent_decode(&key.replace('+', " ")),
                percent_decode(&value.replace('+', " ")),
            ),
            None => (percent_decode(&part.replace('+', " ")), String::new()),
        })
        .collect()
}

fn query_value(query: &[(String, String)], name: &str) -> Option<String> {
    query
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.clone())
}

fn parse_request_head(
    head: &[u8],
) -> Result<(String, String, String, HashMap<String, String>), String> {
    let text =
        std::str::from_utf8(head).map_err(|_| "request headers are not valid UTF-8".to_string())?;
    let mut lines = text.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| "missing request line".to_string())?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| "missing method".to_string())?
        .to_string();
    let target = parts
        .next()
        .ok_or_else(|| "missing target".to_string())?
        .to_string();
    if parts.next().is_none() {
        return Err("missing HTTP version".to_string());
    }
    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    Ok((method, target, request_line.to_string(), headers))
}

async fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest, String> {
    let mut buffer: Vec<u8> = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break pos;
        }
        if buffer.len() > 64 * 1024 {
            return Err("request headers are too large".to_string());
        }
        let read = tokio::time::timeout(Duration::from_secs(30), stream.read(&mut chunk))
            .await
            .map_err(|_| "timed out reading request headers".to_string())?
            .map_err(|e| format!("failed to read request headers: {e}"))?;
        if read == 0 {
            return Err("connection closed before request headers completed".to_string());
        }
        buffer.extend_from_slice(&chunk[..read]);
    };
    let head_bytes = buffer[..header_end].to_vec();
    let (method, target, _line, headers) = parse_request_head(&head_bytes)?;
    let mut body = buffer[header_end + 4..].to_vec();
    let content_length = headers
        .get("content-length")
        .map(|value| {
            value
                .parse::<usize>()
                .map_err(|_| "invalid Content-Length".to_string())
        })
        .transpose()?
        .unwrap_or(0);
    if content_length > MAX_BODY_BYTES {
        return Err("request body is too large".to_string());
    }
    if headers
        .get("transfer-encoding")
        .map(|v| v.to_ascii_lowercase())
        == Some("chunked".to_string())
    {
        return Err("chunked request bodies are not supported".to_string());
    }
    while body.len() < content_length {
        let remaining = content_length - body.len();
        let to_read = remaining.min(chunk.len());
        let read =
            tokio::time::timeout(Duration::from_secs(60), stream.read(&mut chunk[..to_read]))
                .await
                .map_err(|_| "timed out reading request body".to_string())?
                .map_err(|e| format!("failed to read request body: {e}"))?;
        if read == 0 {
            return Err("connection closed before request body completed".to_string());
        }
        body.extend_from_slice(&chunk[..read]);
    }
    body.truncate(content_length);
    let (path_part, query_part) = match target.split_once('?') {
        Some((path, query)) => (path.to_string(), query),
        None => (target.clone(), ""),
    };
    let path = if let Some(scheme_pos) = path_part.find("://") {
        match path_part[scheme_pos + 3..].find('/') {
            Some(slash) => path_part[scheme_pos + 3 + slash..].to_string(),
            None => "/".to_string(),
        }
    } else {
        path_part
    };
    let query = parse_query(query_part);
    Ok(HttpRequest {
        method,
        target,
        path,
        query,
        headers,
        body,
    })
}

async fn write_response(stream: &mut TcpStream, response: HttpResponse) -> bool {
    let mut head = format!("HTTP/1.1 {} {}\r\n", response.status, response.reason);
    for (name, value) in &response.headers {
        head.push_str(&format!("{}: {}\r\n", name, value));
    }
    head.push_str("\r\n");
    if stream.write_all(head.as_bytes()).await.is_err() {
        return false;
    }
    if stream.write_all(&response.body).await.is_err() {
        return false;
    }
    let _ = stream.flush().await;
    true
}

fn negotiate_version(request: &HttpRequest) -> Result<u32, HttpResponse> {
    let Some(raw) = request.headers.get("x-contract-version") else {
        return Ok(1);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(1);
    }
    let mut segments = trimmed.split('.');
    let major_text = segments.next().unwrap_or("");
    let valid_segments = !major_text.is_empty()
        && major_text.bytes().all(|byte| byte.is_ascii_digit())
        && segments.all(|segment| {
            !segment.is_empty() && segment.bytes().all(|byte| byte.is_ascii_digit())
        });
    let major = if valid_segments {
        major_text.parse::<u32>().ok()
    } else {
        None
    };
    match major {
        Some(value) if SUPPORTED_MAJOR_VERSIONS.contains(&value) => Ok(value),
        _ => {
            let value = json!({
                "error": {
                    "code": error_codes::VALIDATION_FAILED,
                    "message": format!(
                        "unsupported contract major version; supported major versions: {}",
                        SUPPORTED_MAJOR_VERSIONS
                            .iter()
                            .map(|v| v.to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                    "retryable": false,
                    "supported_major_versions": SUPPORTED_MAJOR_VERSIONS
                },
                "supported_major_versions": SUPPORTED_MAJOR_VERSIONS,
                "supported_versions": ["1", CONTRACT_VERSION],
                "contract_version": CONTRACT_VERSION
            });
            Err(HttpResponse::json(406, "Not Acceptable", &value))
        }
    }
}

fn authorize(app: &DaemonApp, request: &HttpRequest) -> Result<(), HttpResponse> {
    // Reading the token on every protected request both validates against the
    // current file contents and regenerates a missing/corrupt token file, so a
    // daemon whose token file was lost recovers on the next request.
    let current = match app.current_token() {
        Ok(value) => value,
        Err(error) => return Err(core_error_http(&error)),
    };
    let Some(header) = request.headers.get("authorization") else {
        let mut response = json_error(
            401,
            error_codes::UNAUTHORIZED,
            "missing bearer token",
            false,
        );
        response
            .headers
            .push(("WWW-Authenticate".into(), "Bearer".into()));
        return Err(response);
    };
    let Some((scheme, token)) = header.trim().split_once(' ') else {
        let mut response = json_error(
            401,
            error_codes::UNAUTHORIZED,
            "invalid authorization header",
            false,
        );
        response
            .headers
            .push(("WWW-Authenticate".into(), "Bearer".into()));
        return Err(response);
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        let mut response = json_error(
            401,
            error_codes::UNAUTHORIZED,
            "unsupported authorization scheme",
            false,
        );
        response
            .headers
            .push(("WWW-Authenticate".into(), "Bearer".into()));
        return Err(response);
    }
    if !constant_time_eq(token.trim(), &current) {
        let mut response = json_error(
            401,
            error_codes::UNAUTHORIZED,
            "invalid bearer token",
            false,
        );
        response
            .headers
            .push(("WWW-Authenticate".into(), "Bearer".into()));
        return Err(response);
    }
    Ok(())
}

fn decode_blob(value: &Value) -> Result<Vec<u8>, String> {
    fn decode_base64(text: &str) -> Result<Vec<u8>, String> {
        let engine = base64::engine::general_purpose::STANDARD;
        engine
            .decode(text.trim())
            .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(text.trim()))
            .map_err(|_| "blob is not valid base64".to_string())
    }
    match value {
        Value::String(text) => decode_base64(text),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let number = item
                    .as_u64()
                    .ok_or_else(|| "blob byte array must contain integers".to_string())?;
                if number > 255 {
                    return Err("blob byte array values must be between 0 and 255".to_string());
                }
                out.push(number as u8);
            }
            Ok(out)
        }
        Value::Object(object) => {
            for key in ["data", "content", "base64"] {
                if let Some(Value::String(text)) = object.get(key) {
                    return decode_base64(text);
                }
            }
            Err("blob object must contain a data, content, or base64 string".to_string())
        }
        _ => Err("blob must be a base64 string, object, or byte array".to_string()),
    }
}

// ---------------------------------------------------------------------------
// Endpoint handlers
// ---------------------------------------------------------------------------

fn response_health(app: &DaemonApp) -> HttpResponse {
    let status = if app.ready.load(Ordering::SeqCst) {
        HealthStatus::Ok
    } else {
        HealthStatus::Starting
    };
    let body = HealthResponse {
        status,
        core_version: env!("CARGO_PKG_VERSION").to_string(),
        contract_version: CONTRACT_VERSION.to_string(),
    };
    let value = serde_json::to_value(body).unwrap_or_else(|_| json!({}));
    HttpResponse::json(200, "OK", &value)
}

fn response_account(app: &DaemonApp) -> HttpResponse {
    let cfg = app.config();
    let account = app.account_response(cfg.as_ref());
    let value = serde_json::to_value(account).unwrap_or_else(|_| json!({}));
    HttpResponse::json(200, "OK", &value)
}

async fn response_login(app: &DaemonApp, request: &HttpRequest) -> HttpResponse {
    let body: LoginRequest = match serde_json::from_slice(&request.body) {
        Ok(value) => value,
        Err(_) => {
            return json_error(
                400,
                error_codes::VALIDATION_FAILED,
                "login request must include username and password",
                false,
            )
        }
    };
    if body.username.trim().is_empty() || body.password.is_empty() {
        return json_error(
            400,
            error_codes::VALIDATION_FAILED,
            "username and password are required",
            false,
        );
    }
    let Some(mut cfg) = app.config() else {
        let response = json_error(
            502,
            error_codes::ENDPOINT_UNREACHABLE,
            "core configuration is not available for login",
            false,
        );
        let _ = app.record_error_event(
            error_codes::ENDPOINT_UNREACHABLE,
            "core configuration is not available for login",
            false,
        );
        return response;
    };
    cfg.username = body.username.trim().to_string();
    let remote_root = cfg.remote_root_docid.clone();
    let mut session = match EacSession::new(cfg.clone(), body.password.clone()) {
        Ok(session) => session,
        Err(error) => return core_error_http(&error),
    };
    if let Err(error) = session.authenticate().await {
        let name = error.python_name();
        let (status, code, retryable) = if matches!(
            name,
            "ConnectionError"
                | "ConnectTimeout"
                | "Timeout"
                | "TimeoutError"
                | "RequestException"
                | "ConnectionRefusedError"
                | "ConnectionResetError"
        ) {
            (502, error_codes::ENDPOINT_UNREACHABLE, true)
        } else if name == "TlsPinChangedError" || name.contains("PinChanged") {
            (502, error_codes::TLS_PIN_CHANGED, false)
        } else if name.contains("Pin") || name.contains("TLS") || name == "SSLError" {
            (502, error_codes::TLS_PIN_FAILED, false)
        } else {
            (401, error_codes::UNAUTHORIZED, false)
        };
        let message = if code == error_codes::TLS_PIN_CHANGED || code == error_codes::TLS_PIN_FAILED
        {
            error.to_string()
        } else if status == 401 {
            "ReedAnyshare credentials were rejected".to_string()
        } else {
            error.to_string()
        };
        let _ = app.record_error_event(code, &message, retryable);
        *app.connection.lock().unwrap() = ConnectionState::Offline;
        return json_error(status, code, message, retryable);
    }
    let mut response_body = LoginResponse {
        authenticated: true,
        root_docid: None,
        folder_count: None,
        file_count: None,
        username: Some(cfg.username.clone()),
    };
    if body.probe_root {
        let Some(root_docid) = remote_root else {
            return json_error(
                400,
                error_codes::VALIDATION_FAILED,
                "remote root is not configured",
                false,
            );
        };
        match session.list_dir(&root_docid).await {
            Ok(listing) => {
                let dirs = listing
                    .get("dirs")
                    .and_then(Value::as_array)
                    .map(Vec::len)
                    .unwrap_or(0);
                let files = listing
                    .get("files")
                    .and_then(Value::as_array)
                    .map(Vec::len)
                    .unwrap_or(0);
                response_body.root_docid = Some(root_docid);
                response_body.folder_count = Some(dirs);
                response_body.file_count = Some(files);
            }
            Err(error) => {
                let name = error.python_name();
                let (status, code, retryable) = if matches!(
                    name,
                    "ConnectionError"
                        | "ConnectTimeout"
                        | "Timeout"
                        | "TimeoutError"
                        | "RequestException"
                        | "ConnectionRefusedError"
                        | "ConnectionResetError"
                ) {
                    (502, error_codes::ENDPOINT_UNREACHABLE, true)
                } else if name == "TlsPinChangedError" || name.contains("PinChanged") {
                    (502, error_codes::TLS_PIN_CHANGED, false)
                } else if name.contains("Pin") || name.contains("TLS") || name == "SSLError" {
                    (502, error_codes::TLS_PIN_FAILED, false)
                } else {
                    (502, error_codes::ENDPOINT_UNREACHABLE, false)
                };
                let message = error.to_string();
                let _ = app.record_error_event(code, &message, retryable);
                return json_error(status, code, message, retryable);
            }
        }
    }
    if body.remember_password {
        let store = crate::credentials::CredentialStore::new(&cfg.server_url, &cfg.username);
        if let Err(error) = store.store_password(&body.password) {
            tracing::warn!("could not store remembered password: {error}");
        }
    }
    let session_state = SessionState {
        authenticated: true,
        username: Some(cfg.username.clone()),
        server_url: Some(cfg.server_url.clone()),
        userid: session.user_id().map(str::to_string),
        tokenid: session.token_id().map(str::to_string),
    };
    if let Err(error) = app.save_session(&session_state) {
        return core_error_http(&error);
    }
    let config_path = app
        .config_path
        .clone()
        .unwrap_or_else(config::default_config_path);
    if let Err(error) = merge_json_file(&config_path, |object| {
        object.insert("username".into(), json!(cfg.username.clone()));
    }) {
        tracing::warn!("could not persist username after login: {error}");
    }
    *app.session_password.lock().unwrap() = Some((
        cfg.server_url.clone(),
        cfg.username.clone(),
        body.password.clone(),
    ));
    let previous_connection = {
        let mut connection = app.connection.lock().unwrap();
        let previous = *connection;
        *connection = ConnectionState::Online;
        previous
    };
    if previous_connection != ConnectionState::Online {
        let mut fields = Map::new();
        fields.insert("connection".into(), json!("online"));
        if let Err(error) = app.emit(EventType::ConnectionChanged, fields) {
            return core_error_http(&error);
        }
    }
    let account = app.account_response(Some(&cfg));
    let mut fields = Map::new();
    fields.insert("account".into(), json!(account));
    fields.insert("authenticated".into(), json!(true));
    if let Err(error) = app.emit(EventType::AccountChanged, fields) {
        return core_error_http(&error);
    }
    let value = serde_json::to_value(response_body).unwrap_or_else(|_| json!({}));
    HttpResponse::json(200, "OK", &value)
}

fn response_logout(app: &DaemonApp) -> HttpResponse {
    if let Err(error) = app.clear_session() {
        return core_error_http(&error);
    }
    let previous = {
        let mut connection = app.connection.lock().unwrap();
        let previous = *connection;
        *connection = ConnectionState::Offline;
        previous
    };
    if previous != ConnectionState::Offline {
        let mut fields = Map::new();
        fields.insert("connection".into(), json!("offline"));
        if let Err(error) = app.emit(EventType::ConnectionChanged, fields) {
            return core_error_http(&error);
        }
    }
    let cfg = app.config();
    let account = app.account_response(cfg.as_ref());
    let mut fields = Map::new();
    fields.insert("account".into(), json!(account));
    fields.insert("authenticated".into(), json!(false));
    if let Err(error) = app.emit(EventType::AccountChanged, fields) {
        return core_error_http(&error);
    }
    response_account(app)
}

fn query_param(request: &HttpRequest, name: &str) -> Option<String> {
    request
        .query
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.clone())
}

fn onboarding_notice_path(data_dir: &Path) -> PathBuf {
    data_dir.join("onboarding.json")
}

fn read_onboarding_notice_version(data_dir: &Path) -> u64 {
    load_json_file::<Value>(&onboarding_notice_path(data_dir))
        .and_then(|value| value.get("notice_accepted_version").and_then(Value::as_u64))
        .unwrap_or(0)
}
fn write_onboarding_notice_version(data_dir: &Path, version: u64) -> CoreResult<()> {
    write_json_atomic(
        &onboarding_notice_path(data_dir),
        &json!({"notice_accepted_version": version}),
        false,
    )
}

fn merge_json_file(path: &Path, mutate: impl FnOnce(&mut Map<String, Value>)) -> CoreResult<()> {
    let mut object = std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|value| value.as_object().cloned())
        .unwrap_or_default();
    mutate(&mut object);
    write_json_atomic(path, &Value::Object(object), false)
}

fn response_onboarding_state(app: &DaemonApp) -> HttpResponse {
    let cfg = app.config();
    let notice_accepted_version = if let Some(cfg) = &cfg {
        cfg.notice_accepted_version.max(0) as u64
    } else {
        read_onboarding_notice_version(&app.data_dir)
    };
    let server_url = cfg
        .as_ref()
        .map(|c| c.server_url.clone())
        .unwrap_or_default();
    let server_configured = cfg
        .as_ref()
        .map(|c| !c.server_url.trim().is_empty())
        .unwrap_or(false);
    let tls_pinned = cfg
        .as_ref()
        .map(|c| c.tls_pinned_leaf_sha256.is_some() && c.tls_pinned_leaf_certificate.is_some())
        .unwrap_or(false);
    let tls_fingerprint_sha256 = cfg
        .as_ref()
        .and_then(|c| c.tls_pinned_leaf_sha256.clone())
        .map(Value::String)
        .unwrap_or(Value::Null);
    let tls_san_entries = if tls_pinned {
        cfg.as_ref()
            .and_then(|c| c.tls_pinned_leaf_certificate.as_ref())
            .and_then(|pem| crate::http::certificate_summary_from_pem(pem).ok())
            .map(|(_, san, _, _)| san)
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let auth_mode = cfg
        .as_ref()
        .map(|c| c.auth_mode.clone())
        .unwrap_or_else(|| "web-oauth".to_string());
    let session = app.session.lock().unwrap().clone();
    let authenticated = session.authenticated
        && session.server_url.as_deref() == Some(server_url.as_str())
        && !server_url.is_empty();
    let username = if authenticated {
        session
            .username
            .clone()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| cfg.as_ref().map(|c| c.username.clone()))
            .unwrap_or_default()
    } else {
        cfg.as_ref().map(|c| c.username.clone()).unwrap_or_default()
    };
    let remote_root_configured = cfg
        .as_ref()
        .and_then(|c| c.remote_root_docid.as_ref())
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    let remote_root_docid = cfg
        .as_ref()
        .and_then(|c| c.remote_root_docid.clone())
        .map(Value::String)
        .unwrap_or(Value::Null);
    let pin_changed_error = app
        .events
        .lock()
        .unwrap()
        .recent_errors(20)
        .ok()
        .and_then(|errors| {
            errors
                .into_iter()
                .find(|err| err.code == error_codes::TLS_PIN_CHANGED)
                .map(|err| json!({"code": err.code, "message": err.message}))
        })
        .unwrap_or(Value::Null);
    let connect_to_host = cfg
        .as_ref()
        .and_then(|c| c.connect_to_host.clone())
        .map(Value::String)
        .unwrap_or(Value::Null);
    let value = json!({
        "notice_accepted_version": notice_accepted_version,
        "current_notice_version": 1,
        "server_url": server_url,
        "connect_to_host": connect_to_host,
        "server_configured": server_configured,
        "tls_pinned": tls_pinned,
        "tls_fingerprint_sha256": tls_fingerprint_sha256,
        "tls_san_entries": tls_san_entries,
        "auth_mode": auth_mode,
        "authenticated": authenticated,
        "username": username,
        "remote_root_configured": remote_root_configured,
        "remote_root_docid": remote_root_docid,
        "pin_changed_error": pin_changed_error,
    });
    HttpResponse::json(200, "OK", &value)
}

fn response_onboarding_notice_ack(app: &DaemonApp, request: &HttpRequest) -> HttpResponse {
    let parsed: Value = match serde_json::from_slice(&request.body) {
        Ok(value) => value,
        Err(_) => {
            return json_error(
                400,
                error_codes::VALIDATION_FAILED,
                "notice ack must be JSON",
                false,
            )
        }
    };
    let version = parsed.get("version").and_then(Value::as_u64).unwrap_or(0);
    if version == 0 {
        return json_error(
            400,
            error_codes::VALIDATION_FAILED,
            "version is required",
            false,
        );
    }
    let config_exists = app.config().is_some();
    if config_exists {
        let path = app
            .config_path
            .clone()
            .unwrap_or_else(config::default_config_path);
        if let Err(error) = merge_json_file(&path, |object| {
            object.insert("notice_accepted_version".into(), json!(version as i64));
        }) {
            tracing::warn!("could not persist notice accepted version: {error}");
        }
    } else {
        let _ = write_onboarding_notice_version(&app.data_dir, version);
    }
    HttpResponse::json(200, "OK", &json!({"notice_accepted_version": version}))
}

fn probe_server_url_with_fallback(
    app: &DaemonApp,
    server_url: &str,
) -> CoreResult<(crate::http::TlsProbeResult, String)> {
    match crate::http::probe_server_tls(server_url, Duration::from_secs(15)) {
        Ok(probe) => Ok((probe, server_url.to_string())),
        Err(first_err) => {
            if let (Some(cfg), Ok(canonical), Some(port)) = (
                app.config(),
                crate::config::canonical_server_origin(server_url),
                Url::parse(server_url)
                    .ok()
                    .and_then(|u| u.port_or_known_default()),
            ) {
                let user_host = host_from_server_url(server_url);
                if canonical == cfg.server_url {
                    if let Some(dial_ip) = cfg.connect_to_host.as_deref() {
                        if !dial_ip.eq_ignore_ascii_case(&user_host) {
                            let fallback_url = crate::http::build_origin_url(dial_ip, port);
                            if let Ok(probe) = crate::http::probe_server_tls(
                                &fallback_url,
                                Duration::from_secs(15),
                            ) {
                                return Ok((probe, fallback_url));
                            }
                        }
                    }
                }
            }
            Err(first_err)
        }
    }
}

fn response_server_probe(app: &DaemonApp, request: &HttpRequest) -> HttpResponse {
    let parsed: Value = match serde_json::from_slice(&request.body) {
        Ok(value) => value,
        Err(_) => {
            return json_error(
                400,
                error_codes::VALIDATION_FAILED,
                "probe request must be JSON",
                false,
            )
        }
    };
    let server_url = parsed
        .get("server_url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if server_url.is_empty() {
        return json_error(
            400,
            error_codes::VALIDATION_FAILED,
            "server_url is required",
            false,
        );
    }
    match probe_server_url_with_fallback(app, &server_url) {
        Ok((
            crate::http::TlsProbeResult::TrustedBySystem {
                sha256_fingerprint,
                san_entries,
                leaf_pem,
            },
            _,
        )) => {
            let (_, _, not_before, not_after) =
                crate::http::certificate_summary_from_pem(&leaf_pem).unwrap_or_else(|_| {
                    (
                        sha256_fingerprint.clone(),
                        san_entries.clone(),
                        String::new(),
                        String::new(),
                    )
                });
            let value = json!({
                "status": "trusted_by_system",
                "sha256_fingerprint": sha256_fingerprint,
                "san_entries": san_entries,
                "not_before": not_before,
                "not_after": not_after,
                "leaf_pem": leaf_pem,
            });
            HttpResponse::json(200, "OK", &value)
        }
        Ok((
            crate::http::TlsProbeResult::RequiresTofu {
                connect_url,
                connect_host,
                connect_to_host,
                san_entries,
                sha256_fingerprint,
                not_before,
                not_after,
                leaf_pem,
            },
            _,
        )) => {
            let value = json!({
                "status": "tofu_required",
                "connect_url": connect_url,
                "connect_host": connect_host,
                "connect_to_host": connect_to_host,
                "san_entries": san_entries,
                "sha256_fingerprint": sha256_fingerprint,
                "not_before": not_before,
                "not_after": not_after,
                "leaf_pem": leaf_pem,
            });
            HttpResponse::json(200, "OK", &value)
        }
        Err(error) => core_error_http(&error),
    }
}

fn host_from_server_url(server_url: &str) -> String {
    Url::parse(server_url.trim())
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_default()
}

fn response_server_trust(app: &DaemonApp, request: &HttpRequest) -> HttpResponse {
    let parsed: Value = match serde_json::from_slice(&request.body) {
        Ok(value) => value,
        Err(_) => {
            return json_error(
                400,
                error_codes::VALIDATION_FAILED,
                "trust request must be JSON",
                false,
            )
        }
    };
    let server_url = parsed
        .get("server_url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let expected_sha256 = parsed
        .get("expected_sha256")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_lowercase();
    let update_existing = parsed
        .get("update_existing")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if server_url.is_empty()
        || expected_sha256.len() != 64
        || !expected_sha256.chars().all(|c| c.is_ascii_hexdigit())
    {
        return json_error(
            400,
            error_codes::VALIDATION_FAILED,
            "server_url and expected_sha256 are required",
            false,
        );
    }
    let user_port = Url::parse(&server_url)
        .ok()
        .and_then(|u| u.port_or_known_default())
        .unwrap_or(443);
    let user_host = host_from_server_url(&server_url);
    let (probe, effective_probe_url) = match probe_server_url_with_fallback(app, &server_url) {
        Ok(value) => value,
        Err(error) => return core_error_http(&error),
    };
    let (current_fp, san_entries, leaf_pem, connect_to_host) = match probe {
        crate::http::TlsProbeResult::TrustedBySystem {
            sha256_fingerprint,
            san_entries,
            leaf_pem,
        } => {
            let dial_host = host_from_server_url(&effective_probe_url);
            let host = crate::http::resolve_dial_ip(&dial_host, user_port).unwrap_or(dial_host);
            (sha256_fingerprint, san_entries, leaf_pem, host)
        }
        crate::http::TlsProbeResult::RequiresTofu {
            connect_to_host,
            san_entries,
            sha256_fingerprint,
            leaf_pem,
            ..
        } => {
            let dial_host = host_from_server_url(&effective_probe_url);
            let host = connect_to_host.unwrap_or_else(|| {
                crate::http::resolve_dial_ip(&dial_host, user_port).unwrap_or(dial_host)
            });
            (sha256_fingerprint, san_entries, leaf_pem, host)
        }
    };
    // Keep the user-supplied AnyShare origin in config and UI; certificate SAN
    // origin mapping is applied only inside HttpClient for HTTP Host/TLS verify.
    let effective_server_url = crate::http::build_origin_url(&user_host, user_port);
    if current_fp.to_lowercase() != expected_sha256 {
        return json_error(
            409,
            error_codes::TLS_PIN_FAILED,
            "certificate fingerprint mismatch",
            false,
        );
    }
    let prev_cfg = app.config();
    let existing_fp = prev_cfg
        .as_ref()
        .and_then(|c| c.tls_pinned_leaf_sha256.as_ref())
        .map(|v| v.to_lowercase());
    if existing_fp.is_some()
        && !update_existing
        && existing_fp.as_deref() != Some(expected_sha256.as_str())
    {
        return json_error(
            409,
            error_codes::TLS_PIN_FAILED,
            "pinned certificate already exists",
            false,
        );
    }
    let same_server = prev_cfg
        .as_ref()
        .map(|c| {
            c.server_url == effective_server_url
                && c.tls_pinned_leaf_sha256
                    .as_deref()
                    .map(|v| v.eq_ignore_ascii_case(&expected_sha256))
                    .unwrap_or(false)
        })
        .unwrap_or(false);

    let pem_path = match crate::config::save_pinned_certificate(&app.data_dir, leaf_pem.as_bytes())
    {
        Ok(path) => path,
        Err(error) => return core_error_http(&error),
    };
    let cert_path = pem_path.display().to_string();
    let connect_host = connect_to_host;
    let notice_version = if let Some(cfg) = prev_cfg.as_ref() {
        cfg.notice_accepted_version.max(0) as u64
    } else {
        read_onboarding_notice_version(&app.data_dir)
    };
    let path = app
        .config_path
        .clone()
        .unwrap_or_else(crate::config::default_config_path);
    let auth_mode = prev_cfg
        .as_ref()
        .map(|c| c.auth_mode.clone())
        .unwrap_or_else(|| "web-oauth".to_string());
    let local_root = prev_cfg
        .as_ref()
        .map(|c| c.local_root.clone())
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| app.data_dir.join("sync-root").display().to_string());
    let username = prev_cfg
        .as_ref()
        .map(|c| c.username.clone())
        .unwrap_or_default();
    let remote_root_docid = if same_server {
        prev_cfg.as_ref().and_then(|c| c.remote_root_docid.clone())
    } else {
        None
    };
    let sync_mode = prev_cfg
        .as_ref()
        .filter(|c| c.remote_root_docid.is_some())
        .map(|c| c.sync_mode.clone())
        .unwrap_or_else(|| "direct".to_string());
    let poll_interval = prev_cfg
        .as_ref()
        .map(|c| c.poll_interval_seconds)
        .unwrap_or(30);
    let max_file_mib = prev_cfg.as_ref().map(|c| c.max_file_mib).unwrap_or(64);
    let version = prev_cfg.as_ref().map(|c| c.version).unwrap_or(1);
    let ca_bundle = prev_cfg.as_ref().and_then(|c| c.ca_bundle.clone());

    let mut object = Map::new();
    object.insert("version".into(), json!(version));
    object.insert("server_url".into(), json!(effective_server_url));
    object.insert("username".into(), json!(username));
    object.insert("local_root".into(), json!(local_root));
    object.insert("auth_mode".into(), json!(auth_mode));
    object.insert("sync_mode".into(), json!(sync_mode));
    object.insert("poll_interval_seconds".into(), json!(poll_interval));
    object.insert("max_file_mib".into(), json!(max_file_mib));
    object.insert(
        "notice_accepted_version".into(),
        json!(notice_version as i64),
    );
    if let Some(remote) = remote_root_docid {
        object.insert("remote_root_docid".into(), json!(remote));
    }
    if let Some(ca) = ca_bundle {
        object.insert("ca_bundle".into(), json!(ca));
    }
    object.insert("tls_pinned_leaf_certificate".into(), json!(cert_path));
    object.insert("tls_pinned_leaf_sha256".into(), json!(expected_sha256));
    object.insert("connect_to_host".into(), json!(connect_host));
    if let Err(error) = write_json_atomic(&path, &Value::Object(object), false) {
        return core_error_http(&error);
    }

    let _ = app.clear_session();
    app.paused.store(false, Ordering::SeqCst);
    let updated_cfg = app.config();
    let account = app.account_response(updated_cfg.as_ref());
    let mut fields = Map::new();
    fields.insert("account".into(), json!(account));
    fields.insert("authenticated".into(), json!(false));
    let _ = app.emit(EventType::AccountChanged, fields);

    let value = json!({
        "trusted": true,
        "server_url": effective_server_url,
        "sha256_fingerprint": expected_sha256,
        "san_entries": san_entries,
        "connect_to_host": connect_host,
    });
    HttpResponse::json(200, "OK", &value)
}

fn response_server_certificate(app: &DaemonApp) -> HttpResponse {
    let cfg = app.config();
    let pinned = cfg
        .as_ref()
        .map(|c| c.tls_pinned_leaf_sha256.is_some() && c.tls_pinned_leaf_certificate.is_some())
        .unwrap_or(false);
    if !pinned {
        return HttpResponse::json(200, "OK", &json!({"pinned": false}));
    }
    let cfg = cfg.unwrap();
    let pem = cfg.tls_pinned_leaf_certificate.clone().unwrap();
    let (fp, san, nb, na) = crate::http::certificate_summary_from_pem(&pem).unwrap_or_else(|_| {
        (
            cfg.tls_pinned_leaf_sha256.clone().unwrap_or_default(),
            Vec::new(),
            String::new(),
            String::new(),
        )
    });
    let value = json!({
        "pinned": true,
        "server_url": cfg.server_url,
        "connect_to_host": cfg.connect_to_host,
        "sha256_fingerprint": fp,
        "san_entries": san,
        "not_before": nb,
        "not_after": na,
    });
    HttpResponse::json(200, "OK", &value)
}

fn sync_root_probe_json(probe: crate::versioned::SyncRootProbe) -> Value {
    use crate::versioned::SyncRootProbe;
    match probe {
        SyncRootProbe::Missing { suggested_name } => json!({
            "status": "missing",
            "suggested_name": suggested_name,
        }),
        SyncRootProbe::EmptyOrWhitelisted {
            docid,
            name,
            has_notice,
            has_manifest,
        } => json!({
            "status": "empty_or_whitelisted",
            "docid": docid,
            "name": name,
            "has_notice": has_notice,
            "has_manifest": has_manifest,
        }),
        SyncRootProbe::ExistingCache {
            docid,
            name,
            record_count,
            manifest,
            has_notice,
            suggested_alternate_name,
            ..
        } => json!({
            "status": "existing_cache",
            "docid": docid,
            "name": name,
            "record_count": record_count,
            "manifest": manifest,
            "has_notice": has_notice,
            "suggested_alternate_name": suggested_alternate_name,
        }),
        SyncRootProbe::InvalidNonEmpty {
            docid,
            name,
            reason,
        } => json!({
            "status": "invalid_non_empty",
            "docid": docid,
            "name": name,
            "reason": reason,
        }),
    }
}

fn response_libraries(app: &DaemonApp) -> HttpResponse {
    let Some(cfg) = app.config() else {
        return json_error(
            502,
            error_codes::ENDPOINT_UNREACHABLE,
            "core configuration is not available",
            false,
        );
    };
    let data_dir = app.data_dir.clone();
    let password = app.password_for(&cfg);
    let result = DaemonApp::spawn_remote(move || {
        let endpoint = DaemonApp::onboarding_endpoint(cfg.clone(), data_dir, password)?;
        let libs = endpoint.list_libraries()?;
        Ok(libs)
    });
    match result {
        Ok(libs) => {
            let items: Vec<Value> = libs
                .into_iter()
                .map(|(name, docid)| json!({"name": name, "docid": docid}))
                .collect();
            HttpResponse::json(200, "OK", &json!(items))
        }
        Err(error) => core_error_http(&error),
    }
}

fn response_folders(app: &DaemonApp, request: &HttpRequest) -> HttpResponse {
    let Some(parent_docid) =
        query_param(request, "parent_docid").or_else(|| query_param(request, "docid"))
    else {
        return json_error(
            400,
            error_codes::VALIDATION_FAILED,
            "parent_docid is required",
            false,
        );
    };
    let Some(cfg) = app.config() else {
        return json_error(
            502,
            error_codes::ENDPOINT_UNREACHABLE,
            "core configuration is not available",
            false,
        );
    };
    let data_dir = app.data_dir.clone();
    let password = app.password_for(&cfg);
    let result = DaemonApp::spawn_remote(move || {
        let endpoint = DaemonApp::onboarding_endpoint(cfg.clone(), data_dir, password)?;
        let folders = endpoint.list_child_folders(&parent_docid)?;
        Ok(folders)
    });
    match result {
        Ok(folders) => {
            let value = serde_json::to_value(folders).unwrap_or_else(|_| json!([]));
            HttpResponse::json(200, "OK", &value)
        }
        Err(error) => core_error_http(&error),
    }
}

fn response_sync_root_probe(app: &DaemonApp, request: &HttpRequest) -> HttpResponse {
    let parsed: Value = match serde_json::from_slice(&request.body) {
        Ok(value) => value,
        Err(_) => {
            return json_error(
                400,
                error_codes::VALIDATION_FAILED,
                "probe request must be JSON",
                false,
            )
        }
    };
    let parent_docid = parsed
        .get("parent_docid")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let name = parsed
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("ReedAnyshare-Sync")
        .trim()
        .to_string();
    if parent_docid.is_empty() || name.is_empty() {
        return json_error(
            400,
            error_codes::VALIDATION_FAILED,
            "parent_docid and name are required",
            false,
        );
    }
    let Some(cfg) = app.config() else {
        return json_error(
            502,
            error_codes::ENDPOINT_UNREACHABLE,
            "core configuration is not available",
            false,
        );
    };
    let data_dir = app.data_dir.clone();
    let password = app.password_for(&cfg);
    let result = DaemonApp::spawn_remote(move || {
        let endpoint = DaemonApp::onboarding_endpoint(cfg.clone(), data_dir, password)?;
        let probe = endpoint.probe_sync_root_candidate(&parent_docid, &name)?;
        Ok(probe)
    });
    match result {
        Ok(probe) => HttpResponse::json(200, "OK", &sync_root_probe_json(probe)),
        Err(error) => core_error_http(&error),
    }
}

fn response_sync_root_probe_docid(app: &DaemonApp, request: &HttpRequest) -> HttpResponse {
    let parsed: Value = match serde_json::from_slice(&request.body) {
        Ok(value) => value,
        Err(_) => {
            return json_error(
                400,
                error_codes::VALIDATION_FAILED,
                "probe request must be JSON",
                false,
            )
        }
    };
    let docid = parsed
        .get("docid")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if docid.is_empty() {
        return json_error(
            400,
            error_codes::VALIDATION_FAILED,
            "docid is required",
            false,
        );
    }
    let Some(cfg) = app.config() else {
        return json_error(
            502,
            error_codes::ENDPOINT_UNREACHABLE,
            "core configuration is not available",
            false,
        );
    };
    let data_dir = app.data_dir.clone();
    let password = app.password_for(&cfg);
    let result = DaemonApp::spawn_remote(move || {
        let endpoint = DaemonApp::onboarding_endpoint(cfg.clone(), data_dir, password)?;
        let probe = endpoint.probe_sync_root_by_docid(&docid)?;
        Ok(probe)
    });
    match result {
        Ok(probe) => HttpResponse::json(200, "OK", &sync_root_probe_json(probe)),
        Err(error) => core_error_http(&error),
    }
}

fn response_sync_root_create(app: &DaemonApp, request: &HttpRequest) -> HttpResponse {
    let parsed: Value = match serde_json::from_slice(&request.body) {
        Ok(value) => value,
        Err(_) => {
            return json_error(
                400,
                error_codes::VALIDATION_FAILED,
                "create request must be JSON",
                false,
            )
        }
    };
    let parent_docid = parsed
        .get("parent_docid")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let name = parsed
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("ReedAnyshare-Sync")
        .trim()
        .to_string();
    let mode = parsed
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("create")
        .trim()
        .to_string();
    if parent_docid.is_empty() || name.is_empty() {
        return json_error(
            400,
            error_codes::VALIDATION_FAILED,
            "parent_docid and name are required",
            false,
        );
    }
    let Some(cfg) = app.config() else {
        return json_error(
            502,
            error_codes::ENDPOINT_UNREACHABLE,
            "core configuration is not available",
            false,
        );
    };
    let data_dir = app.data_dir.clone();
    let password = app.password_for(&cfg);
    let device_id =
        std::env::var("ANYSHARE_DEVICE_ID").unwrap_or_else(|_| "rust-core-daemon".to_string());
    let mode = mode.clone();
    let result = DaemonApp::spawn_remote(move || {
        let endpoint = DaemonApp::onboarding_endpoint(cfg.clone(), data_dir, password)?;
        let binding = match mode.as_str() {
            "create" => endpoint.create_dedicated_sync_root(&parent_docid, &name, &device_id)?,
            "create_numbered" => {
                let mut candidate = name.clone();
                let listing = endpoint.list_dir(&parent_docid)?;
                let dir_names: Vec<String> = listing["dirs"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|entry| entry.get("name").and_then(Value::as_str).map(String::from))
                    .collect();
                let file_names: Vec<String> = listing["files"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|entry| entry.get("name").and_then(Value::as_str).map(String::from))
                    .collect();
                let exists = |candidate: &str| {
                    dir_names.iter().any(|n| n == candidate)
                        || file_names.iter().any(|n| n == candidate)
                };
                if exists(&candidate) {
                    let mut index = 2usize;
                    loop {
                        let next = format!("{}-{}", name, index);
                        if !exists(&next) {
                            candidate = next;
                            break;
                        }
                        index += 1;
                    }
                }
                endpoint.create_dedicated_sync_root(&parent_docid, &candidate, &device_id)?
            }
            "use_empty" => {
                let listing = endpoint.list_dir(&parent_docid)?;
                let entry = listing["dirs"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|entry| entry.get("name").and_then(Value::as_str) == Some(name.as_str()));
                if let Some(entry) = entry {
                    let docid = entry
                        .get("docid")
                        .and_then(Value::as_str)
                        .ok_or_else(|| CoreError::value("missing docid"))?
                        .to_string();
                    endpoint.bind_dedicated_sync_root(&docid, &device_id, "use_empty")?
                } else {
                    endpoint.create_dedicated_sync_root(&parent_docid, &name, &device_id)?
                }
            }
            "reuse" => {
                let listing = endpoint.list_dir(&parent_docid)?;
                let entry = listing["dirs"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|entry| entry.get("name").and_then(Value::as_str) == Some(name.as_str()));
                if let Some(entry) = entry {
                    let docid = entry
                        .get("docid")
                        .and_then(Value::as_str)
                        .ok_or_else(|| CoreError::value("missing docid"))?
                        .to_string();
                    endpoint.bind_dedicated_sync_root(&docid, &device_id, "reuse")?
                } else {
                    return Err(CoreError::named(
                        "SyncRootCreateError",
                        "sync root does not exist",
                    ));
                }
            }
            other => {
                return Err(CoreError::named(
                    "SyncRootCreateError",
                    format!("unsupported create mode: {}", other),
                ))
            }
        };
        Ok(binding)
    });
    match result {
        Ok(binding) => {
            // Update config remote_root_docid -> versioned.
            let path = app
                .config_path
                .clone()
                .unwrap_or_else(crate::config::default_config_path);
            if let Err(error) = merge_json_file(&path, |object| {
                object.insert("remote_root_docid".into(), json!(binding.docid.clone()));
                object.insert("sync_mode".into(), json!("versioned"));
            }) {
                tracing::warn!("could not persist sync root binding: {error}");
            }
            let value = json!({
                "docid": binding.docid,
                "name": binding.name,
                "manifest": binding.manifest,
            });
            HttpResponse::json(200, "OK", &value)
        }
        Err(error) => core_error_http(&error),
    }
}

fn response_sync_root_bind(app: &DaemonApp, request: &HttpRequest) -> HttpResponse {
    let parsed: Value = match serde_json::from_slice(&request.body) {
        Ok(value) => value,
        Err(_) => {
            return json_error(
                400,
                error_codes::VALIDATION_FAILED,
                "bind request must be JSON",
                false,
            )
        }
    };
    let docid = parsed
        .get("docid")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let expected_mode = parsed
        .get("expected_mode")
        .or_else(|| parsed.get("mode"))
        .and_then(Value::as_str)
        .unwrap_or("use_empty")
        .to_string();
    if docid.is_empty() {
        return json_error(
            400,
            error_codes::VALIDATION_FAILED,
            "docid is required",
            false,
        );
    }
    let Some(cfg) = app.config() else {
        return json_error(
            502,
            error_codes::ENDPOINT_UNREACHABLE,
            "core configuration is not available",
            false,
        );
    };
    let data_dir = app.data_dir.clone();
    let password = app.password_for(&cfg);
    let device_id =
        std::env::var("ANYSHARE_DEVICE_ID").unwrap_or_else(|_| "rust-core-daemon".to_string());
    let result = DaemonApp::spawn_remote(move || {
        let endpoint = DaemonApp::onboarding_endpoint(cfg.clone(), data_dir, password)?;
        let binding = endpoint.bind_dedicated_sync_root(&docid, &device_id, &expected_mode)?;
        Ok(binding)
    });
    match result {
        Ok(binding) => {
            let path = app
                .config_path
                .clone()
                .unwrap_or_else(crate::config::default_config_path);
            if let Err(error) = merge_json_file(&path, |object| {
                object.insert("remote_root_docid".into(), json!(binding.docid.clone()));
                object.insert("sync_mode".into(), json!("versioned"));
            }) {
                tracing::warn!("could not persist sync root binding: {error}");
            }
            let value = json!({
                "docid": binding.docid,
                "name": binding.name,
                "manifest": binding.manifest,
            });
            HttpResponse::json(200, "OK", &value)
        }
        Err(error) => core_error_http(&error),
    }
}

fn event_error_code(error: &CoreError) -> &'static str {
    let name = error.python_name();
    match name {
        "UnauthorizedError" | "PermissionError" => error_codes::UNAUTHORIZED,
        "EndpointVerificationError" => error_codes::BLOB_HASH_MISMATCH,
        "FileNotFoundError" => error_codes::NOT_FOUND,
        "SyncError" | "ConcurrentModificationError" => error_codes::CONFLICT_SAME_PARENT,
        "ConnectionError" | "ConnectTimeout" | "Timeout" | "TimeoutError" | "RequestException" => {
            error_codes::ENDPOINT_UNREACHABLE
        }
        other if other == "TlsPinChangedError" || other.contains("PinChanged") => {
            error_codes::TLS_PIN_CHANGED
        }
        other if other.contains("Pin") || other.contains("TLS") || other == "SSLError" => {
            error_codes::TLS_PIN_FAILED
        }
        _ => error_codes::VALIDATION_FAILED,
    }
}

fn response_catalog(app: &DaemonApp) -> HttpResponse {
    if !app.ready.load(Ordering::SeqCst) {
        return json_error(
            503,
            error_codes::DAEMON_STARTING,
            "daemon is starting",
            true,
        );
    }
    let cfg = app.config();
    match app.build_catalog(cfg.as_ref()) {
        Ok(catalog) => {
            let value = serde_json::to_value(catalog).unwrap_or_else(|_| json!({}));
            HttpResponse::json(200, "OK", &value)
        }
        Err(error) => {
            let _ = app.record_error_event(event_error_code(&error), &error.to_string(), false);
            core_error_http(&error)
        }
    }
}

fn response_blob(app: &DaemonApp, record_id: &str) -> HttpResponse {
    if !app.ready.load(Ordering::SeqCst) {
        return json_error(
            503,
            error_codes::DAEMON_STARTING,
            "daemon is starting",
            true,
        );
    }
    if record_id.len() != 64
        || !record_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return json_error(
            404,
            error_codes::NOT_FOUND,
            "version record not found",
            false,
        );
    }
    let (record, content) = match app.read_version_bytes(record_id) {
        Ok(found) => found,
        Err(error) => {
            let message = error.to_string();
            let name = error.python_name();
            if name == "FileNotFoundError" || name == "ValueError" {
                return json_error(
                    404,
                    error_codes::NOT_FOUND,
                    "version record not found",
                    false,
                );
            }
            if name != "EndpointVerificationError" {
                let _ = app.record_error_event(event_error_code(&error), &message, false);
                return core_error_http(&error);
            }
            let _ = app.record_error_event(error_codes::BLOB_HASH_MISMATCH, &message, false);
            return json_error(500, error_codes::BLOB_HASH_MISMATCH, message, false);
        }
    };
    let transfer =
        match app.start_transfer(record_id, TransferDirection::Download, content.len() as u64) {
            Ok(transfer) => transfer,
            Err(error) => return core_error_http(&error),
        };
    let size = content.len() as u64;
    if let Err(error) = app.progress_transfer(&transfer.id, size, size) {
        let _ = app.fail_transfer(&transfer.id, &error.to_string());
        return core_error_http(&error);
    }
    if let Err(error) = app.complete_transfer(&transfer.id, size, size) {
        let _ = app.fail_transfer(&transfer.id, &error.to_string());
        return core_error_http(&error);
    }
    let mut response = HttpResponse::bytes(200, "OK", "application/octet-stream", content);
    response
        .headers
        .push(("X-Content-SHA256".into(), record.sha256));
    response
        .headers
        .push(("X-Record-Id".into(), record.record_id));
    response
        .headers
        .push(("X-Relative-Path".into(), record.relative_path));
    response
}

fn response_publish(app: &DaemonApp, request: &HttpRequest) -> HttpResponse {
    if app.paused.load(Ordering::SeqCst) {
        return json_error(409, error_codes::PAUSED, "sync is paused", true);
    }
    if !app.ready.load(Ordering::SeqCst) {
        return json_error(
            503,
            error_codes::DAEMON_STARTING,
            "daemon is starting",
            true,
        );
    }
    let parsed: PublishRequest = match serde_json::from_slice(&request.body) {
        Ok(value) => value,
        Err(_) => {
            return json_error(
                400,
                error_codes::VALIDATION_FAILED,
                "publish request must include path and blob",
                false,
            )
        }
    };
    let path = parsed.path.trim().to_string();
    if path.is_empty() {
        return json_error(
            400,
            error_codes::VALIDATION_FAILED,
            "publish path must not be empty",
            false,
        );
    }
    let bytes = match decode_blob(&parsed.blob) {
        Ok(bytes) => bytes,
        Err(message) => return json_error(400, error_codes::VALIDATION_FAILED, message, false),
    };
    let content_hash = sha256_bytes(&bytes);
    if let Some(expected) = parsed.sha256.as_deref() {
        if expected.to_ascii_lowercase() != content_hash {
            return json_error(
                400,
                error_codes::VALIDATION_FAILED,
                "publish sha256 does not match blob",
                false,
            );
        }
    }
    let _guard = app.version_lock.lock().unwrap();
    let safe_path = match validate_logical_path(&path) {
        Ok(value) => value,
        Err(error) => return core_error_http(&error),
    };
    if is_temp_save_path(&safe_path) {
        return json_error(
            400,
            error_codes::VALIDATION_FAILED,
            "refusing to publish temporary save file",
            false,
        );
    }
    let resolution_selected = app
        .resolutions
        .lock()
        .unwrap()
        .selected
        .get(&safe_path)
        .cloned();
    let transfer =
        match app.start_transfer(&safe_path, TransferDirection::Upload, bytes.len() as u64) {
            Ok(transfer) => transfer,
            Err(error) => return core_error_http(&error),
        };
    let result = if let Some(selected) = resolution_selected.as_deref() {
        if let Some(parent) = parsed.parent_record_id.as_deref() {
            if parent != selected {
                Err(CoreError::named(
                    "SyncError",
                    "parent_record_id does not match resolved head",
                ))
            } else {
                app.publish_version_bytes(
                    &safe_path,
                    &bytes,
                    parsed.parent_record_id.as_deref(),
                    Some(selected),
                )
            }
        } else {
            app.publish_version_bytes(
                &safe_path,
                &bytes,
                parsed.parent_record_id.as_deref(),
                Some(selected),
            )
        }
    } else {
        app.publish_version_bytes(&safe_path, &bytes, parsed.parent_record_id.as_deref(), None)
    };
    let record = match result {
        Ok(record) => record,
        Err(error) => {
            let message = error.to_string();
            let _ = app.fail_transfer(&transfer.id, &message);
            let name = error.python_name();
            if name == "SyncError" {
                let mut fields = Map::new();
                fields.insert("path".into(), json!(safe_path));
                fields.insert("relative_path".into(), json!(safe_path));
                fields.insert("parent_record_id".into(), json!(parsed.parent_record_id));
                fields.insert("sha256".into(), json!(content_hash));
                fields.insert("size".into(), json!(bytes.len()));
                let _ = app.emit(EventType::ConflictDetected, fields);
                let _ = app.record_error_event(error_codes::CONFLICT_SAME_PARENT, &message, false);
                return json_error(409, error_codes::CONFLICT_SAME_PARENT, message, false);
            }
            return core_error_http(&error);
        }
    };
    if let Err(error) = app.progress_transfer(&transfer.id, bytes.len() as u64, bytes.len() as u64)
    {
        let _ = app.fail_transfer(&transfer.id, &error.to_string());
        return core_error_http(&error);
    }
    if let Err(error) = app.complete_transfer(&transfer.id, bytes.len() as u64, bytes.len() as u64)
    {
        let _ = app.fail_transfer(&transfer.id, &error.to_string());
        return core_error_http(&error);
    }
    if resolution_selected.is_some() {
        let mut resolutions = app.resolutions.lock().unwrap().clone();
        resolutions
            .selected
            .insert(safe_path.clone(), record.record_id.clone());
        if let Err(error) = app.save_resolutions(&resolutions) {
            return core_error_http(&error);
        }
        *app.resolutions.lock().unwrap() = resolutions;
    }
    let body = PublishResponse {
        record_id: record.record_id.clone(),
        relative_path: record.relative_path.clone(),
        path: record.relative_path.clone(),
        parent_record_id: record.parent_record_id.clone(),
        sha256: record.sha256.clone(),
        size: record.size,
        record_name: record.record_name(),
        content_name: record.content_name(),
    };
    let mut catalog_fields = Map::new();
    catalog_fields.insert("path".into(), json!(record.relative_path));
    catalog_fields.insert("relative_path".into(), json!(record.relative_path));
    catalog_fields.insert("record_id".into(), json!(record.record_id));
    catalog_fields.insert("action".into(), json!("published"));
    catalog_fields.insert("sha256".into(), json!(record.sha256));
    catalog_fields.insert("size".into(), json!(record.size));
    if let Err(error) = app.emit(EventType::CatalogUpdated, catalog_fields) {
        return core_error_http(&error);
    }
    let cfg = app.config();
    let entry = app.entry_for_record(&record, cfg.as_ref(), None);
    let mut entry_fields = Map::new();
    entry_fields.insert("path".into(), json!(record.relative_path));
    entry_fields.insert("relative_path".into(), json!(record.relative_path));
    entry_fields.insert("record_id".into(), json!(record.record_id));
    entry_fields.insert("state".into(), json!(entry.state));
    entry_fields.insert("size".into(), json!(record.size));
    entry_fields.insert("pinned".into(), json!(false));
    if let Err(error) = app.emit(EventType::EntryStateChanged, entry_fields) {
        return core_error_http(&error);
    }
    let value = serde_json::to_value(body).unwrap_or_else(|_| json!({}));
    HttpResponse::json(200, "OK", &value)
}

fn resolve_conflict(app: &DaemonApp, raw_path: &str, request: &HttpRequest) -> HttpResponse {
    let path = percent_decode(raw_path);
    if path.is_empty() {
        return json_error(404, error_codes::NOT_FOUND, "conflict not found", false);
    }
    let parsed: ResolveRequest = match serde_json::from_slice(&request.body) {
        Ok(value) => value,
        Err(_) => {
            return json_error(
                400,
                error_codes::VALIDATION_FAILED,
                "resolve request must include choice keep_local, keep_remote, or keep_both",
                false,
            )
        }
    };
    let safe_path = match validate_logical_path(&path) {
        Ok(value) => value,
        Err(error) => {
            if error.python_name() == "UnsafePathError" || error.python_name() == "ValueError" {
                return json_error(
                    400,
                    error_codes::VALIDATION_FAILED,
                    error.to_string(),
                    false,
                );
            }
            return core_error_http(&error);
        }
    };
    // Conflicts mutate catalog-facing resolutions and emit catalog events;
    // serialize with publish and snapshot so each observer sees a consistent
    // ordering of state and event ids.
    let _guard = app.version_lock.lock().unwrap();
    let cfg = app.config();
    let records = match app.raw_records() {
        Ok(records) => records,
        Err(error) => return core_error_http(&error),
    };
    let folded_target = fold_path(&safe_path);
    let mut matching: Vec<VersionRecord> = Vec::new();
    for record in &records {
        if fold_path(&record.relative_path) == folded_target {
            if record.relative_path != safe_path {
                return json_error(
                    400,
                    error_codes::VALIDATION_FAILED,
                    "versioned paths collide case-insensitively across roots",
                    false,
                );
            }
            matching.push(record.clone());
        }
    }
    if matching.is_empty() {
        return json_error(
            404,
            error_codes::NOT_FOUND,
            "conflict path not found",
            false,
        );
    }
    if app
        .resolutions
        .lock()
        .unwrap()
        .selected
        .contains_key(&safe_path)
    {
        return json_error(
            404,
            error_codes::NOT_FOUND,
            "no unresolved conflict exists for this path",
            false,
        );
    }
    let head_list = match heads(&matching) {
        Ok(value) => value,
        Err(error) => return core_error_http(&error),
    };
    if head_list.len() <= 1 {
        return json_error(
            404,
            error_codes::NOT_FOUND,
            "no unresolved conflict exists for this path",
            false,
        );
    }
    let mut sorted_heads = head_list.clone();
    sorted_heads.sort_by(|left, right| left.record_id.cmp(&right.record_id));
    let sync_root = app.effective_sync_root(cfg.as_ref());
    let mut local_path = sync_root.clone();
    for segment in safe_path.split('/') {
        local_path.push(segment);
    }
    let local_hash = fs::read(&local_path)
        .ok()
        .map(|data| (sha256_bytes(&data), data.len() as i64));
    let local_match = local_hash.as_ref().and_then(|(hash, size)| {
        sorted_heads
            .iter()
            .find(|head| head.sha256 == *hash && head.size == *size)
            .map(|head| head.record_id.clone())
    });
    let selected = match parsed.choice {
        ResolveChoice::KeepLocal => local_match
            .clone()
            .unwrap_or_else(|| sorted_heads[0].record_id.clone()),
        ResolveChoice::KeepRemote => sorted_heads
            .iter()
            .rev()
            .find(|head| Some(&head.record_id) != local_match.as_ref())
            .map(|head| head.record_id.clone())
            .unwrap_or_else(|| sorted_heads[sorted_heads.len() - 1].record_id.clone()),
        ResolveChoice::KeepBoth => local_match
            .clone()
            .unwrap_or_else(|| sorted_heads[sorted_heads.len() - 1].record_id.clone()),
    };
    let mut copies: Vec<String> = Vec::new();
    if matches!(parsed.choice, ResolveChoice::KeepBoth) {
        for head in &sorted_heads {
            let copy_path = match conflict_copy_path(&head.relative_path, &head.record_id) {
                Ok(value) => value,
                Err(error) => return core_error_http(&error),
            };
            let mut destination = sync_root.clone();
            for segment in copy_path.split('/') {
                destination.push(segment);
            }
            if destination.is_file() {
                if let Ok(existing) = fs::read(&destination) {
                    if sha256_bytes(&existing) == head.sha256 && existing.len() as i64 == head.size
                    {
                        copies.push(copy_path);
                        continue;
                    }
                }
            }
            // Reuse the local working copy when its bytes already match this
            // head; remote blob reads are slow and can outlive GUI timeouts.
            let content = if local_hash
                .as_ref()
                .map(|(hash, size)| *hash == head.sha256 && *size == head.size)
                .unwrap_or(false)
            {
                match fs::read(&local_path) {
                    Ok(bytes) => bytes,
                    Err(error) => return core_error_http(&CoreError::from(error)),
                }
            } else {
                match app.read_version_bytes(&head.record_id) {
                    Ok((_, content)) => content,
                    Err(error) => return core_error_http(&error),
                }
            };
            if let Some(parent) = destination.parent() {
                if let Err(error) = fs::create_dir_all(parent) {
                    return core_error_http(&CoreError::from(error));
                }
            }
            let mut endpoint = FilesystemEndpoint::new(&sync_root);
            if let Err(error) = crate::versioned::SyncEndpoint::write_bytes(
                &mut endpoint,
                &copy_path,
                &content,
                None,
            ) {
                return core_error_http(&error);
            }
            copies.push(copy_path);
        }
    }
    let mut resolutions = app.resolutions.lock().unwrap().clone();
    resolutions
        .selected
        .insert(safe_path.clone(), selected.clone());
    if let Err(error) = app.save_resolutions(&resolutions) {
        return core_error_http(&error);
    }
    *app.resolutions.lock().unwrap() = resolutions;
    let mut resolved_fields = Map::new();
    resolved_fields.insert("path".into(), json!(safe_path));
    resolved_fields.insert("relative_path".into(), json!(safe_path));
    resolved_fields.insert("selected_record_id".into(), json!(selected));
    resolved_fields.insert("choice".into(), json!(parsed.choice));
    resolved_fields.insert("copies".into(), json!(copies));
    if let Err(error) = app.emit(EventType::ConflictResolved, resolved_fields) {
        return core_error_http(&error);
    }
    let mut catalog_fields = Map::new();
    catalog_fields.insert("path".into(), json!(safe_path));
    catalog_fields.insert("relative_path".into(), json!(safe_path));
    catalog_fields.insert("record_id".into(), json!(selected));
    catalog_fields.insert("action".into(), json!("conflict_resolved"));
    if let Err(error) = app.emit(EventType::CatalogUpdated, catalog_fields) {
        return core_error_http(&error);
    }
    let selected_state = matching
        .iter()
        .find(|record| record.record_id == selected)
        .map(|record| app.entry_for_record(record, cfg.as_ref(), None).state)
        .unwrap_or(EntryState::OnlineOnly);
    let mut entry_fields = Map::new();
    entry_fields.insert("path".into(), json!(safe_path));
    entry_fields.insert("relative_path".into(), json!(safe_path));
    entry_fields.insert("state".into(), json!(selected_state));
    entry_fields.insert("record_id".into(), json!(selected));
    if let Err(error) = app.emit(EventType::EntryStateChanged, entry_fields) {
        return core_error_http(&error);
    }
    let body = ResolveResponse {
        path: safe_path,
        choice: parsed.choice,
        selected_record_id: selected,
        copies,
        resolved: true,
    };
    let value = serde_json::to_value(body).unwrap_or_else(|_| json!({}));
    HttpResponse::json(200, "OK", &value)
}

fn response_settings(app: &DaemonApp, method: &str, request: &HttpRequest) -> HttpResponse {
    if method == "GET" {
        let cfg = app.config();
        let current = {
            let mut settings = app.settings.lock().unwrap().clone();
            if settings.sync_root.is_empty() {
                settings.sync_root = app.sync_root_setting(cfg.as_ref());
            }
            settings
        };
        let value = serde_json::to_value(current).unwrap_or_else(|_| json!({}));
        return HttpResponse::json(200, "OK", &value);
    }
    if method != "PUT" {
        return json_error(
            405,
            error_codes::VALIDATION_FAILED,
            "method not allowed",
            false,
        );
    }
    let parsed: Value = match serde_json::from_slice(&request.body) {
        Ok(value) => value,
        Err(_) => {
            return json_error(
                400,
                error_codes::VALIDATION_FAILED,
                "settings request must be a JSON object",
                false,
            )
        }
    };
    let Some(object) = parsed.as_object() else {
        return json_error(
            400,
            error_codes::VALIDATION_FAILED,
            "settings request must be a JSON object",
            false,
        );
    };
    for key in object.keys() {
        if !matches!(
            key.as_str(),
            "sync_root" | "autostart" | "catalog_refresh_secs"
        ) {
            return json_error(
                400,
                error_codes::VALIDATION_FAILED,
                format!("unsupported settings field: {key}"),
                false,
            );
        }
    }
    let update: SettingsUpdate = match serde_json::from_value(parsed) {
        Ok(value) => value,
        Err(_) => {
            return json_error(
                400,
                error_codes::VALIDATION_FAILED,
                "settings fields have invalid types",
                false,
            )
        }
    };
    if let Some(root) = &update.sync_root {
        if root.trim().is_empty() || root.contains('\0') {
            return json_error(
                400,
                error_codes::VALIDATION_FAILED,
                "sync_root must be a non-empty path",
                false,
            );
        }
    }
    if let Some(refresh) = update.catalog_refresh_secs {
        if !(1..=86_400).contains(&refresh) {
            return json_error(
                400,
                error_codes::VALIDATION_FAILED,
                "catalog_refresh_secs must be between 1 and 86400",
                false,
            );
        }
    }
    let cfg = app.config();
    let mut next = app.settings.lock().unwrap().clone();
    if next.sync_root.is_empty() {
        next.sync_root = app.sync_root_setting(cfg.as_ref());
    }
    if let Some(root) = update.sync_root {
        next.sync_root = root;
    }
    if let Some(autostart) = update.autostart {
        next.autostart = autostart;
    }
    if let Some(refresh) = update.catalog_refresh_secs {
        next.catalog_refresh_secs = refresh;
    }
    let value = match serde_json::to_value(&next) {
        Ok(value) => value,
        Err(error) => return core_error_http(&CoreError::runtime(error.to_string())),
    };
    if let Err(error) = write_json_atomic(&settings_path(&app.data_dir), &value, false) {
        return core_error_http(&error);
    }
    *app.settings.lock().unwrap() = next.clone();
    let mut fields = Map::new();
    fields.insert("settings".into(), value.clone());
    fields.insert("sync_root".into(), json!(next.sync_root));
    fields.insert("autostart".into(), json!(next.autostart));
    fields.insert(
        "catalog_refresh_secs".into(),
        json!(next.catalog_refresh_secs),
    );
    if let Err(error) = app.emit(EventType::SettingsChanged, fields) {
        return core_error_http(&error);
    }
    HttpResponse::json(200, "OK", &value)
}

fn response_shutdown(app: &DaemonApp) -> HttpResponse {
    // Accept first, drain afterwards: the handler acknowledges with 202 and
    // the daemon's accept loop/connection drain flushes this response before
    // exiting. The background sync loop is never interrupted mid-cycle (it
    // holds `version_lock`); it only observes shutdown before starting a new
    // cycle or during its interval wait.
    app.begin_shutdown();
    HttpResponse::json(
        202,
        "Accepted",
        &serde_json::to_value(ShutdownResponse::accepted()).unwrap_or_else(|_| json!({})),
    )
}

fn response_pause(app: &DaemonApp, paused: bool) -> HttpResponse {
    // Pause/resume is a barrier against the background sync loop: once this
    // request returns, no cycle started before the state change can still be
    // running. Taking the version lock before persisting closes the window
    // where a cycle observes `paused == false` just as pause is requested.
    let _cycle_guard = app.version_lock.lock().unwrap();
    if let Err(error) = write_json_atomic(
        &pause_path(&app.data_dir),
        &json!({"paused": paused}),
        false,
    ) {
        return core_error_http(&error);
    }
    app.paused.store(paused, Ordering::SeqCst);
    let event_type = if paused {
        EventType::SyncPaused
    } else {
        EventType::SyncResumed
    };
    let mut fields = Map::new();
    fields.insert("paused".into(), json!(paused));
    if let Err(error) = app.emit(event_type, fields) {
        return core_error_http(&error);
    }
    HttpResponse::json(200, "OK", &json!({"paused": paused}))
}

fn response_cancel_transfer(app: &DaemonApp, id: &str) -> HttpResponse {
    let id = percent_decode(id);
    let mut transfers = app.transfers.lock().unwrap();
    if let Some(position) = transfers.iter().position(|item| item.id == id) {
        transfers.remove(position);
        drop(transfers);
        let _ = app.emit(EventType::TransferFailed, {
            let mut fields = Map::new();
            fields.insert("id".into(), json!(id));
            fields.insert("state".into(), json!("cancelled"));
            fields
        });
        return HttpResponse::json(
            200,
            "OK",
            &json!({"id": id, "cancelled": true, "state": "cancelled"}),
        );
    }
    json_error(404, error_codes::NOT_FOUND, "transfer not found", false)
}

fn response_snapshot(app: &DaemonApp) -> HttpResponse {
    match app.snapshot() {
        Ok(snapshot) => {
            let value = serde_json::to_value(snapshot).unwrap_or_else(|_| json!({}));
            HttpResponse::json(200, "OK", &value)
        }
        Err(error) => core_error_http(&error),
    }
}

fn event_wire_json(envelope: &EventEnvelope) -> Value {
    let extra = envelope.data.as_object().cloned().unwrap_or_default();
    let mut object = Map::new();
    object.insert("id".into(), json!(envelope.id));
    object.insert("type".into(), json!(envelope.event_type.as_str()));
    object.insert("timestamp".into(), json!(envelope.timestamp));
    object.insert("data".into(), Value::Object(extra.clone()));
    for (key, value) in extra {
        if !matches!(key.as_str(), "id" | "type" | "timestamp" | "data") {
            object.insert(key, value);
        }
    }
    Value::Object(object)
}

fn envelope_from_stored(stored: &StoredEvent) -> Option<EventEnvelope> {
    let event_type: EventType = serde_json::from_value(json!(stored.event_type)).ok()?;
    let extra = stored.payload.as_object().cloned().unwrap_or_default();
    let mut data = extra.clone();
    data.insert("id".into(), json!(stored.id));
    data.insert("type".into(), json!(stored.event_type));
    data.insert("timestamp".into(), json!(stored.created_at));
    Some(EventEnvelope {
        id: stored.id,
        event_type,
        timestamp: stored.created_at,
        data: Value::Object(data),
    })
}

struct SsePreparation {
    scope: EventScope,
    replay: Vec<StoredEvent>,
    baseline: u64,
    receiver: broadcast::Receiver<EventEnvelope>,
}

fn prepare_sse(app: &DaemonApp, request: &HttpRequest) -> Result<SsePreparation, HttpResponse> {
    let scope = match query_value(&request.query, "scope").as_deref() {
        None | Some("") | Some("gui") => EventScope::Gui,
        Some("catalog") => EventScope::Catalog,
        Some(_) => {
            return Err(json_error(
                400,
                error_codes::VALIDATION_FAILED,
                "scope must be gui or catalog",
                false,
            ))
        }
    };
    let since = match query_value(&request.query, "since") {
        None => None,
        Some(value) if value.is_empty() => None,
        Some(value) => match value.parse::<u64>() {
            Ok(parsed) => Some(parsed),
            Err(_) => {
                return Err(json_error(
                    400,
                    error_codes::VALIDATION_FAILED,
                    "since must be a non-negative integer event id",
                    false,
                ))
            }
        },
    };
    // Subscribe before reading the replay window so no event can fall between
    // the replay and the live broadcast stream. Reading replay + baseline while
    // holding the same events mutex guarantees the baseline matches the exact
    // set of persisted rows included in the replay.
    let receiver = app.bus.subscribe();
    let (replay, baseline) = {
        let events = app.events.lock().unwrap();
        match since {
            None => {
                let baseline = events.last_id().map_err(|error| core_error_http(&error))?;
                (Vec::new(), baseline)
            }
            Some(since) => {
                let current_last = events.last_id().map_err(|error| core_error_http(&error))?;
                let replay = events
                    .after(Some(since))
                    .map_err(|error| core_error_http(&error))?;
                // A cursor beyond the current tail (e.g. from a reset state
                // database) must not suppress every future event. Clamp the
                // live watermark to the actual tail id.
                let baseline = replay
                    .last()
                    .map(|row| row.id)
                    .unwrap_or(since.min(current_last));
                (replay, baseline)
            }
        }
    };
    Ok(SsePreparation {
        scope,
        replay,
        baseline,
        receiver,
    })
}

async fn stream_sse(app: Arc<DaemonApp>, prepared: SsePreparation, stream: TcpStream) {
    let SsePreparation {
        scope,
        replay,
        baseline,
        mut receiver,
    } = prepared;
    let (mut reader, mut writer) = stream.into_split();
    let headers = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nX-Contract-Version: {}\r\nConnection: close\r\n\r\n",
        CONTRACT_VERSION
    );
    if writer.write_all(headers.as_bytes()).await.is_err() {
        return;
    }
    let mut last_sent = baseline;
    for stored in &replay {
        last_sent = last_sent.max(stored.id);
        let Some(envelope) = envelope_from_stored(stored) else {
            continue;
        };
        if !envelope.event_type.included_in_scope(&scope) {
            continue;
        }
        let frame = format!(
            "id: {}\nevent: {}\ndata: {}\n\n",
            envelope.id,
            envelope.event_type.as_str(),
            event_wire_json(&envelope)
        );
        if writer.write_all(frame.as_bytes()).await.is_err() {
            return;
        }
    }
    if writer.flush().await.is_err() {
        return;
    }
    let mut read_buffer = [0u8; 128];
    let mut shutdown_rx = app.shutdown_tx.subscribe();
    if *shutdown_rx.borrow() {
        return;
    }
    loop {
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => break,
            message = receiver.recv() => {
                match message {
                    Ok(envelope) => {
                        if envelope.id <= last_sent {
                            continue;
                        }
                        last_sent = envelope.id;
                        if !envelope.event_type.included_in_scope(&scope) {
                            continue;
                        }
                        let frame = format!(
                            "id: {}\nevent: {}\ndata: {}\n\n",
                            envelope.id,
                            envelope.event_type.as_str(),
                            event_wire_json(&envelope)
                        );
                        if writer.write_all(frame.as_bytes()).await.is_err() {
                            break;
                        }
                        if writer.flush().await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        let rows = {
                            let events = app.events.lock().unwrap();
                            events.after(Some(last_sent))
                        };
                        if let Ok(rows) = rows {
                            for stored in rows {
                                last_sent = last_sent.max(stored.id);
                                let Some(envelope) = envelope_from_stored(&stored) else { continue; };
                                if !envelope.event_type.included_in_scope(&scope) {
                                    continue;
                                }
                                let frame = format!(
                                    "id: {}\nevent: {}\ndata: {}\n\n",
                                    envelope.id,
                                    envelope.event_type.as_str(),
                                    event_wire_json(&envelope)
                                );
                                if writer.write_all(frame.as_bytes()).await.is_err() {
                                    return;
                                }
                            }
                            if writer.flush().await.is_err() {
                                return;
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            read = reader.read(&mut read_buffer) => {
                match read {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
            _ = tokio::time::sleep(Duration::from_secs(15)) => {
                if writer.write_all(b": keep-alive\n\n").await.is_err() {
                    break;
                }
                if writer.flush().await.is_err() {
                    break;
                }
            }
        }
    }
}

async fn route_request(app: Arc<DaemonApp>, request: HttpRequest, mut stream: TcpStream) {
    if let Err(response) = negotiate_version(&request) {
        write_response(&mut stream, response).await;
        return;
    }
    let is_health = request.method == "GET" && request.path == "/health";
    if is_health {
        let response = response_health(&app);
        write_response(&mut stream, response).await;
        return;
    }
    if let Err(response) = authorize(&app, &request) {
        write_response(&mut stream, response).await;
        return;
    }
    if !app.ready.load(Ordering::SeqCst) {
        let response = json_error(
            503,
            error_codes::DAEMON_STARTING,
            "daemon is starting",
            true,
        );
        write_response(&mut stream, response).await;
        return;
    }
    let method = request.method.as_str();
    let path = request.path.as_str();
    let response = match (method, path) {
        ("GET", "/state/events") => match prepare_sse(&app, &request) {
            Ok(prepared) => {
                stream_sse(app.clone(), prepared, stream).await;
                return;
            }
            Err(response) => response,
        },
        ("GET", "/account") => response_account(&app),
        ("POST", "/login") => response_login(&app, &request).await,
        ("POST", "/logout") => response_logout(&app),
        ("GET", "/onboarding/state") => response_onboarding_state(&app),
        ("POST", "/onboarding/notice/ack") => response_onboarding_notice_ack(&app, &request),
        ("POST", "/server/probe") => response_server_probe(&app, &request),
        ("POST", "/server/trust") => response_server_trust(&app, &request),
        ("GET", "/server/certificate") => response_server_certificate(&app),
        ("GET", "/libraries") | ("GET", "/remote/libraries") | ("GET", "/onboarding/libraries") => {
            response_libraries(&app)
        }
        ("GET", "/folders") | ("GET", "/remote/folders") | ("GET", "/onboarding/children") => {
            response_folders(&app, &request)
        }
        ("POST", "/sync-root/probe")
        | ("POST", "/sync-roots/probe")
        | ("POST", "/sync-root/probe-candidate")
        | ("POST", "/onboarding/root/probe") => response_sync_root_probe(&app, &request),
        ("POST", "/sync-root/probe-docid")
        | ("POST", "/sync-roots/probe-docid")
        | ("POST", "/sync-root/probe-by-docid") => response_sync_root_probe_docid(&app, &request),
        ("POST", "/sync-root/create")
        | ("POST", "/sync-roots/create")
        | ("POST", "/sync-root/create-dedicated")
        | ("POST", "/onboarding/root/create") => response_sync_root_create(&app, &request),
        ("POST", "/sync-root/bind")
        | ("POST", "/sync-roots/bind")
        | ("POST", "/sync-root/bind-dedicated")
        | ("POST", "/onboarding/root/bind-by-docid") => response_sync_root_bind(&app, &request),
        ("GET", "/catalog") => response_catalog(&app),
        ("GET", "/diagnostics") => HttpResponse::json(200, "OK", &app.diagnostics()),
        ("GET", "/settings") | ("PUT", "/settings") => response_settings(&app, method, &request),
        ("POST", "/sync/pause") => response_pause(&app, true),
        ("POST", "/sync/resume") => response_pause(&app, false),
        ("POST", "/shutdown") => response_shutdown(&app),
        ("GET", "/state/snapshot") => response_snapshot(&app),
        ("GET", "/contract/schema") => {
            HttpResponse::json(200, "OK", &crate::contract::schema_document())
        }
        ("POST", "/publish") => response_publish(&app, &request),
        ("GET", "/health") => response_health(&app),
        ("GET", _) if path.starts_with("/blob/") => {
            let record_id = percent_decode(&path["/blob/".len()..]);
            response_blob(&app, &record_id)
        }
        ("POST", _) if path.starts_with("/conflicts/") && path.ends_with("/resolve") => {
            let inner = &path["/conflicts/".len()..path.len() - "/resolve".len()];
            resolve_conflict(&app, inner, &request)
        }
        ("POST", _) if path.starts_with("/transfers/") && path.ends_with("/cancel") => {
            let inner = &path["/transfers/".len()..path.len() - "/cancel".len()];
            response_cancel_transfer(&app, inner)
        }
        _ => {
            let known_paths = [
                "/health",
                "/account",
                "/login",
                "/logout",
                "/catalog",
                "/diagnostics",
                "/settings",
                "/sync/pause",
                "/sync/resume",
                "/state/snapshot",
                "/state/events",
                "/contract/schema",
                "/publish",
                "/shutdown",
                "/onboarding/state",
                "/onboarding/notice/ack",
                "/server/probe",
                "/server/trust",
                "/server/certificate",
                "/libraries",
                "/onboarding/libraries",
                "/folders",
                "/onboarding/children",
                "/sync-root/probe",
                "/onboarding/root/probe",
                "/sync-roots/probe",
                "/sync-root/probe-docid",
                "/sync-roots/probe-docid",
                "/sync-root/create",
                "/sync-roots/create",
                "/onboarding/root/create",
                "/sync-root/bind",
                "/sync-roots/bind",
                "/onboarding/root/bind-by-docid",
            ];
            let path_known = known_paths.contains(&path)
                || path.starts_with("/blob/")
                || (path.starts_with("/conflicts/") && path.ends_with("/resolve"))
                || (path.starts_with("/transfers/") && path.ends_with("/cancel"));
            if path_known {
                json_error(
                    405,
                    error_codes::VALIDATION_FAILED,
                    "method not allowed for this endpoint",
                    false,
                )
            } else {
                json_error(404, error_codes::NOT_FOUND, "endpoint not found", false)
            }
        }
    };
    write_response(&mut stream, response).await;
}

async fn handle_connection(app: Arc<DaemonApp>, mut stream: TcpStream) {
    let request = match read_http_request(&mut stream).await {
        Ok(request) => request,
        Err(message) => {
            // Only respond when the stream may still be usable.
            let _ = write_response(
                &mut stream,
                json_error(400, error_codes::VALIDATION_FAILED, message, false),
            )
            .await;
            return;
        }
    };
    let _ = &request.target;
    route_request(app, request, stream).await;
}

// ---------------------------------------------------------------------------
// Daemon startup
// ---------------------------------------------------------------------------

pub struct DaemonSettings {
    pub config_path: Option<PathBuf>,
    pub host: String,
    pub port: Option<u16>,
    pub data_dir: Option<PathBuf>,
    pub token_file: Option<PathBuf>,
    pub local_version_root: Option<PathBuf>,
    pub state_db: Option<PathBuf>,
}

fn resolve_port(explicit: Option<u16>) -> CoreResult<u16> {
    if let Some(port) = explicit {
        return Ok(port);
    }
    if let Some(value) = env_nonempty("ANYSHARE_CORE_PORT") {
        return value
            .trim()
            .parse::<u16>()
            .map_err(|_| CoreError::value("ANYSHARE_CORE_PORT must be a valid port number"));
    }
    Ok(DEFAULT_PORT)
}

fn validate_loopback_host(host: &str) -> CoreResult<String> {
    let trimmed = host.trim();
    let normalized = match trimmed {
        "127.0.0.1" | "localhost" => "127.0.0.1",
        "::1" => "::1",
        _ => {
            return Err(CoreError::value(
                "daemon must bind to the loopback interface (127.0.0.1 or ::1)",
            ))
        }
    };
    Ok(normalized.to_string())
}

impl DaemonApp {
    fn run_sync_cycle(
        cfg: UserConfig,
        local_root: PathBuf,
        state_path: PathBuf,
        data_dir: PathBuf,
        password: Option<String>,
    ) -> CoreResult<DaemonSyncOutcome> {
        let versioned = cfg.sync_mode == "versioned";
        let max_file_bytes = (cfg.max_file_mib.max(1) as u64) * 1024 * 1024;
        let endpoint = Self::remote_endpoint(cfg, data_dir, password)?;
        let local = FilesystemEndpoint::with_max_file_bytes(&local_root, Some(max_file_bytes))?;
        let state = SyncState::new(&state_path)?;
        if versioned {
            let intents =
                VersionPublishIntents::new(&state, local.identity(), endpoint.identity())?;
            let mut engine =
                VersionSyncEngine::new(local, VersionStore::new(endpoint), Some(state));
            let result = engine.sync_once(crate::versioned::SyncOptions {
                preserve_conflicts: true,
                isolate_failures: true,
                intents: Some(&intents),
                ..Default::default()
            })?;
            Ok(DaemonSyncOutcome::Versioned(result))
        } else {
            VersionStore::new(endpoint.clone()).assert_direct_mode_compatible()?;
            let mut engine = SyncEngine::new(local, endpoint, state)?;
            Ok(DaemonSyncOutcome::Direct(engine.sync_once()?))
        }
    }
}

enum DaemonSyncOutcome {
    Versioned(crate::versioned::VersionSyncCycleResult),
    Direct(crate::engine::SyncCycleResult),
}

fn sync_loop_interval(app: &DaemonApp) -> Duration {
    if let Some(ms) = env_nonempty("ANYSHARE_CORE_SYNC_INTERVAL_MS")
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|value| *value > 0)
    {
        return Duration::from_millis(ms);
    }
    let secs = app.settings.lock().unwrap().catalog_refresh_secs.max(1);
    Duration::from_secs(secs)
}

fn sync_local_size(local_root: &Path, relative_path: &str) -> u64 {
    let mut path = local_root.to_path_buf();
    for segment in relative_path.split('/') {
        path.push(segment);
    }
    fs::metadata(path).map(|meta| meta.len()).unwrap_or(0)
}

fn emit_sync_transfer(
    app: &DaemonApp,
    local_root: &Path,
    path: &str,
    direction: TransferDirection,
    failed: Option<&str>,
) {
    let size = sync_local_size(local_root, path);
    let Ok(transfer) = app.start_transfer(path, direction, size) else {
        return;
    };
    if let Some(message) = failed {
        let _ = app.progress_transfer(&transfer.id, 0, size);
        let _ = app.fail_transfer(&transfer.id, message);
        return;
    }
    let _ = app.progress_transfer(&transfer.id, size, size);
    let _ = app.complete_transfer(&transfer.id, size, size);
}

fn emit_sync_outcome(app: &DaemonApp, local_root: &Path, outcome: &DaemonSyncOutcome) {
    let (downloaded, uploaded, conflicts, failed) = match outcome {
        DaemonSyncOutcome::Versioned(result) => (
            result.downloaded.clone(),
            result.published.clone(),
            result.conflicts.clone(),
            result.failed.clone(),
        ),
        DaemonSyncOutcome::Direct(result) => (
            result.downloaded.clone(),
            result.uploaded.clone(),
            result
                .new_conflicts
                .iter()
                .chain(result.frozen_conflicts.iter())
                .cloned()
                .collect(),
            Vec::new(),
        ),
    };
    for path in &downloaded {
        let mut fields = Map::new();
        fields.insert("path".into(), json!(path));
        fields.insert("relative_path".into(), json!(path));
        fields.insert("action".into(), json!("downloaded"));
        let _ = app.emit(EventType::CatalogUpdated, fields);
        let mut fields = Map::new();
        fields.insert("path".into(), json!(path));
        fields.insert("relative_path".into(), json!(path));
        fields.insert("state".into(), json!("downloaded"));
        let _ = app.emit(EventType::EntryStateChanged, fields);
        emit_sync_transfer(app, local_root, path, TransferDirection::Download, None);
    }
    for path in &uploaded {
        let mut fields = Map::new();
        fields.insert("path".into(), json!(path));
        fields.insert("relative_path".into(), json!(path));
        fields.insert("action".into(), json!("uploaded"));
        let _ = app.emit(EventType::CatalogUpdated, fields);
        let mut fields = Map::new();
        fields.insert("path".into(), json!(path));
        fields.insert("relative_path".into(), json!(path));
        fields.insert("state".into(), json!("downloaded"));
        let _ = app.emit(EventType::EntryStateChanged, fields);
        emit_sync_transfer(app, local_root, path, TransferDirection::Upload, None);
    }
    let selected_resolutions = app.resolutions.lock().unwrap().selected.clone();
    for path in conflicts
        .iter()
        .filter(|path| !selected_resolutions.contains_key(*path))
    {
        let mut fields = Map::new();
        fields.insert("path".into(), json!(path));
        fields.insert("relative_path".into(), json!(path));
        let _ = app.emit(EventType::ConflictDetected, fields);
    }
    for (path, message) in &failed {
        let mut fields = Map::new();
        fields.insert("path".into(), json!(path));
        fields.insert("relative_path".into(), json!(path));
        fields.insert("error".into(), json!(message));
        let _ = app.emit(EventType::ErrorRaised, fields);
        emit_sync_transfer(
            app,
            local_root,
            path,
            TransferDirection::Upload,
            Some(message),
        );
    }
}

fn contract_schema_self_check() -> bool {
    let schema = crate::contract::schema_document();
    let Some(defs) = schema.get("$defs").and_then(Value::as_object) else {
        return false;
    };
    let expected_states: Vec<Value> = ALL_ENTRY_STATES
        .iter()
        .filter_map(|state| serde_json::to_value(state).ok())
        .collect();
    let states_match = defs
        .get("EntryState")
        .and_then(|def| def.get("enum"))
        .and_then(Value::as_array)
        .map(|values| values == &expected_states)
        .unwrap_or(false);
    let expected_events: Vec<Value> = ALL_EVENT_TYPES
        .iter()
        .map(|event| json!(event.as_str()))
        .collect();
    let events_match =
        schema.get("event_types").and_then(Value::as_array) == Some(&expected_events);
    let empty_catalog = crate::contract::CatalogResponse::empty();
    let Ok(catalog_value) = serde_json::to_value(&empty_catalog) else {
        return false;
    };
    let Some(actual_fields) = catalog_value.as_object() else {
        return false;
    };
    let required = defs
        .get("CatalogResponse")
        .and_then(|def| def.get("required"))
        .and_then(Value::as_array);
    let catalog_fields_match = required
        .map(|fields| {
            fields
                .iter()
                .filter_map(Value::as_str)
                .all(|field| actual_fields.contains_key(field))
                && fields.len() == actual_fields.len()
        })
        .unwrap_or(false)
        && defs
            .get("CatalogResponse")
            .and_then(|def| def.pointer("/properties/schema/const"))
            .and_then(Value::as_str)
            == Some(VERSION_CATALOG_SCHEMA);
    states_match && events_match && catalog_fields_match
}

fn spawn_sync_loop(app: Arc<DaemonApp>) {
    if env_nonempty("ANYSHARE_CORE_DISABLE_SYNC_LOOP").is_some() {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("anyshare-sync-loop".to_string())
        .spawn(move || loop {
            let interval = sync_loop_interval(&app);
            // Wait out the poll interval, but wake immediately on shutdown so
            // the daemon never lingers for a full interval before draining.
            if app.shutdown.wait_timeout(interval) {
                break;
            }
            if app.paused.load(Ordering::SeqCst) {
                continue;
            }
            // Deterministic test seam: hold `version_lock` for a bounded time
            // to simulate an in-flight sync cycle so integration tests can
            // prove `POST /shutdown` drains before exiting. Never active in
            // production (requires the test-only env var).
            if let Some(hold_ms) = env_nonempty("ANYSHARE_CORE_TEST_SYNC_HOLD_MS")
                .and_then(|value| value.trim().parse::<u64>().ok())
                .filter(|value| *value > 0)
            {
                let _guard = app.version_lock.lock().unwrap();
                if app.shutdown.is_requested() {
                    break;
                }
                let marker = app.data_dir.join("sync-cycle-started");
                if let Ok(mut file) = fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&marker)
                {
                    use std::io::Write as _;
                    let _ = writeln!(file, "started");
                }
                std::thread::sleep(Duration::from_millis(hold_ms));
                continue;
            }
            let Some(cfg) = app.remote_config() else {
                continue;
            };
            let _guard = app.version_lock.lock().unwrap();
            if app.shutdown.is_requested() {
                break;
            }
            if app.paused.load(Ordering::SeqCst) {
                continue;
            }
            let local_root = app.effective_sync_root(Some(&cfg));
            if let Err(error) = fs::create_dir_all(&local_root) {
                tracing::warn!("sync loop could not create local root: {error}");
                continue;
            }
            let state_name = if cfg.sync_mode == "versioned" {
                "state.versioned.sqlite3"
            } else {
                "state.sqlite3"
            };
            let state_path = app.data_dir.join(state_name);
            let data_dir = app.data_dir.clone();
            let cycle_root = local_root.clone();
            let password = app.password_for(&cfg);
            let result = DaemonApp::run_sync_cycle(cfg, local_root, state_path, data_dir, password);
            match result {
                Ok(result) => {
                    let changed = {
                        let mut connection = app.connection.lock().unwrap();
                        let previous = *connection;
                        *connection = ConnectionState::Online;
                        previous != ConnectionState::Online
                    };
                    if changed {
                        let mut fields = Map::new();
                        fields.insert("connection".into(), json!("online"));
                        let _ = app.emit(EventType::ConnectionChanged, fields);
                        let mut fields = Map::new();
                        fields.insert("authenticated".into(), json!(true));
                        fields.insert(
                            "account".into(),
                            json!(app.account_response(app.config().as_ref())),
                        );
                        let _ = app.emit(EventType::AccountChanged, fields);
                    }
                    emit_sync_outcome(&app, &cycle_root, &result);
                }
                Err(error) => {
                    let name = error.python_name();
                    let message = error.to_string();
                    let lower = message.to_ascii_lowercase();
                    let is_tls = name.contains("Pin")
                        || name.contains("TLS")
                        || name == "SSLError"
                        || lower.contains("certificate")
                        || lower.contains("pinned tls")
                        || lower.contains("tls handshake");
                    let is_pin_changed =
                        name == "TlsPinChangedError" || name.contains("PinChanged");
                    let is_transport = matches!(
                        name,
                        "ConnectionError"
                            | "ConnectTimeout"
                            | "Timeout"
                            | "TimeoutError"
                            | "RequestException"
                            | "ConnectionRefusedError"
                            | "ConnectionResetError"
                    );
                    let (code, retryable, offline) = if is_pin_changed {
                        (error_codes::TLS_PIN_CHANGED, false, true)
                    } else if is_tls {
                        (error_codes::TLS_PIN_FAILED, false, true)
                    } else if is_transport {
                        (error_codes::ENDPOINT_UNREACHABLE, true, true)
                    } else if name == "UnauthorizedError"
                        || lower.contains("not authenticated")
                        || lower.contains("credentials were rejected")
                        || lower.contains("login failed")
                        || lower.contains("unauthorized")
                    {
                        (error_codes::UNAUTHORIZED, false, false)
                    } else {
                        (error_codes::VALIDATION_FAILED, false, false)
                    };
                    if offline {
                        let mut connection = app.connection.lock().unwrap();
                        let previous = *connection;
                        *connection = ConnectionState::Offline;
                        drop(connection);
                        if previous != ConnectionState::Offline {
                            let mut fields = Map::new();
                            fields.insert("connection".into(), json!("offline"));
                            let _ = app.emit(EventType::ConnectionChanged, fields);
                        }
                    }
                    let _ = app.record_error_event(code, &message, retryable);
                    if is_tls {
                        app.paused.store(true, Ordering::SeqCst);
                    }
                }
            }
        });
}

pub async fn run_daemon(settings: DaemonSettings) -> CoreResult<i32> {
    acquire_mac_app_group_access();
    let host = validate_loopback_host(&settings.host)?;
    let port = resolve_port(settings.port)?;
    let data_dir = settings
        .data_dir
        .or_else(|| env_nonempty("ANYSHARE_CORE_DATA_DIR").map(PathBuf::from))
        .unwrap_or_else(resolve_data_directory);
    let token_file = settings
        .token_file
        .or_else(|| env_nonempty("ANYSHARE_CORE_TOKEN_FILE").map(PathBuf::from))
        .unwrap_or_else(resolve_token_path);
    let env_version_root = env_nonempty("ANYSHARE_CORE_LOCAL_VERSION_ROOT")
        .or_else(|| env_nonempty("ANYSHARE_CORE_VERSION_ROOT"))
        .map(PathBuf::from);
    let local_version_root_explicit =
        settings.local_version_root.is_some() || env_version_root.is_some();
    let version_root = settings
        .local_version_root
        .or(env_version_root)
        .unwrap_or_else(|| resolve_default_version_root(&data_dir));
    // The event store is daemon-owned. Keep it separate from the Python-compatible
    // sync state (`state.sqlite3` / `state.versioned.sqlite3`) so a running daemon
    // does not occupy the database file the sync engine opens.
    let state_db_path = settings
        .state_db
        .or_else(|| env_nonempty("ANYSHARE_CORE_STATE_DB").map(PathBuf::from))
        .unwrap_or_else(|| data_dir.join("events.sqlite3"));
    fs::create_dir_all(&data_dir).map_err(CoreError::from)?;
    fs::create_dir_all(&version_root).map_err(CoreError::from)?;
    if let Some(parent) = state_db_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(CoreError::from)?;
        }
    }
    let events = EventStore::open(&state_db_path)?;
    let cfg = config::load_onboarding_config(settings.config_path.as_deref()).ok();
    let mut initial_settings =
        load_json_file::<Settings>(&settings_path(&data_dir)).unwrap_or_default();
    if initial_settings.sync_root.is_empty() {
        if let Some(cfg) = &cfg {
            initial_settings.sync_root = cfg.local_root.clone();
        }
    }
    if initial_settings.catalog_refresh_secs == 0 {
        initial_settings.catalog_refresh_secs = crate::contract::DEFAULT_CATALOG_REFRESH_SECS;
    }
    let mut initial_session =
        load_json_file::<SessionState>(&session_path(&data_dir)).unwrap_or_default();
    if initial_session.authenticated {
        let matches_config = cfg
            .as_ref()
            .map(|value| {
                initial_session.server_url.as_deref() == Some(value.server_url.as_str())
                    && initial_session
                        .username
                        .as_deref()
                        .map(|name| !name.trim().is_empty())
                        .unwrap_or(false)
                    // Web-oauth sessions only keep the password in memory for
                    // the lifetime of the daemon. Require a fresh login after
                    // restart instead of reporting an authenticated session
                    // that cannot sync.
                    && value.auth_mode != "web-oauth"
            })
            .unwrap_or(false);
        if !matches_config {
            initial_session = SessionState::default();
            let _ = fs::remove_file(session_path(&data_dir));
        }
    }
    let initial_connection = if initial_session.authenticated {
        ConnectionState::Online
    } else {
        ConnectionState::Offline
    };
    let resolutions =
        load_json_file::<Resolutions>(&resolutions_path(&data_dir)).unwrap_or_default();
    let (bus, _) = broadcast::channel(SSE_CHANNEL_CAPACITY);
    let app = Arc::new(DaemonApp {
        config_path: settings.config_path,
        data_dir: data_dir.clone(),
        token_file: token_file.clone(),
        version_root,
        local_version_root_explicit,
        events: Mutex::new(events),
        bus,
        settings: Mutex::new(initial_settings),
        session: Mutex::new(initial_session),
        session_password: Mutex::new(None),
        resolutions: Mutex::new(resolutions),
        token: Mutex::new(String::new()),
        paused: AtomicBool::new(
            load_json_file::<Value>(&pause_path(&data_dir))
                .and_then(|value| value.get("paused").and_then(Value::as_bool))
                .unwrap_or(false),
        ),
        transfers: Mutex::new(Vec::new()),
        connection: Mutex::new(initial_connection),
        version_lock: Mutex::new(()),
        ready: AtomicBool::new(false),
        shutdown: ShutdownState::new(),
        shutdown_tx: watch::channel(false).0,
    });
    install_shutdown_signal_handlers(&app);
    let listener = TcpListener::bind(format!("{}:{}", host, port))
        .await
        .map_err(CoreError::from)?;
    let actual_port = listener.local_addr().map_err(CoreError::from)?.port();
    app.current_token()?;
    spawn_sync_loop(app.clone());
    let port_file = resolve_port_file(&data_dir);
    write_json_atomic(&port_file, &json!(actual_port), false)?;
    // Deterministic test seam: allow tests to observe the contract's
    // `starting` state (health 200 / protected endpoints 503 daemon_starting)
    // while the HTTP listener is already accepting connections. Production
    // daemons (without this env var) become ready immediately.
    let startup_delay_ms = env_nonempty("ANYSHARE_CORE_DAEMON_STARTUP_DELAY_MS")
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|value| *value > 0);
    if let Some(delay_ms) = startup_delay_ms {
        let ready_app = app.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            ready_app.ready.store(true, Ordering::SeqCst);
        });
    } else {
        app.ready.store(true, Ordering::SeqCst);
    }
    tracing::info!(
        port = actual_port,
        "anyshare-core daemon listening on loopback"
    );
    // Deterministic test seam: integration tests that spawn detached daemons
    // can request idle shutdown after their last request. Production daemons
    // (without this env var) stay resident indefinitely.
    let idle_exit_ms = env_nonempty("ANYSHARE_CORE_DAEMON_IDLE_EXIT_MS")
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|value| *value > 0);
    let active_connections = Arc::new(AtomicUsize::new(0));
    let mut shutdown_rx = app.shutdown_tx.subscribe();
    let exit_code = loop {
        if *shutdown_rx.borrow() {
            break 0;
        }
        let accepted = match idle_exit_ms {
            Some(idle_ms) => {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break 0,
                    result = tokio::time::timeout(Duration::from_millis(idle_ms), listener.accept()) => {
                        match result {
                            Ok(result) => Some(result),
                            Err(_) if active_connections.load(Ordering::SeqCst) == 0 => break 0,
                            Err(_) => None,
                        }
                    }
                }
            }
            None => {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break 0,
                    result = listener.accept() => Some(result),
                }
            }
        };
        match accepted {
            Some(Ok((stream, _peer))) => {
                let app = app.clone();
                let active = Arc::clone(&active_connections);
                active.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    handle_connection(app, stream).await;
                    active.fetch_sub(1, Ordering::SeqCst);
                });
            }
            Some(Err(error)) => {
                tracing::warn!("accept failed: {error}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            None => {}
        }
    };
    if app.shutdown.is_requested() {
        // Stop accepting: dropping the listener closes the loopback socket.
        drop(listener);
        // Let in-flight response handlers flush the 202 acknowledgement and
        // open SSE streams observe shutdown and close.
        let connection_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while active_connections.load(Ordering::SeqCst) > 0
            && tokio::time::Instant::now() < connection_deadline
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Drain: a sync cycle holds `version_lock` for its whole duration, so
        // acquiring it (without blocking the async runtime) proves the
        // in-flight cycle has finished. Shutdown was already requested, so the
        // sync loop exits before starting another cycle.
        let sync_deadline = tokio::time::Instant::now() + Duration::from_secs(120);
        let drain_guard = loop {
            match app.version_lock.try_lock() {
                Ok(guard) => break Some(guard),
                Err(std::sync::TryLockError::WouldBlock)
                    if tokio::time::Instant::now() < sync_deadline =>
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(_) => break None,
            }
        };
        if drain_guard.is_none() {
            tracing::warn!("shutdown drain timed out waiting for in-flight sync cycle");
        }
        let _ = fs::remove_file(&port_file);
        drop(drain_guard);
        tracing::info!("anyshare-core daemon shut down cleanly");
    }
    Ok(exit_code)
}

fn install_shutdown_signal_handlers(app: &Arc<DaemonApp>) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let signal_app = Arc::clone(app);
        tokio::spawn(async move {
            let mut terminate = match signal(SignalKind::terminate()) {
                Ok(stream) => stream,
                Err(error) => {
                    tracing::warn!("cannot listen for SIGTERM: {error}");
                    return;
                }
            };
            let mut interrupt = match signal(SignalKind::interrupt()) {
                Ok(stream) => stream,
                Err(error) => {
                    tracing::warn!("cannot listen for SIGINT: {error}");
                    return;
                }
            };
            tokio::select! {
                _ = terminate.recv() => {}
                _ = interrupt.recv() => {}
            }
            signal_app.begin_shutdown();
        });
    }
    #[cfg(windows)]
    {
        let signal_app = Arc::clone(app);
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                signal_app.begin_shutdown();
            }
        });
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = app;
    }
}

/// Helper used by the CLI to reuse the exact legacy doctor JSON shape from the
/// diagnostics endpoint.
pub fn legacy_doctor_report_from_diagnostics(diagnostics: &Value) -> Value {
    let mut object = diagnostics.as_object().cloned().unwrap_or_default();
    for key in [
        "tls",
        "endpoint",
        "bridge",
        "checks",
        "sync_root",
        "local_root_writable",
        "configured",
        "config_error",
        "contract_version",
        "core_version",
    ] {
        object.remove(key);
    }
    Value::Object(object)
}

/// Build the local diagnostics document directly for doctor preflight checks.
pub fn local_doctor_report(config_path: Option<&Path>) -> CoreResult<Value> {
    let cfg = config::load_config(config_path)?;
    let local_root = PathBuf::from(&cfg.local_root);
    let state_path = config::default_state_path(&cfg.sync_mode);
    if local_root == state_path || state_path.starts_with(&local_root) {
        return Err(CoreError::value(
            "state database must be outside the local sync directory",
        ));
    }
    let mut report = cfg.safe_summary();
    let obj = report.as_object_mut().expect("summary is object");
    let cp = config_path
        .map(|p| p.to_path_buf())
        .unwrap_or_else(config::default_config_path);
    obj.insert("config_path".into(), json!(cp.display().to_string()));
    obj.insert("state_path".into(), json!(state_path.display().to_string()));
    obj.insert(
        "log_path".into(),
        json!(config::default_log_path().display().to_string()),
    );
    obj.insert("local_root_exists".into(), json!(local_root.exists()));
    obj.insert("local_root_is_directory".into(), json!(local_root.is_dir()));
    obj.insert("network_checked".into(), json!(false));
    Ok(report)
}

#[cfg(all(test, target_os = "macos"))]
mod mac_token_path_tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    const GROUP_ID: &str = "ABCDE12345.com.reedrodliu.anyshare.native-macos";

    fn temp_root(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "anyshare-core-mac-token-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&root).expect("create temp root");
        root
    }

    fn write_bundle(root: &Path, bundle_name: &str, body: &str) -> (PathBuf, PathBuf) {
        let bundle = root.join(bundle_name);
        let macos = bundle.join("Contents/MacOS");
        fs::create_dir_all(&macos).expect("create Contents/MacOS");
        let exe = macos.join("anyshare-core");
        fs::write(&exe, b"fixture").expect("write fixture executable");
        let plist = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>{body}</dict></plist>\n"
        );
        fs::write(bundle.join("Contents/Info.plist"), plist).expect("write Info.plist");
        (bundle, exe)
    }

    #[test]
    fn resolves_valid_app_group_without_scanning_group_containers() {
        let root = temp_root("valid");
        let home = root.join("home");
        let data_dir = root.join("data");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&data_dir).unwrap();
        let body = format!(
            "<key>CFBundleIdentifier</key><string>com.reedrodliu.anyshare</string><key>AnyShareAppGroupIdentifier</key>\n\t<string>{GROUP_ID}</string>"
        );
        let (_bundle, exe) = write_bundle(&root, "AnyShare.app", &body);
        assert_eq!(
            resolve_mac_bundle_app_group_id_for_exe(&exe).as_deref(),
            Some(GROUP_ID)
        );
        let token = resolve_mac_token_path(None, None, Some(GROUP_ID), Some(&home), &data_dir);
        assert_eq!(
            token,
            home.join("Library")
                .join("Group Containers")
                .join(GROUP_ID)
                .join("core-token")
        );
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn resolves_valid_nested_nextextension_app_group() {
        let root = temp_root("appex");
        let body = format!(
            "<key>CFBundleIdentifier</key><string>com.reedrodliu.anyshare.native-macos.fileprovider</string><key>NSExtension</key><dict><key>NSExtensionFileProviderDocumentGroup</key><string>{GROUP_ID}</string></dict>"
        );
        let (_bundle, exe) = write_bundle(&root, "AnyShareNativeMacFileProvider.appex", &body);
        assert_eq!(
            resolve_mac_bundle_app_group_id_for_exe(&exe).as_deref(),
            Some(GROUP_ID)
        );
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn rejects_missing_invalid_unexpanded_and_unprefixed_groups_and_falls_back() {
        let root = temp_root("invalid");
        let home = root.join("home");
        let data_dir = root.join("data");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&data_dir).unwrap();
        let invalid_values = [
            "$(TeamIdentifierPrefix)com.reedrodliu.anyshare.native-macos",
            "com.reedrodliu.anyshare.native-macos",
            "group.com.reedrodliu.anyshare.native-macos",
            "abcde12345.com.reedrodliu.anyshare.native-macos",
            "ABCDE12345com.reedrodliu.anyshare.native-macos",
            "ABCDE12345.com..reedrodliu.anyshare",
        ];
        for (index, value) in invalid_values.iter().enumerate() {
            let body = format!("<key>AnyShareAppGroupIdentifier</key><string>{value}</string>");
            let (_bundle, exe) = write_bundle(&root, &format!("Invalid{index}.app"), &body);
            assert_eq!(
                resolve_mac_bundle_app_group_id_for_exe(&exe),
                None,
                "expected invalid value to be rejected: {value}"
            );
        }
        let body = "<key>CFBundleIdentifier</key><string>com.reedrodliu.anyshare</string>";
        let (_bundle, exe) = write_bundle(&root, "NoKey.app", body);
        assert_eq!(resolve_mac_bundle_app_group_id_for_exe(&exe), None);

        let standalone = root.join("MacOS/not-in-bundle");
        fs::create_dir_all(standalone.parent().unwrap()).unwrap();
        assert_eq!(resolve_mac_bundle_app_group_id_for_exe(&standalone), None);
        let bare_plist = format!("<plist><dict><key>AnyShareAppGroupIdentifier</key><string>{GROUP_ID}</string></dict></plist>");
        assert_eq!(
            parse_bundle_app_group_id_from_plist(bare_plist.as_bytes()).as_deref(),
            Some(GROUP_ID)
        );
        let fallback = resolve_mac_token_path(None, None, None, Some(&home), &data_dir);
        assert_eq!(fallback, data_dir.join("core-token"));
        fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn token_file_and_data_dir_overrides_win_over_stamped_group() {
        let root = temp_root("priority");
        let home = root.join("home");
        let data_dir = root.join("data");
        let explicit_token = root.join("custom-token");
        let override_data = root.join("override-data");
        assert_eq!(
            resolve_mac_token_path(
                Some(explicit_token.to_str().unwrap()),
                Some(override_data.to_str().unwrap()),
                Some(GROUP_ID),
                Some(&home),
                &override_data,
            ),
            explicit_token
        );
        assert_eq!(
            resolve_mac_token_path(
                None,
                Some(override_data.to_str().unwrap()),
                Some(GROUP_ID),
                Some(&home),
                &override_data,
            ),
            override_data.join("core-token")
        );
        assert_eq!(
            resolve_mac_token_path(None, None, Some(GROUP_ID), None, &data_dir),
            data_dir.join("core-token")
        );
    }

    #[test]
    fn parses_binary_plist_via_plutil_fallback() {
        let root = temp_root("binary");
        let body = format!(
            "<key>CFBundleIdentifier</key><string>com.reedrodliu.anyshare</string><key>AnyShareAppGroupIdentifier</key><string>{GROUP_ID}</string>"
        );
        let (bundle, exe) = write_bundle(&root, "Binary.app", &body);
        let plist_path = bundle.join("Contents/Info.plist");
        let status = std::process::Command::new("/usr/bin/plutil")
            .args(["-convert", "binary1"])
            .arg(&plist_path)
            .status()
            .expect("run plutil");
        assert!(status.success());
        let bytes = fs::read(&plist_path).unwrap();
        assert_eq!(bytes.get(..6), Some(b"bplist".as_slice()));
        assert_eq!(
            parse_bundle_app_group_id_from_plist_path(&plist_path).as_deref(),
            Some(GROUP_ID)
        );
        assert_eq!(
            parse_bundle_app_group_id_from_plist(&bytes),
            None,
            "byte-only parser is XML-only; binary plists require the path-based plutil fallback"
        );
        assert_eq!(
            resolve_mac_bundle_app_group_id_for_exe(&exe).as_deref(),
            Some(GROUP_ID)
        );
        fs::remove_dir_all(&root).ok();
    }
}
