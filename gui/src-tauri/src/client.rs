//! Contract v1 loopback HTTP client for the GUI backend.
//!
//! Talks to `anyshare-core daemon` over loopback HTTP with the bearer token
//! from the contract token file, discovers the daemon via the port file or the
//! preferred port, and can spawn `anyshare-core daemon` when no daemon answers
//! (same connect-or-launch shape as the native shells). The SSE stream is read
//! over a raw loopback TCP connection so the GUI controls its own idle timeout.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyshare_core::contract::{
    AccountResponse, HealthResponse, LoginRequest, LoginResponse, ResolveChoice, ResolveRequest,
    ResolveResponse, Settings, SettingsUpdate, ShutdownResponse, SnapshotResponse,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::sse::{SseDecoder, WireEvent};

pub const CONTRACT_VERSION: &str = "1.0";
pub const DEFAULT_PREFERRED_PORT: u16 = 18743;
pub const EVENT_READ_TIMEOUT: Duration = Duration::from_secs(45);
pub const REMOTE_COMMAND_TIMEOUT: Duration = Duration::from_secs(45);
const MAX_TOKEN_BYTES: usize = 4096;

/// Error surfaced by the backend commands to the frontend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandError {
    pub code: String,
    pub message: String,
    #[serde(default)]
    pub status: Option<u16>,
    #[serde(default)]
    pub unauthorized: bool,
}

impl CommandError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            status: None,
            unauthorized: false,
        }
    }

    pub fn not_connected() -> Self {
        Self {
            code: "core_unavailable".into(),
            message: "ReedAnyshare core is not connected. Reconnecting…".into(),
            status: None,
            unauthorized: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreClientError {
    /// Could not reach the daemon (connection refused, timeout, launch failure).
    Unavailable(String),
    /// Daemon answered 401: the bearer token is missing, stale, or rejected.
    Unauthorized(String),
    /// Daemon answered a non-2xx contract error.
    Http {
        status: u16,
        code: Option<String>,
        message: String,
    },
    /// Response did not match the contract or could not be decoded.
    Protocol(String),
}

impl CoreClientError {
    pub fn code(&self) -> String {
        match self {
            CoreClientError::Unavailable(_) => "core_unavailable".into(),
            CoreClientError::Unauthorized(_) => "unauthorized".into(),
            CoreClientError::Protocol(_) => "protocol_error".into(),
            CoreClientError::Http { status, code, .. } => {
                code.clone().unwrap_or_else(|| format!("http_{status}"))
            }
        }
    }

    pub fn message(&self) -> String {
        match self {
            CoreClientError::Unavailable(message)
            | CoreClientError::Unauthorized(message)
            | CoreClientError::Protocol(message) => message.clone(),
            CoreClientError::Http { message, .. } => message.clone(),
        }
    }

    pub fn status(&self) -> Option<u16> {
        match self {
            CoreClientError::Http { status, .. } => Some(*status),
            // 401 is the HTTP status both for a rejected daemon token and for
            // refused EAC credentials at POST /login.
            CoreClientError::Unauthorized(_) => Some(401),
            _ => None,
        }
    }

    pub fn is_unauthorized(&self) -> bool {
        matches!(self, CoreClientError::Unauthorized(_))
    }

    pub fn is_unavailable(&self) -> bool {
        matches!(self, CoreClientError::Unavailable(_))
    }
}

impl std::fmt::Display for CoreClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code(), self.message())
    }
}

impl std::error::Error for CoreClientError {}

impl From<CoreClientError> for CommandError {
    fn from(error: CoreClientError) -> Self {
        Self {
            code: error.code(),
            message: error.message(),
            status: error.status(),
            unauthorized: error.is_unauthorized(),
        }
    }
}

/// Reads and validates a token file (non-empty printable ASCII, bounded size).
pub fn token_from_file(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let token = raw.trim();
    if token.is_empty()
        || token.len() > MAX_TOKEN_BYTES
        || !token.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return None;
    }
    Some(token.to_string())
}

/// Percent-encodes one URL path segment (RFC 3986 unreserved set kept).
/// `.` and `..` segments are fully escaped so they cannot traverse paths.
pub fn encode_path_segment(segment: &str) -> String {
    if segment == "." || segment == ".." {
        return segment
            .bytes()
            .map(|byte| format!("%{:02X}", byte))
            .collect();
    }
    let mut out = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        let keep = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        if keep {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{:02X}", byte));
        }
    }
    out
}

/// Encodes a relative path for `/conflicts/{path}/resolve`, keeping `/`
/// separators so the daemon's percent-decoder reconstructs the logical path.
pub fn encode_conflict_path(relative_path: &str) -> String {
    relative_path
        .split('/')
        .filter(|segment| !segment.is_empty())
        .map(encode_path_segment)
        .collect::<Vec<_>>()
        .join("/")
}

/// Shapes the JSON body for `PUT /settings`: only fields explicitly present
/// (non-null) are sent, matching the contract's partial-update semantics.
pub fn settings_update_body(update: &SettingsUpdate) -> Value {
    let mut value = serde_json::to_value(update).unwrap_or_else(|_| json!({}));
    if let Some(object) = value.as_object_mut() {
        object.retain(|_, field| !field.is_null());
    }
    value
}

#[derive(Debug, Clone)]
pub struct CoreClient {
    base_url: String,
    token_file: PathBuf,
    token_cache: Arc<Mutex<Option<String>>>,
    http: reqwest::blocking::Client,
}

impl CoreClient {
    pub fn new(base_url: &str, token_file: &Path) -> Self {
        Self::with_timeouts(
            base_url,
            token_file,
            Duration::from_millis(500),
            REMOTE_COMMAND_TIMEOUT,
        )
    }

    pub fn with_timeouts(
        base_url: &str,
        token_file: &Path,
        connect_timeout: Duration,
        timeout: Duration,
    ) -> Self {
        let http = reqwest::blocking::Client::builder()
            .connect_timeout(connect_timeout)
            .timeout(timeout)
            .no_proxy()
            .build()
            .unwrap_or_else(|_| reqwest::blocking::Client::new());
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            token_file: token_file.to_path_buf(),
            token_cache: Arc::new(Mutex::new(None)),
            http,
        }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn token_file(&self) -> &Path {
        &self.token_file
    }

    fn current_token(&self) -> Option<String> {
        let fresh = token_from_file(&self.token_file);
        if let Some(token) = &fresh {
            *self.token_cache.lock().unwrap() = Some(token.clone());
            return fresh;
        }
        self.token_cache.lock().unwrap().clone()
    }

    /// Sends one request and decodes a JSON response (or `Null` for an empty
    /// 2xx body). Contract error bodies become `Http` errors.
    fn request_value(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&Value>,
        auth: bool,
    ) -> Result<Value, CoreClientError> {
        self.request_value_with_timeout(method, path, body, auth, None)
    }

    fn request_value_with_timeout(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&Value>,
        auth: bool,
        timeout: Option<Duration>,
    ) -> Result<Value, CoreClientError> {
        // Contract v1 transport is loopback HTTP only; never send the bearer
        // token (or any request) to a non-loopback host.
        parse_http_origin(&self.base_url)?;
        let url = format!("{}{}", self.base_url, path);
        let mut request = self
            .http
            .request(method, &url)
            .header("X-Contract-Version", CONTRACT_VERSION)
            .header("Accept", "application/json");
        if let Some(timeout) = timeout {
            request = request.timeout(timeout);
        }
        if auth {
            if let Some(token) = self.current_token() {
                request = request.header("Authorization", format!("Bearer {token}"));
            }
        }
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request.send().map_err(|error| {
            CoreClientError::Unavailable(format!(
                "cannot reach anyshare-core at {}: {error}",
                self.base_url
            ))
        })?;
        let status = response.status().as_u16();
        let text = response.text().map_err(|error| {
            CoreClientError::Unavailable(format!("reading core response: {error}"))
        })?;
        if (200..300).contains(&status) {
            if text.trim().is_empty() {
                return Ok(Value::Null);
            }
            return serde_json::from_str(&text).map_err(|error| {
                CoreClientError::Protocol(format!("invalid JSON response: {error}"))
            });
        }
        let (code, message) = parse_error_body(&text, status);
        if status == 401 {
            return Err(CoreClientError::Unauthorized(message));
        }
        Err(CoreClientError::Http {
            status,
            code,
            message,
        })
    }

    fn request_json<T: DeserializeOwned>(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<T, CoreClientError> {
        self.request_json_with_timeout(method, path, body, None)
    }

    fn request_json_with_timeout<T: DeserializeOwned>(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&Value>,
        timeout: Option<Duration>,
    ) -> Result<T, CoreClientError> {
        let value = self.request_value_with_timeout(method, path, body, true, timeout)?;
        serde_json::from_value(value).map_err(|error| {
            CoreClientError::Protocol(format!("unexpected response shape: {error}"))
        })
    }

    pub fn health(&self) -> Result<HealthResponse, CoreClientError> {
        let value = self.request_value(reqwest::Method::GET, "/health", None, false)?;
        serde_json::from_value(value)
            .map_err(|error| CoreClientError::Protocol(format!("invalid health response: {error}")))
    }

    pub fn account(&self) -> Result<AccountResponse, CoreClientError> {
        self.request_json(reqwest::Method::GET, "/account", None)
    }

    pub fn snapshot(&self) -> Result<SnapshotResponse, CoreClientError> {
        self.request_json(reqwest::Method::GET, "/state/snapshot", None)
    }

    pub fn settings(&self) -> Result<Settings, CoreClientError> {
        self.request_json(reqwest::Method::GET, "/settings", None)
    }

    pub fn update_settings(&self, update: &SettingsUpdate) -> Result<Settings, CoreClientError> {
        let body = settings_update_body(update);
        self.request_json(reqwest::Method::PUT, "/settings", Some(&body))
    }

    pub fn login(&self, request: &LoginRequest) -> Result<LoginResponse, CoreClientError> {
        let body = serde_json::to_value(request)
            .map_err(|error| CoreClientError::Protocol(format!("login request: {error}")))?;
        self.request_json_with_timeout(
            reqwest::Method::POST,
            "/login",
            Some(&body),
            Some(REMOTE_COMMAND_TIMEOUT),
        )
    }

    pub fn logout(&self) -> Result<Value, CoreClientError> {
        self.request_value(reqwest::Method::POST, "/logout", None, true)
    }

    pub fn onboarding_state(&self) -> Result<Value, CoreClientError> {
        self.request_value(reqwest::Method::GET, "/onboarding/state", None, true)
    }

    pub fn onboarding_ack_notice(&self, version: u64) -> Result<Value, CoreClientError> {
        let body = json!({"version": version});
        self.request_value(
            reqwest::Method::POST,
            "/onboarding/notice/ack",
            Some(&body),
            true,
        )
    }

    pub fn server_probe(&self, server_url: &str) -> Result<Value, CoreClientError> {
        let body = json!({"server_url": server_url});
        self.request_value_with_timeout(
            reqwest::Method::POST,
            "/server/probe",
            Some(&body),
            true,
            Some(REMOTE_COMMAND_TIMEOUT),
        )
    }

    pub fn server_trust(
        &self,
        server_url: &str,
        expected_sha256: &str,
        update_existing: bool,
    ) -> Result<Value, CoreClientError> {
        let body = json!({
            "server_url": server_url,
            "expected_sha256": expected_sha256,
            "update_existing": update_existing,
        });
        self.request_value_with_timeout(
            reqwest::Method::POST,
            "/server/trust",
            Some(&body),
            true,
            Some(REMOTE_COMMAND_TIMEOUT),
        )
    }

    pub fn server_certificate(&self) -> Result<Value, CoreClientError> {
        self.request_value(reqwest::Method::GET, "/server/certificate", None, true)
    }

    pub fn libraries(&self) -> Result<Value, CoreClientError> {
        self.request_value_with_timeout(
            reqwest::Method::GET,
            "/onboarding/libraries",
            None,
            true,
            Some(REMOTE_COMMAND_TIMEOUT),
        )
    }

    pub fn folders(&self, parent_docid: &str) -> Result<Value, CoreClientError> {
        let path = format!(
            "/onboarding/children?docid={}",
            encode_path_segment(parent_docid)
        );
        self.request_value_with_timeout(
            reqwest::Method::GET,
            &path,
            None,
            true,
            Some(REMOTE_COMMAND_TIMEOUT),
        )
    }

    pub fn probe_sync_root(
        &self,
        parent_docid: &str,
        name: &str,
    ) -> Result<Value, CoreClientError> {
        let body = json!({"parent_docid": parent_docid, "name": name});
        self.request_value_with_timeout(
            reqwest::Method::POST,
            "/onboarding/root/probe",
            Some(&body),
            true,
            Some(REMOTE_COMMAND_TIMEOUT),
        )
    }

    pub fn probe_sync_root_by_docid(&self, docid: &str) -> Result<Value, CoreClientError> {
        let body = json!({"docid": docid});
        self.request_value_with_timeout(
            reqwest::Method::POST,
            "/sync-root/probe-docid",
            Some(&body),
            true,
            Some(REMOTE_COMMAND_TIMEOUT),
        )
    }

    pub fn create_sync_root(
        &self,
        parent_docid: &str,
        name: &str,
    ) -> Result<Value, CoreClientError> {
        let body = json!({"parent_docid": parent_docid, "name": name});
        self.request_value_with_timeout(
            reqwest::Method::POST,
            "/onboarding/root/create",
            Some(&body),
            true,
            Some(REMOTE_COMMAND_TIMEOUT),
        )
    }

    pub fn bind_sync_root(
        &self,
        docid: &str,
        expected_mode: &str,
    ) -> Result<Value, CoreClientError> {
        let body = json!({"docid": docid, "expected_mode": expected_mode});
        self.request_value_with_timeout(
            reqwest::Method::POST,
            "/onboarding/root/bind-by-docid",
            Some(&body),
            true,
            Some(REMOTE_COMMAND_TIMEOUT),
        )
    }

    pub fn resolve_conflict(
        &self,
        relative_path: &str,
        choice: ResolveChoice,
    ) -> Result<ResolveResponse, CoreClientError> {
        let request = ResolveRequest { choice };
        let body = serde_json::to_value(&request)
            .map_err(|error| CoreClientError::Protocol(format!("resolve request: {error}")))?;
        let path = format!("/conflicts/{}/resolve", encode_conflict_path(relative_path));
        self.request_json_with_timeout(
            reqwest::Method::POST,
            &path,
            Some(&body),
            Some(REMOTE_COMMAND_TIMEOUT),
        )
    }

    pub fn pause(&self) -> Result<Value, CoreClientError> {
        self.request_value(reqwest::Method::POST, "/sync/pause", None, true)
    }

    pub fn resume(&self) -> Result<Value, CoreClientError> {
        self.request_value(reqwest::Method::POST, "/sync/resume", None, true)
    }

    pub fn diagnostics(&self) -> Result<Value, CoreClientError> {
        self.request_value(reqwest::Method::GET, "/diagnostics", None, true)
    }

    pub fn cancel_transfer(&self, id: &str) -> Result<Value, CoreClientError> {
        let path = format!("/transfers/{}/cancel", encode_path_segment(id));
        self.request_value(reqwest::Method::POST, &path, None, true)
    }

    /// `POST /shutdown` (contract 1.x additive): asks the daemon to drain the
    /// in-flight sync cycle, stop accepting requests, remove its port file and
    /// exit 0. Used by the macOS self-update flow before replacing the app.
    pub fn shutdown(&self) -> Result<ShutdownResponse, CoreClientError> {
        self.request_json(reqwest::Method::POST, "/shutdown", None)
    }
}

fn parse_error_body(text: &str, status: u16) -> (Option<String>, String) {
    if let Ok(value) = serde_json::from_str::<Value>(text) {
        if let Some(error) = value.get("error") {
            let code = error
                .get("code")
                .and_then(Value::as_str)
                .map(str::to_string);
            let message = error
                .get("message")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| format!("core returned HTTP {status}"));
            return (code, message);
        }
    }
    let trimmed = text.trim();
    let message = if trimmed.is_empty() {
        format!("core returned HTTP {status}")
    } else {
        trimmed.chars().take(200).collect()
    };
    (None, message)
}

/// `GET /health` probe with a short timeout; succeeds only on a contract
/// health document.
pub fn probe_health(base_url: &str) -> Result<HealthResponse, CoreClientError> {
    let client = CoreClient::with_timeouts(
        base_url,
        Path::new(""),
        Duration::from_millis(300),
        Duration::from_millis(900),
    );
    let health = client.health()?;
    if health.contract_version.is_empty() {
        return Err(CoreClientError::Protocol(
            "health response missing contract_version".into(),
        ));
    }
    Ok(health)
}

/// Authenticated `/account` probe. On a 401 (e.g. token file rotated or
/// corrupt) makes one unauthenticated request to trigger token regeneration,
/// rereads the token file, and retries once.
pub fn probe_account(
    base_url: &str,
    token_file: &Path,
) -> Result<AccountResponse, CoreClientError> {
    let client = CoreClient::new(base_url, token_file);
    match client.account() {
        Ok(account) => Ok(account),
        Err(error) if error.is_unauthorized() => {
            let _ = client.request_value(reqwest::Method::GET, "/account", None, false);
            client.account()
        }
        Err(error) => Err(error),
    }
}

#[derive(Debug, Clone)]
pub struct Connected {
    pub client: CoreClient,
    pub health: HealthResponse,
    pub account: AccountResponse,
    pub base_url: String,
    pub launched: bool,
}

/// Where to find (and how to launch) the core daemon. Mirrors the contract
/// client discovery rules: explicit URL env vars, else the token/port files in
/// the data directory and the preferred port.
#[derive(Debug, Clone)]
pub struct CoreLocation {
    pub explicit_url: Option<String>,
    pub data_dir: PathBuf,
    pub token_file: PathBuf,
    pub port_file: PathBuf,
    pub configured_port: Option<u16>,
    pub preferred_port: u16,
    pub daemon_executable: Option<PathBuf>,
    pub startup_timeout: Duration,
}

impl CoreLocation {
    pub fn for_tests(data_dir: PathBuf, explicit_url: Option<String>) -> Self {
        Self {
            explicit_url,
            token_file: data_dir.join("core-token"),
            port_file: data_dir.join("core-port"),
            data_dir,
            configured_port: None,
            preferred_port: DEFAULT_PREFERRED_PORT,
            daemon_executable: None,
            startup_timeout: Duration::from_millis(500),
        }
    }

    pub fn from_env() -> Self {
        let explicit_url = [
            "ANYSHARE_CORE_URL",
            "ANYSHARE_CORE_BASE_URL",
            "ANYSHARE_CORE_DAEMON_URL",
        ]
        .iter()
        .find_map(|name| nonempty_env(name))
        .map(|url| url.trim_end_matches('/').to_string());
        let data_dir = anyshare_core::daemon::resolve_data_directory();
        let token_file = anyshare_core::daemon::resolve_token_path();
        let port_file = data_dir.join("core-port");
        let configured_port =
            nonempty_env("ANYSHARE_CORE_PORT").and_then(|value| value.parse::<u16>().ok());
        let preferred_port = configured_port
            .filter(|port| *port != 0)
            .unwrap_or(DEFAULT_PREFERRED_PORT);
        let startup_timeout_ms = [
            "ANYSHARE_GUI_STARTUP_TIMEOUT_MS",
            "ANYSHARE_CORE_STARTUP_TIMEOUT_MS",
            "ANYSHARE_CORE_DAEMON_STARTUP_TIMEOUT_MS",
            "ANYSHARE_CORE_DAEMON_TIMEOUT_MS",
        ]
        .iter()
        .find_map(|name| nonempty_env(name).and_then(|value| value.parse::<u64>().ok()))
        .unwrap_or(30_000);
        let startup_timeout = Duration::from_millis(startup_timeout_ms.clamp(1_000, 120_000));
        let daemon_executable = nonempty_env("ANYSHARE_CORE_DAEMON_EXECUTABLE").map(PathBuf::from);
        Self {
            explicit_url,
            data_dir,
            token_file,
            port_file,
            configured_port,
            preferred_port,
            daemon_executable,
            startup_timeout,
        }
    }

    /// Candidate loopback base URLs to probe, in priority order: the port
    /// file's port first (ephemeral or configured), then the preferred port.
    pub fn candidates(&self) -> Vec<String> {
        if let Some(url) = &self.explicit_url {
            return vec![url.clone()];
        }
        let mut ports = Vec::new();
        if let Some(port) = read_port_file(&self.port_file) {
            ports.push(port);
        }
        if self.configured_port != Some(0)
            && self.preferred_port != 0
            && !ports.contains(&self.preferred_port)
        {
            ports.push(self.preferred_port);
        }
        ports
            .into_iter()
            .map(|port| format!("http://127.0.0.1:{port}"))
            .collect()
    }

    /// True while any candidate loopback address answers `/health`. Used by
    /// the updater to wait until a drained core has actually exited.
    pub fn any_reachable(&self) -> bool {
        self.candidates()
            .into_iter()
            .any(|base| probe_health(&base).is_ok())
    }

    pub fn find_daemon_executable(&self) -> Result<PathBuf, CoreClientError> {
        if let Some(path) = &self.daemon_executable {
            if path.is_file() {
                return Ok(path.clone());
            }
            return Err(CoreClientError::Unavailable(format!(
                "configured anyshare-core executable not found: {}",
                path.display()
            )));
        }
        if let Some(path) = nonempty_env("ANYSHARE_CORE_BIN").map(PathBuf::from) {
            if path.is_file() {
                return Ok(path);
            }
            return Err(CoreClientError::Unavailable(format!(
                "ANYSHARE_CORE_BIN does not point to a file: {}",
                path.display()
            )));
        }
        let file_name = if cfg!(windows) {
            "anyshare-core.exe"
        } else {
            "anyshare-core"
        };
        if let Ok(current) = std::env::current_exe() {
            if let Some(dir) = current.parent() {
                let sibling = dir.join(file_name);
                if sibling.is_file() {
                    return Ok(sibling);
                }
            }
        }
        if let Some(paths) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&paths) {
                let candidate = dir.join(file_name);
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
        }
        Err(CoreClientError::Unavailable(format!(
            "anyshare-core executable not found; place `{file_name}` next to the GUI or set ANYSHARE_CORE_DAEMON_EXECUTABLE"
        )))
    }

    /// Connects to a running daemon, launching `anyshare-core daemon` when none
    /// answers. A reachable daemon that rejects the token is reported as
    /// `Unauthorized` rather than masked by a duplicate launch.
    pub fn connect_or_launch(&self, allow_launch: bool) -> Result<Connected, CoreClientError> {
        if let Some(url) = &self.explicit_url {
            let health = probe_health(url)?;
            let account = probe_account(url, &self.token_file)?;
            return Ok(Connected {
                client: CoreClient::new(url, &self.token_file),
                health,
                account,
                base_url: url.clone(),
                launched: false,
            });
        }
        let mut saw_unauthorized: Option<CoreClientError> = None;
        for base in self.candidates() {
            if probe_health(&base).is_ok() {
                match probe_account(&base, &self.token_file) {
                    Ok(account) => {
                        return Ok(Connected {
                            client: CoreClient::new(&base, &self.token_file),
                            health: probe_health(&base)?,
                            account,
                            base_url: base,
                            launched: false,
                        });
                    }
                    Err(error) if error.is_unauthorized() => {
                        saw_unauthorized = Some(error);
                        break;
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        if let Some(error) = saw_unauthorized {
            return Err(error);
        }
        if !allow_launch {
            return Err(CoreClientError::Unavailable(
                "anyshare-core daemon is not running".into(),
            ));
        }
        self.launch_and_wait()
    }

    fn launch_and_wait(&self) -> Result<Connected, CoreClientError> {
        // A healthy daemon may already hold the preferred port even when a
        // transient probe failed; never spawn a second daemon against the same
        // data directory, since two sync loops would duplicate events and
        // ignore each other's pause/resume state.
        if let Ok(connected) = self.connect_or_launch(false) {
            return Ok(connected);
        }
        let executable = self.find_daemon_executable()?;
        fs::create_dir_all(&self.data_dir).map_err(|error| {
            CoreClientError::Unavailable(format!(
                "cannot create core data dir {}: {error}",
                self.data_dir.display()
            ))
        })?;
        let ephemeral = match self.configured_port {
            Some(0) => true,
            Some(_) => false,
            None => port_in_use(self.preferred_port),
        };
        if ephemeral {
            // A stale port file from a dead daemon must not shadow the new one.
            let _ = fs::remove_file(&self.port_file);
        }
        let mut command = Command::new(&executable);
        command
            .arg("daemon")
            .arg("--data-dir")
            .arg(&self.data_dir)
            .arg("--token-file")
            .arg(&self.token_file);
        match self.configured_port {
            Some(0) => {
                command.arg("--port").arg("0");
            }
            Some(port) => {
                command.arg("--port").arg(port.to_string());
            }
            None if ephemeral => {
                command.arg("--port").arg("0");
            }
            None => {}
        }
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child: Child = command.spawn().map_err(|error| {
            CoreClientError::Unavailable(format!(
                "failed to launch anyshare-core ({}): {error}",
                executable.display()
            ))
        })?;
        let deadline = Instant::now() + self.startup_timeout;
        loop {
            if let Some(status) = child.try_wait().ok().flatten() {
                return Err(CoreClientError::Unavailable(format!(
                    "anyshare-core daemon exited before becoming ready ({status})"
                )));
            }
            for base in self.wait_candidates(ephemeral) {
                if probe_health(&base).is_ok() {
                    if let Ok(account) = probe_account(&base, &self.token_file) {
                        return Ok(Connected {
                            client: CoreClient::new(&base, &self.token_file),
                            health: probe_health(&base)?,
                            account,
                            base_url: base,
                            launched: true,
                        });
                    }
                }
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(CoreClientError::Unavailable(format!(
                    "timed out after {}ms waiting for anyshare-core daemon to become ready",
                    self.startup_timeout.as_millis()
                )));
            }
            std::thread::sleep(Duration::from_millis(40));
        }
    }

    fn wait_candidates(&self, ephemeral: bool) -> Vec<String> {
        if ephemeral {
            read_port_file(&self.port_file)
                .map(|port| vec![format!("http://127.0.0.1:{port}")])
                .unwrap_or_default()
        } else {
            vec![format!("http://127.0.0.1:{}", self.preferred_port)]
        }
    }
}

fn nonempty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

pub fn read_port_file(path: &Path) -> Option<u16> {
    let raw = fs::read_to_string(path).ok()?;
    raw.trim().parse::<u16>().ok().filter(|port| *port != 0)
}

pub fn port_in_use(port: u16) -> bool {
    let address = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&address, Duration::from_millis(150)).is_ok()
}

// ---------------------------------------------------------------------------
// SSE stream (raw loopback HTTP/1.1, `Connection: close`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpOrigin {
    pub host: String,
    pub port: u16,
    pub path_prefix: String,
}

/// True for the loopback host spellings accepted by the contract v1 channel.
pub fn is_loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

/// Parses a plain `http://host[:port][/prefix]` base URL. Contract v1 loopback
/// transport is HTTP on a loopback host; other schemes and non-loopback hosts
/// are rejected so the caller can fall back to snapshot polling.
pub fn parse_http_origin(base_url: &str) -> Result<HttpOrigin, CoreClientError> {
    let rest = base_url.strip_prefix("http://").ok_or_else(|| {
        CoreClientError::Unavailable("event stream requires an http:// URL".into())
    })?;
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(CoreClientError::Unavailable(
            "unsupported core URL authority".into(),
        ));
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let end = stripped
            .find(']')
            .ok_or_else(|| CoreClientError::Unavailable("invalid IPv6 core URL".into()))?;
        let host = stripped[..end].to_string();
        let remainder = &stripped[end + 1..];
        let port = match remainder.strip_prefix(':') {
            Some(text) => text.parse::<u16>().ok(),
            None if remainder.is_empty() => Some(80),
            None => None,
        };
        (host, port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host.to_string(), port.parse::<u16>().ok()),
            None => (authority.to_string(), Some(80)),
        }
    };
    let port = port.ok_or_else(|| CoreClientError::Unavailable("invalid core URL port".into()))?;
    if host.is_empty() {
        return Err(CoreClientError::Unavailable(
            "core URL is missing a host".into(),
        ));
    }
    if !is_loopback_host(&host) {
        return Err(CoreClientError::Unavailable(
            "core URL must use a loopback host (127.0.0.1, localhost, or ::1)".into(),
        ));
    }
    Ok(HttpOrigin {
        host,
        port,
        path_prefix: path.trim_end_matches('/').to_string(),
    })
}

pub struct SseConnection {
    stream: TcpStream,
    decoder: SseDecoder,
    pending: Vec<u8>,
    read_timeout: Duration,
}

impl SseConnection {
    pub fn connect(
        base_url: &str,
        token: Option<&str>,
        since: u64,
        read_timeout: Duration,
    ) -> Result<Self, CoreClientError> {
        let origin = parse_http_origin(base_url)?;
        let connect_host = if origin.host == "localhost" {
            "127.0.0.1".to_string()
        } else {
            origin.host.clone()
        };
        let addresses: Vec<_> = (connect_host.as_str(), origin.port)
            .to_socket_addrs()
            .map_err(|error| {
                CoreClientError::Unavailable(format!("cannot resolve core address: {error}"))
            })?
            .collect();
        let mut stream = None;
        let mut last_error = None;
        for address in addresses {
            match TcpStream::connect_timeout(&address, Duration::from_millis(800)) {
                Ok(connected) => {
                    stream = Some(connected);
                    break;
                }
                Err(error) => last_error = Some(error),
            }
        }
        let mut stream = stream.ok_or_else(|| {
            CoreClientError::Unavailable(format!(
                "cannot connect to core event stream: {}",
                last_error
                    .map(|error| error.to_string())
                    .unwrap_or_else(|| "no address".into())
            ))
        })?;
        let _ = stream.set_read_timeout(Some(read_timeout));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let mut request = format!(
            "GET {}/state/events?scope=gui&since={} HTTP/1.1\r\nHost: {}:{}\r\nAccept: text/event-stream\r\nCache-Control: no-cache\r\nX-Contract-Version: {}\r\nConnection: close\r\n",
            origin.path_prefix, since, origin.host, origin.port, CONTRACT_VERSION
        );
        if let Some(token) = token {
            request.push_str(&format!("Authorization: Bearer {token}\r\n"));
        }
        request.push_str("\r\n");
        stream
            .write_all(request.as_bytes())
            .and_then(|_| stream.flush())
            .map_err(|error| {
                CoreClientError::Unavailable(format!("writing event stream request: {error}"))
            })?;

        // Read the response head.
        let mut head = Vec::new();
        let mut chunk = [0u8; 512];
        let header_end = loop {
            let n = stream.read(&mut chunk).map_err(|error| {
                CoreClientError::Unavailable(format!("reading event stream headers: {error}"))
            })?;
            if n == 0 {
                return Err(CoreClientError::Unavailable(
                    "core closed the connection before the event stream started".into(),
                ));
            }
            head.extend_from_slice(&chunk[..n]);
            if let Some(pos) = find_bytes(&head, b"\r\n\r\n") {
                break pos;
            }
            if head.len() > 64 * 1024 {
                return Err(CoreClientError::Protocol(
                    "event stream response headers too large".into(),
                ));
            }
        };
        let head_text = String::from_utf8_lossy(&head[..header_end]).to_string();
        let status = head_text
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .unwrap_or(0);
        let leftover = head[header_end + 4..].to_vec();
        if status != 200 {
            // Error responses carry a JSON or plain-text body; read what is
            // already buffered plus a bounded remainder.
            let mut body = leftover;
            let mut tail = [0u8; 1024];
            for _ in 0..4 {
                match read_with_deadline(&mut stream, &mut tail, Duration::from_millis(250)) {
                    Ok(Some(n)) => body.extend_from_slice(&tail[..n]),
                    _ => break,
                }
            }
            let text = String::from_utf8_lossy(&body).to_string();
            let (code, message) = parse_error_body(&text, status);
            return if status == 401 {
                Err(CoreClientError::Unauthorized(message))
            } else {
                Err(CoreClientError::Http {
                    status,
                    code,
                    message,
                })
            };
        }
        Ok(Self {
            stream,
            decoder: SseDecoder::new(),
            pending: leftover,
            read_timeout,
        })
    }

    /// Waits up to `slice` for the next chunk and returns every decoded event
    /// in it. `Ok(Some(events))` means bytes arrived, possibly only an SSE
    /// keep-alive comment (`events` empty). `Ok(None)` means the slice elapsed
    /// with no bytes; EOF and IO errors are `Unavailable` errors so the caller
    /// reconnects.
    pub fn read_slice(
        &mut self,
        slice: Duration,
    ) -> Result<Option<Vec<WireEvent>>, CoreClientError> {
        let _ = self.stream.set_read_timeout(Some(slice));
        let mut chunk = [0u8; 4096];
        loop {
            let frames = if !self.pending.is_empty() {
                let data = std::mem::take(&mut self.pending);
                self.decoder.push(&data)
            } else {
                match self.stream.read(&mut chunk) {
                    Ok(0) => {
                        return Err(CoreClientError::Unavailable(
                            "core closed the event stream".into(),
                        ))
                    }
                    Ok(n) => self.decoder.push(&chunk[..n]),
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        return Ok(None)
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(error) => {
                        return Err(CoreClientError::Unavailable(format!(
                            "reading core event stream: {error}"
                        )))
                    }
                }
            };
            // Any bytes from the socket (including an SSE keep-alive comment)
            // count as stream activity so the engine does not reconnect an
            // idle but healthy connection.
            let mut events = Vec::new();
            for frame in &frames {
                if frame.data.trim().is_empty() {
                    continue;
                }
                events.push(WireEvent::from_frame(frame).map_err(CoreClientError::Protocol)?);
            }
            return Ok(Some(events));
        }
    }

    /// Blocks for the next event batch up to the stream's configured read
    /// timeout; an idle timeout or EOF is an `Unavailable` error.
    pub fn read_events(&mut self) -> Result<Vec<WireEvent>, CoreClientError> {
        let timeout = self.read_timeout;
        match self.read_slice(timeout)? {
            Some(events) => Ok(events),
            None => Err(CoreClientError::Unavailable(
                "event stream timed out waiting for core".into(),
            )),
        }
    }

    /// The configured idle timeout for this stream.
    pub fn read_timeout(&self) -> Duration {
        self.read_timeout
    }
}

fn read_with_deadline(
    stream: &mut TcpStream,
    buffer: &mut [u8],
    timeout: Duration,
) -> std::io::Result<Option<usize>> {
    let previous = stream.read_timeout().ok().flatten();
    let _ = stream.set_read_timeout(Some(timeout));
    let result = stream
        .read(buffer)
        .map(|n| if n == 0 { None } else { Some(n) });
    let _ = stream.set_read_timeout(previous);
    result
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{
        write_error, write_json, write_sse_event, write_sse_head, MockServer,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[test]
    fn settings_update_body_keeps_only_explicit_fields() {
        let empty = settings_update_body(&SettingsUpdate::default());
        assert_eq!(empty, json!({}));
        let partial = settings_update_body(&SettingsUpdate {
            sync_root: None,
            autostart: Some(true),
            catalog_refresh_secs: Some(45),
        });
        assert_eq!(
            partial,
            json!({"autostart": true, "catalog_refresh_secs": 45})
        );
        let root = settings_update_body(&SettingsUpdate {
            sync_root: Some("/tmp/sync".into()),
            autostart: None,
            catalog_refresh_secs: None,
        });
        assert_eq!(root, json!({"sync_root": "/tmp/sync"}));
    }

    #[test]
    fn conflict_and_segment_encoding_matches_daemon_percent_decoder() {
        assert_eq!(encode_path_segment("plain-1_2.3~"), "plain-1_2.3~");
        assert_eq!(encode_path_segment("a b&c"), "a%20b%26c");
        assert_eq!(encode_path_segment(".."), "%2E%2E");
        assert_eq!(
            encode_conflict_path("docs/Q1 report/R&D 100%.txt"),
            "docs/Q1%20report/R%26D%20100%25.txt"
        );
        assert_eq!(encode_conflict_path("/lead//x"), "lead/x");
    }

    #[test]
    fn origin_parsing_handles_ports_prefixes_and_rejects_tls() {
        assert_eq!(
            parse_http_origin("http://127.0.0.1:19001").unwrap(),
            HttpOrigin {
                host: "127.0.0.1".into(),
                port: 19001,
                path_prefix: "".into()
            }
        );
        assert_eq!(
            parse_http_origin("http://localhost/prefix/").unwrap(),
            HttpOrigin {
                host: "localhost".into(),
                port: 80,
                path_prefix: "/prefix".into()
            }
        );
        assert_eq!(
            parse_http_origin("http://[::1]:8080").unwrap(),
            HttpOrigin {
                host: "::1".into(),
                port: 8080,
                path_prefix: "".into()
            }
        );
        assert!(parse_http_origin("https://localhost:18743").is_err());
        assert!(parse_http_origin("http://localhost:notaport").is_err());
        assert!(parse_http_origin("http://192.0.2.10:18743").is_err());
        assert!(parse_http_origin("http://evil.example:18743").is_err());
        assert!(parse_http_origin("http://127.0.0.1.evil.example:18743").is_err());
        assert!(parse_http_origin("http://[2001:db8::1]:18743").is_err());
    }

    #[test]
    fn requests_never_leave_loopback() {
        let token_dir = tempfile::tempdir().unwrap();
        let token_file = token_dir.path().join("core-token");
        fs::write(&token_file, "secret-token\n").unwrap();
        let client = CoreClient::new("http://evil.example:18743", &token_file);
        let error = client.health().unwrap_err();
        assert!(matches!(error, CoreClientError::Unavailable(_)));
        assert!(error.message().contains("loopback"));
    }

    #[test]
    fn request_shaping_for_login_resolve_settings_pause_and_cancel() {
        let server = MockServer::start(|request, stream| {
            match (request.method.as_str(), request.path.as_str()) {
                ("POST", "/login") => write_json(
                    stream,
                    200,
                    "OK",
                    &json!({"authenticated": true, "username": "alice", "root_docid": "root-1", "folder_count": 2, "file_count": 3}),
                ),
                ("POST", p) if p.starts_with("/conflicts/") => write_json(
                    stream,
                    200,
                    "OK",
                    &json!({"path": "docs/Q1 report.txt", "choice": "keep_remote", "selected_record_id": "r2", "copies": [], "resolved": true}),
                ),
                ("PUT", "/settings") => write_json(
                    stream,
                    200,
                    "OK",
                    &json!({"sync_root": "/sync", "autostart": true, "catalog_refresh_secs": 60}),
                ),
                ("GET", "/settings") => write_json(
                    stream,
                    200,
                    "OK",
                    &json!({"sync_root": "/sync", "autostart": false, "catalog_refresh_secs": 30}),
                ),
                ("POST", "/sync/pause") | ("POST", "/sync/resume") => {
                    let paused = request.path.ends_with("/pause");
                    write_json(stream, 200, "OK", &json!({"paused": paused}))
                }
                ("POST", "/transfers/tr%2F1/cancel") => write_json(
                    stream,
                    200,
                    "OK",
                    &json!({"id": "tr/1", "cancelled": true, "state": "cancelled"}),
                ),
                _ => write_error(stream, 404, "not_found", "unexpected"),
            }
        });
        let token_dir = tempfile::tempdir().unwrap();
        let token_file = token_dir.path().join("core-token");
        fs::write(&token_file, "secret-token\n").unwrap();
        let client = CoreClient::new(&server.base_url, &token_file);

        let login = client
            .login(&LoginRequest {
                username: "alice".into(),
                password: "hunter2".into(),
                probe_root: true,
                remember_password: false,
                server_url: None,
                auth_mode: None,
            })
            .unwrap();
        assert!(login.authenticated);
        assert_eq!(login.username.as_deref(), Some("alice"));
        assert_eq!(login.folder_count, Some(2));

        let resolved = client
            .resolve_conflict("docs/Q1 report.txt", ResolveChoice::KeepRemote)
            .unwrap();
        assert!(resolved.resolved);
        assert_eq!(resolved.selected_record_id, "r2");

        let updated = client
            .update_settings(&SettingsUpdate {
                sync_root: None,
                autostart: Some(true),
                catalog_refresh_secs: Some(60),
            })
            .unwrap();
        assert!(updated.autostart);
        assert_eq!(updated.catalog_refresh_secs, 60);

        let settings = client.settings().unwrap();
        assert_eq!(settings.catalog_refresh_secs, 30);

        assert_eq!(client.pause().unwrap()["paused"], json!(true));
        assert_eq!(client.resume().unwrap()["paused"], json!(false));
        let cancelled = client.cancel_transfer("tr/1").unwrap();
        assert_eq!(cancelled["cancelled"], json!(true));

        let requests = server.take_requests();
        assert_eq!(requests.len(), 7);
        assert_eq!(requests[0].method, "POST");
        assert_eq!(requests[0].path, "/login");
        assert_eq!(
            requests[0].json(),
            json!({"username": "alice", "password": "hunter2", "probe_root": true, "remember_password": false})
        );

        assert_eq!(requests[1].method, "POST");
        assert_eq!(requests[1].path, "/conflicts/docs/Q1%20report.txt/resolve");
        assert_eq!(requests[1].json(), json!({"choice": "keep_remote"}));

        assert_eq!(requests[2].method, "PUT");
        assert_eq!(requests[2].path, "/settings");
        assert_eq!(
            requests[2].json(),
            json!({"autostart": true, "catalog_refresh_secs": 60})
        );

        assert_eq!(requests[3].method, "GET");
        assert_eq!(requests[3].path, "/settings");
        assert_eq!(requests[4].path, "/sync/pause");
        assert_eq!(requests[5].path, "/sync/resume");
        assert_eq!(requests[6].path, "/transfers/tr%2F1/cancel");
        for request in &requests {
            assert_eq!(request.header("authorization"), Some("Bearer secret-token"));
            assert_eq!(request.header("x-contract-version"), Some("1.0"));
        }
    }

    #[test]
    fn contract_errors_map_to_command_errors_and_unauthorized_is_distinct() {
        let server = MockServer::start(|request, stream| match request.path.as_str() {
            "/state/snapshot" => write_error(stream, 401, "unauthorized", "invalid bearer token"),
            "/conflicts/a.txt/resolve" => write_error(
                stream,
                409,
                "conflict_same_parent",
                "conflict already resolved",
            ),
            "/diagnostics" => write_error(stream, 503, "daemon_starting", "daemon is starting"),
            "/settings" => write_json(stream, 200, "OK", &json!({"sync_root": "/sync"})),
            _ => write_error(stream, 404, "not_found", "missing"),
        });
        let dir = tempfile::tempdir().unwrap();
        let client = CoreClient::new(&server.base_url, &dir.path().join("core-token"));

        let snapshot = client.snapshot().unwrap_err();
        assert!(snapshot.is_unauthorized());
        assert_eq!(snapshot.code(), "unauthorized");
        assert_eq!(snapshot.status(), Some(401));
        let command_error: CommandError = snapshot.into();
        assert!(command_error.unauthorized);
        assert_eq!(command_error.code, "unauthorized");
        assert_eq!(command_error.status, Some(401));

        let resolve = client
            .resolve_conflict("a.txt", ResolveChoice::KeepBoth)
            .unwrap_err();
        assert_eq!(resolve.code(), "conflict_same_parent");
        assert_eq!(resolve.status(), Some(409));
        let command_error: CommandError = resolve.into();
        assert_eq!(command_error.status, Some(409));
        assert_eq!(command_error.message, "conflict already resolved");

        let diagnostics = client.diagnostics().unwrap_err();
        assert_eq!(diagnostics.code(), "daemon_starting");
        assert_eq!(diagnostics.status(), Some(503));

        // A 2xx body that does not match the contract is a Protocol error.
        let protocol = client.settings().unwrap_err();
        assert_eq!(protocol.code(), "protocol_error");
    }

    #[test]
    fn unreachable_core_is_unavailable_with_core_unavailable_code() {
        // Bind then drop a listener to obtain a definitely-closed port.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let dir = tempfile::tempdir().unwrap();
        let client = CoreClient::with_timeouts(
            &format!("http://127.0.0.1:{port}"),
            &dir.path().join("token"),
            Duration::from_millis(100),
            Duration::from_millis(300),
        );
        let error = client.snapshot().unwrap_err();
        assert!(error.is_unavailable());
        assert_eq!(error.code(), "core_unavailable");
        let command_error = CommandError::from(error);
        assert_eq!(command_error.code, "core_unavailable");
        assert!(command_error.status.is_none());
    }

    #[test]
    fn probe_account_regenerates_stale_token_and_retries_once() {
        let dir = tempfile::tempdir().unwrap();
        let token_file = dir.path().join("core-token");
        fs::write(&token_file, "stale\n").unwrap();
        let seen_headers = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
        let seen_clone = Arc::clone(&seen_headers);
        let token_for_handler = token_file.clone();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&calls);
        let server = MockServer::start(move |request, stream| {
            let auth = request.header("authorization").map(str::to_string);
            seen_clone.lock().unwrap().push(auth.clone());
            calls_clone.fetch_add(1, Ordering::SeqCst);
            match auth.as_deref() {
                Some("Bearer fresh") => write_json(
                    stream,
                    200,
                    "OK",
                    &json!({"authenticated": true, "configured": true, "username": "alice", "account": "alice", "server_url": "https://share.example", "auth_mode": "eac-user"}),
                ),
                _ => {
                    // The daemon rewrites/repairs the token file on a protected request.
                    let _ = fs::write(&token_for_handler, "fresh\n");
                    write_error(stream, 401, "unauthorized", "invalid bearer token");
                }
            }
        });
        let account = probe_account(&server.base_url, &token_file).unwrap();
        assert!(account.authenticated);
        assert_eq!(account.username.as_deref(), Some("alice"));
        let headers = seen_headers.lock().unwrap().clone();
        assert_eq!(headers.len(), 3);
        assert_eq!(headers[0].as_deref(), Some("Bearer stale"));
        assert_eq!(headers[1], None, "regeneration request is unauthenticated");
        assert_eq!(headers[2].as_deref(), Some("Bearer fresh"));
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn probe_account_reports_unauthorized_when_token_stays_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let token_file = dir.path().join("core-token");
        fs::write(&token_file, "stale\n").unwrap();
        let server = MockServer::start(|_request, stream| {
            write_error(stream, 401, "unauthorized", "invalid bearer token")
        });
        let error = probe_account(&server.base_url, &token_file).unwrap_err();
        assert!(error.is_unauthorized());
        assert_eq!(error.message(), "invalid bearer token");
        assert_eq!(server.requests().len(), 3);
    }

    #[test]
    fn health_probe_rejects_non_contract_responses() {
        let server = MockServer::start(|request, stream| match request.path.as_str() {
            "/health" => write_json(
                stream,
                200,
                "OK",
                &json!({"status": "ok", "core_version": "0.1.0", "contract_version": "1.0"}),
            ),
            _ => write_error(stream, 404, "not_found", "missing"),
        });
        let health = probe_health(&server.base_url).unwrap();
        assert_eq!(health.status, anyshare_core::contract::HealthStatus::Ok);
        assert_eq!(health.contract_version, "1.0");
    }

    #[test]
    fn sse_stream_connects_parses_events_and_reports_eof() {
        let server = MockServer::start(|_request, stream| {
            write_sse_head(stream, 200);
            write_sse_event(
                stream,
                8,
                "entry.state_changed",
                &json!({"relative_path": "a.txt", "state": "downloaded"}),
            );
            write_sse_event(stream, 9, "unknown.event", &json!({"x": 1}));
            let _ = stream.flush();
            std::thread::sleep(Duration::from_millis(80));
            let _ = stream.write_all(b": keep-alive\n\n");
            let _ = stream.flush();
        });
        let mut connection =
            SseConnection::connect(&server.base_url, Some("secret"), 7, Duration::from_secs(2))
                .unwrap();
        // Frames can arrive split across reads; keep reading until EOF.
        let mut events = Vec::new();
        let mut saw_keepalive_activity = false;
        let eof = loop {
            match connection.read_events() {
                Ok(batch) if batch.is_empty() => saw_keepalive_activity = true,
                Ok(batch) => events.extend(batch),
                Err(error) => break error,
            }
        };
        assert!(
            saw_keepalive_activity,
            "keep-alive bytes must count as stream activity"
        );
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].id, 8);
        assert_eq!(events[0].event_type, "entry.state_changed");
        assert_eq!(events[0].payload_str("relative_path"), Some("a.txt"));
        assert_eq!(events[1].event_type, "unknown.event");
        // After the mock closes the stream, the next read reports EOF as Unavailable.
        assert!(eof.is_unavailable(), "{eof:?}");

        let requests = server.take_requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].method, "GET");
        assert_eq!(requests[0].path, "/state/events?scope=gui&since=7");
        assert_eq!(requests[0].header("authorization"), Some("Bearer secret"));
        assert_eq!(requests[0].header("accept"), Some("text/event-stream"));
        assert_eq!(requests[0].header("x-contract-version"), Some("1.0"));
    }

    #[test]
    fn sse_stream_maps_401_and_503_responses() {
        let server = MockServer::start(|request, stream| match request.path.as_str() {
            "/state/events?scope=gui&since=0" => {
                write_error(stream, 401, "unauthorized", "invalid bearer token")
            }
            _ => write_error(stream, 503, "daemon_starting", "daemon is starting"),
        });
        let error = match SseConnection::connect(&server.base_url, None, 0, Duration::from_secs(1))
        {
            Ok(_) => panic!("expected error"),
            Err(error) => error,
        };
        assert!(error.is_unauthorized());
        assert_eq!(error.message(), "invalid bearer token");

        let error =
            match SseConnection::connect(&server.base_url, Some("t"), 5, Duration::from_secs(1)) {
                Ok(_) => panic!("expected error"),
                Err(error) => error,
            };
        assert_eq!(error.code(), "daemon_starting");
        assert_eq!(error.status(), Some(503));
    }

    #[test]
    fn candidates_use_port_file_then_preferred_port_and_explicit_url_wins() {
        let dir = tempfile::tempdir().unwrap();
        let mut location = CoreLocation::for_tests(dir.path().to_path_buf(), None);
        location.preferred_port = 18743;
        assert_eq!(location.candidates(), vec!["http://127.0.0.1:18743"]);
        fs::write(&location.port_file, "24567\n").unwrap();
        assert_eq!(
            location.candidates(),
            vec!["http://127.0.0.1:24567", "http://127.0.0.1:18743"]
        );
        fs::write(&location.port_file, "not-a-port").unwrap();
        assert_eq!(location.candidates(), vec!["http://127.0.0.1:18743"]);

        location.configured_port = Some(0);
        assert_eq!(location.candidates(), Vec::<String>::new());

        let explicit = CoreLocation::for_tests(
            dir.path().to_path_buf(),
            Some("http://127.0.0.1:19999".into()),
        );
        assert_eq!(explicit.candidates(), vec!["http://127.0.0.1:19999"]);
    }

    #[test]
    fn connect_or_launch_uses_running_daemon_from_port_file() {
        let dir = tempfile::tempdir().unwrap();
        let token_file = dir.path().join("core-token");
        fs::write(&token_file, "good\n").unwrap();
        let server = MockServer::start(|request, stream| {
            match (request.method.as_str(), request.path.as_str()) {
                ("GET", "/health") => write_json(
                    stream,
                    200,
                    "OK",
                    &json!({"status": "ok", "core_version": "0.1.0", "contract_version": "1.0"}),
                ),
                ("GET", "/account") => {
                    if request.header("authorization") == Some("Bearer good") {
                        write_json(
                            stream,
                            200,
                            "OK",
                            &json!({"authenticated": true, "configured": true, "username": "alice"}),
                        )
                    } else {
                        write_error(stream, 401, "unauthorized", "invalid bearer token")
                    }
                }
                _ => write_error(stream, 404, "not_found", "missing"),
            }
        });
        let port = server.addr.port();
        let mut location = CoreLocation::for_tests(dir.path().to_path_buf(), None);
        location.token_file = token_file;
        location.port_file = dir.path().join("core-port");
        fs::write(&location.port_file, format!("{port}\n")).unwrap();
        location.preferred_port = 1; // ensure the port file candidate is used
        let connected = location.connect_or_launch(false).unwrap();
        assert!(!connected.launched);
        assert_eq!(connected.base_url, format!("http://127.0.0.1:{port}"));
        assert!(connected.account.authenticated);
        assert_eq!(connected.client.snapshot().unwrap_err().code(), "not_found");
    }

    #[test]
    fn connect_or_launch_without_launch_reports_unavailable_for_dead_port() {
        let dir = tempfile::tempdir().unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let mut location = CoreLocation::for_tests(dir.path().to_path_buf(), None);
        location.preferred_port = port;
        location.configured_port = None;
        // Only probe this closed port.
        let error = location.connect_or_launch(false).unwrap_err();
        assert!(error.is_unavailable(), "{error:?}");
        assert_eq!(error.code(), "core_unavailable");
    }
}
