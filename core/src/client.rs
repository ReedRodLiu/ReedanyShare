use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde_json::{json, Value};

use crate::config;
use crate::contract::{
    error_codes, AccountResponse, CatalogResponse, ErrorResponse, LoginRequest, LoginResponse,
    PublishRequest, PublishResponse, ResolveChoice, ResolveRequest, ResolveResponse, Settings,
    SnapshotResponse, DEFAULT_PORT,
};
use crate::daemon::{
    legacy_doctor_report_from_diagnostics, local_doctor_report, resolve_data_directory,
    resolve_port_file, resolve_token_path,
};
use crate::error::{CoreError, CoreResult};

const DEFAULT_STARTUP_TIMEOUT_MS: u64 = 30_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ErrorContext {
    General,
    Login,
}

pub struct DaemonClient {
    base_url: String,
    token_file: PathBuf,
    http: reqwest::Client,
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

fn startup_timeout() -> Duration {
    for name in [
        "ANYSHARE_CORE_STARTUP_TIMEOUT_MS",
        "ANYSHARE_CORE_DAEMON_STARTUP_TIMEOUT_MS",
        "ANYSHARE_CORE_DAEMON_TIMEOUT_MS",
    ] {
        if let Some(value) = env_nonempty(name) {
            if let Ok(ms) = value.trim().parse::<u64>() {
                if ms > 0 {
                    return Duration::from_millis(ms);
                }
            }
        }
    }
    Duration::from_millis(DEFAULT_STARTUP_TIMEOUT_MS)
}

fn read_port_file(path: &Path) -> Option<u16> {
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if let Ok(port) = trimmed.parse::<u16>() {
        return Some(port);
    }
    serde_json::from_str::<Value>(trimmed)
        .ok()?
        .as_u64()
        .and_then(|value| u16::try_from(value).ok())
}

fn read_token_file(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn base_url_for_port(port: u16) -> String {
    format!("http://127.0.0.1:{}", port)
}

fn probe_http() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_millis(500))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

async fn probe_health(base_url: &str) -> bool {
    let client = probe_http();
    let Ok(response) = client.get(format!("{}/health", base_url)).send().await else {
        return false;
    };
    if response.status().as_u16() != 200 {
        return false;
    }
    let Ok(value) = response.json::<Value>().await else {
        return false;
    };
    value.get("status").and_then(Value::as_str).is_some()
        && value.get("core_version").and_then(Value::as_str).is_some()
        && value
            .get("contract_version")
            .and_then(Value::as_str)
            .is_some()
}

async fn probe_account(base_url: &str, token_file: &Path) -> bool {
    let Some(token) = read_token_file(token_file) else {
        return false;
    };
    let client = probe_http();
    let Ok(response) = client
        .get(format!("{}/account", base_url))
        .header("Authorization", format!("Bearer {}", token))
        .header("X-Contract-Version", "1")
        .send()
        .await
    else {
        return false;
    };
    response.status().as_u16() == 200
}

/// Ask an existing daemon to regenerate its token file by issuing an
/// unauthenticated protected request. The daemon validates/regenerates the
/// token before rejecting the request with 401, so the client can reread the
/// shared token file and retry without spawning a second daemon.
async fn trigger_token_regeneration(base_url: &str) -> bool {
    let client = probe_http();
    client
        .get(format!("{}/account", base_url))
        .header("X-Contract-Version", "1")
        .send()
        .await
        .is_ok()
}

async fn probe_daemon(base_url: &str, token_file: &Path) -> bool {
    if !probe_health(base_url).await {
        return false;
    }
    if probe_account(base_url, token_file).await {
        return true;
    }
    if trigger_token_regeneration(base_url).await {
        return probe_account(base_url, token_file).await;
    }
    false
}

fn port_in_use(host: &str, port: u16) -> bool {
    use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
    let Ok(mut addresses) = format!("{}:{}", host, port).to_socket_addrs() else {
        return false;
    };
    let Some(address) = addresses.next() else {
        return false;
    };
    let address: SocketAddr = address;
    TcpStream::connect_timeout(&address, Duration::from_millis(150)).is_ok()
}

fn daemon_executable() -> PathBuf {
    if let Some(value) = env_nonempty("ANYSHARE_CORE_DAEMON_EXECUTABLE") {
        return PathBuf::from(value);
    }
    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("anyshare-core"))
}

#[cfg(windows)]
mod windows_spawn {
    use std::ffi::c_void;

    const STD_INPUT_HANDLE: u32 = 0xFFFF_FFF6;
    const STD_OUTPUT_HANDLE: u32 = 0xFFFF_FFF5;
    const STD_ERROR_HANDLE: u32 = 0xFFFF_FFF4;
    const HANDLE_FLAG_INHERIT: u32 = 0x1;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(n_std_handle: u32) -> *mut c_void;
        fn GetHandleInformation(h_object: *mut c_void, lpdw_flags: *mut u32) -> i32;
        fn SetHandleInformation(h_object: *mut c_void, dw_mask: u32, dw_flags: u32) -> i32;
    }

    /// Temporarily clear the inherit flag on this process's standard handles
    /// while spawning the detached daemon. Without this, a CLI invoked with
    /// captured stdout/stderr pipes leaks those inheritable handles into the
    /// daemon, so the caller never sees EOF until the daemon exits.
    pub(super) struct DetachedStdHandleGuard {
        saved: Vec<(*mut c_void, u32)>,
    }

    impl DetachedStdHandleGuard {
        pub(super) fn new() -> Self {
            let mut saved = Vec::new();
            for id in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
                let handle = unsafe { GetStdHandle(id) };
                if handle.is_null() || handle as isize == -1 {
                    continue;
                }
                let mut flags = 0_u32;
                if unsafe { GetHandleInformation(handle, &mut flags) } != 0
                    && flags & HANDLE_FLAG_INHERIT != 0
                    && unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) } != 0
                {
                    saved.push((handle, flags));
                }
            }
            Self { saved }
        }
    }

    impl Drop for DetachedStdHandleGuard {
        fn drop(&mut self) {
            for (handle, flags) in &self.saved {
                unsafe {
                    SetHandleInformation(*handle, HANDLE_FLAG_INHERIT, *flags);
                }
            }
        }
    }
}

fn launch_daemon(
    config_path: Option<&Path>,
    local_version_root: Option<&Path>,
    force_ephemeral_port: bool,
) -> CoreResult<std::process::Child> {
    let executable = daemon_executable();
    let mut command = Command::new(&executable);
    if let Some(config_path) = config_path {
        command.arg("--config").arg(config_path);
    }
    command.arg("daemon");
    if let Some(root) = local_version_root {
        command.arg("--local-version-root").arg(root);
    }
    if force_ephemeral_port {
        command.arg("--port").arg("0");
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    let handle_guard = windows_spawn::DetachedStdHandleGuard::new();
    let spawned = command.spawn();
    #[cfg(windows)]
    drop(handle_guard);
    spawned.map_err(|error| {
        CoreError::runtime(format!("failed to launch anyshare-core daemon: {error}"))
    })
}

impl DaemonClient {
    pub fn with_base_url(base_url: String, token_file: PathBuf) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(120))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            token_file,
            http,
        }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Connect to an existing daemon or auto-launch one and wait for readiness.
    /// When `prefer_ephemeral` is true (or port 0 is configured), the launched
    /// daemon picks a free loopback port recorded in the per-data-dir port file.
    pub async fn ensure_daemon(
        config_path: Option<&Path>,
        local_version_root: Option<&Path>,
    ) -> CoreResult<Self> {
        if let Some(explicit) = env_nonempty("ANYSHARE_CORE_URL")
            .or_else(|| env_nonempty("ANYSHARE_CORE_BASE_URL"))
            .or_else(|| env_nonempty("ANYSHARE_CORE_DAEMON_URL"))
        {
            let base_url = explicit.trim_end_matches('/').to_string();
            return Ok(Self::with_base_url(base_url, resolve_token_path()));
        }
        let data_dir = resolve_data_directory();
        let token_file = resolve_token_path();
        let port_file = resolve_port_file(&data_dir);
        let configured_port_text = env_nonempty("ANYSHARE_CORE_PORT");
        let configured_port =
            match configured_port_text.as_deref() {
                Some(value) => Some(value.trim().parse::<u16>().map_err(|_| {
                    CoreError::value("ANYSHARE_CORE_PORT must be a valid port number")
                })?),
                None => None,
            };
        let preferred_port = configured_port.unwrap_or(DEFAULT_PORT);
        let mut probe_candidates: Vec<String> = Vec::new();
        if let Some(port) = read_port_file(&port_file) {
            probe_candidates.push(base_url_for_port(port));
        }
        if preferred_port != 0 {
            let candidate = base_url_for_port(preferred_port);
            if !probe_candidates.contains(&candidate) {
                probe_candidates.push(candidate);
            }
        }
        for candidate in &probe_candidates {
            if probe_daemon(candidate, &token_file).await {
                return Ok(Self::with_base_url(candidate.clone(), token_file));
            }
            if probe_health(candidate).await {
                // A daemon is already listening on this port. Never launch a
                // second daemon (and overwrite the shared port file) just
                // because this CLI process cannot read the daemon's bearer
                // token, e.g. a GUI-launched daemon using its app-group token.
                return Err(CoreError::named(
                    "AuthenticationError",
                    format!(
                        "an existing anyshare-core daemon at {candidate} rejected the bearer token file {}; stop it or set ANYSHARE_CORE_TOKEN_FILE to the daemon's token file",
                        token_file.display()
                    ),
                ));
            }
        }
        let force_ephemeral = match configured_port {
            Some(0) => true,
            Some(_) => false,
            None => preferred_port == 0 || port_in_use("127.0.0.1", preferred_port),
        };
        let mut child = launch_daemon(config_path, local_version_root, force_ephemeral)?;
        let deadline = Instant::now() + startup_timeout();
        loop {
            if let Ok(Some(status)) = child.try_wait() {
                return Err(CoreError::runtime(format!(
                    "anyshare-core daemon exited before becoming ready ({status})"
                )));
            }
            let probe_url = if let Some(port) = read_port_file(&port_file) {
                if port != 0 {
                    Some(base_url_for_port(port))
                } else {
                    None
                }
            } else if !force_ephemeral && preferred_port != 0 {
                Some(base_url_for_port(preferred_port))
            } else {
                None
            };
            if let Some(url) = probe_url {
                if probe_daemon(&url, &token_file).await {
                    // Leave the detached daemon running; dropping the handle
                    // intentionally does not terminate the child.
                    return Ok(Self::with_base_url(url, token_file));
                }
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(CoreError::named(
                    "TimeoutError",
                    "daemon did not become ready before the startup timeout",
                ));
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    fn parse_error_response(status: u16, body: &[u8]) -> CoreError {
        let parsed: Option<ErrorResponse> = serde_json::from_slice(body).ok();
        if let Some(error) = parsed {
            return map_api_error(status, &error.error.code, &error.error.message);
        }
        let message = format!("daemon returned HTTP {}", status);
        CoreError::runtime(message)
    }

    async fn request_json(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        context: ErrorContext,
    ) -> CoreResult<Value> {
        let (_, bytes) = self
            .request_raw(method, path, body, context, "application/json")
            .await?;
        serde_json::from_slice::<Value>(&bytes)
            .map_err(|_| CoreError::runtime("daemon returned an invalid JSON response"))
    }

    async fn request_raw(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        context: ErrorContext,
        accept: &str,
    ) -> CoreResult<(u16, Vec<u8>)> {
        let mut attempt = 0usize;
        loop {
            let token = match read_token_file(&self.token_file) {
                Some(token) => token,
                None => {
                    // The daemon regenerates a lost token file when it handles
                    // a protected request. Trigger that regeneration and
                    // reread the shared token before failing.
                    let _ = self
                        .http
                        .get(format!("{}/account", self.base_url))
                        .header("X-Contract-Version", "1")
                        .timeout(Duration::from_millis(500))
                        .send()
                        .await;
                    read_token_file(&self.token_file).ok_or_else(|| {
                        CoreError::runtime("daemon bearer token file is missing or unreadable")
                    })?
                }
            };
            let url = format!("{}{}", self.base_url, path);
            let mut request = self
                .http
                .request(method.parse().unwrap_or(reqwest::Method::GET), &url)
                .header("Authorization", format!("Bearer {}", token))
                .header("X-Contract-Version", "1")
                .header("Accept", accept);
            if let Some(payload) = body {
                request = request.header("Content-Type", "application/json").body(
                    serde_json::to_vec(payload).map_err(|error| {
                        CoreError::runtime(format!("failed to encode request JSON: {error}"))
                    })?,
                );
            }
            let response = request.send().await.map_err(|error| {
                if error.is_timeout() {
                    CoreError::named("TimeoutError", "daemon request timed out")
                } else {
                    CoreError::named(
                        "ConnectionError",
                        format!("daemon request failed: {}", error.without_url()),
                    )
                }
            })?;
            let status = response.status().as_u16();
            let bytes = response
                .bytes()
                .await
                .map_err(|_| {
                    CoreError::named("ConnectionError", "daemon response was interrupted")
                })?
                .to_vec();
            if status == 401 && attempt == 0 && context == ErrorContext::General {
                attempt += 1;
                continue;
            }
            if status >= 400 {
                return Err(Self::parse_error_response(status, &bytes));
            }
            return Ok((status, bytes));
        }
    }

    pub async fn get_json(&self, path: &str) -> CoreResult<Value> {
        self.request_json("GET", path, None, ErrorContext::General)
            .await
    }

    pub async fn post_json(&self, path: &str, body: &Value) -> CoreResult<Value> {
        self.request_json("POST", path, Some(body), ErrorContext::General)
            .await
    }

    pub async fn put_json(&self, path: &str, body: &Value) -> CoreResult<Value> {
        self.request_json("PUT", path, Some(body), ErrorContext::General)
            .await
    }

    pub async fn post_login(&self, body: &Value) -> CoreResult<Value> {
        self.request_json("POST", "/login", Some(body), ErrorContext::Login)
            .await
    }

    pub async fn get_bytes(&self, path: &str) -> CoreResult<Vec<u8>> {
        let (_, bytes) = self
            .request_raw(
                "GET",
                path,
                None,
                ErrorContext::General,
                "application/octet-stream",
            )
            .await?;
        Ok(bytes)
    }

    pub async fn get_diagnostics(&self) -> CoreResult<Value> {
        self.get_json("/diagnostics").await
    }

    pub async fn get_snapshot(&self) -> CoreResult<SnapshotResponse> {
        let value = self.get_json("/state/snapshot").await?;
        serde_json::from_value(value)
            .map_err(|_| CoreError::runtime("daemon returned an invalid snapshot"))
    }

    pub async fn get_settings(&self) -> CoreResult<Settings> {
        let value = self.get_json("/settings").await?;
        serde_json::from_value(value)
            .map_err(|_| CoreError::runtime("daemon returned invalid settings"))
    }

    pub async fn put_settings(&self, update: &Value) -> CoreResult<Settings> {
        let value = self.put_json("/settings", update).await?;
        serde_json::from_value(value)
            .map_err(|_| CoreError::runtime("daemon returned invalid settings"))
    }

    pub async fn get_catalog(&self) -> CoreResult<CatalogResponse> {
        let value = self.get_json("/catalog").await?;
        serde_json::from_value(value)
            .map_err(|_| CoreError::runtime("daemon returned an invalid catalog"))
    }

    pub async fn get_account(&self) -> CoreResult<AccountResponse> {
        let value = self.get_json("/account").await?;
        serde_json::from_value(value)
            .map_err(|_| CoreError::runtime("daemon returned invalid account data"))
    }

    pub async fn publish(&self, request: &PublishRequest) -> CoreResult<PublishResponse> {
        let value = serde_json::to_value(request).map_err(|error| {
            CoreError::runtime(format!("failed to encode publish request: {error}"))
        })?;
        let response = self.post_json("/publish", &value).await?;
        serde_json::from_value(response)
            .map_err(|_| CoreError::runtime("daemon returned an invalid publish response"))
    }

    pub async fn resolve_conflict(
        &self,
        path: &str,
        choice: ResolveChoice,
    ) -> CoreResult<ResolveResponse> {
        let encoded_path = percent_encode_path(path);
        let body = serde_json::to_value(ResolveRequest { choice })
            .map_err(|error| CoreError::runtime(error.to_string()))?;
        let response = self
            .post_json(&format!("/conflicts/{}/resolve", encoded_path), &body)
            .await?;
        serde_json::from_value(response)
            .map_err(|_| CoreError::runtime("daemon returned an invalid resolve response"))
    }

    pub async fn logout(&self) -> CoreResult<AccountResponse> {
        let response = self.post_json("/logout", &json!({})).await?;
        serde_json::from_value(response)
            .map_err(|_| CoreError::runtime("daemon returned invalid account data"))
    }

    pub async fn pause(&self) -> CoreResult<Value> {
        self.post_json("/sync/pause", &json!({})).await
    }

    pub async fn resume(&self) -> CoreResult<Value> {
        self.post_json("/sync/resume", &json!({})).await
    }

    pub async fn cancel_transfer(&self, id: &str) -> CoreResult<Value> {
        self.post_json(&format!("/transfers/{}/cancel", id), &json!({}))
            .await
    }

    pub async fn save_snapshot(&self) -> CoreResult<SnapshotResponse> {
        self.get_snapshot().await
    }
}

fn percent_encode_path(path: &str) -> String {
    let mut out = String::new();
    for byte in path.bytes() {
        let ch = byte as char;
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '~' | '/') {
            out.push(ch);
        } else {
            out.push_str(&format!("%{:02X}", byte));
        }
    }
    out
}

fn map_api_error(status: u16, code: &str, message: &str) -> CoreError {
    let message = if message.trim().is_empty() {
        format!("daemon returned error code {code}")
    } else {
        message.to_string()
    };
    match code {
        error_codes::UNAUTHORIZED => CoreError::runtime(message),
        error_codes::VALIDATION_FAILED => {
            if status >= 500 {
                CoreError::runtime(message)
            } else {
                CoreError::value(message)
            }
        }
        error_codes::NOT_FOUND => CoreError::not_found(message),
        error_codes::CONFLICT_SAME_PARENT => CoreError::named("SyncError", message),
        error_codes::BLOB_HASH_MISMATCH => CoreError::named("EndpointVerificationError", message),
        error_codes::ENDPOINT_UNREACHABLE => CoreError::named("ConnectionError", message),
        error_codes::TLS_PIN_FAILED => CoreError::runtime(message),
        error_codes::PAUSED => CoreError::runtime(message),
        error_codes::DAEMON_STARTING => CoreError::runtime(message),
        _ => {
            if status == 404 {
                CoreError::not_found(message)
            } else if status == 400 {
                CoreError::value(message)
            } else {
                CoreError::runtime(message)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// CLI command implementations routed through the daemon
// ---------------------------------------------------------------------------

pub async fn run_doctor(config_path: Option<&Path>) -> CoreResult<i32> {
    let _preflight = local_doctor_report(config_path)?;
    let client = DaemonClient::ensure_daemon(config_path, None).await?;
    let diagnostics = client.get_diagnostics().await?;
    let report = legacy_doctor_report_from_diagnostics(&diagnostics);
    println!(
        "{}",
        serde_json::to_string_pretty(&report)
            .map_err(|error| CoreError::runtime(format!("failed to encode JSON: {error}")))?
    );
    Ok(0)
}

pub async fn run_login(
    config_path: Option<&Path>,
    credential_source: Option<&str>,
    password_env: Option<&str>,
) -> CoreResult<i32> {
    let cfg = config::load_config(config_path)?;
    let password = crate::auth::resolve_password(&cfg, credential_source, password_env)?;
    let client = DaemonClient::ensure_daemon(config_path, None).await?;
    let body = serde_json::to_value(LoginRequest {
        username: cfg.username.clone(),
        password,
        probe_root: false,
        remember_password: false,
        server_url: None,
        auth_mode: None,
    })
    .map_err(|error| CoreError::runtime(error.to_string()))?;
    let response: LoginResponse = serde_json::from_value(client.post_login(&body).await?)
        .map_err(|_| CoreError::runtime("daemon returned an invalid login response"))?;
    let _ = client.get_account().await?;
    println!("{}", json!({"authenticated": response.authenticated}));
    Ok(0)
}

pub async fn run_login_test(
    config_path: Option<&Path>,
    credential_source: Option<&str>,
    password_env: Option<&str>,
) -> CoreResult<i32> {
    let cfg = config::load_config(config_path)?;
    let root_docid = cfg.remote_root_docid.clone().ok_or_else(|| {
        CoreError::value("remote root is not configured; use configure --remote-root-docid")
    })?;
    let password = crate::auth::resolve_password(&cfg, credential_source, password_env)?;
    let client = DaemonClient::ensure_daemon(config_path, None).await?;
    let body = serde_json::to_value(LoginRequest {
        username: cfg.username.clone(),
        password,
        probe_root: true,
        remember_password: false,
        server_url: None,
        auth_mode: None,
    })
    .map_err(|error| CoreError::runtime(error.to_string()))?;
    let response: LoginResponse = serde_json::from_value(client.post_login(&body).await?)
        .map_err(|_| CoreError::runtime("daemon returned an invalid login response"))?;
    let _ = client.get_account().await?;
    println!(
        "{}",
        json!({
            "authenticated": response.authenticated,
            "root_docid": response.root_docid.unwrap_or(root_docid),
            "folder_count": response.folder_count.unwrap_or(0),
            "file_count": response.file_count.unwrap_or(0)
        })
    );
    Ok(0)
}

fn strip_legacy_catalog_entry(entry: &Value) -> Value {
    let mut object = serde_json::Map::new();
    for key in [
        "record_id",
        "relative_path",
        "parent_record_id",
        "sha256",
        "size",
        "record_name",
        "content_name",
    ] {
        if let Some(value) = entry.get(key) {
            object.insert(key.to_string(), value.clone());
        }
    }
    Value::Object(object)
}

pub async fn run_version_list(
    config_path: Option<&Path>,
    local_version_root: Option<&Path>,
) -> CoreResult<i32> {
    let client = match local_version_root {
        Some(root) => {
            if !root.is_dir() {
                return Err(CoreError::not_found("local version root does not exist"));
            }
            DaemonClient::ensure_daemon(config_path, Some(root)).await?
        }
        None => {
            let cfg = config::load_config(config_path)?;
            cfg.remote_root_docid.as_ref().ok_or_else(|| {
                CoreError::value("remote root is not configured; use configure --remote-root-docid")
            })?;
            let client = DaemonClient::ensure_daemon(config_path, None).await?;
            if !client.get_account().await?.authenticated {
                return Err(CoreError::named(
                    "AuthenticationError",
                    "remote AnyShare session is not authenticated; run login first",
                ));
            }
            client
        }
    };
    let catalog = client.get_catalog().await?;
    let entries: Vec<Value> = catalog
        .entries
        .iter()
        .map(|entry| {
            let value = serde_json::to_value(entry).unwrap_or(Value::Null);
            strip_legacy_catalog_entry(&value)
        })
        .collect();
    let conflicts: Vec<Value> = catalog
        .conflicts
        .iter()
        .map(|conflict| serde_json::to_value(conflict).unwrap_or(Value::Null))
        .collect();
    let legacy = json!({
        "schema": catalog.schema,
        "entries": entries,
        "conflicts": conflicts
    });
    println!(
        "{}",
        serde_json::to_string(&legacy)
            .map_err(|error| CoreError::runtime(format!("failed to encode JSON: {error}")))?
    );
    Ok(0)
}

pub async fn run_version_fetch(
    config_path: Option<&Path>,
    record_id: &str,
    output: &Path,
    local_version_root: Option<&Path>,
) -> CoreResult<i32> {
    let client = match local_version_root {
        Some(root) => {
            if !root.is_dir() {
                return Err(CoreError::not_found("local version root does not exist"));
            }
            DaemonClient::ensure_daemon(config_path, Some(root)).await?
        }
        None => {
            let cfg = config::load_config(config_path)?;
            cfg.remote_root_docid.as_ref().ok_or_else(|| {
                CoreError::value("remote root is not configured; use configure --remote-root-docid")
            })?;
            let client = DaemonClient::ensure_daemon(config_path, None).await?;
            if !client.get_account().await?.authenticated {
                return Err(CoreError::named(
                    "AuthenticationError",
                    "remote AnyShare session is not authenticated; run login first",
                ));
            }
            client
        }
    };
    let catalog = client.get_catalog().await?;
    let entry = catalog
        .entries
        .iter()
        .find(|entry| entry.record_id == record_id)
        .cloned()
        .ok_or_else(|| CoreError::not_found("version record not found"))?;
    let bytes = client.get_bytes(&format!("/blob/{}", record_id)).await?;
    let hash = crate::versioned::sha256_bytes(&bytes);
    if hash != entry.sha256 || bytes.len() as i64 != entry.size {
        return Err(CoreError::named(
            "EndpointVerificationError",
            "fetched blob does not match catalog metadata",
        ));
    }
    let parent = match output.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    std::fs::create_dir_all(parent).map_err(CoreError::from)?;
    let tmp_path = parent.join(format!(".as-fetch-{}.tmp", uuid::Uuid::new_v4().simple()));
    let result: CoreResult<()> = (|| {
        use std::io::Write;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut handle = options.open(&tmp_path).map_err(CoreError::from)?;
        handle.write_all(&bytes).map_err(CoreError::from)?;
        handle.flush().map_err(CoreError::from)?;
        Ok(())
    })();
    if let Err(error) = result {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(error);
    }
    if let Err(error) = std::fs::rename(&tmp_path, output) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(CoreError::from(error));
    }
    let out = json!({
        "record_id": entry.record_id,
        "relative_path": entry.relative_path,
        "sha256": entry.sha256,
        "size": entry.size,
    });
    println!(
        "{}",
        serde_json::to_string(&out)
            .map_err(|error| CoreError::runtime(format!("failed to encode JSON: {error}")))?
    );
    Ok(0)
}

pub async fn run_version_publish(
    config_path: Option<&Path>,
    relative_path: &str,
    input: &Path,
    parent_record_id: Option<&str>,
    local_version_root: Option<&Path>,
) -> CoreResult<i32> {
    let data = std::fs::read(input).map_err(CoreError::from)?;
    let client = match local_version_root {
        Some(root) => {
            if !root.is_dir() {
                return Err(CoreError::not_found("local version root does not exist"));
            }
            DaemonClient::ensure_daemon(config_path, Some(root)).await?
        }
        None => {
            let cfg = config::load_config(config_path)?;
            cfg.remote_root_docid.as_ref().ok_or_else(|| {
                CoreError::value("remote root is not configured; use configure --remote-root-docid")
            })?;
            let client = DaemonClient::ensure_daemon(config_path, None).await?;
            if !client.get_account().await?.authenticated {
                return Err(CoreError::named(
                    "AuthenticationError",
                    "remote AnyShare session is not authenticated; run login first",
                ));
            }
            client
        }
    };
    let request = PublishRequest {
        path: relative_path.to_string(),
        blob: Value::String(base64::engine::general_purpose::STANDARD.encode(&data)),
        parent_record_id: parent_record_id.map(str::to_string),
        sha256: Some(crate::versioned::sha256_bytes(&data)),
    };
    let record = client.publish(&request).await?;
    let out = json!({
        "record_id": record.record_id,
        "relative_path": record.relative_path,
        "parent_record_id": record.parent_record_id,
        "sha256": record.sha256,
        "size": record.size,
        "record_name": record.record_name,
        "content_name": record.content_name,
    });
    println!(
        "{}",
        serde_json::to_string(&out)
            .map_err(|error| CoreError::runtime(format!("failed to encode JSON: {error}")))?
    );
    Ok(0)
}

pub struct ConfigureOptions {
    pub server_url: String,
    pub username: String,
    pub local_root: String,
    pub auth_mode: String,
    pub sync_mode: String,
    pub remote_root_docid: Option<String>,
    pub ca_bundle: Option<String>,
    pub tls_pinned_leaf_certificate: Option<String>,
    pub tls_pinned_leaf_sha256: Option<String>,
    pub connect_to_host: Option<String>,
    pub poll_interval: i64,
    pub max_file_mib: i64,
}

pub async fn run_configure(
    config_path: Option<&Path>,
    options: ConfigureOptions,
) -> CoreResult<i32> {
    let mut cfg = config::UserConfig {
        server_url: options.server_url,
        username: options.username,
        local_root: options.local_root,
        auth_mode: options.auth_mode,
        sync_mode: options.sync_mode,
        remote_root_docid: options.remote_root_docid,
        ca_bundle: options.ca_bundle,
        tls_pinned_leaf_certificate: options.tls_pinned_leaf_certificate,
        tls_pinned_leaf_sha256: options.tls_pinned_leaf_sha256,
        connect_to_host: options.connect_to_host,
        notice_accepted_version: 0,
        poll_interval_seconds: options.poll_interval,
        max_file_mib: options.max_file_mib,
        version: 1,
    };
    let path = config::save_config(&mut cfg, config_path)?;
    println!(
        "Configuration saved: {}\nThe configuration contains no password or session token.\nNext: AnyShareBidirSync list-libraries",
        path.display()
    );
    Ok(0)
}

pub async fn run_show_config(config_path: Option<&Path>) -> CoreResult<i32> {
    let cfg = config::load_config(config_path)?;
    let summary = cfg.safe_summary();
    println!(
        "{}",
        serde_json::to_string_pretty(&summary)
            .map_err(|e| CoreError::runtime(format!("failed to encode JSON: {e}")))?
    );
    Ok(0)
}

pub async fn run_credential_store(config_path: Option<&Path>) -> CoreResult<i32> {
    let cfg = config::load_config(config_path)?;
    let first = rpassword::prompt_password("AnyShare password (input is hidden): ")
        .map_err(|e| CoreError::os(e.to_string()))?;
    let second = rpassword::prompt_password("Re-enter password to confirm: ")
        .map_err(|e| CoreError::os(e.to_string()))?;
    if first != second {
        return Err(CoreError::value("password entries did not match"));
    }
    crate::credentials::CredentialStore::new(&cfg.server_url, &cfg.username)
        .store_password(&first)?;
    if crate::credentials::CredentialStore::uses_os_vault() {
        println!("Password saved in the current Windows user's Credential Manager.");
    } else {
        println!("Password saved in the local owner-only credential fallback store.");
    }
    Ok(0)
}

pub async fn run_credential_clear(config_path: Option<&Path>) -> CoreResult<i32> {
    let cfg = config::load_config(config_path)?;
    let removed =
        crate::credentials::CredentialStore::new(&cfg.server_url, &cfg.username).delete()?;
    if removed {
        println!("Saved password removed.");
    } else {
        println!("No saved password was present.");
    }
    Ok(0)
}

fn cli_remote_endpoint(
    config_path: Option<&Path>,
    root_docid: &str,
    credential_source: Option<&str>,
    password_env: Option<&str>,
) -> CoreResult<crate::anyendpoint::AnyShareEndpoint> {
    let cfg = config::load_config(config_path)?;
    let password = crate::auth::resolve_password(&cfg, credential_source, password_env)?;
    let data_dir = resolve_data_directory();
    std::fs::create_dir_all(&data_dir).map_err(CoreError::from)?;
    let endpoint =
        crate::anyendpoint::AnyShareEndpoint::new(cfg, root_docid, Some(password), Some(data_dir))?;
    endpoint.authenticate()?;
    Ok(endpoint)
}

fn run_cli_blocking<T, F>(action: F) -> CoreResult<T>
where
    T: Send + 'static,
    F: FnOnce() -> CoreResult<T> + Send + 'static,
{
    std::thread::spawn(action)
        .join()
        .map_err(|_| CoreError::runtime("remote CLI operation failed unexpectedly"))?
}

pub async fn run_list_libraries(
    config_path: Option<&Path>,
    credential_source: Option<&str>,
    password_env: Option<&str>,
) -> CoreResult<i32> {
    let config_path = config_path.map(Path::to_path_buf);
    let credential_source = credential_source.map(str::to_string);
    let password_env = password_env.map(str::to_string);
    let text = run_cli_blocking(move || {
        let cfg = config::load_config(config_path.as_deref())?;
        let root_docid = cfg
            .remote_root_docid
            .clone()
            .unwrap_or_else(|| "gns://temporary-config-only".to_string());
        let mut endpoint = cli_remote_endpoint(
            config_path.as_deref(),
            &root_docid,
            credential_source.as_deref(),
            password_env.as_deref(),
        )?;
        let libraries: Vec<Value> = crate::anyendpoint::owned_libraries(&mut endpoint)?
            .into_iter()
            .map(|(name, docid)| json!({"name": name, "docid": docid}))
            .collect();
        serde_json::to_string_pretty(&libraries)
            .map_err(|error| CoreError::runtime(format!("failed to encode JSON: {error}")))
    })?;
    println!("{text}");
    Ok(0)
}

pub async fn run_list_children(
    config_path: Option<&Path>,
    docid: &str,
    credential_source: Option<&str>,
    password_env: Option<&str>,
) -> CoreResult<i32> {
    if !docid.starts_with("gns://") {
        return Err(CoreError::value("docid must begin with gns://"));
    }
    let config_path = config_path.map(Path::to_path_buf);
    let docid = docid.to_string();
    let credential_source = credential_source.map(str::to_string);
    let password_env = password_env.map(str::to_string);
    let text = run_cli_blocking(move || {
        let endpoint = cli_remote_endpoint(
            config_path.as_deref(),
            &docid,
            credential_source.as_deref(),
            password_env.as_deref(),
        )?;
        let listing = endpoint.list_dir(&docid)?;
        let dirs = listing["dirs"]
            .as_array()
            .ok_or_else(|| CoreError::value("directory listing shape is invalid"))?;
        let files = listing["files"]
            .as_array()
            .ok_or_else(|| CoreError::value("directory listing shape is invalid"))?;
        let folders: Vec<Value> = dirs
            .iter()
            .filter(|item| item.is_object())
            .map(|item| {
                let name = item.get("name").cloned().unwrap_or(json!(""));
                let usable = |value: &Value| match value {
                    Value::Null => false,
                    Value::String(text) => !text.is_empty(),
                    _ => true,
                };
                let id = item
                    .get("docid")
                    .filter(|value| usable(value))
                    .or_else(|| item.get("id").filter(|value| usable(value)))
                    .cloned()
                    .unwrap_or(Value::Null);
                json!({"name": name, "docid": id})
            })
            .collect();
        let report = json!({"folders": folders, "file_count": files.len()});
        serde_json::to_string_pretty(&report)
            .map_err(|error| CoreError::runtime(format!("failed to encode JSON: {error}")))
    })?;
    println!("{text}");
    Ok(0)
}

pub async fn run_create_acceptance_folder(
    config_path: Option<&Path>,
    parent_docid: &str,
    name: &str,
    credential_source: Option<&str>,
    password_env: Option<&str>,
) -> CoreResult<i32> {
    if !parent_docid.starts_with("gns://") {
        return Err(CoreError::value("parent docid must begin with gns://"));
    }
    let suffix = name.strip_prefix("Codex-Sync-Acceptance-").unwrap_or("");
    if suffix.is_empty()
        || suffix.len() > 40
        || !suffix
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
    {
        return Err(CoreError::value(
            "acceptance folder name must use Codex-Sync-Acceptance-<short-id>",
        ));
    }
    let config_path = config_path.map(Path::to_path_buf);
    let parent_docid = parent_docid.to_string();
    let name = name.to_string();
    let credential_source = credential_source.map(str::to_string);
    let password_env = password_env.map(str::to_string);
    let text = run_cli_blocking(move || {
        let endpoint = cli_remote_endpoint(
            config_path.as_deref(),
            &parent_docid,
            credential_source.as_deref(),
            password_env.as_deref(),
        )?;
        let docid = endpoint.ensure_dir(&parent_docid, &name)?;
        serde_json::to_string(&json!({"name": name, "docid": docid}))
            .map_err(|error| CoreError::runtime(format!("failed to encode JSON: {error}")))
    })?;
    println!("{text}");
    Ok(0)
}

fn sync_cycle_once(config_path: Option<PathBuf>, password: String) -> CoreResult<Value> {
    use crate::anyendpoint::AnyShareEndpoint;
    use crate::engine::SyncEngine;
    use crate::filesystem::FilesystemEndpoint;
    use crate::state::{SyncState, VersionPublishIntents};
    use crate::versioned::{SyncEndpoint, SyncOptions, VersionStore, VersionSyncEngine};

    let cfg = config::load_config(config_path.as_deref())?;
    let root_docid = cfg.remote_root_docid.clone().ok_or_else(|| {
        CoreError::value("remote root is not configured; use configure --remote-root-docid")
    })?;
    let data_dir = resolve_data_directory();
    std::fs::create_dir_all(&data_dir).map_err(CoreError::from)?;
    let local = FilesystemEndpoint::with_max_file_bytes(
        &cfg.local_root,
        Some((cfg.max_file_mib.max(1) as u64) * 1024 * 1024),
    )?;
    let remote = AnyShareEndpoint::new(
        cfg.clone(),
        &root_docid,
        Some(password),
        Some(data_dir.clone()),
    )?;
    let state_path = config::default_state_path(&cfg.sync_mode);
    if let Some(parent) = state_path.parent() {
        std::fs::create_dir_all(parent).map_err(CoreError::from)?;
    }
    let state = SyncState::new(&state_path)?;

    if cfg.sync_mode == "versioned" {
        let intents = VersionPublishIntents::new(&state, local.identity(), remote.identity())?;
        let mut engine = VersionSyncEngine::new(local, VersionStore::new(remote), Some(state));
        let result = engine.sync_once(SyncOptions {
            preserve_conflicts: true,
            isolate_failures: true,
            intents: Some(&intents),
            ..Default::default()
        })?;
        for (path, error) in &result.failed {
            tracing::warn!(
                path = %path,
                error = %error,
                "versioned sync file failed; other files continue"
            );
        }
        for path in &result.conflicts {
            tracing::warn!(path = %path, "versioned sync conflict preserved");
        }
        return Ok(json!({
            "published": result.published.len(),
            "downloaded": result.downloaded.len(),
            "unchanged": result.unchanged.len(),
            "reconciled": result.reconciled.len(),
            "conflicts": result.conflicts.len(),
            "failed": result.failed.len(),
            "pending": result.pending.len(),
        }));
    }

    VersionStore::new(remote.clone()).assert_direct_mode_compatible()?;
    let mut engine = SyncEngine::new(local, remote, state)?;
    let result = engine.sync_once()?;
    Ok(json!({
        "uploaded": result.uploaded.len(),
        "downloaded": result.downloaded.len(),
        "new_conflicts": result.new_conflicts.len(),
        "frozen_conflicts": result.frozen_conflicts.len(),
        "resolved_conflicts": result.resolved_conflicts.len(),
        "unchanged": result.unchanged.len(),
    }))
}

pub async fn run_sync(
    config_path: Option<&Path>,
    credential_source: Option<&str>,
    password_env: Option<&str>,
    once: bool,
    interval: Option<u64>,
) -> CoreResult<i32> {
    let cfg = config::load_config(config_path)?;
    let interval = interval.unwrap_or(cfg.poll_interval_seconds as u64);
    if !(2..=3600).contains(&interval) {
        return Err(CoreError::value(
            "sync interval must be between 2 and 3600 seconds",
        ));
    }
    let password = crate::auth::resolve_password(&cfg, credential_source, password_env)?;
    let config_path = config_path.map(Path::to_path_buf);
    let mut retry_delay = interval;
    let max_retry_delay = interval.max(300);
    loop {
        let cycle_config = config_path.clone();
        let cycle_password = password.clone();
        let outcome =
            tokio::task::spawn_blocking(move || sync_cycle_once(cycle_config, cycle_password))
                .await
                .map_err(|e| CoreError::runtime(format!("sync worker failed: {e}")))?;
        match outcome {
            Ok(report) => {
                println!("{}", report);
                retry_delay = interval;
                if once {
                    return Ok(0);
                }
            }
            Err(error) => {
                tracing::warn!(error_type = error.python_name(), "sync cycle failed");
                if once {
                    return Ok(1);
                }
                let sleep_delay = retry_delay;
                retry_delay = max_retry_delay.min(interval.max(retry_delay.saturating_mul(2)));
                eprintln!(
                    "Sync cycle failed ({}); retrying after {} seconds.",
                    error.python_name(),
                    sleep_delay
                );
                tokio::time::sleep(Duration::from_secs(sleep_delay)).await;
                continue;
            }
        }
        tokio::time::sleep(Duration::from_secs(interval)).await;
    }
}
