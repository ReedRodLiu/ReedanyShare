mod support;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyshare_core::filesystem::FilesystemEndpoint;
use anyshare_core::versioned::VersionStore;
use base64::Engine as _;
use rsa::pkcs1::EncodeRsaPublicKey;
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde_json::{json, Value};
use support::*;

const BIN: &str = env!("CARGO_BIN_EXE_anyshare-core");

fn canonical_display(path: &Path) -> String {
    let text = std::fs::canonicalize(path).unwrap().display().to_string();
    #[cfg(windows)]
    {
        text.strip_prefix(r"\\?\").unwrap_or(&text).to_string()
    }
    #[cfg(not(windows))]
    {
        text
    }
}

fn clear_ambient_env(command: &mut Command) {
    for name in [
        "ANYSHARE_CORE_URL",
        "ANYSHARE_CORE_BASE_URL",
        "ANYSHARE_CORE_DAEMON_URL",
        "ANYSHARE_CORE_PORT",
        "ANYSHARE_CORE_DATA_DIR",
        "ANYSHARE_CORE_TOKEN_FILE",
        "ANYSHARE_CORE_STATE_DB",
        "ANYSHARE_CORE_LOCAL_VERSION_ROOT",
        "ANYSHARE_CORE_VERSION_ROOT",
        "ANYSHARE_CORE_DAEMON_EXECUTABLE",
        "ANYSHARE_CORE_STARTUP_TIMEOUT_MS",
        "ANYSHARE_CORE_DAEMON_STARTUP_TIMEOUT_MS",
        "ANYSHARE_CORE_DAEMON_TIMEOUT_MS",
        "ANYSHARE_CORE_DAEMON_IDLE_EXIT_MS",
        "ANYSHARE_CORE_DAEMON_STARTUP_DELAY_MS",
        "ANYSHARE_CORE_SYNC_INTERVAL_MS",
        "ANYSHARE_CORE_TEST_SYNC_HOLD_MS",
        "ANYSHARE_CORE_DISABLE_SYNC_LOOP",
        "ANYSHARE_SIGNIN_PUBLIC_KEY",
        "AS_BIDIR_PASSWORD",
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        command.env_remove(name);
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    root: PathBuf,
    config: Option<PathBuf>,
    data_dir: PathBuf,
    token_file: PathBuf,
    version_root: PathBuf,
    state_db: PathBuf,
    sync_root: PathBuf,
    extra_env: Vec<(String, String)>,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        // On macOS TMPDIR may live behind a symlink (`/var` -> `/private/var`);
        // the filesystem safety checks reject endpoint roots below symlinks.
        let root = std::fs::canonicalize(dir.path()).expect("canonical tempdir");
        let data_dir = root.join("appdata");
        let token_file = data_dir.join("core-token");
        let version_root = root.join("local-versions");
        let state_db = data_dir.join("core-state.sqlite3");
        let sync_root = root.join("sync-root");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&sync_root).unwrap();
        std::fs::create_dir_all(&version_root).unwrap();
        Self {
            _dir: dir,
            root,
            config: None,
            data_dir,
            token_file,
            version_root,
            state_db,
            sync_root,
            extra_env: Vec::new(),
        }
    }

    fn root(&self) -> &Path {
        &self.root
    }

    fn write_config(&mut self, value: &Value) -> PathBuf {
        let path = self.root.join("config.json");
        std::fs::write(&path, serde_json::to_string_pretty(value).unwrap()).unwrap();
        self.config = Some(path.clone());
        path
    }

    fn service_config(&mut self, extra: Value) -> PathBuf {
        std::fs::create_dir_all(&self.sync_root).unwrap();
        let value = config_json(
            &self.root,
            "https://sync.example.invalid",
            Some("gns://synthetic-root"),
            extra,
        );
        self.write_config(&value)
    }

    fn port_file(&self) -> PathBuf {
        self.data_dir.join("core-port")
    }

    fn token(&self) -> String {
        std::fs::read_to_string(&self.token_file)
            .unwrap()
            .trim()
            .to_string()
    }

    fn start(&self) -> DaemonHandle {
        let _ = std::fs::remove_file(self.port_file());
        let mut command = Command::new(BIN);
        if let Some(config) = &self.config {
            command.arg("--config").arg(config);
        }
        command
            .arg("daemon")
            .arg("--host")
            .arg("127.0.0.1")
            .arg("--port")
            .arg("0")
            .arg("--data-dir")
            .arg(&self.data_dir)
            .arg("--token-file")
            .arg(&self.token_file)
            .arg("--local-version-root")
            .arg(&self.version_root)
            .arg("--state-db")
            .arg(&self.state_db)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        clear_ambient_env(&mut command);
        command.env("LOCALAPPDATA", self.data_dir.parent().unwrap());
        for (key, value) in &self.extra_env {
            command.env(key, value);
        }
        let mut child = command.spawn().expect("spawn daemon");
        let deadline = Instant::now() + Duration::from_secs(12);
        loop {
            if let Ok(Some(status)) = child.try_wait() {
                panic!("daemon exited before ready: {status}");
            }
            let port = std::fs::read_to_string(self.port_file())
                .ok()
                .and_then(|raw| raw.trim().parse::<u16>().ok())
                .filter(|port| *port != 0);
            let token = std::fs::read_to_string(&self.token_file)
                .ok()
                .map(|raw| raw.trim().to_string())
                .filter(|token| !token.is_empty());
            if let (Some(port), Some(token)) = (port, token) {
                if let Ok(response) =
                    std::panic::catch_unwind(|| http(port, "GET", "/health", None, None, None))
                {
                    if response.status == 200 {
                        return DaemonHandle { child, port, token };
                    }
                }
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("daemon did not become ready before timeout");
            }
            thread::sleep(Duration::from_millis(25));
        }
    }
}

struct DaemonHandle {
    child: Child,
    port: u16,
    token: String,
}

impl Drop for DaemonHandle {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[derive(Debug)]
struct RawResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl RawResponse {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|error| {
            panic!(
                "body is not JSON ({error}): status={} body={:?}",
                self.status,
                String::from_utf8_lossy(&self.body)
            )
        })
    }

    fn header(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(key, _)| *key == lower)
            .map(|(_, value)| value.as_str())
    }
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

fn parse_head(head: &[u8]) -> (u16, Vec<(String, String)>) {
    let text = std::str::from_utf8(head).expect("utf8 response head");
    let mut lines = text.split("\r\n");
    let status_line = lines.next().expect("status line");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse::<u16>()
        .expect("numeric status");
    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    (status, headers)
}

fn http(
    port: u16,
    method: &str,
    path: &str,
    token: Option<&str>,
    version: Option<&str>,
    body: Option<&[u8]>,
) -> RawResponse {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect to daemon");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut request =
        format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
    if let Some(token) = token {
        request.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    if let Some(version) = version {
        request.push_str(&format!("X-Contract-Version: {version}\r\n"));
    }
    if let Some(body) = body {
        request.push_str("Content-Type: application/json\r\n");
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).unwrap();
    if let Some(body) = body {
        stream.write_all(body).unwrap();
    }
    stream.flush().unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read response");
    let header_end = find_header_end(&raw).expect("response header terminator");
    let (status, headers) = parse_head(&raw[..header_end]);
    let response_body = raw[header_end + 4..].to_vec();
    RawResponse {
        status,
        headers,
        body: response_body,
    }
}

fn get_authed(handle: &DaemonHandle, path: &str) -> RawResponse {
    http(
        handle.port,
        "GET",
        path,
        Some(&handle.token),
        Some("1"),
        None,
    )
}

fn post_json(handle: &DaemonHandle, path: &str, value: &Value) -> RawResponse {
    let body = serde_json::to_vec(value).unwrap();
    http(
        handle.port,
        "POST",
        path,
        Some(&handle.token),
        Some("1"),
        Some(&body),
    )
}

fn put_json(handle: &DaemonHandle, path: &str, value: &Value) -> RawResponse {
    let body = serde_json::to_vec(value).unwrap();
    http(
        handle.port,
        "PUT",
        path,
        Some(&handle.token),
        Some("1"),
        Some(&body),
    )
}

#[derive(Debug, Clone)]
struct SseFrame {
    id: Option<u64>,
    event: String,
    data: Value,
}

struct SseClient {
    receiver: Receiver<SseFrame>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

fn flush_sse_line(
    line: &[u8],
    id: &mut Option<u64>,
    event: &mut String,
    data: &mut Vec<String>,
    frames: &mut Vec<SseFrame>,
) {
    let line = std::str::from_utf8(line).expect("utf8 sse line");
    if line.is_empty() {
        if !data.is_empty() {
            let payload = data.join("\n");
            let parsed: Value = serde_json::from_str(&payload)
                .unwrap_or_else(|error| panic!("invalid SSE data JSON ({error}): {payload:?}"));
            frames.push(SseFrame {
                id: *id,
                event: if event.is_empty() {
                    "message".to_string()
                } else {
                    event.clone()
                },
                data: parsed,
            });
        }
        *id = None;
        event.clear();
        data.clear();
        return;
    }
    if line.starts_with(':') {
        return;
    }
    if let Some((field, value)) = line.split_once(':') {
        let value = value.strip_prefix(' ').unwrap_or(value);
        match field {
            "id" => *id = value.parse::<u64>().ok(),
            "event" => *event = value.to_string(),
            "data" => data.push(value.to_string()),
            _ => {}
        }
    }
}

fn drain_sse_lines(
    buffer: &mut Vec<u8>,
    id: &mut Option<u64>,
    event: &mut String,
    data: &mut Vec<String>,
    frames: &mut Vec<SseFrame>,
) {
    while let Some(position) = buffer.iter().position(|byte| *byte == b'\n') {
        let mut line: Vec<u8> = buffer.drain(..=position).collect();
        line.pop();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        flush_sse_line(&line, id, event, data, frames);
    }
}

fn open_sse(port: u16, token: &str, path: &str) -> SseClient {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect sse");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nX-Contract-Version: 1\r\nAccept: text/event-stream\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        if let Some(position) = find_header_end(&buffer) {
            break position;
        }
        let read = stream.read(&mut chunk).expect("read sse headers");
        assert!(read > 0, "sse closed before headers");
        buffer.extend_from_slice(&chunk[..read]);
    };
    let (status, headers) = parse_head(&buffer[..header_end]);
    assert_eq!(status, 200);
    assert!(
        headers
            .iter()
            .any(|(key, value)| key == "content-type" && value.starts_with("text/event-stream")),
        "missing event-stream content type: {headers:?}"
    );
    let mut initial = buffer[header_end + 4..].to_vec();
    stream
        .set_read_timeout(Some(Duration::from_millis(80)))
        .unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_thread = Arc::clone(&stop);
    let (sender, receiver) = mpsc::channel();
    let handle = thread::spawn(move || {
        let mut id = None;
        let mut event = String::new();
        let mut data = Vec::new();
        let mut frames = Vec::new();
        drain_sse_lines(&mut initial, &mut id, &mut event, &mut data, &mut frames);
        for frame in frames {
            if sender.send(frame).is_err() {
                return;
            }
        }
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 4096];
        while !stop_thread.load(Ordering::SeqCst) {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(read) => {
                    buffer.extend_from_slice(&chunk[..read]);
                    let mut frames = Vec::new();
                    drain_sse_lines(&mut buffer, &mut id, &mut event, &mut data, &mut frames);
                    for frame in frames {
                        if sender.send(frame).is_err() {
                            return;
                        }
                    }
                }
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        || error.kind() == std::io::ErrorKind::TimedOut => {}
                Err(_) => break,
            }
        }
    });
    SseClient {
        receiver,
        stop,
        handle: Some(handle),
    }
}

impl SseClient {
    fn next_frame(&self, timeout: Duration) -> SseFrame {
        self.receiver
            .recv_timeout(timeout)
            .unwrap_or_else(|error| panic!("timed out waiting for SSE frame: {error}"))
    }

    fn take(&self, count: usize) -> Vec<SseFrame> {
        (0..count)
            .map(|_| self.next_frame(Duration::from_secs(5)))
            .collect()
    }
}

impl Drop for SseClient {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

struct Schema {
    root: Value,
}

impl Schema {
    fn export() -> Self {
        let output = run_cli(&["contract", "export"], &[], &[]);
        assert_eq!(output.status.code(), Some(0));
        let root: Value = serde_json::from_slice(&output.stdout).expect("schema JSON");
        Self { root }
    }

    fn resolve(&self, reference: &str) -> Result<&Value, String> {
        let name = reference
            .strip_prefix("#/$defs/")
            .ok_or_else(|| format!("unsupported $ref {reference}"))?;
        self.root
            .get("$defs")
            .and_then(|defs| defs.get(name))
            .ok_or_else(|| format!("missing schema definition {name}"))
    }

    fn validate(&self, definition: &str, value: &Value) {
        let reference = format!("#/$defs/{definition}");
        if let Err(error) = self.check_ref(&reference, value, "$") {
            panic!("schema validation failed for {definition}: {error}\nvalue={value}");
        }
    }

    fn check_ref(&self, reference: &str, value: &Value, path: &str) -> Result<(), String> {
        let schema = self.resolve(reference)?;
        self.check(schema, value, path)
    }

    fn check(&self, schema: &Value, value: &Value, path: &str) -> Result<(), String> {
        if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
            self.check_ref(reference, value, path)?;
        }
        if let Some(any_of) = schema.get("anyOf").and_then(Value::as_array) {
            let mut errors = Vec::new();
            let mut matched = false;
            for candidate in any_of {
                match self.check(candidate, value, path) {
                    Ok(()) => {
                        matched = true;
                        break;
                    }
                    Err(error) => errors.push(error),
                }
            }
            if !matched {
                return Err(format!(
                    "{path}: value {value} did not match anyOf: {}",
                    errors.join("; ")
                ));
            }
        }
        if let Some(expected) = schema.get("const") {
            if value != expected {
                return Err(format!("{path}: expected const {expected}, got {value}"));
            }
        }
        if let Some(options) = schema.get("enum").and_then(Value::as_array) {
            if !options.contains(value) {
                return Err(format!("{path}: {value} is not one of {options:?}"));
            }
        }
        if let Some(kind) = schema.get("type") {
            let matches = match kind {
                Value::String(kind) => type_matches(kind, value),
                Value::Array(kinds) => kinds.iter().any(|kind| {
                    kind.as_str()
                        .map(|kind| type_matches(kind, value))
                        .unwrap_or(false)
                }),
                _ => false,
            };
            if !matches {
                return Err(format!("{path}: expected type {kind}, got {value}"));
            }
        }
        if let Some(text) = value.as_str() {
            if let Some(min) = schema.get("minLength").and_then(Value::as_u64) {
                if (text.chars().count() as u64) < min {
                    return Err(format!("{path}: string shorter than {min}"));
                }
            }
        }
        if let Some(number) = value.as_f64() {
            if let Some(min) = schema.get("minimum").and_then(Value::as_f64) {
                if number < min {
                    return Err(format!("{path}: {number} is below minimum {min}"));
                }
            }
            if let Some(max) = schema.get("maximum").and_then(Value::as_f64) {
                if number > max {
                    return Err(format!("{path}: {number} is above maximum {max}"));
                }
            }
        }
        if let Some(object) = value.as_object() {
            if let Some(required) = schema.get("required").and_then(Value::as_array) {
                for key in required.iter().filter_map(Value::as_str) {
                    if !object.contains_key(key) {
                        return Err(format!("{path}: missing required property {key}"));
                    }
                }
            }
            let properties = schema.get("properties").and_then(Value::as_object);
            if let Some(properties) = properties {
                for (key, property_schema) in properties {
                    if let Some(property_value) = object.get(key) {
                        self.check(property_schema, property_value, &format!("{path}.{key}"))?;
                    }
                }
            }
            if schema.get("additionalProperties") == Some(&Value::Bool(false)) {
                if let Some(properties) = properties {
                    for key in object.keys() {
                        if !properties.contains_key(key) {
                            return Err(format!("{path}: unexpected property {key}"));
                        }
                    }
                }
            }
        }
        if let Some(items) = value.as_array() {
            if let Some(item_schema) = schema.get("items") {
                for (index, item) in items.iter().enumerate() {
                    self.check(item_schema, item, &format!("{path}[{index}]"))?;
                }
            }
        }
        Ok(())
    }
}

fn type_matches(kind: &str, value: &Value) -> bool {
    match kind {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "null" => value.is_null(),
        "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
        "number" => value.is_number(),
        _ => false,
    }
}

fn run_cli(args: &[&str], envs: &[(String, String)], removals: &[&str]) -> Output {
    let mut command = Command::new(BIN);
    command.args(args);
    clear_ambient_env(&mut command);
    for (key, value) in envs {
        command.env(key, value);
    }
    for key in removals {
        command.env_remove(key);
    }
    command.output().expect("run anyshare-core")
}

fn fixture_envs(fixture: &Fixture) -> Vec<(String, String)> {
    let parent = fixture.data_dir.parent().unwrap();
    vec![
        ("LOCALAPPDATA".to_string(), parent.display().to_string()),
        (
            "ANYSHARE_CORE_DATA_DIR".to_string(),
            fixture.data_dir.display().to_string(),
        ),
        (
            "ANYSHARE_CORE_TOKEN_FILE".to_string(),
            fixture.token_file.display().to_string(),
        ),
        (
            "ANYSHARE_CORE_STATE_DB".to_string(),
            fixture.state_db.display().to_string(),
        ),
        (
            "ANYSHARE_CORE_LOCAL_VERSION_ROOT".to_string(),
            fixture.version_root.display().to_string(),
        ),
        ("ANYSHARE_CORE_PORT".to_string(), "0".to_string()),
    ]
}

fn error_code(response: &RawResponse) -> (String, bool) {
    let json = response.json();
    let error = json.get("error").expect("error object");
    (
        error["code"].as_str().expect("code").to_string(),
        error["retryable"].as_bool().expect("retryable"),
    )
}

fn publish(
    handle: &DaemonHandle,
    schema: &Schema,
    path: &str,
    content: &[u8],
    parent: Option<&str>,
) -> Value {
    let mut request = json!({
        "path": path,
        "blob": base64::engine::general_purpose::STANDARD.encode(content),
    });
    if let Some(parent) = parent {
        request["parent_record_id"] = Value::String(parent.to_string());
    }
    let response = post_json(handle, "/publish", &request);
    assert_eq!(
        response.status,
        200,
        "publish failed: {}",
        String::from_utf8_lossy(&response.body)
    );
    let value = response.json();
    schema.validate("PublishResponse", &value);
    value
}

fn event_types(frames: &[SseFrame]) -> Vec<String> {
    frames
        .iter()
        .map(|frame| frame.event.clone())
        .collect::<Vec<_>>()
}

fn assert_contiguous_ids(frames: &[SseFrame], first: u64) {
    for (offset, frame) in frames.iter().enumerate() {
        let expected = first + offset as u64;
        assert_eq!(frame.id, Some(expected), "frame {offset} id mismatch");
        assert_eq!(frame.data["id"], expected);
        assert_eq!(frame.data["type"], frame.event);
        assert!(frame.data["timestamp"].as_u64().is_some());
        assert!(frame.data["data"].is_object());
    }
}

#[test]
fn contract_export_and_http_schema_are_machine_readable() {
    let schema = Schema::export();
    assert_eq!(
        schema.root["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
    assert_eq!(schema.root["contract_version"], "1.0");
    assert_eq!(schema.root["supported_major_versions"], json!([1]));
    assert_eq!(schema.root["event_types"].as_array().unwrap().len(), 14);
    assert_eq!(schema.root["error_codes"].as_array().unwrap().len(), 10);
    for name in [
        "ErrorResponse",
        "HealthResponse",
        "AccountResponse",
        "CatalogEntry",
        "CatalogResponse",
        "PublishRequest",
        "PublishResponse",
        "ResolveRequest",
        "ResolveResponse",
        "Settings",
        "SnapshotResponse",
        "EventEnvelope",
        "DiagnosticsResponse",
        "LoginRequest",
        "LoginResponse",
    ] {
        assert!(
            schema.root["$defs"].get(name).is_some(),
            "missing definition {name}"
        );
    }
    for endpoint in [
        "/health",
        "/account",
        "/login",
        "/logout",
        "/catalog",
        "/blob/{record_id}",
        "/publish",
        "/conflicts/{path}/resolve",
        "/diagnostics",
        "/settings",
        "/sync/pause",
        "/sync/resume",
        "/transfers/{id}/cancel",
        "/state/snapshot",
        "/state/events",
        "/contract/schema",
        "/onboarding/libraries",
        "/onboarding/children",
        "/onboarding/root/probe",
        "/onboarding/root/bind-by-docid",
        "/onboarding/root/create",
    ] {
        assert!(
            schema.root["endpoints"].get(endpoint).is_some(),
            "missing endpoint {endpoint}"
        );
    }

    let fixture = Fixture::new();
    let handle = fixture.start();
    let unauthenticated = http(
        handle.port,
        "GET",
        "/contract/schema",
        None,
        Some("1"),
        None,
    );
    assert_eq!(unauthenticated.status, 401);
    let remote = get_authed(&handle, "/contract/schema");
    assert_eq!(remote.status, 200);
    let remote_schema = remote.json();
    assert_eq!(remote_schema, schema.root);

    let health = http(handle.port, "GET", "/health", None, None, None);
    assert_eq!(health.status, 200);
    let health_json = health.json();
    schema.validate("HealthResponse", &health_json);
    assert_eq!(health_json["status"], "ok");
    assert_eq!(health_json["contract_version"], "1.0");
    assert_eq!(
        health.header("x-contract-version"),
        Some("1.0"),
        "health must advertise the contract version"
    );
}

#[test]
fn bearer_token_and_contract_version_negotiation() {
    let schema = Schema::export();
    let fixture = Fixture::new();
    let handle = fixture.start();

    let metadata = std::fs::metadata(&fixture.token_file).unwrap();
    assert_eq!(metadata.len(), 64);
    assert!(handle.token.bytes().all(|byte| byte.is_ascii_hexdigit()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    }

    for path in ["/account", "/catalog", "/state/snapshot", "/settings"] {
        let missing = http(handle.port, "GET", path, None, Some("1"), None);
        assert_eq!(missing.status, 401, "path {path}");
        assert_eq!(missing.header("www-authenticate"), Some("Bearer"));
        let (code, retryable) = error_code(&missing);
        assert_eq!(code, "unauthorized");
        assert!(!retryable);
        schema.validate("ErrorResponse", &missing.json());
    }

    let wrong = http(
        handle.port,
        "GET",
        "/account",
        Some("0".repeat(64).as_str()),
        Some("1"),
        None,
    );
    assert_eq!(wrong.status, 401);
    let (code, _) = error_code(&wrong);
    assert_eq!(code, "unauthorized");

    for version in ["1", "1.0", "1.9", " 1.2 "] {
        let response = http(
            handle.port,
            "GET",
            "/account",
            Some(&handle.token),
            Some(version),
            None,
        );
        assert_eq!(response.status, 200, "version {version:?}");
        assert_eq!(response.header("x-contract-version"), Some("1.0"));
        schema.validate("AccountResponse", &response.json());
    }

    for version in ["2", "0", "abc", "1.x"] {
        let response = http(
            handle.port,
            "GET",
            "/account",
            Some(&handle.token),
            Some(version),
            None,
        );
        assert_eq!(response.status, 406, "version {version:?}");
        let value = response.json();
        schema.validate("ErrorResponse", &value);
        assert_eq!(value["error"]["code"], "validation_failed");
        assert_eq!(value["error"]["retryable"], false);
        assert_eq!(value["supported_major_versions"], json!([1]));
        assert_eq!(value["supported_versions"], json!(["1", "1.0"]));
        assert_eq!(value["contract_version"], "1.0");
        assert!(value["error"]["message"]
            .as_str()
            .unwrap()
            .contains("major version"));
    }

    let no_header = http(
        handle.port,
        "GET",
        "/account",
        Some(&handle.token),
        None,
        None,
    );
    assert_eq!(no_header.status, 200);
    let empty_header = http(
        handle.port,
        "GET",
        "/account",
        Some(&handle.token),
        Some(""),
        None,
    );
    assert_eq!(empty_header.status, 200);

    // Version preference is negotiated before authentication: a bad major
    // returns 406 even when the bearer token is missing.
    let bad_version_without_token = http(handle.port, "GET", "/account", None, Some("2"), None);
    assert_eq!(bad_version_without_token.status, 406);

    let account = get_authed(&handle, "/account").json();
    schema.validate("AccountResponse", &account);
    assert_eq!(account["authenticated"], false);
    assert_eq!(account["configured"], false);

    let wrong_method = http(
        handle.port,
        "POST",
        "/account",
        Some(&handle.token),
        Some("1"),
        Some(b"{}"),
    );
    assert_eq!(wrong_method.status, 405);
    assert_eq!(error_code(&wrong_method).0, "validation_failed");
}

#[test]
fn settings_catalog_diagnostics_pause_and_snapshot_flow() {
    let schema = Schema::export();
    let mut fixture = Fixture::new();
    let config_path = fixture.service_config(json!({}));
    let handle = fixture.start();

    let catalog = get_authed(&handle, "/catalog");
    assert_eq!(catalog.status, 200);
    let catalog_json = catalog.json();
    schema.validate("CatalogResponse", &catalog_json);
    assert_eq!(catalog_json["schema"], "anyshare-version-catalog-v1");
    assert!(catalog_json["entries"].as_array().unwrap().is_empty());
    assert!(catalog_json["conflicts"].as_array().unwrap().is_empty());

    let diagnostics = get_authed(&handle, "/diagnostics");
    assert_eq!(diagnostics.status, 200);
    let diagnostics_json = diagnostics.json();
    schema.validate("DiagnosticsResponse", &diagnostics_json);
    assert_eq!(diagnostics_json["configured"], true);
    assert_eq!(
        diagnostics_json["server_url"],
        "https://sync.example.invalid"
    );
    assert_eq!(diagnostics_json["username_configured"], true);
    assert_eq!(diagnostics_json["remote_root_configured"], true);
    assert_eq!(diagnostics_json["contract_version"], "1.0");
    assert_eq!(
        diagnostics_json["local_root"],
        canonical_display(&fixture.sync_root)
    );
    assert_eq!(
        diagnostics_json["config_path"],
        config_path.display().to_string()
    );
    assert_eq!(diagnostics_json["local_root_is_directory"], true);

    let snapshot = get_authed(&handle, "/state/snapshot");
    assert_eq!(snapshot.status, 200);
    let snapshot_json = snapshot.json();
    schema.validate("SnapshotResponse", &snapshot_json);
    assert_eq!(snapshot_json["paused"], false);
    assert_eq!(snapshot_json["connection"], "offline");
    assert_eq!(snapshot_json["account"]["configured"], true);
    assert_eq!(snapshot_json["account"]["authenticated"], false);
    assert!(snapshot_json["entries"].as_array().unwrap().is_empty());

    let settings = get_authed(&handle, "/settings");
    assert_eq!(settings.status, 200);
    let settings_json = settings.json();
    schema.validate("Settings", &settings_json);
    assert_eq!(settings_json["autostart"], false);
    assert_eq!(settings_json["catalog_refresh_secs"], 30);
    assert_eq!(
        settings_json["sync_root"],
        canonical_display(&fixture.sync_root)
    );

    let updated = put_json(
        &handle,
        "/settings",
        &json!({"autostart": true, "catalog_refresh_secs": 45}),
    );
    assert_eq!(updated.status, 200);
    let updated_json = updated.json();
    schema.validate("Settings", &updated_json);
    assert_eq!(updated_json["autostart"], true);
    assert_eq!(updated_json["catalog_refresh_secs"], 45);
    let persisted = get_authed(&handle, "/settings").json();
    assert_eq!(persisted, updated_json);
    let settings_file: Value =
        serde_json::from_slice(&std::fs::read(fixture.data_dir.join("settings.json")).unwrap())
            .unwrap();
    assert_eq!(settings_file["catalog_refresh_secs"], 45);

    for bad in [
        json!({"unknown": 1}),
        json!({"catalog_refresh_secs": 0}),
        json!({"catalog_refresh_secs": 90000}),
        json!({"autostart": "yes"}),
        json!({"sync_root": "   "}),
    ] {
        let response = put_json(&handle, "/settings", &bad);
        assert_eq!(response.status, 400, "body {bad}");
        assert_eq!(error_code(&response).0, "validation_failed");
        schema.validate("ErrorResponse", &response.json());
    }
    let invalid_json = http(
        handle.port,
        "PUT",
        "/settings",
        Some(&handle.token),
        Some("1"),
        Some(b"not-json"),
    );
    assert_eq!(invalid_json.status, 400);
    let delete = http(
        handle.port,
        "DELETE",
        "/settings",
        Some(&handle.token),
        Some("1"),
        None,
    );
    assert_eq!(delete.status, 405);

    let paused = post_json(&handle, "/sync/pause", &json!({}));
    assert_eq!(paused.status, 200);
    assert_eq!(paused.json(), json!({"paused": true}));
    let blocked = post_json(
        &handle,
        "/publish",
        &json!({"path": "blocked.txt", "blob": ""}),
    );
    assert_eq!(blocked.status, 409);
    let (code, retryable) = error_code(&blocked);
    assert_eq!(code, "paused");
    assert!(retryable);
    schema.validate("ErrorResponse", &blocked.json());
    let snapshot_paused = get_authed(&handle, "/state/snapshot").json();
    assert_eq!(snapshot_paused["paused"], true);

    let resumed = post_json(&handle, "/sync/resume", &json!({}));
    assert_eq!(resumed.status, 200);
    assert_eq!(resumed.json(), json!({"paused": false}));

    let invalid_scope = get_authed(&handle, "/state/events?scope=bogus");
    assert_eq!(invalid_scope.status, 400);
    schema.validate("ErrorResponse", &invalid_scope.json());
    assert_eq!(error_code(&invalid_scope).0, "validation_failed");

    let cancel_missing = post_json(&handle, "/transfers/missing/cancel", &json!({}));
    assert_eq!(cancel_missing.status, 404);
    assert_eq!(error_code(&cancel_missing).0, "not_found");
    schema.validate("ErrorResponse", &cancel_missing.json());

    drop(handle);
    let restarted = fixture.start();
    let persisted_after_restart = get_authed(&restarted, "/settings");
    assert_eq!(persisted_after_restart.status, 200);
    let persisted_after_restart_json = persisted_after_restart.json();
    schema.validate("Settings", &persisted_after_restart_json);
    assert_eq!(persisted_after_restart_json["autostart"], true);
    assert_eq!(persisted_after_restart_json["catalog_refresh_secs"], 45);
    let snapshot_restarted = get_authed(&restarted, "/state/snapshot").json();
    assert_eq!(snapshot_restarted["paused"], false);
}

#[test]
fn publish_blob_validation_tamper_and_conflict_events() {
    let schema = Schema::export();
    let mut fixture = Fixture::new();
    fixture.service_config(json!({}));
    let handle = fixture.start();

    let snapshot = get_authed(&handle, "/state/snapshot").json();
    let baseline = snapshot["last_event_id"].as_u64().unwrap();
    let sse = open_sse(
        handle.port,
        &handle.token,
        &format!("/state/events?since={baseline}"),
    );

    let content = b"hello daemon contract\n";
    let published = publish(&handle, &schema, "notes/hello.txt", content, None);
    let record_id = published["record_id"].as_str().unwrap().to_string();
    assert_eq!(record_id.len(), 64);
    assert_eq!(published["relative_path"], "notes/hello.txt");
    assert_eq!(published["path"], "notes/hello.txt");
    assert_eq!(published["size"], content.len() as u64);
    assert_eq!(
        published["sha256"],
        anyshare_core::versioned::sha256_bytes(content)
    );
    assert_eq!(published["record_name"], format!("{record_id}.json"));
    assert_eq!(published["content_name"], format!("{record_id}.data"));
    assert!(published["parent_record_id"].is_null());

    let frames = sse.take(5);
    assert_eq!(
        event_types(&frames),
        vec![
            "transfer.started",
            "transfer.progress",
            "transfer.completed",
            "catalog.updated",
            "entry.state_changed",
        ]
    );
    assert_contiguous_ids(&frames, baseline + 1);
    for frame in &frames {
        schema.validate("EventEnvelope", &frame.data);
    }
    assert_eq!(frames[0].data["data"]["path"], "notes/hello.txt");
    assert_eq!(frames[4].data["data"]["state"], "online_only");

    let blob = get_authed(&handle, &format!("/blob/{record_id}"));
    assert_eq!(blob.status, 200);
    assert_eq!(blob.body, content);
    assert_eq!(
        blob.header("x-content-sha256"),
        published["sha256"].as_str()
    );
    assert_eq!(blob.header("x-record-id"), Some(record_id.as_str()));
    assert_eq!(blob.header("x-relative-path"), Some("notes/hello.txt"));
    let download_frames = sse.take(3);
    assert_eq!(
        event_types(&download_frames),
        vec![
            "transfer.started",
            "transfer.progress",
            "transfer.completed",
        ]
    );
    assert_contiguous_ids(&download_frames, baseline + 6);
    assert_eq!(download_frames[0].data["data"]["direction"], "download");
    assert_eq!(download_frames[0].data["data"]["path"], record_id);
    assert_eq!(
        download_frames[2].data["data"]["bytes_done"],
        content.len() as u64
    );

    let missing = get_authed(&handle, "/blob/not-a-record-id");
    assert_eq!(missing.status, 404);
    assert_eq!(error_code(&missing).0, "not_found");
    let missing_hex = get_authed(&handle, &format!("/blob/{}", "0".repeat(64)));
    assert_eq!(missing_hex.status, 404);
    assert_eq!(error_code(&missing_hex).0, "not_found");

    let catalog = get_authed(&handle, "/catalog").json();
    schema.validate("CatalogResponse", &catalog);
    assert_eq!(catalog["entries"].as_array().unwrap().len(), 1);
    assert_eq!(catalog["entries"][0]["relative_path"], "notes/hello.txt");
    assert_eq!(catalog["entries"][0]["record_id"], record_id);
    assert_eq!(catalog["entries"][0]["state"], "online_only");
    assert!(catalog["conflicts"].as_array().unwrap().is_empty());

    // A second publish without a parent is a same-parent conflict and emits
    // the failure sequence without corrupting the head records.
    let conflicting = post_json(
        &handle,
        "/publish",
        &json!({
            "path": "notes/hello.txt",
            "blob": base64::engine::general_purpose::STANDARD.encode(b"second"),
        }),
    );
    assert_eq!(conflicting.status, 409);
    let conflict_json = conflicting.json();
    schema.validate("ErrorResponse", &conflict_json);
    assert_eq!(conflict_json["error"]["code"], "conflict_same_parent");
    assert_eq!(conflict_json["error"]["retryable"], false);
    let conflict_frames = sse.take(4);
    assert_eq!(
        event_types(&conflict_frames),
        vec![
            "transfer.started",
            "transfer.failed",
            "conflict.detected",
            "error.raised",
        ]
    );
    assert_contiguous_ids(&conflict_frames, baseline + 9);
    assert_eq!(
        conflict_frames[2].data["data"]["relative_path"],
        "notes/hello.txt"
    );
    assert_eq!(
        conflict_frames[3].data["data"]["code"],
        "conflict_same_parent"
    );
    let snapshot_after = get_authed(&handle, "/state/snapshot").json();
    assert_eq!(snapshot_after["last_event_id"], baseline + 12);
    assert_eq!(snapshot_after["recent_errors"].as_array().unwrap().len(), 1);
    assert_eq!(
        snapshot_after["recent_errors"][0]["code"],
        "conflict_same_parent"
    );

    // Bad requests are rejected before any transfer starts.
    for body in [
        json!({}),
        json!({"path": "", "blob": ""}),
        json!({"path": "../escape.txt", "blob": ""}),
        json!({"path": "notes/bad.txt", "blob": "not base64 !!"}),
        json!({"path": "notes/bad.txt", "blob": "aGVsbG8=", "sha256": "0".repeat(64)}),
    ] {
        let response = post_json(&handle, "/publish", &body);
        assert_eq!(response.status, 400, "body {body}");
        assert_eq!(error_code(&response).0, "validation_failed");
        schema.validate("ErrorResponse", &response.json());
    }
    let unchanged = get_authed(&handle, "/state/snapshot").json();
    assert_eq!(unchanged["last_event_id"], baseline + 12);

    // Blob payload variants (object and byte array) are accepted.
    let object_blob = post_json(
        &handle,
        "/publish",
        &json!({"path": "notes/obj.txt", "blob": {"content": "b2JqZWN0"}}),
    );
    assert_eq!(object_blob.status, 200);
    let object_json = object_blob.json();
    schema.validate("PublishResponse", &object_json);
    assert_eq!(object_json["size"], 6);
    let array_blob = post_json(
        &handle,
        "/publish",
        &json!({"path": "notes/arr.txt", "blob": [65, 66, 67]}),
    );
    assert_eq!(array_blob.status, 200);
    let array_json = array_blob.json();
    schema.validate("PublishResponse", &array_json);
    assert_eq!(array_json["size"], 3);
    let array_blob_response = get_authed(
        &handle,
        &format!("/blob/{}", array_json["record_id"].as_str().unwrap()),
    );
    assert_eq!(array_blob_response.body, b"ABC");
    drop(sse);

    // Tampering with a stored content object is detected on read.
    std::fs::write(
        fixture.version_root.join(format!("{record_id}.data")),
        b"tampered content",
    )
    .unwrap();
    let tampered = get_authed(&handle, &format!("/blob/{record_id}"));
    assert_eq!(tampered.status, 500);
    let tampered_json = tampered.json();
    schema.validate("ErrorResponse", &tampered_json);
    assert_eq!(tampered_json["error"]["code"], "blob_hash_mismatch");
    assert_eq!(tampered_json["error"]["retryable"], false);
    let errors = get_authed(&handle, "/state/snapshot").json()["recent_errors"].clone();
    assert!(errors
        .as_array()
        .unwrap()
        .iter()
        .any(|error| error["code"] == "blob_hash_mismatch"));
}

#[test]
fn sse_replay_scope_filtering_and_restart_persistence() {
    let schema = Schema::export();
    let mut fixture = Fixture::new();
    fixture.service_config(json!({}));
    let mut handle = fixture.start();

    let snapshot = get_authed(&handle, "/state/snapshot").json();
    schema.validate("SnapshotResponse", &snapshot);
    let baseline = snapshot["last_event_id"].as_u64().unwrap();
    assert_eq!(baseline, 0);

    let first = open_sse(
        handle.port,
        &handle.token,
        &format!("/state/events?since={baseline}"),
    );
    let published_a = publish(&handle, &schema, "notes/a.txt", b"alpha", None);
    assert_eq!(published_a["relative_path"], "notes/a.txt");
    let live_a = first.take(5);
    assert_eq!(
        event_types(&live_a),
        vec![
            "transfer.started",
            "transfer.progress",
            "transfer.completed",
            "catalog.updated",
            "entry.state_changed",
        ]
    );
    assert_contiguous_ids(&live_a, baseline + 1);
    for frame in &live_a {
        schema.validate("EventEnvelope", &frame.data);
        assert_eq!(frame.id, frame.data["id"].as_u64());
    }
    assert_eq!(live_a[0].data["data"]["path"], "notes/a.txt");
    assert_eq!(live_a[2].data["data"]["bytes_done"], 5);
    assert_eq!(live_a[2].data["data"]["bytes_total"], 5);
    assert_eq!(live_a[3].data["data"]["action"], "published");
    drop(first);

    // A reconnect with the original cursor replays the exact same events with
    // no gaps and no duplicates, then continues live.
    let replayed = open_sse(
        handle.port,
        &handle.token,
        &format!("/state/events?since={baseline}"),
    );
    let replay_frames = replayed.take(5);
    assert_eq!(
        replay_frames
            .iter()
            .map(|frame| frame.id)
            .collect::<Vec<_>>(),
        live_a.iter().map(|frame| frame.id).collect::<Vec<_>>()
    );
    assert_eq!(
        replay_frames
            .iter()
            .map(|frame| frame.event.clone())
            .collect::<Vec<_>>(),
        live_a
            .iter()
            .map(|frame| frame.event.clone())
            .collect::<Vec<_>>()
    );
    let published_b = publish(&handle, &schema, "notes/b.txt", b"bravo!", None);
    assert_eq!(published_b["relative_path"], "notes/b.txt");
    let live_b = replayed.take(5);
    assert_eq!(
        event_types(&live_b),
        vec![
            "transfer.started",
            "transfer.progress",
            "transfer.completed",
            "catalog.updated",
            "entry.state_changed",
        ]
    );
    assert_contiguous_ids(&live_b, baseline + 6);
    let snapshot = get_authed(&handle, "/state/snapshot").json();
    schema.validate("SnapshotResponse", &snapshot);
    assert_eq!(snapshot["last_event_id"], baseline + 10);
    assert_eq!(snapshot["entries"].as_array().unwrap().len(), 2);
    assert_eq!(snapshot["entries"][0]["relative_path"], "notes/a.txt");
    assert_eq!(snapshot["entries"][1]["relative_path"], "notes/b.txt");
    drop(replayed);

    // scope=catalog filters to catalog-visible events without renumbering or
    // duplicating the persisted event stream.
    let catalog_stream = open_sse(
        handle.port,
        &handle.token,
        &format!("/state/events?scope=catalog&since={}", baseline + 10),
    );
    let published_c = publish(&handle, &schema, "notes/c.txt", b"charlie", None);
    assert_eq!(published_c["relative_path"], "notes/c.txt");
    let catalog_frames = catalog_stream.take(2);
    assert_eq!(
        event_types(&catalog_frames),
        vec!["catalog.updated", "entry.state_changed"]
    );
    assert_eq!(catalog_frames[0].id, Some(baseline + 14));
    assert_eq!(catalog_frames[1].id, Some(baseline + 15));
    assert_contiguous_ids(&catalog_frames, baseline + 14);
    for frame in &catalog_frames {
        schema.validate("EventEnvelope", &frame.data);
    }
    drop(catalog_stream);

    // scope=gui is the default full stream.
    let gui_stream = open_sse(
        handle.port,
        &handle.token,
        &format!(
            "/state/events?scope=gui&since={}",
            get_authed(&handle, "/state/snapshot").json()["last_event_id"]
                .as_u64()
                .unwrap()
        ),
    );
    publish(&handle, &schema, "notes/d.txt", b"delta", None);
    let gui_frames = gui_stream.take(5);
    assert_eq!(
        event_types(&gui_frames),
        vec![
            "transfer.started",
            "transfer.progress",
            "transfer.completed",
            "catalog.updated",
            "entry.state_changed",
        ]
    );
    assert_contiguous_ids(&gui_frames, baseline + 16);
    drop(gui_stream);

    // A cursor beyond the tail is clamped to the latest persisted event so a
    // client cannot miss future events.
    let future_stream = open_sse(handle.port, &handle.token, "/state/events?since=999999");
    publish(&handle, &schema, "notes/e.txt", b"echo", None);
    let future_frames = future_stream.take(5);
    assert_contiguous_ids(&future_frames, baseline + 21);
    assert_eq!(future_frames[3].data["data"]["path"], "notes/e.txt");
    drop(future_stream);

    let before_restart = get_authed(&handle, "/state/snapshot").json();
    schema.validate("SnapshotResponse", &before_restart);
    assert_eq!(before_restart["last_event_id"], baseline + 25);
    let entries_before: Vec<String> = before_restart["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["relative_path"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        entries_before,
        vec![
            "notes/a.txt",
            "notes/b.txt",
            "notes/c.txt",
            "notes/d.txt",
            "notes/e.txt"
        ]
    );

    drop(handle);
    handle = fixture.start();
    let snapshot = get_authed(&handle, "/state/snapshot").json();
    schema.validate("SnapshotResponse", &snapshot);
    assert_eq!(
        snapshot["last_event_id"],
        baseline + 25,
        "event ids must survive restart"
    );
    assert_eq!(snapshot["entries"].as_array().unwrap().len(), 5);
    assert_eq!(handle.token, fixture.token());

    let after_restart = open_sse(
        handle.port,
        &handle.token,
        &format!("/state/events?since={}", baseline + 25),
    );
    publish(&handle, &schema, "notes/f.txt", b"foxtrot", None);
    let restart_frames = after_restart.take(5);
    assert_contiguous_ids(&restart_frames, baseline + 26);
    assert_eq!(restart_frames[3].data["data"]["path"], "notes/f.txt");
    drop(after_restart);
    let final_snapshot = get_authed(&handle, "/state/snapshot").json();
    assert_eq!(final_snapshot["last_event_id"], baseline + 30);

    let invalid_scope = get_authed(&handle, "/state/events?scope=unknown");
    assert_eq!(invalid_scope.status, 400);
    assert_eq!(error_code(&invalid_scope).0, "validation_failed");
    let invalid_since = get_authed(&handle, "/state/events?since=not-a-number");
    assert_eq!(invalid_since.status, 400);
    assert_eq!(error_code(&invalid_since).0, "validation_failed");
}

#[test]
fn conflict_resolution_keep_both_writes_copies_and_emits_events() {
    let schema = Schema::export();
    let mut fixture = Fixture::new();
    {
        let mut store = VersionStore::new(FilesystemEndpoint::new(&fixture.version_root));
        store
            .publish("docs/report.txt", b"local-version", None, None)
            .expect("first head");
        store
            .publish("docs/report.txt", b"remote-version", None, None)
            .expect("second head");
    }
    fixture.service_config(json!({}));
    let handle = fixture.start();

    let catalog = get_authed(&handle, "/catalog").json();
    schema.validate("CatalogResponse", &catalog);
    assert_eq!(catalog["conflicts"].as_array().unwrap().len(), 1);
    let conflict = &catalog["conflicts"][0];
    schema.validate("CatalogResponse", &catalog);
    assert_eq!(conflict["relative_path"], "docs/report.txt");
    assert_eq!(conflict["head_record_ids"].as_array().unwrap().len(), 2);

    let snapshot = get_authed(&handle, "/state/snapshot").json();
    schema.validate("SnapshotResponse", &snapshot);
    assert_eq!(snapshot["conflicts"].as_array().unwrap().len(), 1);
    let baseline = snapshot["last_event_id"].as_u64().unwrap();
    let sse = open_sse(
        handle.port,
        &handle.token,
        &format!("/state/events?since={baseline}"),
    );

    let bad_choice = post_json(
        &handle,
        "/conflicts/docs%2Freport.txt/resolve",
        &json!({"choice": "bogus"}),
    );
    assert_eq!(bad_choice.status, 400);
    assert_eq!(error_code(&bad_choice).0, "validation_failed");
    let missing = post_json(
        &handle,
        "/conflicts/docs%2Fmissing.txt/resolve",
        &json!({"choice": "keep_both"}),
    );
    assert_eq!(missing.status, 404);
    assert_eq!(error_code(&missing).0, "not_found");

    let resolved = post_json(
        &handle,
        "/conflicts/docs%2Freport.txt/resolve",
        &json!({"choice": "keep_both"}),
    );
    assert_eq!(
        resolved.status,
        200,
        "{}",
        String::from_utf8_lossy(&resolved.body)
    );
    let resolved_json = resolved.json();
    schema.validate("ResolveResponse", &resolved_json);
    assert_eq!(resolved_json["path"], "docs/report.txt");
    assert_eq!(resolved_json["choice"], "keep_both");
    assert_eq!(resolved_json["resolved"], true);
    let copies = resolved_json["copies"].as_array().unwrap();
    assert_eq!(copies.len(), 2);
    let mut copy_contents = Vec::new();
    for copy in copies {
        let relative = copy.as_str().unwrap();
        assert!(relative.starts_with(".anyshare-sync-conflicts/"));
        copy_contents.push(std::fs::read(fixture.sync_root.join(relative)).unwrap());
    }
    copy_contents.sort();
    assert_eq!(
        copy_contents,
        vec![b"local-version".to_vec(), b"remote-version".to_vec()]
    );
    let selected = resolved_json["selected_record_id"].as_str().unwrap();
    assert!(conflict["head_record_ids"]
        .as_array()
        .unwrap()
        .iter()
        .any(|id| id == selected));

    let frames = sse.take(3);
    assert_eq!(
        event_types(&frames),
        vec![
            "conflict.resolved",
            "catalog.updated",
            "entry.state_changed",
        ]
    );
    assert_contiguous_ids(&frames, baseline + 1);
    for frame in &frames {
        schema.validate("EventEnvelope", &frame.data);
    }
    assert_eq!(frames[0].data["data"]["choice"], "keep_both");
    assert_eq!(frames[0].data["data"]["relative_path"], "docs/report.txt");
    assert_eq!(frames[2].data["data"]["state"], "online_only");

    let after = get_authed(&handle, "/catalog").json();
    schema.validate("CatalogResponse", &after);
    assert!(after["conflicts"].as_array().unwrap().is_empty());
    assert_eq!(after["entries"].as_array().unwrap().len(), 1);
    assert_eq!(after["entries"][0]["relative_path"], "docs/report.txt");
    assert_eq!(after["entries"][0]["record_id"], selected);

    // Resolve state is persisted in the daemon data directory.
    let resolutions: Value =
        serde_json::from_slice(&std::fs::read(fixture.data_dir.join("resolutions.json")).unwrap())
            .unwrap();
    assert_eq!(resolutions["selected"]["docs/report.txt"], selected);
    let second_resolve = post_json(
        &handle,
        "/conflicts/docs%2Freport.txt/resolve",
        &json!({"choice": "keep_remote"}),
    );
    assert_eq!(second_resolve.status, 404);
    assert_eq!(error_code(&second_resolve).0, "not_found");
}

fn key_pair(dir: &Path) -> PathBuf {
    let key = RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 1024).expect("rsa key");
    let public = RsaPublicKey::from(&key);
    let pem = public.to_pkcs1_pem(rsa::pkcs1::LineEnding::LF).unwrap();
    let path = dir.join("signin-public.pem");
    std::fs::write(&path, &pem).unwrap();
    path
}

#[test]
fn login_logout_flow_saves_session_and_emits_account_events() {
    let schema = Schema::export();
    let mut fixture = Fixture::new();
    let key_path = key_pair(fixture.root());
    let cert = generate_cert("sync-fixture.invalid");
    let server = SequenceServer::start(
        &cert,
        vec![
            HttpResponse::json(
                200,
                &json!({"userid": "synthetic-user-id", "tokenid": "cli-token"}),
            ),
            HttpResponse::json(401, &json!({"message": "invalid credentials"})),
        ],
    );
    let origin = server.server.origin("sync-fixture.invalid");
    let cert_path = fixture.root().join("leaf.pem");
    std::fs::write(&cert_path, &cert.pem).unwrap();
    std::fs::create_dir_all(&fixture.sync_root).unwrap();
    let cfg = config_json(
        fixture.root(),
        &origin,
        Some("gns://synthetic-root"),
        pinned_extra(&cert_path, &cert.sha256),
    );
    fixture.write_config(&cfg);
    fixture.extra_env.push((
        "ANYSHARE_SIGNIN_PUBLIC_KEY".to_string(),
        key_path.display().to_string(),
    ));
    let handle = fixture.start();

    let account = get_authed(&handle, "/account").json();
    schema.validate("AccountResponse", &account);
    assert_eq!(account["configured"], true);
    assert_eq!(account["authenticated"], false);
    let snapshot = get_authed(&handle, "/state/snapshot").json();
    let baseline = snapshot["last_event_id"].as_u64().unwrap();
    let sse = open_sse(
        handle.port,
        &handle.token,
        &format!("/state/events?since={baseline}"),
    );

    let malformed = post_json(&handle, "/login", &json!({"username": "", "password": ""}));
    assert_eq!(malformed.status, 400);
    assert_eq!(error_code(&malformed).0, "validation_failed");

    let login = post_json(
        &handle,
        "/login",
        &json!({
            "username": "synthetic-user",
            "password": "synthetic-password",
            "probe_root": false,
        }),
    );
    assert_eq!(
        login.status,
        200,
        "{}",
        String::from_utf8_lossy(&login.body)
    );
    let login_json = login.json();
    schema.validate("LoginResponse", &login_json);
    assert_eq!(login_json["authenticated"], true);
    assert_eq!(login_json["username"], "synthetic-user");
    let login_frames = sse.take(2);
    assert_eq!(
        event_types(&login_frames),
        vec!["connection.changed", "account.changed"]
    );
    assert_contiguous_ids(&login_frames, baseline + 1);
    assert_eq!(login_frames[0].data["data"]["connection"], "online");
    assert_eq!(login_frames[1].data["data"]["authenticated"], true);
    assert_eq!(
        login_frames[1].data["data"]["account"]["username"],
        "synthetic-user"
    );

    let account = get_authed(&handle, "/account").json();
    schema.validate("AccountResponse", &account);
    assert_eq!(account["authenticated"], true);
    assert_eq!(account["username"], "synthetic-user");
    let snapshot = get_authed(&handle, "/state/snapshot").json();
    assert_eq!(snapshot["connection"], "online");
    assert_eq!(snapshot["account"]["authenticated"], true);
    let session: Value =
        serde_json::from_slice(&std::fs::read(fixture.data_dir.join("session.json")).unwrap())
            .unwrap();
    assert_eq!(session["authenticated"], true);
    assert_eq!(session["username"], "synthetic-user");

    let requests = server.server.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].target, "/api/eacp/v1/auth1/getnew");
    assert_eq!(requests[0].json()["account"], "synthetic-user");

    let logout = post_json(&handle, "/logout", &json!({}));
    assert_eq!(logout.status, 200);
    let logout_json = logout.json();
    schema.validate("AccountResponse", &logout_json);
    assert_eq!(logout_json["authenticated"], false);
    let logout_frames = sse.take(2);
    assert_eq!(
        event_types(&logout_frames),
        vec!["connection.changed", "account.changed"]
    );
    assert_contiguous_ids(&logout_frames, baseline + 3);
    assert_eq!(logout_frames[0].data["data"]["connection"], "offline");
    assert_eq!(logout_frames[1].data["data"]["authenticated"], false);

    let rejected = post_json(
        &handle,
        "/login",
        &json!({"username": "synthetic-user", "password": "wrong-password"}),
    );
    assert_eq!(rejected.status, 401);
    let rejected_json = rejected.json();
    schema.validate("ErrorResponse", &rejected_json);
    assert_eq!(rejected_json["error"]["code"], "unauthorized");
    assert_eq!(rejected_json["error"]["retryable"], false);
    assert_eq!(
        rejected_json["error"]["message"],
        "ReedAnyshare credentials were rejected"
    );
    assert!(!rejected_json["error"]["message"]
        .as_str()
        .unwrap()
        .contains("wrong-password"));
    let error_event = sse.take(1);
    assert_eq!(event_types(&error_event), vec!["error.raised"]);
    assert_eq!(error_event[0].id, Some(baseline + 5));
    assert_eq!(error_event[0].data["data"]["code"], "unauthorized");
    assert_eq!(server.server.requests().len(), 2);
    assert_eq!(
        server.server.requests()[1].target,
        "/api/eacp/v1/auth1/getnew"
    );

    let snapshot = get_authed(&handle, "/state/snapshot").json();
    assert_eq!(snapshot["connection"], "offline");
    assert_eq!(snapshot["account"]["authenticated"], false);
    assert!(snapshot["recent_errors"]
        .as_array()
        .unwrap()
        .iter()
        .any(|error| error["code"] == "unauthorized"));
}

#[test]
fn login_username_override_is_authoritative_across_restart() {
    let mut fixture = Fixture::new();
    let key_path = key_pair(fixture.root());
    let cert = generate_cert("sync-fixture.invalid");
    let server = SequenceServer::start(
        &cert,
        vec![HttpResponse::json(
            200,
            &json!({"userid": "synthetic-user-id", "tokenid": "cli-token"}),
        )],
    );
    let origin = server.server.origin("sync-fixture.invalid");
    let cert_path = fixture.root().join("leaf.pem");
    std::fs::write(&cert_path, &cert.pem).unwrap();
    std::fs::create_dir_all(&fixture.sync_root).unwrap();
    let cfg = config_json(
        fixture.root(),
        &origin,
        Some("gns://synthetic-root"),
        pinned_extra(&cert_path, &cert.sha256),
    );
    fixture.write_config(&cfg);
    fixture.extra_env.push((
        "ANYSHARE_SIGNIN_PUBLIC_KEY".to_string(),
        key_path.display().to_string(),
    ));

    {
        let handle = fixture.start();
        let login = post_json(
            &handle,
            "/login",
            &json!({
                "username": "override-user",
                "password": "synthetic-password",
                "probe_root": false,
            }),
        );
        assert_eq!(
            login.status,
            200,
            "{}",
            String::from_utf8_lossy(&login.body)
        );
        assert_eq!(login.json()["username"], "override-user");
        let account = get_authed(&handle, "/account").json();
        assert_eq!(account["authenticated"], true);
        assert_eq!(account["username"], "override-user");
        let snapshot = get_authed(&handle, "/state/snapshot").json();
        assert_eq!(snapshot["account"]["authenticated"], true);
        assert_eq!(snapshot["account"]["username"], "override-user");
    }

    let restarted = fixture.start();
    let account = get_authed(&restarted, "/account").json();
    assert_eq!(account["authenticated"], true);
    assert_eq!(account["username"], "override-user");
    let session: Value =
        serde_json::from_slice(&std::fs::read(fixture.data_dir.join("session.json")).unwrap())
            .unwrap();
    assert_eq!(session["username"], "override-user");
    assert_eq!(server.server.requests().len(), 1);
}

#[test]
fn cli_doctor_auto_launches_a_daemon_and_the_daemon_idles_out() {
    let mut fixture = Fixture::new();
    let cfg_path = fixture.service_config(json!({}));
    // Windows process startup and loopback connection setup are slower than
    // Unix, so give the auto-launched daemon enough idle time to survive the
    // doctor call and the follow-up health probe.
    #[cfg(windows)]
    let (idle_exit_ms, idle_wait_ms) = ("3000", 3400_u64);
    #[cfg(not(windows))]
    let (idle_exit_ms, idle_wait_ms) = ("300", 700_u64);
    let mut envs = fixture_envs(&fixture);
    envs.push((
        "ANYSHARE_CORE_DAEMON_IDLE_EXIT_MS".to_string(),
        idle_exit_ms.to_string(),
    ));
    envs.push((
        "ANYSHARE_CORE_STARTUP_TIMEOUT_MS".to_string(),
        "8000".to_string(),
    ));
    let output = run_cli(
        &["doctor", "--config", cfg_path.to_str().unwrap()],
        &envs,
        &[],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["server_url"], "https://sync.example.invalid");
    assert_eq!(report["config_path"], cfg_path.display().to_string());
    assert_eq!(report["local_root_exists"], true);
    assert_eq!(report["username_configured"], true);

    let port: u16 = std::fs::read_to_string(fixture.port_file())
        .expect("daemon wrote its ephemeral port")
        .trim()
        .parse()
        .unwrap();
    assert_ne!(port, 0);
    let token = fixture.token();
    assert_eq!(token.len(), 64);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&fixture.token_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    let health = http(port, "GET", "/health", None, None, None);
    assert_eq!(health.status, 200);

    // The detached daemon exits after its idle window so CLI callers do not
    // leak background processes in tests.
    thread::sleep(Duration::from_millis(idle_wait_ms));
    let connect = TcpStream::connect_timeout(
        &format!("127.0.0.1:{port}").parse().unwrap(),
        Duration::from_millis(150),
    );
    assert!(
        connect.is_err(),
        "auto-launched daemon should have exited while idle"
    );
}

#[test]
fn cli_version_commands_route_through_an_existing_daemon_without_relaunching() {
    let mut fixture = Fixture::new();
    let cfg_path = fixture.service_config(json!({}));
    let handle = fixture.start();
    let mut envs = fixture_envs(&fixture);
    envs.push((
        "ANYSHARE_CORE_LOCAL_VERSION_ROOT".to_string(),
        fixture.version_root.display().to_string(),
    ));

    let input_path = fixture.root().join("cli-input.bin");
    let content = b"published through the daemon CLI\n";
    std::fs::write(&input_path, content).unwrap();

    // Point the daemon launcher at a marker script; the CLI must reuse the
    // running daemon and never invoke this script.
    let marker = fixture.root().join("launch-marker.txt");
    let guard_script = fixture.root().join("guard-daemon.sh");
    std::fs::write(
        &guard_script,
        format!(
            "#!/bin/sh\nprintf launched > '{}'\nexit 7\n",
            marker.display()
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&guard_script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    envs.push((
        "ANYSHARE_CORE_DAEMON_EXECUTABLE".to_string(),
        guard_script.display().to_string(),
    ));

    let published = run_cli(
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "version-publish",
            "--relative-path",
            "notes/cli.txt",
            "--input",
            input_path.to_str().unwrap(),
            "--local-version-root",
            fixture.version_root.to_str().unwrap(),
        ],
        &envs,
        &[],
    );
    assert_eq!(
        published.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&published.stderr)
    );
    let published_json: Value = serde_json::from_slice(&published.stdout).unwrap();
    // The CLI keeps the legacy record shape (no HTTP-only aliases such as
    // `path`), matching `_format_version_record` in the Python CLI.
    for key in [
        "record_id",
        "relative_path",
        "parent_record_id",
        "sha256",
        "size",
        "record_name",
        "content_name",
    ] {
        assert!(published_json.get(key).is_some(), "missing {key}");
    }
    assert_eq!(published_json["relative_path"], "notes/cli.txt");
    assert_eq!(published_json["size"], content.len() as u64);
    assert_eq!(
        published_json["sha256"],
        anyshare_core::versioned::sha256_bytes(content)
    );
    let record_id = published_json["record_id"].as_str().unwrap().to_string();

    let listed = run_cli(
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "version-list",
            "--local-version-root",
            fixture.version_root.to_str().unwrap(),
        ],
        &envs,
        &[],
    );
    assert_eq!(
        listed.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&listed.stderr)
    );
    let listed_json: Value = serde_json::from_slice(&listed.stdout).unwrap();
    assert_eq!(listed_json["schema"], "anyshare-version-catalog-v1");
    assert_eq!(listed_json["entries"].as_array().unwrap().len(), 1);
    let entry = &listed_json["entries"][0];
    assert_eq!(entry["record_id"], record_id);
    assert_eq!(entry["relative_path"], "notes/cli.txt");
    assert_eq!(entry["size"], content.len() as u64);
    assert!(
        entry.get("state").is_none(),
        "legacy catalog shape strips state"
    );
    assert!(listed_json["conflicts"].as_array().unwrap().is_empty());

    let fetched_path = fixture.root().join("fetched").join("out.bin");
    let fetched = run_cli(
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "version-fetch",
            "--record-id",
            &record_id,
            "--output",
            fetched_path.to_str().unwrap(),
            "--local-version-root",
            fixture.version_root.to_str().unwrap(),
        ],
        &envs,
        &[],
    );
    assert_eq!(
        fetched.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&fetched.stderr)
    );
    let fetched_json: Value = serde_json::from_slice(&fetched.stdout).unwrap();
    assert_eq!(
        fetched_json,
        json!({
            "record_id": record_id,
            "relative_path": "notes/cli.txt",
            "sha256": anyshare_core::versioned::sha256_bytes(content),
            "size": content.len() as u64,
        })
    );
    assert_eq!(std::fs::read(&fetched_path).unwrap(), content);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&fetched_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    assert!(!marker.exists(), "CLI must not relaunch an existing daemon");
    let snapshot = get_authed(&handle, "/state/snapshot").json();
    assert_eq!(snapshot["entries"].as_array().unwrap().len(), 1);
    assert_eq!(snapshot["entries"][0]["relative_path"], "notes/cli.txt");
    let errors = run_cli(
        &[
            "--config",
            cfg_path.to_str().unwrap(),
            "version-fetch",
            "--record-id",
            &"0".repeat(64),
            "--output",
            fetched_path.to_str().unwrap(),
            "--local-version-root",
            fixture.version_root.to_str().unwrap(),
        ],
        &envs,
        &[],
    );
    assert_eq!(errors.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&errors.stderr),
        "Operation failed (FileNotFoundError); error details were omitted to protect credentials.\n"
    );
}

#[test]
fn cli_daemon_launch_timeout_and_early_exit_use_fixed_errors() {
    let mut fixture = Fixture::new();
    let cfg_path = fixture.service_config(json!({}));

    #[cfg(unix)]
    let (timeout_script, early_script) = {
        let timeout_script = fixture.root().join("slow-daemon.sh");
        std::fs::write(&timeout_script, "#!/bin/sh\nexec sleep 5\n").unwrap();
        let early_script = fixture.root().join("early-daemon.sh");
        std::fs::write(&early_script, "#!/bin/sh\nexit 7\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&timeout_script, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&early_script, std::fs::Permissions::from_mode(0o755)).unwrap();
        (timeout_script, early_script)
    };
    #[cfg(windows)]
    let (timeout_script, early_script) = {
        let timeout_script = fixture.root().join("slow-daemon.cmd");
        std::fs::write(
            &timeout_script,
            "@for /L %%I in (1,1,100000000) do @rem\r\n",
        )
        .unwrap();
        let early_script = fixture.root().join("early-daemon.cmd");
        std::fs::write(&early_script, "@exit /b 7\r\n").unwrap();
        (timeout_script, early_script)
    };

    let mut envs = fixture_envs(&fixture);
    envs.push((
        "ANYSHARE_CORE_DAEMON_EXECUTABLE".to_string(),
        timeout_script.display().to_string(),
    ));
    envs.push((
        "ANYSHARE_CORE_STARTUP_TIMEOUT_MS".to_string(),
        "200".to_string(),
    ));
    let started = Instant::now();
    let timeout_output = run_cli(
        &["doctor", "--config", cfg_path.to_str().unwrap()],
        &envs,
        &[],
    );
    let elapsed = started.elapsed();
    assert_eq!(timeout_output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&timeout_output.stderr),
        "Operation failed (TimeoutError); error details were omitted to protect credentials.\n"
    );
    assert!(
        elapsed < Duration::from_secs(4),
        "timeout was not honored promptly: {elapsed:?}"
    );

    let mut envs = fixture_envs(&fixture);
    envs.push((
        "ANYSHARE_CORE_DAEMON_EXECUTABLE".to_string(),
        early_script.display().to_string(),
    ));
    envs.push((
        "ANYSHARE_CORE_STARTUP_TIMEOUT_MS".to_string(),
        "5000".to_string(),
    ));
    let started = Instant::now();
    let early_output = run_cli(
        &["doctor", "--config", cfg_path.to_str().unwrap()],
        &envs,
        &[],
    );
    let elapsed = started.elapsed();
    assert_eq!(early_output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&early_output.stderr),
        "Operation failed (RuntimeError); error details were omitted to protect credentials.\n"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "early daemon exit was not reported promptly: {elapsed:?}"
    );
}

#[test]
fn cli_doctor_reports_missing_configuration_before_launching_the_daemon() {
    let fixture = Fixture::new();
    let missing = fixture.root().join("missing.json");
    let envs = fixture_envs(&fixture);
    let output = run_cli(
        &["doctor", "--config", missing.to_str().unwrap()],
        &envs,
        &[],
    );
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "Operation failed (FileNotFoundError); error details were omitted to protect credentials.\n"
    );
    assert!(!fixture.token_file.exists());
    assert!(!fixture.port_file().exists());
}

#[test]
fn daemon_starting_health_and_503_daemon_starting_contract() {
    let schema = Schema::export();
    let mut fixture = Fixture::new();
    fixture.service_config(json!({}));
    fixture.extra_env.push((
        "ANYSHARE_CORE_DAEMON_STARTUP_DELAY_MS".to_string(),
        "1000".to_string(),
    ));
    let handle = fixture.start();

    let health = http(handle.port, "GET", "/health", None, Some("1"), None);
    assert_eq!(health.status, 200);
    let health_json = health.json();
    schema.validate("HealthResponse", &health_json);
    assert_eq!(health_json["status"], "starting");

    let account = get_authed(&handle, "/account");
    assert_eq!(account.status, 503);
    let account_json = account.json();
    schema.validate("ErrorResponse", &account_json);
    let (code, retryable) = error_code(&account);
    assert_eq!(code, "daemon_starting");
    assert!(retryable);

    let catalog = get_authed(&handle, "/catalog");
    assert_eq!(catalog.status, 503);
    assert_eq!(error_code(&catalog).0, "daemon_starting");

    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        let ready = get_authed(&handle, "/account");
        if ready.status == 200 {
            schema.validate("AccountResponse", &ready.json());
            break;
        }
        assert_eq!(ready.status, 503);
        assert!(
            Instant::now() < deadline,
            "daemon did not become ready in time"
        );
        thread::sleep(Duration::from_millis(25));
    }
    let ready_health = http(handle.port, "GET", "/health", None, Some("1"), None);
    assert_eq!(ready_health.status, 200);
    assert_eq!(ready_health.json()["status"], "ok");
}

#[test]
fn cli_recovers_lost_or_corrupt_token_from_existing_daemon_without_relaunch() {
    let mut fixture = Fixture::new();
    let cfg_path = fixture.service_config(json!({}));
    let mut handle = fixture.start();
    let original_token = handle.token.clone();
    let envs = fixture_envs(&fixture);

    std::fs::remove_file(&fixture.token_file).unwrap();
    let output = run_cli(
        &["--config", cfg_path.to_str().unwrap(), "doctor"],
        &envs,
        &[],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["config_path"], cfg_path.display().to_string());
    let regenerated = fixture.token();
    assert_ne!(regenerated, original_token);
    assert_eq!(regenerated.len(), 64);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&fixture.token_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    let authed = http(
        handle.port,
        "GET",
        "/account",
        Some(&regenerated),
        Some("1"),
        None,
    );
    assert_eq!(authed.status, 200);
    assert!(handle.child.try_wait().unwrap().is_none());
    assert_eq!(
        std::fs::read_to_string(fixture.port_file())
            .unwrap()
            .trim()
            .parse::<u16>()
            .unwrap(),
        handle.port,
        "recovery must reuse the existing daemon"
    );

    // A corrupt token file follows the same regeneration path, including a
    // single 401 retry with the freshly written token.
    std::fs::write(&fixture.token_file, [0xff, 0xfe, 0xfd, 0x00]).unwrap();
    let output = run_cli(
        &["--config", cfg_path.to_str().unwrap(), "doctor"],
        &envs,
        &[],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let regenerated_again = fixture.token();
    assert_ne!(regenerated_again, regenerated);
    assert_eq!(regenerated_again.len(), 64);
    assert!(handle.child.try_wait().unwrap().is_none());

    let _ = &mut handle;
}

#[test]
fn conflict_resolution_keep_local_and_keep_remote_select_expected_heads() {
    let schema = Schema::export();
    let mut fixture = Fixture::new();
    let (local_first, remote_second) = {
        let mut store = VersionStore::new(FilesystemEndpoint::new(&fixture.version_root));
        let local_first = store
            .publish("docs/local.txt", b"local-choice", None, None)
            .expect("local first head");
        let _local_second = store
            .publish("docs/local.txt", b"remote-choice", None, None)
            .expect("local second head");
        let _remote_first = store
            .publish("docs/remote.txt", b"local-choice-2", None, None)
            .expect("remote first head");
        let remote_second = store
            .publish("docs/remote.txt", b"remote-choice-2", None, None)
            .expect("remote second head");
        (local_first, remote_second)
    };
    std::fs::create_dir_all(fixture.sync_root.join("docs")).unwrap();
    std::fs::write(fixture.sync_root.join("docs/local.txt"), b"local-choice").unwrap();
    std::fs::write(fixture.sync_root.join("docs/remote.txt"), b"local-choice-2").unwrap();
    fixture.service_config(json!({}));
    let handle = fixture.start();

    let catalog = get_authed(&handle, "/catalog").json();
    schema.validate("CatalogResponse", &catalog);
    assert_eq!(catalog["conflicts"].as_array().unwrap().len(), 2);

    let keep_local = post_json(
        &handle,
        "/conflicts/docs%2Flocal.txt/resolve",
        &json!({"choice": "keep_local"}),
    );
    assert_eq!(
        keep_local.status,
        200,
        "{}",
        String::from_utf8_lossy(&keep_local.body)
    );
    let keep_local_json = keep_local.json();
    schema.validate("ResolveResponse", &keep_local_json);
    assert_eq!(keep_local_json["choice"], "keep_local");
    assert_eq!(keep_local_json["selected_record_id"], local_first.record_id);
    assert!(keep_local_json["copies"].as_array().unwrap().is_empty());

    let keep_remote = post_json(
        &handle,
        "/conflicts/docs%2Fremote.txt/resolve",
        &json!({"choice": "keep_remote"}),
    );
    assert_eq!(
        keep_remote.status,
        200,
        "{}",
        String::from_utf8_lossy(&keep_remote.body)
    );
    let keep_remote_json = keep_remote.json();
    schema.validate("ResolveResponse", &keep_remote_json);
    assert_eq!(keep_remote_json["choice"], "keep_remote");
    assert_eq!(
        keep_remote_json["selected_record_id"],
        remote_second.record_id
    );
    assert!(keep_remote_json["copies"].as_array().unwrap().is_empty());

    let after = get_authed(&handle, "/catalog").json();
    schema.validate("CatalogResponse", &after);
    assert!(after["conflicts"].as_array().unwrap().is_empty());
    let entries = after["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    let by_path = |path: &str| {
        entries
            .iter()
            .find(|entry| entry["relative_path"] == path)
            .unwrap()
    };
    assert_eq!(
        by_path("docs/local.txt")["record_id"],
        local_first.record_id
    );
    assert_eq!(by_path("docs/local.txt")["state"], "downloaded");
    assert_eq!(
        by_path("docs/remote.txt")["record_id"],
        remote_second.record_id
    );
    assert_eq!(by_path("docs/remote.txt")["state"], "pending_upload");
}

#[test]
fn shutdown_requires_auth_drains_inflight_sync_cycle_and_removes_port_file() {
    let schema = Schema::export();
    let mut fixture = Fixture::new();
    // Poll fast and hold the version lock to simulate an in-flight sync cycle.
    // The test-only hold seam takes the same `version_lock` a real sync cycle
    // holds, so the drain path under test is identical.
    fixture.extra_env.push((
        "ANYSHARE_CORE_SYNC_INTERVAL_MS".to_string(),
        "20".to_string(),
    ));
    fixture.extra_env.push((
        "ANYSHARE_CORE_TEST_SYNC_HOLD_MS".to_string(),
        "500".to_string(),
    ));
    let mut handle = fixture.start();

    // Unauthenticated callers cannot shut the daemon down.
    let unauth = http(handle.port, "POST", "/shutdown", None, Some("1"), None);
    assert_eq!(unauth.status, 401);
    let unauth_json = unauth.json();
    schema.validate("ErrorResponse", &unauth_json);
    assert_eq!(error_code(&unauth).0, "unauthorized");
    assert!(handle.child.try_wait().unwrap().is_none());

    // Wait until a sync cycle is actively holding the version lock.
    let marker = fixture.data_dir.join("sync-cycle-started");
    let deadline = Instant::now() + Duration::from_secs(6);
    while !marker.exists() {
        assert!(
            Instant::now() < deadline,
            "sync loop did not start a cycle before timeout"
        );
        thread::sleep(Duration::from_millis(10));
    }

    let started = Instant::now();
    let response = http(
        handle.port,
        "POST",
        "/shutdown",
        Some(&handle.token),
        Some("1"),
        None,
    );
    assert_eq!(
        response.status,
        202,
        "{}",
        String::from_utf8_lossy(&response.body)
    );
    let body = response.json();
    schema.validate("ShutdownResponse", &body);
    assert_eq!(body["shutting_down"], true);
    assert_eq!(body["contract_version"], "1.0");

    // The process must exit 0 only after the in-flight cycle finished draining.
    let deadline = Instant::now() + Duration::from_secs(8);
    let status = loop {
        if let Some(status) = handle.child.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "daemon did not exit after POST /shutdown"
        );
        thread::sleep(Duration::from_millis(20));
    };
    let elapsed = started.elapsed();
    assert_eq!(status.code(), Some(0), "daemon exit status {status:?}");
    assert!(
        elapsed >= Duration::from_millis(150),
        "shutdown returned before the in-flight cycle drained (elapsed {elapsed:?})"
    );
    assert!(
        !fixture.port_file().exists(),
        "port file must be removed on clean shutdown"
    );
    // Once shutdown was requested no new cycle may start.
    let cycles = std::fs::read_to_string(&marker).unwrap();
    assert_eq!(
        cycles.lines().filter(|line| *line == "started").count(),
        1,
        "a new sync cycle started after shutdown was requested: {cycles}"
    );
}

#[test]
fn contract_endpoint_references_resolve() {
    let schema = Schema::export();
    let defs = schema.root["$defs"].as_object().unwrap();
    let endpoints = schema.root["endpoints"].as_object().unwrap();
    for (path, entry) in endpoints {
        for key in ["request", "response"] {
            if let Some(name) = entry.get(key).and_then(Value::as_str) {
                if name == "binary" || name == "text/event-stream" {
                    continue;
                }
                assert!(
                    defs.contains_key(name),
                    "endpoint {path} references missing definition {name}"
                );
            }
        }
    }
}
