//! Remote AnyShare endpoint speaking the independent EAC user protocol.
//!
//! The transport reuses the pinned OpenSSL client factory. Every EAC
//! JSON call has the reference two-attempt semantics: one re-login on
//! HTTP 401/403, reject non-2xx, reject `issucceed:false`, and unwrap `data`.
//! Storage (download/upload) requests are isolated and only same-origin HTTPS
//! URLs on the configured server are accepted.

use crate::config::UserConfig;
use crate::error::{CoreError, CoreResult};
use crate::http;
pub use crate::versioned::{
    fold_path, sha256_bytes, FolderEntry, RootManifest, SyncEndpoint, SyncRootBinding,
    SyncRootProbe, VersionStore, MANIFEST_FILE_NAME, NOTICE_FILE_CONTENT, NOTICE_FILE_NAME,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::Url;

const DEFAULT_TIMEOUT_SECS: u64 = 20;
const LOGIN_TIMEOUT_SECS: u64 = 60;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PersistentSession {
    #[serde(default)]
    pub authenticated: bool,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub server_url: Option<String>,
    #[serde(default)]
    pub userid: Option<String>,
    #[serde(default)]
    pub tokenid: Option<String>,
}

pub fn default_session_dir() -> PathBuf {
    match std::env::var("ANYSHARE_CORE_DATA_DIR") {
        Ok(value) if !value.trim().is_empty() => PathBuf::from(value),
        _ => crate::config::app_data_directory(),
    }
}

pub fn session_path(data_dir: &Path) -> PathBuf {
    data_dir.join("session.json")
}

fn write_private(path: &Path, bytes: &[u8]) -> CoreResult<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp-{}", uuid::Uuid::new_v4().simple()));
    {
        use std::io::Write;
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    if let Err(error) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(error.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn valid_token(value: &str) -> bool {
    !value.trim().is_empty()
        && value
            .chars()
            .all(|c| (c as u32) > 0x20 && (c as u32) != 0x7F)
}

pub fn load_session_for(data_dir: &Path, cfg: &UserConfig) -> Option<PersistentSession> {
    let raw = fs::read_to_string(session_path(data_dir)).ok()?;
    let parsed: PersistentSession = serde_json::from_str(&raw).ok()?;
    if !parsed.authenticated
        || parsed.server_url.as_deref() != Some(cfg.server_url.as_str())
        || parsed.username.as_deref() != Some(cfg.username.as_str())
    {
        return None;
    }
    let token = parsed.tokenid.as_deref()?;
    if !valid_token(token) {
        return None;
    }
    Some(parsed)
}

pub fn read_session(data_dir: &Path) -> Option<PersistentSession> {
    let raw = fs::read_to_string(session_path(data_dir)).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn write_session(data_dir: &Path, session: &PersistentSession) -> CoreResult<()> {
    let value = serde_json::to_vec_pretty(session)
        .map_err(|e| CoreError::runtime(format!("failed to encode session: {e}")))?;
    write_private(&session_path(data_dir), &value)
}

fn runtime_error(message: impl Into<String>) -> CoreError {
    CoreError::runtime(message)
}
fn sync_error(message: impl Into<String>) -> CoreError {
    CoreError::named("SyncError", message)
}
fn concurrent(message: impl Into<String>) -> CoreError {
    CoreError::named("ConcurrentModificationError", message)
}

// ---------------------------------------------------------------------------
// Small self-contained MD5 + CRC32 (the upload protocol requires both)
// ---------------------------------------------------------------------------

fn md5_hex(data: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());
    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;
    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            *word = u32::from_le_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | (!b & d), i),
                16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            b = b.wrapping_add(
                a.wrapping_add(f)
                    .wrapping_add(K[i])
                    .wrapping_add(m[g])
                    .rotate_left(S[i]),
            );
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = String::with_capacity(32);
    for word in [a0, b0, c0, d0] {
        for byte in word.to_le_bytes() {
            out.push_str(&format!("{byte:02x}"));
        }
    }
    out
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

// ---------------------------------------------------------------------------
// Low-level EAC HTTP client
// ---------------------------------------------------------------------------

type AuthRequestParts = (String, String, Vec<(String, String)>);

#[derive(Debug, Clone)]
struct RemoteEntry {
    name: String,
    docid: String,
    rev: String,
}

#[derive(Clone)]
pub struct AnyShareEndpoint {
    cfg: UserConfig,
    root_docid: String,
    data_dir: PathBuf,
    client: http::HttpClient,
    password: Option<String>,
    token: RefCell<Option<String>>,
    userid: RefCell<Option<String>>,
    max_file_bytes: usize,
    identity: String,
    directory_cache: RefCell<HashMap<String, String>>,
}

impl AnyShareEndpoint {
    pub fn new(
        cfg: UserConfig,
        root_docid: &str,
        password: Option<String>,
        data_dir: Option<PathBuf>,
    ) -> CoreResult<Self> {
        if !root_docid.starts_with("gns://") {
            return Err(CoreError::value(
                "root_docid must be an AnyShare gns:// document id",
            ));
        }
        let data_dir = data_dir.unwrap_or_else(default_session_dir);
        let timeout = Duration::from_secs(DEFAULT_TIMEOUT_SECS);
        let client = http::build_blocking_client(&cfg, timeout)?;
        let mut endpoint = Self {
            identity: format!(
                "anyshare:{}:{}",
                cfg.server_url.trim_end_matches('/'),
                root_docid
            ),
            cfg,
            root_docid: root_docid.to_string(),
            data_dir,
            client,
            password,
            token: RefCell::new(None),
            userid: RefCell::new(None),
            max_file_bytes: 64 * 1024 * 1024,
            directory_cache: RefCell::new(HashMap::new()),
        };
        let limit = endpoint.cfg.max_file_mib;
        if limit <= 0 {
            return Err(CoreError::value("max_file_mib must be positive"));
        }
        endpoint.max_file_bytes = (limit as usize)
            .checked_mul(1024 * 1024)
            .ok_or_else(|| CoreError::value("max_file_mib is too large"))?;
        if let Some(session) = load_session_for(&endpoint.data_dir, &endpoint.cfg) {
            *endpoint.token.borrow_mut() = session.tokenid;
            *endpoint.userid.borrow_mut() = session.userid;
        }
        endpoint
            .directory_cache
            .borrow_mut()
            .insert(String::new(), root_docid.to_string());
        Ok(endpoint)
    }

    pub fn server_url(&self) -> &str {
        &self.cfg.server_url
    }

    pub fn root_docid(&self) -> &str {
        &self.root_docid
    }

    pub fn with_root(&self, docid: &str) -> CoreResult<Self> {
        if !docid.starts_with("gns://") {
            return Err(CoreError::value(
                "root_docid must be an AnyShare gns:// document id",
            ));
        }
        let mut endpoint = self.clone();
        endpoint.root_docid = docid.to_string();
        endpoint.identity = format!(
            "anyshare:{}:{}",
            endpoint.cfg.server_url.trim_end_matches('/'),
            docid
        );
        endpoint.directory_cache = RefCell::new(HashMap::new());
        endpoint
            .directory_cache
            .borrow_mut()
            .insert(String::new(), docid.to_string());
        Ok(endpoint)
    }

    pub fn has_session(&self) -> bool {
        self.token.borrow().is_some()
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.cfg.server_url.trim_end_matches('/'), path)
    }

    fn host_header(&self) -> String {
        Url::parse(&self.cfg.server_url)
            .ok()
            .and_then(|url| {
                url.host_str().map(|h| match url.port() {
                    Some(p) => format!("{h}:{p}"),
                    None => h.to_string(),
                })
            })
            .unwrap_or_default()
    }

    fn persist_session(&self) -> CoreResult<()> {
        let session = PersistentSession {
            authenticated: true,
            username: Some(self.cfg.username.clone()),
            server_url: Some(self.cfg.server_url.clone()),
            userid: self.userid.borrow().clone(),
            tokenid: self.token.borrow().clone(),
        };
        write_session(&self.data_dir, &session)
    }

    fn is_web_oauth(&self) -> bool {
        self.cfg.auth_mode == "web-oauth"
    }

    pub fn authenticate(&self) -> CoreResult<()> {
        let password = self.password.clone().ok_or_else(|| {
            CoreError::named("UnauthorizedError", "AnyShare session is not authenticated")
        })?;
        *self.token.borrow_mut() = None;
        *self.userid.borrow_mut() = None;
        if self.is_web_oauth() {
            let token = crate::web_oauth::authenticate_with(&self.cfg, &password, &self.client)?;
            *self.token.borrow_mut() = Some(token);
            self.persist_session()?;
            return Ok(());
        }
        let encrypted = crate::web_oauth::encrypt_password(&self.cfg, &password)?;
        let payload = json!({
            "account": self.cfg.username,
            "deviceinfo": {"ostype": 4},
            "password": encrypted,
        });
        let body = serde_json::to_string(&payload)
            .map_err(|_| runtime_error("the login request could not be encoded"))?;
        let response = self
            .client
            .post(&self.url("/api/eacp/v1/auth1/getnew"))
            .header("Authorization", "Bearer null")
            .header("Content-Type", "text/plain;charset=utf-8")
            .body(body)
            .timeout(Duration::from_secs(LOGIN_TIMEOUT_SECS))
            .send()
            .map_err(|error| {
                CoreError::named(
                    http::exception_name(&error),
                    format!(
                        "independent user authentication failed: {}",
                        http::exception_chain(&error)
                    ),
                )
            })?;
        let status = response.status().as_u16();
        if !(200..300).contains(&status) {
            if status == 401 || status == 403 {
                return Err(CoreError::named(
                    "UnauthorizedError",
                    "ReedAnyshare credentials were rejected",
                ));
            }
            return Err(runtime_error(
                "AnyShare user authentication returned a non-success status",
            ));
        }
        let text = response.text().map_err(|e| {
            runtime_error(format!(
                "AnyShare user authentication failed: {}",
                http::exception_chain(&e)
            ))
        })?;
        let parsed: Value = serde_json::from_str(&text)
            .map_err(|_| runtime_error("AnyShare user authentication returned invalid JSON"))?;
        let obj = parsed
            .as_object()
            .ok_or_else(|| runtime_error("AnyShare user authentication returned invalid JSON"))?;
        if obj.get("issucceed") == Some(&Value::Bool(false)) {
            return Err(CoreError::named(
                "UnauthorizedError",
                "ReedAnyshare credentials were rejected",
            ));
        }
        let data = obj.get("data").unwrap_or(&parsed);
        let data = data.as_object().ok_or_else(|| {
            runtime_error("AnyShare user authentication returned an unexpected response")
        })?;
        let userid = data.get("userid").and_then(Value::as_str).unwrap_or("");
        let tokenid = data.get("tokenid").and_then(Value::as_str).unwrap_or("");
        if userid.trim().is_empty() || !valid_token(tokenid) || tokenid.trim().is_empty() {
            return Err(CoreError::named(
                "UnauthorizedError",
                "AnyShare user authentication omitted its session credentials",
            ));
        }
        *self.userid.borrow_mut() = Some(userid.to_string());
        *self.token.borrow_mut() = Some(tokenid.to_string());
        self.persist_session()?;
        Ok(())
    }

    fn eac_json(&self, method: &str, path: &str, payload: Option<Value>) -> CoreResult<Value> {
        if self.is_web_oauth() {
            for attempt in 0..2usize {
                if self.token.borrow().is_none() {
                    if self.password.is_none() {
                        return Err(CoreError::named(
                            "UnauthorizedError",
                            "AnyShare session is not authenticated",
                        ));
                    }
                    self.authenticate()?;
                }
                let token = self.token.borrow().clone().unwrap_or_default();
                match crate::web_oauth::api_json_with(
                    &self.cfg,
                    &self.client,
                    &token,
                    method,
                    path,
                    payload.as_ref(),
                ) {
                    Ok(value) => return Ok(value),
                    Err(error) if error.python_name() == "UnauthorizedError" && attempt == 0 => {
                        if self.password.is_none() {
                            return Err(CoreError::named(
                                "UnauthorizedError",
                                "AnyShare web request was rejected and no password is available for re-login",
                            ));
                        }
                        self.authenticate()?;
                    }
                    Err(error) => return Err(error),
                }
            }
            return Err(CoreError::runtime(
                "AnyShare web request remained unauthorized after one re-login",
            ));
        }
        for attempt in 0..2usize {
            if self.token.borrow().is_none() {
                if self.password.is_none() {
                    return Err(CoreError::named(
                        "UnauthorizedError",
                        "AnyShare session is not authenticated",
                    ));
                }
                self.authenticate()?;
            }
            let mut request = self
                .client
                .request(method, &self.url(path))
                .timeout(Duration::from_secs(DEFAULT_TIMEOUT_SECS));
            if let Some(ref body) = payload {
                let encoded =
                    serde_json::to_string(body).map_err(|e| runtime_error(e.to_string()))?;
                request = request
                    .header("Content-Type", "text/plain;charset=utf-8")
                    .body(encoded);
            }
            if let Some(token) = self.token.borrow().clone() {
                request = request.header("Authorization", format!("Bearer {token}"));
            }
            let response = request.send().map_err(|error| {
                CoreError::named(
                    http::exception_name(&error),
                    format!(
                        "AnyShare EAC request failed: {}",
                        http::exception_chain(&error)
                    ),
                )
            })?;
            let status = response.status().as_u16();
            if (status == 401 || status == 403) && attempt == 0 {
                if self.password.is_none() {
                    return Err(CoreError::named(
                        "UnauthorizedError",
                        "AnyShare EAC request was rejected and no password is available for re-login",
                    ));
                }
                self.authenticate()?;
                continue;
            }
            if !(200..300).contains(&status) {
                return Err(runtime_error(
                    "AnyShare EAC request returned a non-success status",
                ));
            }
            let text = response.text().map_err(|e| {
                runtime_error(format!(
                    "AnyShare EAC request failed: {}",
                    http::exception_chain(&e)
                ))
            })?;
            let body: Value = serde_json::from_str(&text)
                .map_err(|_| runtime_error("AnyShare EAC request returned invalid JSON"))?;
            if let Some(obj) = body.as_object() {
                if obj.get("issucceed") == Some(&Value::Bool(false)) {
                    return Err(runtime_error("AnyShare EAC request was rejected"));
                }
                if let Some(data) = obj.get("data") {
                    if data.is_object() || data.is_array() {
                        return Ok(data.clone());
                    }
                }
                return Ok(body);
            }
            if body.is_array() {
                return Ok(body);
            }
            return Err(runtime_error(
                "AnyShare EAC request returned an unexpected response",
            ));
        }
        Err(runtime_error(
            "AnyShare EAC request remained unauthorized after one re-login",
        ))
    }

    pub fn list_dir(&self, docid: &str) -> CoreResult<Value> {
        let path = if self.is_web_oauth() {
            "/api/efast/v1/dir/list"
        } else {
            "/api/efshttp/v1/dir/list"
        };
        let mut value = self.eac_json("POST", path, Some(json!({"docid": docid})))?;
        let obj = value.as_object_mut().ok_or_else(|| {
            runtime_error("AnyShare directory listing had an unexpected response")
        })?;
        obj.entry("dirs".to_string()).or_insert_with(|| json!([]));
        obj.entry("files".to_string()).or_insert_with(|| json!([]));
        if !obj["dirs"].is_array() || !obj["files"].is_array() {
            return Err(runtime_error(
                "AnyShare directory listing had invalid entries",
            ));
        }
        Ok(value)
    }

    pub fn ensure_dir(&self, parent_docid: &str, name: &str) -> CoreResult<String> {
        validate_name(name)?;
        let listing = self.list_dir(parent_docid)?;
        for entry in listing["dirs"].as_array().into_iter().flatten() {
            if entry.get("name").and_then(Value::as_str) == Some(name) {
                return docid_of(entry);
            }
        }
        let create_path = if self.is_web_oauth() {
            "/api/efast/v1/dir/create"
        } else {
            "/api/efshttp/v1/dir/create"
        };
        let created = self.eac_json(
            "POST",
            create_path,
            Some(json!({"docid": parent_docid, "name": name, "ondup": 2})),
        )?;
        if !created.is_object() {
            return Err(runtime_error(
                "AnyShare directory creation returned an unexpected response",
            ));
        }
        let docid = docid_of(&created)?;
        let check = self.list_dir(parent_docid)?;
        if !check["dirs"].as_array().into_iter().flatten().any(|entry| {
            entry.get("name").and_then(Value::as_str) == Some(name)
                && docid_of(entry).ok().as_deref() == Some(docid.as_str())
        }) {
            return Err(runtime_error(
                "AnyShare did not expose the created directory under its requested name",
            ));
        }
        Ok(docid)
    }

    pub fn list_child_folders(&self, parent_docid: &str) -> CoreResult<Vec<FolderEntry>> {
        let listing = self.list_dir(parent_docid)?;
        let dirs = self.parse_dir_entries(&listing, "dirs")?;
        let files = self.parse_dir_entries(&listing, "files")?;
        let mut entries: Vec<FolderEntry> = dirs
            .into_iter()
            .map(|entry| FolderEntry {
                docid: entry.docid,
                name: entry.name,
            })
            .collect();
        // Keep files out of folder list; stable sort by name then docid.
        let _ = files;
        entries.sort_by(|left, right| {
            left.name
                .cmp(&right.name)
                .then(left.docid.cmp(&right.docid))
        });
        Ok(entries)
    }

    pub fn suggested_alternate_name(
        &self,
        parent_docid: &str,
        base_name: &str,
    ) -> CoreResult<String> {
        let listing = self.list_dir(parent_docid)?;
        let dirs = self.parse_dir_entries(&listing, "dirs")?;
        let files = self.parse_dir_entries(&listing, "files")?;
        let mut existing: HashSet<String> = HashSet::new();
        for entry in dirs.iter().chain(files.iter()) {
            existing.insert(entry.name.clone());
        }
        for index in 2..=1000 {
            let candidate = format!("{}-{}", base_name, index);
            if !existing.contains(&candidate) {
                return Ok(candidate);
            }
        }
        Err(CoreError::value(
            "could not find a non-conflicting sync root name",
        ))
    }

    pub fn probe_sync_root_candidate(
        &self,
        parent_docid: &str,
        name: &str,
    ) -> CoreResult<SyncRootProbe> {
        validate_name(name)?;
        let listing = self.list_dir(parent_docid)?;
        let dirs = self.parse_dir_entries(&listing, "dirs")?;
        let child = dirs.into_iter().find(|entry| entry.name == name);
        let Some(child) = child else {
            return Ok(SyncRootProbe::Missing {
                suggested_name: name.to_string(),
            });
        };
        let child_docid = child.docid.clone();
        let child_listing = self.list_dir(&child_docid)?;
        let child_dirs = self.parse_dir_entries(&child_listing, "dirs")?;
        if !child_dirs.is_empty() {
            return Ok(SyncRootProbe::InvalidNonEmpty {
                docid: child_docid,
                name: name.to_string(),
                reason: "sync root contains subdirectories".to_string(),
            });
        }
        let child_files = self.parse_dir_entries(&child_listing, "files")?;
        // Duplicate names are already rejected by parse_dir_entries? Check raw listing duplicates.
        let mut seen_names: HashSet<String> = HashSet::new();
        for entry in &child_files {
            if !seen_names.insert(entry.name.clone()) {
                return Ok(SyncRootProbe::InvalidNonEmpty {
                    docid: child_docid.clone(),
                    name: name.to_string(),
                    reason: "duplicate entries in sync root".to_string(),
                });
            }
        }

        let has_notice = child_files
            .iter()
            .any(|entry| entry.name == NOTICE_FILE_NAME);
        let has_manifest = child_files
            .iter()
            .any(|entry| entry.name == MANIFEST_FILE_NAME);

        let rooted = self.with_root(&child_docid)?;
        let store = VersionStore::new(rooted);
        match store.prepare() {
            Ok(records) => {
                let manifest = if has_manifest {
                    match self.with_root(&child_docid)?.read_bytes(MANIFEST_FILE_NAME) {
                        Ok(bytes) => {
                            match crate::versioned::parse_and_validate_manifest(
                                &bytes,
                                child_docid.as_str(),
                                crate::versioned::CLIENT_VERSION,
                            ) {
                                Ok(manifest) => Some(manifest),
                                Err(error) => {
                                    return Ok(SyncRootProbe::InvalidNonEmpty {
                                        docid: child_docid,
                                        name: name.to_string(),
                                        reason: error.to_string(),
                                    })
                                }
                            }
                        }
                        Err(error) => {
                            return Ok(SyncRootProbe::InvalidNonEmpty {
                                docid: child_docid,
                                name: name.to_string(),
                                reason: error.to_string(),
                            })
                        }
                    }
                } else {
                    None
                };

                if records.is_empty() {
                    Ok(SyncRootProbe::EmptyOrWhitelisted {
                        docid: child_docid,
                        name: name.to_string(),
                        has_notice,
                        has_manifest,
                    })
                } else {
                    let suggested = self.suggested_alternate_name(parent_docid, name)?;
                    Ok(SyncRootProbe::ExistingCache {
                        docid: child_docid,
                        name: name.to_string(),
                        record_count: records.len(),
                        manifest,
                        has_notice,
                        suggested_alternate_name: suggested,
                    })
                }
            }
            Err(error) => Ok(SyncRootProbe::InvalidNonEmpty {
                docid: child_docid,
                name: name.to_string(),
                reason: error.to_string(),
            }),
        }
    }

    pub fn probe_sync_root_by_docid(&self, docid: &str) -> CoreResult<SyncRootProbe> {
        let child_listing = self.list_dir(docid)?;
        let child_dirs = self.parse_dir_entries(&child_listing, "dirs")?;
        if !child_dirs.is_empty() {
            return Ok(SyncRootProbe::InvalidNonEmpty {
                docid: docid.to_string(),
                name: String::new(),
                reason: "sync root contains subdirectories".to_string(),
            });
        }
        let child_files = self.parse_dir_entries(&child_listing, "files")?;
        let has_notice = child_files
            .iter()
            .any(|entry| entry.name == NOTICE_FILE_NAME);
        let has_manifest = child_files
            .iter()
            .any(|entry| entry.name == MANIFEST_FILE_NAME);

        let rooted = self.with_root(docid)?;
        let store = VersionStore::new(rooted);
        match store.prepare() {
            Ok(records) => {
                let manifest = if has_manifest {
                    match self.with_root(docid)?.read_bytes(MANIFEST_FILE_NAME) {
                        Ok(bytes) => match crate::versioned::parse_and_validate_manifest(
                            &bytes,
                            docid,
                            crate::versioned::CLIENT_VERSION,
                        ) {
                            Ok(manifest) => Some(manifest),
                            Err(error) => {
                                return Ok(SyncRootProbe::InvalidNonEmpty {
                                    docid: docid.to_string(),
                                    name: String::new(),
                                    reason: error.to_string(),
                                })
                            }
                        },
                        Err(error) => {
                            return Ok(SyncRootProbe::InvalidNonEmpty {
                                docid: docid.to_string(),
                                name: String::new(),
                                reason: error.to_string(),
                            })
                        }
                    }
                } else {
                    None
                };
                let name = manifest
                    .as_ref()
                    .map(|m| m.display_name.clone())
                    .unwrap_or_default();
                let suggested = format!(
                    "{}-2",
                    if name.is_empty() {
                        "ReedAnyshare-Sync"
                    } else {
                        &name
                    }
                );
                if records.is_empty() {
                    Ok(SyncRootProbe::EmptyOrWhitelisted {
                        docid: docid.to_string(),
                        name,
                        has_notice,
                        has_manifest,
                    })
                } else {
                    Ok(SyncRootProbe::ExistingCache {
                        docid: docid.to_string(),
                        name,
                        record_count: records.len(),
                        manifest,
                        has_notice,
                        suggested_alternate_name: suggested,
                    })
                }
            }
            Err(error) => Ok(SyncRootProbe::InvalidNonEmpty {
                docid: docid.to_string(),
                name: String::new(),
                reason: error.to_string(),
            }),
        }
    }

    pub fn create_dedicated_sync_root(
        &self,
        parent_docid: &str,
        name: &str,
        device_id: &str,
    ) -> CoreResult<SyncRootBinding> {
        validate_name(name)?;
        // Refuse if target already exists (file or dir).
        let listing = self.list_dir(parent_docid)?;
        let dirs = self.parse_dir_entries(&listing, "dirs")?;
        let files = self.parse_dir_entries(&listing, "files")?;
        if dirs.iter().any(|entry| entry.name == name)
            || files.iter().any(|entry| entry.name == name)
        {
            return Err(CoreError::named(
                "SyncRootExistsError",
                "dedicated sync root already exists",
            ));
        }

        let docid = self.ensure_dir(parent_docid, name)?;
        // Secondary verify: name unique and directory empty.
        let verify_listing = self.list_dir(parent_docid)?;
        let verify_dirs = self.parse_dir_entries(&verify_listing, "dirs")?;
        let matches: Vec<_> = verify_dirs
            .iter()
            .filter(|entry| entry.name == name && entry.docid == docid)
            .collect();
        if matches.len() != 1 {
            return Err(CoreError::named(
                "SyncRootCreateError",
                "created directory was not uniquely exposed",
            ));
        }
        let child_listing = self.list_dir(&docid)?;
        let child_dirs = self.parse_dir_entries(&child_listing, "dirs")?;
        let child_files = self.parse_dir_entries(&child_listing, "files")?;
        if !child_dirs.is_empty() || !child_files.is_empty() {
            return Err(CoreError::named(
                "SyncRootCreateError",
                "created directory is not empty",
            ));
        }

        // Write NOTICE.
        self.upload(
            docid.as_str(),
            NOTICE_FILE_NAME,
            NOTICE_FILE_CONTENT.as_bytes(),
            0,
        )?;

        // Write MANIFEST.
        let manifest = crate::versioned::new_manifest(docid.clone(), name, device_id.to_string());
        let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|error| {
            CoreError::value(format!("failed to serialize manifest: {}", error))
        })?;
        self.upload(docid.as_str(), MANIFEST_FILE_NAME, &manifest_bytes, 0)?;

        Ok(SyncRootBinding {
            docid,
            name: name.to_string(),
            manifest: Some(manifest),
        })
    }

    pub fn bind_dedicated_sync_root(
        &self,
        docid: &str,
        device_id: &str,
        expected_mode: &str,
    ) -> CoreResult<SyncRootBinding> {
        let probe = self.probe_sync_root_by_docid(docid)?;
        match expected_mode {
            "use_empty" => {
                let (has_notice, has_manifest) = match &probe {
                    SyncRootProbe::EmptyOrWhitelisted {
                        has_notice,
                        has_manifest,
                        ..
                    } => (*has_notice, *has_manifest),
                    _ => {
                        return Err(CoreError::named(
                            "SyncRootBindError",
                            "sync root is not empty or whitelisted",
                        ))
                    }
                };
                // If missing NOTICE/MANIFEST, write them.
                if !has_notice {
                    self.upload(docid, NOTICE_FILE_NAME, NOTICE_FILE_CONTENT.as_bytes(), 0)?;
                }
                if !has_manifest {
                    let name = "ReedAnyshare-Sync".to_string();
                    let manifest = crate::versioned::new_manifest(
                        docid.to_string(),
                        name,
                        device_id.to_string(),
                    );
                    let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|error| {
                        CoreError::value(format!("failed to serialize manifest: {}", error))
                    })?;
                    self.upload(docid, MANIFEST_FILE_NAME, &manifest_bytes, 0)?;
                }
                // Use rooted endpoint to read manifest.
                let manifest = self
                    .with_root(docid)?
                    .read_bytes(MANIFEST_FILE_NAME)
                    .ok()
                    .and_then(|bytes| {
                        crate::versioned::parse_and_validate_manifest(
                            &bytes,
                            docid,
                            crate::versioned::CLIENT_VERSION,
                        )
                        .ok()
                    });
                let name = manifest
                    .as_ref()
                    .map(|m| m.display_name.clone())
                    .unwrap_or_default();
                Ok(SyncRootBinding {
                    docid: docid.to_string(),
                    name,
                    manifest,
                })
            }
            "reuse" => match &probe {
                SyncRootProbe::ExistingCache { manifest, .. } => {
                    let manifest = manifest.clone();
                    let name = manifest
                        .as_ref()
                        .map(|m| m.display_name.clone())
                        .unwrap_or_default();
                    Ok(SyncRootBinding {
                        docid: docid.to_string(),
                        name,
                        manifest,
                    })
                }
                _ => Err(CoreError::named(
                    "SyncRootBindError",
                    "sync root is not a reusable cache",
                )),
            },
            _ => Err(CoreError::named(
                "SyncRootBindError",
                "unsupported expected mode",
            )),
        }
    }

    fn same_origin_url(&self, raw: &str) -> CoreResult<Url> {
        let expected = Url::parse(&self.cfg.server_url)
            .map_err(|_| CoreError::value("server_url is invalid"))?;
        let base = format!("{}/", self.cfg.server_url.trim_end_matches('/'));
        let joined = Url::parse(&base)
            .and_then(|base| base.join(raw))
            .map_err(|_| runtime_error("AnyShare signed storage URL is not a safe HTTPS URL"))?;
        let safe = joined.scheme() == "https"
            && joined.host_str().is_some()
            && joined.username().is_empty()
            && joined.password().is_none()
            && joined.fragment().is_none();
        if !safe {
            return Err(runtime_error(
                "AnyShare signed storage URL is not a safe HTTPS URL",
            ));
        }
        let actual_port = joined.port().unwrap_or(443);
        let expected_port = expected.port().unwrap_or(443);
        if joined.host_str().map(str::to_ascii_lowercase)
            != expected.host_str().map(str::to_ascii_lowercase)
            || actual_port != expected_port
        {
            return Err(runtime_error(
                "AnyShare signed storage origin is not the configured server",
            ));
        }
        Ok(joined)
    }

    fn parse_auth_request(
        value: &Value,
        allow_missing_headers: bool,
        allow_flat_headers: bool,
        allow_flat_form_fields: bool,
    ) -> CoreResult<AuthRequestParts> {
        let array = value
            .as_array()
            .ok_or_else(|| runtime_error("signed authrequest has an unsupported shape"))?;
        if array.len() < 2 {
            return Err(runtime_error("signed authrequest has an unsupported shape"));
        }
        let method = array[0]
            .as_str()
            .ok_or_else(|| runtime_error("signed authrequest has an unsupported shape"))?;
        let url = array[1]
            .as_str()
            .ok_or_else(|| runtime_error("signed authrequest has an unsupported shape"))?;
        let is_get = method.eq_ignore_ascii_case("GET");
        let is_post = method.eq_ignore_ascii_case("POST");
        let mut raw_items: Vec<&str> = Vec::new();
        if array.len() == 2 {
            if !(allow_missing_headers && is_get) {
                return Err(runtime_error("signed authrequest has an unsupported shape"));
            }
        } else if let Some(nested) = array[2].as_array() {
            if array.len() != 3 {
                return Err(runtime_error("signed authrequest has an unsupported shape"));
            }
            for item in nested {
                raw_items.push(
                    item.as_str().ok_or_else(|| {
                        runtime_error("signed authrequest has an unsupported shape")
                    })?,
                );
            }
        } else {
            if !((allow_flat_headers && is_get) || (allow_flat_form_fields && is_post)) {
                return Err(runtime_error("signed authrequest has an unsupported shape"));
            }
            for item in &array[2..] {
                raw_items.push(
                    item.as_str().ok_or_else(|| {
                        runtime_error("signed authrequest has an unsupported shape")
                    })?,
                );
            }
        }
        let mut fields = Vec::new();
        let mut seen = HashSet::new();
        for item in raw_items {
            if item
                .chars()
                .any(|c| (c as u32) < 0x20 || (c as u32) == 0x7F)
            {
                return Err(runtime_error(
                    "signed authrequest field contains a control character",
                ));
            }
            let Some((key, val)) = item.split_once(':') else {
                return Err(runtime_error("signed authrequest field is invalid"));
            };
            let key = key.trim_matches(' ');
            let val = val.trim_matches(' ');
            if key.is_empty() {
                return Err(runtime_error(
                    "signed authrequest field has an empty header name",
                ));
            }
            let folded = key.to_ascii_lowercase();
            if !seen.insert(folded) {
                return Err(runtime_error(
                    "signed authrequest contains a duplicate field name",
                ));
            }
            fields.push((key.to_string(), val.to_string()));
        }
        Ok((method.to_string(), url.to_string(), fields))
    }

    fn validate_storage_fields(fields: &[(String, String)]) -> CoreResult<()> {
        let forbidden = [
            "authorization",
            "cookie",
            "host",
            "content-length",
            "proxy-authorization",
            "set-cookie",
            "connection",
            "keep-alive",
            "proxy-authenticate",
            "te",
            "trailer",
            "transfer-encoding",
            "upgrade",
        ];
        for (name, value) in fields {
            let folded = name.to_ascii_lowercase();
            let name_ok = !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte));
            if !name_ok
                || !header_value_safe(value)
                || forbidden.contains(&folded.as_str())
                || folded.starts_with("proxy-")
            {
                return Err(runtime_error(
                    "AnyShare signed storage request contains unsafe fields",
                ));
            }
        }
        Ok(())
    }

    fn web_signed_url_headers(&self, raw: &str) -> CoreResult<(Url, Vec<(String, String)>)> {
        let expected = Url::parse(&self.cfg.server_url)
            .map_err(|_| CoreError::value("server_url is invalid"))?;
        let base = format!("{}/", self.cfg.server_url.trim_end_matches('/'));
        let joined = Url::parse(&base)
            .and_then(|base| base.join(raw))
            .map_err(|_| runtime_error("AnyShare signed storage URL is not a safe HTTPS URL"))?;
        let safe = joined.scheme() == "https"
            && joined.host_str().is_some()
            && joined.username().is_empty()
            && joined.password().is_none()
            && joined.fragment().is_none()
            && joined.port().unwrap_or(443) == expected.port().unwrap_or(443);
        if !safe {
            return Err(runtime_error(
                "AnyShare signed storage URL is not a safe HTTPS URL",
            ));
        }
        let actual_host = joined.host_str().unwrap_or("").to_ascii_lowercase();
        let expected_host = expected.host_str().unwrap_or("").to_ascii_lowercase();
        if actual_host == expected_host {
            return Ok((joined, Vec::new()));
        }
        let alias_allowed = self.cfg.tls_pinned_leaf_certificate.is_some()
            && self.cfg.tls_pinned_leaf_sha256.is_some()
            && self
                .cfg
                .connect_to_host
                .as_deref()
                .map(|host| host.eq_ignore_ascii_case(&actual_host))
                .unwrap_or(false);
        if !alias_allowed {
            return Err(runtime_error(
                "AnyShare signed storage origin is not the configured server",
            ));
        }
        let original_netloc = joined.host_str().unwrap_or("").to_string()
            + &joined
                .port()
                .map(|port| format!(":{port}"))
                .unwrap_or_default();
        let mut mapped = joined;
        mapped
            .set_host(expected.host_str())
            .map_err(|_| runtime_error("invalid signed storage URL"))?;
        mapped
            .set_port(expected.port())
            .map_err(|_| runtime_error("invalid signed storage URL"))?;
        Ok((mapped, vec![("Host".to_string(), original_netloc)]))
    }

    fn validate_web_download_headers(fields: &[(String, String)]) -> CoreResult<()> {
        for (name, value) in fields {
            let folded = name.to_ascii_lowercase();
            let allowed = folded == "authorization" || folded == "x-amz-date";
            let name_ok = !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte));
            if !allowed || !name_ok || !header_value_safe(value) {
                return Err(runtime_error(
                    "AnyShare signed storage request contains unsafe fields",
                ));
            }
        }
        Ok(())
    }

    fn validate_web_upload_fields(fields: &[(String, String)]) -> CoreResult<()> {
        let allowed = [
            "awsaccesskeyid",
            "content-type",
            "policy",
            "signature",
            "key",
        ];
        for (name, value) in fields {
            let folded = name.to_ascii_lowercase();
            let name_ok = !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte));
            if !allowed.contains(&folded.as_str()) || !name_ok {
                return Err(runtime_error(
                    "AnyShare signed upload request contains unsafe fields",
                ));
            }
            if folded == "content-type"
                && !value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"/;= .+_-".contains(&byte))
            {
                return Err(runtime_error(
                    "AnyShare signed upload request contains an unsafe content type",
                ));
            }
        }
        Ok(())
    }

    pub fn download_file(&self, docid: &str, name: &str, rev: &str) -> CoreResult<Vec<u8>> {
        let host = self.host_header();
        let signed = if self.is_web_oauth() {
            self.eac_json(
                "POST",
                "/api/efast/v1/file/osdownload",
                Some(json!({
                    "docid": docid,
                    "authtype": "",
                    "savename": name,
                    "usehttps": true,
                    "rev": rev,
                })),
            )?
        } else {
            self.eac_json(
                "POST",
                "/api/efshttp/v1/file/osdownload",
                Some(json!({
                    "docid": docid,
                    "rev": rev,
                    "authtype": "QUERY_STRING",
                    "reqhost": host,
                    "usehttps": true,
                    "savename": name,
                })),
            )?
        };
        let Some(auth) = signed.get("authrequest") else {
            return Err(runtime_error(
                "AnyShare download signing response had an unexpected shape",
            ));
        };
        let (method, raw_url, fields) = Self::parse_auth_request(auth, true, true, false)?;
        if !method.eq_ignore_ascii_case("GET") {
            return Err(runtime_error(
                "AnyShare download signing response selected an unsupported method",
            ));
        }
        let (url, extra_headers) = if self.is_web_oauth() {
            Self::validate_web_download_headers(&fields)?;
            self.web_signed_url_headers(&raw_url)?
        } else {
            Self::validate_storage_fields(&fields)?;
            (self.same_origin_url(&raw_url)?, Vec::new())
        };
        let mut request = self
            .client
            .get(url.as_str())
            .timeout(Duration::from_secs(DEFAULT_TIMEOUT_SECS));
        for (name, value) in extra_headers.into_iter().chain(fields) {
            request = request.header(name, value);
        }
        let response = request.send().map_err(|e| {
            runtime_error(format!(
                "AnyShare signed download failed: {}",
                http::exception_chain(&e)
            ))
        })?;
        if !response.status().is_success() {
            return Err(runtime_error(
                "AnyShare signed download returned a non-success status",
            ));
        }
        let bytes = response
            .bytes()
            .map_err(|e| {
                runtime_error(format!(
                    "AnyShare signed download failed: {}",
                    http::exception_chain(&e)
                ))
            })?
            .to_vec();
        Ok(bytes)
    }

    fn upload_signed_multipart(&self, auth: &Value, name: &str, data: &[u8]) -> CoreResult<()> {
        let (method, raw_url, fields) = Self::parse_auth_request(auth, false, false, true)?;
        if !method.eq_ignore_ascii_case("POST") {
            return Err(runtime_error(
                "AnyShare upload signing response selected an unsupported method",
            ));
        }
        validate_name(name)?;
        let (url, extra_headers) = if self.is_web_oauth() {
            Self::validate_web_upload_fields(&fields)?;
            self.web_signed_url_headers(&raw_url)?
        } else {
            Self::validate_storage_fields(&fields)?;
            (self.same_origin_url(&raw_url)?, Vec::new())
        };
        let content_type = fields
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("Content-Type"))
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| "application/octet-stream".to_string());
        let boundary = format!("----anyshare-{}", uuid::Uuid::new_v4().simple());
        let mut body: Vec<u8> = Vec::new();
        // Mirror the reference client, which passes the signed fields as a
        // form dictionary alongside the file: every field (including
        // Content-Type when present) is emitted as a multipart form part.
        for (key, value) in &fields {
            body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
            body.extend_from_slice(
                format!("Content-Disposition: form-data; name=\"{key}\"\r\n\r\n").as_bytes(),
            );
            body.extend_from_slice(value.as_bytes());
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        let escaped_name = name
            .replace('"', "%22")
            .replace('\\', "%5C")
            .replace('\r', "%0D")
            .replace('\n', "%0A");
        body.extend_from_slice(
            format!(
                "Content-Disposition: form-data; name=\"file\"; filename=\"{escaped_name}\"\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(format!("Content-Type: {content_type}\r\n\r\n").as_bytes());
        body.extend_from_slice(data);
        body.extend_from_slice(b"\r\n");
        body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        let mut request = self.client.post(url.as_str());
        for (header_name, header_value) in extra_headers {
            request = request.header(header_name, header_value);
        }
        let response = request
            .header(
                "Content-Type",
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(body)
            .timeout(Duration::from_secs(DEFAULT_TIMEOUT_SECS))
            .send()
            .map_err(|e| {
                runtime_error(format!(
                    "AnyShare signed upload failed: {}",
                    http::exception_chain(&e)
                ))
            })?;
        if !response.status().is_success() {
            return Err(runtime_error(
                "AnyShare signed upload returned a non-success status",
            ));
        }
        Ok(())
    }

    pub fn upload_bytes(
        &self,
        parent_docid: &str,
        name: &str,
        data: &[u8],
        ondup: u8,
    ) -> CoreResult<String> {
        validate_name(name)?;
        if ondup > 1 {
            return Err(CoreError::value(
                "ondup must be 0 (no duplicate replacement) or 1 (replace)",
            ));
        }
        if data.len() > self.max_file_bytes {
            return Err(CoreError::value(
                "file content is invalid or exceeds the configured file limit",
            ));
        }
        let digest = md5_hex(data);
        let slice_digest = md5_hex(&data[..data.len().min(204_800)]);
        let crc = crc32(data).to_string();
        let web_oauth = self.is_web_oauth();
        let file_api = if web_oauth {
            "/api/efast/v1/file"
        } else {
            "/api/efshttp/v1/file"
        };
        let preflight = self.eac_json(
            "POST",
            &format!("{file_api}/predupload"),
            Some(json!({"slice_md5": slice_digest, "length": data.len()})),
        )?;
        if !preflight.is_object() {
            return Err(runtime_error(
                "AnyShare upload preflight returned an unexpected response",
            ));
        }
        let mtime = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let wire_ondup = if web_oauth && ondup == 0 {
            1
        } else if web_oauth {
            3
        } else {
            ondup
        };
        let common = json!({
            "client_mtime": mtime,
            "docid": parent_docid,
            "length": data.len(),
            "name": name,
            "ondup": wire_ondup,
        });
        if preflight.get("match") == Some(&Value::Bool(true)) {
            let mut payload = common
                .as_object()
                .cloned()
                .ok_or_else(|| runtime_error("invalid upload payload"))?;
            payload.insert("crc32".into(), json!(crc));
            payload.insert("md5".into(), json!(digest));
            payload.insert("csflevel".into(), json!(5));
            let completed = self.eac_json(
                "POST",
                &format!("{file_api}/dupload"),
                Some(Value::Object(payload)),
            )?;
            if !completed.is_object() {
                return Err(runtime_error(
                    "AnyShare direct upload returned an unexpected response",
                ));
            }
            return docid_of(&completed);
        }
        let mut began_payload = common
            .as_object()
            .cloned()
            .ok_or_else(|| runtime_error("invalid upload payload"))?;
        began_payload.insert("reqmethod".into(), json!("POST"));
        if !web_oauth {
            began_payload.insert("reqhost".into(), json!(self.host_header()));
            began_payload.insert("usehttps".into(), json!(true));
            began_payload.insert("csflevel".into(), json!(5));
        }
        let begun = self.eac_json(
            "POST",
            &format!("{file_api}/osbeginupload"),
            Some(Value::Object(began_payload)),
        )?;
        if !begun.is_object() {
            return Err(runtime_error(
                "AnyShare upload initialization returned an unexpected response",
            ));
        }
        let uploaded_docid = docid_of(&begun)?;
        let rev = begun.get("rev").cloned().filter(|v| !v.is_null());
        let auth = begun.get("authrequest").cloned().filter(|v| {
            if let Some(s) = v.as_str() {
                !s.is_empty()
            } else if let Some(a) = v.as_array() {
                !a.is_empty()
            } else {
                !v.is_null()
            }
        });
        let (Some(rev), Some(auth)) = (rev, auth) else {
            return Err(runtime_error(
                "AnyShare upload initialization omitted revision or signed request",
            ));
        };
        self.upload_signed_multipart(&auth, name, data)?;
        let end_payload = if web_oauth {
            json!({"docid": uploaded_docid, "rev": rev, "csflevel": 5})
        } else {
            json!({
                "docid": uploaded_docid,
                "rev": rev,
                "md5": digest,
                "crc32": crc,
                "slice_md5": slice_digest,
                "csflevel": 5,
            })
        };
        self.eac_json(
            "POST",
            &format!("{file_api}/osendupload"),
            Some(end_payload),
        )?;
        Ok(uploaded_docid)
    }

    fn parse_dir_entries(&self, value: &Value, kind: &str) -> CoreResult<Vec<RemoteEntry>> {
        let Some(array) = value.get(kind).and_then(Value::as_array) else {
            return Err(sync_error(
                "AnyShare directory listing had an unexpected shape",
            ));
        };
        let mut result = Vec::new();
        for entry in array {
            let Some(obj) = entry.as_object() else {
                return Err(sync_error(format!(
                    "AnyShare directory listing contains an invalid {}",
                    if kind == "dirs" { "folder" } else { "file" }
                )));
            };
            let Some(name) = obj.get("name").and_then(Value::as_str) else {
                return Err(sync_error(format!(
                    "AnyShare directory listing contains an invalid {}",
                    if kind == "dirs" { "folder" } else { "file" }
                )));
            };
            let docid = if kind == "files" {
                // Python's list_files validates file names/sizes only; the
                // document id is required lazily when reading or updating it.
                docid_of(entry).unwrap_or_default()
            } else {
                docid_of(entry)?
            };
            if kind == "files" {
                let _ = self.declared_size(entry)?;
            }
            let rev = match obj.get("rev") {
                Some(Value::String(s)) => s.clone(),
                Some(Value::Number(n)) => n.to_string(),
                None | Some(Value::Null) => String::new(),
                _ => String::new(),
            };
            result.push(RemoteEntry {
                name: name.to_string(),
                docid,
                rev,
            });
        }
        Ok(result)
    }

    fn declared_size(&self, entry: &Value) -> CoreResult<Option<i64>> {
        let Some(value) = entry.get("size") else {
            return Ok(None);
        };
        if value.is_null() {
            return Ok(None);
        }
        if value.is_boolean() {
            return Err(sync_error("AnyShare file size has an invalid type"));
        }
        let size = match value {
            Value::Number(n) => n
                .as_i64()
                .ok_or_else(|| sync_error("AnyShare file size has an invalid value"))?,
            Value::String(s) => s
                .trim()
                .parse::<i64>()
                .map_err(|_| sync_error("AnyShare file size has an invalid value"))?,
            _ => return Err(sync_error("AnyShare file size has an invalid value")),
        };
        if size < 0 {
            return Err(sync_error("AnyShare file size is negative"));
        }
        if size as usize > self.max_file_bytes {
            return Err(sync_error(
                "AnyShare file exceeds the configured per-file limit",
            ));
        }
        Ok(Some(size))
    }

    fn file_entry(&self, relative_path: &str) -> CoreResult<Option<(RemoteEntry, String)>> {
        let safe = crate::state::validate_relative_path(relative_path)?;
        let (parent_path, name) = split_parent(&safe);
        let parent = self.directory_docid(&parent_path, false)?;
        if parent.is_empty() {
            return Ok(None);
        }
        let listing = self.list_dir(&parent)?;
        let files = self.parse_dir_entries(&listing, "files")?;
        let matches: Vec<_> = files.into_iter().filter(|e| e.name == name).collect();
        if matches.len() > 1 {
            return Err(sync_error("AnyShare directory contains duplicate names"));
        }
        Ok(matches.into_iter().next().map(|entry| (entry, parent)))
    }

    fn directory_docid(&self, relative_dir: &str, create: bool) -> CoreResult<String> {
        let normalized = if relative_dir.is_empty() || relative_dir == "." {
            String::new()
        } else {
            crate::state::validate_relative_path(relative_dir)?
        };
        if let Some(cached) = self.directory_cache.borrow().get(&normalized).cloned() {
            return Ok(cached);
        }
        let mut current_path = String::new();
        let mut current_docid = self.root_docid.clone();
        for part in normalized.split('/') {
            if !current_path.is_empty() {
                current_path.push('/');
            }
            current_path.push_str(part);
            if let Some(cached) = self.directory_cache.borrow().get(&current_path).cloned() {
                current_docid = cached;
                continue;
            }
            let listing = self.list_dir(&current_docid)?;
            let dirs = self.parse_dir_entries(&listing, "dirs")?;
            if let Some(found) = dirs.into_iter().find(|entry| entry.name == part) {
                current_docid = found.docid;
            } else if create {
                current_docid = self.ensure_dir(&current_docid, part)?;
            } else {
                return Ok(String::new());
            }
            self.directory_cache
                .borrow_mut()
                .insert(current_path.clone(), current_docid.clone());
        }
        Ok(current_docid)
    }

    fn list_dir_entries(&self, docid: &str) -> CoreResult<(Vec<RemoteEntry>, Vec<RemoteEntry>)> {
        let listing = self.list_dir(docid)?;
        Ok((
            self.parse_dir_entries(&listing, "dirs")?,
            self.parse_dir_entries(&listing, "files")?,
        ))
    }

    fn lock_request(&self, route: &str, payload: Value) -> CoreResult<Value> {
        let path = format!("/api/eacp/v1/autolock/{route}");
        let body = self.eac_json("POST", &path, Some(payload))?;
        let obj = body
            .as_object()
            .ok_or_else(|| sync_error("AnyShare lock response had an unexpected shape"))?;
        if obj.get("issucceed") == Some(&Value::Bool(false)) {
            return Err(sync_error("AnyShare refused the requested lock operation"));
        }
        Ok(body)
    }

    fn acquire_lock(&self, docid: &str) -> CoreResult<()> {
        let result = self.lock_request(
            "trylock",
            json!({"docid": docid, "force": false, "expiretime": -1}),
        )?;
        if result.get("issucceed") != Some(&Value::Bool(true)) {
            return Err(concurrent("AnyShare did not grant the file lock"));
        }
        Ok(())
    }

    fn release_lock(&self, docid: &str) -> CoreResult<()> {
        self.lock_request("unlock", json!({"docid": docid}))
            .map(|_| ())
    }

    pub fn list_libraries(&self) -> CoreResult<Vec<(String, String)>> {
        let path = if self.is_web_oauth() {
            "/api/efast/v1/owned-doc-lib"
        } else {
            "/api/efast/v1/entry-doc-lib"
        };
        let value = self.eac_json("GET", path, None)?;
        let items = if let Some(array) = value.as_array() {
            array.clone()
        } else {
            value
                .get("items")
                .and_then(Value::as_array)
                .cloned()
                .ok_or_else(|| {
                    sync_error("AnyShare owned-library response had an unexpected shape")
                })?
        };
        let mut result = Vec::new();
        for item in items {
            let obj = item.as_object().ok_or_else(|| {
                sync_error("AnyShare owned-library response contains an invalid item")
            })?;
            let valid = |key: &str| {
                obj.get(key)
                    .and_then(Value::as_str)
                    .filter(|s| s.starts_with("gns://"))
                    .map(str::to_string)
            };
            let docid = valid("docid").or_else(|| valid("id")).ok_or_else(|| {
                sync_error("AnyShare owned-library response omitted a valid document id")
            })?;
            let nonempty = |key: &str| {
                obj.get(key)
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            };
            let name = nonempty("name")
                .or_else(|| nonempty("title"))
                .unwrap_or_default();
            result.push((name, docid));
        }
        Ok(result)
    }

    fn upload(&self, parent: &str, name: &str, data: &[u8], ondup: u8) -> CoreResult<()> {
        self.upload_bytes(parent, name, data, ondup).map(|_| ())
    }
}

fn header_value_safe(value: &str) -> bool {
    value
        .chars()
        .all(|c| (c as u32) >= 0x20 && (c as u32) != 0x7F)
}

fn validate_name(name: &str) -> CoreResult<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name
            .chars()
            .any(|c| (c as u32) < 0x20 || (c as u32) == 0x7F)
    {
        return Err(CoreError::named(
            "UnsafePathError",
            "path contains an unsafe segment",
        ));
    }
    Ok(())
}

fn split_parent(path: &str) -> (String, String) {
    match path.rsplit_once('/') {
        Some((parent, name)) => (parent.to_string(), name.to_string()),
        None => (String::new(), path.to_string()),
    }
}

fn docid_of(entry: &Value) -> CoreResult<String> {
    let obj = entry
        .as_object()
        .ok_or_else(|| sync_error("AnyShare response omitted a valid document id"))?;
    let valid = |key: &str| {
        obj.get(key)
            .and_then(Value::as_str)
            .filter(|s| s.starts_with("gns://"))
            .map(str::to_string)
    };
    let value = valid("docid")
        .or_else(|| valid("id"))
        .ok_or_else(|| sync_error("AnyShare response omitted a valid document id"))?;
    Ok(value)
}

impl SyncEndpoint for AnyShareEndpoint {
    fn identity(&self) -> &str {
        &self.identity
    }

    fn root(&self) -> Option<&Path> {
        None
    }

    fn root_docid(&self) -> Option<&str> {
        Some(&self.root_docid)
    }

    fn list_files(&self) -> CoreResult<Vec<String>> {
        self.directory_cache.borrow_mut().clear();
        self.directory_cache
            .borrow_mut()
            .insert(String::new(), self.root_docid.clone());
        let mut found = Vec::new();
        let mut pending = vec![(String::new(), self.root_docid.clone())];
        let mut visited: HashSet<String> = HashSet::new();
        visited.insert(self.root_docid.clone());
        let mut folded_dirs: HashMap<String, String> = HashMap::new();
        folded_dirs.insert(String::new(), String::new());
        while let Some((relative_dir, docid)) = pending.pop() {
            let (dirs, files) = self.list_dir_entries(&docid)?;
            for entry in dirs {
                let joined = format!("{relative_dir}/{}", entry.name);
                let relative = crate::state::validate_relative_path(joined.trim_matches('/'))?;
                let folded = fold_path(&relative);
                if let Some(prior) = folded_dirs.get(&folded) {
                    if prior != &relative {
                        return Err(sync_error("AnyShare contains case-colliding folder paths"));
                    }
                }
                folded_dirs.insert(folded, relative.clone());
                if !visited.insert(entry.docid.clone()) {
                    return Err(sync_error(
                        "AnyShare directory listing contains a cycle or repeated folder id",
                    ));
                }
                self.directory_cache
                    .borrow_mut()
                    .insert(relative.clone(), entry.docid.clone());
                pending.push((relative, entry.docid));
            }
            for entry in files {
                let joined = format!("{relative_dir}/{}", entry.name);
                let relative = crate::state::validate_relative_path(joined.trim_matches('/'))?;
                found.push(relative);
            }
        }
        let folded: HashSet<String> = found.iter().map(|p| fold_path(p)).collect();
        if folded.len() != found.len() {
            return Err(sync_error("AnyShare returned case-colliding file paths"));
        }
        found.sort();
        Ok(found)
    }

    fn read_bytes(&self, relative_path: &str) -> CoreResult<Vec<u8>> {
        let safe = crate::state::validate_relative_path(relative_path)?;
        let Some((entry, _)) = self.file_entry(&safe)? else {
            return Err(CoreError::not_found(relative_path));
        };
        if entry.docid.is_empty() {
            return Err(sync_error("AnyShare response omitted a valid document id"));
        }
        let content = self.download_file(&entry.docid, &entry.name, &entry.rev)?;
        if content.len() > self.max_file_bytes {
            return Err(sync_error(
                "AnyShare file exceeds the configured per-file limit",
            ));
        }
        Ok(content)
    }

    fn write_bytes(
        &mut self,
        relative_path: &str,
        data: &[u8],
        expected_sha256: Option<&str>,
    ) -> CoreResult<()> {
        let safe = crate::state::validate_relative_path(relative_path)?;
        if data.len() > self.max_file_bytes {
            return Err(sync_error("file exceeds the configured per-file limit"));
        }
        let (parent_path, name) = split_parent(&safe);
        let parent_docid = self.directory_docid(&parent_path, true)?;
        let current = self.file_entry(&safe)?.map(|(entry, _)| entry);

        if expected_sha256.is_none() {
            if current.is_some() {
                return Err(concurrent("remote file appeared before add"));
            }
            self.upload(&parent_docid, &name, data, 0)?;
            let observed = self.read_bytes(&safe)?;
            if sha256_bytes(&observed) != sha256_bytes(data) {
                return Err(concurrent("remote add read-back did not match"));
            }
            return Ok(());
        }
        let Some(current) = current else {
            return Err(concurrent("remote file disappeared before update"));
        };
        let docid = current.docid.clone();
        if docid.is_empty() {
            return Err(sync_error("AnyShare response omitted a valid document id"));
        }
        self.acquire_lock(&docid)?;
        let result: CoreResult<()> = (|| {
            let current = self
                .file_entry(&safe)?
                .map(|(entry, _)| entry)
                .filter(|entry| entry.docid == docid)
                .ok_or_else(|| concurrent("remote file identity changed under lock"))?;
            let current_bytes = self.download_file(&docid, &current.name, &current.rev)?;
            if sha256_bytes(&current_bytes) != expected_sha256.unwrap_or_default() {
                return Err(concurrent("remote file changed before update"));
            }
            self.upload(&parent_docid, &name, data, 1)?;
            let observed = self.read_bytes(&safe)?;
            if sha256_bytes(&observed) != sha256_bytes(data) {
                return Err(concurrent("remote update read-back did not match"));
            }
            Ok(())
        })();
        let unlock = self.release_lock(&docid);
        // The reference's `finally` records unlock errors but does not replace
        // an exception already propagating from the update body. Only a
        // completed update is converted into the explicit lock-release error.
        result?;
        if let Err(error) = unlock {
            let name = error.python_name().to_string();
            return Err(sync_error(format!(
                "remote update completed but lock release failed ({name})"
            )));
        }
        Ok(())
    }
}

/// Group-level listing helper used by CLI `list-libraries` and diagnostics.
pub fn owned_libraries(endpoint: &mut AnyShareEndpoint) -> CoreResult<Vec<(String, String)>> {
    endpoint.list_libraries()
}
