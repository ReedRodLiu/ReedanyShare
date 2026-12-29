use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::error::{CoreError, CoreResult};
use crate::filesystem::{file_identity, mtime_ns};
use crate::state::{
    validate_relative_path, validate_sha256, SyncState, VersionPublishIntent, VersionPublishIntents,
};

pub const VERSION_CATALOG_SCHEMA: &str = "anyshare-version-catalog-v1";
pub const MANIFEST_FILE_NAME: &str = "REEDANYSHARE-MANIFEST.json";
pub const CLIENT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const NOTICE_FILE_NAME: &str = "REEDANYSHARE-NOTICE.txt";
pub const NOTICE_FILE_CONTENT: &str = r#"[ReedAnyshare Dedicated Sync Root / ReedAnyshare 专用同步根]

本文件夹由 ReedAnyshare 自动维护，仅用于存放版本化底层数据对象（<sha256>.json / .data）及少量清单文件。
请勿：
  1. 将本文件夹加入官方 AnyShare 桌面客户端同步盘；
  2. 手动修改、重命名或删除本文件夹内的任何文件；
  3. 向本文件夹放入普通业务文件。

表层原名文件仅在 ReedAnyshare 应用内显示；在此处直接查看或改动可能破坏同步一致性。

This folder is managed exclusively by ReedAnyshare for versioned sync objects.
Do not sync it with the official AnyShare client, modify/delete files here, or add regular files.
"#;

// ---------------------------------------------------------------------------
// Dedicated sync root manifest (ADR-0012)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootManifest {
    pub schema_version: u32,
    pub root_docid: String,
    pub display_name: String,
    pub created_at: String,
    pub created_by_device: String,
    pub min_client_version: String,
    pub storage_mode: String,
    pub gc_enabled: bool,
}

impl RootManifest {
    pub fn new_manifest(
        root_docid: impl Into<String>,
        display_name: impl Into<String>,
        created_by_device: impl Into<String>,
    ) -> Self {
        Self {
            schema_version: 1,
            root_docid: root_docid.into(),
            display_name: display_name.into(),
            created_at: time::OffsetDateTime::now_utc()
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_default(),
            created_by_device: created_by_device.into(),
            min_client_version: CLIENT_VERSION.to_string(),
            storage_mode: "plaintext-versioned-v1".to_string(),
            gc_enabled: false,
        }
    }

    pub fn parse_and_validate_manifest<R: RootDocIdInput>(
        bytes: &[u8],
        expected_root_docid: R,
        current_client_version: &str,
    ) -> CoreResult<Self> {
        parse_and_validate_manifest(bytes, expected_root_docid, current_client_version)
    }
}

pub trait RootDocIdInput {
    fn into_option(self) -> Option<String>;
}

impl RootDocIdInput for Option<String> {
    fn into_option(self) -> Option<String> {
        self
    }
}
impl RootDocIdInput for Option<&str> {
    fn into_option(self) -> Option<String> {
        self.map(str::to_string)
    }
}
impl RootDocIdInput for Option<&String> {
    fn into_option(self) -> Option<String> {
        self.cloned()
    }
}
impl RootDocIdInput for String {
    fn into_option(self) -> Option<String> {
        if self.is_empty() {
            None
        } else {
            Some(self)
        }
    }
}
impl RootDocIdInput for &str {
    fn into_option(self) -> Option<String> {
        if self.is_empty() {
            None
        } else {
            Some(self.to_string())
        }
    }
}
impl RootDocIdInput for &String {
    fn into_option(self) -> Option<String> {
        if self.is_empty() {
            None
        } else {
            Some(self.clone())
        }
    }
}

pub fn new_manifest(
    root_docid: impl Into<String>,
    display_name: impl Into<String>,
    created_by_device: impl Into<String>,
) -> RootManifest {
    RootManifest::new_manifest(root_docid, display_name, created_by_device)
}

pub fn parse_and_validate_manifest<R: RootDocIdInput>(
    bytes: &[u8],
    expected_root_docid: R,
    current_client_version: &str,
) -> CoreResult<RootManifest> {
    let manifest: RootManifest = serde_json::from_slice(bytes).map_err(|error| {
        version_layout_error(&format!("invalid REEDANYSHARE-MANIFEST.json: {}", error))
    })?;
    if manifest.schema_version != 1 {
        return Err(version_layout_error(&format!(
            "unsupported manifest schema_version: {}",
            manifest.schema_version
        )));
    }
    if !manifest.root_docid.trim().is_empty() {
        // non-empty root_docid always required? schema says root_docid string. Keep.
    }
    let expected = expected_root_docid.into_option();
    if let Some(expected) = expected {
        if !manifest.root_docid.is_empty() && manifest.root_docid != expected {
            return Err(version_layout_error(&format!(
                "manifest root_docid {} does not match expected {}",
                manifest.root_docid, expected
            )));
        }
        // If expected provided and manifest root_docid empty -> mismatch? Treat empty as invalid too.
        if manifest.root_docid.is_empty() {
            return Err(version_layout_error(
                "manifest root_docid must not be empty",
            ));
        }
    }
    if manifest.root_docid.is_empty() {
        return Err(version_layout_error(
            "manifest root_docid must not be empty",
        ));
    }
    if version_is_newer(&manifest.min_client_version, current_client_version) {
        return Err(CoreError::named(
            "ClientVersionIncompatibleError",
            format!(
                "manifest requires client version {} but current is {}",
                manifest.min_client_version, current_client_version
            ),
        ));
    }
    Ok(manifest)
}

fn version_is_newer(candidate: &str, current: &str) -> bool {
    let parse = |value: &str| -> Vec<u64> {
        value
            .trim()
            .split('.')
            .map(|part| part.parse::<u64>().unwrap_or(0))
            .collect()
    };
    let left = parse(candidate);
    let right = parse(current);
    let len = left.len().max(right.len());
    for index in 0..len {
        let l = left.get(index).copied().unwrap_or(0);
        let r = right.get(index).copied().unwrap_or(0);
        if l != r {
            return l > r;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Dedicated sync root browse/probe/bind helpers (ADR-0012 T3)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FolderEntry {
    pub docid: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncRootProbe {
    Missing {
        suggested_name: String,
    },
    EmptyOrWhitelisted {
        docid: String,
        name: String,
        has_notice: bool,
        has_manifest: bool,
    },
    ExistingCache {
        docid: String,
        name: String,
        record_count: usize,
        manifest: Option<RootManifest>,
        has_notice: bool,
        suggested_alternate_name: String,
    },
    InvalidNonEmpty {
        docid: String,
        name: String,
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncRootBinding {
    pub docid: String,
    pub name: String,
    pub manifest: Option<RootManifest>,
}

// ---------------------------------------------------------------------------
// Endpoint abstraction
// ---------------------------------------------------------------------------

pub trait SyncEndpoint {
    fn identity(&self) -> &str;

    fn root(&self) -> Option<&Path> {
        None
    }

    fn root_docid(&self) -> Option<&str> {
        None
    }

    fn list_files(&self) -> CoreResult<Vec<String>>;

    fn read_bytes(&self, relative_path: &str) -> CoreResult<Vec<u8>>;

    fn write_bytes(
        &mut self,
        relative_path: &str,
        data: &[u8],
        expected_sha256: Option<&str>,
    ) -> CoreResult<()>;
}

pub fn sha256_bytes(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex_lower(&hasher.finalize())
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

// Python's str.casefold() differs from lowercasing for a small set of
// characters. Cover the common full-fold expansions so path collision checks
// match the reference implementation for realistic names.
pub fn fold_path(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            'ß' | 'ẞ' => out.push_str("ss"),
            'ς' => out.push('σ'),
            'ſ' => out.push('s'),
            'ﬀ' => out.push_str("ff"),
            'ﬁ' => out.push_str("fi"),
            'ﬂ' => out.push_str("fl"),
            'ﬃ' => out.push_str("ffi"),
            'ﬄ' => out.push_str("ffl"),
            'ﬅ' | 'ﬆ' => out.push_str("st"),
            _ => out.extend(ch.to_lowercase()),
        }
    }
    out
}

pub fn is_conflict_path(relative_path: &str) -> CoreResult<bool> {
    let safe = validate_relative_path(relative_path)?;
    let first = safe.split('/').next().unwrap_or("");
    Ok(fold_path(first) == fold_path(".anyshare-sync-conflicts"))
}

pub fn validate_logical_path(relative_path: &str) -> CoreResult<String> {
    let path = validate_relative_path(relative_path)?;
    if is_conflict_path(&path)? {
        return Err(CoreError::named(
            "UnsafePathError",
            "versioned sync refuses the reserved conflict namespace",
        ));
    }
    Ok(path)
}

// ---------------------------------------------------------------------------
// VersionRecord
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionRecord {
    pub record_id: String,
    pub relative_path: String,
    pub parent_record_id: Option<String>,
    pub sha256: String,
    pub size: i64,
}

impl VersionRecord {
    pub fn record_name(&self) -> String {
        format!("{}.json", self.record_id)
    }

    pub fn content_name(&self) -> String {
        format!("{}.data", self.record_id)
    }
}

#[derive(Serialize)]
struct WireRecord<'a> {
    parent: Option<&'a str>,
    path: &'a str,
    sha256: &'a str,
    size: i64,
}

// ---------------------------------------------------------------------------
// Error helpers
// ---------------------------------------------------------------------------

fn version_layout_error(message: &str) -> CoreError {
    CoreError::named("VersionLayoutError", message)
}

fn endpoint_verification_error(message: &str) -> CoreError {
    CoreError::named("EndpointVerificationError", message)
}

fn sync_error(message: impl Into<String>) -> CoreError {
    CoreError::named("SyncError", message)
}

fn is_layout_error(error: &CoreError) -> bool {
    error.python_name() == "VersionLayoutError"
}

fn is_recoverable_error(error: &CoreError) -> bool {
    matches!(
        error.python_name(),
        "OSError"
            | "FileNotFoundError"
            | "FileExistsError"
            | "PermissionError"
            | "IsADirectoryError"
            | "NotADirectoryError"
            | "TimeoutError"
            | "ConnectionError"
            | "ConnectionAbortedError"
            | "ConnectionRefusedError"
            | "ConnectionResetError"
            | "EndpointVerificationError"
            | "SyncError"
            | "UnsafePathError"
            | "ConcurrentModificationError"
            | "VersionLayoutError"
    )
}

// ---------------------------------------------------------------------------
// Protocol name helpers
// ---------------------------------------------------------------------------

fn version_file_name_match(name: &str) -> Option<(String, String)> {
    if name.len() != 69 {
        return None;
    }
    let bytes = name.as_bytes();
    if !bytes[..64]
        .iter()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return None;
    }
    if bytes[64] != b'.' {
        return None;
    }
    let kind = &name[65..];
    if kind != "json" && kind != "data" {
        return None;
    }
    Some((name[..64].to_string(), kind.to_string()))
}

pub fn is_temp_name(name: &str) -> bool {
    const PREFIX: &str = ".anyshare-sync-";
    const SUFFIX: &str = ".tmp";
    match name
        .strip_prefix(PREFIX)
        .and_then(|rest| rest.strip_suffix(SUFFIX))
    {
        Some(middle) => {
            middle.len() == 32
                && middle
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }
        None => false,
    }
}

// ---------------------------------------------------------------------------
// VersionStore
// ---------------------------------------------------------------------------

pub struct VersionStore<E> {
    pub endpoint: E,
}

impl<E: SyncEndpoint> VersionStore<E> {
    pub fn new(endpoint: E) -> Self {
        Self { endpoint }
    }

    pub fn read_optional(&self, relative_path: &str) -> CoreResult<Option<Vec<u8>>> {
        match self.endpoint.read_bytes(relative_path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if error.python_name() == "FileNotFoundError" => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub fn record_for(
        relative_path: &str,
        parent_record_id: Option<&str>,
        data: &[u8],
    ) -> VersionRecord {
        record_for(relative_path, parent_record_id, data)
    }

    pub fn encode_record(record: &VersionRecord) -> Vec<u8> {
        encode_record(record)
    }

    pub fn publish(
        &mut self,
        relative_path: &str,
        data: &[u8],
        parent_record_id: Option<&str>,
        intents: Option<&VersionPublishIntents>,
    ) -> CoreResult<VersionRecord> {
        let path = validate_logical_path(relative_path)?;
        let parent = validate_sha256(parent_record_id)?;
        let record = record_for(&path, parent.as_deref(), data);

        if let Some(intents) = intents {
            intents.begin(
                &record.relative_path,
                &record.record_id,
                record.parent_record_id.as_deref(),
                &record.sha256,
                record.size,
            )?;
        }

        let mut existing_content = self.read_optional(&record.content_name())?;
        if existing_content.is_none() {
            self.endpoint
                .write_bytes(&record.content_name(), data, None)?;
            existing_content = Some(self.endpoint.read_bytes(&record.content_name())?);
        }
        let existing_content = existing_content.expect("content is present after write");
        if existing_content.len() as i64 != record.size
            || sha256_bytes(&existing_content) != record.sha256
        {
            return Err(endpoint_verification_error(
                "existing version content does not match its record",
            ));
        }
        if let Some(intents) = intents {
            intents.mark_phase(&record.relative_path, &record.record_id, "content_uploaded")?;
        }

        let encoded = encode_record(&record);
        let mut existing_record = self.read_optional(&record.record_name())?;
        if existing_record.is_none() {
            self.endpoint
                .write_bytes(&record.record_name(), &encoded, None)?;
            existing_record = Some(self.endpoint.read_bytes(&record.record_name())?);
        }
        let existing_record = existing_record.expect("record is present after write");
        if existing_record != encoded {
            return Err(endpoint_verification_error(
                "existing version record does not match its identity",
            ));
        }
        if let Some(intents) = intents {
            intents.mark_phase(&record.relative_path, &record.record_id, "record_published")?;
            intents.clear(&record.relative_path, &record.record_id)?;
        }
        Ok(record)
    }

    pub fn publish_record_only(&mut self, record: &VersionRecord) -> CoreResult<VersionRecord> {
        let existing_content = self.read_optional(&record.content_name())?;
        let existing_content =
            existing_content.ok_or_else(|| CoreError::not_found(record.content_name()))?;
        if existing_content.len() as i64 != record.size
            || sha256_bytes(&existing_content) != record.sha256
        {
            return Err(endpoint_verification_error(
                "existing version content does not match its record",
            ));
        }
        let encoded = encode_record(record);
        let mut existing_record = self.read_optional(&record.record_name())?;
        if existing_record.is_none() {
            self.endpoint
                .write_bytes(&record.record_name(), &encoded, None)?;
            existing_record = Some(self.endpoint.read_bytes(&record.record_name())?);
        }
        let existing_record = existing_record.expect("record is present after write");
        if existing_record != encoded {
            return Err(endpoint_verification_error(
                "existing version record does not match its identity",
            ));
        }
        Ok(record.clone())
    }

    pub fn prepare(&self) -> CoreResult<Vec<VersionRecord>> {
        let names = self.endpoint.list_files()?;
        if names.is_empty() {
            return Ok(Vec::new());
        }
        let mut seen: HashSet<&str> = HashSet::new();
        for name in &names {
            if !seen.insert(name.as_str()) {
                return Err(version_layout_error(
                    "versioned remote directory contains duplicate entries",
                ));
            }
        }

        let mut record_ids: HashSet<String> = HashSet::new();
        let mut content_ids: HashSet<String> = HashSet::new();
        let mut record_names: Vec<String> = Vec::new();
        for name in &names {
            if name == NOTICE_FILE_NAME {
                continue;
            }
            if name == MANIFEST_FILE_NAME {
                let bytes = self.endpoint.read_bytes(MANIFEST_FILE_NAME)?;
                let _manifest = parse_and_validate_manifest(
                    &bytes,
                    self.endpoint.root_docid(),
                    CLIENT_VERSION,
                )?;
                continue;
            }
            let (record_id, kind) = match version_file_name_match(name) {
                Some(value) => value,
                None => {
                    return Err(version_layout_error(
                        "versioned remote directory contains a non-protocol entry",
                    ))
                }
            };
            if kind == "json" {
                record_ids.insert(record_id);
                record_names.push(name.clone());
            } else {
                content_ids.insert(record_id);
            }
        }
        if record_ids
            .iter()
            .any(|record_id| !content_ids.contains(record_id))
        {
            return Err(version_layout_error(
                "versioned remote directory contains a record without content",
            ));
        }
        let mut records = Vec::with_capacity(record_names.len());
        for name in &record_names {
            records.push(self.read_record(name)?);
        }
        records.sort_by(|left, right| left.record_id.cmp(&right.record_id));
        Ok(records)
    }

    pub fn list_records(&self) -> CoreResult<Vec<VersionRecord>> {
        self.prepare()
    }

    pub fn assert_direct_mode_compatible(&self) -> CoreResult<()> {
        for name in self.endpoint.list_files()? {
            if name == NOTICE_FILE_NAME || name == MANIFEST_FILE_NAME {
                continue;
            }
            if version_file_name_match(&name).is_some() {
                return Err(version_layout_error(
                    "direct sync refused a versioned protocol directory",
                ));
            }
        }
        Ok(())
    }

    pub fn read_version(&self, record_id: &str) -> CoreResult<(VersionRecord, Vec<u8>)> {
        let digest = validate_sha256(Some(record_id))?.ok_or_else(|| {
            CoreError::value("SHA-256 must be 64 lowercase hexadecimal characters")
        })?;
        let record = self.read_record(&format!("{}.json", digest))?;
        let content = self.endpoint.read_bytes(&record.content_name())?;
        if content.len() as i64 != record.size || sha256_bytes(&content) != record.sha256 {
            return Err(endpoint_verification_error(
                "version content does not match its published record",
            ));
        }
        Ok((record, content))
    }

    fn read_record(&self, record_name: &str) -> CoreResult<VersionRecord> {
        let record_id = record_name.strip_suffix(".json").unwrap_or(record_name);
        validate_sha256(Some(record_id))?;
        let encoded = self.endpoint.read_bytes(record_name)?;
        if sha256_bytes(&encoded) != record_id {
            return Err(endpoint_verification_error(
                "version record identity does not match its bytes",
            ));
        }
        let payload: Value = serde_json::from_slice(&encoded)
            .map_err(|_| endpoint_verification_error("version record is not valid UTF-8 JSON"))?;
        let obj = payload
            .as_object()
            .ok_or_else(|| endpoint_verification_error("version record fields are invalid"))?;
        let expected_fields: HashSet<&str> =
            ["path", "parent", "sha256", "size"].into_iter().collect();
        let actual: HashSet<&str> = obj.keys().map(String::as_str).collect();
        if actual != expected_fields {
            return Err(endpoint_verification_error(
                "version record fields are invalid",
            ));
        }
        let path = match obj.get("path") {
            Some(Value::String(value)) => validate_logical_path(value)?,
            _ => {
                return Err(CoreError::named(
                    "UnsafePathError",
                    "relative path must be a non-empty string",
                ))
            }
        };
        let parent = match obj.get("parent") {
            Some(Value::Null) => None,
            Some(Value::String(value)) => validate_sha256(Some(value))?,
            _ => {
                return Err(CoreError::value(
                    "SHA-256 must be 64 lowercase hexadecimal characters",
                ))
            }
        };
        let content_hash = match obj.get("sha256") {
            Some(Value::Null) => {
                return Err(endpoint_verification_error(
                    "version record content hash is missing",
                ))
            }
            Some(Value::String(value)) => validate_sha256(Some(value))?.ok_or_else(|| {
                endpoint_verification_error("version record content hash is missing")
            })?,
            _ => {
                return Err(CoreError::value(
                    "SHA-256 must be 64 lowercase hexadecimal characters",
                ))
            }
        };
        let size = match obj.get("size") {
            Some(Value::Number(number)) => match number.as_i64() {
                Some(value) if value >= 0 => value,
                _ => {
                    return Err(endpoint_verification_error(
                        "version record size is invalid",
                    ))
                }
            },
            _ => {
                return Err(endpoint_verification_error(
                    "version record size is invalid",
                ))
            }
        };
        Ok(VersionRecord {
            record_id: record_id.to_string(),
            relative_path: path,
            parent_record_id: parent,
            sha256: content_hash,
            size,
        })
    }
}

pub fn record_for(
    relative_path: &str,
    parent_record_id: Option<&str>,
    data: &[u8],
) -> VersionRecord {
    let sha256 = sha256_bytes(data);
    let size = data.len() as i64;
    let wire = WireRecord {
        parent: parent_record_id,
        path: relative_path,
        sha256: &sha256,
        size,
    };
    let encoded = serde_json::to_string(&wire).expect("version record payload is serializable");
    let record_id = sha256_bytes(encoded.as_bytes());
    VersionRecord {
        record_id,
        relative_path: relative_path.to_string(),
        parent_record_id: parent_record_id.map(str::to_string),
        sha256,
        size,
    }
}

pub fn encode_record(record: &VersionRecord) -> Vec<u8> {
    let wire = WireRecord {
        parent: record.parent_record_id.as_deref(),
        path: &record.relative_path,
        sha256: &record.sha256,
        size: record.size,
    };
    serde_json::to_string(&wire)
        .expect("version record payload is serializable")
        .into_bytes()
}

pub fn heads(records: &[VersionRecord]) -> CoreResult<Vec<VersionRecord>> {
    let parents: HashSet<&str> = records
        .iter()
        .filter_map(|record| record.parent_record_id.as_deref())
        .collect();
    let ids: HashSet<&str> = records
        .iter()
        .map(|record| record.record_id.as_str())
        .collect();
    for record in records {
        if let Some(parent) = record.parent_record_id.as_deref() {
            if !ids.contains(parent) {
                return Err(endpoint_verification_error(&format!(
                    "version parent record is missing for {}",
                    record.relative_path
                )));
            }
        }
    }
    Ok(records
        .iter()
        .filter(|record| !parents.contains(record.record_id.as_str()))
        .cloned()
        .collect())
}

pub fn conflict_copy_path(relative_path: &str, record_id: &str) -> CoreResult<String> {
    let safe = validate_logical_path(relative_path)?;
    let digest = validate_sha256(Some(record_id))?
        .ok_or_else(|| CoreError::value("SHA-256 must be 64 lowercase hexadecimal characters"))?;
    Ok(format!(
        ".anyshare-sync-conflicts/{}/{}",
        &digest[..12],
        safe
    ))
}

const TEMP_SEGMENT_NAMES: [&str; 6] = [
    ".DS_Store",
    ".Spotlight-V100",
    ".fseventsd",
    ".Trashes",
    "Thumbs.db",
    "desktop.ini",
];
const TEMP_SUFFIXES: [&str; 9] = [
    ".tmp",
    ".temp",
    ".part",
    ".partial",
    ".swp",
    ".swx",
    ".swpx",
    ".bak",
    ".crdownload",
];

pub fn is_temp_save_path(relative_path: &str) -> bool {
    let normalized = relative_path.replace('\\', "/");
    let parts: Vec<&str> = normalized
        .split('/')
        .filter(|part| !part.is_empty())
        .collect();
    if parts.is_empty() {
        return true;
    }
    for part in &parts {
        if TEMP_SEGMENT_NAMES.contains(part) {
            return true;
        }
        if part.starts_with("._") || part.starts_with("~$") || part.starts_with(".as-") {
            return true;
        }
        if part.contains(".sb-") {
            return true;
        }
    }
    let name = parts[parts.len() - 1];
    if name.ends_with('~') {
        return true;
    }
    let lowered = fold_path(name);
    if TEMP_SUFFIXES.iter().any(|suffix| lowered.ends_with(suffix)) {
        return true;
    }
    lowered.starts_with("~wrl") && lowered.ends_with(".tmp")
}

pub fn fetch_verified_version<E: SyncEndpoint>(
    versions: &VersionStore<E>,
    record_id: &str,
    output_path: &Path,
) -> CoreResult<VersionRecord> {
    let (record, content) = versions.read_version(record_id)?;
    let destination = output_path;
    let parent = match destination.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent).map_err(CoreError::from)?;
    let tmp_path = parent.join(format!(".as-fetch-{}.tmp", uuid::Uuid::new_v4().simple()));
    let result: CoreResult<()> = (|| {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut handle = options.open(&tmp_path).map_err(CoreError::from)?;
        handle.write_all(&content).map_err(CoreError::from)?;
        handle.flush().map_err(CoreError::from)?;
        Ok(())
    })();
    if let Err(error) = result {
        let _ = fs::remove_file(&tmp_path);
        return Err(error);
    }
    if let Err(error) = fs::rename(&tmp_path, destination) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CoreError::from(error));
    }
    Ok(record)
}

pub fn build_version_catalog<E: SyncEndpoint>(versions: &VersionStore<E>) -> CoreResult<Value> {
    let records = versions.list_records()?;
    let mut folded_paths: HashMap<String, String> = HashMap::new();
    let mut by_path: BTreeMap<String, Vec<VersionRecord>> = BTreeMap::new();
    for record in records {
        let safe = validate_logical_path(&record.relative_path)?;
        let key = fold_path(&safe);
        if let Some(prior) = folded_paths.get(&key) {
            if prior != &safe {
                return Err(sync_error(
                    "versioned paths collide case-insensitively across roots",
                ));
            }
        }
        folded_paths.insert(key, safe.clone());
        by_path.entry(safe).or_default().push(record);
    }
    let mut entries = Vec::new();
    let mut conflicts = Vec::new();
    for (path, candidates) in &by_path {
        let list = heads(candidates)?;
        if list.len() == 1 {
            let head = &list[0];
            let mut entry = serde_json::Map::new();
            entry.insert("record_id".into(), Value::String(head.record_id.clone()));
            entry.insert(
                "relative_path".into(),
                Value::String(head.relative_path.clone()),
            );
            entry.insert(
                "parent_record_id".into(),
                match &head.parent_record_id {
                    Some(parent) => Value::String(parent.clone()),
                    None => Value::Null,
                },
            );
            entry.insert("sha256".into(), Value::String(head.sha256.clone()));
            entry.insert("size".into(), Value::Number(head.size.into()));
            entry.insert("record_name".into(), Value::String(head.record_name()));
            entry.insert("content_name".into(), Value::String(head.content_name()));
            entries.push(Value::Object(entry));
        } else if list.len() > 1 {
            let mut ids: Vec<String> = list.iter().map(|record| record.record_id.clone()).collect();
            ids.sort();
            let mut conflict = serde_json::Map::new();
            conflict.insert("relative_path".into(), Value::String(path.clone()));
            conflict.insert(
                "head_record_ids".into(),
                Value::Array(ids.into_iter().map(Value::String).collect()),
            );
            conflicts.push(Value::Object(conflict));
        }
    }
    let mut out = serde_json::Map::new();
    out.insert(
        "schema".into(),
        Value::String(VERSION_CATALOG_SCHEMA.to_string()),
    );
    out.insert("entries".into(), Value::Array(entries));
    out.insert("conflicts".into(), Value::Array(conflicts));
    Ok(Value::Object(out))
}

pub fn publish_version_file<E: SyncEndpoint>(
    versions: &mut VersionStore<E>,
    relative_path: &str,
    data: &[u8],
    parent_record_id: Option<&str>,
) -> CoreResult<VersionRecord> {
    let safe_path = validate_logical_path(relative_path)?;
    if is_temp_save_path(&safe_path) {
        return Err(CoreError::named(
            "UnsafePathError",
            format!("refusing to publish temporary save file: {}", safe_path),
        ));
    }
    let expected_parent = validate_sha256(parent_record_id)?;

    let records = versions.list_records()?;
    let folded_target = fold_path(&safe_path);
    let mut matching = Vec::new();
    for existing in &records {
        if fold_path(&existing.relative_path) == folded_target {
            if existing.relative_path != safe_path {
                return Err(sync_error(
                    "versioned paths collide case-insensitively across roots",
                ));
            }
            matching.push(existing.clone());
        }
    }

    if !matching.is_empty() {
        let list = heads(&matching)?;
        if list.len() > 1 {
            return Err(sync_error(
                "concurrent versions for one path require version selection",
            ));
        }
        let head = &list[0];
        if expected_parent.as_deref() != Some(head.record_id.as_str()) {
            if expected_parent.is_none()
                && sha256_bytes(data) == head.sha256
                && data.len() as i64 == head.size
            {
                return Ok(head.clone());
            }
            return Err(sync_error(format!(
                "parent_record_id does not match current head for {}",
                safe_path
            )));
        }
        if sha256_bytes(data) == head.sha256 && data.len() as i64 == head.size {
            return Ok(head.clone());
        }
        return versions.publish(&safe_path, data, Some(&head.record_id), None);
    }

    if expected_parent.is_some() {
        return Err(sync_error(format!(
            "parent_record_id specified for new logical path {}",
            safe_path
        )));
    }
    versions.publish(&safe_path, data, None, None)
}

// ---------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VersionSyncCycleResult {
    pub published: Vec<String>,
    pub downloaded: Vec<String>,
    pub unchanged: Vec<String>,
    pub conflicts: Vec<String>,
    pub conflict_copies: Vec<String>,
    pub failed: Vec<(String, String)>,
    pub reconciled: Vec<String>,
    pub pending: Vec<String>,
}

pub type StabilityCheck<'a> =
    &'a dyn Fn(&str, &[u8], Option<&fs::Metadata>, Option<&fs::Metadata>) -> bool;

struct ReconcileOutcome {
    reconciled: Vec<String>,
    failed: Vec<(String, String)>,
    pending: Vec<String>,
}

#[derive(Clone, Copy, Default)]
pub struct SyncOptions<'a> {
    pub stability_delay: Option<Duration>,
    pub stability_check: Option<StabilityCheck<'a>>,
    pub preserve_conflicts: bool,
    pub isolate_failures: bool,
    pub intents: Option<&'a VersionPublishIntents>,
}

pub struct VersionSyncEngine<L: SyncEndpoint, R: SyncEndpoint> {
    pub local: L,
    pub versions: VersionStore<R>,
    pub state: Option<SyncState>,
    bases: HashMap<String, String>,
}

enum LocalKind {
    Skipped,
    Published,
    Downloaded,
    Unchanged,
}

struct LocalOutcome {
    kind: LocalKind,
    conflicts: Vec<String>,
    conflict_copies: Vec<String>,
}

impl LocalOutcome {
    fn skipped() -> Self {
        Self {
            kind: LocalKind::Skipped,
            conflicts: Vec::new(),
            conflict_copies: Vec::new(),
        }
    }

    fn with_kind(kind: LocalKind) -> Self {
        Self {
            kind,
            conflicts: Vec::new(),
            conflict_copies: Vec::new(),
        }
    }
}

#[derive(Default)]
struct RemoteOutcome {
    downloaded: bool,
    conflicts: Vec<String>,
    conflict_copies: Vec<String>,
}

enum ReconcileStep {
    Reconciled,
    Pending,
}

impl<L: SyncEndpoint, R: SyncEndpoint> VersionSyncEngine<L, R> {
    pub fn new(local: L, versions: VersionStore<R>, state: Option<SyncState>) -> Self {
        Self {
            local,
            versions,
            state,
            bases: HashMap::new(),
        }
    }

    fn base_for(&self, path: &str) -> CoreResult<Option<String>> {
        if let Some(state) = &self.state {
            state.version_base_for(path)
        } else {
            Ok(self.bases.get(path).cloned())
        }
    }

    fn set_base(&mut self, path: &str, record_id: &str) -> CoreResult<()> {
        if let Some(state) = &self.state {
            state.set_version_base(path, record_id)
        } else {
            self.bases.insert(path.to_string(), record_id.to_string());
            Ok(())
        }
    }

    fn ancestors(record: &VersionRecord, records: &[VersionRecord]) -> HashSet<String> {
        let by_id: HashMap<&str, &VersionRecord> = records
            .iter()
            .map(|item| (item.record_id.as_str(), item))
            .collect();
        let mut result = HashSet::new();
        let mut current = record.parent_record_id.clone();
        while let Some(record_id) = current {
            if !result.insert(record_id.clone()) {
                break;
            }
            match by_id.get(record_id.as_str()) {
                Some(parent) => current = parent.parent_record_id.clone(),
                None => break,
            }
        }
        result
    }

    fn is_stable_local(
        &self,
        path: &str,
        content: &[u8],
        stability_delay: Option<Duration>,
        stability_check: Option<StabilityCheck<'_>>,
    ) -> CoreResult<bool> {
        let Some(root) = self.local.root() else {
            if let Some(check) = stability_check {
                return Ok(check(path, content, None, None));
            }
            return Ok(true);
        };
        let mut target = root.to_path_buf();
        for part in path.split('/') {
            target.push(part);
        }
        let before = match fs::metadata(&target) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(CoreError::from(error)),
        };
        let before_identity = match file_identity(&target) {
            Ok(identity) => identity,
            Err(error) if error.python_name() == "FileNotFoundError" => return Ok(false),
            Err(error) => return Err(error),
        };
        let observed = match self.local.read_bytes(path) {
            Ok(bytes) => bytes,
            Err(error) if error.python_name() == "FileNotFoundError" => return Ok(false),
            Err(error) => return Err(error),
        };
        let after = match fs::metadata(&target) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(CoreError::from(error)),
        };
        let after_identity = match file_identity(&target) {
            Ok(identity) => identity,
            Err(error) if error.python_name() == "FileNotFoundError" => return Ok(false),
            Err(error) => return Err(error),
        };
        let stable = before.len() == after.len()
            && after.len() == observed.len() as u64
            && observed.len() == content.len()
            && mtime_ns(&before) == mtime_ns(&after)
            && before_identity == after_identity
            && observed == content;
        if !stable {
            return Ok(false);
        }
        if let Some(check) = stability_check {
            if !check(path, &observed, Some(&before), Some(&after)) {
                return Ok(false);
            }
        }
        if let Some(delay) = stability_delay {
            std::thread::sleep(delay);
            let second = match fs::metadata(&target) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
                Err(error) => return Err(CoreError::from(error)),
            };
            let second_identity = match file_identity(&target) {
                Ok(identity) => identity,
                Err(error) if error.python_name() == "FileNotFoundError" => return Ok(false),
                Err(error) => return Err(error),
            };
            if second.len() != after.len()
                || mtime_ns(&second) != mtime_ns(&after)
                || second_identity != after_identity
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn reconcile_one(
        &mut self,
        path: &str,
        intent: &VersionPublishIntent,
        intents: &VersionPublishIntents,
    ) -> CoreResult<ReconcileStep> {
        let record = VersionRecord {
            record_id: intent.record_id.clone(),
            relative_path: intent.relative_path.clone(),
            parent_record_id: intent.parent_record_id.clone(),
            sha256: intent.sha256.clone(),
            size: intent.size,
        };
        let encoded = encode_record(&record);
        if let Some(existing_record) = self.versions.read_optional(&record.record_name())? {
            if existing_record != encoded {
                return Err(endpoint_verification_error(
                    "existing version record does not match pending intent",
                ));
            }
            self.versions.publish_record_only(&record)?;
            self.set_base(path, &record.record_id)?;
            intents.mark_phase(path, &record.record_id, "record_published")?;
            intents.clear(path, &record.record_id)?;
            return Ok(ReconcileStep::Reconciled);
        }

        if let Some(existing_content) = self.versions.read_optional(&record.content_name())? {
            if existing_content.len() as i64 != record.size
                || sha256_bytes(&existing_content) != record.sha256
            {
                return Err(endpoint_verification_error(
                    "existing content does not match pending intent",
                ));
            }
            intents.mark_phase(path, &record.record_id, "content_uploaded")?;
            self.versions.publish_record_only(&record)?;
            self.set_base(path, &record.record_id)?;
            intents.mark_phase(path, &record.record_id, "record_published")?;
            intents.clear(path, &record.record_id)?;
            return Ok(ReconcileStep::Reconciled);
        }

        let local_bytes = self.local.read_bytes(path)?;
        if local_bytes.len() as i64 != record.size || sha256_bytes(&local_bytes) != record.sha256 {
            return Ok(ReconcileStep::Pending);
        }
        self.versions.publish(
            path,
            &local_bytes,
            record.parent_record_id.as_deref(),
            Some(intents),
        )?;
        self.set_base(path, &record.record_id)?;
        Ok(ReconcileStep::Reconciled)
    }

    fn reconcile_pending_intents(
        &mut self,
        intents: &VersionPublishIntents,
    ) -> CoreResult<ReconcileOutcome> {
        let mut reconciled = Vec::new();
        let mut failed = Vec::new();
        let mut pending_paths = Vec::new();
        let pending = intents.pending()?;
        for (path, intent) in pending {
            match self.reconcile_one(&path, &intent, intents) {
                Ok(ReconcileStep::Reconciled) => reconciled.push(path),
                Ok(ReconcileStep::Pending) => pending_paths.push(path),
                Err(error) if is_layout_error(&error) => return Err(error),
                Err(error) if is_recoverable_error(&error) => {
                    failed.push((path.clone(), error.python_name().to_string()));
                    pending_paths.push(path);
                }
                Err(error) => return Err(error),
            }
        }
        Ok(ReconcileOutcome {
            reconciled,
            failed,
            pending: pending_paths,
        })
    }

    fn publish_item(
        &mut self,
        path: &str,
        content: &[u8],
        parent_record_id: Option<&str>,
        intents: Option<&VersionPublishIntents>,
    ) -> CoreResult<VersionRecord> {
        self.versions
            .publish(path, content, parent_record_id, intents)
    }

    fn preserve_conflict_copy(&mut self, record: &VersionRecord) -> CoreResult<String> {
        let copy_path = conflict_copy_path(&record.relative_path, &record.record_id)?;
        match self.local.read_bytes(&copy_path) {
            Ok(existing) => {
                if existing.len() as i64 == record.size && sha256_bytes(&existing) == record.sha256
                {
                    return Ok(copy_path);
                }
            }
            Err(error) if error.python_name() == "FileNotFoundError" => {}
            Err(error) => return Err(error),
        }
        let (_, content) = self.versions.read_version(&record.record_id)?;
        match self.local.write_bytes(&copy_path, &content, None) {
            Ok(()) => Ok(copy_path),
            Err(error) if error.python_name() == "ConcurrentModificationError" => Ok(copy_path),
            Err(error) => Err(error),
        }
    }

    fn process_local(
        &mut self,
        path: &str,
        by_path: &mut BTreeMap<String, Vec<VersionRecord>>,
        heads_by_path: &mut BTreeMap<String, Vec<VersionRecord>>,
        options: SyncOptions<'_>,
    ) -> CoreResult<LocalOutcome> {
        let content = self.local.read_bytes(path)?;
        let local_hash = sha256_bytes(&content);
        let candidates = by_path.get(path).cloned().unwrap_or_default();

        if candidates.is_empty() {
            if !self.is_stable_local(
                path,
                &content,
                options.stability_delay,
                options.stability_check,
            )? {
                return Ok(LocalOutcome::skipped());
            }
            let record = self.publish_item(path, &content, None, options.intents)?;
            by_path
                .entry(path.to_string())
                .or_default()
                .push(record.clone());
            heads_by_path.insert(path.to_string(), vec![record.clone()]);
            self.set_base(path, &record.record_id)?;
            return Ok(LocalOutcome::with_kind(LocalKind::Published));
        }

        let heads_list = match heads_by_path.get(path) {
            Some(existing) => existing.clone(),
            None => {
                let computed = heads(&candidates)?;
                heads_by_path.insert(path.to_string(), computed.clone());
                computed
            }
        };

        if heads_list.len() > 1 {
            if candidates
                .iter()
                .any(|item| item.sha256 == local_hash && item.size == content.len() as i64)
            {
                return Ok(LocalOutcome::skipped());
            }
            if !self.is_stable_local(
                path,
                &content,
                options.stability_delay,
                options.stability_check,
            )? {
                return Ok(LocalOutcome::skipped());
            }
            let base = self.base_for(path)?;
            let parent_id = match base {
                Some(value) if candidates.iter().any(|item| item.record_id == value) => Some(value),
                _ => None,
            };
            let record =
                self.publish_item(path, &content, parent_id.as_deref(), options.intents)?;
            by_path
                .entry(path.to_string())
                .or_default()
                .push(record.clone());
            let new_heads = heads(by_path.get(path).map(Vec::as_slice).unwrap_or(&[]))?;
            heads_by_path.insert(path.to_string(), new_heads);
            let saved = self.preserve_conflict_copy(&record)?;
            let mut outcome = LocalOutcome::with_kind(LocalKind::Published);
            outcome.conflict_copies.push(saved);
            outcome.conflicts.push(path.to_string());
            return Ok(outcome);
        }

        let head = heads_list
            .first()
            .cloned()
            .or_else(|| candidates.last().cloned())
            .expect("candidates are not empty");
        let base = self.base_for(path)?;
        if local_hash == head.sha256 {
            self.set_base(path, &head.record_id)?;
            return Ok(LocalOutcome::with_kind(LocalKind::Unchanged));
        }
        if base.as_deref() == Some(head.record_id.as_str()) {
            if !self.is_stable_local(
                path,
                &content,
                options.stability_delay,
                options.stability_check,
            )? {
                return Ok(LocalOutcome::skipped());
            }
            let record =
                self.publish_item(path, &content, Some(&head.record_id), options.intents)?;
            by_path
                .entry(path.to_string())
                .or_default()
                .push(record.clone());
            heads_by_path.insert(path.to_string(), vec![record.clone()]);
            self.set_base(path, &record.record_id)?;
            return Ok(LocalOutcome::with_kind(LocalKind::Published));
        }
        let base_record = match &base {
            Some(value) => candidates
                .iter()
                .find(|item| &item.record_id == value)
                .cloned(),
            None => None,
        };
        if let Some(base_record) = &base_record {
            let ancestors = Self::ancestors(&head, &candidates);
            if ancestors.contains(&base_record.record_id) && local_hash == base_record.sha256 {
                let remote_content = match self.versions.read_version(&head.record_id) {
                    Ok((_, content)) => content,
                    Err(error) if error.python_name() == "EndpointVerificationError" => {
                        return Ok(LocalOutcome::skipped())
                    }
                    Err(error) => return Err(error),
                };
                match self
                    .local
                    .write_bytes(path, &remote_content, Some(&base_record.sha256))
                {
                    Ok(()) => {}
                    Err(error) if error.python_name() == "ConcurrentModificationError" => {
                        return Ok(LocalOutcome::skipped())
                    }
                    Err(error) => return Err(error),
                }
                self.set_base(path, &head.record_id)?;
                return Ok(LocalOutcome::with_kind(LocalKind::Downloaded));
            }
        }
        if !options.preserve_conflicts {
            return Err(sync_error(format!(
                "conflicting updates for {} require version selection",
                path
            )));
        }
        if !self.is_stable_local(
            path,
            &content,
            options.stability_delay,
            options.stability_check,
        )? {
            return Ok(LocalOutcome::skipped());
        }
        let parent_id = base_record.as_ref().map(|item| item.record_id.clone());
        let local_record =
            self.publish_item(path, &content, parent_id.as_deref(), options.intents)?;
        by_path
            .entry(path.to_string())
            .or_default()
            .push(local_record);
        let new_heads = heads(by_path.get(path).map(Vec::as_slice).unwrap_or(&[]))?;
        heads_by_path.insert(path.to_string(), new_heads.clone());
        let mut sorted_heads = new_heads;
        sorted_heads.sort_by(|left, right| left.record_id.cmp(&right.record_id));
        let mut outcome = LocalOutcome::with_kind(LocalKind::Published);
        for head_record in &sorted_heads {
            outcome
                .conflict_copies
                .push(self.preserve_conflict_copy(head_record)?);
        }
        outcome.conflicts.push(path.to_string());
        Ok(outcome)
    }

    fn process_remote_only(
        &mut self,
        path: &str,
        by_path: &BTreeMap<String, Vec<VersionRecord>>,
        preserve_conflicts: bool,
    ) -> CoreResult<RemoteOutcome> {
        let candidates = by_path.get(path).cloned().unwrap_or_default();
        let heads_list = heads(&candidates)?;
        if heads_list.len() > 1 {
            if !preserve_conflicts {
                return Err(sync_error(
                    "concurrent versions for one path require version selection",
                ));
            }
            let mut outcome = RemoteOutcome::default();
            outcome.conflicts.push(path.to_string());
            let mut sorted_heads = heads_list;
            sorted_heads.sort_by(|left, right| left.record_id.cmp(&right.record_id));
            for head_record in &sorted_heads {
                outcome
                    .conflict_copies
                    .push(self.preserve_conflict_copy(head_record)?);
            }
            return Ok(outcome);
        }
        let head = heads_list
            .first()
            .cloned()
            .or_else(|| candidates.last().cloned())
            .expect("candidates are not empty");
        let content = match self.versions.read_version(&head.record_id) {
            Ok((_, content)) => content,
            Err(error) if error.python_name() == "EndpointVerificationError" => {
                return Ok(RemoteOutcome::default())
            }
            Err(error) => return Err(error),
        };
        match self.local.write_bytes(path, &content, None) {
            Ok(()) => {}
            Err(error) if error.python_name() == "ConcurrentModificationError" => {
                return Ok(RemoteOutcome::default())
            }
            Err(error) => return Err(error),
        }
        self.set_base(path, &head.record_id)?;
        Ok(RemoteOutcome {
            downloaded: true,
            conflicts: Vec::new(),
            conflict_copies: Vec::new(),
        })
    }

    pub fn sync_once(&mut self, options: SyncOptions<'_>) -> CoreResult<VersionSyncCycleResult> {
        let mut reconciled = Vec::new();
        let mut failed: Vec<(String, String)> = Vec::new();
        let mut pending_paths: Vec<String> = Vec::new();
        if let Some(intents) = options.intents {
            let outcome = self.reconcile_pending_intents(intents)?;
            reconciled = outcome.reconciled;
            failed.extend(outcome.failed);
            pending_paths = outcome.pending;
        }

        let records = self.versions.prepare()?;
        let mut raw_local_paths = self.local.list_files()?;
        if options.preserve_conflicts {
            let mut filtered = Vec::new();
            for path in raw_local_paths {
                if !is_conflict_path(&path)? {
                    filtered.push(path);
                }
            }
            raw_local_paths = filtered;
        }
        let remote_paths: Vec<String> = records
            .iter()
            .map(|record| record.relative_path.clone())
            .collect();
        let local_paths = validate_paths(&raw_local_paths, &remote_paths)?;
        let local_path_set: HashSet<String> = local_paths.iter().cloned().collect();
        let mut by_path: BTreeMap<String, Vec<VersionRecord>> = BTreeMap::new();
        for record in records {
            by_path
                .entry(record.relative_path.clone())
                .or_default()
                .push(record);
        }
        let mut heads_by_path: BTreeMap<String, Vec<VersionRecord>> = BTreeMap::new();
        for (path, candidates) in &by_path {
            heads_by_path.insert(path.clone(), heads(candidates)?);
        }

        let mut conflicts: Vec<String> = Vec::new();
        let mut conflict_copies: Vec<String> = Vec::new();
        let conflict_paths: Vec<String> = heads_by_path.keys().cloned().collect();
        for path in conflict_paths {
            let candidates = heads_by_path.get(&path).cloned().unwrap_or_default();
            if candidates.len() > 1 {
                if !options.preserve_conflicts {
                    return Err(sync_error(
                        "concurrent versions for one path require version selection",
                    ));
                }
                conflicts.push(path.clone());
                let mut sorted_heads = candidates;
                sorted_heads.sort_by(|left, right| left.record_id.cmp(&right.record_id));
                for head_record in &sorted_heads {
                    match self.preserve_conflict_copy(head_record) {
                        Ok(saved) => conflict_copies.push(saved),
                        Err(error) if is_recoverable_error(&error) => {
                            if !options.isolate_failures {
                                return Err(error);
                            }
                            failed.push((path.clone(), error.python_name().to_string()));
                        }
                        Err(error) => return Err(error),
                    }
                }
            }
        }

        let mut published: Vec<String> = Vec::new();
        let mut unchanged: Vec<String> = Vec::new();
        let mut downloaded: Vec<String> = Vec::new();
        let failed_set: HashSet<String> = failed.iter().map(|(path, _)| path.clone()).collect();
        for path in &local_paths {
            if options.isolate_failures && failed_set.contains(path) {
                continue;
            }
            match self.process_local(path, &mut by_path, &mut heads_by_path, options) {
                Ok(outcome) => {
                    for conflict in outcome.conflicts {
                        if !conflicts.contains(&conflict) {
                            conflicts.push(conflict);
                        }
                    }
                    conflict_copies.extend(outcome.conflict_copies);
                    match outcome.kind {
                        LocalKind::Published => published.push(path.clone()),
                        LocalKind::Downloaded => downloaded.push(path.clone()),
                        LocalKind::Unchanged => unchanged.push(path.clone()),
                        LocalKind::Skipped => {}
                    }
                }
                Err(error) if is_layout_error(&error) => return Err(error),
                Err(error) if is_recoverable_error(&error) => {
                    if !options.isolate_failures {
                        return Err(error);
                    }
                    failed.push((path.clone(), error.python_name().to_string()));
                    if options.intents.is_some() {
                        pending_paths.push(path.clone());
                    }
                }
                Err(error) => return Err(error),
            }
        }

        let remaining: Vec<String> = by_path
            .keys()
            .filter(|path| !local_path_set.contains(*path))
            .cloned()
            .collect();
        for path in remaining {
            if options.isolate_failures && failed_set.contains(&path) {
                continue;
            }
            match self.process_remote_only(&path, &by_path, options.preserve_conflicts) {
                Ok(outcome) => {
                    for conflict in outcome.conflicts {
                        if !conflicts.contains(&conflict) {
                            conflicts.push(conflict);
                        }
                    }
                    conflict_copies.extend(outcome.conflict_copies);
                    if outcome.downloaded {
                        downloaded.push(path);
                    }
                }
                Err(error) if is_layout_error(&error) => return Err(error),
                Err(error) if is_recoverable_error(&error) => {
                    if !options.isolate_failures {
                        return Err(error);
                    }
                    failed.push((path.clone(), error.python_name().to_string()));
                }
                Err(error) => return Err(error),
            }
        }

        Ok(VersionSyncCycleResult {
            published: dedup_sorted(published),
            downloaded: dedup_sorted(downloaded),
            unchanged: dedup_sorted(unchanged),
            conflicts: dedup_sorted(conflicts),
            conflict_copies: dedup_sorted(conflict_copies),
            failed,
            reconciled: dedup_sorted(reconciled),
            pending: dedup_sorted(pending_paths),
        })
    }
}

pub fn validate_paths(local_paths: &[String], remote_paths: &[String]) -> CoreResult<Vec<String>> {
    let mut folded_paths: HashMap<String, String> = HashMap::new();
    let mut validated_local = Vec::new();
    for path in local_paths {
        let safe = validate_logical_path(path)?;
        let folded = fold_path(&safe);
        if let Some(prior) = folded_paths.get(&folded) {
            if prior != &safe {
                return Err(sync_error(
                    "versioned paths collide case-insensitively across roots",
                ));
            }
        }
        folded_paths.insert(folded, safe.clone());
        validated_local.push(safe);
    }
    for path in remote_paths {
        let safe = validate_logical_path(path)?;
        let folded = fold_path(&safe);
        if let Some(prior) = folded_paths.get(&folded) {
            if prior != &safe {
                return Err(sync_error(
                    "versioned paths collide case-insensitively across roots",
                ));
            }
        }
        folded_paths.insert(folded, safe);
    }
    validated_local.sort();
    Ok(validated_local)
}

fn dedup_sorted(mut values: Vec<String>) -> Vec<String> {
    values.sort();
    values.dedup();
    values
}

// ---------------------------------------------------------------------------
// Diagnostics
// ---------------------------------------------------------------------------

fn conflict_copy_relative(copy: &str) -> Option<String> {
    let mut parts = copy.splitn(3, '/');
    let first = parts.next()?;
    let _digest_prefix = parts.next()?;
    let relative = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if first == ".anyshare-sync-conflicts" {
        Some(relative.to_string())
    } else {
        None
    }
}

pub fn format_version_diagnostics(
    result: Option<&VersionSyncCycleResult>,
    intents: Option<&VersionPublishIntents>,
    conflict_copy_paths: &[String],
    cycle_error: Option<&str>,
) -> CoreResult<Value> {
    let mut copies_by_path: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut initial_copies = conflict_copy_paths.to_vec();
    initial_copies.sort();
    initial_copies.dedup();
    for copy in &initial_copies {
        if let Some(relative) = conflict_copy_relative(copy) {
            copies_by_path
                .entry(relative)
                .or_default()
                .push(copy.clone());
        }
    }

    let mut confirmed = Vec::new();
    let mut retry_waiting = Vec::new();
    let mut conflicts = Vec::new();

    if let Some(result) = result {
        for path in &result.published {
            confirmed.push(serde_json::json!({"relative_path": path, "outcome": "published"}));
        }
        for path in &result.downloaded {
            confirmed.push(serde_json::json!({"relative_path": path, "outcome": "downloaded"}));
        }
        for path in &result.reconciled {
            confirmed.push(serde_json::json!({"relative_path": path, "outcome": "reconciled"}));
        }
        for path in &result.unchanged {
            confirmed.push(serde_json::json!({"relative_path": path, "outcome": "unchanged"}));
        }
        for (path, error_name) in &result.failed {
            retry_waiting.push(serde_json::json!({
                "relative_path": path,
                "stage": "sync",
                "error": error_name,
            }));
        }
        for copy in &result.conflict_copies {
            if let Some(relative) = conflict_copy_relative(copy) {
                copies_by_path
                    .entry(relative)
                    .or_default()
                    .push(copy.clone());
            }
        }
        for path in &result.conflicts {
            let mut copies = copies_by_path.get(path).cloned().unwrap_or_default();
            copies.sort();
            copies.dedup();
            conflicts.push(serde_json::json!({
                "relative_path": path,
                "conflict_copies": copies,
            }));
        }
    } else {
        for (path, copies) in &copies_by_path {
            let mut copies = copies.clone();
            copies.sort();
            copies.dedup();
            conflicts.push(serde_json::json!({
                "relative_path": path,
                "conflict_copies": copies,
            }));
        }
    }

    let mut pending_reconcile = Vec::new();
    if let Some(intents) = intents {
        for (path, intent) in intents.pending()? {
            pending_reconcile.push(serde_json::json!({
                "relative_path": path,
                "record_id": intent.record_id,
                "phase": intent.phase,
                "size": intent.size,
            }));
        }
    }

    let mut out = serde_json::Map::new();
    out.insert("confirmed".into(), Value::Array(confirmed));
    out.insert("retry_waiting".into(), Value::Array(retry_waiting));
    out.insert("pending_reconcile".into(), Value::Array(pending_reconcile));
    out.insert("conflicts".into(), Value::Array(conflicts));
    out.insert(
        "cycle_error".into(),
        match cycle_error {
            Some(error) => Value::String(error.to_string()),
            None => Value::Null,
        },
    );
    Ok(Value::Object(out))
}

impl<E: SyncEndpoint> VersionStore<E> {
    pub fn fetch_verified_version(
        &self,
        record_id: &str,
        destination: &Path,
    ) -> CoreResult<VersionRecord> {
        fetch_verified_version(self, record_id, destination)
    }

    pub fn build_version_catalog(&self) -> CoreResult<Value> {
        build_version_catalog(self)
    }

    pub fn publish_version_file(
        &mut self,
        relative_path: &str,
        data: &[u8],
        parent_record_id: Option<&str>,
    ) -> CoreResult<VersionRecord> {
        publish_version_file(self, relative_path, data, parent_record_id)
    }
}
