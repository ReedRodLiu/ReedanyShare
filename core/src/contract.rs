use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::versioned::VERSION_CATALOG_SCHEMA;

pub const CONTRACT_VERSION: &str = "1.0";
pub const CONTRACT_MAJOR: u32 = 1;
pub const SUPPORTED_MAJOR_VERSIONS: &[u32] = &[1];
pub const DEFAULT_PORT: u16 = 18743;
pub const DEFAULT_CATALOG_REFRESH_SECS: u64 = 30;

pub mod error_codes {
    pub const UNAUTHORIZED: &str = "unauthorized";
    pub const ENDPOINT_UNREACHABLE: &str = "endpoint_unreachable";
    pub const TLS_PIN_FAILED: &str = "tls_pin_failed";
    pub const TLS_PIN_CHANGED: &str = "tls_pin_changed";
    pub const CONFLICT_SAME_PARENT: &str = "conflict_same_parent";
    pub const BLOB_HASH_MISMATCH: &str = "blob_hash_mismatch";
    pub const DAEMON_STARTING: &str = "daemon_starting";
    pub const NOT_FOUND: &str = "not_found";
    pub const VALIDATION_FAILED: &str = "validation_failed";
    pub const PAUSED: &str = "paused";
}

pub const ALL_ERROR_CODES: [&str; 10] = [
    error_codes::UNAUTHORIZED,
    error_codes::ENDPOINT_UNREACHABLE,
    error_codes::TLS_PIN_FAILED,
    error_codes::TLS_PIN_CHANGED,
    error_codes::CONFLICT_SAME_PARENT,
    error_codes::BLOB_HASH_MISMATCH,
    error_codes::DAEMON_STARTING,
    error_codes::NOT_FOUND,
    error_codes::VALIDATION_FAILED,
    error_codes::PAUSED,
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ErrorBody {
    pub code: String,
    pub message: String,
    pub retryable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ErrorResponse {
    pub error: ErrorBody,
}

impl ErrorResponse {
    pub fn new(code: impl Into<String>, message: impl Into<String>, retryable: bool) -> Self {
        Self {
            error: ErrorBody {
                code: code.into(),
                message: message.into(),
                retryable,
            },
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus {
    Starting,
    Ok,
    Degraded,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HealthResponse {
    pub status: HealthStatus,
    pub core_version: String,
    pub contract_version: String,
}

/// Response body for the additive 1.x `POST /shutdown` endpoint. The daemon
/// acknowledges with HTTP 202 before draining the in-flight sync cycle and
/// exiting. Installers/updaters use this to stop the core before replacing
/// binaries; the GUI relaunches the core afterwards.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShutdownResponse {
    pub shutting_down: bool,
    pub contract_version: String,
}

impl ShutdownResponse {
    pub fn accepted() -> Self {
        Self {
            shutting_down: true,
            contract_version: CONTRACT_VERSION.to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountResponse {
    pub authenticated: bool,
    pub configured: bool,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub account: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_mode: Option<String>,
}

impl AccountResponse {
    pub fn unconfigured() -> Self {
        Self {
            authenticated: false,
            configured: false,
            username: None,
            account: None,
            server_url: None,
            auth_mode: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub probe_root: bool,
    #[serde(default)]
    pub remember_password: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_mode: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LoginResponse {
    pub authenticated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_docid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum EntryState {
    OnlineOnly,
    Downloading,
    Downloaded,
    AlwaysKeep,
    PendingUpload,
    Conflict,
}

pub const ALL_ENTRY_STATES: [EntryState; 6] = [
    EntryState::OnlineOnly,
    EntryState::Downloading,
    EntryState::Downloaded,
    EntryState::AlwaysKeep,
    EntryState::PendingUpload,
    EntryState::Conflict,
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CatalogEntry {
    pub path: String,
    pub relative_path: String,
    pub state: EntryState,
    pub size: i64,
    pub record_id: String,
    pub pinned: bool,
    pub mtime: u64,
    #[serde(default)]
    pub parent_record_id: Option<String>,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub record_name: String,
    #[serde(default)]
    pub content_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CatalogConflict {
    pub relative_path: String,
    pub head_record_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CatalogResponse {
    pub schema: String,
    pub entries: Vec<CatalogEntry>,
    pub conflicts: Vec<CatalogConflict>,
}

impl CatalogResponse {
    pub fn empty() -> Self {
        Self {
            schema: VERSION_CATALOG_SCHEMA.to_string(),
            entries: Vec::new(),
            conflicts: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PublishRequest {
    #[serde(alias = "relative_path")]
    pub path: String,
    pub blob: Value,
    #[serde(default, alias = "expected_parent_record_id")]
    pub parent_record_id: Option<String>,
    #[serde(default)]
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublishResponse {
    pub record_id: String,
    pub relative_path: String,
    pub path: String,
    pub parent_record_id: Option<String>,
    pub sha256: String,
    pub size: i64,
    pub record_name: String,
    pub content_name: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ResolveChoice {
    KeepLocal,
    KeepRemote,
    KeepBoth,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResolveRequest {
    pub choice: ResolveChoice,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResolveResponse {
    pub path: String,
    pub choice: ResolveChoice,
    pub selected_record_id: String,
    pub copies: Vec<String>,
    pub resolved: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Settings {
    pub sync_root: String,
    pub autostart: bool,
    pub catalog_refresh_secs: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            sync_root: String::new(),
            autostart: false,
            catalog_refresh_secs: DEFAULT_CATALOG_REFRESH_SECS,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SettingsUpdate {
    #[serde(default)]
    pub sync_root: Option<String>,
    #[serde(default)]
    pub autostart: Option<bool>,
    #[serde(default)]
    pub catalog_refresh_secs: Option<u64>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionState {
    Online,
    Offline,
    Degraded,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TransferDirection {
    Upload,
    Download,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Transfer {
    pub id: String,
    pub path: String,
    pub direction: TransferDirection,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecentError {
    pub code: String,
    pub message: String,
    pub timestamp: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotResponse {
    pub last_event_id: u64,
    pub connection: ConnectionState,
    pub account: AccountResponse,
    pub sync_root: String,
    pub paused: bool,
    pub entries: Vec<CatalogEntry>,
    pub conflicts: Vec<CatalogConflict>,
    pub transfers: Vec<Transfer>,
    pub recent_errors: Vec<RecentError>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum EventType {
    #[serde(rename = "connection.changed")]
    ConnectionChanged,
    #[serde(rename = "account.changed")]
    AccountChanged,
    #[serde(rename = "catalog.updated")]
    CatalogUpdated,
    #[serde(rename = "entry.state_changed")]
    EntryStateChanged,
    #[serde(rename = "conflict.detected")]
    ConflictDetected,
    #[serde(rename = "conflict.resolved")]
    ConflictResolved,
    #[serde(rename = "transfer.started")]
    TransferStarted,
    #[serde(rename = "transfer.progress")]
    TransferProgress,
    #[serde(rename = "transfer.completed")]
    TransferCompleted,
    #[serde(rename = "transfer.failed")]
    TransferFailed,
    #[serde(rename = "sync.paused")]
    SyncPaused,
    #[serde(rename = "sync.resumed")]
    SyncResumed,
    #[serde(rename = "settings.changed")]
    SettingsChanged,
    #[serde(rename = "error.raised")]
    ErrorRaised,
}

pub const ALL_EVENT_TYPES: [EventType; 14] = [
    EventType::ConnectionChanged,
    EventType::AccountChanged,
    EventType::CatalogUpdated,
    EventType::EntryStateChanged,
    EventType::ConflictDetected,
    EventType::ConflictResolved,
    EventType::TransferStarted,
    EventType::TransferProgress,
    EventType::TransferCompleted,
    EventType::TransferFailed,
    EventType::SyncPaused,
    EventType::SyncResumed,
    EventType::SettingsChanged,
    EventType::ErrorRaised,
];

impl EventType {
    pub fn as_str(&self) -> &'static str {
        match self {
            EventType::ConnectionChanged => "connection.changed",
            EventType::AccountChanged => "account.changed",
            EventType::CatalogUpdated => "catalog.updated",
            EventType::EntryStateChanged => "entry.state_changed",
            EventType::ConflictDetected => "conflict.detected",
            EventType::ConflictResolved => "conflict.resolved",
            EventType::TransferStarted => "transfer.started",
            EventType::TransferProgress => "transfer.progress",
            EventType::TransferCompleted => "transfer.completed",
            EventType::TransferFailed => "transfer.failed",
            EventType::SyncPaused => "sync.paused",
            EventType::SyncResumed => "sync.resumed",
            EventType::SettingsChanged => "settings.changed",
            EventType::ErrorRaised => "error.raised",
        }
    }

    pub fn included_in_scope(&self, scope: &EventScope) -> bool {
        match scope {
            EventScope::Gui => true,
            EventScope::Catalog => matches!(
                self,
                EventType::CatalogUpdated
                    | EventType::EntryStateChanged
                    | EventType::ConflictDetected
                    | EventType::ConflictResolved
            ),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventScope {
    Gui,
    Catalog,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EventEnvelope {
    pub id: u64,
    #[serde(rename = "type")]
    pub event_type: EventType,
    pub timestamp: u64,
    pub data: Value,
}

pub fn now_epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn object_schema(required: &[&str], properties: Value) -> Value {
    json!({
        "type": "object",
        "required": required,
        "properties": properties,
        "additionalProperties": true
    })
}

fn string_or_null() -> Value {
    json!({"type": ["string", "null"]})
}

/// Machine-readable JSON Schema for contract v1. The Rust serde definitions in
/// this module are authoritative; this document mirrors them for clients.
pub fn schema_document() -> Value {
    let mut defs = serde_json::Map::new();

    defs.insert(
        "ErrorBody".into(),
        object_schema(
            &["code", "message", "retryable"],
            json!({
                "code": {"type": "string", "enum": ALL_ERROR_CODES},
                "message": {"type": "string"},
                "retryable": {"type": "boolean"}
            }),
        ),
    );
    defs.insert(
        "ErrorResponse".into(),
        object_schema(&["error"], json!({"error": {"$ref": "#/$defs/ErrorBody"}})),
    );
    defs.insert(
        "HealthResponse".into(),
        object_schema(
            &["status", "core_version", "contract_version"],
            json!({
                "status": {"type": "string", "enum": ["starting", "ok", "degraded"]},
                "core_version": {"type": "string"},
                "contract_version": {"type": "string"}
            }),
        ),
    );
    defs.insert(
        "ShutdownResponse".into(),
        object_schema(
            &["shutting_down", "contract_version"],
            json!({
                "shutting_down": {"type": "boolean"},
                "contract_version": {"type": "string"}
            }),
        ),
    );
    defs.insert(
        "AccountResponse".into(),
        object_schema(
            &["authenticated", "configured"],
            json!({
                "authenticated": {"type": "boolean"},
                "configured": {"type": "boolean"},
                "username": string_or_null(),
                "account": string_or_null(),
                "server_url": string_or_null(),
                "auth_mode": string_or_null()
            }),
        ),
    );
    defs.insert(
        "LoginRequest".into(),
        object_schema(
            &["username", "password"],
            json!({
                "username": {"type": "string", "minLength": 1},
                "password": {"type": "string", "minLength": 1},
                "probe_root": {"type": "boolean", "default": false},
                "remember_password": {"type": "boolean", "default": false},
                "server_url": string_or_null(),
                "auth_mode": string_or_null()
            }),
        ),
    );
    defs.insert(
        "LoginResponse".into(),
        object_schema(
            &["authenticated"],
            json!({
                "authenticated": {"type": "boolean"},
                "root_docid": string_or_null(),
                "folder_count": {"type": ["integer", "null"], "minimum": 0},
                "file_count": {"type": ["integer", "null"], "minimum": 0},
                "username": string_or_null()
            }),
        ),
    );
    defs.insert(
        "EntryState".into(),
        json!({
            "type": "string",
            "enum": ["online_only", "downloading", "downloaded", "always_keep", "pending_upload", "conflict"]
        }),
    );
    defs.insert(
        "CatalogEntry".into(),
        object_schema(
            &[
                "path",
                "relative_path",
                "state",
                "size",
                "record_id",
                "pinned",
                "mtime",
            ],
            json!({
                "path": {"type": "string"},
                "relative_path": {"type": "string"},
                "state": {"$ref": "#/$defs/EntryState"},
                "size": {"type": "integer", "minimum": 0},
                "record_id": {"type": "string"},
                "pinned": {"type": "boolean"},
                "mtime": {"type": "integer", "minimum": 0},
                "parent_record_id": string_or_null(),
                "sha256": {"type": "string"},
                "record_name": {"type": "string"},
                "content_name": {"type": "string"}
            }),
        ),
    );
    defs.insert(
        "CatalogConflict".into(),
        object_schema(
            &["relative_path", "head_record_ids"],
            json!({
                "relative_path": {"type": "string"},
                "head_record_ids": {"type": "array", "items": {"type": "string"}}
            }),
        ),
    );
    defs.insert(
        "CatalogResponse".into(),
        object_schema(
            &["schema", "entries", "conflicts"],
            json!({
                "schema": {"type": "string", "const": VERSION_CATALOG_SCHEMA},
                "entries": {"type": "array", "items": {"$ref": "#/$defs/CatalogEntry"}},
                "conflicts": {"type": "array", "items": {"$ref": "#/$defs/CatalogConflict"}}
            }),
        ),
    );
    defs.insert(
        "BlobPayload".into(),
        json!({
            "description": "Base64 string, {data|content|base64: base64 string}, or byte array",
            "anyOf": [
                {"type": "string"},
                {"type": "object", "required": ["data"], "properties": {"data": {"type": "string"}}},
                {"type": "object", "required": ["content"], "properties": {"content": {"type": "string"}}},
                {"type": "object", "required": ["base64"], "properties": {"base64": {"type": "string"}}},
                {"type": "array", "items": {"type": "integer", "minimum": 0, "maximum": 255}}
            ]
        }),
    );
    defs.insert(
        "PublishRequest".into(),
        object_schema(
            &["path", "blob"],
            json!({
                "path": {"type": "string"},
                "blob": {"$ref": "#/$defs/BlobPayload"},
                "parent_record_id": string_or_null(),
                "expected_parent_record_id": string_or_null(),
                "sha256": string_or_null()
            }),
        ),
    );
    defs.insert(
        "PublishResponse".into(),
        object_schema(
            &[
                "record_id",
                "relative_path",
                "path",
                "parent_record_id",
                "sha256",
                "size",
                "record_name",
                "content_name",
            ],
            json!({
                "record_id": {"type": "string"},
                "relative_path": {"type": "string"},
                "path": {"type": "string"},
                "parent_record_id": string_or_null(),
                "sha256": {"type": "string"},
                "size": {"type": "integer", "minimum": 0},
                "record_name": {"type": "string"},
                "content_name": {"type": "string"}
            }),
        ),
    );
    defs.insert(
        "ResolveChoice".into(),
        json!({"type": "string", "enum": ["keep_local", "keep_remote", "keep_both"]}),
    );
    defs.insert(
        "ResolveRequest".into(),
        object_schema(
            &["choice"],
            json!({"choice": {"$ref": "#/$defs/ResolveChoice"}}),
        ),
    );
    defs.insert(
        "ResolveResponse".into(),
        object_schema(
            &["path", "choice", "selected_record_id", "copies", "resolved"],
            json!({
                "path": {"type": "string"},
                "choice": {"$ref": "#/$defs/ResolveChoice"},
                "selected_record_id": {"type": "string"},
                "copies": {"type": "array", "items": {"type": "string"}},
                "resolved": {"type": "boolean"}
            }),
        ),
    );
    defs.insert(
        "Settings".into(),
        object_schema(
            &["sync_root", "autostart", "catalog_refresh_secs"],
            json!({
                "sync_root": {"type": "string"},
                "autostart": {"type": "boolean"},
                "catalog_refresh_secs": {"type": "integer", "minimum": 1}
            }),
        ),
    );
    defs.insert(
        "SettingsUpdate".into(),
        object_schema(
            &[],
            json!({
                "sync_root": {"type": "string"},
                "autostart": {"type": "boolean"},
                "catalog_refresh_secs": {"type": "integer", "minimum": 1}
            }),
        ),
    );
    defs.insert(
        "ConnectionState".into(),
        json!({"type": "string", "enum": ["online", "offline", "degraded"]}),
    );
    defs.insert(
        "TransferDirection".into(),
        json!({"type": "string", "enum": ["upload", "download"]}),
    );
    defs.insert(
        "Transfer".into(),
        object_schema(
            &[
                "id",
                "path",
                "direction",
                "bytes_done",
                "bytes_total",
                "state",
            ],
            json!({
                "id": {"type": "string"},
                "path": {"type": "string"},
                "direction": {"$ref": "#/$defs/TransferDirection"},
                "bytes_done": {"type": "integer", "minimum": 0},
                "bytes_total": {"type": "integer", "minimum": 0},
                "state": {"type": "string"}
            }),
        ),
    );
    defs.insert(
        "RecentError".into(),
        object_schema(
            &["code", "message", "timestamp"],
            json!({
                "code": {"type": "string"},
                "message": {"type": "string"},
                "timestamp": {"type": "integer", "minimum": 0}
            }),
        ),
    );
    defs.insert(
        "SnapshotResponse".into(),
        object_schema(
            &[
                "last_event_id",
                "connection",
                "account",
                "sync_root",
                "paused",
                "entries",
                "conflicts",
                "transfers",
                "recent_errors",
            ],
            json!({
                "last_event_id": {"type": "integer", "minimum": 0},
                "connection": {"$ref": "#/$defs/ConnectionState"},
                "account": {"$ref": "#/$defs/AccountResponse"},
                "sync_root": {"type": "string"},
                "paused": {"type": "boolean"},
                "entries": {"type": "array", "items": {"$ref": "#/$defs/CatalogEntry"}},
                "conflicts": {"type": "array", "items": {"$ref": "#/$defs/CatalogConflict"}},
                "transfers": {"type": "array", "items": {"$ref": "#/$defs/Transfer"}},
                "recent_errors": {"type": "array", "items": {"$ref": "#/$defs/RecentError"}}
            }),
        ),
    );
    defs.insert(
        "EventType".into(),
        json!({
            "type": "string",
            "enum": ALL_EVENT_TYPES.iter().map(|e| e.as_str()).collect::<Vec<_>>()
        }),
    );
    defs.insert(
        "EventEnvelope".into(),
        object_schema(
            &["id", "type", "timestamp", "data"],
            json!({
                "id": {"type": "integer", "minimum": 0},
                "type": {"$ref": "#/$defs/EventType"},
                "timestamp": {"type": "integer", "minimum": 0},
                "data": {"type": "object"}
            }),
        ),
    );
    defs.insert(
        "DiagnosticsResponse".into(),
        object_schema(
            &[],
            json!({
                "configured": {"type": "boolean"},
                "server_url": {"type": ["string", "null"]},
                "username_configured": {"type": "boolean"},
                "local_root": {"type": ["string", "null"]},
                "auth_mode": {"type": ["string", "null"]},
                "sync_mode": {"type": ["string", "null"]},
                "versioned_sync": {"type": "boolean"},
                "remote_root_configured": {"type": "boolean"},
                "poll_interval_seconds": {"type": ["integer", "null"]},
                "max_file_mib": {"type": ["integer", "null"]},
                "tls_verification": {"type": "boolean"},
                "custom_ca_configured": {"type": "boolean"},
                "pinned_tls_configured": {"type": "boolean"},
                "mapped_connect_target_configured": {"type": "boolean"},
                "version": {"type": ["integer", "null"]},
                "config_path": {"type": "string"},
                "state_path": {"type": "string"},
                "log_path": {"type": "string"},
                "local_root_exists": {"type": "boolean"},
                "local_root_is_directory": {"type": "boolean"},
                "network_checked": {"type": "boolean"},
                "tls": {"type": "object"},
                "endpoint": {"type": "object"},
                "bridge": {"type": "object"},
                "checks": {"type": "array"},
                "contract_version": {"type": "string"},
                "core_version": {"type": "string"}
            }),
        ),
    );

    for name in [
        "OnboardingStateResponse",
        "OnboardingNoticeAckRequest",
        "OnboardingNoticeAckResponse",
        "ServerProbeRequest",
        "ServerProbeResponse",
        "ServerTrustRequest",
        "ServerTrustResponse",
        "ServerCertificateResponse",
        "LibrariesResponse",
        "FoldersResponse",
        "SyncRootProbeRequest",
        "SyncRootProbeDocidRequest",
        "SyncRootProbeResponse",
        "SyncRootCreateRequest",
        "SyncRootBindRequest",
        "SyncRootBindingResponse",
        "ContractSchemaDocument",
    ] {
        defs.insert(
            name.into(),
            json!({"type": "object", "additionalProperties": true}),
        );
    }

    let endpoint_entries = json!({
        "/health": {"method": "GET", "auth": false, "response": "HealthResponse"},
        "/account": {"method": "GET", "auth": true, "response": "AccountResponse"},
        "/login": {"method": "POST", "auth": true, "request": "LoginRequest", "response": "LoginResponse"},
        "/logout": {"method": "POST", "auth": true, "response": "AccountResponse"},
        "/catalog": {"method": "GET", "auth": true, "response": "CatalogResponse"},
        "/blob/{record_id}": {"method": "GET", "auth": true, "response": "binary"},
        "/publish": {"method": "POST", "auth": true, "request": "PublishRequest", "response": "PublishResponse"},
        "/conflicts/{path}/resolve": {"method": "POST", "auth": true, "request": "ResolveRequest", "response": "ResolveResponse"},
        "/diagnostics": {"method": "GET", "auth": true, "response": "DiagnosticsResponse"},
        "/settings": {"method": ["GET", "PUT"], "auth": true, "response": "Settings"},
        "/sync/pause": {"method": "POST", "auth": true},
        "/sync/resume": {"method": "POST", "auth": true},
        "/transfers/{id}/cancel": {"method": "POST", "auth": true},
        "/state/snapshot": {"method": "GET", "auth": true, "response": "SnapshotResponse"},
        "/state/events": {"method": "GET", "auth": true, "response": "text/event-stream"},
        "/contract/schema": {"method": "GET", "auth": true, "response": "ContractSchemaDocument"},
        "/shutdown": {"method": "POST", "auth": true, "response": "ShutdownResponse"},
        "/onboarding/state": {"method": "GET", "auth": true, "response": "OnboardingStateResponse"},
        "/onboarding/notice/ack": {"method": "POST", "auth": true, "request": "OnboardingNoticeAckRequest", "response": "OnboardingNoticeAckResponse"},
        "/server/probe": {"method": "POST", "auth": true, "request": "ServerProbeRequest", "response": "ServerProbeResponse"},
        "/server/trust": {"method": "POST", "auth": true, "request": "ServerTrustRequest", "response": "ServerTrustResponse"},
        "/server/certificate": {"method": "GET", "auth": true, "response": "ServerCertificateResponse"},
        "/libraries": {"method": "GET", "auth": true, "response": "LibrariesResponse"},
        "/folders": {"method": "GET", "auth": true, "response": "FoldersResponse"},
        "/onboarding/libraries": {"method": "GET", "auth": true, "response": "LibrariesResponse"},
        "/onboarding/children": {"method": "GET", "auth": true, "response": "FoldersResponse"},
        "/sync-root/probe": {"method": "POST", "auth": true, "request": "SyncRootProbeRequest", "response": "SyncRootProbeResponse"},
        "/sync-root/probe-docid": {"method": "POST", "auth": true, "request": "SyncRootProbeDocidRequest", "response": "SyncRootProbeResponse"},
        "/sync-root/create": {"method": "POST", "auth": true, "request": "SyncRootCreateRequest", "response": "SyncRootBindingResponse"},
        "/sync-root/bind": {"method": "POST", "auth": true, "request": "SyncRootBindRequest", "response": "SyncRootBindingResponse"},
        "/onboarding/root/probe": {"method": "POST", "auth": true, "request": "SyncRootProbeRequest", "response": "SyncRootProbeResponse"},
        "/onboarding/root/bind-by-docid": {"method": "POST", "auth": true, "request": "SyncRootBindRequest", "response": "SyncRootBindingResponse"},
        "/onboarding/root/create": {"method": "POST", "auth": true, "request": "SyncRootCreateRequest", "response": "SyncRootBindingResponse"}
    });

    let mut definitions = serde_json::Map::new();
    for name in defs.keys() {
        definitions.insert(name.clone(), json!({"$ref": format!("#/$defs/{}", name)}));
    }

    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://anyshare.local/contract/core-contract-v1.schema.json",
        "title": "AnyShare Core Contract v1",
        "type": "object",
        "contract_version": CONTRACT_VERSION,
        "supported_major_versions": SUPPORTED_MAJOR_VERSIONS,
        "error_codes": ALL_ERROR_CODES,
        "event_types": ALL_EVENT_TYPES.iter().map(|e| e.as_str()).collect::<Vec<_>>(),
        "endpoints": endpoint_entries,
        "properties": {
            "error": {"$ref": "#/$defs/ErrorResponse"},
            "health": {"$ref": "#/$defs/HealthResponse"},
            "account": {"$ref": "#/$defs/AccountResponse"},
            "catalog": {"$ref": "#/$defs/CatalogResponse"},
            "publish": {"$ref": "#/$defs/PublishResponse"},
            "resolve": {"$ref": "#/$defs/ResolveResponse"},
            "settings": {"$ref": "#/$defs/Settings"},
            "snapshot": {"$ref": "#/$defs/SnapshotResponse"},
            "event": {"$ref": "#/$defs/EventEnvelope"},
            "diagnostics": {"$ref": "#/$defs/DiagnosticsResponse"},
            "shutdown": {"$ref": "#/$defs/ShutdownResponse"}
        },
        "$defs": Value::Object(defs),
        "definitions": Value::Object(definitions)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_document_contains_all_models_and_events() {
        let schema = schema_document();
        assert_eq!(schema["contract_version"], CONTRACT_VERSION);
        let defs = schema["$defs"].as_object().unwrap();
        for name in [
            "ErrorResponse",
            "HealthResponse",
            "AccountResponse",
            "CatalogEntry",
            "CatalogResponse",
            "PublishRequest",
            "PublishResponse",
            "ResolveRequest",
            "Settings",
            "SnapshotResponse",
            "EventEnvelope",
            "DiagnosticsResponse",
            "ShutdownResponse",
        ] {
            assert!(defs.contains_key(name), "missing schema def {name}");
        }
        assert_eq!(
            schema["$defs"]["EventType"]["enum"]
                .as_array()
                .unwrap()
                .len(),
            14
        );
        assert_eq!(
            schema["$defs"]["EntryState"]["enum"]
                .as_array()
                .unwrap()
                .len(),
            6
        );
        assert_eq!(schema["error_codes"].as_array().unwrap().len(), 10);
    }

    #[test]
    fn contract_types_roundtrip() {
        for state in ALL_ENTRY_STATES {
            let encoded = serde_json::to_string(&state).unwrap();
            let decoded: EntryState = serde_json::from_str(&encoded).unwrap();
            assert_eq!(state, decoded);
        }
        for event in ALL_EVENT_TYPES {
            let encoded = serde_json::to_string(&event).unwrap();
            let decoded: EventType = serde_json::from_str(&encoded).unwrap();
            assert_eq!(event, decoded);
            assert!(encoded.contains('.'));
        }
        let catalog = CatalogResponse::empty();
        let encoded = serde_json::to_value(&catalog).unwrap();
        let decoded: CatalogResponse = serde_json::from_value(encoded).unwrap();
        assert_eq!(catalog, decoded);
        let snapshot = SnapshotResponse {
            last_event_id: 7,
            connection: ConnectionState::Offline,
            account: AccountResponse::unconfigured(),
            sync_root: "/tmp/root".into(),
            paused: false,
            entries: vec![],
            conflicts: vec![],
            transfers: vec![],
            recent_errors: vec![],
        };
        let encoded = serde_json::to_value(&snapshot).unwrap();
        let decoded: SnapshotResponse = serde_json::from_value(encoded).unwrap();
        assert_eq!(snapshot, decoded);
    }
}
