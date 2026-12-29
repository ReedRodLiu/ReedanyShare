//! Projection model for the GUI: contract snapshot + event stream reduced into
//! one view state. The GUI holds no business state of its own; `GuiState` is
//! rebuilt from the core snapshot, patched by contract events, and falls back
//! to the persisted catalog cache when the core is unreachable.

use anyshare_core::contract::{
    AccountResponse, CatalogConflict, CatalogEntry, ConnectionState, EntryState, RecentError,
    Settings, SnapshotResponse, Transfer, TransferDirection,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::cache::CachedCatalog;
use crate::sse::WireEvent;

pub const MAX_RECENT_EVENTS: usize = 25;
pub const MAX_RECENT_ERRORS: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkPhase {
    Connecting,
    Online,
    Degraded,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkStatus {
    pub phase: LinkPhase,
    /// Human-readable reason for a degraded or retrying link.
    #[serde(default)]
    pub reason: Option<String>,
    /// Contract error code when one is available (e.g. `unauthorized`).
    #[serde(default)]
    pub code: Option<String>,
    /// True when the visible catalog comes from the persisted cache rather
    /// than a live core connection.
    #[serde(default)]
    pub cached: bool,
    /// Unix epoch seconds of the last confirmed live catalog projection.
    #[serde(default)]
    pub last_synced_at: Option<u64>,
    #[serde(default)]
    pub retry_attempt: u32,
    #[serde(default)]
    pub next_retry_in_ms: Option<u64>,
    /// True when the event stream is unavailable and the client falls back to
    /// 30s snapshot polling.
    #[serde(default)]
    pub polling_fallback: bool,
}

impl Default for LinkStatus {
    fn default() -> Self {
        Self {
            phase: LinkPhase::Connecting,
            reason: None,
            code: None,
            cached: false,
            last_synced_at: None,
            retry_attempt: 0,
            next_retry_in_ms: None,
            polling_fallback: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecentEventView {
    pub id: u64,
    pub event_type: String,
    pub timestamp: u64,
    pub summary: String,
}

/// Serializable view of the contract state surface consumed by the frontend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuiState {
    pub link: LinkStatus,
    /// True when entries/conflicts currently come from the persisted cache.
    pub cached: bool,
    pub last_synced_at: Option<u64>,
    pub cache_saved_at: Option<u64>,
    pub core_connection: Option<ConnectionState>,
    pub account: AccountResponse,
    pub sync_root: String,
    pub paused: bool,
    pub settings: Option<Settings>,
    pub entries: Vec<CatalogEntry>,
    pub conflicts: Vec<CatalogConflict>,
    pub transfers: Vec<Transfer>,
    pub recent_errors: Vec<RecentError>,
    pub last_event_id: u64,
    /// Ephemeral activity feed (not persisted; backed by `error.raised` and
    /// other live events since launch).
    pub recent_events: Vec<RecentEventView>,
}

impl GuiState {
    pub fn initial(cached: Option<&CachedCatalog>, now: u64) -> Self {
        let mut link = LinkStatus::default();
        let mut state = Self {
            link: LinkStatus::default(),
            cached: false,
            last_synced_at: None,
            cache_saved_at: None,
            core_connection: None,
            account: AccountResponse::unconfigured(),
            sync_root: String::new(),
            paused: false,
            settings: None,
            entries: Vec::new(),
            conflicts: Vec::new(),
            transfers: Vec::new(),
            recent_errors: Vec::new(),
            last_event_id: 0,
            recent_events: Vec::new(),
        };
        if let Some(cache) = cached {
            state.entries = cache.entries.clone();
            state.conflicts = cache.conflicts.clone();
            state.sync_root = cache.sync_root.clone();
            state.last_event_id = cache.last_event_id;
            state.last_synced_at = Some(cache.saved_at);
            state.cache_saved_at = Some(cache.saved_at);
            state.cached = true;
            link.cached = true;
            link.last_synced_at = Some(cache.saved_at);
        }
        state.link = link;
        let _ = now;
        state
    }

    /// Replace the projection with a live snapshot (snapshot-first contract).
    pub fn apply_snapshot(&mut self, snapshot: SnapshotResponse, now: u64) {
        self.entries = snapshot.entries;
        self.conflicts = snapshot.conflicts;
        self.transfers = snapshot.transfers;
        self.recent_errors = snapshot.recent_errors;
        if self.recent_errors.len() > MAX_RECENT_ERRORS {
            let excess = self.recent_errors.len() - MAX_RECENT_ERRORS;
            self.recent_errors.drain(..excess);
        }
        self.account = snapshot.account;
        self.sync_root = snapshot.sync_root;
        self.paused = snapshot.paused;
        self.core_connection = Some(snapshot.connection);
        self.last_event_id = snapshot.last_event_id;
        self.last_synced_at = Some(now);
        self.cache_saved_at = Some(now);
        self.cached = false;
        self.link.phase = LinkPhase::Online;
        self.link.reason = None;
        self.link.code = None;
        self.link.cached = false;
        self.link.last_synced_at = Some(now);
        self.link.retry_attempt = 0;
        self.link.next_retry_in_ms = None;
        self.link.polling_fallback = false;
    }

    /// Apply one contract event. Unknown event types are ignored (contract v1
    /// forward compatibility) while the event watermark still advances.
    /// Returns true when the event is a known type that touched state.
    pub fn apply_wire_event(&mut self, event: &WireEvent, now: u64) -> bool {
        self.last_event_id = self.last_event_id.max(event.id);
        let timestamp = if event.timestamp > 0 {
            event.timestamp
        } else {
            now
        };
        let summary = summarize_event(event);
        self.push_recent_event(RecentEventView {
            id: event.id,
            event_type: event.event_type.clone(),
            timestamp,
            summary,
        });

        let mut handled = true;
        match event.event_type.as_str() {
            "connection.changed" => {
                if let Some(state) = event
                    .payload_str("connection")
                    .and_then(parse_connection_state)
                {
                    self.core_connection = Some(state);
                }
            }
            "account.changed" => {
                if let Some(value) = event.payload_value("account") {
                    if let Ok(account) = serde_json::from_value::<AccountResponse>(value.clone()) {
                        self.account = account;
                    }
                }
                if let Some(authenticated) = event
                    .payload_value("authenticated")
                    .and_then(Value::as_bool)
                {
                    self.account.authenticated = authenticated;
                }
            }
            "catalog.updated" => {
                let relative = event
                    .payload_str("relative_path")
                    .or_else(|| event.payload_str("path"));
                if let Some(relative) = relative {
                    if let Some(entry) = self
                        .entries
                        .iter_mut()
                        .find(|entry| entry.relative_path == relative || entry.path == relative)
                    {
                        if let Some(record_id) = event.payload_str("record_id") {
                            entry.record_id = record_id.to_string();
                        }
                        if let Some(sha256) = event.payload_str("sha256") {
                            entry.sha256 = sha256.to_string();
                        }
                        if let Some(size) = event.payload_value("size").and_then(Value::as_i64) {
                            entry.size = size;
                        }
                    }
                }
            }
            "entry.state_changed" => {
                let relative = event
                    .payload_str("relative_path")
                    .or_else(|| event.payload_str("path"));
                if let Some(relative) = relative {
                    if let Some(entry) = self
                        .entries
                        .iter_mut()
                        .find(|entry| entry.relative_path == relative || entry.path == relative)
                    {
                        if let Some(state) = event.payload_str("state").and_then(parse_entry_state)
                        {
                            entry.state = state;
                        }
                        if let Some(record_id) = event.payload_str("record_id") {
                            entry.record_id = record_id.to_string();
                        }
                        if let Some(size) = event.payload_value("size").and_then(Value::as_i64) {
                            entry.size = size;
                        }
                        if let Some(pinned) = event.payload_value("pinned").and_then(Value::as_bool)
                        {
                            entry.pinned = pinned;
                        }
                    }
                }
            }
            "conflict.detected" => {
                let relative = event
                    .payload_str("relative_path")
                    .or_else(|| event.payload_str("path"));
                if let Some(relative) = relative {
                    if !self
                        .conflicts
                        .iter()
                        .any(|conflict| conflict.relative_path == relative)
                    {
                        let heads = event
                            .payload_value("head_record_ids")
                            .and_then(Value::as_array)
                            .map(|items| {
                                items
                                    .iter()
                                    .filter_map(Value::as_str)
                                    .map(str::to_string)
                                    .collect()
                            })
                            .unwrap_or_default();
                        self.conflicts.push(CatalogConflict {
                            relative_path: relative.to_string(),
                            head_record_ids: heads,
                        });
                    }
                }
            }
            "conflict.resolved" => {
                let relative = event
                    .payload_str("relative_path")
                    .or_else(|| event.payload_str("path"));
                if let Some(relative) = relative {
                    self.conflicts
                        .retain(|conflict| conflict.relative_path != relative);
                }
            }
            "transfer.started" | "transfer.progress" => {
                self.apply_transfer_event(event);
            }
            "transfer.completed" | "transfer.failed" => {
                self.remove_transfer_event(event);
                if event.event_type == "transfer.failed" {
                    if let Some(message) = event
                        .payload_str("error")
                        .or_else(|| event.payload_str("message"))
                    {
                        self.push_recent_error(RecentError {
                            code: "transfer_failed".into(),
                            message: message.to_string(),
                            timestamp,
                        });
                    }
                }
            }
            "sync.paused" => {
                self.paused = event
                    .payload_value("paused")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
            }
            "sync.resumed" => {
                self.paused = event
                    .payload_value("paused")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
            }
            "settings.changed" => {
                if let Some(value) = event.payload_value("settings") {
                    if let Ok(settings) = serde_json::from_value::<Settings>(value.clone()) {
                        self.sync_root = settings.sync_root.clone();
                        self.settings = Some(settings);
                    }
                } else if let Some(settings) = self.settings.as_mut() {
                    if let Some(root) = event.payload_str("sync_root") {
                        settings.sync_root = root.to_string();
                        self.sync_root = root.to_string();
                    }
                    if let Some(autostart) =
                        event.payload_value("autostart").and_then(Value::as_bool)
                    {
                        settings.autostart = autostart;
                    }
                    if let Some(secs) = event
                        .payload_value("catalog_refresh_secs")
                        .and_then(Value::as_u64)
                    {
                        settings.catalog_refresh_secs = secs;
                    }
                }
            }
            "error.raised" => {
                let code = event
                    .payload_str("code")
                    .unwrap_or("sync_error")
                    .to_string();
                let message = event
                    .payload_str("message")
                    .or_else(|| event.payload_str("error"))
                    .unwrap_or("Sync reported an error")
                    .to_string();
                self.push_recent_error(RecentError {
                    code,
                    message,
                    timestamp,
                });
            }
            _ => {
                handled = false;
            }
        }
        handled
    }

    fn apply_transfer_event(&mut self, event: &WireEvent) {
        let Some(path) = event.payload_str("path") else {
            return;
        };
        let direction = event
            .payload_str("direction")
            .and_then(parse_transfer_direction);
        let existing = self.transfers.iter().position(|transfer| {
            transfer.path == path && (direction.is_none() || Some(transfer.direction) == direction)
        });
        let state = event.payload_str("state").unwrap_or("active").to_string();
        if let Some(index) = existing {
            let transfer = &mut self.transfers[index];
            if let Some(done) = event.payload_value("bytes_done").and_then(Value::as_u64) {
                transfer.bytes_done = done;
            }
            if let Some(total) = event.payload_value("bytes_total").and_then(Value::as_u64) {
                transfer.bytes_total = total;
            }
            transfer.state = state;
            return;
        }
        let Some(direction) = direction else {
            return;
        };
        let id = event
            .payload_str("transfer_id")
            .map(str::to_string)
            .unwrap_or_else(|| format!("event-{}", event.id));
        self.transfers.push(Transfer {
            id,
            path: path.to_string(),
            direction,
            bytes_done: event
                .payload_value("bytes_done")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            bytes_total: event
                .payload_value("bytes_total")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            state,
        });
    }

    fn remove_transfer_event(&mut self, event: &WireEvent) {
        let path = event.payload_str("path");
        let direction = event
            .payload_str("direction")
            .and_then(parse_transfer_direction);
        let Some(path) = path else {
            return;
        };
        if let Some(index) = self.transfers.iter().position(|transfer| {
            transfer.path == path && (direction.is_none() || Some(transfer.direction) == direction)
        }) {
            self.transfers.remove(index);
        }
    }

    fn push_recent_event(&mut self, view: RecentEventView) {
        self.recent_events.push(view);
        if self.recent_events.len() > MAX_RECENT_EVENTS {
            let excess = self.recent_events.len() - MAX_RECENT_EVENTS;
            self.recent_events.drain(..excess);
        }
    }

    fn push_recent_error(&mut self, error: RecentError) {
        self.recent_errors.push(error);
        if self.recent_errors.len() > MAX_RECENT_ERRORS {
            let excess = self.recent_errors.len() - MAX_RECENT_ERRORS;
            self.recent_errors.drain(..excess);
        }
    }

    /// Mark the link degraded while preserving the last catalog projection
    /// (live if we have one, otherwise the persisted cache). Never clears
    /// entries, conflicts, or the sync root.
    pub fn mark_degraded(
        &mut self,
        code: Option<String>,
        reason: String,
        retry_attempt: u32,
        next_retry_in_ms: Option<u64>,
    ) {
        self.link.phase = LinkPhase::Degraded;
        self.link.code = code;
        self.link.reason = Some(reason);
        self.link.retry_attempt = retry_attempt;
        self.link.next_retry_in_ms = next_retry_in_ms;
        self.link.cached = self.cached;
        self.link.last_synced_at = self.last_synced_at;
    }

    pub fn mark_connecting(&mut self) {
        self.link.phase = LinkPhase::Connecting;
        self.link.reason = None;
        self.link.code = None;
        self.link.next_retry_in_ms = None;
        self.link.cached = self.cached;
        self.link.last_synced_at = self.last_synced_at;
    }

    pub fn set_polling_fallback(&mut self, polling: bool, reason: Option<String>) {
        self.link.polling_fallback = polling;
        if polling {
            self.link.reason = reason;
        }
    }

    pub fn cached_catalog(&self, saved_at: u64) -> CachedCatalog {
        CachedCatalog::new(
            saved_at,
            self.last_event_id,
            self.sync_root.clone(),
            self.entries.clone(),
            self.conflicts.clone(),
        )
    }
}

fn summarize_event(event: &WireEvent) -> String {
    let path = event
        .payload_str("relative_path")
        .or_else(|| event.payload_str("path"));
    let with_path = |prefix: &str| match path {
        Some(path) => format!("{prefix}: {path}"),
        None => prefix.to_string(),
    };
    match event.event_type.as_str() {
        "connection.changed" => match event.payload_str("connection") {
            Some(value) => format!("Connection changed to {value}"),
            None => "Connection changed".into(),
        },
        "account.changed" => match event
            .payload_value("authenticated")
            .and_then(Value::as_bool)
        {
            Some(true) => "Account signed in".into(),
            Some(false) => "Account signed out".into(),
            None => "Account updated".into(),
        },
        "catalog.updated" => match event.payload_str("action") {
            Some(action) => match path {
                Some(path) => format!("Catalog {action}: {path}"),
                None => format!("Catalog {action}"),
            },
            None => with_path("Catalog updated"),
        },
        "entry.state_changed" => match event.payload_str("state") {
            Some(state) => format!("{} -> {state}", with_path("Entry")),
            None => with_path("Entry state changed"),
        },
        "conflict.detected" => with_path("Conflict detected"),
        "conflict.resolved" => {
            let choice = event
                .payload_str("choice")
                .map(|choice| format!(" ({choice})"))
                .unwrap_or_default();
            format!("{}{}", with_path("Conflict resolved"), choice)
        }
        "transfer.started" => with_path("Transfer started"),
        "transfer.progress" => {
            let done = event.payload_u64("bytes_done").unwrap_or(0);
            let total = event.payload_u64("bytes_total").unwrap_or(0);
            format!("{} ({done}/{total} bytes)", with_path("Transfer progress"))
        }
        "transfer.completed" => with_path("Transfer completed"),
        "transfer.failed" => with_path("Transfer failed"),
        "sync.paused" => "Sync paused".into(),
        "sync.resumed" => "Sync resumed".into(),
        "settings.changed" => "Settings updated".into(),
        "error.raised" => event
            .payload_str("message")
            .or_else(|| event.payload_str("error"))
            .unwrap_or("Error raised")
            .to_string(),
        other => format!("Event {other}"),
    }
}

pub fn parse_connection_state(raw: &str) -> Option<ConnectionState> {
    serde_json::from_value(Value::String(raw.to_string())).ok()
}

pub fn parse_entry_state(raw: &str) -> Option<EntryState> {
    serde_json::from_value(Value::String(raw.to_string())).ok()
}

pub fn parse_transfer_direction(raw: &str) -> Option<TransferDirection> {
    serde_json::from_value(Value::String(raw.to_string())).ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BadgeTone {
    Neutral,
    Info,
    Success,
    Accent,
    Warning,
    Danger,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct EntryStateMeta {
    pub state: EntryState,
    pub wire: &'static str,
    pub label: &'static str,
    pub tone: BadgeTone,
    pub glyph: &'static str,
    pub description: &'static str,
}

/// Accessible presentation metadata for the six contract file states. Every
/// state has a text label, glyph, and distinct tone (never color alone).
pub const ENTRY_STATE_META: [EntryStateMeta; 6] = [
    EntryStateMeta {
        state: EntryState::OnlineOnly,
        wire: "online_only",
        label: "Online only",
        tone: BadgeTone::Neutral,
        glyph: "~",
        description: "Available in the cloud; not stored locally",
    },
    EntryStateMeta {
        state: EntryState::Downloading,
        wire: "downloading",
        label: "Downloading",
        tone: BadgeTone::Info,
        glyph: "v",
        description: "Download in progress",
    },
    EntryStateMeta {
        state: EntryState::Downloaded,
        wire: "downloaded",
        label: "Downloaded",
        tone: BadgeTone::Success,
        glyph: "o",
        description: "Available locally",
    },
    EntryStateMeta {
        state: EntryState::AlwaysKeep,
        wire: "always_keep",
        label: "Always keep",
        tone: BadgeTone::Accent,
        glyph: "*",
        description: "Kept locally and never evicted",
    },
    EntryStateMeta {
        state: EntryState::PendingUpload,
        wire: "pending_upload",
        label: "Pending upload",
        tone: BadgeTone::Warning,
        glyph: "^",
        description: "Local change waiting to upload",
    },
    EntryStateMeta {
        state: EntryState::Conflict,
        wire: "conflict",
        label: "Conflict",
        tone: BadgeTone::Danger,
        glyph: "!",
        description: "Local and remote versions need resolution",
    },
];

pub fn entry_state_index(state: EntryState) -> usize {
    match state {
        EntryState::OnlineOnly => 0,
        EntryState::Downloading => 1,
        EntryState::Downloaded => 2,
        EntryState::AlwaysKeep => 3,
        EntryState::PendingUpload => 4,
        EntryState::Conflict => 5,
    }
}

pub fn entry_state_meta(state: EntryState) -> EntryStateMeta {
    ENTRY_STATE_META[entry_state_index(state)]
}

/// Counts per state in the canonical six-state order.
pub fn count_entry_states(entries: &[CatalogEntry]) -> [usize; 6] {
    let mut counts = [0usize; 6];
    for entry in entries {
        counts[entry_state_index(entry.state)] += 1;
    }
    counts
}

/// Replay dedupe: events with an id at or below the projection watermark are
/// skipped; id-less (0) events are always applied.
pub fn should_apply_event(event_id: u64, last_event_id: u64) -> bool {
    event_id == 0 || event_id > last_event_id
}

/// Exponential reconnect backoff: 500ms doubling up to a 15s cap.
pub fn retry_delay_ms(attempt: u32) -> u64 {
    let exponent = attempt.min(5);
    500u64.saturating_mul(1u64 << exponent).min(15_000)
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyshare_core::contract::HealthStatus;
    use serde_json::json;

    fn entry(path: &str, state: EntryState) -> CatalogEntry {
        CatalogEntry {
            path: format!("/sync/{path}"),
            relative_path: path.to_string(),
            state,
            size: 10,
            record_id: "rec-old".into(),
            pinned: false,
            mtime: 5,
            parent_record_id: None,
            sha256: "old".into(),
            record_name: "old".into(),
            content_name: "old".into(),
        }
    }

    fn snapshot(entries: Vec<CatalogEntry>) -> SnapshotResponse {
        SnapshotResponse {
            last_event_id: 4,
            connection: ConnectionState::Online,
            account: AccountResponse {
                authenticated: true,
                configured: true,
                username: Some("alice".into()),
                account: Some("alice".into()),
                server_url: Some("https://share.example".into()),
                auth_mode: Some("eac-user".into()),
            },
            sync_root: "/sync".into(),
            paused: false,
            entries,
            conflicts: vec![CatalogConflict {
                relative_path: "b.txt".into(),
                head_record_ids: vec!["h1".into(), "h2".into()],
            }],
            transfers: vec![Transfer {
                id: "tr-1".into(),
                path: "a.txt".into(),
                direction: TransferDirection::Download,
                bytes_done: 1,
                bytes_total: 10,
                state: "active".into(),
            }],
            recent_errors: Vec::new(),
        }
    }

    fn event(id: u64, event_type: &str, payload: Value) -> WireEvent {
        WireEvent {
            id,
            event_type: event_type.to_string(),
            timestamp: 100 + id,
            data: payload,
        }
    }

    #[test]
    fn snapshot_is_snapshot_first_then_events_patch_the_projection() {
        let mut state = GuiState::initial(None, 50);
        assert_eq!(state.link.phase, LinkPhase::Connecting);
        state.apply_snapshot(
            snapshot(vec![
                entry("a.txt", EntryState::OnlineOnly),
                entry("b.txt", EntryState::Conflict),
            ]),
            1_000,
        );
        assert_eq!(state.link.phase, LinkPhase::Online);
        assert!(!state.cached);
        assert_eq!(state.last_synced_at, Some(1_000));
        assert_eq!(state.last_event_id, 4);
        assert_eq!(state.account.username.as_deref(), Some("alice"));
        assert_eq!(state.conflicts.len(), 1);

        // entry.state_changed updates the matching entry in place.
        assert!(state.apply_wire_event(
            &event(
                5,
                "entry.state_changed",
                json!({"relative_path":"a.txt","state":"downloaded","size":99,"record_id":"rec-new"})
            ),
            1_001,
        ));
        assert_eq!(state.entries[0].state, EntryState::Downloaded);
        assert_eq!(state.entries[0].size, 99);
        assert_eq!(state.entries[0].record_id, "rec-new");
        assert_eq!(state.last_event_id, 5);

        // conflict.resolved clears the conflict; account.changed replaces account.
        state.apply_wire_event(
            &event(
                6,
                "conflict.resolved",
                json!({"relative_path":"b.txt","choice":"keep_both"}),
            ),
            1_002,
        );
        assert!(state.conflicts.is_empty());
        state.apply_wire_event(
            &event(
                7,
                "account.changed",
                json!({"authenticated":false,"account":AccountResponse::unconfigured()}),
            ),
            1_003,
        );
        assert!(!state.account.authenticated);

        // settings.changed and connection.changed.
        state.settings = Some(Settings::default());
        state.apply_wire_event(
            &event(
                8,
                "settings.changed",
                json!({"settings":{"sync_root":"/new-root","autostart":true,"catalog_refresh_secs":45}}),
            ),
            1_004,
        );
        assert_eq!(state.sync_root, "/new-root");
        assert_eq!(state.settings.as_ref().unwrap().catalog_refresh_secs, 45);
        state.apply_wire_event(
            &event(9, "connection.changed", json!({"connection":"offline"})),
            1_005,
        );
        assert_eq!(state.core_connection, Some(ConnectionState::Offline));

        // sync.paused / sync.resumed.
        state.apply_wire_event(&event(10, "sync.paused", json!({"paused":true})), 1_006);
        assert!(state.paused);
        state.apply_wire_event(&event(11, "sync.resumed", json!({"paused":false})), 1_007);
        assert!(!state.paused);

        // error.raised surfaces in recent_errors.
        state.apply_wire_event(
            &event(
                12,
                "error.raised",
                json!({"code":"endpoint_unreachable","message":"offline","retryable":true}),
            ),
            1_008,
        );
        assert_eq!(
            state.recent_errors.last().unwrap().code,
            "endpoint_unreachable"
        );
        assert_eq!(state.recent_errors.last().unwrap().message, "offline");

        // Unknown events are ignored but advance the watermark and appear as activity.
        let before = state.clone();
        assert!(!state.apply_wire_event(&event(13, "future.event", json!({"x":1})), 1_009));
        assert_eq!(state.last_event_id, 13);
        assert_eq!(state.entries, before.entries);
        assert_eq!(state.conflicts, before.conflicts);
        assert_eq!(state.recent_events.len(), 9);
    }

    #[test]
    fn catalog_updated_patches_known_entry_and_ignores_unknown_path() {
        let mut state = GuiState::initial(None, 50);
        state.apply_snapshot(
            snapshot(vec![entry("a.txt", EntryState::Downloaded)]),
            1_000,
        );
        state.apply_wire_event(
            &event(
                5,
                "catalog.updated",
                json!({"relative_path":"a.txt","record_id":"rec-2","sha256":"new","size":44}),
            ),
            1_001,
        );
        assert_eq!(state.entries[0].record_id, "rec-2");
        assert_eq!(state.entries[0].sha256, "new");
        assert_eq!(state.entries[0].size, 44);
        state.apply_wire_event(
            &event(
                6,
                "catalog.updated",
                json!({"relative_path":"missing.txt","record_id":"x"}),
            ),
            1_002,
        );
        assert_eq!(state.entries.len(), 1);
    }

    #[test]
    fn conflict_detected_adds_conflict_and_transfer_events_track_progress() {
        let mut state = GuiState::initial(None, 50);
        state.apply_snapshot(
            snapshot(vec![entry("a.txt", EntryState::Downloaded)]),
            1_000,
        );
        // Existing snapshot transfer matched by path+direction keeps its real id.
        state.apply_wire_event(
            &event(
                5,
                "transfer.progress",
                json!({"path":"a.txt","direction":"download","bytes_done":5,"bytes_total":10,"state":"active"}),
            ),
            1_001,
        );
        assert_eq!(state.transfers.len(), 1);
        assert_eq!(state.transfers[0].id, "tr-1");
        assert_eq!(state.transfers[0].bytes_done, 5);

        // New transfer gets an ephemeral event id.
        state.apply_wire_event(
            &event(
                6,
                "transfer.started",
                json!({"path":"c.txt","direction":"upload","bytes_done":0,"bytes_total":20,"state":"active"}),
            ),
            1_002,
        );
        assert_eq!(state.transfers.len(), 2);
        assert_eq!(state.transfers[1].id, "event-6");
        assert_eq!(state.transfers[1].direction, TransferDirection::Upload);

        // transfer.failed removes it and records an error when a message is present.
        state.apply_wire_event(
            &event(
                7,
                "transfer.failed",
                json!({"path":"c.txt","direction":"upload","state":"failed","error":"boom"}),
            ),
            1_003,
        );
        assert_eq!(state.transfers.len(), 1);
        assert_eq!(state.recent_errors.last().unwrap().message, "boom");

        state.apply_wire_event(
            &event(
                8,
                "transfer.completed",
                json!({"path":"a.txt","direction":"download","state":"completed"}),
            ),
            1_004,
        );
        assert!(state.transfers.is_empty());

        state.apply_wire_event(
            &event(9, "conflict.detected", json!({"relative_path":"a.txt"})),
            1_005,
        );
        assert!(state.conflicts.iter().any(|c| c.relative_path == "a.txt"));
        // Duplicate detection does not duplicate rows.
        state.apply_wire_event(
            &event(10, "conflict.detected", json!({"relative_path":"a.txt"})),
            1_006,
        );
        assert_eq!(
            state
                .conflicts
                .iter()
                .filter(|c| c.relative_path == "a.txt")
                .count(),
            1
        );
    }

    #[test]
    fn six_state_mapping_is_complete_accessible_and_unique() {
        let mut wires = Vec::new();
        let mut labels = Vec::new();
        let mut tones = Vec::new();
        for state in anyshare_core::contract::ALL_ENTRY_STATES {
            let meta = entry_state_meta(state);
            assert_eq!(meta.state, state);
            assert!(!meta.label.is_empty());
            assert!(!meta.description.is_empty());
            assert!(!meta.glyph.is_empty());
            let wire = serde_json::to_value(state).unwrap();
            assert_eq!(wire.as_str(), Some(meta.wire));
            wires.push(meta.wire);
            labels.push(meta.label);
            tones.push(meta.tone);
        }
        wires.sort_unstable();
        wires.dedup();
        labels.sort_unstable();
        labels.dedup();
        tones.sort_unstable_by_key(|tone| format!("{tone:?}"));
        tones.dedup();
        assert_eq!(wires.len(), 6);
        assert_eq!(labels.len(), 6);
        assert_eq!(tones.len(), 6, "each state has a distinct tone");
        assert_eq!(ENTRY_STATE_META.len(), 6);

        let entries = vec![
            entry("1", EntryState::OnlineOnly),
            entry("2", EntryState::Downloaded),
            entry("3", EntryState::Downloaded),
            entry("4", EntryState::Conflict),
        ];
        assert_eq!(count_entry_states(&entries), [1, 0, 2, 0, 0, 1]);
    }

    #[test]
    fn degraded_link_preserves_last_catalog_and_cache_watermark() {
        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join("catalog-cache.json");
        let cache = CachedCatalog::new(
            900,
            4,
            "/sync",
            vec![entry("cached.txt", EntryState::AlwaysKeep)],
            vec![],
        );
        crate::cache::save_cache(&cache_path, &cache).unwrap();
        let loaded = crate::cache::load_cache(&cache_path).unwrap();
        let mut state = GuiState::initial(Some(&loaded), 1_000);
        assert!(state.cached);
        assert!(state.link.cached);
        assert_eq!(state.last_synced_at, Some(900));
        assert_eq!(state.entries.len(), 1);
        assert_eq!(state.sync_root, "/sync");

        state.mark_degraded(
            Some("unauthorized".into()),
            "Token was rejected".into(),
            2,
            Some(2_000),
        );
        assert_eq!(state.link.phase, LinkPhase::Degraded);
        assert!(state.link.cached);
        assert_eq!(state.link.last_synced_at, Some(900));
        assert_eq!(
            state.entries.len(),
            1,
            "degradation never drops the catalog"
        );
        assert_eq!(state.sync_root, "/sync", "sync root is never cleared");

        // A live snapshot recovers, clears cached flag, and refreshes watermark.
        state.apply_snapshot(
            snapshot(vec![entry("live.txt", EntryState::Downloaded)]),
            2_000,
        );
        assert!(!state.cached);
        assert_eq!(state.link.phase, LinkPhase::Online);
        assert_eq!(state.link.last_synced_at, Some(2_000));
        assert_eq!(state.last_synced_at, Some(2_000));

        let written = state.cached_catalog(2_000);
        assert_eq!(written.saved_at, 2_000);
        assert_eq!(written.entries[0].relative_path, "live.txt");
        assert_eq!(written.last_event_id, 4);
    }

    #[test]
    fn live_snapshot_data_is_preserved_when_links_degrades() {
        let mut state = GuiState::initial(None, 50);
        state.apply_snapshot(
            snapshot(vec![entry("a.txt", EntryState::Downloaded)]),
            1_000,
        );
        state.mark_degraded(
            Some("core_unavailable".into()),
            "core went away".into(),
            1,
            Some(500),
        );
        assert_eq!(state.link.phase, LinkPhase::Degraded);
        assert_eq!(state.entries.len(), 1);
        assert_eq!(state.last_synced_at, Some(1_000));
        assert!(
            !state.cached,
            "entries were live-confirmed before disconnect"
        );
        assert_eq!(state.link.last_synced_at, Some(1_000));
    }

    #[test]
    fn recent_events_and_errors_are_bounded() {
        let mut state = GuiState::initial(None, 50);
        for id in 1..=60 {
            state.apply_wire_event(
                &event(
                    id,
                    "error.raised",
                    json!({"code":"c","message":format!("m{id}")}),
                ),
                id,
            );
        }
        assert_eq!(state.recent_events.len(), MAX_RECENT_EVENTS);
        assert_eq!(state.recent_errors.len(), MAX_RECENT_ERRORS);
        assert_eq!(state.recent_errors.last().unwrap().message, "m60");
    }

    #[test]
    fn retry_backoff_doubles_and_caps() {
        assert_eq!(retry_delay_ms(0), 500);
        assert_eq!(retry_delay_ms(1), 1_000);
        assert_eq!(retry_delay_ms(2), 2_000);
        assert_eq!(retry_delay_ms(3), 4_000);
        assert_eq!(retry_delay_ms(4), 8_000);
        assert_eq!(retry_delay_ms(5), 15_000);
        assert_eq!(retry_delay_ms(50), 15_000);
    }

    #[test]
    fn health_status_is_available_for_client_parsing() {
        let health = anyshare_core::contract::HealthResponse {
            status: HealthStatus::Ok,
            core_version: "0.1.0".into(),
            contract_version: "1.0".into(),
        };
        let value = serde_json::to_value(&health).unwrap();
        assert_eq!(value["status"], "ok");
        assert_eq!(value["contract_version"], "1.0");
    }
}
