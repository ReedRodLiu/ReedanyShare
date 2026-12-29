//! Connection engine shared by Tauri commands, the tray, and the webview.
//!
//! The engine owns the only projection of core state (`GuiState`). A single
//! worker thread keeps it in sync with `anyshare-core`:
//!   1. connect-or-launch over contract v1 loopback HTTP,
//!   2. snapshot-first (`GET /state/snapshot` + `GET /settings`),
//!   3. live SSE (`GET /state/events?scope=gui&since=<last_event_id>`) with
//!      reconnect + exponential backoff,
//!   4. snapshot polling fallback when the SSE stream cannot be established.
//!
//! On any failure the last projection is preserved (live-confirmed data or the
//! persisted catalog cache) with a `last_synced_at` watermark; the GUI never
//! mutates business state locally and never deletes the sync root.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use anyshare_core::contract::{
    now_epoch_secs, LoginRequest, LoginResponse, ResolveChoice, ResolveResponse, Settings,
    SettingsUpdate,
};
use serde_json::Value;

use crate::cache::{load_cache, save_cache, CachedCatalog};
use crate::client::{
    token_from_file, CommandError, CoreClient, CoreClientError, CoreLocation, SseConnection,
};
use crate::model::{retry_delay_ms, should_apply_event, GuiState, LinkPhase};
use crate::sse::WireEvent;

/// Emitter invoked with a fresh state clone whenever the projection changes.
pub type Emitter = Box<dyn Fn(&GuiState) + Send + Sync>;

#[derive(Debug, Clone)]
pub struct EngineOptions {
    /// Spawn `anyshare-core daemon` when no daemon answers.
    pub auto_launch: bool,
    /// Snapshot polling interval used when the SSE stream is unavailable.
    pub poll_interval: Duration,
    /// Worker wait slice; bounds command latency and event emit rate.
    pub slice: Duration,
    /// An SSE stream silent (no bytes, not even keep-alives) for this long is
    /// treated as dead and reconnected.
    pub idle_timeout: Duration,
    /// Minimum spacing of event-driven cache rewrites.
    pub cache_write_interval: Duration,
}

impl Default for EngineOptions {
    fn default() -> Self {
        let auto_launch = std::env::var("ANYSHARE_GUI_NO_AUTOLAUNCH").as_deref() != Ok("1");
        Self {
            auto_launch,
            poll_interval: Duration::from_secs(30),
            slice: Duration::from_millis(100),
            idle_timeout: Duration::from_secs(45),
            cache_write_interval: Duration::from_secs(2),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WorkerCommand {
    /// Refresh from a fresh snapshot (manual refresh, post-command resync).
    Wake,
    /// Drop the current stream and reconnect (user retry or command saw the
    /// core go away).
    Reconnect,
}

struct EngineInner {
    state: Mutex<GuiState>,
    cache_path: PathBuf,
    location: Mutex<CoreLocation>,
    client: Mutex<Option<CoreClient>>,
    emitter: Emitter,
    commands: Mutex<Option<Sender<WorkerCommand>>>,
    auto_launch: AtomicBool,
    shutdown: AtomicBool,
    options: EngineOptions,
    last_cache_write: Mutex<Option<Instant>>,
}

impl EngineInner {
    fn send(&self, command: WorkerCommand) {
        if let Some(sender) = self.commands.lock().unwrap().as_ref() {
            let _ = sender.send(command);
        }
    }

    fn emit_now(&self) {
        let state = self.state.lock().unwrap().clone();
        (self.emitter)(&state);
    }

    fn persist_now(&self, cache: &CachedCatalog) {
        if let Some(parent) = self.cache_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = save_cache(&self.cache_path, cache);
        *self.last_cache_write.lock().unwrap() = Some(Instant::now());
    }

    fn persist_throttled(&self, cache: &CachedCatalog) {
        let should_write = match *self.last_cache_write.lock().unwrap() {
            Some(last) => last.elapsed() >= self.options.cache_write_interval,
            None => true,
        };
        if should_write {
            self.persist_now(cache);
        }
    }

    fn set_connecting(&self) {
        self.state.lock().unwrap().mark_connecting();
    }

    fn set_polling(&self, polling: bool, reason: Option<String>) {
        self.state
            .lock()
            .unwrap()
            .set_polling_fallback(polling, reason);
        self.emit_now();
    }

    /// Snapshot-first refresh: replaces the projection with a live snapshot
    /// (plus `/settings`) and persists the catalog cache with a fresh
    /// watermark.
    fn apply_live_snapshot(&self, client: &CoreClient) -> Result<(), CoreClientError> {
        let snapshot = client.snapshot()?;
        let settings = client.settings().ok();
        let now = now_epoch_secs();
        let cache = {
            let mut state = self.state.lock().unwrap();
            state.apply_snapshot(snapshot, now);
            if let Some(settings) = settings {
                state.sync_root = settings.sync_root.clone();
                state.settings = Some(settings);
            }
            state.cached_catalog(now)
        };
        self.persist_now(&cache);
        self.emit_now();
        Ok(())
    }

    /// Applies a batch of live events, skipping replay duplicates by id.
    fn apply_events(&self, events: &[WireEvent]) -> bool {
        let now = now_epoch_secs();
        let (touched, cache) = {
            let mut state = self.state.lock().unwrap();
            let mut touched = false;
            for event in events {
                if !should_apply_event(event.id, state.last_event_id) {
                    continue;
                }
                state.apply_wire_event(event, now);
                touched = true;
            }
            if touched {
                state.last_synced_at = Some(now);
                state.link.last_synced_at = Some(now);
            }
            (
                touched,
                state.cached_catalog(state.last_synced_at.unwrap_or(now)),
            )
        };
        if touched {
            self.persist_throttled(&cache);
            self.emit_now();
        }
        touched
    }

    /// Records a degraded link while preserving the last projection and cache.
    /// Returns false when the worker should stop.
    fn on_failure(
        &self,
        rx: &Receiver<WorkerCommand>,
        error: &CoreClientError,
        attempt: &mut u32,
    ) -> bool {
        let delay_ms = retry_delay_ms(*attempt);
        let code = error.code();
        let reason = error.message();
        let cache = {
            let mut state = self.state.lock().unwrap();
            state.mark_degraded(Some(code), reason, *attempt, Some(delay_ms));
            state
                .last_synced_at
                .map(|saved_at| state.cached_catalog(saved_at))
        };
        if let Some(cache) = cache {
            self.persist_throttled(&cache);
        }
        self.emit_now();
        *attempt = attempt.saturating_add(1);
        let deadline = Instant::now() + Duration::from_millis(delay_ms);
        loop {
            if self.shutdown.load(Ordering::SeqCst) {
                return false;
            }
            let now = Instant::now();
            if now >= deadline {
                return true;
            }
            let wait = deadline
                .saturating_duration_since(now)
                .min(self.options.slice);
            match rx.recv_timeout(wait) {
                Ok(WorkerCommand::Reconnect) | Ok(WorkerCommand::Wake) => {
                    *attempt = 0;
                    return true;
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return false,
            }
        }
    }

    fn try_open_stream(&self, client: &CoreClient) -> Result<SseConnection, CoreClientError> {
        let since = self.state.lock().unwrap().last_event_id;
        let token = token_from_file(client.token_file());
        SseConnection::connect(
            client.base_url(),
            token.as_deref(),
            since,
            self.options.idle_timeout,
        )
    }

    fn stream_session(&self, client: &CoreClient, rx: &Receiver<WorkerCommand>) -> SessionExit {
        let slice = self.options.slice;
        let mut sse: Option<SseConnection> = None;
        let mut last_activity = Instant::now();
        loop {
            if self.shutdown.load(Ordering::SeqCst) {
                return SessionExit::Shutdown;
            }
            if let Some(connection) = sse.as_mut() {
                match connection.read_slice(slice) {
                    Ok(Some(events)) => {
                        last_activity = Instant::now();
                        self.apply_events(&events);
                    }
                    Ok(None) => {
                        if last_activity.elapsed() >= self.options.idle_timeout {
                            return SessionExit::Failed(CoreClientError::Unavailable(
                                "event stream idle timeout".into(),
                            ));
                        }
                    }
                    Err(error) => return SessionExit::Failed(error),
                }
                while let Ok(command) = rx.try_recv() {
                    match self.dispatch_command(command, client, &mut sse, &mut last_activity) {
                        CommandOutcome::Continue => {}
                        CommandOutcome::Failed(error) => return SessionExit::Failed(error),
                    }
                }
            } else {
                match self.try_open_stream(client) {
                    Ok(connection) => {
                        sse = Some(connection);
                        last_activity = Instant::now();
                        if self.state.lock().unwrap().link.polling_fallback {
                            self.set_polling(false, None);
                        }
                    }
                    Err(error) if error.is_unauthorized() => {
                        return SessionExit::Failed(error);
                    }
                    Err(error) => {
                        if let Some(exit) =
                            self.polling_loop(client, rx, &mut sse, &mut last_activity, &error)
                        {
                            return exit;
                        }
                    }
                }
            }
        }
    }

    fn dispatch_command(
        &self,
        command: WorkerCommand,
        client: &CoreClient,
        sse: &mut Option<SseConnection>,
        last_activity: &mut Instant,
    ) -> CommandOutcome {
        match command {
            WorkerCommand::Wake => match self.apply_live_snapshot(client) {
                Ok(()) => {
                    *last_activity = Instant::now();
                    CommandOutcome::Continue
                }
                Err(error) => CommandOutcome::Failed(error),
            },
            WorkerCommand::Reconnect => {
                *sse = None;
                CommandOutcome::Failed(CoreClientError::Unavailable("reconnecting to core".into()))
            }
        }
    }

    /// When the SSE stream cannot be established, refresh from snapshots every
    /// `poll_interval` and retry the stream on each poll tick.
    fn polling_loop(
        &self,
        client: &CoreClient,
        rx: &Receiver<WorkerCommand>,
        sse: &mut Option<SseConnection>,
        last_activity: &mut Instant,
        connect_error: &CoreClientError,
    ) -> Option<SessionExit> {
        let reason = format!(
            "Live event stream unavailable ({}); refreshing from snapshots every {}s",
            connect_error.message(),
            self.options.poll_interval.as_secs().max(1)
        );
        self.set_polling(true, Some(reason.clone()));
        let mut last_poll = Instant::now();
        loop {
            if self.shutdown.load(Ordering::SeqCst) {
                return Some(SessionExit::Shutdown);
            }
            let mut wake = false;
            let mut reconnect = false;
            match rx.recv_timeout(self.options.slice) {
                Ok(WorkerCommand::Wake) => wake = true,
                Ok(WorkerCommand::Reconnect) => reconnect = true,
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return Some(SessionExit::Shutdown),
            }
            let poll_due = last_poll.elapsed() >= self.options.poll_interval;
            if reconnect || poll_due {
                match self.try_open_stream(client) {
                    Ok(connection) => {
                        *sse = Some(connection);
                        *last_activity = Instant::now();
                        self.set_polling(false, None);
                        return None;
                    }
                    Err(error) if error.is_unauthorized() => {
                        return Some(SessionExit::Failed(error));
                    }
                    Err(_) => {
                        if let Err(error) = self.apply_live_snapshot(client) {
                            return Some(SessionExit::Failed(error));
                        }
                        last_poll = Instant::now();
                        self.set_polling(true, Some(reason.clone()));
                    }
                }
            } else if wake {
                if let Err(error) = self.apply_live_snapshot(client) {
                    return Some(SessionExit::Failed(error));
                }
                last_poll = Instant::now();
                self.set_polling(true, Some(reason.clone()));
            }
        }
    }
}

enum CommandOutcome {
    Continue,
    Failed(CoreClientError),
}

enum SessionExit {
    Shutdown,
    Failed(CoreClientError),
}

fn worker_main(inner: Arc<EngineInner>, rx: Receiver<WorkerCommand>) {
    let mut attempt: u32 = 0;
    'outer: loop {
        if inner.shutdown.load(Ordering::SeqCst) {
            break;
        }
        // Any queued command (refresh/reconnect) means "try now".
        while rx.try_recv().is_ok() {
            attempt = 0;
        }
        inner.set_connecting();
        inner.emit_now();
        let location = inner.location.lock().unwrap().clone();
        let connected = match location.connect_or_launch(inner.auto_launch.load(Ordering::SeqCst)) {
            Ok(connected) => connected,
            Err(error) => {
                *inner.client.lock().unwrap() = None;
                if !inner.on_failure(&rx, &error, &mut attempt) {
                    break 'outer;
                }
                continue 'outer;
            }
        };
        let client = connected.client.clone();
        // Publish the connected client before the online snapshot is emitted so
        // a command that reacts to the online projection never observes a
        // "not connected" race against the worker thread.
        *inner.client.lock().unwrap() = Some(client.clone());
        if let Err(error) = inner.apply_live_snapshot(&client) {
            *inner.client.lock().unwrap() = None;
            if !inner.on_failure(&rx, &error, &mut attempt) {
                break 'outer;
            }
            continue 'outer;
        }
        attempt = 0;
        match inner.stream_session(&client, &rx) {
            SessionExit::Shutdown => break 'outer,
            SessionExit::Failed(error) => {
                // Degraded links are read-only: drop the command client before
                // publishing the degraded projection so cached state can never
                // be mutated through a stale connection.
                *inner.client.lock().unwrap() = None;
                if !inner.on_failure(&rx, &error, &mut attempt) {
                    break 'outer;
                }
            }
        }
    }
}

/// GUI backend engine handle. Shared as `Arc<Engine>` between Tauri commands,
/// the tray, and the webview event emitter.
pub struct Engine {
    inner: Arc<EngineInner>,
}

impl Engine {
    pub fn start(
        location: CoreLocation,
        cache_path: PathBuf,
        emitter: Emitter,
        options: EngineOptions,
    ) -> Self {
        let cached = load_cache(&cache_path);
        let mut initial = GuiState::initial(cached.as_ref(), now_epoch_secs());
        if let Some(cache) = &cached {
            initial.cache_saved_at = Some(cache.saved_at);
        }
        let auto_launch = options.auto_launch;
        let inner = Arc::new(EngineInner {
            state: Mutex::new(initial),
            cache_path,
            location: Mutex::new(location),
            client: Mutex::new(None),
            emitter,
            commands: Mutex::new(None),
            auto_launch: AtomicBool::new(auto_launch),
            shutdown: AtomicBool::new(false),
            options,
            last_cache_write: Mutex::new(None),
        });
        let (sender, receiver) = mpsc::channel();
        *inner.commands.lock().unwrap() = Some(sender);
        let worker_inner = Arc::clone(&inner);
        let _ = thread::Builder::new()
            .name("gui-core-link".into())
            .spawn(move || worker_main(worker_inner, receiver));
        Self { inner }
    }

    /// Current projection for snapshot-first frontend bootstrap.
    pub fn snapshot(&self) -> GuiState {
        self.inner.state.lock().unwrap().clone()
    }

    /// Ask the worker for a fresh snapshot (non-blocking).
    pub fn refresh(&self) {
        self.inner.send(WorkerCommand::Wake);
    }

    /// Ask the worker to drop its stream and reconnect (non-blocking).
    pub fn reconnect(&self) {
        self.inner.send(WorkerCommand::Reconnect);
    }

    pub fn cache_path(&self) -> &PathBuf {
        &self.inner.cache_path
    }

    fn client(&self) -> Result<CoreClient, CommandError> {
        self.inner
            .client
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(CommandError::not_connected)
    }

    /// Runs a contract request against the connected core. If the core has
    /// gone away, nudges the worker to reconnect. A rejected request (401 on
    /// `/login`, 4xx validation, ...) is surfaced as-is without degrading the
    /// link: only the worker's own connection health changes the link state.
    fn with_client<T>(
        &self,
        request: impl FnOnce(&CoreClient) -> Result<T, CoreClientError>,
    ) -> Result<T, CommandError> {
        let client = self.client()?;
        match request(&client) {
            Ok(value) => Ok(value),
            Err(error) => {
                if error.is_unavailable() {
                    self.inner.send(WorkerCommand::Reconnect);
                }
                Err(error.into())
            }
        }
    }

    fn request_refresh(&self) {
        self.inner.send(WorkerCommand::Wake);
    }

    pub fn login(
        &self,
        username: &str,
        password: &str,
        probe_root: bool,
        remember_password: bool,
    ) -> Result<LoginResponse, CommandError> {
        let request = LoginRequest {
            username: username.trim().to_string(),
            password: password.to_string(),
            probe_root,
            remember_password,
            server_url: None,
            auth_mode: None,
        };
        let response = self.with_client(|client| client.login(&request))?;
        if response.authenticated {
            {
                let mut state = self.inner.state.lock().unwrap();
                state.account.authenticated = true;
                state.account.configured = true;
                if let Some(resolved_name) = response
                    .username
                    .clone()
                    .filter(|value| !value.trim().is_empty())
                    .or_else(|| (!request.username.is_empty()).then(|| request.username.clone()))
                {
                    state.account.username = Some(resolved_name);
                }
            }
            self.inner.emit_now();
        }
        self.request_refresh();
        Ok(response)
    }

    pub fn logout(&self) -> Result<Value, CommandError> {
        let response = self.with_client(|client| client.logout())?;
        {
            let mut state = self.inner.state.lock().unwrap();
            state.account.authenticated = false;
        }
        self.inner.emit_now();
        self.request_refresh();
        Ok(response)
    }

    pub fn onboarding_state(&self) -> Result<Value, CommandError> {
        self.with_client(|client| client.onboarding_state())
    }

    pub fn onboarding_ack_notice(&self, version: u64) -> Result<Value, CommandError> {
        self.with_client(|client| client.onboarding_ack_notice(version))
    }

    pub fn server_probe(&self, server_url: &str) -> Result<Value, CommandError> {
        self.with_client(|client| client.server_probe(server_url))
    }

    pub fn server_trust(
        &self,
        server_url: &str,
        expected_sha256: &str,
        update_existing: bool,
    ) -> Result<Value, CommandError> {
        let response = self.with_client(|client| {
            client.server_trust(server_url, expected_sha256, update_existing)
        })?;
        self.request_refresh();
        Ok(response)
    }

    pub fn server_certificate(&self) -> Result<Value, CommandError> {
        self.with_client(|client| client.server_certificate())
    }

    pub fn libraries(&self) -> Result<Value, CommandError> {
        self.with_client(|client| client.libraries())
    }

    pub fn folders(&self, parent_docid: &str) -> Result<Value, CommandError> {
        self.with_client(|client| client.folders(parent_docid))
    }

    pub fn probe_sync_root(&self, parent_docid: &str, name: &str) -> Result<Value, CommandError> {
        self.with_client(|client| client.probe_sync_root(parent_docid, name))
    }

    pub fn probe_sync_root_by_docid(&self, docid: &str) -> Result<Value, CommandError> {
        self.with_client(|client| client.probe_sync_root_by_docid(docid))
    }

    pub fn create_sync_root(&self, parent_docid: &str, name: &str) -> Result<Value, CommandError> {
        let response = self.with_client(|client| client.create_sync_root(parent_docid, name))?;
        self.request_refresh();
        Ok(response)
    }

    pub fn bind_sync_root(&self, docid: &str, expected_mode: &str) -> Result<Value, CommandError> {
        let response = self.with_client(|client| client.bind_sync_root(docid, expected_mode))?;
        self.request_refresh();
        Ok(response)
    }

    pub fn resolve_conflict(
        &self,
        relative_path: &str,
        choice: ResolveChoice,
    ) -> Result<ResolveResponse, CommandError> {
        let response = self.with_client(|client| client.resolve_conflict(relative_path, choice))?;
        self.request_refresh();
        Ok(response)
    }

    pub fn update_settings(&self, update: SettingsUpdate) -> Result<Settings, CommandError> {
        let settings = self.with_client(|client| client.update_settings(&update))?;
        self.request_refresh();
        Ok(settings)
    }

    pub fn pause(&self) -> Result<Value, CommandError> {
        let response = self.with_client(|client| client.pause())?;
        self.request_refresh();
        Ok(response)
    }

    pub fn resume(&self) -> Result<Value, CommandError> {
        let response = self.with_client(|client| client.resume())?;
        self.request_refresh();
        Ok(response)
    }

    /// Pause ↔ resume convenience used by the tray. Returns the requested
    /// paused flag.
    pub fn toggle_pause(&self) -> Result<bool, CommandError> {
        let paused = self.snapshot().paused;
        if paused {
            self.resume()?;
            Ok(false)
        } else {
            self.pause()?;
            Ok(true)
        }
    }

    pub fn cancel_transfer(&self, id: &str) -> Result<Value, CommandError> {
        let response = self.with_client(|client| client.cancel_transfer(id))?;
        self.request_refresh();
        Ok(response)
    }

    pub fn diagnostics(&self) -> Result<Value, CommandError> {
        self.with_client(|client| client.diagnostics())
    }

    /// Snapshot of the discovery location for updater exit-wait checks.
    pub fn core_location(&self) -> CoreLocation {
        self.inner.location.lock().unwrap().clone()
    }

    /// Stops the core daemon for an in-place app update. Suppresses the
    /// worker's auto-launch before sending `POST /shutdown` so a reconnect
    /// cannot spawn a replacement daemon while the bundle is being replaced.
    /// A core that is already unreachable counts as stopped.
    pub fn shutdown_core_for_update(&self) -> Result<CoreShutdownOutcome, CommandError> {
        let auto_launch_was_enabled = self.inner.auto_launch.swap(false, Ordering::SeqCst);
        let client = self.inner.client.lock().unwrap().clone();
        let Some(client) = client else {
            return Ok(CoreShutdownOutcome {
                accepted: false,
                auto_launch_was_enabled,
            });
        };
        match client.shutdown() {
            Ok(response) if response.shutting_down => Ok(CoreShutdownOutcome {
                accepted: true,
                auto_launch_was_enabled,
            }),
            Ok(_) => {
                self.inner
                    .auto_launch
                    .store(auto_launch_was_enabled, Ordering::SeqCst);
                Err(CommandError::new(
                    "shutdown_rejected",
                    "anyShare core did not accept the shutdown request.",
                ))
            }
            Err(error) if error.is_unavailable() => Ok(CoreShutdownOutcome {
                accepted: false,
                auto_launch_was_enabled,
            }),
            Err(error) => {
                self.inner
                    .auto_launch
                    .store(auto_launch_was_enabled, Ordering::SeqCst);
                Err(error.into())
            }
        }
    }

    /// Restores auto-launch and reconnects after an update install failed
    /// (the core was stopped, but the new bundle could not be installed).
    pub fn restore_core_after_failed_update(&self, auto_launch_was_enabled: bool) {
        self.inner
            .auto_launch
            .store(auto_launch_was_enabled, Ordering::SeqCst);
        self.inner.send(WorkerCommand::Reconnect);
    }
}

/// Outcome of asking the core to shut down for an update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoreShutdownOutcome {
    /// True when a connected core acknowledged `POST /shutdown` with 202 and
    /// must be waited out; false when no core was attached / already gone.
    pub accepted: bool,
    /// Previous auto-launch setting to restore if the install fails.
    pub auto_launch_was_enabled: bool,
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.inner.shutdown.store(true, Ordering::SeqCst);
        self.inner.send(WorkerCommand::Wake);
    }
}

/// True when the link is currently degraded (used by tests and tray).
pub fn is_degraded(state: &GuiState) -> bool {
    state.link.phase == LinkPhase::Degraded
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::CoreLocation;
    use crate::model::count_entry_states;
    use crate::test_support::{
        write_error, write_json, write_sse_event, write_sse_head, MockRequest, MockServer,
    };
    use anyshare_core::contract::{
        AccountResponse, CatalogConflict, CatalogEntry, ConnectionState, EntryState,
        SnapshotResponse,
    };
    use serde_json::json;
    use std::io::Write;
    use std::net::TcpStream;
    use std::sync::atomic::AtomicUsize;

    fn test_options() -> EngineOptions {
        EngineOptions {
            auto_launch: false,
            poll_interval: Duration::from_millis(120),
            slice: Duration::from_millis(20),
            idle_timeout: Duration::from_secs(2),
            cache_write_interval: Duration::from_millis(0),
        }
    }

    fn entry(path: &str, state: EntryState) -> CatalogEntry {
        CatalogEntry {
            path: format!("/sync/{path}"),
            relative_path: path.to_string(),
            state,
            size: 10,
            record_id: "rec-1".into(),
            pinned: false,
            mtime: 5,
            parent_record_id: None,
            sha256: "abc".into(),
            record_name: "rec-1".into(),
            content_name: "content-1".into(),
        }
    }

    fn snapshot(last_event_id: u64, entries: Vec<CatalogEntry>) -> SnapshotResponse {
        SnapshotResponse {
            last_event_id,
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
            conflicts: Vec::new(),
            transfers: Vec::new(),
            recent_errors: Vec::new(),
        }
    }

    fn options_with_emitter() -> (EngineOptions, Arc<Mutex<Vec<GuiState>>>, Emitter) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let emitter: Emitter = Box::new(move |state| {
            let mut guard = sink.lock().unwrap();
            guard.push(state.clone());
            if guard.len() > 200 {
                let excess = guard.len() - 200;
                guard.drain(..excess);
            }
        });
        (test_options(), seen, emitter)
    }

    fn wait_state(
        engine: &Engine,
        timeout_ms: u64,
        predicate: impl Fn(&GuiState) -> bool,
    ) -> GuiState {
        let start = Instant::now();
        loop {
            let state = engine.snapshot();
            if predicate(&state) {
                return state;
            }
            if start.elapsed() >= Duration::from_millis(timeout_ms) {
                return state;
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn hold_sse_until(stream: &mut TcpStream, stop: &Arc<AtomicBool>) {
        for _ in 0..250 {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            thread::sleep(Duration::from_millis(20));
            if stream.write_all(b": keep-alive\n\n").is_err() {
                break;
            }
        }
    }

    /// Shared handlers for the standard read-only core endpoints.
    fn serve_common(
        request: &MockRequest,
        stream: &mut TcpStream,
        snapshot: &Arc<Mutex<SnapshotResponse>>,
        settings: &Arc<Mutex<Settings>>,
    ) -> bool {
        match (request.method.as_str(), request.path.as_str()) {
            ("GET", "/health") => {
                write_json(
                    stream,
                    200,
                    "OK",
                    &json!({"status": "ok", "core_version": "0.1.0", "contract_version": "1.0"}),
                );
                true
            }
            ("GET", "/account") => {
                write_json(
                    stream,
                    200,
                    "OK",
                    &json!({"authenticated": true, "configured": true, "username": "alice"}),
                );
                true
            }
            ("GET", "/state/snapshot") => {
                let value = serde_json::to_value(&*snapshot.lock().unwrap()).unwrap();
                write_json(stream, 200, "OK", &value);
                true
            }
            ("GET", "/settings") => {
                let value = serde_json::to_value(&*settings.lock().unwrap()).unwrap();
                write_json(stream, 200, "OK", &value);
                true
            }
            _ => false,
        }
    }

    #[test]
    fn snapshot_first_then_stream_events_patch_projection_and_persist_cache() {
        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join("config").join("catalog-cache.json");
        let shared = Arc::new(Mutex::new(snapshot(
            4,
            vec![entry("a.txt", EntryState::OnlineOnly)],
        )));
        let settings = Arc::new(Mutex::new(Settings {
            sync_root: "/sync".into(),
            autostart: false,
            catalog_refresh_secs: 30,
        }));
        let stop_sse = Arc::new(AtomicBool::new(false));
        let server = MockServer::start({
            let shared = Arc::clone(&shared);
            let settings = Arc::clone(&settings);
            let stop_sse = Arc::clone(&stop_sse);
            move |request, stream| {
                if serve_common(request, stream, &shared, &settings) {
                    return;
                }
                if request.path.starts_with("/state/events") {
                    write_sse_head(stream, 200);
                    write_sse_event(
                        stream,
                        5,
                        "entry.state_changed",
                        &json!({"relative_path": "a.txt", "state": "downloaded", "size": 42, "record_id": "rec-2"}),
                    );
                    write_sse_event(
                        stream,
                        6,
                        "conflict.detected",
                        &json!({"relative_path": "a.txt"}),
                    );
                    write_sse_event(
                        stream,
                        7,
                        "error.raised",
                        &json!({"code": "endpoint_unreachable", "message": "upstream offline", "retryable": true}),
                    );
                    // Duplicate id 5 must be ignored on replay.
                    write_sse_event(
                        stream,
                        5,
                        "entry.state_changed",
                        &json!({"relative_path": "a.txt", "state": "always_keep"}),
                    );
                    hold_sse_until(stream, &stop_sse);
                    return;
                }
                write_error(stream, 404, "not_found", "unexpected");
            }
        });
        let location =
            CoreLocation::for_tests(dir.path().join("core-data"), Some(server.base_url.clone()));
        let (options, seen, emitter) = options_with_emitter();
        let engine = Engine::start(location, cache_path.clone(), emitter, options);

        let state = wait_state(&engine, 4_000, |state| {
            state.link.phase == LinkPhase::Online
                && state.entries.first().map(|e| e.state) == Some(EntryState::Downloaded)
                && state.conflicts.len() == 1
                && !state.recent_errors.is_empty()
                && state.last_event_id == 7
        });
        assert_eq!(state.link.phase, LinkPhase::Online, "{state:?}");
        assert!(!state.cached);
        assert!(!state.link.cached);
        assert!(state.link.last_synced_at.is_some());
        assert_eq!(state.entries[0].size, 42);
        assert_eq!(state.entries[0].record_id, "rec-2");
        assert_eq!(
            state.entries[0].state,
            EntryState::Downloaded,
            "duplicate id 5 was skipped"
        );
        assert_eq!(state.conflicts[0].relative_path, "a.txt");
        assert_eq!(
            state.recent_errors.last().unwrap().code,
            "endpoint_unreachable"
        );
        assert_eq!(
            state.recent_errors.last().unwrap().message,
            "upstream offline"
        );
        assert_eq!(
            count_entry_states(&state.entries),
            [0, 0, 1, 0, 0, 0],
            "six-state counts stay consistent"
        );
        assert!(state.settings.is_some());
        assert!(
            state.last_synced_at.unwrap() >= 1_700_000_000,
            "real epoch seconds"
        );

        // The SSE stream resumed from the snapshot's last_event_id.
        let paths: Vec<String> = server.requests().into_iter().map(|r| r.path).collect();
        assert!(
            paths.iter().any(|p| p == "/state/events?scope=gui&since=4"),
            "paths: {paths:?}"
        );
        assert!(paths.iter().any(|p| p == "/state/snapshot"));
        assert!(paths.iter().any(|p| p == "/settings"));

        // Cache persisted with the post-event projection and watermark.
        let cache = load_cache(&cache_path).expect("cache written");
        assert_eq!(cache.last_event_id, 7);
        assert_eq!(cache.entries[0].state, EntryState::Downloaded);
        assert_eq!(cache.entries[0].record_id, "rec-2");
        assert_eq!(cache.conflicts.len(), 1);
        assert_eq!(cache.saved_at, state.last_synced_at.unwrap());

        // Stop the stream and the listener: the link degrades, nothing is lost.
        stop_sse.store(true, Ordering::SeqCst);
        drop(server);
        let degraded = wait_state(&engine, 4_000, |state| {
            state.link.phase == LinkPhase::Degraded
        });
        assert_eq!(degraded.link.phase, LinkPhase::Degraded, "{degraded:?}");
        assert_eq!(degraded.entries[0].state, EntryState::Downloaded);
        assert_eq!(degraded.entries[0].record_id, "rec-2");
        assert_eq!(degraded.conflicts.len(), 1);
        assert!(!degraded.cached, "data was live-confirmed before the drop");
        assert_eq!(degraded.link.last_synced_at, state.last_synced_at);
        assert_eq!(degraded.link.code.as_deref(), Some("core_unavailable"));
        assert!(degraded.link.reason.is_some());
        assert!(degraded.link.next_retry_in_ms.is_some());
        assert_eq!(degraded.sync_root, "/sync");

        let cache_after = load_cache(&cache_path).expect("cache preserved");
        assert_eq!(cache_after.last_event_id, 7);
        assert_eq!(cache_after.entries[0].state, EntryState::Downloaded);

        // The worker mutates the stored state before invoking the emitter, so
        // an observer of `snapshot()` can briefly precede the emitted copy.
        let start = Instant::now();
        while !seen
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.link.phase == LinkPhase::Degraded)
            && start.elapsed() < Duration::from_secs(2)
        {
            thread::sleep(Duration::from_millis(10));
        }
        let emitted = seen.lock().unwrap().clone();
        assert!(emitted.iter().any(|s| s.link.phase == LinkPhase::Online));
        assert!(emitted.iter().any(|s| s.link.phase == LinkPhase::Degraded));
        drop(engine);
    }

    #[test]
    fn stream_drop_reconnects_with_backoff_and_resyncs_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join("catalog-cache.json");
        let shared = Arc::new(Mutex::new(snapshot(
            5,
            vec![entry("a.txt", EntryState::Downloaded)],
        )));
        let settings = Arc::new(Mutex::new(Settings::default()));
        let snapshot_calls = Arc::new(AtomicUsize::new(0));
        let stream_calls = Arc::new(AtomicUsize::new(0));
        let stop_sse = Arc::new(AtomicBool::new(false));
        let server = MockServer::start({
            let shared = Arc::clone(&shared);
            let settings = Arc::clone(&settings);
            let snapshot_calls = Arc::clone(&snapshot_calls);
            let stream_calls = Arc::clone(&stream_calls);
            let stop_sse = Arc::clone(&stop_sse);
            move |request, stream| {
                if request.path == "/state/snapshot" {
                    let count = snapshot_calls.fetch_add(1, Ordering::SeqCst);
                    let mut snap = shared.lock().unwrap();
                    if count >= 1 {
                        // Second connection observes a newer snapshot.
                        snap.last_event_id = 9;
                        snap.entries[0].state = EntryState::AlwaysKeep;
                    }
                    let value = serde_json::to_value(&*snap).unwrap();
                    drop(snap);
                    write_json(stream, 200, "OK", &value);
                    return;
                }
                if serve_common(request, stream, &shared, &settings) {
                    return;
                }
                if request.path.starts_with("/state/events") {
                    let call = stream_calls.fetch_add(1, Ordering::SeqCst);
                    write_sse_head(stream, 200);
                    if call == 0 {
                        // First stream drops immediately after one event.
                        write_sse_event(
                            stream,
                            6,
                            "entry.state_changed",
                            &json!({"relative_path": "a.txt", "state": "pending_upload"}),
                        );
                        return;
                    }
                    hold_sse_until(stream, &stop_sse);
                    return;
                }
                write_error(stream, 404, "not_found", "unexpected");
            }
        });
        let location =
            CoreLocation::for_tests(dir.path().join("core-data"), Some(server.base_url.clone()));
        let (options, seen, emitter) = options_with_emitter();
        let engine = Engine::start(location, cache_path, emitter, options);

        let state = wait_state(&engine, 5_000, |state| {
            state.link.phase == LinkPhase::Online
                && state.last_event_id == 9
                && state.entries.first().map(|e| e.state) == Some(EntryState::AlwaysKeep)
                && snapshot_calls.load(Ordering::SeqCst) >= 2
                && stream_calls.load(Ordering::SeqCst) >= 2
        });
        assert_eq!(state.link.phase, LinkPhase::Online, "{state:?}");
        assert_eq!(state.entries[0].state, EntryState::AlwaysKeep);
        assert_eq!(state.last_event_id, 9);
        assert!(state.settings.is_some());
        assert!(!state.cached);

        let requests = server.requests();
        let event_paths: Vec<&str> = requests
            .iter()
            .filter(|r| r.path.starts_with("/state/events"))
            .map(|r| r.path.as_str())
            .collect();
        assert_eq!(event_paths[0], "/state/events?scope=gui&since=5");
        assert_eq!(event_paths[1], "/state/events?scope=gui&since=9");

        let emitted = seen.lock().unwrap().clone();
        let degraded_index = emitted
            .iter()
            .position(|s| s.link.phase == LinkPhase::Degraded)
            .expect("stream drop surfaces a degraded/retrying state");
        let degraded = &emitted[degraded_index];
        assert_eq!(degraded.link.code.as_deref(), Some("core_unavailable"));
        assert_eq!(degraded.link.retry_attempt, 0);
        assert_eq!(degraded.link.next_retry_in_ms, Some(500));
        assert_eq!(degraded.entries[0].state, EntryState::PendingUpload);
        let recovered = emitted
            .iter()
            .skip(degraded_index)
            .find(|s| s.link.phase == LinkPhase::Online)
            .expect("recovered online state emitted");
        assert_eq!(recovered.last_event_id, 9);
        stop_sse.store(true, Ordering::SeqCst);
        drop(engine);
    }

    #[test]
    fn polling_fallback_when_sse_unavailable_then_resumes_stream() {
        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join("catalog-cache.json");
        let shared = Arc::new(Mutex::new(snapshot(
            4,
            vec![entry("a.txt", EntryState::OnlineOnly)],
        )));
        let settings = Arc::new(Mutex::new(Settings::default()));
        let snapshot_calls = Arc::new(AtomicUsize::new(0));
        let stream_calls = Arc::new(AtomicUsize::new(0));
        let allow_sse = Arc::new(AtomicBool::new(false));
        let stop_sse = Arc::new(AtomicBool::new(false));
        let server = MockServer::start({
            let shared = Arc::clone(&shared);
            let settings = Arc::clone(&settings);
            let snapshot_calls = Arc::clone(&snapshot_calls);
            let stream_calls = Arc::clone(&stream_calls);
            let allow_sse = Arc::clone(&allow_sse);
            let stop_sse = Arc::clone(&stop_sse);
            move |request, stream| {
                if request.path == "/state/snapshot" {
                    let count = snapshot_calls.fetch_add(1, Ordering::SeqCst);
                    let mut snap = shared.lock().unwrap();
                    if count >= 1 {
                        snap.entries[0].state = EntryState::Downloaded;
                    }
                    let value = serde_json::to_value(&*snap).unwrap();
                    drop(snap);
                    write_json(stream, 200, "OK", &value);
                    return;
                }
                if serve_common(request, stream, &shared, &settings) {
                    return;
                }
                if request.path.starts_with("/state/events") {
                    stream_calls.fetch_add(1, Ordering::SeqCst);
                    if !allow_sse.load(Ordering::SeqCst) {
                        write_error(stream, 503, "daemon_starting", "daemon is starting");
                        return;
                    }
                    write_sse_head(stream, 200);
                    write_sse_event(
                        stream,
                        10,
                        "entry.state_changed",
                        &json!({"relative_path": "a.txt", "state": "always_keep"}),
                    );
                    hold_sse_until(stream, &stop_sse);
                    return;
                }
                write_error(stream, 404, "not_found", "unexpected");
            }
        });
        let location =
            CoreLocation::for_tests(dir.path().join("core-data"), Some(server.base_url.clone()));
        let (options, seen, emitter) = options_with_emitter();
        let engine = Engine::start(location, cache_path, emitter, options);

        // First snapshot lands, SSE is 503 -> polling fallback while staying online.
        let fallback = wait_state(&engine, 4_000, |state| {
            state.link.polling_fallback && state.link.phase == LinkPhase::Online
        });
        assert!(fallback.link.polling_fallback, "{fallback:?}");
        assert_eq!(fallback.link.phase, LinkPhase::Online);
        assert_eq!(fallback.entries[0].state, EntryState::OnlineOnly);
        let reason = fallback.link.reason.clone().unwrap_or_default();
        assert!(reason.contains("Live event stream unavailable"), "{reason}");
        assert!(
            reason.contains("daemon is starting"),
            "reason carries the core's error message: {reason}"
        );

        // Next poll tick refreshes the catalog from a snapshot.
        let refreshed = wait_state(&engine, 4_000, |state| {
            state.entries.first().map(|e| e.state) == Some(EntryState::Downloaded)
                && state.link.polling_fallback
        });
        assert_eq!(
            refreshed.entries[0].state,
            EntryState::Downloaded,
            "{refreshed:?}"
        );
        assert!(refreshed.link.polling_fallback);
        assert_eq!(refreshed.link.phase, LinkPhase::Online);
        assert!(snapshot_calls.load(Ordering::SeqCst) >= 2);

        // Once the stream endpoint recovers, the next poll tick upgrades to SSE.
        allow_sse.store(true, Ordering::SeqCst);
        let live = wait_state(&engine, 4_000, |state| {
            !state.link.polling_fallback
                && state.last_event_id == 10
                && state.entries.first().map(|e| e.state) == Some(EntryState::AlwaysKeep)
        });
        assert!(!live.link.polling_fallback, "{live:?}");
        assert_eq!(live.entries[0].state, EntryState::AlwaysKeep);
        assert_eq!(live.last_event_id, 10);
        assert_eq!(live.link.phase, LinkPhase::Online);
        assert!(stream_calls.load(Ordering::SeqCst) >= 3);

        let emitted = seen.lock().unwrap().clone();
        assert!(emitted.iter().any(|s| s.link.polling_fallback));
        assert!(emitted
            .iter()
            .any(|s| !s.link.polling_fallback && s.last_event_id == 10));
        stop_sse.store(true, Ordering::SeqCst);
        drop(engine);
    }

    #[test]
    fn commands_are_request_shaped_refresh_state_and_login_failure_does_not_degrade() {
        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join("catalog-cache.json");
        let mut initial = snapshot(4, vec![entry("a.txt", EntryState::Conflict)]);
        initial.conflicts.push(CatalogConflict {
            relative_path: "a.txt".into(),
            head_record_ids: vec!["h1".into(), "h2".into()],
        });
        let shared = Arc::new(Mutex::new(initial));
        let settings = Arc::new(Mutex::new(Settings {
            sync_root: "/sync-root".into(),
            autostart: false,
            catalog_refresh_secs: 30,
        }));
        let stop_sse = Arc::new(AtomicBool::new(false));
        let server = MockServer::start({
            let shared = Arc::clone(&shared);
            let settings = Arc::clone(&settings);
            let stop_sse = Arc::clone(&stop_sse);
            move |request, stream| {
                if serve_common(request, stream, &shared, &settings) {
                    return;
                }
                let method = request.method.as_str();
                let path = request.path.as_str();
                if method == "POST" && path == "/conflicts/a.txt/resolve" {
                    let body = request.json();
                    let choice = body["choice"].as_str().unwrap_or("").to_string();
                    let mut snap = shared.lock().unwrap();
                    snap.entries[0].state = EntryState::Downloaded;
                    snap.conflicts.clear();
                    snap.last_event_id += 1;
                    drop(snap);
                    write_json(
                        stream,
                        200,
                        "OK",
                        &json!({"path": "a.txt", "choice": choice, "selected_record_id": "local-head", "copies": [], "resolved": true}),
                    );
                    return;
                }
                if method == "PUT" && path == "/settings" {
                    let body = request.json();
                    let mut current = settings.lock().unwrap();
                    if let Some(root) = body.get("sync_root").and_then(Value::as_str) {
                        current.sync_root = root.to_string();
                    }
                    if let Some(autostart) = body.get("autostart").and_then(Value::as_bool) {
                        current.autostart = autostart;
                    }
                    if let Some(secs) = body.get("catalog_refresh_secs").and_then(Value::as_u64) {
                        current.catalog_refresh_secs = secs;
                    }
                    let value = serde_json::to_value(&*current).unwrap();
                    drop(current);
                    write_json(stream, 200, "OK", &value);
                    return;
                }
                if method == "POST" && (path == "/sync/pause" || path == "/sync/resume") {
                    let paused = path.ends_with("/pause");
                    shared.lock().unwrap().paused = paused;
                    write_json(stream, 200, "OK", &json!({"paused": paused}));
                    return;
                }
                if method == "POST" && path == "/login" {
                    let body = request.json();
                    let ok = body["username"] == "alice" && body["password"] == "pw";
                    if ok {
                        write_json(
                            stream,
                            200,
                            "OK",
                            &json!({"authenticated": true, "username": "alice", "root_docid": "root-1", "folder_count": 1, "file_count": 2}),
                        );
                    } else {
                        write_error(
                            stream,
                            401,
                            "unauthorized",
                            "ReedAnyshare credentials were rejected",
                        );
                    }
                    return;
                }
                if method == "POST" && path == "/logout" {
                    write_json(stream, 200, "OK", &json!({"authenticated": false}));
                    return;
                }
                if method == "POST" && path == "/transfers/tr-1/cancel" {
                    write_json(
                        stream,
                        200,
                        "OK",
                        &json!({"id": "tr-1", "cancelled": true, "state": "cancelled"}),
                    );
                    return;
                }
                if method == "GET" && path == "/diagnostics" {
                    write_json(
                        stream,
                        200,
                        "OK",
                        &json!({"core_version": "0.1.0", "contract_version": "1.0", "checks": [{"name": "daemon", "ok": true}]}),
                    );
                    return;
                }
                if path.starts_with("/state/events") {
                    write_sse_head(stream, 200);
                    hold_sse_until(stream, &stop_sse);
                    return;
                }
                write_error(stream, 404, "not_found", "unexpected");
            }
        });
        let location =
            CoreLocation::for_tests(dir.path().join("core-data"), Some(server.base_url.clone()));
        let (options, _seen, emitter) = options_with_emitter();
        let engine = Engine::start(location, cache_path, emitter, options);
        let online = wait_state(&engine, 4_000, |state| {
            state.link.phase == LinkPhase::Online && state.settings.is_some()
        });
        assert_eq!(online.link.phase, LinkPhase::Online, "{online:?}");
        assert_eq!(online.conflicts.len(), 1);
        assert_eq!(online.settings.as_ref().unwrap().sync_root, "/sync-root");

        // Conflict resolution: keep_both, then snapshot-first refresh clears it.
        let resolved = engine
            .resolve_conflict("a.txt", ResolveChoice::KeepBoth)
            .unwrap();
        assert!(resolved.resolved);
        assert_eq!(resolved.choice, ResolveChoice::KeepBoth);
        let after_resolve = wait_state(&engine, 3_000, |state| {
            state.conflicts.is_empty()
                && state.entries.first().map(|e| e.state) == Some(EntryState::Downloaded)
                && state.last_event_id == 5
        });
        assert!(after_resolve.conflicts.is_empty(), "{after_resolve:?}");
        assert_eq!(after_resolve.entries[0].state, EntryState::Downloaded);

        // Settings PUT sends only the changed fields; refresh loads the result.
        let updated = engine
            .update_settings(SettingsUpdate {
                sync_root: None,
                autostart: Some(true),
                catalog_refresh_secs: Some(90),
            })
            .unwrap();
        assert!(updated.autostart);
        assert_eq!(updated.catalog_refresh_secs, 90);
        let after_settings = wait_state(&engine, 3_000, |state| {
            state
                .settings
                .as_ref()
                .map(|s| s.autostart && s.catalog_refresh_secs == 90)
                .unwrap_or(false)
        });
        assert!(
            after_settings.settings.as_ref().unwrap().autostart,
            "{after_settings:?}"
        );
        assert_eq!(
            after_settings.sync_root, "/sync-root",
            "sync_root untouched when not sent"
        );

        // Pause / resume via the tray helper.
        assert!(engine.toggle_pause().unwrap());
        let paused = wait_state(&engine, 3_000, |state| state.paused);
        assert!(paused.paused, "{paused:?}");
        assert!(!engine.toggle_pause().unwrap());
        let resumed = wait_state(&engine, 3_000, |state| !state.paused);
        assert!(!resumed.paused, "{resumed:?}");

        // Login: success returns probe summary and refreshes; failure surfaces
        // the contract error without degrading the link.
        let login = engine.login(" alice ", "pw", true, false).unwrap();
        assert!(login.authenticated);
        assert_eq!(login.root_docid.as_deref(), Some("root-1"));
        let failed = engine.login("alice", "wrong", false, false).unwrap_err();
        assert_eq!(failed.code, "unauthorized");
        assert_eq!(failed.status, Some(401));
        assert_eq!(failed.message, "ReedAnyshare credentials were rejected");
        let after_failed_login =
            wait_state(&engine, 300, |state| state.link.phase == LinkPhase::Online);
        assert_eq!(
            after_failed_login.link.phase,
            LinkPhase::Online,
            "{after_failed_login:?}"
        );
        assert_eq!(after_failed_login.last_event_id, 5);

        // Diagnostics, cancel transfer, logout.
        let diagnostics = engine.diagnostics().unwrap();
        assert_eq!(diagnostics["contract_version"], "1.0");
        assert_eq!(diagnostics["checks"][0]["name"], "daemon");
        let cancelled = engine.cancel_transfer("tr-1").unwrap();
        assert_eq!(cancelled["cancelled"], true);
        let logout = engine.logout().unwrap();
        assert_eq!(logout["authenticated"], false);

        // Manual refresh pulls an out-of-band snapshot change (no SSE event).
        {
            let mut snap = shared.lock().unwrap();
            snap.entries[0].state = EntryState::PendingUpload;
            snap.last_event_id = 12;
        }
        engine.refresh();
        let after_refresh = wait_state(&engine, 3_000, |state| {
            state.last_event_id == 12
                && state.entries.first().map(|e| e.state) == Some(EntryState::PendingUpload)
        });
        assert_eq!(after_refresh.last_event_id, 12, "{after_refresh:?}");
        assert_eq!(after_refresh.entries[0].state, EntryState::PendingUpload);

        let requests = server.requests();
        let resolve_req = requests
            .iter()
            .find(|r| r.path == "/conflicts/a.txt/resolve")
            .expect("resolve request captured");
        assert_eq!(resolve_req.method, "POST");
        assert_eq!(resolve_req.json(), json!({"choice": "keep_both"}));
        let settings_put = requests
            .iter()
            .find(|r| r.method == "PUT" && r.path == "/settings")
            .expect("settings PUT captured");
        assert_eq!(
            settings_put.json(),
            json!({"autostart": true, "catalog_refresh_secs": 90})
        );
        let login_req = requests
            .iter()
            .find(|r| r.method == "POST" && r.path == "/login")
            .expect("login request captured");
        assert_eq!(
            login_req.json(),
            json!({"username": "alice", "password": "pw", "probe_root": true, "remember_password": false})
        );
        assert!(requests.iter().any(|r| r.path == "/sync/pause"));
        assert!(requests.iter().any(|r| r.path == "/sync/resume"));
        stop_sse.store(true, Ordering::SeqCst);
        drop(engine);
    }

    #[test]
    fn initial_cached_catalog_is_presented_when_core_is_absent_and_never_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join("config").join("catalog-cache.json");
        let cached = CachedCatalog::new(
            900,
            3,
            "/cached-root",
            vec![entry("cached.txt", EntryState::AlwaysKeep)],
            vec![CatalogConflict {
                relative_path: "cached.txt".into(),
                head_record_ids: vec!["h1".into(), "h2".into()],
            }],
        );
        save_cache(&cache_path, &cached).unwrap();

        // Point the engine at a definitely-closed port with auto-launch off.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = listener.local_addr().unwrap().port();
        drop(listener);
        let mut location = CoreLocation::for_tests(dir.path().join("core-data"), None);
        location.preferred_port = closed_port;
        location.token_file = dir.path().join("core-data").join("core-token");
        location.port_file = dir.path().join("core-data").join("core-port");

        let (options, seen, emitter) = options_with_emitter();
        let engine = Engine::start(location, cache_path.clone(), emitter, options);
        let initial = engine.snapshot();
        assert!(initial.cached);
        assert_eq!(initial.entries[0].relative_path, "cached.txt");
        assert_eq!(initial.last_synced_at, Some(900));

        let degraded = wait_state(&engine, 4_000, |state| {
            state.link.phase == LinkPhase::Degraded && state.link.retry_attempt >= 1
        });
        assert_eq!(degraded.link.phase, LinkPhase::Degraded, "{degraded:?}");
        assert_eq!(degraded.link.code.as_deref(), Some("core_unavailable"));
        assert!(degraded.link.cached);
        assert!(degraded.cached);
        assert_eq!(degraded.last_synced_at, Some(900));
        assert_eq!(degraded.cache_saved_at, Some(900));
        assert_eq!(degraded.link.last_synced_at, Some(900));
        assert_eq!(degraded.entries.len(), 1);
        assert_eq!(degraded.entries[0].state, EntryState::AlwaysKeep);
        assert_eq!(degraded.conflicts.len(), 1);
        assert_eq!(degraded.sync_root, "/cached-root");
        assert_eq!(degraded.link.retry_attempt, 1);
        assert_eq!(degraded.link.next_retry_in_ms, Some(1_000));
        assert!(degraded.link.reason.is_some());

        // Cache file is untouched semantically: same watermark and catalog.
        let on_disk = load_cache(&cache_path).expect("cache still present");
        assert_eq!(on_disk.saved_at, 900);
        assert_eq!(on_disk.entries.len(), 1);
        assert_eq!(on_disk.entries[0].relative_path, "cached.txt");
        assert_eq!(on_disk.conflicts.len(), 1);

        // Commands report a structured not-connected error instead of panicking.
        let error = engine.login("alice", "pw", false, false).unwrap_err();
        assert_eq!(error.code, "core_unavailable");
        assert!(!error.unauthorized);
        let error = engine.diagnostics().unwrap_err();
        assert_eq!(error.code, "core_unavailable");
        let error = engine
            .resolve_conflict("cached.txt", ResolveChoice::KeepLocal)
            .unwrap_err();
        assert_eq!(error.code, "core_unavailable");

        let emitted = seen.lock().unwrap().clone();
        assert!(emitted
            .iter()
            .any(|s| s.link.phase == LinkPhase::Degraded && s.cached && s.link.cached));
        drop(engine);
    }

    #[test]
    fn rejected_token_degrades_with_unauthorized_code_and_keeps_cached_catalog() {
        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join("catalog-cache.json");
        save_cache(
            &cache_path,
            &CachedCatalog::new(
                900,
                2,
                "/sync",
                vec![entry("cached.txt", EntryState::Downloaded)],
                vec![],
            ),
        )
        .unwrap();
        let account_calls = Arc::new(AtomicUsize::new(0));
        let server = MockServer::start({
            let account_calls = Arc::clone(&account_calls);
            move |request, stream| match request.path.as_str() {
                "/health" => write_json(
                    stream,
                    200,
                    "OK",
                    &json!({"status": "ok", "core_version": "0.1.0", "contract_version": "1.0"}),
                ),
                "/account" => {
                    account_calls.fetch_add(1, Ordering::SeqCst);
                    write_error(stream, 401, "unauthorized", "invalid bearer token")
                }
                _ => write_error(stream, 404, "not_found", "unexpected"),
            }
        });
        let location =
            CoreLocation::for_tests(dir.path().join("core-data"), Some(server.base_url.clone()));
        let (options, _seen, emitter) = options_with_emitter();
        let engine = Engine::start(location, cache_path.clone(), emitter, options);
        let state = wait_state(&engine, 3_000, |state| {
            state.link.phase == LinkPhase::Degraded
        });
        assert_eq!(state.link.phase, LinkPhase::Degraded, "{state:?}");
        assert_eq!(state.link.code.as_deref(), Some("unauthorized"));
        assert_eq!(state.link.reason.as_deref(), Some("invalid bearer token"));
        assert!(state.link.cached);
        assert!(state.cached);
        assert_eq!(state.last_synced_at, Some(900));
        assert_eq!(state.entries[0].relative_path, "cached.txt");
        assert_eq!(state.sync_root, "/sync");
        assert!(
            account_calls.load(Ordering::SeqCst) >= 2,
            "token regeneration retried once"
        );
        let requests = server.requests();
        assert!(requests
            .iter()
            .any(|r| r.path == "/account" && r.header("authorization").is_none()));
        assert!(
            !requests.iter().any(|r| r.path == "/state/snapshot"),
            "never snapshots without a valid token"
        );
        assert!(load_cache(&cache_path).is_some());
        // §7 degraded links are read-only: the command client is dropped, so
        // cached state cannot be mutated through the rejected connection.
        assert!(engine.inner.client.lock().unwrap().is_none());
        let error = engine.pause().unwrap_err();
        assert_eq!(error.code, "core_unavailable", "{error:?}");
        drop(engine);
    }

    #[test]
    fn should_apply_event_skips_replays_but_keeps_idless_events() {
        assert!(should_apply_event(5, 4));
        assert!(!should_apply_event(4, 4));
        assert!(!should_apply_event(3, 4));
        assert!(should_apply_event(0, 4));
        let mut state = GuiState::initial(None, 0);
        state.last_event_id = 4;
        let event = WireEvent {
            id: 4,
            event_type: "entry.state_changed".into(),
            timestamp: 1,
            data: json!({"relative_path": "x", "state": "downloaded"}),
        };
        assert!(!should_apply_event(event.id, state.last_event_id));
    }

    #[test]
    fn login_and_logout_update_account_state_without_waiting_for_refresh() {
        let dir = tempfile::tempdir().unwrap();
        let cache_path = dir.path().join("catalog-cache.json");
        let stop_sse = Arc::new(AtomicBool::new(false));
        let server = MockServer::start({
            let stop_sse = Arc::clone(&stop_sse);
            move |request, stream| match request.path.as_str() {
                "/health" => write_json(
                    stream,
                    200,
                    "OK",
                    &json!({"status": "ok", "core_version": "0.1.0", "contract_version": "1.0"}),
                ),
                "/account" => write_json(
                    stream,
                    200,
                    "OK",
                    &json!({"authenticated": false, "configured": true}),
                ),
                "/state/snapshot" => write_json(
                    stream,
                    200,
                    "OK",
                    &json!({
                        "last_event_id": 1,
                        "connection": "online",
                        "account": {"authenticated": false, "configured": true},
                        "sync_root": "/sync-root",
                        "paused": false,
                        "entries": [],
                        "conflicts": [],
                        "transfers": [],
                        "recent_errors": []
                    }),
                ),
                "/settings" => write_json(
                    stream,
                    200,
                    "OK",
                    &json!({"sync_root": "/sync-root", "autostart": false, "catalog_refresh_secs": 30}),
                ),
                "/login" => write_json(
                    stream,
                    200,
                    "OK",
                    &json!({"authenticated": true, "username": "alice"}),
                ),
                "/logout" => write_json(stream, 200, "OK", &json!({"authenticated": false})),
                path if path.starts_with("/state/events") => {
                    write_sse_head(stream, 200);
                    hold_sse_until(stream, &stop_sse);
                }
                _ => write_error(stream, 404, "not_found", "unexpected"),
            }
        });
        let location =
            CoreLocation::for_tests(dir.path().join("core-data"), Some(server.base_url.clone()));
        let (options, seen, emitter) = options_with_emitter();
        let engine = Engine::start(location, cache_path, emitter, options);
        let online = wait_state(&engine, 3_000, |state| {
            state.link.phase == LinkPhase::Online
        });
        assert!(!online.account.authenticated);

        let login = engine.login(" alice ", "pw", false, false).unwrap();
        assert!(login.authenticated);
        let after_login = engine.snapshot();
        assert!(after_login.account.authenticated);
        assert_eq!(after_login.account.username.as_deref(), Some("alice"));
        assert!(seen
            .lock()
            .unwrap()
            .iter()
            .any(|state| state.account.authenticated));

        engine.logout().unwrap();
        assert!(!engine.snapshot().account.authenticated);

        stop_sse.store(true, Ordering::SeqCst);
        drop(engine);
    }
}
