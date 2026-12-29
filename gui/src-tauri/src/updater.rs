//! Signed self-update orchestration for the Tauri shell.
//!
//! Platform split:
//! - macOS: Tauri updater (`latest.json` + minisign-signed `.app.tar.gz`).
//!   Installing stops the core via `POST /shutdown`, waits until the daemon
//!   has exited and removed its port file, downloads/verifies/installs the
//!   signed bundle, then restarts the app (the restarted shell auto-launches
//!   the new bundled `anyshare-core` and reconnects idempotently).
//! - Windows: updates are owned by the signed MSIX package and its
//!   `.appinstaller` feed; the GUI only surfaces the platform-managed status.
//! - Other platforms: unavailable (no packaged updater).

use std::fmt::Display;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyshare_core::contract::now_epoch_secs;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, State};
use tauri_plugin_updater::UpdaterExt;

use crate::client::CommandError;
use crate::engine::Engine;

/// How often the frontend triggers its background update check.
pub const UPDATE_CHECK_INTERVAL_SECS: u64 = 24 * 60 * 60;
/// Upper bound on waiting for a drained core daemon to exit.
/// The core's shutdown drain waits up to 120 s for an in-flight sync cycle, so
/// the GUI must allow that drain plus process exit and port-file removal before
/// declaring a timeout and trying to launch a replacement daemon.
pub const CORE_EXIT_TIMEOUT: Duration = Duration::from_secs(150);
/// Poll interval while waiting for the core daemon to exit.
pub const CORE_EXIT_POLL: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdatePhase {
    Idle,
    Checking,
    UpToDate,
    Available,
    Downloading,
    Installing,
    Restarting,
    PlatformManaged,
    Unavailable,
    Error,
}

/// Update status surfaced to the webview (presentation only; the actual
/// install is signed and verified by the Tauri updater plugin).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateStatus {
    pub current_version: String,
    pub latest_version: Option<String>,
    /// `macos`, `windows` or `other`.
    pub platform: String,
    pub platform_managed: bool,
    pub phase: UpdatePhase,
    pub can_install: bool,
    pub message: String,
    pub error: Option<String>,
    pub checked_at: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlatformPolicy {
    SelfManaged,
    PlatformManaged,
    Unsupported,
}

pub fn platform_name() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "other"
    }
}

pub fn platform_policy(platform: &str) -> PlatformPolicy {
    match platform {
        "macos" => PlatformPolicy::SelfManaged,
        "windows" => PlatformPolicy::PlatformManaged,
        _ => PlatformPolicy::Unsupported,
    }
}

pub fn platform_managed_message() -> &'static str {
    "Windows updates are delivered by the signed MSIX package and its .appinstaller feed. Windows installs updates automatically; use Check for updates to verify the installed version."
}

/// Outcome of one update check, decoupled from the updater plugin so the
/// status mapping is unit-testable without network or Tauri runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckOutcome {
    UpToDate,
    Available {
        version: String,
        notes: Option<String>,
    },
    Unavailable {
        message: String,
    },
}

/// Initial status before any network check.
pub fn base_status(platform: &str, current_version: &str) -> UpdateStatus {
    match platform_policy(platform) {
        PlatformPolicy::SelfManaged => UpdateStatus {
            current_version: current_version.to_string(),
            latest_version: None,
            platform: platform.to_string(),
            platform_managed: false,
            phase: UpdatePhase::Idle,
            can_install: false,
            message: "Check for a newer signed ReedAnyshare release.".to_string(),
            error: None,
            checked_at: None,
        },
        PlatformPolicy::PlatformManaged => UpdateStatus {
            current_version: current_version.to_string(),
            latest_version: None,
            platform: platform.to_string(),
            platform_managed: true,
            phase: UpdatePhase::PlatformManaged,
            can_install: false,
            message: platform_managed_message().to_string(),
            error: None,
            checked_at: None,
        },
        PlatformPolicy::Unsupported => UpdateStatus {
            current_version: current_version.to_string(),
            latest_version: None,
            platform: platform.to_string(),
            platform_managed: false,
            phase: UpdatePhase::Unavailable,
            can_install: false,
            message: "Automatic updates are not available for this platform.".to_string(),
            error: None,
            checked_at: None,
        },
    }
}

pub fn status_from_check(
    platform: &str,
    current_version: &str,
    outcome: CheckOutcome,
    checked_at: u64,
) -> UpdateStatus {
    let mut status = base_status(platform, current_version);
    if platform_policy(platform) != PlatformPolicy::SelfManaged {
        return status;
    }
    status.checked_at = Some(checked_at);
    match outcome {
        CheckOutcome::UpToDate => {
            status.phase = UpdatePhase::UpToDate;
            status.latest_version = Some(current_version.to_string());
            status.message = format!("ReedAnyshare {current_version} is up to date.");
        }
        CheckOutcome::Available { version, notes } => {
            status.phase = UpdatePhase::Available;
            status.latest_version = Some(version.clone());
            status.can_install = true;
            status.message = match notes {
                Some(notes) if !notes.trim().is_empty() => {
                    format!(
                        "ReedAnyshare {version} is available. {}",
                        trim_detail(&notes, 200)
                    )
                }
                _ => format!("ReedAnyshare {version} is available (current {current_version})."),
            };
        }
        CheckOutcome::Unavailable { message } => {
            status.phase = UpdatePhase::Unavailable;
            let detail = trim_detail(&message, 300);
            status.message = format!("Could not check for updates: {detail}");
            status.error = Some(detail);
        }
    }
    status
}

fn trim_detail(detail: &str, max_chars: usize) -> String {
    let trimmed = detail.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        let mut out: String = trimmed.chars().take(max_chars).collect();
        out.push('…');
        out
    }
}

/// Windows/other platforms never install through the Tauri updater; return a
/// typed error so the UI can present the managed path.
pub fn ensure_install_supported(platform: &str) -> Result<(), CommandError> {
    match platform_policy(platform) {
        PlatformPolicy::SelfManaged => Ok(()),
        PlatformPolicy::PlatformManaged => Err(CommandError::new(
            "platform_managed_update",
            platform_managed_message(),
        )),
        PlatformPolicy::Unsupported => Err(CommandError::new(
            "update_unsupported",
            "Automatic updates are not available for this platform.",
        )),
    }
}

/// Waits until the core daemon has exited: its port file is gone and no
/// candidate loopback address answers `/health`. Returns false on timeout.
pub fn wait_for_core_exit(
    port_file: &Path,
    mut probe_reachable: impl FnMut() -> bool,
    timeout: Duration,
    interval: Duration,
) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if !port_file.exists() && !probe_reachable() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(interval);
    }
}

fn normalized_error(error: impl Display) -> String {
    trim_detail(&error.to_string(), 300)
}

#[tauri::command]
pub fn gui_update_info(app: AppHandle) -> UpdateStatus {
    let current = app.package_info().version.to_string();
    base_status(platform_name(), &current)
}

#[tauri::command]
pub async fn gui_update_check(app: AppHandle) -> UpdateStatus {
    let current = app.package_info().version.to_string();
    let platform = platform_name();
    if platform_policy(platform) != PlatformPolicy::SelfManaged {
        return base_status(platform, &current);
    }
    let outcome = match app.updater() {
        Ok(updater) => match updater.check().await {
            Ok(Some(update)) => CheckOutcome::Available {
                version: update.version.clone(),
                notes: update.body.clone(),
            },
            Ok(None) => CheckOutcome::UpToDate,
            Err(error) => CheckOutcome::Unavailable {
                message: normalized_error(error),
            },
        },
        Err(error) => CheckOutcome::Unavailable {
            message: normalized_error(error),
        },
    };
    status_from_check(platform, &current, outcome, now_epoch_secs())
}

#[tauri::command]
pub async fn gui_update_install(
    app: AppHandle,
    engine: State<'_, Arc<Engine>>,
) -> Result<UpdateStatus, CommandError> {
    let current = app.package_info().version.to_string();
    let platform = platform_name();
    ensure_install_supported(platform)?;
    let updater = app.updater().map_err(|error| {
        CommandError::new(
            "update_unavailable",
            format!("Updater is not configured: {}", normalized_error(error)),
        )
    })?;
    let update = updater.check().await.map_err(|error| {
        CommandError::new(
            "update_check_failed",
            format!("Could not check for updates: {}", normalized_error(error)),
        )
    })?;
    let Some(update) = update else {
        return Ok(status_from_check(
            platform,
            &current,
            CheckOutcome::UpToDate,
            now_epoch_secs(),
        ));
    };

    // Stop the running core before the bundle on disk is replaced. The
    // shutdown flag suppresses the shell's auto-launch while the update runs.
    let outcome = engine.shutdown_core_for_update()?;
    if outcome.accepted {
        let location = engine.core_location();
        let exited = tauri::async_runtime::spawn_blocking(move || {
            wait_for_core_exit(
                &location.port_file,
                || location.any_reachable(),
                CORE_EXIT_TIMEOUT,
                CORE_EXIT_POLL,
            )
        })
        .await
        .unwrap_or(false);
        if !exited {
            engine.restore_core_after_failed_update(outcome.auto_launch_was_enabled);
            return Err(CommandError::new(
                "core_shutdown_timeout",
                format!(
                    "anyShare core did not exit within {}s; the update was aborted before replacing the app.",
                    CORE_EXIT_TIMEOUT.as_secs()
                ),
            ));
        }
    }

    if let Err(error) = update.download_and_install(|_, _| {}, || {}).await {
        engine.restore_core_after_failed_update(outcome.auto_launch_was_enabled);
        return Err(CommandError::new(
            "update_install_failed",
            format!(
                "Update download or signature verification failed: {}",
                normalized_error(error)
            ),
        ));
    }

    // macOS: the new bundle is in place; restarting launches the new GUI,
    // whose engine auto-launches the matching bundled core and reconnects.
    app.restart();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    #[test]
    fn platform_policy_splits_macos_windows_and_other() {
        assert_eq!(platform_policy("macos"), PlatformPolicy::SelfManaged);
        assert_eq!(platform_policy("windows"), PlatformPolicy::PlatformManaged);
        assert_eq!(platform_policy("linux"), PlatformPolicy::Unsupported);
        ensure_install_supported("macos").unwrap();
        let windows = ensure_install_supported("windows").unwrap_err();
        assert_eq!(windows.code, "platform_managed_update");
        assert!(windows.message.contains(".appinstaller"));
        let other = ensure_install_supported("linux").unwrap_err();
        assert_eq!(other.code, "update_unsupported");
    }

    #[test]
    fn base_status_is_platform_specific() {
        let mac = base_status("macos", "0.1.0");
        assert_eq!(mac.phase, UpdatePhase::Idle);
        assert!(!mac.platform_managed);
        assert!(!mac.can_install);
        assert_eq!(mac.current_version, "0.1.0");

        let win = base_status("windows", "0.1.0");
        assert_eq!(win.phase, UpdatePhase::PlatformManaged);
        assert!(win.platform_managed);
        assert!(win.message.contains("MSIX"));
        assert!(!win.can_install);

        let other = base_status("linux", "0.1.0");
        assert_eq!(other.phase, UpdatePhase::Unavailable);
        assert!(other.error.is_none());
    }

    #[test]
    fn check_outcomes_map_to_stable_phases() {
        let up_to_date = status_from_check("macos", "0.1.0", CheckOutcome::UpToDate, 1_700_000_000);
        assert_eq!(up_to_date.phase, UpdatePhase::UpToDate);
        assert!(!up_to_date.can_install);
        assert_eq!(up_to_date.latest_version.as_deref(), Some("0.1.0"));
        assert_eq!(up_to_date.checked_at, Some(1_700_000_000));

        let available = status_from_check(
            "macos",
            "0.1.0",
            CheckOutcome::Available {
                version: "0.2.0".into(),
                notes: Some("Fixes sync retries.".into()),
            },
            1_700_000_100,
        );
        assert_eq!(available.phase, UpdatePhase::Available);
        assert!(available.can_install);
        assert_eq!(available.latest_version.as_deref(), Some("0.2.0"));
        assert!(available.message.contains("Fixes sync retries."));

        let offline = status_from_check(
            "macos",
            "0.1.0",
            CheckOutcome::Unavailable {
                message: "error sending request: dns error".into(),
            },
            1_700_000_200,
        );
        assert_eq!(offline.phase, UpdatePhase::Unavailable);
        assert!(!offline.can_install);
        assert!(offline.message.starts_with("Could not check for updates:"));
        assert_eq!(
            offline.error.as_deref(),
            Some("error sending request: dns error")
        );

        // Non-self-managed platforms ignore check outcomes and stay managed.
        let windows = status_from_check(
            "windows",
            "0.1.0",
            CheckOutcome::Available {
                version: "0.2.0".into(),
                notes: None,
            },
            1_700_000_300,
        );
        assert_eq!(windows.phase, UpdatePhase::PlatformManaged);
        assert!(!windows.can_install);
    }

    #[test]
    fn long_error_details_are_trimmed() {
        let long = "x".repeat(500);
        let status = status_from_check(
            "macos",
            "0.1.0",
            CheckOutcome::Unavailable { message: long },
            1,
        );
        let error = status.error.unwrap();
        assert_eq!(error.chars().count(), 301);
        assert!(error.ends_with('…'));
    }

    #[test]
    fn wait_for_core_exit_returns_when_port_removed_and_probe_unreachable() {
        let dir = tempfile::tempdir().unwrap();
        let port_file = dir.path().join("core-port");
        fs::write(&port_file, "18743\n").unwrap();
        let reachable = Arc::new(AtomicBool::new(true));
        let probe_flag = Arc::clone(&reachable);
        let seen = Arc::new(AtomicBool::new(false));
        let seen_flag = Arc::clone(&seen);
        let port_path = port_file.clone();
        let remover = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(80));
            fs::remove_file(&port_path).unwrap();
            seen_flag.store(true, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(80));
            probe_flag.store(false, Ordering::SeqCst);
        });
        let exited = wait_for_core_exit(
            &port_file,
            || {
                // While the port file is still present the daemon is draining.
                if !seen.load(Ordering::SeqCst) {
                    return true;
                }
                reachable.load(Ordering::SeqCst)
            },
            Duration::from_secs(2),
            Duration::from_millis(20),
        );
        remover.join().unwrap();
        assert!(exited);
        assert!(!port_file.exists());
    }

    #[test]
    fn wait_for_core_exit_times_out_while_core_is_still_reachable() {
        let dir = tempfile::tempdir().unwrap();
        let port_file = dir.path().join("core-port");
        let start = Instant::now();
        let exited = wait_for_core_exit(
            &port_file,
            || true,
            Duration::from_millis(120),
            Duration::from_millis(20),
        );
        assert!(!exited);
        assert!(start.elapsed() >= Duration::from_millis(100));
    }

    #[test]
    fn wait_for_core_exit_returns_immediately_when_already_gone() {
        let dir = tempfile::tempdir().unwrap();
        let port_file = dir.path().join("missing-port");
        let start = Instant::now();
        let exited = wait_for_core_exit(
            &port_file,
            || false,
            Duration::from_secs(5),
            Duration::from_millis(20),
        );
        assert!(exited);
        assert!(start.elapsed() < Duration::from_secs(1));
    }
}
