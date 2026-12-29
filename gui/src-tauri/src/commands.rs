//! Tauri command surface exposed to the webview.
//!
//! Kept in a dedicated module so the `#[tauri::command]` macro-generated
//! helper names do not collide with the crate root (where
//! `generate_handler!` is invoked).

use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use anyshare_core::contract::{
    LoginResponse, ResolveChoice, ResolveResponse, Settings, SettingsUpdate,
};
use serde::Serialize;
use serde_json::Value;
use tauri::{AppHandle, Manager, State};

use crate::client::CommandError;
use crate::engine::Engine;
use crate::model::GuiState;
use crate::tray_i18n::{apply_tray_language, resolve_language_path, write_preference};

/// Outcome returned when opening the sync root or revealing a file in the OS file manager.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RevealResult {
    pub path: String,
    pub fallback_to_parent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevealTarget {
    OpenDir(PathBuf),
    SelectFile(PathBuf),
}

impl RevealTarget {
    pub fn path(&self) -> &Path {
        match self {
            Self::OpenDir(p) | Self::SelectFile(p) => p,
        }
    }
}

/// Validates and canonicalizes the configured local sync root directory.
pub fn resolve_sync_root_dir(sync_root: &str) -> Result<PathBuf, CommandError> {
    let trimmed = sync_root.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(CommandError::new(
            "invalid_sync_root",
            "Sync root is not configured yet.",
        ));
    }
    let canonical = std::fs::canonicalize(trimmed).map_err(|_| {
        CommandError::new(
            "sync_root_unavailable",
            "Sync folder could not be found on this device.",
        )
    })?;
    if !canonical.is_dir() {
        return Err(CommandError::new(
            "sync_root_unavailable",
            "Configured sync root path is not a directory.",
        ));
    }
    Ok(canonical)
}

/// Resolves a relative catalog path strictly inside `sync_root`, falling back to
/// the nearest existing parent directory when the target file is online-only.
pub fn resolve_reveal_target(
    sync_root: &str,
    relative_path: &str,
) -> Result<(RevealTarget, bool), CommandError> {
    let canonical_root = resolve_sync_root_dir(sync_root)?;
    let trimmed = relative_path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(CommandError::new(
            "invalid_path",
            "File path cannot be empty.",
        ));
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return Err(CommandError::new(
            "invalid_path",
            "File path must be relative to the sync folder.",
        ));
    }

    let mut clean = PathBuf::new();
    for part in trimmed.split(['/', '\\']) {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err(CommandError::new(
                "invalid_path",
                "File path cannot traverse outside the sync folder.",
            ));
        }
        let part_path = Path::new(part);
        for component in part_path.components() {
            match component {
                Component::Normal(seg) => clean.push(seg),
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(CommandError::new(
                        "invalid_path",
                        "File path cannot leave the sync folder.",
                    ));
                }
            }
        }
    }

    if clean.as_os_str().is_empty() {
        return Ok((RevealTarget::OpenDir(canonical_root), false));
    }

    let candidate = canonical_root.join(&clean);
    if candidate.exists() {
        let canonical_target = std::fs::canonicalize(&candidate).map_err(|e| {
            CommandError::new(
                "reveal_failed",
                format!("Could not inspect target path: {e}"),
            )
        })?;
        if !canonical_target.starts_with(&canonical_root) {
            return Err(CommandError::new(
                "path_outside_sync_root",
                "Refusing to open a path outside the sync folder.",
            ));
        }
        if canonical_target.is_dir() {
            return Ok((RevealTarget::OpenDir(canonical_target), false));
        }
        return Ok((RevealTarget::SelectFile(canonical_target), false));
    }

    // Online-only / unmaterialized file: walk up to the nearest existing directory
    // still inside the sync root.
    let mut cursor = candidate.parent();
    while let Some(dir) = cursor {
        if dir.exists() {
            let canonical_dir = std::fs::canonicalize(dir).map_err(|e| {
                CommandError::new(
                    "reveal_failed",
                    format!("Could not inspect parent folder: {e}"),
                )
            })?;
            if canonical_dir.starts_with(&canonical_root) && canonical_dir.is_dir() {
                return Ok((RevealTarget::OpenDir(canonical_dir), true));
            }
            return Err(CommandError::new(
                "path_outside_sync_root",
                "Refusing to open a folder outside the sync folder.",
            ));
        }
        if dir == canonical_root {
            break;
        }
        cursor = dir.parent();
    }

    Ok((RevealTarget::OpenDir(canonical_root), true))
}

fn open_target_in_file_manager(target: &RevealTarget) -> Result<(), CommandError> {
    #[cfg(target_os = "macos")]
    let status = match target {
        RevealTarget::OpenDir(dir) => Command::new("open").arg(dir).status(),
        RevealTarget::SelectFile(file) => Command::new("open").arg("-R").arg(file).status(),
    };

    #[cfg(target_os = "windows")]
    let status = match target {
        RevealTarget::OpenDir(dir) => Command::new("explorer").arg(dir).status(),
        RevealTarget::SelectFile(file) => Command::new("explorer")
            .arg(format!("/select,{}", file.display()))
            .status(),
    };

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let status = {
        let dir = match target {
            RevealTarget::OpenDir(dir) => dir.as_path(),
            RevealTarget::SelectFile(file) => file.parent().unwrap_or_else(|| Path::new(".")),
        };
        Command::new("xdg-open").arg(dir).status()
    };

    let status = status.map_err(|e| {
        CommandError::new(
            "open_folder_failed",
            format!("Could not launch the system file manager: {e}"),
        )
    })?;

    // Windows explorer.exe frequently exits with code 1 even after opening a window.
    #[cfg(target_os = "windows")]
    let _ = status;
    #[cfg(not(target_os = "windows"))]
    if !status.success() {
        return Err(CommandError::new(
            "open_folder_failed",
            format!("System file manager exited with status {status}."),
        ));
    }

    Ok(())
}

/// Validates the wire spelling of a conflict resolution choice.
pub fn parse_resolve_choice(value: &str) -> Result<ResolveChoice, CommandError> {
    match value {
        "keep_local" => Ok(ResolveChoice::KeepLocal),
        "keep_remote" => Ok(ResolveChoice::KeepRemote),
        "keep_both" => Ok(ResolveChoice::KeepBoth),
        other => Err(CommandError::new(
            "invalid_choice",
            format!("Unknown conflict resolution choice: {other}"),
        )),
    }
}

#[tauri::command]
pub fn gui_get_state(engine: State<'_, Arc<Engine>>) -> GuiState {
    engine.snapshot()
}

#[tauri::command]
pub fn gui_refresh(engine: State<'_, Arc<Engine>>) -> GuiState {
    engine.refresh();
    engine.snapshot()
}

#[tauri::command]
pub fn gui_reconnect(engine: State<'_, Arc<Engine>>) -> GuiState {
    engine.reconnect();
    engine.snapshot()
}

#[tauri::command]
pub fn gui_login(
    engine: State<'_, Arc<Engine>>,
    username: String,
    password: String,
    probe_root: bool,
    remember_password: bool,
) -> Result<LoginResponse, CommandError> {
    engine.login(&username, &password, probe_root, remember_password)
}

#[tauri::command]
pub fn gui_onboarding_state(engine: State<'_, Arc<Engine>>) -> Result<Value, CommandError> {
    engine.onboarding_state()
}

#[tauri::command]
pub fn gui_onboarding_ack_notice(
    engine: State<'_, Arc<Engine>>,
    version: u64,
) -> Result<Value, CommandError> {
    engine.onboarding_ack_notice(version)
}

#[tauri::command]
pub fn gui_server_probe(
    engine: State<'_, Arc<Engine>>,
    server_url: String,
) -> Result<Value, CommandError> {
    engine.server_probe(&server_url)
}

#[tauri::command]
pub fn gui_server_trust(
    engine: State<'_, Arc<Engine>>,
    server_url: String,
    expected_sha256: String,
    update_existing: bool,
) -> Result<Value, CommandError> {
    engine.server_trust(&server_url, &expected_sha256, update_existing)
}

#[tauri::command]
pub fn gui_server_certificate(engine: State<'_, Arc<Engine>>) -> Result<Value, CommandError> {
    engine.server_certificate()
}

#[tauri::command]
pub fn gui_onboarding_libraries(engine: State<'_, Arc<Engine>>) -> Result<Value, CommandError> {
    engine.libraries()
}

#[tauri::command]
pub fn gui_onboarding_children(
    engine: State<'_, Arc<Engine>>,
    parent_docid: String,
) -> Result<Value, CommandError> {
    engine.folders(&parent_docid)
}

#[tauri::command]
pub fn gui_onboarding_probe_root(
    engine: State<'_, Arc<Engine>>,
    parent_docid: String,
    name: String,
) -> Result<Value, CommandError> {
    engine.probe_sync_root(&parent_docid, &name)
}

#[tauri::command]
pub fn gui_onboarding_bind_by_docid(
    engine: State<'_, Arc<Engine>>,
    docid: String,
    expected_mode: Option<String>,
) -> Result<Value, CommandError> {
    engine.bind_sync_root(&docid, expected_mode.as_deref().unwrap_or("use_empty"))
}

#[tauri::command]
pub fn gui_onboarding_probe_root_by_docid(
    engine: State<'_, Arc<Engine>>,
    docid: String,
) -> Result<Value, CommandError> {
    engine.probe_sync_root_by_docid(&docid)
}

#[tauri::command]
pub fn gui_onboarding_create_root(
    engine: State<'_, Arc<Engine>>,
    parent_docid: String,
    name: String,
) -> Result<Value, CommandError> {
    engine.create_sync_root(&parent_docid, &name)
}

#[tauri::command]
pub fn gui_logout(engine: State<'_, Arc<Engine>>) -> Result<Value, CommandError> {
    engine.logout()
}

#[tauri::command]
pub fn gui_resolve_conflict(
    engine: State<'_, Arc<Engine>>,
    relative_path: String,
    choice: String,
) -> Result<ResolveResponse, CommandError> {
    let choice = parse_resolve_choice(&choice)?;
    engine.resolve_conflict(&relative_path, choice)
}

#[tauri::command]
pub fn gui_update_settings(
    engine: State<'_, Arc<Engine>>,
    update: SettingsUpdate,
) -> Result<Settings, CommandError> {
    engine.update_settings(update)
}

#[tauri::command]
pub fn gui_pause(engine: State<'_, Arc<Engine>>) -> Result<Value, CommandError> {
    engine.pause()
}

#[tauri::command]
pub fn gui_resume(engine: State<'_, Arc<Engine>>) -> Result<Value, CommandError> {
    engine.resume()
}

#[tauri::command]
pub fn gui_cancel_transfer(
    engine: State<'_, Arc<Engine>>,
    id: String,
) -> Result<Value, CommandError> {
    engine.cancel_transfer(&id)
}

#[tauri::command]
pub fn gui_diagnostics(engine: State<'_, Arc<Engine>>) -> Result<Value, CommandError> {
    engine.diagnostics()
}

/// Mirrors the webview's language choice for the native tray menu.
#[tauri::command]
pub fn gui_set_language(app: AppHandle, choice: String) -> Result<(), CommandError> {
    if !matches!(choice.as_str(), "auto" | "en" | "zh-CN") {
        return Err(CommandError::new(
            "invalid_language",
            format!("Unsupported language choice: {choice}"),
        ));
    }
    let path = resolve_language_path(app.path().app_config_dir().ok());
    write_preference(&path, &choice)
        .map_err(|e| CommandError::new("language_write_failed", e.to_string()))?;
    apply_tray_language(&app, &choice).map_err(|e| CommandError::new("tray_language_failed", e))?;
    Ok(())
}

/// Opens the local sync root directory in the OS file manager (read-only).
#[tauri::command]
pub fn gui_open_sync_root(engine: State<'_, Arc<Engine>>) -> Result<RevealResult, CommandError> {
    let snapshot = engine.snapshot();
    let root = resolve_sync_root_dir(&snapshot.sync_root)?;
    let target = RevealTarget::OpenDir(root.clone());
    open_target_in_file_manager(&target)?;
    Ok(RevealResult {
        path: root.display().to_string(),
        fallback_to_parent: false,
    })
}

/// Reveals a catalog file or folder inside the OS file manager, strictly jailed
/// within the configured sync root.
#[tauri::command]
pub fn gui_reveal_in_folder(
    engine: State<'_, Arc<Engine>>,
    relative_path: String,
) -> Result<RevealResult, CommandError> {
    let snapshot = engine.snapshot();
    let (target, fallback_to_parent) = resolve_reveal_target(&snapshot.sync_root, &relative_path)?;
    open_target_in_file_manager(&target)?;
    Ok(RevealResult {
        path: target.path().display().to_string(),
        fallback_to_parent,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn resolve_sync_root_rejects_empty_and_missing_dirs() {
        assert_eq!(
            resolve_sync_root_dir("").unwrap_err().code,
            "invalid_sync_root"
        );
        assert_eq!(
            resolve_sync_root_dir("   ").unwrap_err().code,
            "invalid_sync_root"
        );
        assert_eq!(
            resolve_sync_root_dir("/nonexistent/reedanyshare/sync-root")
                .unwrap_err()
                .code,
            "sync_root_unavailable"
        );

        let dir = tempdir().unwrap();
        let file = dir.path().join("not-a-dir.txt");
        fs::write(&file, "x").unwrap();
        assert_eq!(
            resolve_sync_root_dir(file.to_str().unwrap())
                .unwrap_err()
                .code,
            "sync_root_unavailable"
        );
    }

    #[test]
    fn resolve_reveal_target_blocks_traversal_absolute_and_nul_paths() {
        let dir = tempdir().unwrap();
        let root = dir.path().to_str().unwrap();

        for bad in [
            "",
            "   ",
            "../outside.txt",
            "nested/../../outside.txt",
            "/etc/passwd",
            "\\Windows\\System32",
            "bad\0name.txt",
        ] {
            let err = resolve_reveal_target(root, bad).unwrap_err();
            assert_eq!(
                err.code, "invalid_path",
                "expected invalid_path for {bad:?}"
            );
        }
    }

    #[test]
    fn resolve_reveal_target_selects_existing_file_and_falls_back_for_online_only() {
        let dir = tempdir().unwrap();
        let canonical_root = fs::canonicalize(dir.path()).unwrap();
        let nested_dir = canonical_root.join("docs");
        fs::create_dir_all(&nested_dir).unwrap();
        let local_file = nested_dir.join("report.pdf");
        fs::write(&local_file, b"pdf").unwrap();

        let root_str = canonical_root.to_str().unwrap();

        let (file_target, fallback) = resolve_reveal_target(root_str, "docs/report.pdf").unwrap();
        assert!(!fallback);
        assert_eq!(file_target, RevealTarget::SelectFile(local_file));

        let (dir_target, dir_fallback) = resolve_reveal_target(root_str, "docs").unwrap();
        assert!(!dir_fallback);
        assert_eq!(dir_target, RevealTarget::OpenDir(nested_dir.clone()));

        let (online_target, online_fallback) =
            resolve_reveal_target(root_str, "docs/missing-dir/cloud-only.docx").unwrap();
        assert!(online_fallback);
        assert_eq!(online_target, RevealTarget::OpenDir(nested_dir));
    }

    #[cfg(unix)]
    #[test]
    fn resolve_reveal_target_blocks_symlink_escape() {
        use std::os::unix::fs::symlink;

        let root_dir = tempdir().unwrap();
        let outside_dir = tempdir().unwrap();
        let outside_file = outside_dir.path().join("secret.txt");
        fs::write(&outside_file, b"secret").unwrap();

        let link_path = root_dir.path().join("escape.txt");
        symlink(&outside_file, &link_path).unwrap();

        let err =
            resolve_reveal_target(root_dir.path().to_str().unwrap(), "escape.txt").unwrap_err();
        assert_eq!(err.code, "path_outside_sync_root");
    }
}
