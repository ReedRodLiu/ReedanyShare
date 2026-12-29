//! Localization for the native tray menu and its tooltip.
//!
//! The webview owns the persistent language preference in `localStorage`, so
//! the Rust shell mirrors it in `<app_config_dir>/language.txt` whenever the
//! frontend applies a choice. That lets the tray start in the right language
//! before the webview has loaded and switch immediately on user action.

use std::fs;
use std::path::PathBuf;

use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::{AppHandle, Runtime};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayLang {
    En,
    Zh,
}

pub struct TrayLabels {
    pub open: &'static str,
    pub toggle_pause: &'static str,
    pub refresh: &'static str,
    pub reconnect: &'static str,
    pub quit: &'static str,
    pub tooltip: &'static str,
}

pub fn resolve_language_path(app_config_dir: Option<PathBuf>) -> PathBuf {
    app_config_dir
        .unwrap_or_else(|| PathBuf::from("."))
        .join("language.txt")
}

/// `auto` follows the OS languages, with Simplified Chinese as the fallback
/// so the native tray matches the webview's fresh-install default.
pub fn resolve_tray_lang(choice: &str, system_language: &str) -> TrayLang {
    let effective = if choice == "auto" {
        system_language
    } else {
        choice
    };
    if effective.to_ascii_lowercase().starts_with("zh") {
        TrayLang::Zh
    } else {
        TrayLang::En
    }
}

pub fn read_preference(path: &std::path::Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let choice = raw.trim();
    if matches!(choice, "auto" | "en" | "zh-CN") {
        Some(choice.to_owned())
    } else {
        None
    }
}

pub fn write_preference(path: &std::path::Path, choice: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, format!("{choice}\n"))
}

/// Best-effort OS language detection; never returns an error.
pub fn detect_system_language() -> String {
    #[cfg(target_os = "macos")]
    {
        if let Ok(output) = std::process::Command::new("defaults")
            .args(["read", "-g", "AppleLanguages"])
            .output()
        {
            let text = String::from_utf8_lossy(&output.stdout);
            for token in text.split(|c: char| !c.is_ascii_alphanumeric() && c != '-') {
                if token.starts_with("zh") || token.starts_with("en") {
                    return token.to_owned();
                }
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        for key in ["LANG", "LC_ALL", "LC_MESSAGES"] {
            if let Ok(value) = std::env::var(key) {
                let lower = value.to_ascii_lowercase();
                if lower.starts_with("zh") || lower.starts_with("en") {
                    return value.split('.').next().unwrap_or(&value).to_owned();
                }
            }
        }
    }
    "zh-CN".to_owned()
}

pub fn labels(lang: TrayLang) -> TrayLabels {
    match lang {
        TrayLang::En => TrayLabels {
            open: "Open ReedAnyshare",
            toggle_pause: "Pause / resume sync",
            refresh: "Refresh from core",
            reconnect: "Reconnect to core",
            quit: "Quit ReedAnyshare",
            tooltip: "ReedAnyshare Sync",
        },
        TrayLang::Zh => TrayLabels {
            open: "打开 ReedAnyshare",
            toggle_pause: "暂停 / 恢复同步",
            refresh: "从核心刷新",
            reconnect: "重新连接核心",
            quit: "退出 ReedAnyshare",
            tooltip: "ReedAnyshare 同步",
        },
    }
}

/// Builds the native tray menu in the requested language.
pub fn build_menu<R: Runtime>(app: &AppHandle<R>, choice: &str) -> tauri::Result<Menu<R>> {
    let lang = resolve_tray_lang(choice, &detect_system_language());
    let l = labels(lang);
    let open = MenuItem::with_id(app, "tray_show", l.open, true, None::<&str>)?;
    let toggle_pause =
        MenuItem::with_id(app, "tray_toggle_pause", l.toggle_pause, true, None::<&str>)?;
    let refresh = MenuItem::with_id(app, "tray_refresh", l.refresh, true, None::<&str>)?;
    let reconnect = MenuItem::with_id(app, "tray_reconnect", l.reconnect, true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "tray_quit", l.quit, true, None::<&str>)?;
    let first_sep = PredefinedMenuItem::separator(app)?;
    let second_sep = PredefinedMenuItem::separator(app)?;
    Menu::with_items(
        app,
        &[
            &open,
            &first_sep,
            &toggle_pause,
            &refresh,
            &reconnect,
            &second_sep,
            &quit,
        ],
    )
}

/// Applies the persisted or requested language to the live tray menu.
pub fn apply_tray_language(app: &AppHandle, choice: &str) -> Result<(), String> {
    let lang = resolve_tray_lang(choice, &detect_system_language());
    let tray = app
        .tray_by_id("anyshare-tray")
        .ok_or_else(|| "tray not built".to_owned())?;
    let menu = build_menu(app, choice).map_err(|e| e.to_string())?;
    tray.set_menu(Some(menu)).map_err(|e| e.to_string())?;
    tray.set_tooltip(Some(labels(lang).tooltip))
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_auto_and_explicit_choices() {
        assert_eq!(resolve_tray_lang("auto", "zh-CN"), TrayLang::Zh);
        assert_eq!(resolve_tray_lang("auto", "en-US"), TrayLang::En);
        assert_eq!(resolve_tray_lang("zh-CN", "en-US"), TrayLang::Zh);
        assert_eq!(resolve_tray_lang("en", "zh-CN"), TrayLang::En);
    }

    #[test]
    fn preference_roundtrip_rejects_unknown_values() {
        let dir =
            std::env::temp_dir().join(format!("reedanyshare-tray-i18n-{}", std::process::id()));
        let path = dir.join("language.txt");
        assert_eq!(read_preference(&path), None);
        write_preference(&path, "zh-CN").unwrap();
        assert_eq!(read_preference(&path).as_deref(), Some("zh-CN"));
        fs::write(&path, "fr\n").unwrap();
        assert_eq!(read_preference(&path), None);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn both_languages_cover_all_tray_items() {
        for lang in [TrayLang::En, TrayLang::Zh] {
            let l = labels(lang);
            assert!(!l.open.is_empty());
            assert!(!l.toggle_pause.is_empty());
            assert!(!l.refresh.is_empty());
            assert!(!l.reconnect.is_empty());
            assert!(!l.quit.is_empty());
            assert!(!l.tooltip.is_empty());
        }
    }
}
