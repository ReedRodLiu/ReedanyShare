//! ReedAnyshare desktop GUI (Tauri v2): shared backend library.
//!
//! The GUI is a thin presentation shell over `anyshare-core`:
//! - all business state comes from the contract v1 state surface (REST
//!   snapshot + SSE events) via [`engine::Engine`];
//! - the only durable GUI data is a presentation cache of the last-known
//!   catalog in the app config dir, used to keep the file list readable while
//!   the core is absent / the token is rejected / the link is down;
//! - the GUI never mutates the sync root or invents business transitions.

pub mod cache;
pub mod client;
pub mod commands;
pub mod engine;
pub mod model;
pub mod sse;
#[cfg(test)]
mod test_support;
pub mod tray_i18n;
pub mod updater;

use std::path::PathBuf;
use std::sync::Arc;

use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, WindowEvent};

use crate::client::CoreLocation;
pub use crate::commands::parse_resolve_choice;
use crate::engine::{Emitter, Engine, EngineOptions};
use crate::tray_i18n::{
    build_menu, detect_system_language, labels, read_preference, resolve_language_path,
    resolve_tray_lang,
};

/// Tauri event carrying a full [`crate::model::GuiState`] projection to the webview.
pub const STATE_EVENT: &str = "gui://state";

/// Where the shell-persisted last-known catalog snapshot lives.
pub fn resolve_cache_path(app_config_dir: Option<PathBuf>) -> PathBuf {
    app_config_dir
        .unwrap_or_else(|| PathBuf::from("."))
        .join("catalog-cache.json")
}

fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn build_tray(app: &AppHandle) -> tauri::Result<()> {
    let choice = read_preference(&resolve_language_path(app.path().app_config_dir().ok()))
        .unwrap_or_else(detect_system_language);
    let tray_labels = labels(resolve_tray_lang(&choice, &detect_system_language()));
    let menu = build_menu(app, &choice)?;
    // Use the bundled app mark explicitly rather than relying on the
    // runtime's default-window-icon resolution: the tray must stay visible
    // even when the window is hidden and on machines where the default icon
    // was not picked up during startup.
    let tray_icon = tauri::image::Image::from_bytes(include_bytes!("../icons/32x32.png"))?;
    let builder = TrayIconBuilder::with_id("anyshare-tray")
        .tooltip(tray_labels.tooltip)
        .icon(tray_icon)
        .menu(&menu)
        .on_menu_event(|app, event| handle_tray_menu(app, event.id().as_ref()))
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        });
    builder.build(app)?;
    Ok(())
}

fn handle_tray_menu(app: &AppHandle, id: &str) {
    match id {
        "tray_show" => show_main_window(app),
        "tray_toggle_pause" => {
            if let Some(engine) = app.try_state::<Arc<Engine>>() {
                // The engine refreshes the projection after the command; the
                // worker emitter pushes the updated state to the webview.
                if let Err(error) = engine.toggle_pause() {
                    eprintln!(
                        "tray pause/resume failed: {} ({})",
                        error.message, error.code
                    );
                }
            }
        }
        "tray_refresh" => {
            if let Some(engine) = app.try_state::<Arc<Engine>>() {
                engine.refresh();
            }
        }
        "tray_reconnect" => {
            if let Some(engine) = app.try_state::<Arc<Engine>>() {
                engine.reconnect();
            }
        }
        "tray_quit" => app.exit(0),
        _ => {}
    }
}

fn setup_app(app: &mut tauri::App) -> Result<(), Box<dyn std::error::Error>> {
    let cache_path = resolve_cache_path(app.path().app_config_dir().ok());
    let location = CoreLocation::from_env();
    let handle = app.handle().clone();
    let emitter: Emitter = Box::new(move |state| {
        use tauri::Emitter as _;
        let _ = handle.emit(STATE_EVENT, state);
    });
    let engine = Arc::new(Engine::start(
        location,
        cache_path,
        emitter,
        EngineOptions::default(),
    ));
    app.manage(engine);
    build_tray(app.handle())?;
    Ok(())
}

/// Starts the desktop application (window, tray, core link worker).
pub fn run() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(|app| {
            setup_app(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                // Keep the tray app alive; the tray "Open ReedAnyshare" item or a
                // dock/taskbar activation restores the window.
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::gui_get_state,
            commands::gui_refresh,
            commands::gui_reconnect,
            commands::gui_login,
            commands::gui_onboarding_state,
            commands::gui_onboarding_ack_notice,
            commands::gui_server_probe,
            commands::gui_server_trust,
            commands::gui_server_certificate,
            commands::gui_onboarding_libraries,
            commands::gui_onboarding_children,
            commands::gui_onboarding_probe_root,
            commands::gui_onboarding_probe_root_by_docid,
            commands::gui_onboarding_bind_by_docid,
            commands::gui_onboarding_create_root,
            commands::gui_logout,
            commands::gui_resolve_conflict,
            commands::gui_update_settings,
            commands::gui_pause,
            commands::gui_resume,
            commands::gui_cancel_transfer,
            commands::gui_diagnostics,
            commands::gui_set_language,
            commands::gui_open_sync_root,
            commands::gui_reveal_in_folder,
            updater::gui_update_info,
            updater::gui_update_check,
            updater::gui_update_install
        ])
        .build(tauri::generate_context!())
        .expect("failed to build the ReedAnyshare GUI");
    app.run(|_app_handle, _event| {
        #[cfg(target_os = "macos")]
        if let tauri::RunEvent::Reopen {
            has_visible_windows,
            ..
        } = _event
        {
            if !has_visible_windows {
                show_main_window(_app_handle);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::GuiState;
    use anyshare_core::contract::ResolveChoice;

    #[test]
    fn resolve_choice_parser_accepts_only_contract_variants() {
        assert_eq!(
            parse_resolve_choice("keep_local").unwrap(),
            ResolveChoice::KeepLocal
        );
        assert_eq!(
            parse_resolve_choice("keep_remote").unwrap(),
            ResolveChoice::KeepRemote
        );
        assert_eq!(
            parse_resolve_choice("keep_both").unwrap(),
            ResolveChoice::KeepBoth
        );
        let error = parse_resolve_choice("overwrite_everything").unwrap_err();
        assert_eq!(error.code, "invalid_choice");
        assert!(error.message.contains("overwrite_everything"));
    }

    #[test]
    fn cache_path_lives_in_app_config_dir_with_fallback() {
        let path = resolve_cache_path(Some(PathBuf::from("/tmp/anyshare-gui")));
        assert_eq!(path, PathBuf::from("/tmp/anyshare-gui/catalog-cache.json"));
        let fallback = resolve_cache_path(None);
        assert_eq!(fallback, PathBuf::from("./catalog-cache.json"));
    }

    #[test]
    fn contract_types_serialize_for_the_webview() {
        let state = GuiState::initial(None, 0);
        let value = serde_json::to_value(&state).unwrap();
        assert_eq!(value["link"]["phase"], "connecting");
        assert_eq!(value["entries"], serde_json::json!([]));
        assert_eq!(value["cached"], false);
        assert_eq!(value["last_event_id"], 0);
        let choice = serde_json::to_value(ResolveChoice::KeepBoth).unwrap();
        assert_eq!(choice, "keep_both");
    }
}
