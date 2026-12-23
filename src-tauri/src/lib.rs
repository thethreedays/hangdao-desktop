pub mod clash_api;
pub mod commands;
pub mod config;
pub mod core;
pub mod diagnostics;
pub mod dns;
pub mod download;
pub mod error;
pub mod models;
pub mod platform;
pub mod redact;
pub mod state;
pub mod subscription;
pub mod vault;

use state::{default_data_dir, AppState};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Manager, WindowEvent};

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let data_dir = default_data_dir();
    let app_state = AppState::new(data_dir);

    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _argv, _cwd| {
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.show();
                let _ = w.set_focus();
            }
        }))
        .manage(app_state)
        .setup(|app| {
            setup_tray(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let unload = window
                    .app_handle()
                    .try_state::<AppState>()
                    .map(|s| *s.unload_webview.lock())
                    .unwrap_or(true);
                if unload {
                    // 轻量托盘模式：销毁 WebView，后台只保留 Rust 与托盘。
                    let _ = window.destroy();
                } else {
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_snapshot,
            commands::import_text,
            commands::add_subscription,
            commands::refresh_subscription,
            commands::set_system_proxy,
            commands::set_tun,
            commands::switch_core,
            commands::set_mode,
            commands::select_node,
            commands::test_latency,
            commands::get_connections,
            commands::close_connection,
            commands::close_all_connections,
            commands::get_traffic,
            commands::share_node,
            commands::update_settings,
            commands::diagnostics,
            commands::leak_check,
            commands::manual_exit_lookup,
            commands::download_core,
            commands::raw_config,
            commands::set_unload_webview,
            commands::duress_wipe,
            commands::set_app_lock,
            commands::set_duress_password,
            commands::unlock_app,
            commands::pin_node,
            commands::favorite_node,
            commands::delete_node,
            commands::add_manual_node,
            commands::install_service,
            commands::uninstall_service,
        ])
        .build(tauri::generate_context!())
        .expect("error while building hangxian")
        .run(|app, event| {
            if let tauri::RunEvent::Exit = event {
                if let Some(state) = app.try_state::<AppState>() {
                    let _ = state.proxy.disable_restore();
                    let _ = state.cores.stop();
                }
            }
        });
}

fn setup_tray(app: &tauri::App) -> Result<(), Box<dyn std::error::Error>> {
    let proxy = MenuItem::with_id(app, "toggle_proxy", "系统代理", true, None::<&str>)?;
    let tun = MenuItem::with_id(app, "toggle_tun", "TUN 模式", true, None::<&str>)?;
    let show = MenuItem::with_id(app, "show", "打开航道", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "退出", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&proxy, &tun, &show, &quit])?;

    let mut tray_builder = TrayIconBuilder::new()
        .menu(&menu)
        .tooltip("航道");
    if let Some(icon) = app.default_window_icon() {
        tray_builder = tray_builder.icon(icon.clone());
    }
    let _tray = tray_builder
        .on_menu_event(|app, event| match event.id.as_ref() {
            "toggle_proxy" => {
                if let Some(state) = app.try_state::<AppState>() {
                    let enabled = !state.flags.lock().system_proxy;
                    let _ = commands::set_system_proxy_inner(&state, enabled);
                }
            }
            "toggle_tun" => {
                if let Some(state) = app.try_state::<AppState>() {
                    let enabled = !state.flags.lock().tun;
                    let _ = commands::set_tun_inner(&state, enabled);
                }
            }
            "show" => recreate_main(app),
            "quit" => {
                if let Some(state) = app.try_state::<AppState>() {
                    let _ = state.proxy.disable_restore();
                    let _ = state.cores.stop();
                }
                app.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                recreate_main(tray.app_handle());
            }
        })
        .build(app)?;
    Ok(())
}

fn recreate_main(app: &tauri::AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.set_focus();
        return;
    }
    let _ = tauri::WebviewWindowBuilder::new(app, "main", tauri::WebviewUrl::App("index.html".into()))
        .title("航道")
        .inner_size(1120.0, 760.0)
        .min_inner_size(880.0, 600.0)
        .build();
}
