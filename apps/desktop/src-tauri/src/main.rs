#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod commands;
mod desktop;
mod tray;
use commands::*;
use desktop::{AppState, Desktop};
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
};
use tauri::{Emitter, Manager, RunEvent, WindowEvent};

fn main() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _, _| {
            tray::show(app)
        }))
        .plugin(tauri_plugin_autostart::Builder::new().build())
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![
            snapshot,
            refresh_snapshot,
            run_diagnostics,
            last_diagnostics,
            export_diagnostics,
            create_network,
            join_network,
            reveal_invite,
            copy_invite,
            set_exposure,
            custom_service,
            restart_tunnel,
            launch_client,
            connect_port,
            disconnect,
            set_favorite,
            get_settings,
            save_desktop,
            set_autostart,
            save_transport,
            save_acceleration,
            download_client
        ])
        .setup(|app| {
            let home = std::env::var_os("DIRECTLINK_HOME")
                .map(PathBuf::from)
                .map_or_else(directlink_platform::default_home, Ok)?;
            let resources = app.path().resource_dir()?.join("easytier");
            let bins = std::env::var_os("DIRECTLINK_SIDECAR_DIR")
                .map(PathBuf::from)
                .or_else(|| {
                    resources
                        .join(directlink_platform::binary_name("easytier-core"))
                        .is_file()
                        .then_some(resources)
                });
            let engine = Desktop::open(&home, bins)?;
            app.manage(AppState {
                minimize: AtomicBool::new(engine.prefs.minimize),
                closing: AtomicBool::new(false),
                engine: Mutex::new(engine),
                view: Mutex::new(serde_json::json!({"state":"loading"})),
                copied_invite: Mutex::new(None),
                diagnostics: Mutex::new(None),
            });
            tray::install(app.handle())?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let state = window.state::<AppState>();
                if state.minimize.load(Ordering::Acquire) && !state.closing.load(Ordering::Acquire)
                {
                    api.prevent_close();
                    let _ = window.emit("conceal", ());
                    let _ = window.hide();
                } else {
                    window.app_handle().exit(0);
                }
            }
        })
        .build(tauri::generate_context!());
    let Ok(app) = app else {
        eprintln!("DirectLink 桌面初始化失败。请检查显示环境和私有配置目录。");
        return;
    };
    app.run(|app, event| {
        if let RunEvent::Exit = event {
            let state = app.state::<AppState>();
            state.closing.store(true, Ordering::Release);
            clear_clipboard(app, true);
            state.engine.lock().unwrap().shutdown();
        }
    });
}
