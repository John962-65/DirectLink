use super::{commands, desktop::AppState};
use std::{sync::atomic::Ordering, thread, time::Duration};
use tauri::{
    menu::{Menu, MenuItem, PredefinedMenuItem, Submenu},
    tray::TrayIconBuilder,
    AppHandle, Emitter, Manager, Wry,
};
use uuid::Uuid;

pub fn show(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}
fn clicked(app: &AppHandle, id: &str) {
    match id {
        "open" => show(app),
        "quit" => app.exit(0),
        "restart" => run_action(app.clone(), None),
        other => {
            if let Ok(device) = other.parse::<Uuid>() {
                run_action(app.clone(), Some(device));
            }
        }
    }
}
fn run_action(app: AppHandle, device: Option<Uuid>) {
    tauri::async_runtime::spawn(async move {
        let result = if let Some(id) = device {
            commands::work(app.clone(), move |d| {
                let client = *d
                    .prefs
                    .favorites
                    .get(&id)
                    .ok_or_else(|| anyhow::anyhow!("设备已从常用列表移除"))?;
                d.launch(id, client)
            })
            .await
            .map(|_| "已唤起客户端")
        } else {
            commands::restart_tunnel(app.clone())
                .await
                .map(|_| "隧道正在重启")
        };
        if result.is_err() {
            show(&app);
        }
        let _ = app.emit_to(
            "main",
            "notice",
            result.unwrap_or("操作失败，请在设备页检查在线状态及客户端路径"),
        );
    });
}
fn item(app: &AppHandle, id: &str, name: &str, enabled: bool) -> tauri::Result<MenuItem<Wry>> {
    MenuItem::with_id(app, id, name, enabled, None::<&str>)
}
pub fn install(app: &AppHandle) -> tauri::Result<()> {
    let status = item(app, "status", "正在读取隧道状态", false)?;
    let open = item(app, "open", "打开 DirectLink", true)?;
    let favorites = Submenu::new(app, "常用设备", false)?;
    let restart = item(app, "restart", "重启隧道", false)?;
    let quit = item(app, "quit", "退出 DirectLink", true)?;
    let sep = PredefinedMenuItem::separator(app)?;
    let menu = Menu::with_items(app, &[&status, &open, &favorites, &restart, &sep, &quit])?;
    TrayIconBuilder::with_id("directlink")
        .icon(app.default_window_icon().unwrap().clone())
        .tooltip("DirectLink")
        .menu(&menu)
        .show_menu_on_left_click(true)
        .on_menu_event(|app, event| clicked(app, event.id().as_ref()))
        .build(app)?;
    let app = app.clone();
    thread::spawn(move || {
        let mut previous = None;
        loop {
            let state = app.state::<AppState>();
            if state.closing.load(Ordering::Acquire) {
                break;
            }
            let v = state.engine.lock().unwrap().snapshot().unwrap_or_else(|_| {
                serde_json::json!({
                "state":"unavailable","issue":"配置读取失败，请检查配置目录的所有权和权限。"})
            });
            *state.view.lock().unwrap() = v.clone();
            let _ = app.emit_to("main", "snapshot", &v);
            let online = v["devices"].as_array().map(Vec::len).unwrap_or(0);
            let label = match v["state"].as_str() {
                Some("up") => format!("隧道在线 · {online} 台远端设备"),
                Some("unpaired") => "尚未加入网络".into(),
                Some("starting") => "隧道启动中".into(),
                _ => "隧道离线".into(),
            };
            let mut entries = Vec::new();
            if let Some(devices) = v["devices"].as_array() {
                for dev in devices {
                    let Some(id) = dev["id"].as_str() else {
                        continue;
                    };
                    if let Some(client) = v["favorites"][id].as_str() {
                        entries.push((
                            id.to_owned(),
                            format!("{} · {}", dev["name"].as_str().unwrap_or("设备"), client),
                        ));
                    }
                }
            }
            let next = (label, entries);
            if previous.as_ref() != Some(&next) {
                let _ = status.set_text(&next.0);
                let _ = restart.set_enabled(v["state"] == "up" || v["state"] == "starting");
                if let Ok(items) = favorites.items() {
                    for i in items {
                        let _ = favorites.remove(&i);
                    }
                }
                for (id, label) in &next.1 {
                    if let Ok(i) = item(&app, id, label, true) {
                        let _ = favorites.append(&i);
                    }
                }
                let _ = favorites.set_enabled(!next.1.is_empty());
                previous = Some(next);
            }
            commands::clear_clipboard(&app, false);
            for _ in 0..8 {
                if state.closing.load(Ordering::Acquire) {
                    return;
                }
                if state.minimize.load(Ordering::Acquire) {
                    if let Some(w) = app.get_webview_window("main") {
                        if w.is_visible().unwrap_or(false) && w.is_minimized().unwrap_or(false) {
                            let _ = w.emit("conceal", ());
                            let _ = w.hide();
                        }
                    }
                }
                thread::sleep(Duration::from_millis(250));
            }
        }
    });
    Ok(())
}
