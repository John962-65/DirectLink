use super::desktop::{AppState, Desktop};
use anyhow::{ensure, Result};
use directlink_core::{
    config::{Acceleration, Protocol, Transport},
    daemon::Request,
    diagnostics::{diagnose, Format},
};
use directlink_platform::launcher::{self, Client};
use serde_json::Value;
use std::{collections::BTreeMap, net::SocketAddrV4, path::PathBuf, sync::atomic::Ordering};
use tauri::{AppHandle, Manager, State};
use tauri_plugin_autostart::ManagerExt;
use tauri_plugin_opener::OpenerExt;
use uuid::Uuid;
use zeroize::Zeroizing;

type Reply<T> = std::result::Result<T, String>;
pub async fn work<T: Send + 'static>(
    app: AppHandle,
    job: impl FnOnce(&mut Desktop) -> Result<T> + Send + 'static,
) -> Reply<T> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let mut desktop = state.engine.lock().unwrap();
        ensure!(!state.closing.load(Ordering::Acquire), "桌面端正在退出");
        job(&mut desktop)
    })
    .await
    .map_err(|_| "桌面任务已中止".to_owned())?
    .map_err(|e| e.to_string())
}
#[tauri::command]
pub fn snapshot(state: State<'_, AppState>) -> Value {
    state.view.lock().unwrap().clone()
}
#[tauri::command]
pub async fn refresh_snapshot(app: AppHandle) -> Reply<Value> {
    work(app, Desktop::snapshot).await
}

#[tauri::command]
pub async fn run_diagnostics(app: AppHandle) -> Reply<Value> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let home = state.engine.lock().unwrap().home.clone();
        let report = diagnose(&home);
        let id = Uuid::new_v4();
        let view = serde_json::json!({ "id": id, "report": report });
        *state.diagnostics.lock().unwrap() = Some((id, report));
        view
    })
    .await
    .map_err(|_| "体检任务已中止".into())
}
#[tauri::command]
pub fn last_diagnostics(state: State<'_, AppState>) -> Option<Value> {
    state
        .diagnostics
        .lock()
        .unwrap()
        .as_ref()
        .map(|(id, report)| serde_json::json!({ "id": id, "report": report }))
}

#[tauri::command]
pub async fn export_diagnostics(app: AppHandle, id: Uuid, format: Format) -> Reply<String> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let latest = state.diagnostics.lock().unwrap();
        let (_, report) = latest
            .as_ref()
            .filter(|(key, _)| *key == id)
            .ok_or("请先读取最近一次体检结果")?;
        let dir = app
            .path()
            .download_dir()
            .or_else(|_| app.path().home_dir().map(|dir| dir.join("Downloads")))
            .map_err(|_| "无法定位下载文件夹")?;
        std::fs::create_dir_all(&dir).map_err(|_| "无法打开下载文件夹")?;
        let name = format!(
            "DirectLink-diagnostics-{}.{}",
            Uuid::new_v4(),
            format.extension()
        );
        report
            .export(&dir.join(&name), format)
            .map_err(|e| e.to_string())?;
        Ok(name)
    })
    .await
    .map_err(|_| "导出任务已中止".to_owned())?
}

#[tauri::command]
pub async fn create_network(
    app: AppHandle,
    name: String,
    device: Option<String>,
    relays: Vec<String>,
) -> Reply<()> {
    work(app, move |d| d.create(name, device, relays)).await
}
#[tauri::command]
pub async fn join_network(app: AppHandle, invite: String, device: Option<String>) -> Reply<()> {
    let invite = Zeroizing::new(invite);
    work(app, move |d| d.join(&invite, device)).await
}
#[tauri::command]
pub async fn reveal_invite(app: AppHandle) -> Reply<String> {
    work(app, |d| Ok(d.invite()?.to_string())).await
}
#[tauri::command]
pub async fn copy_invite(app: AppHandle, displayed: Option<String>) -> Reply<()> {
    let displayed = displayed.map(Zeroizing::new);
    let invite = work(app.clone(), |d| d.invite()).await?;
    if displayed
        .as_ref()
        .is_some_and(|value| value.as_str() != invite.as_str())
    {
        return Err("网络地址已变化，请隐藏并重新生成配对码".into());
    }
    let state = app.state::<AppState>();
    let mut copied = state.copied_invite.lock().unwrap();
    let clipboard =
        directlink_platform::clipboard::InviteClipboard::copy(invite).map_err(|e| e.to_string())?;
    *copied = Some(clipboard);
    let timer = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(directlink_platform::clipboard::LIFETIME).await;
        clear_clipboard(&timer, false);
    });
    Ok(())
}
pub fn clear_clipboard(app: &AppHandle, force: bool) {
    let state = app.state::<AppState>();
    let mut copied = state.copied_invite.lock().unwrap();
    if copied
        .as_mut()
        .is_some_and(|c| c.expire(force).unwrap_or(false))
    {
        copied.take();
    }
}
#[tauri::command]
pub async fn custom_service(
    app: AppHandle,
    port: u16,
    protocol: Protocol,
    present: bool,
) -> Reply<()> {
    work(app, move |d| {
        d.request(Request::CustomService {
            port,
            protocol,
            present,
        })?;
        Ok(())
    })
    .await
}
#[tauri::command]
pub async fn set_exposure(app: AppHandle, service: String, enabled: bool) -> Reply<()> {
    work(app, move |d| {
        d.request(Request::Expose { service, enabled })?;
        Ok(())
    })
    .await
}
#[tauri::command]
pub async fn restart_tunnel(app: AppHandle) -> Reply<()> {
    work(app, |d| {
        d.request(Request::Restart)?;
        Ok(())
    })
    .await
}
#[tauri::command]
pub async fn launch_client(app: AppHandle, device: Uuid, client: Client) -> Reply<String> {
    work(app, move |d| d.launch(device, client)).await
}
#[tauri::command]
pub async fn connect_port(
    app: AppHandle,
    device: Uuid,
    port: u16,
    protocol: Protocol,
) -> Reply<String> {
    work(app, move |d| d.port(device, port, protocol)).await
}
#[tauri::command]
pub async fn disconnect(app: AppHandle, bind: SocketAddrV4) -> Reply<()> {
    work(app, move |d| d.release(Some(bind))).await
}
#[tauri::command]
pub async fn set_favorite(app: AppHandle, device: Uuid, client: Option<Client>) -> Reply<()> {
    work(app, move |d| {
        d.save_prefs(|p| {
            if let Some(c) = client {
                p.favorites.insert(device, c);
            } else {
                p.favorites.remove(&device);
            }
        })
    })
    .await
}
#[tauri::command]
pub async fn get_settings(app: AppHandle) -> Reply<Value> {
    let mut v = work(app.clone(), |d| d.settings()).await?;
    v["autostart"] = app
        .autolaunch()
        .is_enabled()
        .map(Value::Bool)
        .unwrap_or(Value::Null);
    Ok(v)
}
#[tauri::command]
pub async fn save_desktop(
    app: AppHandle,
    minimize: bool,
    paths: BTreeMap<Client, PathBuf>,
) -> Reply<()> {
    work(app.clone(), move |d| {
        for (&kind, path) in &paths {
            ensure!(
                d.prefs.paths.get(&kind) == Some(path)
                    || launcher::detect(kind, Some(path)).is_some(),
                "客户端路径无效，请使用已安装客户端的绝对路径"
            );
        }
        d.save_prefs(|p| {
            p.paths = paths;
            p.minimize = minimize
        })
    })
    .await?;
    app.state::<AppState>()
        .minimize
        .store(minimize, Ordering::Release);
    Ok(())
}
#[tauri::command]
pub fn set_autostart(app: AppHandle, enabled: bool) -> Reply<()> {
    let native = app.autolaunch();
    (if enabled {
        native.enable()
    } else {
        native.disable()
    })
    .map_err(|_| "系统无法更新开机自启设置".into())
}
#[tauri::command]
pub async fn save_transport(
    app: AppHandle,
    relays: Vec<String>,
    transport: Transport,
) -> Reply<()> {
    work(app, move |d| d.configure(relays, transport)).await
}
#[tauri::command]
pub async fn save_acceleration(app: AppHandle, options: Acceleration) -> Reply<()> {
    work(app, move |d| {
        d.request(Request::Acceleration(options))?;
        Ok(())
    })
    .await
}
#[tauri::command]
pub fn download_client(app: AppHandle, client: Client) -> Reply<()> {
    app.opener()
        .open_url(client.download(), None::<&str>)
        .map_err(|_| "无法打开官方下载页面".into())
}
