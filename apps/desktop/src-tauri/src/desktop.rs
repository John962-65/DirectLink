use anyhow::{anyhow, ensure, Context, Result};
use directlink_core::{
    config::{create_invite, parse_invite, Network, Profile, Protocol, Transport, DEFAULT_SUBNET},
    daemon::{self, Request, Target},
    desktop_session::DesktopSession,
    secret::{install, NativeStore, Secret, SecretStore},
};
use directlink_platform::{
    atomic_write,
    launcher::{self, Client},
    private_dir, read_private,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    net::SocketAddrV4,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread::JoinHandle,
};
use tempfile::TempDir;
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Preferences {
    pub minimize: bool,
    pub paths: BTreeMap<Client, PathBuf>,
    pub favorites: BTreeMap<Uuid, Client>,
}
impl Default for Preferences {
    fn default() -> Self {
        Self {
            minimize: true,
            paths: BTreeMap::new(),
            favorites: BTreeMap::new(),
        }
    }
}
pub struct Desktop {
    pub home: PathBuf,
    sidecars: Option<PathBuf>,
    session: Option<DesktopSession>,
    temporary: Option<TempDir>,
    owner: Option<JoinHandle<Result<()>>>,
    stop: Arc<AtomicBool>,
    pub prefs: Preferences,
}
pub struct AppState {
    pub engine: Mutex<Desktop>,
    pub minimize: AtomicBool,
    pub closing: AtomicBool,
    pub view: Mutex<Value>,
    pub diagnostics: Mutex<Option<(Uuid, directlink_core::diagnostics::Report)>>,
    pub copied_invite: Mutex<Option<directlink_platform::clipboard::InviteClipboard>>,
}
impl Desktop {
    pub fn open(home: &Path, sidecars: Option<PathBuf>) -> Result<Self> {
        let home = private_dir(home)?;
        let path = home.join("desktop.json");
        let prefs = if path.try_exists()? {
            serde_json::from_slice(&read_private(&path)?)
                .map_err(|_| anyhow!("桌面偏好文件无法读取"))?
        } else {
            Preferences::default()
        };
        let session = DesktopSession::open(&home)?;
        let temporary = tempfile::Builder::new()
            .prefix("desktop-files-")
            .tempdir_in(&home)?;
        Ok(Self {
            home,
            sidecars,
            session: Some(session),
            temporary: Some(temporary),
            owner: None,
            stop: Arc::new(AtomicBool::new(false)),
            prefs,
        })
    }
    fn session(&self) -> Result<Uuid> {
        self.session
            .as_ref()
            .map(|s| s.id)
            .context("桌面端正在退出")
    }
    fn start(&mut self) -> Result<()> {
        if self.owner.as_ref().is_some_and(|j| j.is_finished()) {
            self.owner
                .take()
                .unwrap()
                .join()
                .map_err(|_| anyhow!("隧道进程已停止"))??;
        }
        if self.owner.is_none() {
            self.owner = daemon::start_if_idle(
                self.home.clone(),
                self.sidecars.as_deref(),
                self.stop.clone(),
            )?;
        }
        Ok(())
    }
    pub fn snapshot(&mut self) -> Result<Value> {
        let session = self.session()?;
        if !self.home.join("config.toml").try_exists()? {
            return Ok(json!({"state":"unpaired"}));
        }
        let p = Profile::load(&self.home)?;
        let mut v = match self
            .start()
            .and_then(|_| self.request(Request::DesktopStatus { session }))
        {
            Ok(v) => v,
            Err(_) => {
                json!({"state":"unavailable","issue":"无法读取隧道状态。请检查系统钥匙串、EasyTier 组件及守护进程版本。"})
            }
        };
        v["name"] = json!(p.hostname);
        v["ip"] = json!(p.virtual_ip);
        v["network"] = json!(p.network.network_name);
        v["services"] = json!(p.services);
        v["favorites"] = json!(self.prefs.favorites);
        Ok(v)
    }
    pub fn request(&self, r: Request) -> Result<Value> {
        daemon::request(&self.home, r)
    }
    pub fn create(
        &mut self,
        name: String,
        device: Option<String>,
        relays: Vec<String>,
    ) -> Result<()> {
        let n = Network {
            signaling: None,
            network_name: name,
            relay_urls: relays,
            subnet_cidr: DEFAULT_SUBNET.parse()?,
        };
        self.install(n, &Secret::generate(), device)
    }
    pub fn join(&mut self, uri: &str, device: Option<String>) -> Result<()> {
        let (n, secret) = parse_invite(uri)
            .map_err(|_| anyhow!("配对码无效或版本不支持，请重新复制完整配对码"))?;
        self.install(n, &secret, device)
    }
    fn install(&mut self, n: Network, secret: &Secret, device: Option<String>) -> Result<()> {
        let profile =
            Profile::new(n, device, vec![]).context("请检查网络名称、设备名称和中继地址")?;
        install(&self.home, &NativeStore(&self.home), profile, secret)
            .context("创建配置失败，请检查系统钥匙串是否已解锁，以及本机是否已加入网络")?;
        self.start()
    }
    pub fn invite(&self) -> Result<Zeroizing<String>> {
        let p = Profile::load(&self.home)?;
        create_invite(
            &p.invite_network(vec![])?,
            &NativeStore(&self.home).get(&p)?,
        )
    }
    pub fn save_prefs(&mut self, update: impl FnOnce(&mut Preferences)) -> Result<()> {
        let mut next = self.prefs.clone();
        update(&mut next);
        ensure!(next.favorites.len() <= 128, "常用设备已满");
        atomic_write(&self.home.join("desktop.json"), &serde_json::to_vec(&next)?)?;
        self.prefs = next;
        Ok(())
    }
    pub fn settings(&self) -> Result<Value> {
        let profile = if self.home.join("config.toml").try_exists()? {
            Some(Profile::load(&self.home)?)
        } else {
            None
        };
        let installed: BTreeMap<_, _> = Client::ALL
            .into_iter()
            .map(|c| {
                (
                    c,
                    launcher::detect(c, self.prefs.paths.get(&c).map(PathBuf::as_path)).is_some(),
                )
            })
            .collect();
        Ok(
            json!({"minimize":self.prefs.minimize,"paths":self.prefs.paths,"installed":installed,
            "relays":profile.as_ref().map(|p|&p.network.relay_urls).cloned().unwrap_or_default(),
            "linux_port_range":std::env::consts::OS=="linux",
            "acceleration":profile.as_ref().map(|p|p.acceleration.clone()).unwrap_or_default(),
            "transport":profile.map(|p|p.transport).unwrap_or_default()}),
        )
    }
    fn connect(&self, device: Uuid, target: Target) -> Result<(SocketAddrV4, bool)> {
        let v = self.request(Request::DesktopConnect {
            session: self.session()?,
            device,
            target,
        })?;
        let bind = v["bind"].as_str().context("缺少本机转发地址")?.parse()?;
        Ok((bind, v["created"] == true))
    }
    pub fn launch(&mut self, device: Uuid, client: Client) -> Result<String> {
        let program = launcher::detect(client, self.prefs.paths.get(&client).map(PathBuf::as_path))
            .context("客户端未安装或路径无效，请在设置中指定可执行文件或下载客户端")?;
        let ssh_user = if client == Client::Ssh {
            Profile::load(&self.home)?.ssh_usernames.remove(&device)
        } else {
            None
        };
        let (bind, created) = self.connect(
            device,
            Target::Client {
                service: client.service().into(),
            },
        )?;
        let temp = self.temporary.as_ref().context("桌面端正在退出")?;
        if let Err(e) =
            program.launch_with_ssh_username(bind, device, temp.path(), ssh_user.as_deref())
        {
            if created {
                self.release(Some(bind))?;
            }
            return Err(e);
        }
        if self
            .prefs
            .favorites
            .get(&device)
            .is_some_and(|v| *v != client)
        {
            self.save_prefs(|p| {
                p.favorites.insert(device, client);
            })?;
        }
        Ok(bind.to_string())
    }
    pub fn port(&self, device: Uuid, port: u16, protocol: Protocol) -> Result<String> {
        Ok(self
            .connect(device, Target::Port { port, protocol })?
            .0
            .to_string())
    }
    pub fn release(&self, bind: Option<SocketAddrV4>) -> Result<()> {
        self.request(Request::DesktopRelease {
            session: self.session()?,
            bind,
        })?;
        Ok(())
    }
    pub fn configure(&self, relays: Vec<String>, transport: Transport) -> Result<()> {
        self.request(Request::Configure {
            relays,
            transport,
            signaling: None,
        })?;
        Ok(())
    }
    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(j) = self.owner.take() {
            let _ = j.join();
        } else if self.home.join("control.json").is_file() {
            let _ = self.release(None);
        }
        self.session.take();
        self.temporary.take();
    }
}
impl Drop for Desktop {
    fn drop(&mut self) {
        if self.session.is_some() {
            self.shutdown();
        }
    }
}
