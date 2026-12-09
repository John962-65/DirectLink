//! Thread-safe embedded DirectLink facade. Async calls run blocking core operations
//! on Tokio's blocking pool. Clones refer to one session and one lifecycle lock.
#![forbid(unsafe_code)]
mod events;
use anyhow::{anyhow, ensure, Context, Result};
use directlink_core::{
    config::{create_invite, parse_invite},
    daemon::{self, Request, Target},
    desktop_session::DesktopSession,
    diagnostics::{self, Format},
    secret::{install, NativeStore, Secret, SecretStore},
    sidecar::Binaries,
};
pub use directlink_core::{
    config::{Network, Profile, SignalingMode, Transport},
    devices::Device,
    diagnostics::Report,
    AuthMetadata,
};
pub use events::{Link, PeerStatus, Phase, RuntimeStatus};
use serde_json::Value;
use std::{
    net::SocketAddrV4,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use tokio::sync::watch;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Secret-bearing UI value. Explicit access only, including when copying a received invite.
pub struct PairingCode(Zeroizing<String>);
impl PairingCode {
    pub fn from_input(input: String) -> Self {
        Self(Zeroizing::new(input))
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
}

struct Running {
    profile: Uuid,
    session: DesktopSession,
    stop: Arc<AtomicBool>,
    supervisor: Option<JoinHandle<Result<()>>>,
    observer: Option<JoinHandle<()>>,
}
impl Running {
    fn close(&mut self, home: &Path, release: bool) -> Result<()> {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.observer.take() {
            worker.thread().unpark();
            let _ = worker.join();
        }
        if let Some(owner) = self.supervisor.take() {
            owner
                .join()
                .map_err(|_| anyhow!("supervisor stopped unexpectedly"))??;
        } else if release {
            daemon::request_for(
                home,
                Some(self.profile),
                Request::DesktopRelease {
                    session: self.session.id,
                    bind: None,
                },
            )?;
        }
        Ok(())
    }
}
struct Inner {
    home: PathBuf,
    directory: Option<PathBuf>,
    running: Option<Running>,
    events: watch::Sender<RuntimeStatus>,
}
impl Inner {
    fn idle(&self) -> Phase {
        if self.home.join("config.toml").exists() {
            Phase::Stopped
        } else {
            Phase::Unpaired
        }
    }
    fn stop(&mut self, release: bool) -> Result<()> {
        let result = self
            .running
            .take()
            .map_or(Ok(()), |mut r| r.close(&self.home, release));
        events::publish(&self.events, RuntimeStatus::idle(self.idle()));
        result
    }
    fn start(&mut self) -> Result<()> {
        let profile = Profile::load(&self.home)?.node_id;
        if let Some(r) = &self.running {
            if profile == r.profile
                && r.supervisor.as_ref().is_none_or(|j| !j.is_finished())
                && self.home.join("control.json").is_file()
            {
                return Ok(());
            }
            self.stop(false)?;
        }
        let session = DesktopSession::open(&self.home)?;
        let stop = Arc::new(AtomicBool::new(false));
        let supervisor = daemon::start_if_idle_with(self.home.clone(), stop.clone(), || {
            Binaries::embedded(self.directory.as_deref())
        })?;
        let mut running = Running {
            session,
            profile,
            stop,
            supervisor,
            observer: None,
        };
        let launch = (|| {
            let due = Instant::now() + Duration::from_secs(15);
            while !self.home.join("control.json").is_file() {
                ensure!(
                    Instant::now() < due
                        && running.supervisor.as_ref().is_none_or(|j| !j.is_finished()),
                    "supervisor did not start"
                );
                thread::sleep(Duration::from_millis(30));
            }
            // An independently owned daemon must satisfy the same Windows binary lock.
            daemon::request_for(&self.home, Some(profile), Request::EmbeddedInfo)?;
            events::publish(&self.events, RuntimeStatus::idle(Phase::Starting));
            let (home, stop, sender, session) = (
                self.home.clone(),
                running.stop.clone(),
                self.events.clone(),
                running.session.id,
            );
            running.observer = Some(
                thread::Builder::new()
                    .name("directlink-events".into())
                    .spawn(move || {
                        while !stop.load(Ordering::Acquire) {
                            let state = daemon::request_for(
                                &home,
                                Some(profile),
                                Request::DesktopStatus { session },
                            )
                            .map(|v| RuntimeStatus::from_wire(&v))
                            .unwrap_or_else(|_| {
                                RuntimeStatus::idle(if home.join("config.toml").exists() {
                                    Phase::Unavailable
                                } else {
                                    Phase::Unpaired
                                })
                            });
                            events::publish(&sender, state);
                            thread::park_timeout(Duration::from_secs(2));
                        }
                    })?,
            );
            Ok(())
        })();
        if let Err(e) = launch {
            running.close(&self.home, false)?;
            return Err(e);
        }
        self.running = Some(running);
        Ok(())
    }
    fn session(&self) -> Result<Uuid> {
        Ok(self
            .running
            .as_ref()
            .context("embedded runtime is stopped")?
            .session
            .id)
    }
    fn request(&self, r: Request) -> Result<Value> {
        daemon::request_for(&self.home, self.running.as_ref().map(|r| r.profile), r)
    }
}
impl Drop for Inner {
    fn drop(&mut self) {
        let _ = self.stop(true);
    }
}

#[derive(Clone)]
pub struct DirectLinkRuntime {
    inner: Arc<Mutex<Inner>>,
    events: watch::Sender<RuntimeStatus>,
}
impl DirectLinkRuntime {
    pub fn new(home: &Path, sidecar_directory: Option<PathBuf>) -> Result<Self> {
        let home = directlink_platform::private_dir(home)?;
        let phase = if home.join("config.toml").try_exists()? {
            Phase::Stopped
        } else {
            Phase::Unpaired
        };
        let (events, _) = watch::channel(RuntimeStatus::idle(phase));
        Ok(Self {
            inner: Arc::new(Mutex::new(Inner {
                home,
                directory: sidecar_directory,
                running: None,
                events: events.clone(),
            })),
            events,
        })
    }
    /// Initial state is available via borrow(), subsequent changes via changed().await.
    pub fn subscribe(&self) -> watch::Receiver<RuntimeStatus> {
        self.events.subscribe()
    }
    async fn call<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Inner) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let inner = self.inner.clone();
        tokio::task::spawn_blocking(move || {
            let mut state = inner
                .lock()
                .map_err(|_| anyhow!("embedded runtime unavailable"))?;
            f(&mut state)
        })
        .await
        .map_err(|_| anyhow!("embedded operation interrupted"))?
    }
    pub async fn start(&self) -> Result<()> {
        self.call(Inner::start).await
    }
    pub async fn stop(&self) -> Result<()> {
        self.call(|i| i.stop(true)).await
    }

    /// Create a new local profile and its invite. start() independently controls network I/O.
    pub async fn pair_create(
        &self,
        network: Network,
        name: Option<String>,
        listeners: Vec<String>,
    ) -> Result<PairingCode> {
        self.call(move |i| {
            ensure!(
                network.signaling.is_some(),
                "select an explicit signaling mode"
            );
            let p = Profile::new(network, name, listeners)?;
            let secret = Secret::generate();
            let invite = create_invite(&p.network, &secret)?;
            install(&i.home, &NativeStore(&i.home), p, &secret)?;
            events::publish(&i.events, RuntimeStatus::idle(Phase::Stopped));
            Ok(PairingCode(invite))
        })
        .await
    }
    pub async fn pair_code(&self) -> Result<PairingCode> {
        self.call(|i| {
            let p = Profile::load(&i.home)?;
            Ok(PairingCode(create_invite(
                &p.invite_network(vec![])?,
                &NativeStore(&i.home).get(&p)?,
            )?))
        })
        .await
    }
    pub async fn pair_join(
        &self,
        code: PairingCode,
        name: Option<String>,
        listeners: Vec<String>,
    ) -> Result<()> {
        self.call(move |i| {
            let (n, s) = parse_invite(code.expose())?;
            install(
                &i.home,
                &NativeStore(&i.home),
                Profile::new(n, name, listeners)?,
                &s,
            )?;
            events::publish(&i.events, RuntimeStatus::idle(Phase::Stopped));
            Ok(())
        })
        .await
    }
    pub async fn leave_network(&self) -> Result<()> {
        self.call(|i| {
            i.request(Request::LeaveNetwork)?;
            i.stop(false)
        })
        .await
    }
    pub async fn list_peers(&self) -> Result<Vec<Device>> {
        self.call(|i| {
            let status = i.request(Request::DesktopStatus {
                session: i.session()?,
            })?;
            Ok(serde_json::from_value(
                status
                    .get("devices")
                    .cloned()
                    .unwrap_or_else(|| serde_json::json!([])),
            )?)
        })
        .await
    }
    pub async fn ensure_forward(&self, device: Uuid, service: String) -> Result<SocketAddrV4> {
        self.call(move |i| {
            let v = i.request(Request::DesktopConnect {
                session: i.session()?,
                device,
                target: Target::Client { service },
            })?;
            let addr: SocketAddrV4 = serde_json::from_value(v["bind"].clone())?;
            ensure!(
                addr.ip().is_loopback() && addr.port() != 0,
                "invalid local forward"
            );
            Ok(addr)
        })
        .await
    }
    pub async fn release_forward(&self, device: Uuid, service: String) -> Result<()> {
        self.call(move |i| {
            i.request(Request::ReleaseDevice {
                session: i.session()?,
                device,
                service,
            })?;
            Ok(())
        })
        .await
    }
    async fn update(&self, request: Request) -> Result<()> {
        self.call(move |i| {
            i.request(request)?;
            Ok(())
        })
        .await
    }
    pub async fn set_service_exposed(&self, service: String, enabled: bool) -> Result<()> {
        self.update(Request::Expose { service, enabled }).await
    }
    pub async fn force_disconnect(&self) -> Result<()> {
        self.update(Request::Restart).await
    }
    pub async fn set_signaling(
        &self,
        signaling: SignalingMode,
        relays: Vec<String>,
        transport: Transport,
    ) -> Result<()> {
        self.update(Request::Configure {
            relays,
            transport,
            signaling: Some(signaling),
        })
        .await
    }
    pub async fn set_ssh_username(&self, device: Uuid, username: Option<String>) -> Result<()> {
        self.update(Request::SshUsername { device, username }).await
    }
    pub async fn ssh_username(&self, device: Uuid) -> Result<Option<String>> {
        self.call(move |i| Ok(Profile::load(&i.home)?.ssh_usernames.get(&device).cloned()))
            .await
    }
    pub async fn enable_auth_metadata(&self, enabled: bool) -> Result<()> {
        self.update(Request::AuthMetadataEnabled(enabled)).await
    }
    pub async fn auth_metadata(&self, device: Uuid) -> Result<AuthMetadata> {
        self.call(move |i| {
            Ok(serde_json::from_value(
                i.request(Request::AuthMetadata { device })?,
            )?)
        })
        .await
    }
    pub async fn acceleration_status(&self) -> Result<Value> {
        self.call(|i| {
            Ok(i.request(Request::DesktopStatus {
                session: i.session()?,
            })?["acceleration"]
                .take())
        })
        .await
    }
    pub async fn run_diagnostics(&self) -> Result<Report> {
        self.call(|i| Ok(diagnostics::diagnose(&i.home))).await
    }
    pub async fn export_diagnostics(&self, report: Arc<Report>, path: PathBuf) -> Result<()> {
        self.call(move |_| report.export(&path, Format::for_path(&path)?))
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cloneable_runtime_projects_events_and_serializes_profile_updates() -> Result<()> {
        fn thread_safe<T: Send + Sync + Clone>() {}
        thread_safe::<DirectLinkRuntime>();
        let dir = tempfile::tempdir()?;
        let runtime = DirectLinkRuntime::new(&dir.path().join("profile"), None)?;
        let events = runtime.subscribe();
        assert_eq!(events.borrow().phase, Phase::Unpaired);
        let home = runtime.inner.lock().unwrap().home.clone();
        let p = Profile::new(
            Network {
                network_name: "fixture".into(),
                signaling: Some(SignalingMode::Lan),
                subnet_cidr: directlink_core::config::DEFAULT_SUBNET.parse()?,
                relay_urls: vec![],
            },
            None,
            vec!["tcp://127.0.0.1:0".into()],
        )?;
        p.save(&home)?;
        let executor = tokio::runtime::Builder::new_current_thread().build()?;
        executor.block_on(async {
            let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
            let copy = runtime.clone();
            let update =
                tokio::spawn(
                    async move { copy.set_ssh_username(a, Some("fixture-a".into())).await },
                );
            runtime
                .set_ssh_username(b, Some("fixture-b".into()))
                .await?;
            update.await??;
            assert!(runtime
                .set_ssh_username(a, Some("-invalid".into()))
                .await
                .is_err());
            assert_eq!(runtime.ssh_username(a).await?.as_deref(), Some("fixture-a"));
            assert_eq!(runtime.ssh_username(b).await?.as_deref(), Some("fixture-b"));
            runtime.set_ssh_username(b, None).await?;
            assert!(runtime.ssh_username(b).await?.is_none());
            runtime.stop().await?;
            assert_eq!(events.borrow().phase, Phase::Stopped);
            Ok::<_, anyhow::Error>(())
        })?;
        let device = Uuid::new_v4();
        let wire = serde_json::json!({"state":"up","devices":[{"id":device,"name":"private-device","ip":"192.0.2.10","link":"lan","latency":"2.5","loss":"0%"}],"acceleration":{"proxy":{"state":"verified","exclusions":["192.0.2.10"]}}});
        let status = RuntimeStatus::from_wire(&wire);
        assert_eq!(status.peers[0].latency_ms, Some(2.5));
        assert_eq!(status.proxy, Some("verified"));
        let exported = serde_json::to_string(&status)?;
        assert!(!exported.contains("192.0.2.10") && !exported.contains("private-device"));
        Ok(())
    }
}
