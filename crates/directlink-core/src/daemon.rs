//! One foreground owner per profile. All live mutations run on its event loop.
use crate::{
    config::{try_owner, Acceleration, Profile, Protocol, Service, Transport},
    desktop_session, devices,
    easytier_cli::{EasyTierClient, ForwardControl, Peer},
    forwarder::{resolve, ForwardPool, UncertainRules, SMOLTCP_ANCHOR},
    secret::{NativeStore, Secret, SecretStore},
    sidecar::{apply_ports, control_listener, Binaries, Sidecar},
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use directlink_platform::{atomic_write, read_private};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{ErrorKind, Read, Write},
    net::{Ipv4Addr, SocketAddrV4, TcpStream},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

#[derive(Serialize, Deserialize)]
pub enum Request {
    CustomService {
        port: u16,
        protocol: Protocol,
        present: bool,
    },
    Status,
    DiagnosticPeers,
    Expose {
        service: String,
        enabled: bool,
    },
    Connect {
        peer: String,
        service: String,
    },
    Disconnect {
        peer: String,
        service: String,
    },
    DesktopStatus {
        session: Uuid,
    },
    DesktopConnect {
        session: Uuid,
        device: Uuid,
        target: Target,
    },
    DesktopRelease {
        session: Uuid,
        bind: Option<SocketAddrV4>,
    },
    Restart,
    Acceleration(Acceleration),
    Configure {
        relays: Vec<String>,
        transport: Transport,
    },
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase", tag = "kind")]
pub enum Target {
    Client { service: String },
    Port { port: u16, protocol: Protocol },
}
impl Target {
    fn service(self, profile: &Profile) -> Result<(String, Service)> {
        match self {
            Self::Client { service } => {
                let def = profile
                    .services
                    .get(&service)
                    .context("unknown service")?
                    .clone();
                Ok((service, def))
            }
            Self::Port { port, protocol } => {
                ensure!(port != 0, "invalid service port");
                Ok((
                    format!("@{}-{port}", protocol.name()),
                    Service {
                        port,
                        protocols: [protocol].into_iter().collect(),
                        enabled: false,
                    },
                ))
            }
        }
    }
}
#[derive(Serialize, Deserialize)]
struct Endpoint {
    port: u16,
    token: Uuid,
}
#[derive(Serialize, Deserialize)]
struct Message {
    token: Uuid,
    request: Request,
}
type Reply = std::result::Result<Value, String>;
const MAX_REQUEST: usize = 16 * 1024;
const MAX_REPLY: usize = 2 * 1024 * 1024;

fn receive<T: DeserializeOwned>(s: &mut TcpStream, max: usize, timeout: Duration) -> Result<T> {
    let until = Instant::now() + timeout;
    let mut read = |mut data: &mut [u8]| -> Result<()> {
        while !data.is_empty() {
            let remaining = until
                .checked_duration_since(Instant::now())
                .context("control read timed out")?;
            s.set_read_timeout(Some(remaining))?;
            let n = s.read(data)?;
            ensure!(n > 0, "control connection closed");
            data = &mut data[n..];
        }
        Ok(())
    };
    let mut len = [0; 4];
    read(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    ensure!(len <= max, "control message too large");
    let mut data = vec![0; len];
    read(&mut data)?;
    serde_json::from_slice(&data).map_err(|_| anyhow!("invalid control message"))
}
fn send(s: &mut TcpStream, msg: &impl Serialize, max: usize) -> Result<()> {
    let bytes = serde_json::to_vec(msg)?;
    ensure!(bytes.len() <= max, "control message too large");
    s.set_write_timeout(Some(Duration::from_secs(2)))?;
    s.write_all(&(bytes.len() as u32).to_be_bytes())?;
    s.write_all(&bytes)?;
    Ok(())
}
fn save_exposure(home: &Path, profile: &mut Profile, service: &str, enabled: bool) -> Result<()> {
    let mut next = profile.clone();
    next.services
        .get_mut(service)
        .context("unknown service")?
        .enabled = enabled;
    next.save(home)?;
    *profile = next;
    Ok(())
}
fn custom_service(
    home: &Path,
    profile: &mut Profile,
    port: u16,
    protocol: Protocol,
    present: bool,
) -> Result<()> {
    ensure!(port != 0, "端口范围为 1–65535");
    let mut next = profile.clone();
    let name = format!("custom-{}-{port}", protocol.name());
    if present {
        ensure!(
            !next.services.contains_key(&name)
                && !next
                    .services
                    .values()
                    .any(|s| s.port == port && s.protocols.contains(&protocol)),
            "该端口和协议已经在本机服务列表中"
        );
        next.services.insert(
            name,
            Service {
                port,
                protocols: [protocol].into_iter().collect(),
                enabled: false,
            },
        );
    } else {
        let service = next.services.get(&name).context("自定义服务不存在")?;
        ensure!(!service.enabled, "请先撤销该服务的暴露");
        next.services.remove(&name);
    }
    next.save(home)?;
    *profile = next;
    Ok(())
}
pub fn request(home: &Path, request: Request) -> Result<Value> {
    if let Some(_owner) = try_owner(home)? {
        let mut p = Profile::load(home)?;
        return match request {
            Request::CustomService {
                port,
                protocol,
                present,
            } => {
                custom_service(home, &mut p, port, protocol, present)?;
                Ok(Value::Null)
            }
            Request::Status | Request::DesktopStatus { .. } => {
                Ok(json!({"state":"down","virtual_ip":p.virtual_ip,"peers":[],"forwards":[]}))
            }
            Request::Expose { service, enabled } => {
                save_exposure(home, &mut p, &service, enabled)?;
                Ok(json!({"state":"down","service":service,"enabled":enabled}))
            }
            Request::Configure { relays, transport } => {
                configure(home, &mut p, relays, transport)?;
                Ok(json!({"state":"down"}))
            }
            Request::Acceleration(options) => {
                p.acceleration = options;
                p.save(home)?;
                Ok(json!({"state":"down"}))
            }
            Request::DesktopRelease { .. } => Ok(Value::Null),
            _ => bail!("daemon is down; start directlinkd up"),
        };
    }
    let e: Endpoint = serde_json::from_slice(
        &read_private(&home.join("control.json")).context("daemon control endpoint is starting")?,
    )?;
    let mut s = TcpStream::connect_timeout(
        &(Ipv4Addr::LOCALHOST, e.port).into(),
        Duration::from_secs(2),
    )?;
    send(
        &mut s,
        &Message {
            token: e.token,
            request,
        },
        MAX_REQUEST,
    )?;
    receive::<Reply>(&mut s, MAX_REPLY, Duration::from_secs(45))?.map_err(anyhow::Error::msg)
}

struct Supervisor<'a> {
    home: &'a Path,
    bins: Binaries,
    profile: Profile,
    secret: Secret,
    control_port: u16,
    maintenance: Option<crate::maintenance::Maintenance>,
    sidecar: Option<Sidecar>,
    pool: ForwardPool,
    sessions: BTreeMap<Uuid, ForwardPool>,
    next: Instant,
    backoff: Duration,
}
fn configure(
    home: &Path,
    profile: &mut Profile,
    relays: Vec<String>,
    transport: Transport,
) -> Result<()> {
    let mut next = profile.clone();
    next.network.relay_urls = relays;
    next.transport = transport;
    if next.network.relay_urls.is_empty() && next.invite_network(vec![]).is_err() {
        // A profile initialized with a relay can have exclusively ephemeral listeners.
        let port = control_listener(&next)?.local_addr()?.port();
        if let Some(listener) = next
            .listeners
            .iter_mut()
            .find(|s| s.as_str() == "tcp://0.0.0.0:0")
        {
            *listener = format!("tcp://0.0.0.0:{port}");
        }
    }
    next.save(home)?;
    *profile = next;
    Ok(())
}

#[cfg(test)]
mod desktop_tests {
    use super::*;
    use crate::config::{Network, DEFAULT_SUBNET};
    #[test]
    fn custom_services_default_to_closed_and_cannot_shadow_a_builtin() {
        let dir = tempfile::tempdir().unwrap();
        let home = directlink_platform::private_dir(&dir.path().join("test")).unwrap();
        let mut p = Profile::new(
            Network {
                network_name: "test".into(),
                relay_urls: vec![],
                subnet_cidr: DEFAULT_SUBNET.parse().unwrap(),
            },
            None,
            vec![],
        )
        .unwrap();
        assert!(custom_service(&home, &mut p, 22, Protocol::Tcp, true).is_err());
        assert!(custom_service(&home, &mut p, 0, Protocol::Udp, true).is_err());
        custom_service(&home, &mut p, 41000, Protocol::Udp, true).unwrap();
        assert_eq!(p.ports(Protocol::Udp), [0]);
        save_exposure(&home, &mut p, "custom-udp-41000", true).unwrap();
        assert_eq!(p.ports(Protocol::Udp), [41000]);
        assert_eq!(p.ports(Protocol::Tcp), [0]);
        assert!(custom_service(&home, &mut p, 41000, Protocol::Udp, false).is_err());
        save_exposure(&home, &mut p, "custom-udp-41000", false).unwrap();
        custom_service(&home, &mut p, 41000, Protocol::Udp, false).unwrap();
        assert!(!Profile::load(&home)
            .unwrap()
            .services
            .contains_key("custom-udp-41000"));
    }
}
fn conflicting_ip(p: &Profile, peers: &[Peer]) -> Result<Option<Ipv4Addr>> {
    let own = peers
        .iter()
        .find(|peer| peer.local())
        .context("missing local EasyTier peer")?;
    let id: u32 = own.id.parse()?;
    let used: BTreeSet<Ipv4Addr> = peers
        .iter()
        .filter_map(|peer| peer.ipv4.parse().ok())
        .collect();
    // The higher numeric peer ID yields, so both sides don't move in lockstep.
    let yields = peers.iter().any(|peer| {
        !peer.local()
            && peer.ipv4.parse() == Ok(p.virtual_ip)
            && peer.id.parse::<u32>().is_ok_and(|other| other < id)
    });
    if yields {
        Ok(Some(p.available_ip(&used)?))
    } else {
        Ok(None)
    }
}

impl Supervisor<'_> {
    fn restart(&mut self) {
        self.maintenance.take();
        self.sidecar.take();
        self.pool = ForwardPool::default();
        self.sessions.clear();
        self.next = Instant::now() + self.backoff;
        self.backoff = (self.backoff * 2).min(Duration::from_secs(30));
    }
    fn tick(&mut self, stop: &AtomicBool) -> Result<()> {
        if Instant::now() < self.next {
            return Ok(());
        }
        if self.maintenance.as_ref().is_some_and(|m| m.needs_rebind()) {
            self.restart();
            self.next = Instant::now();
            return Ok(());
        }
        if self.sidecar.is_none() {
            crate::maintenance::prepare_system_routes(&self.profile, stop)?;
            if stop.load(Ordering::Acquire) {
                return Ok(());
            }
            self.sidecar = Some(Sidecar::start(
                self.home,
                &self.bins,
                &self.profile,
                &self.secret,
            )?);
        }
        let s = self.sidecar.as_mut().unwrap();
        ensure!(s.running()?, "sidecar exited");
        if !s.ready {
            match s.cli.node() {
                Ok(n) => ensure!(
                    n.inst_id == self.profile.node_id,
                    "unexpected EasyTier RPC instance"
                ),
                Err(_) if s.started.elapsed() < Duration::from_secs(12) => {
                    self.next = Instant::now() + Duration::from_millis(200);
                    return Ok(());
                }
                Err(e) => return Err(e.context("sidecar readiness timeout")),
            }
            ensure!(
                s.cli.forwards()?.contains(&SMOLTCP_ANCHOR),
                "missing smoltcp anchor"
            );
            apply_ports(&s.cli, &self.profile)?;
            self.maintenance = Some(crate::maintenance::Maintenance::start(
                s.cli.clone(),
                self.profile.clone(),
                &self.secret,
                s.metadata.as_ref().map(|m| m.try_clone()).transpose()?,
            ));
            s.ready = true;
        }
        let peers = s.cli.peers()?;
        if let Some(ip) = conflicting_ip(&self.profile, &peers)? {
            let mut updated = self.profile.clone();
            updated.virtual_ip = ip;
            updated.save(self.home)?;
            self.profile = updated;
            bail!("virtual address collision resolved; restarting with the new address");
        }
        self.pool.reconcile(&s.cli, &peers, &self.profile)?;
        for (&id, pool) in &mut self.sessions {
            if desktop_session::active(self.home, id)? {
                pool.reconcile(&s.cli, &peers, &self.profile)?;
            } else {
                pool.clear(&s.cli)?;
            }
        }
        self.sessions.retain(|_, pool| !pool.entries().is_empty());
        if s.started.elapsed() >= Duration::from_secs(30) {
            self.backoff = Duration::from_millis(250);
        }
        self.next = Instant::now() + Duration::from_secs(2);
        Ok(())
    }
    fn handle(&mut self, r: Request) -> Result<Value> {
        if let Request::CustomService {
            port,
            protocol,
            present,
        } = r
        {
            if present {
                let mut used = self
                    .pool
                    .entries()
                    .iter()
                    .chain(self.sessions.values().flat_map(|p| p.entries()));
                ensure!(
                    port != self.control_port
                        && self.sidecar.as_ref().is_none_or(|s| s.rpc_port != port)
                        && !used.any(|f| f.bind.port() == port),
                    "该端口正在用于本机隧道控制或转发"
                );
            }
            custom_service(self.home, &mut self.profile, port, protocol, present)?;
            return Ok(Value::Null);
        }
        if let Request::Acceleration(options) = r {
            let mut next = self.profile.clone();
            next.acceleration = options;
            next.save(self.home)?;
            if next.acceleration != self.profile.acceleration {
                self.profile = next;
                self.restart();
                self.next = Instant::now();
            }
            return Ok(Value::Null);
        }
        if matches!(r, Request::Restart | Request::Configure { .. }) {
            if let Request::Configure { relays, transport } = r {
                configure(self.home, &mut self.profile, relays, transport)?;
            }
            self.restart();
            self.next = Instant::now();
            self.backoff = Duration::from_millis(250);
            return Ok(json!({"state":"restarting"}));
        }
        if let Request::Expose { service, enabled } = r {
            save_exposure(self.home, &mut self.profile, &service, enabled)?;
            if let Some(s) = self.sidecar.as_ref().filter(|s| s.ready) {
                if let Err(e) = apply_ports(&s.cli, &self.profile) {
                    self.restart();
                    return Err(e.context("profile saved; sidecar restarting to apply whitelist"));
                }
                return Ok(json!({"state":"up","service":service,"enabled":enabled}));
            }
            // A process still starting may already have read the previous profile.
            self.restart();
            return Ok(json!({"state":"restarting","service":service,"enabled":enabled}));
        }
        let Some(s) = self.sidecar.as_ref().filter(|s| s.ready) else {
            if matches!(r, Request::Status | Request::DesktopStatus { .. }) {
                return Ok(
                    json!({"state":"starting","virtual_ip":self.profile.virtual_ip,"peers":[],"forwards":[]}),
                );
            }
            if matches!(r, Request::DesktopRelease { .. }) {
                return Ok(Value::Null);
            }
            bail!("sidecar is starting");
        };
        if matches!(r, Request::DiagnosticPeers) {
            return Ok(serde_json::to_value(crate::diagnostics::node_quality(
                &s.cli.peers()?,
            ))?);
        }
        let peers = s.cli.peers()?;
        self.pool.reconcile(&s.cli, &peers, &self.profile)?;
        let acceleration = self.maintenance.as_ref().map(|m| m.report());
        match r {
            Request::Status => Ok(
                json!({"state":"up","acceleration":acceleration,"node":s.cli.node()?,"peers":peers,"forwards":self.pool.entries().iter()
                    .chain(self.sessions.values().flat_map(|p| p.entries())).collect::<Vec<_>>(),
                "whitelist":s.cli.whitelist()?}),
            ),
            Request::DesktopStatus { session } => {
                let devices = devices::online(&peers, &s.cli.device_routes()?, &self.profile);
                let forwards = self
                    .sessions
                    .get(&session)
                    .map(ForwardPool::entries)
                    .unwrap_or_default();
                Ok(
                    json!({"state":"up","acceleration":acceleration,"devices":devices,"forwards":forwards,"whitelist":s.cli.whitelist()?}),
                )
            }
            Request::DesktopConnect {
                session,
                device,
                target,
            } => {
                ensure!(
                    desktop_session::active(self.home, session)?,
                    "desktop session expired"
                );
                let selector = s
                    .cli
                    .device_routes()?
                    .iter()
                    .filter_map(|r| r.identity())
                    .find(|(id, _)| *id == device)
                    .context("device is offline")?
                    .1;
                let (peer, ip) = resolve(&peers, &selector, &self.profile)?;
                let (name, service) = target.service(&self.profile)?;
                let reserved = self
                    .profile
                    .services
                    .values()
                    .map(|s| s.port)
                    .chain([s.rpc_port, self.control_port, service.port])
                    .chain(self.pool.entries().iter().map(|f| f.bind.port()))
                    .chain(
                        self.sessions
                            .values()
                            .flat_map(|p| p.entries().iter().map(|f| f.bind.port())),
                    )
                    .collect();
                let pool = self.sessions.entry(session).or_default();
                let previous = pool
                    .entries()
                    .iter()
                    .find(|f| f.peer_id == peer.id && f.service == name)
                    .map(|f| f.bind);
                let f = pool.connect(&s.cli, peer, ip, &name, &service, &reserved)?;
                Ok(json!({"bind":f.bind,"created":previous != Some(f.bind)}))
            }
            Request::DesktopRelease { session, bind } => {
                if let Some(pool) = self.sessions.get_mut(&session) {
                    if let Some(bind) = bind {
                        if let Some(f) = pool.entries().iter().find(|f| f.bind == bind).cloned() {
                            pool.disconnect(&s.cli, &f.peer_id, &f.service)?;
                        }
                    } else {
                        pool.clear(&s.cli)?;
                    }
                }
                Ok(Value::Null)
            }
            Request::Connect { peer, service } => {
                let (peer, ip) = resolve(&peers, &peer, &self.profile)?;
                let svc = self
                    .profile
                    .services
                    .get(&service)
                    .context("unknown service")?;
                let reserved = self
                    .profile
                    .services
                    .values()
                    .map(|s| s.port)
                    .chain([s.rpc_port, self.control_port])
                    .collect();
                Ok(serde_json::to_value(
                    self.pool
                        .connect(&s.cli, peer, ip, &service, svc, &reserved)?,
                )?)
            }
            Request::Disconnect { peer, service } => {
                let (peer, _) = resolve(&peers, &peer, &self.profile)?;
                self.pool.disconnect(&s.cli, &peer.id, &service)?;
                Ok(json!({"disconnected":true}))
            }
            Request::Expose { .. }
            | Request::CustomService { .. }
            | Request::Acceleration(_)
            | Request::Restart
            | Request::Configure { .. }
            | Request::DiagnosticPeers => unreachable!(),
        }
    }
}
pub fn up(home: &Path, bins: Binaries, stop: &AtomicBool) -> Result<()> {
    let owner = try_owner(home)?.context("this profile already has a daemon")?;
    run(home, bins, stop, owner)
}
pub fn start_if_idle(
    home: PathBuf,
    directory: Option<&Path>,
    stop: Arc<AtomicBool>,
) -> Result<Option<thread::JoinHandle<Result<()>>>> {
    let Some(owner) = try_owner(&home)? else {
        return Ok(None);
    };
    let bins = Binaries::locate(directory)?;
    Ok(Some(
        thread::Builder::new()
            .name("directlink-supervisor".into())
            .spawn(move || run(&home, bins, &stop, owner))?,
    ))
}
fn run(home: &Path, bins: Binaries, stop: &AtomicBool, _owner: fs::File) -> Result<()> {
    let profile = Profile::load(home)?;
    let secret = NativeStore(home).get(&profile)?;
    let listener = control_listener(&profile)?;
    listener.set_nonblocking(true)?;
    let endpoint = Endpoint {
        port: listener.local_addr()?.port(),
        token: Uuid::new_v4(),
    };
    let path = home.join("control.json");
    atomic_write(&path, &serde_json::to_vec(&endpoint)?)?;
    let mut state = Supervisor {
        home,
        bins,
        profile,
        secret,
        control_port: endpoint.port,
        maintenance: None,
        sidecar: None,
        pool: ForwardPool::default(),
        sessions: BTreeMap::new(),
        next: Instant::now(),
        backoff: Duration::from_millis(250),
    };
    let result = (|| {
        while !stop.load(Ordering::Relaxed) {
            if let Err(e) = state.tick(stop) {
                eprintln!("DirectLink: {e:#}");
                state.restart();
            }
            match listener.accept() {
                Ok((mut sock, _)) => {
                    let Ok(msg) =
                        receive::<Message>(&mut sock, MAX_REQUEST, Duration::from_secs(1))
                    else {
                        continue;
                    };
                    if msg.token != endpoint.token {
                        continue;
                    }
                    let reply = state.handle(msg.request);
                    if reply.as_ref().is_err_and(|e| e.is::<UncertainRules>()) {
                        state.restart();
                    }
                    let _ = send(&mut sock, &reply.map_err(|e| format!("{e:#}")), MAX_REPLY);
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(40))
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    })();
    drop(state);
    fs::remove_file(path)?;
    result
}
