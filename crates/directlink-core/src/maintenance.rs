use crate::{
    config::Profile,
    discovery::{self, DiscoveryStatus, GroupKey},
    easytier_cli::{Cli, EasyTierClient},
    secret::Secret,
};
use directlink_platform::{
    network::{self, Network},
    pba_tuner::{self, PbaStatus, PortRangeLease, StunProbe},
    proxy_guard::{self, GuardStatus},
};
use ipnet::IpNet;
use serde::Serialize;
use std::{
    collections::BTreeSet,
    net::TcpListener,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use url::Url;

#[derive(Clone, Serialize, Default)]
pub(crate) struct Report {
    pub proxy: GuardStatus,
    pub pba: PbaStatus,
    pub discovery: DiscoveryStatus,
}
type Shared = Arc<Mutex<Report>>;
pub(crate) struct Maintenance {
    stop: Arc<AtomicBool>,
    workers: Vec<JoinHandle<()>>,
    report: Shared,
}
impl Maintenance {
    pub fn start(cli: Cli, p: Profile, secret: &Secret, meta: Option<TcpListener>) -> Self {
        let key = GroupKey::derive(&p, secret);
        let stop = Arc::new(AtomicBool::new(false));
        let report = Arc::new(Mutex::new(Report {
            proxy: GuardStatus {
                state: if p.acceleration.proxy_guard {
                    "waiting"
                } else {
                    "disabled"
                },
                ..Default::default()
            },
            pba: PbaStatus {
                state: if p.acceleration.pba {
                    "waiting_stun"
                } else {
                    "disabled"
                },
                ..Default::default()
            },
            discovery: DiscoveryStatus {
                lan: if p.acceleration.lan {
                    "waiting"
                } else {
                    "disabled"
                },
                gateway: if p.acceleration.upnp {
                    "waiting"
                } else {
                    "disabled"
                },
                owned_connectors: 0,
                connectors: Vec::new(),
                rebind: false,
                metadata: "waiting_peer",
            },
        }));
        let mut workers = Vec::new();
        let p = Arc::new(p);
        if p.acceleration.proxy_guard {
            let (cli, p, stop, shared) = (cli.clone(), p.clone(), stop.clone(), report.clone());
            workers.push(thread::spawn(move || guard(&cli, &p, &stop, &shared)));
        }
        if p.acceleration.pba {
            let (cli, p, stop, shared) = (cli.clone(), p.clone(), stop.clone(), report.clone());
            workers.push(thread::spawn(move || pba(&cli, &p, &stop, &shared)));
        }
        if p.acceleration.lan || p.acceleration.upnp {
            let (stop, shared) = (stop.clone(), report.clone());
            workers.push(thread::spawn(move || {
                discovery::run(&cli, &p, key, meta, &stop, |s| {
                    shared.lock().unwrap().discovery = s
                })
            }));
        }
        Self {
            stop,
            workers,
            report,
        }
    }
    pub fn needs_rebind(&self) -> bool {
        self.report.lock().unwrap().discovery.rebind
    }
    pub fn report(&self) -> Report {
        self.report.lock().unwrap().clone()
    }
}
impl Drop for Maintenance {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        for t in &self.workers {
            t.thread().unpark();
        }
        for t in self.workers.drain(..) {
            let _ = t.join();
        }
    }
}
fn guard(cli: &Cli, p: &Profile, stop: &AtomicBool, shared: &Shared) {
    let mut last = None;
    let mut due = Instant::now();
    while !stop.load(Ordering::Acquire) {
        let net = Network::read(p.network.subnet_cidr);
        if last.as_ref() != Some(&net) || Instant::now() >= due {
            let mut wanted: BTreeSet<IpNet> = p.acceleration.direct_cidrs.iter().copied().collect();
            wanted.insert(IpNet::V4(p.network.subnet_cidr));
            let mut add = |ip| {
                if network::public_v4(ip) {
                    wanted.insert(IpNet::V4(ip.into()));
                }
            };
            for relay in &p.network.relay_urls {
                if stop.load(Ordering::Acquire) {
                    return;
                }
                if let Ok(url) = Url::parse(relay) {
                    if let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default())
                    {
                        for ip in network::resolve_v4(host, port) {
                            add(ip);
                        }
                    }
                }
            }
            if let Ok(routes) = cli.device_routes() {
                for route in routes
                    .iter()
                    .filter(|r| r.identity().is_some_and(|(id, _)| id != p.node_id))
                {
                    for ip in route.carrier_ips() {
                        add(ip);
                    }
                }
            }
            if stop.load(Ordering::Acquire) {
                return;
            }
            let status = proxy_guard::review(&wanted.into_iter().collect::<Vec<_>>());
            shared.lock().unwrap().proxy = status;
            last = Some(net);
            due = Instant::now() + Duration::from_secs(30);
        }
        thread::park_timeout(Duration::from_secs(2));
    }
}
fn pba(cli: &Cli, p: &Profile, stop: &AtomicBool, shared: &Shared) {
    let mut last = None;
    let mut next_node = Instant::now();
    let mut next_probe = Instant::now();
    let mut lease = PortRangeLease::default();
    while !stop.load(Ordering::Acquire) {
        let net = Network::read(p.network.subnet_cidr);
        if last.as_ref() != Some(&net) {
            lease.restore();
            last = Some(net.clone());
            next_node = Instant::now();
            next_probe = next_node;
            shared.lock().unwrap().pba = PbaStatus {
                state: "waiting_stun",
                ..Default::default()
            };
        }
        if Instant::now() >= next_node {
            let nat = cli
                .node()
                .ok()
                .and_then(|n| n.stun_info)
                .map(|s| s.udp_nat_type);
            let prev = shared.lock().unwrap().pba.clone();
            if !pba_tuner::symmetric(nat) {
                // A successful range lock may itself turn the next STUN result into Cone.
                if prev.state != "applied" {
                    shared.lock().unwrap().pba = PbaStatus {
                        state: if nat.is_none_or(|n| n == 0) {
                            "waiting_stun"
                        } else {
                            "stable"
                        },
                        udp_nat_type: nat,
                        ..Default::default()
                    };
                }
                next_probe = Instant::now();
            } else if Instant::now() >= next_probe || prev.udp_nat_type != nat {
                shared.lock().unwrap().pba.state = "probing";
                let probe = StunProbe::resolve(&p.acceleration.stun_servers);
                let mut result = pba_tuner::assess(nat, &probe);
                if !stop.load(Ordering::Acquire) && Network::read(p.network.subnet_cidr) == net {
                    if p.acceleration.auto_port_range {
                        lease.apply(&mut result);
                    }
                    shared.lock().unwrap().pba = result;
                }
                next_probe = Instant::now() + Duration::from_secs(300);
            }
            next_node = Instant::now() + Duration::from_secs(30);
        }
        thread::park_timeout(Duration::from_secs(2));
    }
}
