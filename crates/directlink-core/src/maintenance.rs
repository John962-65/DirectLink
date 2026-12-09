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
        if p.acceleration.lan || p.acceleration.upnp || p.auth_metadata {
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
fn configured_exclusions(p: &Profile, stop: &AtomicBool) -> BTreeSet<IpNet> {
    let mut wanted: BTreeSet<_> = p.acceleration.direct_cidrs.iter().copied().collect();
    wanted.insert(IpNet::V4(p.network.subnet_cidr));
    for relay in &p.network.relay_urls {
        if stop.load(Ordering::Acquire) {
            break;
        }
        let Ok(url) = Url::parse(relay) else { continue };
        if let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) {
            for ip in network::resolve(host.trim_matches(['[', ']']), port) {
                if !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast() {
                    wanted.insert(ip.into());
                }
            }
        }
    }
    wanted
}

// System-routed connectors may dial as soon as the child starts. Install relay
// exclusions before that first dial as well as during periodic reconciliation.
pub(crate) fn prepare_system_routes(p: &Profile, stop: &AtomicBool) -> anyhow::Result<()> {
    if !p.acceleration.bind_device && p.acceleration.proxy_guard && !p.network.relay_urls.is_empty()
    {
        let wanted = configured_exclusions(p, stop);
        if !stop.load(Ordering::Acquire) {
            let status = proxy_guard::review(&wanted.into_iter().collect::<Vec<_>>());
            anyhow::ensure!(
                status.state != "unverified",
                "代理控制器未确认中继排除项，等待重试"
            );
        }
    }
    Ok(())
}
fn guard(cli: &Cli, p: &Profile, stop: &AtomicBool, shared: &Shared) {
    let mut last = None;
    let mut due = Instant::now();
    while !stop.load(Ordering::Acquire) {
        let net = Network::read(p.network.subnet_cidr);
        if last.as_ref() != Some(&net) || Instant::now() >= due {
            let mut wanted = configured_exclusions(p, stop);
            if let Ok(routes) = cli.device_routes() {
                for route in routes
                    .iter()
                    .filter(|r| r.identity().is_some_and(|(id, _)| id != p.node_id))
                {
                    for ip in route.carrier_ips() {
                        if network::public_v4(ip) {
                            wanted.insert(IpNet::V4(ip.into()));
                        }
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn configured_routes_cover_public_vpn_and_dual_stack_relays() {
        let mut p = Profile::new(
            crate::config::Network {
                signaling: None,
                network_name: "test".into(),
                subnet_cidr: "10.144.0.0/16".parse().unwrap(),
                relay_urls: [
                    "ws://198.51.100.8:8443",
                    "tcp://100.64.1.2:11010",
                    "udp://[2001:db8::7]:11010",
                    "tcp://127.0.0.1:42",
                ]
                .map(String::from)
                .into(),
            },
            None,
            vec![],
        )
        .unwrap();
        p.acceleration.direct_cidrs = vec![
            "192.168.8.0/24".parse().unwrap(),
            "100.64.1.2/32".parse().unwrap(),
        ];
        let expected = [
            "198.51.100.8/32",
            "100.64.1.2/32",
            "2001:db8::7/128",
            "10.144.0.0/16",
            "192.168.8.0/24",
        ]
        .into_iter()
        .map(|cidr| cidr.parse().unwrap())
        .collect::<BTreeSet<IpNet>>();
        assert_eq!(configured_exclusions(&p, &AtomicBool::new(false)), expected);
    }
}
