use crate::{
    config::{Profile, Protocol, Service},
    easytier_cli::{ForwardControl, Peer, Rule},
};
use anyhow::{anyhow, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    net::{Ipv4Addr, SocketAddrV4, TcpListener, UdpSocket},
    path::Path,
};
use uuid::Uuid;

// In 2.6.4 the last removal drops the smoltcp stack. A subsequent add with the
// same VIP cannot recreate it. Bind port 0 lets the OS allocate a loopback socket;
// destination port 0 can never designate a listening TCP service.
pub(crate) const SMOLTCP_ANCHOR: Rule = Rule {
    protocol: Protocol::Tcp,
    bind: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
    destination: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
};

pub const STABLE_PORTS: std::ops::RangeInclusive<u16> = 42000..=48999;
fn initial_port(identity: &[u8], service: &str) -> u16 {
    let mut hash = Sha256::new();
    hash.update(b"DirectLink forward v1\0");
    hash.update(identity);
    hash.update([0]);
    hash.update(service.as_bytes());
    let prefix = u32::from_be_bytes(hash.finalize()[..4].try_into().unwrap());
    *STABLE_PORTS.start() + (prefix % STABLE_PORTS.clone().count() as u32) as u16
}

/// An unconfirmed rollback requires retiring the sidecar that owns the sockets.
#[derive(Debug)]
pub struct UncertainRules;
impl fmt::Display for UncertainRules {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("could not confirm removal of EasyTier forwarding rules")
    }
}
impl std::error::Error for UncertainRules {}

pub fn resolve<'a>(
    peers: &'a [Peer],
    selector: &str,
    profile: &Profile,
) -> Result<(&'a Peer, Ipv4Addr)> {
    let mut matches = peers
        .iter()
        .filter(|p| p.id == selector || p.hostname == selector || p.ipv4 == selector);
    let peer = matches.next().context("peer is offline or unknown")?;
    ensure!(
        matches.next().is_none(),
        "ambiguous peer; use its numeric peer ID"
    );
    let ip: Ipv4Addr = peer.ipv4.parse().context("peer has no virtual IPv4")?;
    let subnet = profile.network.subnet_cidr;
    ensure!(
        !peer.local()
            && subnet.contains(&ip)
            && ip > profile.network.relay_ip()
            && ip < subnet.broadcast()
            && ip != profile.virtual_ip,
        "select a remote device in this network"
    );
    ensure!(
        peers.iter().filter(|p| p.ipv4 == peer.ipv4).count() == 1,
        "ambiguous remote virtual IP"
    );
    Ok((peer, ip))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Forward {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<Uuid>,
    pub peer_id: String,
    pub virtual_ip: Ipv4Addr,
    pub service: String,
    pub bind: SocketAddrV4,
    pub port: u16,
    pub protocols: BTreeSet<Protocol>,
}
impl Forward {
    pub(crate) fn target(
        device: Option<Uuid>,
        peer: &Peer,
        ip: Ipv4Addr,
        service: &str,
        def: &Service,
    ) -> Self {
        let identity = device
            .as_ref()
            .map_or(peer.id.as_bytes(), |id| id.as_bytes());
        Self {
            device,
            peer_id: peer.id.clone(),
            virtual_ip: ip,
            service: service.into(),
            bind: SocketAddrV4::new(Ipv4Addr::LOCALHOST, initial_port(identity, service)),
            port: def.port,
            protocols: def.protocols.clone(),
        }
    }
    fn rules(&self) -> Vec<Rule> {
        self.protocols
            .iter()
            .map(|&protocol| Rule {
                protocol,
                bind: self.bind,
                destination: SocketAddrV4::new(self.virtual_ip, self.port),
            })
            .collect()
    }
}
#[derive(Default)]
pub struct ForwardPool {
    entries: Vec<Forward>,
    // None is the CLI owner. Multiple desktop/embedded leases can share one socket.
    owners: BTreeMap<SocketAddrV4, BTreeSet<Option<Uuid>>>,
}
impl ForwardPool {
    pub fn entries(&self) -> &[Forward] {
        &self.entries
    }
    pub fn connect(
        &mut self,
        cli: &impl ForwardControl,
        peer: &Peer,
        ip: Ipv4Addr,
        name: &str,
        svc: &Service,
        reserved: &BTreeSet<u16>,
    ) -> Result<Forward> {
        self.connect_entry(cli, Forward::target(None, peer, ip, name, svc), reserved)
    }
    pub(crate) fn acquire(
        &mut self,
        cli: &impl ForwardControl,
        home: &Path,
        profile: &mut Profile,
        mut entry: Forward,
        owner: Option<Uuid>,
        mut reserved: BTreeSet<u16>,
    ) -> Result<(Forward, bool)> {
        let device = entry.device.context("missing stable peer identity")?;
        let saved = profile
            .forward_ports
            .get(&device)
            .and_then(|m| m.get(&entry.service))
            .copied();
        reserved.extend(
            profile
                .forward_ports
                .values()
                .flat_map(|m| m.values())
                .copied()
                .filter(|p| Some(*p) != saved),
        );
        reserved.extend(profile.services.values().map(|s| s.port));
        reserved.extend([crate::config::METADATA_PORT, entry.port]);
        if let Some(port) = saved {
            entry.bind.set_port(port);
        }
        let installed = self.connect_entry(cli, entry, &reserved)?;
        if saved != Some(installed.bind.port()) {
            let mut next = profile.clone();
            next.forward_ports
                .entry(device)
                .or_default()
                .insert(installed.service.clone(), installed.bind.port());
            if let Err(err) = next.save(home) {
                self.disconnect(cli, &installed.peer_id, &installed.service)?;
                return Err(err);
            }
            *profile = next;
        }
        let claimed = self.owners.entry(installed.bind).or_default().insert(owner);
        Ok((installed, claimed))
    }
    pub(crate) fn owned(&self, owner: Option<Uuid>) -> Vec<&Forward> {
        self.entries
            .iter()
            .filter(|f| {
                self.owners
                    .get(&f.bind)
                    .is_some_and(|set| set.contains(&owner))
            })
            .collect()
    }
    pub(crate) fn release_owner(
        &mut self,
        cli: &impl ForwardControl,
        owner: Option<Uuid>,
        matches: impl Fn(&Forward) -> bool,
    ) -> Result<()> {
        for i in (0..self.entries.len()).rev() {
            let f = &self.entries[i];
            if !matches(f) {
                continue;
            }
            if let Some(set) = self.owners.get_mut(&f.bind) {
                if set.contains(&owner) && set.len() == 1 {
                    self.release(cli, i)?;
                } else {
                    set.remove(&owner);
                }
            }
        }
        Ok(())
    }
    pub(crate) fn reap_sessions(&mut self, cli: &impl ForwardControl, home: &Path) -> Result<()> {
        let sessions: BTreeSet<_> = self.owners.values().flatten().flatten().copied().collect();
        for session in sessions {
            if !crate::desktop_session::active(home, session)? {
                self.release_owner(cli, Some(session), |_| true)?;
            }
        }
        Ok(())
    }
    fn connect_entry(
        &mut self,
        cli: &impl ForwardControl,
        mut entry: Forward,
        reserved: &BTreeSet<u16>,
    ) -> Result<Forward> {
        ensure!(
            entry.port != 0 && !entry.protocols.is_empty(),
            "invalid service"
        );
        let mut actual = cli.forwards()?;
        if let Some(idx) = self
            .entries
            .iter()
            .position(|e| e.peer_id == entry.peer_id && e.service == entry.service)
        {
            let e = &self.entries[idx];
            if e.device == entry.device
                && e.virtual_ip == entry.virtual_ip
                && e.port == entry.port
                && e.protocols == entry.protocols
                && e.rules().iter().all(|r| actual.contains(r))
            {
                return Ok(e.clone());
            }
            self.release(cli, idx)?;
            actual = cli.forwards()?;
        }
        ensure!(self.entries.len() < 256, "forward pool is full");
        let first = entry.bind.port();
        let mut last_error = anyhow!("no free local port");
        let mut failed_registrations = 0;
        for port in (first..=*STABLE_PORTS.end()).chain(*STABLE_PORTS.start()..first) {
            entry.bind.set_port(port);
            if reserved.contains(&port)
                || actual.iter().any(|r| r.bind == entry.bind)
                || self.entries.iter().any(|e| e.bind == entry.bind)
                || !available(entry.bind, &entry.protocols)
            {
                continue;
            }
            let rules = entry.rules();
            // Only publish the port after EasyTier registers every requested protocol.
            let result = (|| {
                for r in &rules {
                    cli.add_forward(r)?;
                }
                let applied = cli.forwards()?;
                ensure!(
                    rules.iter().all(|r| applied.contains(r)),
                    "forward registration incomplete"
                );
                Ok(())
            })();
            match result {
                Ok(()) => {
                    self.entries.push(entry.clone());
                    return Ok(entry);
                }
                Err(e) => {
                    remove_rules(cli, &rules)?;
                    last_error = e;
                    failed_registrations += 1;
                    if failed_registrations >= 4 {
                        break;
                    }
                }
            }
        }
        Err(last_error.context("allocate local forward"))
    }
    fn release(&mut self, cli: &impl ForwardControl, idx: usize) -> Result<()> {
        remove_rules(cli, &self.entries[idx].rules())?;
        self.owners.remove(&self.entries[idx].bind);
        self.entries.swap_remove(idx);
        Ok(())
    }
    pub fn disconnect(
        &mut self,
        cli: &impl ForwardControl,
        peer_id: &str,
        name: &str,
    ) -> Result<()> {
        self.release_matching(cli, |e| e.peer_id == peer_id && e.service == name)
    }
    pub fn clear(&mut self, cli: &impl ForwardControl) -> Result<()> {
        self.release_matching(cli, |_| true)
    }
    fn release_matching(
        &mut self,
        cli: &impl ForwardControl,
        matches: impl Fn(&Forward) -> bool,
    ) -> Result<()> {
        for idx in (0..self.entries.len()).rev() {
            if matches(&self.entries[idx]) {
                self.release(cli, idx)?;
            }
        }
        Ok(())
    }
    pub(crate) fn reconcile_identities(
        &mut self,
        cli: &impl ForwardControl,
        identities: &BTreeMap<Uuid, String>,
    ) -> Result<()> {
        self.release_matching(cli, |f| {
            f.device
                .is_some_and(|id| identities.get(&id) != Some(&f.peer_id))
        })
    }
    pub fn reconcile(
        &mut self,
        cli: &impl ForwardControl,
        peers: &[Peer],
        profile: &Profile,
    ) -> Result<()> {
        for idx in (0..self.entries.len()).rev() {
            let e = &self.entries[idx];
            if resolve(peers, &e.peer_id, profile).is_ok_and(|(_, ip)| ip == e.virtual_ip) {
                continue;
            }
            self.release(cli, idx)?;
        }
        Ok(())
    }
}
pub(crate) fn remove_rules(cli: &impl ForwardControl, rules: &[Rule]) -> Result<()> {
    let actual = cli.forwards().map_err(|_| UncertainRules)?;
    for rule in rules.iter().filter(|r| actual.contains(r)) {
        cli.remove_forward(rule).map_err(|_| UncertainRules)?;
    }
    if cli
        .forwards()
        .map_err(|_| UncertainRules)?
        .iter()
        .any(|r| rules.contains(r))
    {
        return Err(UncertainRules.into());
    }
    Ok(())
}
fn available(bind: SocketAddrV4, protocols: &BTreeSet<Protocol>) -> bool {
    let _tcp = if protocols.contains(&Protocol::Tcp) {
        let Ok(socket) = TcpListener::bind(bind) else {
            return false;
        };
        Some(socket)
    } else {
        None
    };
    !protocols.contains(&Protocol::Udp) || UdpSocket::bind(bind).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    #[derive(Default)]
    struct Fake {
        rules: RefCell<Vec<Rule>>,
        fail_udp: bool,
    }
    impl ForwardControl for Fake {
        fn forwards(&self) -> Result<Vec<Rule>> {
            Ok(self.rules.borrow().clone())
        }
        fn add_forward(&self, r: &Rule) -> Result<()> {
            ensure!(
                !(self.fail_udp && r.protocol == Protocol::Udp),
                "bind failed"
            );
            self.rules.borrow_mut().push(r.clone());
            Ok(())
        }
        fn remove_forward(&self, r: &Rule) -> Result<()> {
            self.rules.borrow_mut().retain(|s| s != r);
            Ok(())
        }
    }
    fn peer() -> Peer {
        Peer {
            id: "2".into(),
            hostname: "B".into(),
            ipv4: "10.144.0.2".into(),
            cost: "p2p".into(),
            lat_ms: "1".into(),
            loss_rate: "0%".into(),
            tunnel_proto: "udp".into(),
            nat_type: "Unknown".into(),
            rx_bytes: "0".into(),
            tx_bytes: "0".into(),
            os: None,
        }
    }
    fn service() -> Service {
        Service {
            port: 21118,
            enabled: false,
            protocols: [Protocol::Tcp, Protocol::Udp].into_iter().collect(),
        }
    }
    #[test]
    fn reuses_dual_protocol_port_and_releases_both_rules() {
        let mut pool = ForwardPool::default();
        let f = Fake::default();
        let p = peer();
        let mut connect = || {
            pool.connect(
                &f,
                &p,
                p.ipv4.parse().unwrap(),
                "rustdesk",
                &service(),
                &BTreeSet::new(),
            )
            .unwrap()
        };
        let first = connect();
        assert_eq!(first, connect());
        assert_eq!(f.rules.borrow().len(), 2);
        assert!(first.bind.ip().is_loopback());
        pool.disconnect(&f, &p.id, "rustdesk").unwrap();
        assert!(f.rules.borrow().is_empty());
        assert!(pool.entries().is_empty());
    }
    #[test]
    fn persisted_collision_survives_new_peer_id_and_leases_share_one_bind() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let home = directlink_platform::private_dir(&dir.path().join("profile"))?;
        let mut profile = Profile::fixture();
        let mut peer = peer();
        let svc = service();
        let (id, occupied, next) = (0..256)
            .find_map(|_| {
                let id = Uuid::new_v4();
                let port = initial_port(id.as_bytes(), "rustdesk");
                let next = if port == *STABLE_PORTS.end() {
                    *STABLE_PORTS.start()
                } else {
                    port + 1
                };
                let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).ok()?;
                available(SocketAddrV4::new(Ipv4Addr::LOCALHOST, next), &svc.protocols)
                    .then_some((id, socket, next))
            })
            .context("two test ports unavailable")?;
        let target = |peer: &Peer| {
            Forward::target(Some(id), peer, peer.ipv4.parse().unwrap(), "rustdesk", &svc)
        };
        let cli = Fake::default();
        cli.rules.borrow_mut().push(SMOLTCP_ANCHOR);
        let mut pool = ForwardPool::default();
        let session = Some(Uuid::new_v4());
        let (f, _) = pool.acquire(&cli, &home, &mut profile, target(&peer), None, [].into())?;
        assert_eq!(f.bind.port(), next);
        assert_eq!(
            pool.acquire(&cli, &home, &mut profile, target(&peer), session, [].into())?,
            (f.clone(), true)
        );
        assert_eq!(
            pool.acquire(&cli, &home, &mut profile, target(&peer), session, [].into())?,
            (f.clone(), false)
        );
        pool.release_owner(&cli, None, |_| true)?;
        assert_eq!(pool.owned(session), [&f]);
        assert_eq!(cli.forwards()?.len(), 3);
        pool.release_owner(&cli, session, |_| true)?;
        assert_eq!(cli.forwards()?, [SMOLTCP_ANCHOR]);
        drop(occupied);
        let mut loaded = Profile::load(&home)?;
        peer.id = "3".into();
        let mut restarted = ForwardPool::default();
        let (after, _) =
            restarted.acquire(&cli, &home, &mut loaded, target(&peer), None, [].into())?;
        assert_eq!(after.bind, f.bind);
        restarted.reconcile_identities(&cli, &[(Uuid::new_v4(), peer.id)].into())?;
        assert_eq!(cli.forwards()?, [SMOLTCP_ANCHOR]);
        Ok(())
    }

    #[test]
    fn partial_registration_rolls_back() {
        let f = Fake {
            fail_udp: true,
            ..Default::default()
        };
        let p = peer();
        let mut pool = ForwardPool::default();
        assert!(pool
            .connect(
                &f,
                &p,
                p.ipv4.parse().unwrap(),
                "rustdesk",
                &service(),
                &BTreeSet::new()
            )
            .is_err());
        assert!(f.rules.borrow().is_empty());
        assert!(pool.entries().is_empty());
    }
}
