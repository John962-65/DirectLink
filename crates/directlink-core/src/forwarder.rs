use crate::{
    config::{Profile, Protocol, Service},
    easytier_cli::{ForwardControl, Peer, Rule},
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fmt,
    net::{Ipv4Addr, SocketAddrV4, TcpListener, UdpSocket},
};

// In 2.6.4 the last removal drops the smoltcp stack. A subsequent add with the
// same VIP cannot recreate it. Bind port 0 lets the OS allocate a loopback socket;
// destination port 0 can never designate a listening TCP service.
pub(crate) const SMOLTCP_ANCHOR: Rule = Rule {
    protocol: Protocol::Tcp,
    bind: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
    destination: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
};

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
    pub peer_id: String,
    pub virtual_ip: Ipv4Addr,
    pub service: String,
    pub bind: SocketAddrV4,
    pub port: u16,
    pub protocols: BTreeSet<Protocol>,
}
impl Forward {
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
        if let Some(idx) = self
            .entries
            .iter()
            .position(|e| e.peer_id == peer.id && e.service == name)
        {
            let e = &self.entries[idx];
            let actual = cli.forwards()?;
            if e.virtual_ip == ip
                && e.port == svc.port
                && e.protocols == svc.protocols
                && e.rules().iter().all(|r| actual.contains(r))
            {
                return Ok(e.clone());
            }
            self.release(cli, idx)?;
        }
        ensure!(self.entries.len() < 256, "forward pool is full");
        let mut last_error = anyhow!("no free local port");
        for _ in 0..4 {
            let port = match free_port(&svc.protocols) {
                Ok(port) => port,
                Err(e) => {
                    last_error = e;
                    continue;
                }
            };
            let bind = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
            if reserved.contains(&bind.port()) || self.entries.iter().any(|e| e.bind == bind) {
                continue;
            }
            let entry = Forward {
                peer_id: peer.id.clone(),
                virtual_ip: ip,
                service: name.to_owned(),
                bind,
                port: svc.port,
                protocols: svc.protocols.clone(),
            };
            let rules = entry.rules();
            // The OS-selected socket must be released before EasyTier can bind it.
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
                }
            }
        }
        Err(last_error.context("allocate local forward"))
    }
    fn release(&mut self, cli: &impl ForwardControl, idx: usize) -> Result<()> {
        remove_rules(cli, &self.entries[idx].rules())?;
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
fn remove_rules(cli: &impl ForwardControl, rules: &[Rule]) -> Result<()> {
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
fn free_port(protocols: &BTreeSet<Protocol>) -> Result<u16> {
    let local = Ipv4Addr::LOCALHOST;
    if protocols.contains(&Protocol::Tcp) {
        let tcp = TcpListener::bind((local, 0))?;
        let port = tcp.local_addr()?.port();
        if protocols.contains(&Protocol::Udp) {
            UdpSocket::bind((local, port))?;
        }
        Ok(port)
    } else if protocols.contains(&Protocol::Udp) {
        Ok(UdpSocket::bind((local, 0))?.local_addr()?.port())
    } else {
        bail!("service has no protocol")
    }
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
