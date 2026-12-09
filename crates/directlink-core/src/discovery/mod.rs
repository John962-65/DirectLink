mod auth;
pub(crate) use auth::query_auth;
pub use auth::{AuthMetadata, Authorization};
mod beacon;
mod connectors;
mod igd;

use crate::{
    config::{Profile, Protocol, METADATA_PORT},
    easytier_cli::{Cli, EasyTierClient, ForwardControl, Rule},
    forwarder::resolve,
};
use anyhow::{ensure, Result};
use beacon::Content;
pub(crate) use beacon::GroupKey;
use connectors::Book;
use directlink_platform::network::Network;
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};
use url::Url;
use uuid::Uuid;

const BROADCAST_PORT: u16 = 41109;
#[derive(Clone, Copy, Default, Serialize, Deserialize)]
struct Ports {
    udp: u16,
    tcp: u16,
}
impl Ports {
    fn for_ip(listeners: &[String], ip: Ipv4Addr) -> Self {
        let mut ports = Self::default();
        for l in listeners {
            let Ok(u) = Url::parse(l) else { continue };
            let Some(host) = u.host_str().and_then(|s| s.parse::<Ipv4Addr>().ok()) else {
                continue;
            };
            if !host.is_unspecified() && host != ip {
                continue;
            }
            if let Some(port) = u.port().filter(|&p| p != 0) {
                match u.scheme() {
                    "udp" => ports.udp = port,
                    "tcp" => ports.tcp = port,
                    _ => (),
                }
            }
        }
        ports
    }
    fn observe(self, ip: Ipv4Addr, book: &mut Book, ttl: Duration) {
        for (proto, p) in [("udp", self.udp), ("tcp", self.tcp)] {
            if p != 0 {
                book.observe(format!("{proto}://{ip}:{p}"), Instant::now(), ttl);
            }
        }
    }
}
#[derive(Clone, Default, Serialize)]
pub struct DiscoveryStatus {
    pub lan: &'static str,
    pub gateway: &'static str,
    pub owned_connectors: usize,
    pub connectors: Vec<String>,
    pub metadata: &'static str,
    #[serde(skip)]
    pub rebind: bool,
}

fn open_lan() -> Result<UdpSocket> {
    let s = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    s.set_reuse_address(true)?;
    s.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, BROADCAST_PORT)).into())?;
    s.set_nonblocking(true)?;
    Ok(s.into())
}
fn advertise(network: &Network, p: &Profile, key: &GroupKey, listeners: &[String]) {
    for (_, n) in &network.links {
        let ip = n.addr();
        let ports = Ports::for_ip(listeners, ip);
        if ports.tcp == 0 && ports.udp == 0 {
            continue;
        }
        if let Ok(s) = UdpSocket::bind((ip, 0)) {
            if s.set_broadcast(true).is_ok() {
                let _ = s.send_to(
                    &key.sign(p.node_id, Content::Lan { ip, ports }),
                    (n.broadcast(), BROADCAST_PORT),
                );
            }
        }
    }
}
fn receive(s: &UdpSocket, net: &Network, id: Uuid, key: &GroupKey, book: &mut Book) {
    let mut data = [0; 769];
    for _ in 0..64 {
        let Ok((n, SocketAddr::V4(src))) = s.recv_from(&mut data) else {
            break;
        };
        if !net.on_link(*src.ip()) {
            continue;
        }
        if let Some(beacon::Message {
            content: Content::Lan { ip, ports },
            ..
        }) = key.verify(&data[..n], id)
        {
            if ip == *src.ip() {
                ports.observe(ip, book, Duration::from_secs(35));
            }
        }
    }
}
fn write_message(s: &mut TcpStream, data: &[u8]) -> Result<()> {
    s.set_write_timeout(Some(Duration::from_secs(1)))?;
    s.write_all(&(data.len() as u16).to_be_bytes())?;
    s.write_all(data)?;
    Ok(())
}
fn read_message(s: &mut TcpStream, key: &GroupKey, me: Uuid) -> Result<beacon::Message> {
    let mut size = [0; 2];
    s.set_read_timeout(Some(Duration::from_millis(1500)))?;
    s.read_exact(&mut size)?;
    let n = u16::from_be_bytes(size) as usize;
    ensure!((33..=768).contains(&n), "invalid metadata size");
    let mut data = [0; 768];
    let until = Instant::now() + Duration::from_secs(1);
    let mut read = 0;
    while read < n {
        s.set_read_timeout(Some(
            until
                .checked_duration_since(Instant::now())
                .ok_or_else(|| anyhow::anyhow!("metadata timeout"))?,
        ))?;
        let bytes = s.read(&mut data[read..n])?;
        ensure!(bytes > 0, "closed metadata stream");
        read += bytes;
    }
    key.verify(&data[..n], me)
        .ok_or_else(|| anyhow::anyhow!("invalid metadata authentication"))
}
fn metadata_source(p: &Profile, ip: Ipv4Addr) -> bool {
    ip.is_loopback()
        || (p.network.subnet_cidr.contains(&ip)
            && ip > p.network.relay_ip()
            && ip < p.network.subnet_cidr.broadcast())
}
fn serve_meta(
    listener: TcpListener,
    learned: std::sync::mpsc::SyncSender<(Uuid, Ipv4Addr)>,
    wan: Arc<Mutex<Option<Ipv4Addr>>>,
    key: GroupKey,
    p: &Profile,
    stop: &AtomicBool,
) {
    if listener.set_nonblocking(true).is_err() {
        return;
    }
    let mut challenges = auth::Challenges::default();
    while !stop.load(Ordering::Acquire) {
        let Ok((mut stream, SocketAddr::V4(src))) = listener.accept() else {
            thread::park_timeout(Duration::from_millis(50));
            continue;
        };
        if !metadata_source(p, *src.ip()) {
            continue;
        }
        let _ = stream.set_nonblocking(false);
        let Ok(msg) = read_message(&mut stream, &key, p.node_id) else {
            continue;
        };
        if p.auth_metadata {
            if let Some(reply) = challenges.reply(p.node_id, &msg, Instant::now()) {
                let _ = write_message(&mut stream, &key.sign(p.node_id, reply));
                continue;
            }
        }
        let Some(ip) = *wan.lock().unwrap() else {
            continue;
        };
        let beacon::Message {
            from,
            content:
                Content::Query {
                    to,
                    challenge,
                    ip: remote,
                },
            ..
        } = msg
        else {
            continue;
        };
        if to == p.node_id {
            if campus(p, ip, remote) {
                let _ = learned.try_send((from, remote));
            }
            let _ = write_message(
                &mut stream,
                &key.sign(
                    p.node_id,
                    Content::Wan {
                        to: from,
                        challenge,
                        ip,
                    },
                ),
            );
        }
    }
}

fn campus(p: &Profile, own: Ipv4Addr, remote: Ipv4Addr) -> bool {
    if remote == own
        || remote.is_unspecified()
        || remote.is_loopback()
        || remote.is_multicast()
        || remote.is_broadcast()
        || remote.is_link_local()
        || p.network.subnet_cidr.contains(&remote)
    {
        return false;
    }
    let a = std::net::IpAddr::V4(own);
    let b = std::net::IpAddr::V4(remote);
    [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
    ]
    .iter()
    .filter_map(|s| s.parse::<ipnet::IpNet>().ok())
    .chain(p.acceleration.direct_cidrs.iter().copied())
    .any(|n| n.contains(&a) && n.contains(&b))
}

const WAN_PORTS: Ports = Ports {
    tcp: 11010,
    udp: 11010,
};
struct CampusQuery {
    known: std::collections::BTreeSet<Uuid>,
    forwards: std::collections::BTreeMap<Uuid, Rule>,
    cursor: usize,
    stage: &'static str,
}
impl CampusQuery {
    fn retire(&mut self, cli: &impl ForwardControl, id: Uuid) -> Result<()> {
        if let Some(rule) = self.forwards.get(&id) {
            if cli.forwards()?.contains(rule) {
                cli.remove_forward(rule)?;
            }
            self.forwards.remove(&id);
        }
        Ok(())
    }
    fn clear(&mut self, cli: &impl ForwardControl) {
        for id in self.forwards.keys().copied().collect::<Vec<_>>() {
            let _ = self.retire(cli, id);
        }
        self.known.clear();
    }
    fn poll(
        &mut self,
        cli: &Cli,
        p: &Profile,
        key: &GroupKey,
        own: Ipv4Addr,
        book: &mut Book,
    ) -> Result<()> {
        self.stage = "waiting_peer";
        let peers = cli.peers()?;
        let remote: Vec<_> = cli
            .device_routes()?
            .iter()
            .filter_map(|r| {
                let (id, sel) = r.identity()?;
                let (_, ip) = resolve(&peers, &sel, p).ok()?;
                Some((id, ip))
            })
            .collect();
        self.known = remote.iter().map(|(id, _)| *id).collect();
        for (&id, rule) in &self.forwards.clone() {
            if !remote
                .iter()
                .any(|(seen, ip)| *seen == id && ip == rule.destination.ip())
            {
                self.retire(cli, id)?;
            }
        }
        if remote.is_empty() {
            return Ok(());
        }
        let (id, ip) = remote[self.cursor % remote.len()];
        self.cursor = self.cursor.wrapping_add(1);
        self.stage = "forward";
        let actual = cli.forwards()?;
        let existing = self.forwards.get(&id).filter(|r| actual.contains(r));
        let bind = if let Some(r) = existing {
            r.bind
        } else {
            if self.forwards.len() >= 128 {
                if let Some(&old) = self.forwards.keys().next() {
                    self.retire(cli, old)?;
                }
            }
            let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?
                .local_addr()?
                .port();
            ensure!(
                port != METADATA_PORT && !p.services.values().any(|s| s.port == port),
                "port reserved"
            );
            let bind = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
            ensure!(!actual.iter().any(|r| r.bind == bind), "forward in use");
            let rule = Rule {
                protocol: Protocol::Tcp,
                bind,
                destination: SocketAddrV4::new(ip, METADATA_PORT),
            };
            self.forwards.insert(id, rule.clone());
            cli.add_forward(&rule)?;
            ensure!(
                cli.forwards()?.contains(&rule),
                "metadata forward unavailable"
            );
            bind
        };
        self.stage = "connecting";
        let mut query =
            match TcpStream::connect_timeout(&SocketAddr::V4(bind), Duration::from_millis(800)) {
                Ok(s) => s,
                Err(e) => {
                    self.retire(cli, id)?;
                    return Err(e.into());
                }
            };
        self.stage = "waiting_reply";

        let challenge = Uuid::new_v4();
        let request = key.sign(
            p.node_id,
            Content::Query {
                to: id,
                challenge,
                ip: own,
            },
        );
        write_message(&mut query, &request)?;
        let reply = match read_message(&mut query, key, p.node_id) {
            Ok(reply) => reply,
            Err(e) => {
                self.retire(cli, id)?;
                return Err(e);
            }
        };
        if let beacon::Message {
            from,
            content:
                Content::Wan {
                    to,
                    challenge: returned,
                    ip,
                },
            ..
        } = reply
        {
            if from == id && to == p.node_id && returned == challenge && campus(p, own, ip) {
                self.stage = "verified";
                WAN_PORTS.observe(
                    ip,
                    book,
                    Duration::from_secs((remote.len() as u64 * 4 + 20).clamp(35, 180)),
                );
            }
        }
        Ok(())
    }
}
pub(crate) fn run(
    cli: &Cli,
    p: &Profile,
    key: GroupKey,
    meta: Option<TcpListener>,
    stop: &AtomicBool,
    report: impl Fn(DiscoveryStatus),
) {
    let wan = Arc::new(Mutex::new(None));
    thread::scope(|scope| {
        let (send, received) = std::sync::mpsc::sync_channel(64);
        if let Some(s) = meta {
            let w = wan.clone();
            let k = key.clone();
            scope.spawn(move || serve_meta(s, send, w, k, p, stop));
        }
        let mut net = Network::default();
        let mut book = Book::new(&p.network.relay_urls);
        let mut lan = None;
        let mut lease: Option<igd::Lease> = None;
        let mut query = CampusQuery {
            forwards: Default::default(),
            known: Default::default(),
            cursor: 0,
            stage: "waiting_peer",
        };
        let mut listeners = Vec::new();
        let mut contacted = false;
        let mut changed: Option<Instant> = None;
        let now = Instant::now();
        let (mut check, mut broadcast, mut renew, mut poll) = (now, now, now, now);
        while !stop.load(Ordering::Acquire) {
            let now = Instant::now();
            if now >= check {
                let current = Network::read(p.network.subnet_cidr);
                if net != current {
                    if contacted {
                        changed = Some(now);
                    }
                    book.forget();
                    query.clear(cli);
                    for _ in received.try_iter() {}
                    let _ = book.sync(cli, now);
                    *wan.lock().unwrap() = None;
                    lease.take();
                    lan.take();
                    net = current;
                    broadcast = now;
                    renew = now;
                }
                if p.acceleration.lan && lan.is_none() {
                    lan = open_lan().ok();
                }
                check = now + Duration::from_secs(2);
            }
            if now >= broadcast {
                if let Ok(node) = cli.node() {
                    listeners = node.listeners;
                }
                if lan.is_some() {
                    advertise(&net, p, &key, &listeners);
                }
                broadcast = now + Duration::from_secs(8);
            }
            if let Some(s) = &lan {
                receive(s, &net, p.node_id, &key, &mut book);
            }
            if p.acceleration.upnp && now >= renew {
                if lease.as_mut().is_some_and(|l| l.renew().is_err()) {
                    lease.take();
                }
                if lease.is_none() {
                    lease = igd::Lease::open(&net, &listeners, p.node_id).ok();
                }
                *wan.lock().unwrap() = lease.as_ref().map(|l| l.wan);
                renew = now + Duration::from_secs(if lease.is_some() { 65 } else { 30 });
            }
            if now >= poll {
                if let Some(l) = &lease {
                    let _ = query.poll(cli, p, &key, l.wan, &mut book);
                    for (id, ip) in received.try_iter().take(64) {
                        if query.known.contains(&id) && campus(p, l.wan, ip) {
                            query.stage = "verified";
                            WAN_PORTS.observe(ip, &mut book, Duration::from_secs(35));
                        }
                    }
                }
                if query.stage == "verified" && lease.is_some() {
                    contacted = true;
                    changed = None;
                }
                // After a real link change 2.6.4 can report P2P while a previously
                // working overlay stream still times out. Reopen our carrier sockets once.
                let rebind = lease.is_some()
                    && !query.known.is_empty()
                    && changed.is_some_and(|t| t.elapsed() >= Duration::from_secs(15));
                let synced = book.sync(cli, now).is_ok();
                report(DiscoveryStatus {
                    lan: if !p.acceleration.lan {
                        "disabled"
                    } else if lan.is_none() {
                        "unavailable"
                    } else if !synced {
                        "retrying"
                    } else {
                        "listening"
                    },
                    gateway: if !p.acceleration.upnp {
                        "disabled"
                    } else if lease.is_some() {
                        "mapped"
                    } else {
                        "unavailable"
                    },
                    rebind,
                    metadata: query.stage,
                    owned_connectors: book.owned().len(),
                    connectors: book.owned().iter().cloned().collect(),
                });
                poll = now + Duration::from_secs(3);
            }
            thread::park_timeout(Duration::from_millis(160));
        }
        *wan.lock().unwrap() = None;
        query.clear(cli);
        book.forget();
        let _ = book.sync(cli, Instant::now());
    });
}
