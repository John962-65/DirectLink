use crate::secret::{Secret, Storage};
use anyhow::{anyhow, bail, ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ipnet::{IpNet, Ipv4Net};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{File, OpenOptions},
    net::{Ipv4Addr, TcpListener},
    path::Path,
};
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

pub const DEFAULT_SUBNET: &str = "10.144.0.0/16";
pub const INVITE_LIMIT: usize = 16 * 1024;
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
}
impl Protocol {
    pub fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub port: u16,
    pub protocols: BTreeSet<Protocol>,
    #[serde(default)]
    pub enabled: bool,
}
fn default_services() -> BTreeMap<String, Service> {
    use Protocol::*;
    [
        ("ssh", 22, vec![Tcp]),
        ("rdp", 3389, vec![Tcp]),
        ("vnc", 5900, vec![Tcp]),
        ("rustdesk", 21118, vec![Tcp, Udp]),
        ("input-leap", 24800, vec![Tcp]),
    ]
    .into_iter()
    .map(|(n, port, p)| {
        (
            n.into(),
            Service {
                port,
                protocols: p.into_iter().collect(),
                enabled: false,
            },
        )
    })
    .collect()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    pub network_name: String,
    pub relay_urls: Vec<String>,
    #[serde(default = "default_subnet")]
    pub subnet_cidr: Ipv4Net,
}
fn default_subnet() -> Ipv4Net {
    DEFAULT_SUBNET.parse().unwrap()
}
fn valid_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
}
pub fn validate_endpoint(s: &str, listener: bool) -> Result<()> {
    let u = Url::parse(s).map_err(|_| anyhow!("invalid transport URL"))?;
    ensure!(
        s.len() <= 512
            && !s.chars().any(char::is_control)
            && matches!(u.scheme(), "tcp" | "udp" | "ws" | "wss")
            && u.host().is_some()
            && u.username().is_empty()
            && u.password().is_none()
            && u.query().is_none()
            && u.fragment().is_none()
            && u.port_or_known_default()
                .is_some_and(|p| listener || p != 0)
            && (matches!(u.scheme(), "ws" | "wss") || u.path().is_empty() || u.path() == "/"),
        "invalid transport endpoint"
    );
    if listener {
        ensure!(
            u.host_str().is_some_and(|h| h.parse::<Ipv4Addr>().is_ok()),
            "listener needs a local IPv4 address"
        );
    }
    Ok(())
}
impl Network {
    pub fn validate(&self) -> Result<()> {
        ensure!(valid_label(&self.network_name), "invalid network name");
        let net = self.subnet_cidr;
        ensure!(
            net == net.trunc()
                && net.prefix_len() <= 29
                && net.network().is_private()
                && [("10.0.0.0/8"), ("172.16.0.0/12"), ("192.168.0.0/16")]
                    .iter()
                    .any(|s| s.parse::<Ipv4Net>().unwrap().contains(&net)),
            "choose a private IPv4 subnet with at least six usable addresses"
        );
        ensure!(self.relay_urls.len() <= 16, "too many relays");
        for u in &self.relay_urls {
            validate_endpoint(u, false)?;
        }
        Ok(())
    }
    pub fn relay_ip(&self) -> Ipv4Addr {
        (u32::from(self.subnet_cidr.network()) + 1).into()
    }
}
/// Local choices are deliberately excluded from pairing payloads.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Acceleration {
    pub proxy_guard: bool,
    pub bind_device: bool,
    pub direct_cidrs: Vec<IpNet>,
    pub pba: bool,
    pub auto_port_range: bool,
    pub stun_servers: Vec<String>,
    pub lan: bool,
    pub upnp: bool,
}
impl Default for Acceleration {
    fn default() -> Self {
        Self {
            proxy_guard: true,
            bind_device: !cfg!(windows),
            direct_cidrs: vec![],
            pba: false,
            auto_port_range: false,
            stun_servers: vec![
                "stun.l.google.com:19302".into(),
                "stun.cloudflare.com:3478".into(),
            ],
            lan: true,
            upnp: false,
        }
    }
}
pub const METADATA_PORT: u16 = 41110;
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub version: u8,
    pub node_id: Uuid,
    pub hostname: String,
    pub virtual_ip: Ipv4Addr,
    pub network: Network,
    pub storage: Storage,
    pub listeners: Vec<String>,
    pub services: BTreeMap<String, Service>,
    #[serde(default)]
    pub transport: Transport,
    #[serde(default)]
    pub acceleration: Acceleration,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    #[default]
    Kcp,
    Quic,
    Plain,
}
impl Profile {
    pub fn new(network: Network, hostname: Option<String>, listeners: Vec<String>) -> Result<Self> {
        network.validate()?;
        let mut hash = Sha256::new();
        hash.update(directlink_platform::machine_id());
        hash.update(Uuid::new_v4().as_bytes());
        let digest = hash.finalize();
        let node_id =
            uuid::Builder::from_random_bytes(digest[..16].try_into().unwrap()).into_uuid();
        let mut p = Self {
            version: 1,
            node_id,
            hostname: hostname
                .unwrap_or_else(|| format!("dl-{}", &node_id.simple().to_string()[..10])),
            virtual_ip: Ipv4Addr::UNSPECIFIED,
            network: network.clone(),
            storage: Storage::Keyring,
            listeners: if listeners.is_empty() {
                // A relay-free invite must refer to the same listener after startup.
                let port = if network.relay_urls.is_empty() {
                    TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0))?
                        .local_addr()?
                        .port()
                } else {
                    0
                };
                vec![format!("tcp://0.0.0.0:{port}"), "udp://0.0.0.0:0".into()]
            } else {
                listeners
            },
            services: default_services(),
            transport: Transport::default(),
            acceleration: Default::default(),
        };
        p.virtual_ip = p.available_ip(&BTreeSet::new())?;
        p.validate()?;
        Ok(p)
    }
    pub fn invite_network(&self, seeds: Vec<String>) -> Result<Network> {
        let mut network = self.network.clone();
        if !seeds.is_empty() {
            network.relay_urls = seeds;
        }
        if network.relay_urls.is_empty() {
            let local = directlink_platform::interface_ipv4s()?;
            let mut candidates = BTreeSet::new();
            for listener in &self.listeners {
                let mut u = Url::parse(listener)?;
                if u.port_or_known_default().unwrap_or(0) == 0 {
                    continue;
                }
                let addr: Ipv4Addr = u.host_str().context("missing listener host")?.parse()?;
                if addr.is_unspecified() {
                    for ip in &local {
                        u.set_ip_host((*ip).into())
                            .map_err(|_| anyhow!("invalid listener address"))?;
                        candidates.insert(u.to_string());
                    }
                } else if !addr.is_loopback() {
                    candidates.insert(u.to_string());
                }
            }
            network.relay_urls = candidates.into_iter().take(16).collect();
            ensure!(!network.relay_urls.is_empty(),"no reachable bootstrap address; specify pair create --seed URL or configure a relay");
        }
        network.validate()?;
        Ok(network)
    }
    pub fn available_ip(&self, used: &BTreeSet<Ipv4Addr>) -> Result<Ipv4Addr> {
        let net = self.network.subnet_cidr;
        let base = u32::from(net.network());
        let count = u32::from(net.broadcast()) - base - 2;
        let start = u32::from_be_bytes(self.node_id.as_bytes()[..4].try_into().unwrap()) % count;
        (0..count)
            .map(|i| Ipv4Addr::from(base + 2 + (start + i) % count))
            .find(|ip| !used.contains(ip))
            .context("virtual subnet is full")
    }
    pub fn validate(&self) -> Result<()> {
        self.network.validate()?;
        let net = self.network.subnet_cidr;
        ensure!(
            self.version == 1
                && valid_label(&self.hostname)
                && net.contains(&self.virtual_ip)
                && self.virtual_ip > self.network.relay_ip()
                && self.virtual_ip < net.broadcast(),
            "invalid node profile"
        );
        ensure!(
            !self.listeners.is_empty() && self.listeners.len() <= 8,
            "invalid listener list"
        );
        for l in &self.listeners {
            validate_endpoint(l, true)?;
        }
        let a = &self.acceleration;
        ensure!(
            a.direct_cidrs.len() <= 64
                && a.direct_cidrs
                    .iter()
                    .all(|n| n.prefix_len() > 0 && *n == n.trunc()),
            "直连网段需使用规范 CIDR"
        );
        ensure!(
            (2..=8).contains(&a.stun_servers.len())
                && a.stun_servers.iter().all(|s| {
                    s.rsplit_once(':').is_some_and(|(host, p)| {
                        !host.is_empty()
                            && host.len() <= 253
                            && host
                                .bytes()
                                .all(|c| c.is_ascii_alphanumeric() || b".-".contains(&c))
                            && p.parse::<u16>().is_ok_and(|n| n > 0)
                    })
                }),
            "STUN 地址需使用 host:port"
        );
        ensure!(
            !a.upnp
                || !self
                    .services
                    .values()
                    .any(|s| s.port == METADATA_PORT && s.protocols.contains(&Protocol::Tcp)),
            "校内发现需要保留 TCP 41110"
        );
        ensure!(self.services.len() <= 128, "too many services");
        for (name, service) in &self.services {
            ensure!(
                valid_label(name) && service.port != 0 && !service.protocols.is_empty(),
                "invalid service"
            );
        }
        Ok(())
    }
    pub fn ports(&self, protocol: Protocol) -> Vec<u16> {
        let unique: BTreeSet<_> = self
            .services
            .values()
            .filter(|s| s.enabled && s.protocols.contains(&protocol))
            .map(|s| s.port)
            .collect();
        if unique.is_empty() {
            vec![0]
        } else {
            unique.into_iter().collect()
        }
    }
    pub fn load(home: &Path) -> Result<Self> {
        let bytes = directlink_platform::read_private(&home.join("config.toml"))
            .context("read profile; use init or pair join first")?;
        let p: Self = toml::from_str(std::str::from_utf8(&bytes)?)
            .map_err(|_| anyhow!("invalid config.toml"))?;
        p.validate()?;
        Ok(p)
    }
    pub fn save(&self, home: &Path) -> Result<()> {
        self.validate()?;
        directlink_platform::atomic_write(
            &home.join("config.toml"),
            toml::to_string(self)?.as_bytes(),
        )
    }
}
pub fn try_owner(home: &Path) -> Result<Option<File>> {
    let f = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(home.join("owner.lock"))?;
    match fs2::FileExt::try_lock_exclusive(&f) {
        Ok(()) => Ok(Some(f)),
        Err(e) if e.raw_os_error() == fs2::lock_contended_error().raw_os_error() => Ok(None),
        Err(e) => Err(e.into()),
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Invite {
    network_name: String,
    network_secret: String,
    relay_urls: Vec<String>,
    #[serde(default = "default_subnet")]
    subnet_cidr: Ipv4Net,
}
impl Drop for Invite {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.network_secret.zeroize();
    }
}
pub fn create_invite(network: &Network, secret: &Secret) -> Result<Zeroizing<String>> {
    network.validate()?;
    let i = Invite {
        network_name: network.network_name.clone(),
        network_secret: secret.expose().to_owned(),
        relay_urls: network.relay_urls.clone(),
        subnet_cidr: network.subnet_cidr,
    };
    let payload = Zeroizing::new(serde_json::to_vec(&i)?);
    Ok(Zeroizing::new(format!(
        "directlink://join?v=1&d={}",
        B64.encode(&*payload)
    )))
}
pub fn parse_invite(uri: &str) -> Result<(Network, Secret)> {
    ensure!(uri.len() <= INVITE_LIMIT, "invite too long");
    let url = Url::parse(uri.trim()).map_err(|_| anyhow!("invalid invite URI"))?;
    ensure!(
        url.scheme() == "directlink"
            && url.host_str() == Some("join")
            && url.path().is_empty()
            && url.port().is_none()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "invalid invite URI"
    );
    let (mut version, mut data) = (None, None);
    for (k, v) in url.query_pairs() {
        match k.as_ref() {
            "v" if version.is_none() => version = Some(v),
            "d" if data.is_none() => data = Some(v),
            _ => bail!("unexpected invite field"),
        }
    }
    ensure!(
        version.as_deref() == Some("1"),
        "unsupported invite version"
    );
    let bytes = Zeroizing::new(
        B64.decode(data.context("missing invite payload")?.as_bytes())
            .map_err(|_| anyhow!("invalid invite encoding"))?,
    );
    let i: Invite =
        serde_json::from_slice(&bytes).map_err(|_| anyhow!("invalid invite payload"))?;
    let network = Network {
        network_name: i.network_name.clone(),
        relay_urls: i.relay_urls.clone(),
        subnet_cidr: i.subnet_cidr,
    };
    network.validate()?;
    Ok((network, Secret::parse(i.network_secret.clone())?))
}
#[cfg(test)]
mod tests {
    use super::*;
    pub fn network() -> Network {
        Network {
            network_name: "fixture".into(),
            relay_urls: vec!["ws://relay.example.com:8443/".into()],
            subnet_cidr: default_subnet(),
        }
    }
    #[test]
    fn invite_round_trip_and_validation() {
        let s = Secret::generate();
        let u = create_invite(&network(), &s).unwrap();
        let (n, t) = parse_invite(&u).unwrap();
        assert_eq!(n.network_name, "fixture");
        assert!(t.expose() == s.expose());
        for bad in [
            u.replace("?v=1", "?v=2"),
            format!("{}&v=1", u.as_str()),
            u.replace("join?", "other?"),
            "directlink://join?v=1&d=!".into(),
        ] {
            assert!(parse_invite(&bad).is_err())
        }
    }
    #[test]
    fn ports_are_sorted_and_empty_is_closed() {
        let mut p = Profile::new(network(), None, vec![]).unwrap();
        assert_eq!(p.ports(Protocol::Tcp), vec![0]);
        p.services.get_mut("ssh").unwrap().enabled = true;
        assert_eq!(p.ports(Protocol::Tcp), vec![22]);
        assert_eq!(p.ports(Protocol::Udp), vec![0]);
    }
    #[test]
    fn invites_use_configured_relay_or_reachable_seed() {
        let mut p = Profile::new(network(), None, vec![]).unwrap();
        let relay = p.network.relay_urls.clone();
        assert_eq!(p.invite_network(vec![]).unwrap().relay_urls, relay);
        p.network.relay_urls.clear();
        p.listeners = vec!["tcp://192.0.2.10:11010".into()];
        assert_eq!(p.invite_network(vec![]).unwrap().relay_urls, p.listeners);
        let seed = vec!["tcp://relay.example.com:11010".to_string()];
        assert_eq!(p.invite_network(seed.clone()).unwrap().relay_urls, seed);
        p.listeners = vec!["tcp://127.0.0.1:0".into()];
        assert!(p.invite_network(vec![]).is_err());
    }
    #[test]
    fn collisions_skip_used_and_relay() {
        let p = Profile::new(network(), None, vec![]).unwrap();
        let next = p
            .available_ip(&[p.virtual_ip].into_iter().collect())
            .unwrap();
        assert_ne!(next, p.virtual_ip);
        assert!(next > p.network.relay_ip());
    }
}
