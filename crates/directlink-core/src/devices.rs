//! Desktop metadata from the same authenticated EasyTier route table used for forwarding.
use crate::{config::Profile, easytier_cli::Peer, forwarder::resolve};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, net::Ipv4Addr};
use uuid::Uuid;

pub(crate) fn advertised_hostname(name: &str) -> String {
    // EasyTier limits this field to 32 characters. Preserve existing long device names.
    if name.len() > 30 {
        return name.to_owned();
    }
    let marker = match std::env::consts::OS {
        "linux" => "~L",
        "windows" => "~W",
        "macos" => "~M",
        _ => "",
    };
    format!("{name}{marker}")
}
pub(crate) fn decode_hostname(name: &mut String) -> Option<String> {
    let (base, marker) = name.rsplit_once('~')?;
    let os = match marker {
        "L" => "Linux",
        "M" => "macOS",
        "W" => "Windows",
        _ => return None,
    };
    name.truncate(base.len());
    Some(os.to_owned())
}
#[derive(Deserialize)]
pub struct DeviceRoute {
    route: Option<Route>,
    peer: Option<PeerInfo>,
}
#[derive(Deserialize)]
struct Route {
    peer_id: u32,
    inst_id: String,
    #[serde(default)]
    stun_info: Option<RouteStun>,
}
#[derive(Deserialize)]
struct RouteStun {
    #[serde(default)]
    public_ip: Vec<String>,
}
#[derive(Deserialize)]
struct PeerInfo {
    conns: Vec<Connection>,
}
#[derive(Deserialize)]
struct Connection {
    tunnel: Option<Tunnel>,
    #[serde(default)]
    is_closed: bool,
}
#[derive(Deserialize)]
struct Tunnel {
    remote_addr: Option<WireUrl>,
    resolved_remote_addr: Option<WireUrl>,
}
#[derive(Deserialize)]
struct WireUrl {
    url: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Device {
    pub id: Uuid,
    pub name: String,
    pub os: Option<String>,
    pub ip: Ipv4Addr,
    pub link: String,
    pub latency: String,
    pub loss: String,
}
impl DeviceRoute {
    pub fn identity(&self) -> Option<(Uuid, String)> {
        let route = self.route.as_ref()?;
        Some((route.inst_id.parse().ok()?, route.peer_id.to_string()))
    }
    pub(crate) fn carrier_ips(&self) -> Vec<Ipv4Addr> {
        let mut ips: Vec<_> = self
            .route
            .iter()
            .flat_map(|r| &r.stun_info)
            .flat_map(|s| &s.public_ip)
            .filter_map(|s| s.parse().ok())
            .collect();
        for link in self
            .peer
            .iter()
            .flat_map(|p| &p.conns)
            .filter(|c| !c.is_closed)
            .filter_map(|c| c.tunnel.as_ref())
        {
            for address in [&link.resolved_remote_addr, &link.remote_addr]
                .into_iter()
                .flatten()
            {
                if let Some(ip) = url::Url::parse(&address.url)
                    .ok()
                    .and_then(|u| u.host_str()?.parse().ok())
                {
                    ips.push(ip);
                }
            }
        }
        ips
    }
    fn local_carrier(&self, networks: &[(u32, u32)]) -> bool {
        let Some(peer) = &self.peer else { return false };
        let mut live = peer.conns.iter().filter(|c| !c.is_closed).peekable();
        live.peek().is_some()
            && live.all(|c| {
                let Some(t) = &c.tunnel else { return false };
                let ip = [&t.resolved_remote_addr, &t.remote_addr]
                    .into_iter()
                    .flatten()
                    .find_map(|addr| {
                        url::Url::parse(&addr.url)
                            .ok()?
                            .host_str()?
                            .parse::<Ipv4Addr>()
                            .ok()
                    });
                ip.is_some_and(|ip| {
                    networks
                        .iter()
                        .any(|(network, mask)| u32::from(ip) & mask == *network)
                })
            })
    }
}
/// Ignore a duplicated instance UUID until the overlay reports a single route for it.
pub(crate) fn identities(routes: &[DeviceRoute]) -> BTreeMap<Uuid, String> {
    let mut ids = BTreeMap::new();
    for (id, peer) in routes.iter().filter_map(DeviceRoute::identity) {
        if !id.is_nil() {
            ids.entry(id).and_modify(String::clear).or_insert(peer);
        }
    }
    ids.retain(|_, selector| !selector.is_empty());
    ids
}
pub fn online(peers: &[Peer], routes: &[DeviceRoute], profile: &Profile) -> Vec<Device> {
    let networks = directlink_platform::interface_networks();
    let ids = identities(routes);
    routes
        .iter()
        .filter_map(|route| {
            let (id, selector) = route.identity()?;
            if ids.get(&id) != Some(&selector) {
                return None;
            }
            let (p, ip) = resolve(peers, &selector, profile).ok()?;
            let link = if p.cost.eq_ignore_ascii_case("p2p") {
                if route.local_carrier(&networks) {
                    "lan"
                } else {
                    "p2p"
                }
            } else {
                "relay"
            };
            Some(Device {
                id,
                name: p.hostname.clone(),
                os: p.os.clone(),
                ip,
                link: link.into(),
                latency: p.lat_ms.clone(),
                loss: p.loss_rate.clone(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lan_requires_an_on_link_endpoint_for_every_live_carrier() {
        let networks = [(u32::from(Ipv4Addr::new(192, 0, 2, 0)), 0xffffff00)];
        let connection = |url: &str| serde_json::json!({"tunnel":{"remote_addr":{"url":url}}});
        let route = |conns: serde_json::Value| {
            serde_json::from_value::<DeviceRoute>(serde_json::json!({"peer":{"conns":conns}}))
                .unwrap()
        };
        let local = connection("tcp://192.0.2.15:5000");
        let distant = connection("udp://198.51.100.10:5000");
        assert!(route(serde_json::json!([local])).local_carrier(&networks));
        assert!(!route(serde_json::json!([local, distant])).local_carrier(&networks));
        assert!(!route(serde_json::json!([])).local_carrier(&networks));
    }
    #[test]
    fn metadata_is_optional_and_long_wire_names_survive() {
        let mut n = "workstation~W".to_owned();
        assert_eq!(decode_hostname(&mut n).as_deref(), Some("Windows"));
        assert_eq!(n, "workstation");
        assert!(decode_hostname(&mut n).is_none());
        let long = "a".repeat(32);
        assert_eq!(advertised_hostname(&long), long);
    }
}
