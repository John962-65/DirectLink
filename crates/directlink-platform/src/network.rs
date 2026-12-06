use ipnet::Ipv4Net;
use std::net::Ipv4Addr;

/// Address, interface index and connected prefix identify a LAN. A default gateway
/// change also invalidates cached NAT observations when a DHCP address is reused.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Network {
    pub links: Vec<(u32, Ipv4Net)>,
    gateway: String,
}
impl Network {
    pub fn read(overlay: Ipv4Net) -> Self {
        let mut links = Vec::new();
        for iface in if_addrs::get_if_addrs().unwrap_or_default() {
            if matches!(
                iface.oper_status,
                if_addrs::IfOperStatus::Down | if_addrs::IfOperStatus::LowerLayerDown
            ) {
                continue;
            }
            let if_addrs::IfAddr::V4(a) = iface.addr else {
                continue;
            };
            if a.ip.is_loopback()
                || a.ip.is_unspecified()
                || overlay.contains(&a.ip)
                || a.prefixlen == 0
                || a.prefixlen > 30
                || a.broadcast.is_none()
            {
                continue;
            }
            if let Ok(n) = Ipv4Net::new(a.ip, a.prefixlen) {
                links.push((iface.index.unwrap_or_default(), n));
            }
        }
        links.sort();
        links.dedup();
        Self {
            links,
            gateway: gateway(),
        }
    }
    pub fn on_link(&self, ip: Ipv4Addr) -> bool {
        self.links.iter().any(|(_, n)| {
            n.contains(&ip) && n.network() != ip && n.broadcast() != ip && n.addr() != ip
        })
    }
}
#[cfg(target_os = "linux")]
fn gateway() -> String {
    std::fs::read_to_string("/proc/net/route")
        .unwrap_or_default()
        .lines()
        .filter(|s| s.split_whitespace().nth(1) == Some("00000000"))
        .collect::<Vec<_>>()
        .join("\n")
}
#[cfg(not(target_os = "linux"))]
fn gateway() -> String {
    default_net::get_default_gateway()
        .map(|g| format!("{} {}", g.ip_addr, g.mac_addr))
        .unwrap_or_default()
}
pub fn public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    a != 0
        && a < 224
        && !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !(a == 100 && (64..=127).contains(&b))
        && !(a == 198 && (18..=19).contains(&b))
}
/// The resolver has its own deadline so proxy reconciliation can run off the control loop.
pub fn resolve(host: &str, port: u16) -> Vec<std::net::IpAddr> {
    if let Ok(ip) = host.parse() {
        return vec![ip];
    }
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return vec![];
    };
    let addresses = rt.block_on(async {
        match tokio::time::timeout(
            std::time::Duration::from_secs(2),
            tokio::net::lookup_host((host, port)),
        )
        .await
        {
            Ok(Ok(addrs)) => addrs.map(|a| a.ip()).collect(),
            _ => vec![],
        }
    });
    rt.shutdown_timeout(std::time::Duration::ZERO);
    addresses
}
pub fn resolve_v4(host: &str, port: u16) -> Vec<Ipv4Addr> {
    resolve(host, port)
        .into_iter()
        .filter_map(|ip| match ip {
            std::net::IpAddr::V4(v) => Some(v),
            _ => None,
        })
        .collect()
}

pub fn metadata_listener(
    virtual_ip: Ipv4Addr,
    port: u16,
) -> std::io::Result<std::net::TcpListener> {
    #[cfg(target_os = "linux")]
    if crate::kernel_tun() {
        let s = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )?;
        s.set_freebind_v4(true)?;
        s.bind(&std::net::SocketAddr::from((virtual_ip, port)).into())?;
        s.listen(16)?;
        return Ok(s.into());
    }
    let _ = virtual_ip;
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port))
}
