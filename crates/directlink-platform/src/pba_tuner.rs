//! RFC 8489 Binding measurements from the same local socket to distinct STUN hosts.
use rand::{rngs::OsRng, Rng, RngCore};
use serde::Serialize;
use std::{
    io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket},
    time::{Duration, Instant},
};

pub const BLOCKS: [(u16, u16); 4] = [
    (2048, 15872),
    (16896, 32256),
    (33280, 48640),
    (49664, 65024),
];
const COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mapping {
    Cone,
    Symmetric,
    Inconclusive,
    Timeout,
}
#[derive(Clone, Serialize)]
pub struct BlockResult {
    pub block: usize,
    pub first: u16,
    pub last: u16,
    pub mapping: Mapping,
}
#[derive(Clone, Default, Serialize)]
pub struct PbaStatus {
    pub state: &'static str,
    pub udp_nat_type: Option<i32>,
    pub blocks: Vec<BlockResult>,
    pub command: Option<String>,
}
pub fn symmetric(nat: Option<i32>) -> bool {
    matches!(nat, Some(6 | 8 | 9))
}
pub trait BlockProbe {
    fn measure(&self, first: u16, last: u16) -> Mapping;
}

pub fn assess(nat: Option<i32>, probe: &impl BlockProbe) -> PbaStatus {
    let mut result = PbaStatus {
        state: if nat.is_none_or(|n| n == 0) {
            "waiting_stun"
        } else {
            "stable"
        },
        udp_nat_type: nat,
        ..Default::default()
    };
    if !symmetric(nat) {
        return result;
    }
    for (block, (first, last)) in BLOCKS.into_iter().enumerate() {
        result.blocks.push(BlockResult {
            block,
            first,
            last,
            mapping: probe.measure(first, last),
        });
    }
    if let Some(b) = result.blocks.iter().find(|b| b.mapping == Mapping::Cone) {
        result.state = "recommended";
        result.command = Some(suggest(b.first, b.last));
    } else if result
        .blocks
        .iter()
        .any(|b| matches!(b.mapping, Mapping::Inconclusive | Mapping::Timeout))
    {
        result.state = "inconclusive";
    } else {
        result.state = "all_symmetric";
    }
    result
}

#[cfg(windows)]
fn suggest(first: u16, last: u16) -> String {
    format!(
        "netsh int ipv4 set dynamicport udp start={first} num={}",
        last - first + 1
    )
}
#[cfg(target_os = "macos")]
fn suggest(first: u16, last: u16) -> String {
    format!("sudo sysctl -w net.inet.ip.portrange.first={first} net.inet.ip.portrange.last={last}")
}
#[cfg(target_os = "linux")]
fn suggest(first: u16, last: u16) -> String {
    format!("sudo sysctl -w 'net.ipv4.ip_local_port_range={first} {last}'")
}

/// Resolves each name with a deadline. Two sockets on the same remote IP cannot
/// distinguish address-dependent mappings, even when their ports differ.
pub struct StunProbe(Vec<SocketAddrV4>);
impl StunProbe {
    pub fn resolve(servers: &[String]) -> Self {
        let mut targets = Vec::new();
        if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            rt.block_on(async {
                for host in servers {
                    if let Ok(Ok(mut addrs)) =
                        tokio::time::timeout(Duration::from_secs(2), tokio::net::lookup_host(host))
                            .await
                    {
                        if let Some(ip) = addrs.find_map(|a| match a {
                            SocketAddr::V4(v)
                                if !targets.iter().any(|t: &SocketAddrV4| t.ip() == v.ip()) =>
                            {
                                Some(v)
                            }
                            _ => None,
                        }) {
                            targets.push(ip);
                        }
                    }
                    if targets.len() == 2 {
                        break;
                    }
                }
            });
        }
        Self(targets)
    }
    fn sample(&self, port: u16) -> Mapping {
        let compare = || -> io::Result<bool> {
            let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port))?;
            Ok(binding(&socket, self.0[0])? == binding(&socket, self.0[1])?)
        };
        match compare() {
            Ok(true) => Mapping::Cone,
            Ok(false) => Mapping::Symmetric,
            Err(e) if e.kind() == io::ErrorKind::TimedOut => Mapping::Timeout,
            Err(_) => Mapping::Inconclusive,
        }
    }
}
impl BlockProbe for StunProbe {
    fn measure(&self, first: u16, last: u16) -> Mapping {
        if self.0.len() < 2 {
            return Mapping::Inconclusive;
        }
        let mid = first + (last - first) / 2;
        let mut rng = OsRng;
        let left = self.sample(rng.gen_range(first..=mid));
        let right = self.sample(rng.gen_range(mid + 1..=last));
        match (left, right) {
            (Mapping::Cone, Mapping::Cone) => Mapping::Cone,
            (Mapping::Symmetric, _) | (_, Mapping::Symmetric) => Mapping::Symmetric,
            (Mapping::Timeout, _) | (_, Mapping::Timeout) => Mapping::Timeout,
            _ => Mapping::Inconclusive,
        }
    }
}
fn binding(sock: &UdpSocket, server: SocketAddrV4) -> io::Result<SocketAddrV4> {
    let mut request = [0; 20];
    request[1] = 1;
    request[4..8].copy_from_slice(&COOKIE);
    OsRng.fill_bytes(&mut request[8..]);
    let mut buf = [0; 1024];
    for _ in 0..2 {
        sock.send_to(&request, server)?;
        let until = Instant::now() + Duration::from_millis(350);
        while let Some(left) = until.checked_duration_since(Instant::now()) {
            if left.is_zero() {
                break;
            }
            sock.set_read_timeout(Some(left))?;
            match sock.recv_from(&mut buf) {
                Ok((n, addr)) if addr == SocketAddr::V4(server) => {
                    if let Some(v) = mapped(&buf[..n], &request[8..]) {
                        return Ok(v);
                    }
                }
                Ok(_) => continue,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    break
                }
                Err(e) => return Err(e),
            }
        }
    }
    Err(io::ErrorKind::TimedOut.into())
}
fn mapped(data: &[u8], tx: &[u8]) -> Option<SocketAddrV4> {
    if data.len() < 20
        || data[..2] != [1, 1]
        || data[4..8] != COOKIE
        || &data[8..20] != tx
        || usize::from(u16::from_be_bytes([data[2], data[3]])) + 20 != data.len()
    {
        return None;
    }
    let mut attrs = &data[20..];
    let mut plain = None;
    while attrs.len() >= 4 {
        let kind = u16::from_be_bytes([attrs[0], attrs[1]]);
        let len = usize::from(u16::from_be_bytes([attrs[2], attrs[3]]));
        let val = attrs.get(4..4 + len)?;
        if matches!(kind, 1 | 0x20) && val.len() == 8 && val[1] == 1 {
            let mut port = u16::from_be_bytes([val[2], val[3]]);
            let mut ip: [u8; 4] = val[4..8].try_into().ok()?;
            if kind == 0x20 {
                port ^= 0x2112;
                for i in 0..4 {
                    ip[i] ^= COOKIE[i];
                }
            }
            let addr = SocketAddrV4::new(ip.into(), port);
            if addr.port() == 0 || addr.ip().is_unspecified() {
                return None;
            }
            if kind == 0x20 {
                return Some(addr);
            }
            plain = Some(addr);
        }
        attrs = attrs.get(4 + len.next_multiple_of(4)..)?;
    }
    plain
}

#[derive(Default)]
pub struct PortRangeLease {
    #[cfg(target_os = "linux")]
    previous: Option<(String, String)>,
}
impl PortRangeLease {
    /// The setting affects new ephemeral ports and takes effect without restarting a tunnel.
    pub fn apply(&mut self, result: &mut PbaStatus) {
        #[cfg(target_os = "linux")]
        if let Some(b) = result.blocks.iter().find(|b| b.mapping == Mapping::Cone) {
            const PATH: &str = "/proc/sys/net/ipv4/ip_local_port_range";
            let desired = format!("{} {}", b.first, b.last);
            result.state = match self.apply_at(std::path::Path::new(PATH), &desired) {
                Ok(()) => "applied",
                Err(_) => "manual",
            };
        }
        #[cfg(not(target_os = "linux"))]
        let _ = result;
    }
    #[cfg(target_os = "linux")]
    fn apply_at(&mut self, path: &std::path::Path, desired: &str) -> io::Result<()> {
        let current = std::fs::read_to_string(path)?
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if current == desired {
            return Ok(());
        }
        if self
            .previous
            .as_ref()
            .is_some_and(|(_, ours)| ours != &current)
        {
            return Err(io::Error::other("port range changed externally"));
        }
        let original = self
            .previous
            .as_ref()
            .map(|p| p.0.clone())
            .unwrap_or(current);
        std::fs::write(path, desired)?;
        self.previous = Some((original, desired.to_owned()));
        Ok(())
    }
    #[cfg(target_os = "linux")]
    fn restore_at(&mut self, path: &std::path::Path) -> io::Result<()> {
        if let Some((original, ours)) = &self.previous {
            let current = std::fs::read_to_string(path)?
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if &current == ours {
                std::fs::write(path, original)?;
            }
            self.previous = None;
        }
        Ok(())
    }
    pub fn restore(&mut self) {
        #[cfg(target_os = "linux")]
        let _ = self.restore_at(std::path::Path::new(
            "/proc/sys/net/ipv4/ip_local_port_range",
        ));
    }
}
impl Drop for PortRangeLease {
    fn drop(&mut self) {
        self.restore();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    struct Mock<'a> {
        index: Cell<usize>,
        results: &'a [Mapping; 4],
    }
    impl BlockProbe for Mock<'_> {
        fn measure(&self, a: u16, b: u16) -> Mapping {
            let i = self.index.get();
            assert_eq!((a, b), BLOCKS[i]);
            self.index.set(i + 1);
            self.results[i]
        }
    }
    #[test]
    fn probes_every_block_including_zero_and_keeps_unknown_separate() {
        use Mapping::*;
        for nat in [6, 8, 9] {
            let probe = Mock {
                index: Cell::new(0),
                results: &[Cone, Inconclusive, Symmetric, Cone],
            };
            let s = assess(Some(nat), &probe);
            assert_eq!(s.blocks.len(), 4);
            assert_eq!(s.state, "recommended");
            assert!(s.command.unwrap().contains("2048"));
        }
        let probe = Mock {
            index: Cell::new(0),
            results: &[Inconclusive; 4],
        };
        for n in [None, Some(0), Some(3), Some(7)] {
            assert!(assess(n, &probe).blocks.is_empty());
        }
        assert_eq!(assess(Some(6), &probe).state, "inconclusive");
    }
    #[test]
    fn stun_targets_require_distinct_ips() {
        let probe = StunProbe::resolve(&[
            "192.0.2.1:3478".into(),
            "192.0.2.1:3479".into(),
            "192.0.2.2:3478".into(),
        ]);
        assert_eq!(
            probe.0,
            [
                SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 3478),
                SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 2), 3478)
            ]
        );
    }
    #[test]
    fn binding_matches_transaction_and_source_socket_across_destinations() {
        let a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let source = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let source_addr = source.local_addr().unwrap();
        std::thread::scope(|s| {
            for server in [&a, &b] {
                server
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                s.spawn(move || {
                    let mut buf = [0; 32];
                    let (_, from) = server.recv_from(&mut buf).unwrap();
                    assert_eq!(from, source_addr);
                    buf[0..4].copy_from_slice(&[1, 1, 0, 12]);
                    buf[20..28].copy_from_slice(&[0, 32, 0, 8, 0, 1, 0x21, 0x13]);
                    buf[28..32].copy_from_slice(&[192 ^ 0x21, 0 ^ 0x12, 2 ^ 0xa4, 11 ^ 0x42]);
                    assert!(mapped(&buf, &[0; 12]).is_none());
                    server.send_to(&buf, from).unwrap();
                });
            }
            for server in [&a, &b] {
                let SocketAddr::V4(dst) = server.local_addr().unwrap() else {
                    unreachable!()
                };
                assert_eq!(
                    binding(&source, dst).unwrap(),
                    "192.0.2.11:1".parse().unwrap()
                );
            }
        });
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn rollback_only_our_range() {
        let f = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(f.path(), "32768\t60999\n").unwrap();
        let mut lease = PortRangeLease::default();
        lease.apply_at(f.path(), "2048 15872").unwrap();
        lease.restore_at(f.path()).unwrap();
        assert_eq!(std::fs::read_to_string(f.path()).unwrap(), "32768 60999");
        lease.apply_at(f.path(), "2048 15872").unwrap();
        std::fs::write(f.path(), "3000 16000").unwrap();
        lease.restore_at(f.path()).unwrap();
        assert_eq!(std::fs::read_to_string(f.path()).unwrap(), "3000 16000");
    }
}
