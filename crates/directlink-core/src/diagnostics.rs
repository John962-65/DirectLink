//! Read-only, concurrent link diagnostics. The export schema has no free-text fields.
use crate::{
    config::Profile,
    daemon::{self, Request},
    easytier_cli::Peer,
};
use anyhow::{bail, Context, Result};
use directlink_platform::{
    network,
    proxy_guard::{self, ControllerState, OutboundCounts},
    wifi::{self, Band, Gateway, Wifi},
};
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, SocketAddr, TcpStream},
    path::Path,
    thread,
    time::{Duration, Instant},
};
use url::Url;

#[derive(Serialize)]
pub struct Report {
    schema_version: u8,
    profile: ProfileState,
    local: LocalLink,
    proxy: Proxy,
    relays: Vec<Relay>,
    /// None means the profile's daemon could not supply a live snapshot.
    tunnel: Option<Vec<NodeQuality>>,
}
#[derive(Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum ProfileState {
    Loaded,
    Unpaired,
    Unavailable,
}

#[derive(Serialize)]
struct Timing {
    sent: u8,
    received: u8,
    min_ms: Option<f64>,
    avg_ms: Option<f64>,
    max_ms: Option<f64>,
    jitter_ms: Option<f64>,
}
impl Timing {
    fn new(sent: u8, samples: &[f64]) -> Self {
        let received = samples.len() as u8;
        let round = |x: f64| (x * 100.0).round() / 100.0;
        Self {
            sent,
            received,
            min_ms: samples.iter().copied().reduce(f64::min).map(round),
            max_ms: samples.iter().copied().reduce(f64::max).map(round),
            avg_ms: (received > 0)
                .then(|| round(samples.iter().sum::<f64>() / f64::from(received))),
            jitter_ms: (received > 1).then(|| {
                round(
                    samples.windows(2).map(|p| (p[1] - p[0]).abs()).sum::<f64>()
                        / f64::from(received - 1),
                )
            }),
        }
    }
}

#[derive(Serialize)]
struct LocalLink {
    gateway_found: bool,
    gateway_ping: Option<Timing>,
    wifi: Option<Wifi>,
    low_band: bool,
    high_jitter: bool,
    low_tx_rate: bool,
}
fn local(gateway: Option<&Gateway>) -> LocalLink {
    let wifi = gateway.and_then(|g| wifi::wireless(&g.interface));
    let ping = gateway
        .and_then(|g| wifi::ping(g.ip, Some(&g.interface), 10))
        .map(|samples| Timing::new(10, &samples));
    local_result(gateway.is_some(), wifi, ping)
}
fn local_result(
    gateway_found: bool,
    wifi: Option<Wifi>,
    gateway_ping: Option<Timing>,
) -> LocalLink {
    LocalLink {
        gateway_found,
        high_jitter: gateway_ping
            .as_ref()
            .and_then(|p| p.jitter_ms)
            .is_some_and(|j| j > 50.0),
        low_band: wifi.as_ref().is_some_and(|w| w.band == Some(Band::Ghz24)),
        low_tx_rate: wifi
            .as_ref()
            .and_then(|w| w.tx_mbps)
            .is_some_and(|v| v < 12.0),
        gateway_ping,
        wifi,
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Probe {
    TcpConnect,
    Icmp,
}
struct Target {
    host: String,
    ips: Vec<IpAddr>,
    port: u16,
    probe: Probe,
}
impl Target {
    fn from_url(endpoint: &str) -> Option<Self> {
        let url = Url::parse(endpoint).ok()?;
        let host = url.host_str()?.trim_matches(['[', ']']).to_owned();
        let port = url.port_or_known_default()?;
        let mut ips = Vec::new();
        for ip in network::resolve(&host, port) {
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        Some(Self {
            host,
            ips,
            port,
            probe: if url.scheme() == "udp" {
                Probe::Icmp
            } else {
                Probe::TcpConnect
            },
        })
    }
}
#[derive(Serialize)]
struct Relay {
    relay: usize,
    method: Probe,
    dns_resolved: bool,
    timing: Option<Timing>,
}
fn relay_probe(index: usize, target: &Target) -> Relay {
    let timing = target.ips.first().and_then(|first| {
        let samples = match target.probe {
            Probe::Icmp => wifi::ping(*first, None, 3)?,
            Probe::TcpConnect => {
                let mut samples = Vec::new();
                let mut preferred = 0;
                for n in 0..3 {
                    // Include dual-stack fallbacks within a single bounded sampling period.
                    let deadline = Instant::now() + Duration::from_secs(2);
                    for offset in 0..target.ips.len() {
                        let idx = (preferred + offset) % target.ips.len();
                        let ip = target.ips[idx];
                        let start = Instant::now();
                        let remaining = deadline.saturating_duration_since(start);
                        if remaining.is_zero() {
                            break;
                        }
                        if TcpStream::connect_timeout(
                            &SocketAddr::new(ip, target.port),
                            remaining.min(Duration::from_millis(800)),
                        )
                        .is_ok()
                        {
                            samples.push(start.elapsed().as_secs_f64() * 1000.0);
                            preferred = idx;
                            break;
                        }
                    }
                    if n < 2 {
                        thread::sleep(Duration::from_millis(150));
                    }
                }
                samples
            }
        };
        Some(Timing::new(3, &samples))
    });
    Relay {
        relay: index + 1,
        method: target.probe,
        dns_resolved: !target.ips.is_empty(),
        timing,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Egress {
    MihomoTun,
    TunnelInterface,
    DefaultInterface,
    OtherInterface,
    Unavailable,
}
#[derive(Serialize)]
struct Route {
    relay: usize,
    egress: Vec<Egress>,
}
#[derive(Serialize)]
struct Proxy {
    controller: ControllerState,
    matching_connections: Option<usize>,
    outbounds: Option<OutboundCounts>,
    routes: Vec<Route>,
}
fn classify_interface(
    name: Option<&str>,
    gateway: Option<&Gateway>,
    is_mihomo: impl Fn(&str) -> bool,
) -> Egress {
    let Some(name) = name else {
        return Egress::Unavailable;
    };
    if is_mihomo(name) {
        return Egress::MihomoTun;
    }
    let lower = name.to_ascii_lowercase();
    if ["utun", "tun", "tap", "wg"].iter().any(|prefix| {
        lower
            .strip_prefix(prefix)
            .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
    }) || ["mihomo", "clash", "clash verge", "meta"].contains(&lower.as_str())
    {
        return Egress::TunnelInterface;
    }
    if gateway.is_some_and(|g| g.interface.eq_ignore_ascii_case(name)) {
        Egress::DefaultInterface
    } else {
        Egress::OtherInterface
    }
}
fn proxy(targets: &[Target], gateway: Option<&Gateway>) -> Proxy {
    let hosts = targets.iter().map(|t| t.host.as_str()).collect::<Vec<_>>();
    let ips = targets
        .iter()
        .flat_map(|t| t.ips.iter().copied())
        .collect::<Vec<_>>();
    let connections = proxy_guard::inspect(&ips, &hosts);
    let routes = parallel(targets, |index, t| {
        let deadline = Instant::now() + Duration::from_secs(6);
        let mut egress = Vec::new();
        for &ip in &t.ips {
            let name = (Instant::now() < deadline)
                .then(|| wifi::route_interface(ip))
                .flatten();
            let kind = classify_interface(name.as_deref(), gateway, |n| connections.uses_tun(n));
            if !egress.contains(&kind) {
                egress.push(kind);
            }
        }
        if egress.is_empty() {
            egress.push(Egress::Unavailable);
        }
        Route {
            relay: index + 1,
            egress,
        }
    });
    Proxy {
        controller: connections.state,
        matching_connections: connections.matched.map(OutboundCounts::total),
        outbounds: connections.matched,
        routes,
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Link {
    Local,
    P2p,
    Relay,
    Unknown,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, Default)]
enum Nat {
    OpenInternet,
    NoPAT,
    FullCone,
    Restricted,
    PortRestricted,
    Symmetric,
    SymUdpFirewall,
    SymmetricEasyInc,
    SymmetricEasyDec,
    #[default]
    Unknown,
}
#[derive(Serialize, Deserialize)]
pub(crate) struct NodeQuality {
    node: usize,
    link: Link,
    nat: Nat,
    latency_ms: Option<f64>,
    loss_percent: Option<f64>,
}
pub(crate) fn node_quality(peers: &[Peer]) -> Vec<NodeQuality> {
    fn metric(value: &str, max: f64) -> Option<f64> {
        value
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite() && (0.0..=max).contains(v))
    }
    peers
        .iter()
        .enumerate()
        .map(|(index, p)| {
            let cost = &p.cost;
            let link = if p.local() {
                Link::Local
            } else if cost.eq_ignore_ascii_case("p2p") {
                Link::P2p
            } else if cost == "relay"
                || cost
                    .strip_prefix("relay(")
                    .and_then(|s| s.strip_suffix(')'))
                    .is_some_and(|s| s.parse::<u32>().is_ok())
            {
                Link::Relay
            } else {
                Link::Unknown
            };
            let nat = Nat::deserialize(
                serde::de::value::StrDeserializer::<serde::de::value::Error>::new(&p.nat_type),
            )
            .unwrap_or_default();
            NodeQuality {
                node: index + 1,
                link,
                nat,
                latency_ms: metric(&p.lat_ms, 86_400_000.0),
                loss_percent: p.loss_rate.strip_suffix('%').and_then(|v| metric(v, 100.0)),
            }
        })
        .collect()
}

// Profile validation bounds the number of configured relays to 16.
fn parallel<T: Sync, R: Send>(items: &[T], f: impl Fn(usize, &T) -> R + Sync) -> Vec<R> {
    thread::scope(|s| {
        let f = &f;
        items
            .iter()
            .enumerate()
            .map(|(i, t)| s.spawn(move || f(i, t)))
            .collect::<Vec<_>>()
            .into_iter()
            .map(|j| j.join().expect("diagnostic probe failed"))
            .collect()
    })
}
pub fn diagnose(home: &Path) -> Report {
    let (profile, state) = match Profile::load(home) {
        Ok(p) => (Some(p), ProfileState::Loaded),
        Err(_) if matches!(home.join("config.toml").try_exists(), Ok(false)) => {
            (None, ProfileState::Unpaired)
        }
        Err(_) => (None, ProfileState::Unavailable),
    };
    let urls = profile
        .as_ref()
        .map(|p| p.network.relay_urls.as_slice())
        .unwrap_or_default();
    let (gateway, targets) = thread::scope(|s| {
        let gateway = s.spawn(wifi::default_gateway);
        let targets = parallel(urls, |_, u| Target::from_url(u))
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();
        (gateway.join().unwrap(), targets)
    });
    thread::scope(|s| {
        let local = s.spawn(|| local(gateway.as_ref()));
        let proxy = s.spawn(|| proxy(&targets, gateway.as_ref()));
        let tunnel = s.spawn(|| {
            if state != ProfileState::Loaded {
                return None;
            }
            serde_json::from_value(daemon::request(home, Request::DiagnosticPeers).ok()?).ok()
        });
        let relays = parallel(&targets, relay_probe);
        Report {
            schema_version: 1,
            profile: state,
            local: local.join().unwrap(),
            proxy: proxy.join().unwrap(),
            relays,
            tunnel: tunnel.join().unwrap(),
        }
    })
}
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    Json,
    Markdown,
}
impl Format {
    pub fn for_path(path: &Path) -> Result<Self> {
        match path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str()
        {
            "" | "json" => Ok(Self::Json),
            "md" | "markdown" => Ok(Self::Markdown),
            _ => bail!("请选择 .json 或 .md 扩展名"),
        }
    }
    pub fn extension(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Markdown => "md",
        }
    }
}
impl Report {
    pub fn render(&self, format: Format) -> Result<String> {
        match format {
            Format::Json => Ok(serde_json::to_string_pretty(self)? + "\n"),
            Format::Markdown => Ok(markdown(self)),
        }
    }
    pub fn export(&self, path: &Path, format: Format) -> Result<()> {
        let absolute = std::path::absolute(path).context("无法定位导出目录")?;
        directlink_platform::write_new(&absolute, self.render(format)?.as_bytes())
            .map_err(|_| anyhow::anyhow!("无法保存报告，请选择可写目录中的新文件名"))
    }
}

fn markdown(r: &Report) -> String {
    use std::fmt::Write;
    // These strings are all produced from the same closed enums and numbers as the JSON view.
    fn label(value: impl Serialize) -> String {
        serde_json::to_value(value)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_else(|| "—".into())
    }
    fn num<T: std::fmt::Display>(v: Option<T>) -> String {
        v.map(|n| n.to_string()).unwrap_or_else(|| "—".into())
    }
    fn timing(v: Option<&Timing>) -> String {
        match v {
            Some(t) => format!(
                "{}/{} replies · min/avg/max {}/{}/{} ms · jitter {} ms",
                t.received,
                t.sent,
                num(t.min_ms),
                num(t.avg_ms),
                num(t.max_ms),
                num(t.jitter_ms)
            ),
            None => "Unavailable / 无数据".into(),
        }
    }
    let mut s = format!("# DirectLink · 网络诊断 / Network diagnostics\n\nProfile: {}\n\n## 第一跳 / Local link\n\nGateway: {} · {}\n\n", label(r.profile), if r.local.gateway_found { "found" } else { "unavailable" }, timing(r.local.gateway_ping.as_ref()));
    if let Some(w) = &r.local.wifi {
        writeln!(
            s,
            "Wi-Fi: {} · RSSI {} dBm · signal {}% · Tx/Rx {}/{} Mbps\n",
            label(w.band),
            num(w.signal_dbm),
            num(w.signal_percent),
            num(w.tx_mbps),
            num(w.rx_mbps)
        )
        .unwrap();
    } else {
        s.push_str("Wi-Fi metrics unavailable / 无无线指标\n\n");
    }
    for (present, text) in [
        (r.local.low_band, "2.4 GHz Wi-Fi / 当前使用 2.4 GHz"),
        (
            r.local.high_jitter,
            "High first-hop jitter / 第一跳抖动超过 50 ms",
        ),
        (
            r.local.low_tx_rate,
            "Low transmit rate / 协商发送速率低于 12 Mbps",
        ),
    ] {
        if present {
            writeln!(s, "- {text}").unwrap();
        }
    }
    writeln!(
        s,
        "\n## 代理协同 / Proxy\n\nMihomo: {} · matching connections: {}\n",
        label(r.proxy.controller),
        num(r.proxy.matching_connections)
    )
    .unwrap();
    if let Some(c) = r.proxy.outbounds {
        writeln!(
            s,
            "DIRECT 直出 · {} / 代理节点 · {} / 出口未确认 · {}\n",
            c.direct, c.proxied, c.unknown
        )
        .unwrap();
    }
    for route in &r.proxy.routes {
        writeln!(
            s,
            "- Relay {} · {}",
            route.relay,
            route
                .egress
                .iter()
                .map(label)
                .collect::<Vec<_>>()
                .join(", ")
        )
        .unwrap();
    }
    s.push_str("\n## 中继 / Relay reachability\n\n");
    if r.relays.is_empty() {
        s.push_str("No configured relay measurements / 无中继测量\n");
    }
    for relay in &r.relays {
        writeln!(
            s,
            "- Relay {} · {} · DNS {} · {}",
            relay.relay,
            label(relay.method),
            if relay.dns_resolved {
                "resolved"
            } else {
                "unavailable"
            },
            timing(relay.timing.as_ref())
        )
        .unwrap();
    }
    s.push_str("\n## 隧道 / EasyTier peers\n\n");
    match &r.tunnel {
        None => s.push_str("Live peer snapshot unavailable / 无实时节点快照\n"),
        Some(nodes) if nodes.is_empty() => s.push_str("No nodes / 当前无节点\n"),
        Some(nodes) => {
            s.push_str(
                "| Node | Link | NAT | RTT (ms) | Loss (%) |\n| --- | --- | --- | ---: | ---: |\n",
            );
            for n in nodes {
                writeln!(
                    s,
                    "| {} | {} | {} | {} | {} |",
                    n.node,
                    label(n.link),
                    label(n.nat),
                    num(n.latency_ms),
                    num(n.loss_percent)
                )
                .unwrap();
            }
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, TcpListener};
    use uuid::Uuid;
    #[test]
    fn loss_jitter_and_wifi_findings_do_not_invent_missing_measurements() {
        let missing = Timing::new(10, &[]);
        assert_eq!(
            (missing.received, missing.avg_ms, missing.jitter_ms),
            (0, None, None)
        );
        assert_eq!(Timing::new(10, &[3.0]).jitter_ms, None);
        let ping = Timing::new(10, &[10.0, 100.0, 30.0]);
        assert_eq!(
            (ping.min_ms, ping.avg_ms, ping.max_ms, ping.jitter_ms),
            (Some(10.0), Some(46.67), Some(100.0), Some(80.0))
        );
        let local = local_result(
            true,
            Some(Wifi {
                band: Some(Band::Ghz24),
                tx_mbps: Some(6.5),
                ..Wifi::default()
            }),
            Some(ping),
        );
        assert!(local.low_band && local.high_jitter && local.low_tx_rate);
        let no_wifi = local_result(false, None, None);
        assert!(!no_wifi.low_band && !no_wifi.high_jitter && !no_wifi.low_tx_rate);
    }

    #[test]
    fn custom_tun_and_unknown_routes_stay_distinct() {
        let g = Gateway {
            ip: Ipv4Addr::LOCALHOST.into(),
            interface: "example-link".into(),
        };
        let classify = |name| classify_interface(name, Some(&g), |n| n == "example-tun");
        assert!(classify(Some("example-tun")) == Egress::MihomoTun);
        assert!(classify(Some("utun12")) == Egress::TunnelInterface);
        assert!(classify(Some("example-link")) == Egress::DefaultInterface);
        assert!(classify(Some("other")) == Egress::OtherInterface);
        assert!(classify(None) == Egress::Unavailable);
    }

    #[test]
    fn tcp_relay_measures_actual_handshakes() {
        let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let target =
            Target::from_url(&format!("ws://{}/easytier", server.local_addr().unwrap())).unwrap();
        let result = relay_probe(0, &target);
        let timing = result.timing.unwrap();
        assert_eq!((result.relay, timing.sent, timing.received), (1, 3, 3));
        assert!(timing.jitter_ms.is_some());
        let udp = Target::from_url("udp://[2001:db8::1]:11010").unwrap();
        assert!(matches!(udp.probe, Probe::Icmp) && udp.ips.len() == 1);
    }

    #[test]
    fn both_exports_only_contain_allowlisted_peer_and_route_data() {
        let secret = Uuid::new_v4().to_string();
        let ipv4 = "198.51.100.10";
        let ipv6 = "2001:db8:feed::7";
        let user = "example-person";
        let network = "example-private-ssid";
        let unix_path = format!("/Users/{user}/Library/Credentials/{secret}");
        let windows_path = format!(r"C:\Users\{user}\Profiles\{secret}");
        let invite = format!("directlink://join?data={secret}");
        let sensitive = [
            ipv4,
            ipv6,
            user,
            network,
            &secret,
            &unix_path,
            &windows_path,
            &invite,
        ];
        let raw = serde_json::json!({"id":secret,"hostname":network,"ipv4":ipv4,"lat_ms":unix_path,
            "loss_rate":windows_path,"tunnel_proto":invite,"nat_type":user,"cost":ipv6,"os":network,
            "rx_bytes":ipv4,"tx_bytes":ipv6,"config":secret});
        let hostile = serde_json::from_value::<Peer>(raw.clone()).unwrap();
        let mut good: Peer = serde_json::from_value(raw).unwrap();
        good.cost = "relay(3)".into();
        good.lat_ms = "4.25".into();
        good.loss_rate = "2.5%".into();
        good.nat_type = "FullCone".into();
        let target = Target::from_url(&format!("wss://[{ipv6}]:8443/{network}")).unwrap();
        let g = Gateway {
            ip: ipv4.parse().unwrap(),
            interface: unix_path.clone(),
        };
        let route = classify_interface(Some(&windows_path), Some(&g), |_| true);
        let report = Report {
            schema_version: 1,
            profile: ProfileState::Loaded,
            local: local_result(
                true,
                Some(Wifi {
                    band: Some(Band::Ghz6),
                    ..Wifi::default()
                }),
                Some(Timing::new(10, &[5.0])),
            ),
            proxy: Proxy {
                controller: ControllerState::Checked,
                matching_connections: Some(1),
                outbounds: Some(OutboundCounts {
                    direct: 1,
                    ..Default::default()
                }),
                routes: vec![Route {
                    relay: 1,
                    egress: vec![route],
                }],
            },
            relays: vec![Relay {
                relay: 1,
                method: target.probe,
                dns_resolved: !target.ips.is_empty(),
                timing: None,
            }],
            tunnel: Some(node_quality(&[hostile, good])),
        };
        let dir = tempfile::tempdir().unwrap();
        for format in [Format::Json, Format::Markdown] {
            let path = dir.path().join(format!("report.{}", format.extension()));
            report.export(&path, format).unwrap();
            let output = std::fs::read_to_string(&path).unwrap();
            assert!(
                output.contains("FullCone") && output.contains("4.25") && output.contains("2.5")
            );
            assert!(
                sensitive.iter().all(|s| !output.contains(s)),
                "sensitive marker in export"
            );
            assert!(!output.contains("config.toml") && !output.contains("directlink://"));
            assert!(report.export(&path, format).is_err());
            if let Format::Json = format {
                let json: serde_json::Value = serde_json::from_str(&output).unwrap();
                assert_eq!(
                    json["tunnel"][0],
                    serde_json::json!({"node":1,"link":"unknown","nat":"Unknown","latency_ms":null,"loss_percent":null})
                );
                assert_eq!(json["proxy"]["routes"][0]["egress"][0], "mihomo_tun");
            }
        }
    }
}
