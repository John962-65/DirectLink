use super::*;
use serde::Deserialize;

#[derive(Deserialize)]
struct Route {
    dev: String,
    gateway: Option<IpAddr>,
    #[serde(default)]
    metric: u32,
}
fn routes(args: &[&str]) -> Option<Vec<Route>> {
    serde_json::from_str(&output("ip", args)?).ok()
}
pub fn default_gateway() -> Option<Gateway> {
    ["-4", "-6"].iter().find_map(|family| {
        routes(&["-j", family, "route", "show", "default"])?
            .into_iter()
            .filter_map(|r| {
                Some((
                    r.metric,
                    Gateway {
                        ip: r.gateway?,
                        interface: r.dev,
                    },
                ))
            })
            .min_by_key(|(metric, _)| *metric)
            .map(|(_, gateway)| gateway)
    })
}
pub fn route_interface(ip: IpAddr) -> Option<String> {
    routes(&["-j", "route", "get", &ip.to_string()])?
        .into_iter()
        .next()
        .map(|r| r.dev)
}

fn read_iw(text: &str, wifi: &mut Wifi) {
    for line in text.lines().map(str::trim) {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let mut words = value.split_whitespace();
        let Some(first) = words.next() else { continue };
        match key {
            "freq" => {
                wifi.band = first
                    .parse::<f64>()
                    .ok()
                    .filter(|v| v.is_finite())
                    .and_then(|v| band(v.round() as u32))
            }
            "signal" => wifi.signal_dbm = first.parse().ok().filter(|v| (-150..0).contains(v)),
            "tx bitrate" | "rx bitrate" => {
                let factor = match words.next() {
                    Some("MBit/s") => 1.0,
                    Some("GBit/s") => 1000.0,
                    _ => continue,
                };
                let mbps = first.parse::<f64>().ok().and_then(|v| rate(v * factor));
                if key == "tx bitrate" {
                    wifi.tx_mbps = mbps;
                } else {
                    wifi.rx_mbps = mbps;
                }
            }
            _ => {}
        }
    }
}
pub fn wireless(iface: &str) -> Option<Wifi> {
    let sysfs = Path::new("/sys/class/net").join(iface);
    if iface.contains('/') || !(sysfs.join("wireless").is_dir() || sysfs.join("phy80211").exists())
    {
        return None;
    }
    let mut wifi = Wifi::default();
    if let Some(link) = output("iw", &["dev", iface, "link"]) {
        read_iw(&link, &mut wifi);
        if wifi.rx_mbps.is_none() || wifi.tx_mbps.is_none() {
            if let Some(stations) = output("iw", &["dev", iface, "station", "dump"]) {
                read_iw(&stations, &mut wifi);
            }
        }
    }
    if wifi.band.is_none() || wifi.signal_dbm.is_none() {
        if let Some(rows) = output(
            "nmcli",
            &[
                "-t",
                "-f",
                "IN-USE,FREQ,SIGNAL",
                "dev",
                "wifi",
                "list",
                "ifname",
                iface,
                "--rescan",
                "no",
            ],
        ) {
            for row in rows.lines().filter_map(|s| s.strip_prefix("*:")) {
                if let Some((freq, signal)) = row.split_once(':') {
                    wifi.band = wifi
                        .band
                        .or_else(|| band(freq.split_whitespace().next()?.parse().ok()?));
                    wifi.signal_percent = signal.parse().ok().filter(|v| *v <= 100);
                }
            }
        }
    }
    Some(wifi)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn extracts_only_current_station_metrics() {
        let mut w = Wifi::default();
        read_iw("SSID: example-private-ssid\n freq: 5955.0\n signal: -52 dBm\n tx bitrate: 867.2 MBit/s VHT\n rx bitrate: 144.4 MBit/s", &mut w);
        assert!(w.band == Some(Band::Ghz6));
        assert_eq!(
            (w.signal_dbm, w.tx_mbps, w.rx_mbps),
            (Some(-52), Some(867.2), Some(144.4))
        );
        assert!(!serde_json::to_string(&w)
            .unwrap()
            .contains("example-private-ssid"));
    }
}
