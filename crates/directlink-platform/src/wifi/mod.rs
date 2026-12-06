//! Read-only probes for the current link. Interface names and raw utility output stay local.
use serde::Serialize;
use std::{
    io::Read,
    net::IpAddr,
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};
use wait_timeout::ChildExt;
use zeroize::Zeroizing;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as os;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
use macos as os;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as os;

pub use os::{default_gateway, route_interface, wireless};

pub struct Gateway {
    pub ip: IpAddr,
    pub interface: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Band {
    #[serde(rename = "2.4 GHz")]
    Ghz24,
    #[serde(rename = "5 GHz")]
    Ghz5,
    #[serde(rename = "6 GHz")]
    Ghz6,
}
#[cfg(any(target_os = "linux", windows, test))]
pub(super) fn band(mhz: u32) -> Option<Band> {
    match mhz {
        2400..=2500 => Some(Band::Ghz24),
        4900..=5924 => Some(Band::Ghz5),
        5925..=7125 => Some(Band::Ghz6),
        _ => None,
    }
}
#[derive(Clone, Default, Serialize)]
pub struct Wifi {
    pub band: Option<Band>,
    pub signal_dbm: Option<i32>,
    pub signal_percent: Option<u8>,
    pub tx_mbps: Option<f64>,
    pub rx_mbps: Option<f64>,
}
fn rate(value: f64) -> Option<f64> {
    (value.is_finite() && value > 0.0 && value <= 1_000_000.0).then_some(value)
}

// Bound output and lifetime, and reap only the child started for this probe.
fn capture(command: &mut Command, timeout: Duration) -> Option<(i32, Zeroizing<String>)> {
    let mut child = command
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take()?;
    std::thread::scope(|s| {
        let reader = s.spawn(move || {
            let mut bytes = Zeroizing::new(Vec::new());
            stdout.take(128 * 1024 + 1).read_to_end(&mut bytes).ok()?;
            (bytes.len() <= 128 * 1024)
                .then(|| Zeroizing::new(String::from_utf8_lossy(&bytes).into_owned()))
        });
        let status = match child.wait_timeout(timeout) {
            Ok(Some(status)) => status,
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        };
        Some((status.code()?, reader.join().ok()??))
    })
}
fn command(name: &str, args: &[&str]) -> Command {
    let mut cmd = crate::sidecar_command(Path::new(name));
    cmd.args(args);
    cmd
}
#[cfg(unix)]
fn output(name: &str, args: &[&str]) -> Option<Zeroizing<String>> {
    let (code, data) = capture(&mut command(name, args), Duration::from_secs(4))?;
    (code == 0).then_some(data)
}

#[cfg(unix)]
fn echo_times(text: &str) -> Vec<f64> {
    text.lines()
        .filter(|line| line.contains(" bytes from ") && !line.contains("DUP!"))
        .filter_map(|line| {
            let (_, value) = line
                .split_once("time=")
                .or_else(|| line.split_once("time<"))?;
            let ms: f64 = value.split_whitespace().next()?.parse().ok()?;
            (ms.is_finite() && ms >= 0.0).then_some(ms)
        })
        .collect()
}
/// Echo replies in arrival order. None means the probe could not run. An empty list means no reply.
pub fn ping(ip: IpAddr, interface: Option<&str>, count: u8) -> Option<Vec<f64>> {
    #[cfg(windows)]
    {
        windows::ping(ip, interface, count)
    }
    #[cfg(unix)]
    {
        let mut dst = ip.to_string();
        if matches!(ip, IpAddr::V6(v) if v.is_unicast_link_local()) {
            dst.push('%');
            dst.push_str(interface?);
        }
        let n = count.to_string();
        #[cfg(target_os = "linux")]
        let mut cmd = {
            let mut cmd = command("ping", &["-n", "-c", &n, "-i", "0.3", "-W", "1"]);
            if let Some(iface) = interface {
                cmd.args(["-I", iface]);
            }
            cmd.arg(&dst);
            cmd
        };
        #[cfg(target_os = "macos")]
        let mut cmd = command(
            if ip.is_ipv6() {
                "/sbin/ping6"
            } else {
                "/sbin/ping"
            },
            &["-n", "-c", &n, "-i", "0.3", &dst],
        );
        let (code, text) = capture(&mut cmd, Duration::from_secs(15))?;
        // iputils returns 1 for no replies, Darwin returns 2. Invocation errors lack statistics.
        if code != 0 && !text.contains("packets transmitted") {
            return None;
        }
        Some(echo_times(&text).into_iter().take(count as usize).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bands_include_six_ghz_and_unknown_is_absent() {
        assert!(band(2462) == Some(Band::Ghz24));
        assert!(band(5745) == Some(Band::Ghz5));
        assert!(band(5955) == Some(Band::Ghz6));
        assert!(band(0).is_none());
    }
    #[cfg(unix)]
    #[test]
    fn reads_echo_replies_only() {
        let s = "64 bytes from example: icmp_seq=1 ttl=64 time=0.45 ms\nFrom host icmp_seq=2 Destination Host Unreachable\n64 bytes from example: icmp_seq=1 time=0.7 ms (DUP!)";
        assert_eq!(echo_times(s), vec![0.45]);
    }
}
