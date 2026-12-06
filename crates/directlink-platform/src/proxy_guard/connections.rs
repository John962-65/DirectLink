//! Read-only diagnostic view. Drop unrelated connections and all upstream text at the boundary.
use super::transport::{discover, Client, Incompatible, Rejected};
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ControllerState {
    Checked,
    Unavailable,
    Denied,
    Unsupported,
}

pub struct Connections {
    pub state: ControllerState,
    pub matched: Option<usize>,
    // Used locally to compare the real relay route against Mihomo's active TUN.
    pub(crate) tun_device: Option<String>,
}
impl Connections {
    pub fn uses_tun(&self, interface: &str) -> bool {
        self.tun_device
            .as_ref()
            .is_some_and(|d| d.eq_ignore_ascii_case(interface))
    }
}

#[derive(Deserialize)]
struct Snapshot {
    // A null Go slice is empty. A missing field means we contacted an incompatible service.
    #[serde(deserialize_with = "read_connections")]
    connections: Vec<Connection>,
}
fn read_connections<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Connection>, D::Error> {
    Ok(Option::<Vec<Connection>>::deserialize(d)?.unwrap_or_default())
}
#[derive(Deserialize)]
struct Connection {
    metadata: Metadata,
}
#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Metadata {
    #[serde(rename = "destinationIP")]
    destination_ip: String,
    remote_destination: String,
    host: String,
    process: String,
    process_path: String,
}
fn matched(json: &[u8], ips: &[IpAddr], hosts: &[&str]) -> Option<usize> {
    let rows: Snapshot = serde_json::from_slice(json).ok()?;
    let matches_ip = |s: &str| {
        s.parse::<IpAddr>()
            .ok()
            .or_else(|| s.parse::<SocketAddr>().ok().map(|a| a.ip()))
            .is_some_and(|ip| ips.contains(&ip))
    };
    Some(
        rows.connections
            .iter()
            .filter(|c| {
                let m = &c.metadata;
                [m.process.as_str(), &m.process_path].iter().any(|p| {
                    let name = p.rsplit(['/', '\\']).next().unwrap_or("");
                    name.eq_ignore_ascii_case("easytier-core")
                        || name.eq_ignore_ascii_case("easytier-core.exe")
                }) || matches_ip(&m.destination_ip)
                    || matches_ip(&m.remote_destination)
                    || matches_ip(&m.host)
                    || (!m.host.is_empty()
                        && hosts.iter().any(|h| {
                            h.trim_end_matches('.')
                                .eq_ignore_ascii_case(m.host.trim_end_matches('.'))
                        }))
            })
            .count(),
    )
}
pub fn inspect(ips: &[IpAddr], hosts: &[&str]) -> Connections {
    let mut result = Connections {
        state: ControllerState::Unavailable,
        matched: None,
        tun_device: None,
    };
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return result;
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    for endpoint in discover() {
        if Instant::now() >= deadline {
            break;
        }
        let client = Client {
            endpoint,
            runtime: &runtime,
        };
        match client
            .get("/connections")
            .and_then(|json| matched(&json, ips, hosts).ok_or_else(|| Incompatible.into()))
        {
            Ok(n) => {
                #[derive(Deserialize)]
                struct Config {
                    tun: Device,
                }
                #[derive(Deserialize)]
                struct Device {
                    enable: bool,
                    device: Option<String>,
                }
                let tun = client
                    .get("/configs")
                    .ok()
                    .and_then(|v| serde_json::from_slice::<Config>(&v).ok())
                    .map(|c| c.tun);
                result.tun_device = tun
                    .filter(|t| t.enable)
                    .and_then(|t| t.device)
                    .filter(|d| !d.is_empty());
                result.state = ControllerState::Checked;
                result.matched = Some(n);
                break;
            }
            Err(e) if e.is::<Rejected>() => result.state = ControllerState::Denied,
            Err(e) if e.is::<Incompatible>() => result.state = ControllerState::Unsupported,
            Err(_) => {}
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn count_only_matching_endpoints_and_exact_executables() {
        let input = serde_json::json!({"connections":[
            {"metadata":{"destinationIP":"2001:db8::1","processPath":"/Users/test/private"}},
            {"metadata":{"remoteDestination":"[2001:db8::1]:443"}},
            {"metadata":{"host":"RELAY.EXAMPLE.COM."}},
            {"metadata":{"processPath":r"C:\Users\mock\easytier-core.EXE"}},
            {"metadata":{"process":"easytier-core-backup","host":"other.example.com"}}
        ]});
        let bytes = serde_json::to_vec(&input).unwrap();
        assert_eq!(
            matched(
                &bytes,
                &["2001:db8::1".parse().unwrap()],
                &["relay.example.com"]
            ),
            Some(4)
        );
        assert_eq!(matched(br#"{"connections":null}"#, &[], &[]), Some(0));
        assert_eq!(matched(b"{}", &[], &[]), None);
    }
}
