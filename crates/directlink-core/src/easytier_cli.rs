//! Wire types and process boundary for the pinned EasyTier CLI.
use crate::config::{validate_endpoint, Protocol};
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde::{de::DeserializeOwned, Deserialize, Deserializer, Serialize};
use std::{
    io::Read,
    net::{Ipv4Addr, SocketAddrV4},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::Duration,
};
use uuid::Uuid;
use wait_timeout::ChildExt;
use zeroize::Zeroizing;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Peer {
    pub id: String,
    pub hostname: String,
    pub ipv4: String,
    pub cost: String,
    pub lat_ms: String,
    pub loss_rate: String,
    pub tunnel_proto: String,
    pub nat_type: String,
    pub rx_bytes: String,
    pub tx_bytes: String,
    #[serde(default)]
    pub os: Option<String>,
}
impl Peer {
    pub fn local(&self) -> bool {
        self.cost.eq_ignore_ascii_case("local")
    }
}

// Explicit fields: upstream also returns the entire secret-bearing TOML in "config".
#[derive(Debug, Serialize, Deserialize)]
pub struct Node {
    pub peer_id: u32,
    pub inst_id: Uuid,
    pub hostname: String,
    pub ipv4_addr: String,
    pub listeners: Vec<String>,
    pub stun_info: Option<StunInfo>,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct StunInfo {
    pub udp_nat_type: i32,
    pub tcp_nat_type: i32,
    pub public_ip: Vec<String>,
    pub min_port: u32,
    pub max_port: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Whitelist {
    pub tcp_ports: Vec<String>,
    pub udp_ports: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Rule {
    #[serde(rename = "proto")]
    pub protocol: Protocol,
    #[serde(rename = "bind_addr")]
    pub bind: SocketAddrV4,
    #[serde(rename = "dst_addr")]
    pub destination: SocketAddrV4,
}
#[derive(Deserialize)]
enum WireIp {
    Ipv4 { addr: u32 },
}
#[derive(Deserialize)]
struct WireAddr {
    ip: WireIp,
    port: u16,
}
impl WireAddr {
    fn socket(self) -> SocketAddrV4 {
        let WireIp::Ipv4 { addr } = self.ip;
        SocketAddrV4::new(Ipv4Addr::from(addr), self.port)
    }
}
#[derive(Deserialize)]
struct WireRule {
    socket_type: i32,
    bind_addr: WireAddr,
    dst_addr: WireAddr,
}
#[derive(Deserialize)]
struct ForwardList {
    cfgs: Vec<WireRule>,
}
impl ForwardList {
    fn rules(self) -> Result<Vec<Rule>> {
        self.cfgs
            .into_iter()
            .map(|r| {
                Ok(Rule {
                    protocol: match r.socket_type {
                        0 => Protocol::Tcp,
                        1 => Protocol::Udp,
                        _ => bail!("unknown EasyTier socket type"),
                    },
                    bind: r.bind_addr.socket(),
                    destination: r.dst_addr.socket(),
                })
            })
            .collect()
    }
}
#[derive(Debug, Serialize, Deserialize)]
pub struct Connector {
    #[serde(deserialize_with = "wire_url")]
    pub url: String,
    pub status: i32,
}
fn wire_url<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    #[derive(Deserialize)]
    struct Url {
        url: String,
    }
    Ok(Url::deserialize(d)?.url)
}

pub trait ForwardControl {
    fn forwards(&self) -> Result<Vec<Rule>>;
    fn add_forward(&self, rule: &Rule) -> Result<()>;
    fn remove_forward(&self, rule: &Rule) -> Result<()>;
}
pub trait EasyTierClient: ForwardControl {
    fn peers(&self) -> Result<Vec<Peer>>;
    fn node(&self) -> Result<Node>;
    fn whitelist(&self) -> Result<Whitelist>;
    fn set_ports(&self, protocol: Protocol, ports: &[u16]) -> Result<()>;
    fn connectors(&self) -> Result<Vec<Connector>>;
    fn add_connector(&self, url: &str) -> Result<()>;
    fn remove_connector(&self, url: &str) -> Result<()>;
}

pub(crate) fn command(binary: &Path) -> Command {
    let mut cmd = directlink_platform::sidecar_command(binary);
    for (key, _) in std::env::vars_os() {
        if key
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("ET_")
        {
            cmd.env_remove(key);
        }
    }
    cmd.stdin(Stdio::null()).stderr(Stdio::null());
    cmd
}
#[derive(Clone)]
pub struct Cli {
    binary: PathBuf,
    rpc: SocketAddrV4,
    instance: Uuid,
    mutations: std::sync::Arc<std::sync::Mutex<()>>,
}
impl Cli {
    pub fn device_routes(&self) -> Result<Vec<crate::devices::DeviceRoute>> {
        self.json(&["-v", "peer"])
    }
    pub fn new(binary: PathBuf, rpc_port: u16, instance: Uuid) -> Self {
        Self {
            binary,
            rpc: SocketAddrV4::new(Ipv4Addr::LOCALHOST, rpc_port),
            instance,
            mutations: Default::default(),
        }
    }
    fn run(&self, args: &[&str]) -> Result<Zeroizing<Vec<u8>>> {
        let mut child = command(&self.binary)
            .env("TOKIO_WORKER_THREADS", "2")
            .args([
                "-p",
                &self.rpc.to_string(),
                "-i",
                &self.instance.to_string(),
                "-o",
                "json",
            ])
            .args(args)
            .stdout(Stdio::piped())
            .spawn()
            .context("start easytier-cli")?;
        let stdout = child.stdout.take().context("open CLI output")?;
        const LIMIT: u64 = 2 * 1024 * 1024;
        thread::scope(|scope| {
            let reader = scope.spawn(move || {
                let mut data = Zeroizing::new(Vec::new());
                stdout.take(LIMIT + 1).read_to_end(&mut data)?;
                ensure!(data.len() as u64 <= LIMIT, "EasyTier response too large");
                Ok::<_, anyhow::Error>(data)
            });
            let status = match child.wait_timeout(Duration::from_secs(4)) {
                Ok(Some(status)) => status,
                result => {
                    let _ = child.kill();
                    let _ = child.wait();
                    result?;
                    bail!("EasyTier RPC timed out");
                }
            };
            ensure!(status.success(), "EasyTier {} failed ({status})", args[0]);
            reader.join().map_err(|_| anyhow!("CLI reader failed"))?
        })
    }
    fn json<T: DeserializeOwned>(&self, args: &[&str]) -> Result<T> {
        serde_json::from_slice(&self.run(args)?)
            .map_err(|_| anyhow!("invalid EasyTier {} response", args[0]))
    }
    fn mutate(&self, args: &[&str]) -> Result<()> {
        let _single = self
            .mutations
            .lock()
            .map_err(|_| anyhow!("control writer stopped"))?;
        self.run(args)?;
        Ok(())
    }
    fn change_forward(&self, op: &str, r: &Rule) -> Result<()> {
        ensure!(
            *r.bind.ip() == Ipv4Addr::LOCALHOST && r.bind.port() != 0 && r.destination.port() != 0,
            "invalid forward endpoints"
        );
        self.mutate(&[
            "port-forward",
            op,
            r.protocol.name(),
            &r.bind.to_string(),
            &r.destination.to_string(),
        ])?;
        Ok(())
    }
    fn change_connector(&self, op: &str, url: &str) -> Result<()> {
        validate_endpoint(url, false)?;
        self.mutate(&["connector", op, url])?;
        Ok(())
    }
}
impl EasyTierClient for Cli {
    fn peers(&self) -> Result<Vec<Peer>> {
        let mut peers: Vec<Peer> = self.json(&["peer"])?;
        for peer in &mut peers {
            peer.os = crate::devices::decode_hostname(&mut peer.hostname);
        }
        Ok(peers)
    }
    fn node(&self) -> Result<Node> {
        let mut node: Node = self.json(&["node"])?;
        crate::devices::decode_hostname(&mut node.hostname);
        Ok(node)
    }
    fn whitelist(&self) -> Result<Whitelist> {
        self.json(&["whitelist", "show"])
    }
    fn set_ports(&self, protocol: Protocol, ports: &[u16]) -> Result<()> {
        let ports = if ports.is_empty() { &[0][..] } else { ports };
        let list = ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",");
        self.mutate(&[
            "whitelist",
            match protocol {
                Protocol::Tcp => "set-tcp",
                Protocol::Udp => "set-udp",
            },
            &list,
        ])?;
        Ok(())
    }
    fn connectors(&self) -> Result<Vec<Connector>> {
        self.json(&["connector", "list"])
    }
    fn add_connector(&self, url: &str) -> Result<()> {
        self.change_connector("add", url)
    }
    fn remove_connector(&self, url: &str) -> Result<()> {
        self.change_connector("remove", url)
    }
}
impl ForwardControl for Cli {
    fn forwards(&self) -> Result<Vec<Rule>> {
        self.json::<ForwardList>(&["port-forward", "list"])?.rules()
    }
    fn add_forward(&self, r: &Rule) -> Result<()> {
        self.change_forward("add", r)
    }
    fn remove_forward(&self, r: &Rule) -> Result<()> {
        self.change_forward("remove", r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn node_drops_unselected_fields() {
        let n:Node=serde_json::from_value(serde_json::json!({"inst_id":Uuid::new_v4(), "peer_id":4,"hostname":"peer","ipv4_addr":"10.144.0.8/16",
            "listeners":[],"config":"private upstream field","stun_info":{"udp_nat_type":0,"tcp_nat_type":0,"public_ip":[],"min_port":0,"max_port":0}})).unwrap();
        let safe = serde_json::to_value(n).unwrap();
        assert!(safe.get("config").is_none());
        assert_eq!(safe["peer_id"], 4);
    }
    #[test]
    fn forward_list_uses_network_byte_order_and_numeric_protocol() {
        let wire = serde_json::json!({"cfgs":[{"socket_type":1,"bind_addr":{"ip":{"Ipv4":{"addr":2130706433u32}},"port":51234},"dst_addr":{"ip":{"Ipv4":{"addr":177209346}},"port":21118}}]});
        let r = serde_json::from_value::<ForwardList>(wire)
            .unwrap()
            .rules()
            .unwrap();
        assert_eq!(r[0].bind.to_string(), "127.0.0.1:51234");
        assert_eq!(r[0].destination.to_string(), "10.144.0.2:21118");
        assert_eq!(r[0].protocol, Protocol::Udp);
    }
    #[test]
    fn peer_and_connector_wire_shapes() {
        let p:Peer=serde_json::from_str(r#"{"id":"8","hostname":"B","ipv4":"10.144.0.2","cost":"p2p","lat_ms":"1.25","loss_rate":"0.0%","tunnel_proto":"udp","nat_type":"Unknown","rx_bytes":"2 kB","tx_bytes":"4 kB"}"#).unwrap();
        assert!(!p.local());
        assert_eq!(p.lat_ms, "1.25");
        let c: Connector =
            serde_json::from_str(r#"{"url":{"url":"ws://relay.example.com:8443/"},"status":1}"#)
                .unwrap();
        assert_eq!(c.status, 1);
    }
}
