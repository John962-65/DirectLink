use crate::{
    config::{Profile, Protocol, SignalingMode, Transport},
    easytier_cli::{command, Cli, EasyTierClient, Rule, Whitelist},
    forwarder::SMOLTCP_ANCHOR,
    secret::Secret,
};
use anyhow::{anyhow, ensure, Context, Result};
use directlink_platform::{atomic_write, binary_name, private_dir, spawn_group, ChildGroup};
use serde::Serialize;
use std::{
    fs,
    net::{Ipv4Addr, TcpListener},
    path::{Path, PathBuf},
    process::Stdio,
    time::Instant,
};
use uuid::Uuid;
use zeroize::Zeroizing;

pub struct Binaries {
    core: PathBuf,
    cli: PathBuf,
}
impl Binaries {
    /// The M0 Windows x64 pair from DirectDesk workflow 48109353352.
    pub const WINDOWS_ZERO_NPCAP_SHA256: [&'static str; 2] = [
        "56e3f5137011d0947c4ec6ecbe76663d5e2e652e00b3485d85987fcde2cf6f70",
        "9a6a665623c2d6265db73a3784e15c048c0f0afa1982681c2c07a7e22cc8ab2a",
    ];
    pub fn embedded(directory: Option<&Path>) -> Result<Self> {
        let bins = Self::locate(directory)?;
        bins.verify_embedded()?;
        Ok(bins)
    }
    pub(crate) fn verify_embedded(&self) -> Result<()> {
        if cfg!(windows) {
            ensure!(
                cfg!(target_arch = "x86_64"),
                "no embedded sidecar pin for this Windows architecture"
            );
            self.verify(Self::WINDOWS_ZERO_NPCAP_SHA256)?;
        }
        Ok(())
    }
    fn verify(&self, expected: [&str; 2]) -> Result<()> {
        use sha2::{Digest, Sha256};
        for (path, digest) in [&self.core, &self.cli].into_iter().zip(expected) {
            let mut sha = Sha256::new();
            std::io::copy(&mut fs::File::open(path)?, &mut sha)?;
            ensure!(
                format!("{:x}", sha.finalize()) == digest,
                "embedded sidecar digest mismatch"
            );
        }
        Ok(())
    }
    pub fn locate(directory: Option<&Path>) -> Result<Self> {
        let exe = std::env::current_exe()?;
        let parent = exe.parent().context("cannot locate executable directory")?;
        let dirs = if let Some(dir) = directory {
            vec![dir.to_owned()]
        } else {
            let mut dirs = vec![parent.to_owned()];
            if let Some(target) = parent
                .parent()
                .filter(|d| d.file_name().is_some_and(|n| n == "target"))
            {
                if let Some(project) = target.parent() {
                    dirs.push(
                        project
                            .join(".directlink/easytier/2.6.4")
                            .join(directlink_platform::platform_key()),
                    );
                }
            }
            dirs
        };
        for dir in dirs {
            let core = dir.join(binary_name("easytier-core"));
            let cli = dir.join(binary_name("easytier-cli"));
            if core.is_file() && cli.is_file() {
                return Ok(Self {
                    core: core.canonicalize()?,
                    cli: cli.canonicalize()?,
                });
            }
        }
        Err(anyhow!(
            "EasyTier 2.6.4 binaries missing; run scripts/fetch-easytier.mjs or set --sidecar-dir"
        ))
    }
}
#[derive(Serialize)]
struct Identity<'a> {
    network_name: &'a str,
    network_secret: &'a str,
}
#[derive(Serialize)]
struct Endpoint<'a> {
    uri: &'a str,
}
#[derive(Serialize)]
struct Flags {
    no_tun: bool,
    use_smoltcp: bool,
    bind_device: bool,
    need_p2p: bool,
    latency_first: bool,
    enable_kcp_proxy: bool,
    enable_quic_proxy: bool,
    disable_tcp_hole_punching: bool,
    private_mode: bool,
    p2p_only: bool,
    relay_network_whitelist: &'static str,
    relay_all_peer_rpc: bool,
    encryption_algorithm: &'static str,
    disable_udp_hole_punching: bool,
    enable_encryption: bool,
    disable_upnp: bool,
}
#[derive(Serialize)]
struct Config<'a> {
    instance_id: Uuid,
    instance_name: &'a str,
    hostname: &'a str,
    ipv4: String,
    dhcp: bool,
    listeners: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    stun_servers: Option<&'a [String]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stun_servers_v6: Option<&'a [String]>,
    tcp_whitelist: Vec<String>,
    udp_whitelist: Vec<String>,
    #[serde(skip_serializing_if = "<[Rule]>::is_empty")]
    port_forward: &'a [Rule],
    peer: Vec<Endpoint<'a>>,
    network_identity: Identity<'a>,
    flags: Flags,
}
fn render(p: &Profile, secret: &Secret, relay: bool) -> Result<Zeroizing<String>> {
    let listeners = ["ws://0.0.0.0:11011".into()];
    let ip = if relay {
        p.network.relay_ip()
    } else {
        p.virtual_ip
    };
    let name = if relay {
        "directlink-relay"
    } else {
        &p.hostname
    };
    let ports = |proto| {
        if relay {
            vec!["0".into()]
        } else {
            port_strings(p, proto)
        }
    };
    let advertised_name = if relay {
        name.to_owned()
    } else {
        crate::devices::advertised_hostname(name)
    };
    let lan = !relay && p.network.signaling == Some(SignalingMode::Lan);
    let c = Config {
        instance_id: if relay { Uuid::new_v4() } else { p.node_id },
        instance_name: name,
        hostname: &advertised_name,
        ipv4: format!("{}/{}", ip, p.network.subnet_cidr.prefix_len()),
        dhcp: false,
        listeners: if relay { &listeners } else { &p.listeners },
        stun_servers: lan.then_some(&[]),
        stun_servers_v6: lan.then_some(&[]),
        tcp_whitelist: ports(Protocol::Tcp),
        udp_whitelist: ports(Protocol::Udp),
        port_forward: if relay { &[] } else { &[SMOLTCP_ANCHOR] },
        peer: if relay {
            vec![]
        } else {
            p.network
                .relay_urls
                .iter()
                .map(|uri| Endpoint { uri })
                .collect()
        },
        network_identity: Identity {
            network_name: &p.network.network_name,
            network_secret: secret.expose(),
        },
        flags: Flags {
            no_tun: relay || !directlink_platform::kernel_tun(),
            use_smoltcp: true,
            bind_device: relay || p.acceleration.bind_device,
            need_p2p: true,
            latency_first: true,
            enable_kcp_proxy: relay || p.transport == Transport::Kcp,
            enable_quic_proxy: !relay && p.transport == Transport::Quic,
            disable_tcp_hole_punching: true,
            private_mode: true,
            p2p_only: !relay && p.network.mode() != SignalingMode::SelfHosted,
            relay_network_whitelist: "",
            relay_all_peer_rpc: false,
            encryption_algorithm: "aes-gcm",
            disable_udp_hole_punching: lan,
            enable_encryption: true,
            disable_upnp: true,
        },
    };
    Ok(Zeroizing::new(toml::to_string(&c).map_err(|_| {
        anyhow!("cannot encode sidecar configuration")
    })?))
}
pub fn export_relay(p: &Profile, secret: &Secret, directory: &Path) -> Result<PathBuf> {
    let path = private_dir(directory)?.join("relay.toml");
    atomic_write(&path, render(p, secret, true)?.as_bytes())?;
    Ok(path)
}
fn ports(p: &Profile, proto: Protocol) -> Vec<u16> {
    let mut ports = p.ports(proto);
    if proto == Protocol::Tcp && (p.acceleration.upnp || p.auth_metadata) {
        ports.retain(|n| *n != 0);
        ports.push(crate::config::METADATA_PORT);
        ports.sort_unstable();
        ports.dedup();
    }
    ports
}
fn port_strings(p: &Profile, proto: Protocol) -> Vec<String> {
    ports(p, proto).into_iter().map(|p| p.to_string()).collect()
}
pub(crate) fn expected(p: &Profile) -> Whitelist {
    Whitelist {
        tcp_ports: port_strings(p, Protocol::Tcp),
        udp_ports: port_strings(p, Protocol::Udp),
    }
}
pub fn apply_ports(cli: &impl EasyTierClient, p: &Profile) -> Result<()> {
    let old = cli.whitelist()?;
    let new = expected(p);
    if old.tcp_ports != new.tcp_ports {
        cli.set_ports(Protocol::Tcp, &ports(p, Protocol::Tcp))?;
    }
    if old.udp_ports != new.udp_ports {
        cli.set_ports(Protocol::Udp, &ports(p, Protocol::Udp))?;
    }
    ensure!(
        cli.whitelist()? == new,
        "whitelist readback differs from profile"
    );
    Ok(())
}
pub(crate) fn control_listener(p: &Profile) -> Result<TcpListener> {
    for _ in 0..32 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = listener.local_addr()?.port();
        if port != crate::config::METADATA_PORT
            && !p
                .forward_ports
                .values()
                .flat_map(|v| v.values())
                .any(|n| *n == port)
            && !p.services.values().any(|s| s.port == port)
        {
            return Ok(listener);
        }
    }
    Err(anyhow!("could not allocate private control port"))
}

pub(crate) struct Sidecar {
    child: ChildGroup,
    pub cli: Cli,
    pub rpc_port: u16,
    config: PathBuf,
    pub started: Instant,
    pub ready: bool,
    pub metadata: Option<std::net::TcpListener>,
}
impl Sidecar {
    pub fn start(home: &Path, bins: &Binaries, p: &Profile, secret: &Secret) -> Result<Self> {
        let metadata = if p.acceleration.upnp || p.auth_metadata {
            Some(
                directlink_platform::network::metadata_listener(
                    p.virtual_ip,
                    crate::config::METADATA_PORT,
                )
                .context("无法独占校内发现的元信息端口")?,
            )
        } else {
            None
        };
        Self::spawn(home, bins, p, &render(p, secret, false)?, metadata)
    }
    fn spawn(
        home: &Path,
        bins: &Binaries,
        p: &Profile,
        encoded: &str,
        metadata: Option<TcpListener>,
    ) -> Result<Self> {
        let config = home.join("easytier.toml");
        let rpc_port = control_listener(p)?.local_addr()?.port();
        let cli = Cli::new(bins.cli.clone(), rpc_port, p.node_id);
        atomic_write(&config, encoded.as_bytes())?;
        let mut cmd = command(&bins.core);
        cmd.current_dir(home)
            .arg("-c")
            .arg(&config)
            .args([
                "-r",
                &format!("127.0.0.1:{rpc_port}"),
                "--machine-id",
                &p.node_id.to_string(),
            ])
            .stdout(Stdio::null());
        match spawn_group(cmd) {
            Ok(child) => Ok(Self {
                child,
                cli,
                rpc_port,
                config,
                started: Instant::now(),
                ready: false,
                metadata,
            }),
            Err(e) => {
                fs::remove_file(config)?;
                Err(e.context("start easytier-core"))
            }
        }
    }
    pub(crate) fn shutdown(&mut self) -> Result<()> {
        if self.child.try_wait()?.is_none() {
            if let Err(err) = self.child.kill() {
                if self.child.try_wait()?.is_none() {
                    return Err(err.into());
                }
            }
            self.child.wait()?;
        }
        crate::secret::remove_if_present(&self.config)
    }
    pub fn running(&mut self) -> Result<bool> {
        Ok(self.child.try_wait()?.is_none())
    }
}
impl Drop for Sidecar {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        let _ = fs::remove_file(&self.config);
    }
}
#[cfg(test)]
mod forward_lifecycle;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Network, DEFAULT_SUBNET};
    #[test]
    fn old_profiles_use_native_binding_default_and_an_explicit_choice_wins() {
        let mut p = Profile::new(
            Network {
                signaling: None,
                network_name: "test".into(),
                subnet_cidr: DEFAULT_SUBNET.parse().unwrap(),
                relay_urls: vec!["tcp://100.64.0.7:11010".into()],
            },
            None,
            vec![],
        )
        .unwrap();
        p.acceleration = toml::from_str("proxy_guard = true").unwrap();
        assert_eq!(p.acceleration.bind_device, !cfg!(windows));
        let secret = Secret::generate();
        for bind in [true, false] {
            p.acceleration.bind_device = bind;
            let restored: Profile = toml::from_str(&toml::to_string(&p).unwrap()).unwrap();
            let t: toml::Value =
                toml::from_str(&render(&restored, &secret, false).unwrap()).unwrap();
            assert_eq!(t["flags"]["bind_device"].as_bool(), Some(bind));
            assert_eq!(t["peer"][0]["uri"].as_str(), Some("tcp://100.64.0.7:11010"));
        }
        let relay: toml::Value = toml::from_str(&render(&p, &secret, true).unwrap()).unwrap();
        assert!(relay.get("port_forward").is_none());
        assert_eq!(relay["flags"]["bind_device"].as_bool(), Some(true));
    }
    #[test]
    fn config_uses_node_address_with_both_protocols_closed() {
        let p = Profile::new(
            Network {
                signaling: None,
                network_name: "test".into(),
                subnet_cidr: DEFAULT_SUBNET.parse().unwrap(),
                relay_urls: vec![],
            },
            None,
            vec![],
        )
        .unwrap();
        let s = Secret::generate();
        let encoded = render(&p, &s, false).unwrap();
        let t: toml::Value = toml::from_str(&encoded).unwrap();
        assert_eq!(t["ipv4"].as_str().unwrap(), format!("{}/16", p.virtual_ip));
        assert!(t.get("proxy_network").is_none());
        assert_eq!(t["flags"]["private_mode"].as_bool(), Some(true));
        for key in ["tcp_whitelist", "udp_whitelist"] {
            assert_eq!(t[key].as_array().unwrap()[0].as_str(), Some("0"));
        }
        assert!(t["network_identity"]["network_secret"].as_str() == Some(s.expose()));
        let mut legacy = toml::Value::try_from(&p).unwrap();
        legacy.as_table_mut().unwrap().remove("transport");
        let mut restored: Profile = legacy.try_into().unwrap();
        assert_eq!(restored.transport, Transport::Kcp);
        for (mode, kcp, quic) in [
            (Transport::Kcp, true, false),
            (Transport::Quic, false, true),
            (Transport::Plain, false, false),
        ] {
            restored.transport = mode;
            let t: toml::Value = toml::from_str(&render(&restored, &s, false).unwrap()).unwrap();
            assert_eq!(t["flags"]["enable_kcp_proxy"].as_bool(), Some(kcp));
            assert_eq!(t["flags"]["enable_quic_proxy"].as_bool(), Some(quic));
            assert_eq!(t["flags"]["no_tun"].as_bool(), Some(true));
        }
    }
    #[test]
    fn campus_exposes_only_the_reserved_metadata_service() {
        let mut p = Profile::new(
            Network {
                signaling: None,
                network_name: "sample".into(),
                subnet_cidr: DEFAULT_SUBNET.parse().unwrap(),
                relay_urls: vec![],
            },
            None,
            vec![],
        )
        .unwrap();
        p.acceleration.upnp = true;
        let secret = Secret::generate();
        let t: toml::Value = toml::from_str(&render(&p, &secret, false).unwrap()).unwrap();
        assert!(t.get("mapped_listeners").is_none());
        assert_eq!(expected(&p).tcp_ports, ["41110"]);
        assert_eq!(expected(&p).udp_ports, ["0"]);
        let mut clash = p.services["ssh"].clone();
        clash.port = crate::config::METADATA_PORT;
        p.services.insert("overlap".into(), clash);
        assert!(p.validate().is_err());
        p.acceleration.upnp = false;
        assert!(p.validate().is_ok());
        assert_eq!(expected(&p).tcp_ports, ["0"]);
    }
}

#[cfg(test)]
mod embedded_tests {
    use super::*;
    use crate::config::{create_invite, parse_invite};
    #[test]
    fn explicit_modes_roundtrip_and_bind_the_data_plane_policy() -> Result<()> {
        let secret = Secret::generate();
        let mut p = Profile::fixture();
        for mode in [
            SignalingMode::Lan,
            SignalingMode::Community,
            SignalingMode::SelfHosted,
        ] {
            p.network.signaling = Some(mode);
            p.network.relay_urls = if mode == SignalingMode::Lan {
                vec![]
            } else {
                vec!["wss://relay.example.com/".into()]
            };
            let invite = create_invite(&p.invite_network(vec![])?, &secret)?;
            ensure!(invite.starts_with("directlink://join?v=2"));
            ensure!(parse_invite(&invite.replace("?v=2", "?v=1")).is_err());
            let (parsed, _) = parse_invite(&invite)?;
            assert_eq!(parsed.signaling, Some(mode));
            let t: toml::Value = toml::from_str(&render(&p, &secret, false)?)?;
            assert_eq!(t["flags"]["private_mode"].as_bool(), Some(true));
            assert_eq!(
                t["flags"]["p2p_only"].as_bool(),
                Some(mode != SignalingMode::SelfHosted)
            );
            assert_eq!(t["flags"]["encryption_algorithm"].as_str(), Some("aes-gcm"));
            assert_eq!(t["flags"]["relay_network_whitelist"].as_str(), Some(""));
            assert_eq!(
                t["peer"].as_array().unwrap().len(),
                usize::from(mode != SignalingMode::Lan)
            );
            assert_eq!(t.get("stun_servers").is_some(), mode == SignalingMode::Lan);
            let relay: toml::Value = toml::from_str(&render(&p, &secret, true)?)?;
            assert_eq!(relay["flags"]["p2p_only"].as_bool(), Some(false));
            if mode == SignalingMode::Lan {
                p.network
                    .relay_urls
                    .push("tcp://relay.example.com:11010".into());
            } else {
                p.network.relay_urls.clear();
            }
            assert!(p.validate().is_err());
        }
        p.network.signaling = None;
        p.network.relay_urls = vec!["wss://relay.example.com/".into()];
        assert_eq!(
            parse_invite(&create_invite(&p.network, &secret)?)?.0.mode(),
            SignalingMode::SelfHosted
        );
        Ok(())
    }
    #[test]
    fn either_binary_mismatch_rejects_the_embedded_pair() -> Result<()> {
        use sha2::{Digest, Sha256};
        let dir = tempfile::tempdir()?;
        let bins = Binaries {
            core: dir.path().join("core"),
            cli: dir.path().join("cli"),
        };
        fs::write(&bins.core, b"core")?;
        fs::write(&bins.cli, b"cli")?;
        let core = format!("{:x}", Sha256::digest(b"core"));
        let cli = format!("{:x}", Sha256::digest(b"cli"));
        bins.verify([&core, &cli])?;
        assert!(bins.verify([&core, &core]).is_err());
        assert!(bins.verify([&cli, &cli]).is_err());
        Ok(())
    }
}
