use anyhow::{bail, ensure, Context, Result};
use clap::{Args, Parser, Subcommand};
use directlink_core::{
    config::{
        create_invite, parse_invite, Network, Profile, SignalingMode, DEFAULT_SUBNET, INVITE_LIMIT,
    },
    daemon::{self, Request},
    diagnostics::{diagnose, Format},
    secret::{install, NativeStore, Secret, SecretStore},
    sidecar::{export_relay, Binaries},
};
use directlink_platform::{default_home, private_dir, read_private, write_new};
use std::{
    io::{self, IsTerminal, Read, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(version, about = "DirectLink private Zero-TUN service tunnels")]
struct Cli {
    #[arg(long, env = "DIRECTLINK_HOME", global = true)]
    home: Option<PathBuf>,
    #[arg(long, env = "DIRECTLINK_SIDECAR_DIR", global = true)]
    sidecar_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Action,
}
#[derive(Args)]
struct Device {
    /// Display name for this device.
    #[arg(long)]
    name: Option<String>,
    /// Local carrier listener URL. Repeat for additional interfaces/protocols.
    #[arg(long)]
    listen: Vec<String>,
}
#[derive(Subcommand)]
enum Action {
    /// Create a private network and device profile.
    Init {
        /// lan, community, or self-hosted.
        #[arg(long)]
        signaling: Option<SignalingMode>,
        #[arg(long, default_value = "directlink")]
        network_name: String,
        #[arg(long)]
        relay: Vec<String>,
        #[arg(long,default_value=DEFAULT_SUBNET)]
        subnet: String,
        #[command(flatten)]
        device: Device,
    },
    #[command(subcommand)]
    Pair(Pair),
    /// Print the configured overlay subnet for service installation.
    ProfileSubnet,
    /// Leave this network and delete its profile and credential.
    Leave,
    /// Manage the optional system service's IPv4 routing journal.
    #[cfg(target_os = "linux")]
    LinuxRules {
        #[arg(value_parser=["plan","apply","remove"])]
        operation: String,
        #[arg(long, default_value = "/etc/directlink-system/owned-rules.json")]
        journal: PathBuf,
        #[arg(long, default_value_t = 0)]
        uid: u32,
        #[arg(long)]
        relay: Vec<std::net::Ipv4Addr>,
        #[arg(long,default_value=DEFAULT_SUBNET)]
        subnet: String,
    },
    /// Run the sidecar supervisor in the foreground.
    Up,
    /// Run four read-only probes and optionally save a redacted JSON or Markdown report.
    Diagnose {
        #[arg(long)]
        export: Option<PathBuf>,
    },
    Status {
        #[arg(long)]
        json: bool,
    },
    #[command(subcommand)]
    Expose(Expose),
    /// Print the loopback endpoint for an online peer's service.
    Connect {
        peer: String,
        service: String,
    },
    Disconnect {
        peer: String,
        service: String,
    },
    /// Write relay.toml into a private directory on this host.
    RelayConfig {
        directory: PathBuf,
    },
}
#[derive(Subcommand)]
enum Pair {
    /// Print a bearer invite, or save it in a private directory.
    Create {
        #[arg(long)]
        output: Option<PathBuf>,
        /// Reachable bootstrap URL to include in the invite, repeatable.
        #[arg(long)]
        seed: Vec<String>,
    },
    /// Read the invite from stdin, a hidden prompt, or a private file.
    Join {
        #[arg(long)]
        file: Option<PathBuf>,
        #[command(flatten)]
        device: Device,
    },
}
#[derive(Subcommand)]
enum Expose {
    Enable { service: String },
    Disable { service: String },
}

fn read_invite(file: Option<&Path>) -> Result<Zeroizing<String>> {
    let bytes = if let Some(path) = file {
        Zeroizing::new(read_private(path)?)
    } else if io::stdin().is_terminal() {
        return Ok(Zeroizing::new(rpassword::prompt_password("Pairing URI: ")?));
    } else {
        let mut bytes = Zeroizing::new(Vec::new());
        io::stdin()
            .take((INVITE_LIMIT + 1) as u64)
            .read_to_end(&mut bytes)?;
        bytes
    };
    ensure!(bytes.len() <= INVITE_LIMIT, "invite too long");
    Ok(Zeroizing::new(
        std::str::from_utf8(&bytes)
            .map_err(|_| anyhow::anyhow!("invalid invite encoding"))?
            .to_owned(),
    ))
}

fn main() -> Result<()> {
    let opts = Cli::try_parse().unwrap_or_else(|err| {
        if !err.use_stderr() {
            err.exit();
        }
        // clap's normal usage error can echo an accidentally pasted bearer URI.
        eprintln!("Invalid arguments. Run directlinkd --help or directlinkd <command> --help.");
        std::process::exit(2)
    });
    #[cfg(target_os = "linux")]
    if let Action::LinuxRules {
        operation,
        journal,
        uid,
        relay,
        subnet,
    } = &opts.command
    {
        return directlink_platform::linux_tun::run(
            operation,
            journal,
            *uid,
            relay,
            subnet.parse()?,
        );
    }
    let home = private_dir(&match opts.home {
        Some(p) => p,
        None => default_home()?,
    })?;
    let store = NativeStore(&home);
    let value = match opts.command {
        Action::Init {
            signaling,
            network_name,
            relay,
            subnet,
            device,
        } => {
            let p = Profile::new(
                Network {
                    signaling,
                    network_name,
                    relay_urls: relay,
                    subnet_cidr: subnet.parse()?,
                },
                device.name,
                device.listen,
            )?;
            let p = install(&home, &store, p, &Secret::generate())?;
            println!("{} {}", p.hostname, p.virtual_ip);
            return Ok(());
        }
        Action::Pair(Pair::Join { file, device }) => {
            let uri = read_invite(file.as_deref())?;
            let (network, secret) = parse_invite(&uri)?;
            let p = install(
                &home,
                &store,
                Profile::new(network, device.name, device.listen)?,
                &secret,
            )?;
            println!("{} {}", p.hostname, p.virtual_ip);
            return Ok(());
        }
        Action::Pair(Pair::Create { output, seed }) => {
            let p = Profile::load(&home)?;
            let uri = create_invite(&p.invite_network(seed)?, &store.get(&p)?)?;
            if let Some(file) = output {
                let absolute = std::path::absolute(&file)?;
                let dir = private_dir(absolute.parent().context("missing invite directory")?)?;
                let file = dir.join(absolute.file_name().context("missing invite file name")?);
                write_new(&file, uri.as_bytes())?;
            } else {
                writeln!(io::stdout().lock(), "{}", uri.as_str())?;
            }
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        Action::LinuxRules { .. } => unreachable!(),
        Action::Leave => daemon::request(&home, Request::LeaveNetwork)?,
        Action::ProfileSubnet => {
            println!("{}", Profile::load(&home)?.network.subnet_cidr);
            return Ok(());
        }
        Action::Up => {
            let stop = Arc::new(AtomicBool::new(false));
            let signal = stop.clone();
            ctrlc::set_handler(move || signal.store(true, Ordering::Relaxed))?;
            return daemon::up(&home, Binaries::locate(opts.sidecar_dir.as_deref())?, &stop);
        }
        Action::Diagnose { export } => {
            let format = export
                .as_deref()
                .map(Format::for_path)
                .transpose()?
                .unwrap_or(Format::Markdown);
            let report = diagnose(&home);
            if let Some(path) = export {
                report.export(&path, format)?;
                println!("已导出脱敏诊断报告");
            } else {
                print!("{}", report.render(format)?);
            }
            return Ok(());
        }
        Action::Status { json } => {
            let status = daemon::request(&home, Request::Status)?;
            if !json {
                println!(
                    "DirectLink {}",
                    status["state"].as_str().unwrap_or("unknown")
                );
                if let Some(s) = status.pointer("/acceleration/pba") {
                    println!("PBA {}", s["state"].as_str().unwrap_or(""));
                    if let Some(command) = s["command"].as_str() {
                        println!("{command}");
                    }
                }
                if let Some(peers) = status["peers"].as_array() {
                    for p in peers {
                        println!(
                            "{}\t{}\t{}\t{} ms",
                            p["hostname"].as_str().unwrap_or(""),
                            p["ipv4"].as_str().unwrap_or(""),
                            p["cost"].as_str().unwrap_or(""),
                            p["lat_ms"].as_str().unwrap_or("-")
                        );
                    }
                }
                return Ok(());
            }
            status
        }
        Action::Expose(action) => {
            let (service, enabled) = match action {
                Expose::Enable { service } => (service, true),
                Expose::Disable { service } => (service, false),
            };
            daemon::request(&home, Request::Expose { service, enabled })?
        }
        Action::Connect { peer, service } => {
            let v = daemon::request(&home, Request::Connect { peer, service })?;
            let Some(bind) = v["bind"].as_str() else {
                bail!("missing loopback endpoint");
            };
            println!("{bind}");
            return Ok(());
        }
        Action::Disconnect { peer, service } => {
            daemon::request(&home, Request::Disconnect { peer, service })?
        }
        Action::RelayConfig { directory } => {
            let p = Profile::load(&home)?;
            let path = export_relay(&p, &store.get(&p)?, &directory)?;
            println!("{}", path.display());
            return Ok(());
        }
    };
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}
