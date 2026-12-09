use super::*;
use crate::{
    config::{Network, Service, DEFAULT_SUBNET},
    easytier_cli::{ForwardControl, Peer},
    forwarder::{resolve, ForwardPool},
};
use std::{
    collections::BTreeSet,
    io::{ErrorKind, Read, Write},
    net::TcpStream,
    thread,
    time::Duration,
};

fn until<T>(label: &str, mut poll: impl FnMut() -> Option<T>) -> Result<T> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(value) = poll() {
            return Ok(value);
        }
        ensure!(Instant::now() < deadline, "timed out waiting for {label}");
        thread::sleep(Duration::from_millis(100));
    }
}

fn start(home: &Path, bins: &Binaries, p: &Profile, secret: &Secret) -> Result<Sidecar> {
    // Exercise the shipped TOML, CLI and child lifetime. The fixture has a
    // loopback carrier and needs neither public STUN servers nor hole punching.
    let config = render(p, secret, false)?;
    let isolated = Zeroizing::new(format!(
        "stun_servers = []\nstun_servers_v6 = []\n{}",
        config
            .replace(
                "disable_udp_hole_punching = false",
                "disable_udp_hole_punching = true"
            )
            .replace("[flags]", "[flags]\nenable_ipv6 = false")
    ));
    Sidecar::spawn(&private_dir(home)?, bins, p, &isolated, None)
}

fn wait_peer(local: &Sidecar, profile: &Profile, remote: &Profile) -> Result<Peer> {
    until("a direct overlay route", || {
        let peers = local.cli.peers().ok()?;
        let (peer, _) = resolve(&peers, &remote.virtual_ip.to_string(), profile).ok()?;
        peer.cost.eq_ignore_ascii_case("p2p").then(|| peer.clone())
    })
}

fn echo(bind: std::net::SocketAddrV4, backend: &TcpListener) -> Result<()> {
    let io_timeout = Duration::from_secs(5);
    let timeout = Some(io_timeout);
    let mut client = TcpStream::connect_timeout(&bind.into(), io_timeout)?;
    client.set_read_timeout(timeout)?;
    client.set_write_timeout(timeout)?;
    let challenge = *Uuid::new_v4().as_bytes();
    client.write_all(&challenge)?;
    let mut service = until(
        "delivery at the loopback-only echo service",
        || match backend.accept() {
            Ok((stream, _)) => Some(Ok(stream)),
            Err(e) if e.kind() == ErrorKind::WouldBlock => None,
            Err(e) => Some(Err(e)),
        },
    )??;
    service.set_nonblocking(false)?;
    service.set_read_timeout(timeout)?;
    service.set_write_timeout(timeout)?;
    let mut received = [0; 16];
    service.read_exact(&mut received)?;
    ensure!(
        received == challenge,
        "unexpected payload at remote service"
    );
    service.write_all(&received)?;
    client.read_exact(&mut received)?;
    ensure!(received == challenge, "tunnel echo mismatch");
    Ok(())
}

#[test]
#[ignore = "requires the native binaries from node scripts/fetch-easytier.mjs"]
fn two_rounds_after_all_user_forwards_are_removed() -> Result<()> {
    let bins = Binaries::locate(Some(
        &Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../.directlink/easytier/2.6.4")
            .join(directlink_platform::platform_key()),
    ))?;
    let dir = tempfile::tempdir()?;
    let network = Network {
        signaling: None,
        network_name: format!("echo-{}", Uuid::new_v4().simple()),
        subnet_cidr: DEFAULT_SUBNET.parse()?,
        relay_urls: vec![],
    };
    let profile = |net| -> Result<Profile> {
        let mut p = Profile::new(net, None, vec!["tcp://127.0.0.1:0".into()])?;
        p.acceleration.bind_device = false;
        p.transport = Transport::Plain; // require the smoltcp data path on both rounds
        Ok(p)
    };
    let backend = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    backend.set_nonblocking(true)?;
    let service = Service {
        port: backend.local_addr()?.port(),
        protocols: [Protocol::Tcp].into(),
        enabled: true,
    };
    let secret = Secret::generate();
    let mut b = profile(network.clone())?;
    b.services.insert("echo".into(), service.clone());
    let receiver = start(&dir.path().join("receiver"), &bins, &b, &secret)?;
    let seed = until("receiver's loopback listener", || {
        receiver
            .cli
            .node()
            .ok()?
            .listeners
            .into_iter()
            .find(|l| l.starts_with("tcp://127.0.0.1:") && !l.ends_with(":0"))
    })?;
    let mut a = profile(Network {
        relay_urls: vec![seed],
        ..network
    })?;
    a.virtual_ip = a.available_ip(&[b.virtual_ip].into())?;
    let sender = start(&dir.path().join("sender"), &bins, &a, &secret)?;
    let peer = wait_peer(&sender, &a, &b)?;
    wait_peer(&receiver, &b, &a)?;
    let initial_id = sender.cli.node()?.peer_id;
    let mut pool = ForwardPool::default();
    let mut reserved = BTreeSet::from([sender.rpc_port, receiver.rpc_port, service.port]);
    for round in 1..=2 {
        let f = pool.connect(
            &sender.cli,
            &peer,
            b.virtual_ip,
            "echo",
            &service,
            &reserved,
        )?;
        assert_eq!(pool.entries(), std::slice::from_ref(&f));
        echo(f.bind, &backend).with_context(|| format!("echo round {round}"))?;
        reserved.insert(f.bind.port()); // round two must use a new local port
        if round == 1 {
            pool.disconnect(&sender.cli, &peer.id, "echo")?;
        } else {
            pool.clear(&sender.cli)?;
        }
        assert!(pool.entries().is_empty());
        assert_eq!(sender.cli.forwards()?, [SMOLTCP_ANCHOR]);
        until("released user listener", || {
            TcpStream::connect_timeout(&f.bind.into(), Duration::from_millis(200))
                .is_err()
                .then_some(())
        })?;
    }
    assert_eq!(sender.cli.node()?.peer_id, initial_id);
    Ok(())
}

#[test]
#[ignore = "requires native EasyTier binaries and an exclusive loopback metadata listener"]
fn profile_owner_leaves_with_active_forward_and_authenticated_metadata() -> Result<()> {
    use crate::{
        config::try_owner,
        daemon::{self, Request},
        desktop_session::DesktopSession,
        discovery,
        secret::{SecretStore, Storage},
    };
    use std::sync::atomic::{AtomicBool, Ordering};
    struct MemoryStore<'a>(&'a Secret, AtomicBool);
    impl SecretStore for MemoryStore<'_> {
        fn put(&self, _: &Profile, _: &Secret) -> Result<Storage> {
            unreachable!()
        }
        fn get(&self, _: &Profile) -> Result<Secret> {
            Secret::parse(self.0.expose().to_owned())
        }
        fn remove(&self, _: &Profile) -> Result<()> {
            self.1.store(true, Ordering::Release);
            Ok(())
        }
    }
    struct Stop<'a>(&'a AtomicBool);
    impl Drop for Stop<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.directlink/easytier/2.6.4")
        .join(directlink_platform::platform_key());
    let dir = tempfile::tempdir()?;
    let home = private_dir(&dir.path().join("owner"))?;
    let echo_server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    echo_server.set_nonblocking(true)?;
    let service = Service {
        port: echo_server.local_addr()?.port(),
        protocols: [Protocol::Tcp].into(),
        enabled: true,
    };
    let secret = Secret::generate();
    let mut p = Profile::fixture();
    p.network.network_name = format!("m1-{}", Uuid::new_v4().simple());
    p.transport = Transport::Plain;
    p.acceleration.bind_device = false;
    p.acceleration.proxy_guard = false;
    p.acceleration.lan = false;
    p.auth_metadata = true;
    p.services.insert("echo".into(), service.clone());
    p.save(&home)?;
    let store = MemoryStore(&secret, AtomicBool::new(false));
    let stop = AtomicBool::new(false);
    let owner = try_owner(&home)?.unwrap();
    let bins = Binaries::locate(Some(&directory))?;
    thread::scope(|scope| -> Result<()> {
        let worker = scope.spawn(|| daemon::run_with_store(&home, bins, &stop, owner, &store));
        let _stop_on_error = Stop(&stop);
        let seed = until("isolated supervisor listener", || {
            let status = daemon::request(&home, Request::Status).ok()?;
            status["node"]["listeners"]
                .as_array()?
                .iter()
                .filter_map(|v| v.as_str())
                .find(|s| s.starts_with("tcp://127.0.0.1:") && !s.ends_with(":0"))
                .map(str::to_owned)
        })?;
        let mut remote = Profile::new(
            Network {
                signaling: None,
                relay_urls: vec![seed],
                ..p.network.clone()
            },
            None,
            vec!["tcp://127.0.0.1:0".into()],
        )?;
        remote.virtual_ip = remote.available_ip(&[p.virtual_ip].into())?;
        remote.acceleration.bind_device = false;
        remote.transport = Transport::Plain;
        remote.services.insert("echo".into(), service);
        let side = start(
            &dir.path().join("remote"),
            &Binaries::locate(Some(&directory))?,
            &remote,
            &secret,
        )?;
        wait_peer(&side, &remote, &p)?;
        let session = DesktopSession::open(&home)?;
        until("stable remote identity", || {
            let status = daemon::request(
                &home,
                Request::DesktopStatus {
                    session: session.id,
                },
            )
            .ok()?;
            status["devices"]
                .as_array()?
                .iter()
                .any(|d| d["id"].as_str() == Some(&remote.node_id.to_string()))
                .then_some(())
        })?;
        // Exercise the client half without a second listener on this host's fixed metadata port.
        remote.auth_metadata = true;
        let caps = discovery::query_auth(&side.cli, &remote, &secret, p.node_id, p.virtual_ip)?;
        assert_eq!(caps.device, p.node_id);
        assert_eq!(caps.authorization, crate::Authorization::Interactive);
        assert_eq!(side.cli.forwards()?, [SMOLTCP_ANCHOR]);
        let desktop = daemon::request(
            &home,
            Request::DesktopConnect {
                session: session.id,
                device: remote.node_id,
                target: daemon::Target::Client {
                    service: "echo".into(),
                },
            },
        )?;
        let cli = daemon::request(
            &home,
            Request::Connect {
                peer: remote.virtual_ip.to_string(),
                service: "echo".into(),
            },
        )?;
        assert_eq!(desktop["bind"], cli["bind"]);
        let bind = serde_json::from_value(cli["bind"].clone())?;
        daemon::request(
            &home,
            Request::DesktopRelease {
                session: session.id,
                bind: None,
            },
        )?;
        echo(bind, &echo_server)?;
        daemon::request(
            &home,
            Request::Disconnect {
                peer: remote.virtual_ip.to_string(),
                service: "echo".into(),
            },
        )?;
        ensure!(daemon::request(&home, Request::Status)?["forwards"]
            .as_array()
            .is_some_and(Vec::is_empty));
        let reopened = daemon::request(
            &home,
            Request::Connect {
                peer: remote.virtual_ip.to_string(),
                service: "echo".into(),
            },
        )?;
        assert_eq!(cli["bind"], reopened["bind"]);
        echo(bind, &echo_server)?;
        daemon::request_for(&home, Some(p.node_id), Request::LeaveNetwork)?;
        worker.join().expect("owned supervisor")?;
        assert!(store.1.load(Ordering::Acquire));
        assert!(TcpStream::connect_timeout(&bind.into(), Duration::from_secs(1)).is_err());
        for name in [
            "config.toml",
            "easytier.toml",
            "control.json",
            "leaving.toml",
        ] {
            assert!(!home.join(name).try_exists()?);
        }
        assert!(try_owner(&home)?.is_some());
        daemon::request(&home, Request::LeaveNetwork)?;
        ensure!(side.cli.node()?.inst_id == remote.node_id);
        Ok(())
    })
}
