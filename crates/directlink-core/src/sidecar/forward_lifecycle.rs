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
        config.replace(
            "[flags]",
            "[flags]\nenable_ipv6 = false\ndisable_udp_hole_punching = true"
        )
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
