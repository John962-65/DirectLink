#![cfg(target_os = "linux")]
use anyhow::{ensure, Context, Result};
use directlink_bridge::{DirectLinkRuntime, Network, Phase, Profile, SignalingMode};
use directlink_core::{
    config::DEFAULT_SUBNET,
    daemon::{self, Request},
    secret::Storage,
};
use std::{
    path::Path,
    process::Command,
    time::{Duration, Instant},
};
use uuid::Uuid;

#[test]
#[ignore = "requires the pinned native EasyTier pair"]
fn embedded_pair_start_observe_stop_leave_and_switch() -> Result<()> {
    // Keep the test process and its credentials away from the login keyring and display.
    const MARKER: &str = "DIRECTLINK_BRIDGE_TEST_CHILD";
    if std::env::var_os(MARKER).is_none() {
        let bus = tempfile::tempdir()?;
        let status = Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "embedded_pair_start_observe_stop_leave_and_switch",
                "--ignored",
            ])
            .env(MARKER, "1")
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                format!("unix:path={}", bus.path().join("absent").display()),
            )
            .status()?;
        ensure!(status.success(), "isolated embedded lifecycle failed");
        return Ok(());
    }
    let dir = tempfile::tempdir()?;
    let a = dir.path().join("creator");
    let b = dir.path().join("joiner");
    let bins = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../.directlink/easytier/2.6.4")
        .join(directlink_platform::platform_key());
    let creator = DirectLinkRuntime::new(&a, Some(bins.clone()))?;
    let joiner = DirectLinkRuntime::new(&b, Some(bins.clone()))?;
    let attached = DirectLinkRuntime::new(&a, Some(bins))?;
    let mut events = creator.subscribe();
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    runtime.block_on(async {
        let lan = Network {
            signaling: Some(SignalingMode::Lan),
            network_name: "fixture".into(),
            subnet_cidr: DEFAULT_SUBNET.parse()?,
            relay_urls: vec![],
        };
        let listeners = vec!["tcp://127.0.0.1:0".to_owned()];
        let code = creator
            .pair_create(lan.clone(), None, listeners.clone())
            .await?;
        joiner.pair_join(code, None, listeners.clone()).await?;
        let profile = Profile::load(&a)?;
        ensure!(profile.storage == Storage::HeadlessFile);
        let mut acceleration = profile.acceleration;
        acceleration.proxy_guard = false;
        acceleration.lan = false;
        daemon::request(&a, Request::Acceleration(acceleration))?;
        creator.start().await?;
        creator.start().await?;
        let due = Instant::now() + Duration::from_secs(20);
        loop {
            if events.borrow_and_update().phase == Phase::Online {
                break;
            }
            ensure!(
                Instant::now() < due,
                "embedded runtime never reached online"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        ensure!(creator.list_peers().await?.is_empty());
        ensure!(creator.acceleration_status().await?["proxy"]["state"] == "disabled");
        attached.start().await?;
        attached.stop().await?;
        ensure!(a.join("control.json").is_file());
        creator
            .set_ssh_username(Uuid::new_v4(), Some("test-user".into()))
            .await?;
        creator.set_service_exposed("ssh".into(), true).await?;
        creator.force_disconnect().await?;
        creator.stop().await?;
        ensure!(events.borrow().phase == Phase::Stopped);
        ensure!(!a.join("easytier.toml").exists() && a.join("network.credential").exists());
        creator.start().await?;
        creator.leave_network().await?;
        ensure!(events.borrow().phase == Phase::Unpaired && !a.join("network.credential").exists());
        creator.leave_network().await?;
        let invite = joiner.pair_code().await?;
        creator.pair_join(invite, None, listeners).await?;
        let switched = Profile::load(&a)?;
        ensure!(switched.node_id != profile.node_id && switched.ssh_usernames.is_empty());
        ensure!(!switched.services.get("ssh").context("ssh")?.enabled);
        creator.leave_network().await?;
        joiner.leave_network().await?;
        Ok(())
    })
}
