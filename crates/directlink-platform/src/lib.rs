//! Filesystem permissions, native credentials and child-process ownership.
use anyhow::{bail, Context, Result};
use command_group::{CommandGroup, GroupChild};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
};
use tempfile::NamedTempFile;
pub mod clipboard;
pub mod launcher;
#[cfg(target_os = "linux")]
pub mod linux_tun;
pub mod network;
pub mod pba_tuner;
pub mod proxy_guard;
pub mod wifi;
pub fn kernel_tun() -> bool {
    cfg!(target_os = "linux") && std::env::var_os("DIRECTLINK_KERNEL_TUN").is_some_and(|v| v == "1")
}

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;
#[cfg(unix)]
use unix as os;
#[cfg(windows)]
use windows as os;

pub fn default_home() -> Result<PathBuf> {
    Ok(
        directories::ProjectDirs::from("org", "DirectLink", "DirectLink")
            .context("cannot locate application configuration directory")?
            .config_dir()
            .to_owned(),
    )
}

pub fn private_dir(path: &Path) -> Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
    let path = absolute.as_path();
    let parent = path
        .parent()
        .context("choose a dedicated profile directory")?;
    fs::create_dir_all(parent)?;
    let parent = parent.canonicalize()?;
    let path = parent.join(path.file_name().context("invalid profile directory")?);
    if path.ancestors().any(|p| p.join(".git").exists()) {
        bail!("choose a private directory outside the source repository");
    }
    os::private_dir(&path)?;
    Ok(path)
}

pub fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    let (f, dir) = staged_write(path, data)?;
    f.persist(path)?;
    os::sync_directory(dir)?;
    Ok(())
}

pub fn write_new(path: &Path, data: &[u8]) -> Result<()> {
    let (f, dir) = staged_write(path, data)?;
    f.persist_noclobber(path)
        .context("choose a new invite file")?;
    os::sync_directory(dir)?;
    Ok(())
}

fn staged_write<'a>(path: &'a Path, data: &[u8]) -> Result<(NamedTempFile, &'a Path)> {
    let dir = path.parent().context("missing private parent")?;
    #[cfg(unix)]
    let mut f = NamedTempFile::new_in(dir)?;
    #[cfg(windows)]
    let mut f = windows::private_tempfile(dir)?;
    f.write_all(data)?;
    f.as_file().sync_all()?;
    Ok((f, dir))
}

pub fn read_private(path: &Path) -> Result<Vec<u8>> {
    os::read_private(path)
}

pub fn allow_headless_file() -> bool {
    cfg!(target_os = "linux")
        && ["DISPLAY", "WAYLAND_DISPLAY"]
            .iter()
            .all(|k| std::env::var_os(k).is_none_or(|v| v.is_empty()))
}

pub fn read_headless_credential(path: &Path) -> Result<Vec<u8>> {
    anyhow::ensure!(cfg!(target_os = "linux"), "file credentials require Linux");
    read_private(path)
}

pub fn machine_id() -> String {
    machine_uid::get().unwrap_or_default()
}

pub fn interface_ipv4s() -> Result<Vec<std::net::Ipv4Addr>> {
    Ok(if_addrs::get_if_addrs()?
        .into_iter()
        .filter_map(|i| match i.ip() {
            std::net::IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => Some(ip),
            _ => None,
        })
        .collect())
}

pub fn credential(account: &str) -> Result<keyring::Entry> {
    keyring::Entry::new("org.directlink.network", account)
        .context("cannot open system credential store")
}

/// Idempotent deletion lets a profile leave transaction resume after a crash.
pub fn remove_credential(account: &str) -> Result<()> {
    match credential(account)?.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(_) => bail!("could not remove credential from system keyring"),
    }
}

pub fn sync_directory(path: &Path) -> Result<()> {
    Ok(os::sync_directory(path)?)
}

pub fn interface_networks() -> Vec<(u32, u32)> {
    if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|i| {
            let if_addrs::IfAddr::V4(addr) = i.addr else {
                return None;
            };
            let mask = u32::from(addr.netmask);
            (mask != 0).then(|| (u32::from(addr.ip) & mask, mask))
        })
        .collect()
}

pub fn spawn_group(mut cmd: Command) -> Result<GroupChild> {
    os::attach_parent_lifetime(&mut cmd);
    let mut group = cmd.group();
    #[cfg(windows)]
    group
        .kill_on_drop(true)
        .creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
    Ok(group.spawn()?)
}

pub fn sidecar_command(binary: &Path) -> Command {
    let cmd = Command::new(binary);
    #[cfg(windows)]
    let cmd = {
        use std::os::windows::process::CommandExt;
        let mut cmd = cmd;
        cmd.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
        cmd
    };
    cmd
}

pub fn binary_name(stem: &str) -> String {
    format!("{stem}{}", std::env::consts::EXE_SUFFIX)
}

pub fn platform_key() -> String {
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        "windows" => "win32",
        other => other,
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        other => other,
    };
    format!("{os}-{arch}")
}

pub use command_group::GroupChild as ChildGroup;
