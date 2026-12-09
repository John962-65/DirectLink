//! Local executable selection and argument construction for user-initiated connections.
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    ffi::OsString,
    net::{Ipv4Addr, SocketAddrV4},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use uuid::Uuid;
#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod native;
#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod native;
#[cfg(windows)]
#[path = "windows.rs"]
mod native;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Client {
    Rustdesk,
    Ssh,
    Rdp,
    Vnc,
    InputLeap,
}
impl Client {
    pub const ALL: [Self; 5] = [
        Self::Rustdesk,
        Self::Ssh,
        Self::Rdp,
        Self::Vnc,
        Self::InputLeap,
    ];
    pub fn service(self) -> &'static str {
        match self {
            Self::Rustdesk => "rustdesk",
            Self::Ssh => "ssh",
            Self::Rdp => "rdp",
            Self::Vnc => "vnc",
            Self::InputLeap => "input-leap",
        }
    }
    pub fn download(self) -> &'static str {
        match self {
            Self::Rustdesk => "https://rustdesk.com/download",
            Self::Ssh => "https://www.openssh.com/",
            Self::InputLeap => "https://github.com/input-leap/input-leap/releases",
            Self::Vnc => "https://tigervnc.org/",
            Self::Rdp if cfg!(target_os = "macos") => {
                "https://apps.apple.com/app/windows-app/id1295203466"
            }
            Self::Rdp if cfg!(windows) => {
                "https://learn.microsoft.com/windows-server/administration/windows-commands/mstsc"
            }
            Self::Rdp => "https://www.freerdp.com/",
        }
    }
}

pub struct Installed {
    kind: Client,
    path: PathBuf,
}
pub fn detect(kind: Client, path: Option<&Path>) -> Option<Installed> {
    let selected = match path {
        Some(path)
            if path.is_absolute() && (executable(path) || native::app_bundle(kind, path)) =>
        {
            path.to_owned()
        }
        Some(_) => return None,
        None => native::find(kind)?,
    };
    Some(Installed {
        kind,
        path: selected,
    })
}
fn executable(path: &Path) -> bool {
    let Ok(meta) = path.metadata() else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(windows)]
    {
        path.extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
    }
}
fn on_path(names: &[&str]) -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    names.iter().find_map(|name| {
        std::env::split_paths(&path)
            .filter(|d| d.is_absolute())
            .map(|dir| dir.join(name))
            .find(|p| executable(p))
    })
}
pub fn valid_ssh_username(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || "-_.@\\$".contains(c))
}
fn ssh_args(device: Uuid, port: u16, username: Option<&str>) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec![
        "-o".into(),
        format!("HostKeyAlias=directlink-{device}").into(),
        "-p".into(),
        port.to_string().into(),
    ];
    if let Some(user) = username {
        args.extend(["-l".into(), user.into()]);
    }
    args.push("127.0.0.1".into());
    args
}
#[cfg(any(windows, target_os = "linux"))]
fn named(path: &Path, name: &str) -> bool {
    path.file_stem()
        .is_some_and(|s| s.eq_ignore_ascii_case(name))
}

pub trait ClientLauncher {
    fn launch(&self, target: SocketAddrV4, device: Uuid, temporary: &Path) -> Result<()>;
}
impl ClientLauncher for Installed {
    fn launch(&self, target: SocketAddrV4, device: Uuid, temporary: &Path) -> Result<()> {
        self.launch_with_ssh_username(target, device, temporary, None)
    }
}
impl Installed {
    pub fn launch_with_ssh_username(
        &self,
        target: SocketAddrV4,
        device: Uuid,
        temporary: &Path,
        username: Option<&str>,
    ) -> Result<()> {
        ensure!(
            username.is_none_or(valid_ssh_username),
            "invalid SSH login name"
        );
        ensure!(
            *target.ip() == Ipv4Addr::LOCALHOST && target.port() > 0,
            "invalid local endpoint"
        );
        let mut cmd = native::command(self.kind, &self.path, target, device, temporary, username)?;
        let mut child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .context("could not start external client")?;
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_non_loopback_before_process_creation() {
        let app = Installed {
            kind: Client::Ssh,
            path: "/missing".into(),
        };
        assert!(app
            .launch("192.0.2.1:22".parse().unwrap(), Uuid::nil(), Path::new("."))
            .unwrap_err()
            .to_string()
            .contains("endpoint"));
        assert!(detect(Client::Ssh, Some(Path::new("relative-program"))).is_none());
    }
    #[test]
    fn ssh_identity_ignores_ephemeral_port() {
        let id = Uuid::new_v4();
        let domain_user = r"FIXTURE\tester";
        assert!(valid_ssh_username(domain_user));
        assert!(!valid_ssh_username("-oProxyCommand") && !valid_ssh_username("bad;name"));
        assert_eq!(
            &ssh_args(id, 40000, Some(domain_user))[4..],
            ["-l", domain_user, "127.0.0.1"]
        );
        assert_eq!(ssh_args(id, 40000, None)[1], ssh_args(id, 50000, None)[1]);
        assert_ne!(
            ssh_args(id, 40000, None)[1],
            ssh_args(Uuid::new_v4(), 40000, None)[1]
        );
    }
}
