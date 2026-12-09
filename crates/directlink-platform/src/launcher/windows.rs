use super::*;
pub(super) fn app_bundle(_: Client, _: &Path) -> bool {
    false
}
pub(super) fn find(kind: Client) -> Option<PathBuf> {
    let (programs, relative): (&[&str], &[&str]) = match kind {
        Client::Rustdesk => (&["rustdesk.exe"], &[r"RustDesk\rustdesk.exe"]),
        Client::Ssh => (&["ssh.exe"], &[r"System32\OpenSSH\ssh.exe"]),
        Client::Rdp => (&["mstsc.exe"], &[r"System32\mstsc.exe"]),
        Client::Vnc => (
            &["vncviewer.exe", "tvnviewer.exe"],
            &[
                r"TigerVNC\vncviewer.exe",
                r"TightVNC\tvnviewer.exe",
                r"RealVNC\VNC Viewer\vncviewer.exe",
            ],
        ),
        Client::InputLeap => (
            &["input-leapc.exe"],
            &[r"InputLeap\input-leapc.exe", r"Input Leap\input-leapc.exe"],
        ),
    };
    ["ProgramFiles", "ProgramFiles(x86)", "SystemRoot"]
        .into_iter()
        .filter_map(std::env::var_os)
        .flat_map(|dir| relative.iter().map(move |p| Path::new(&dir).join(p)))
        .find(|p| executable(p))
        .or_else(|| on_path(programs))
}
pub(super) fn command(
    kind: Client,
    path: &Path,
    addr: SocketAddrV4,
    id: Uuid,
    _: &Path,
    username: Option<&str>,
) -> Result<Command> {
    let mut cmd = Command::new(path);
    match kind {
        Client::Ssh => {
            let terminal = on_path(&["wt.exe", "conhost.exe"])
                .context("请安装 Windows Terminal 或启用系统控制台")?;
            cmd = Command::new(&terminal);
            if named(&terminal, "wt") {
                cmd.arg("new-tab");
            }
            cmd.arg(path).args(ssh_args(id, addr.port(), username));
        }
        Client::Rustdesk => {
            cmd.args(["--connect", &addr.to_string()]);
        }
        Client::Rdp => {
            cmd.arg(format!("/v:{addr}"));
        }
        Client::Vnc => {
            cmd.arg(format!("127.0.0.1::{}", addr.port()));
        }
        Client::InputLeap => {
            cmd.args(["-f", &addr.to_string()]);
        }
    }
    Ok(cmd)
}
