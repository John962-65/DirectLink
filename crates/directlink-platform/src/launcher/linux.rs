use super::*;
pub(super) fn app_bundle(_: Client, _: &Path) -> bool {
    false
}
pub(super) fn find(kind: Client) -> Option<PathBuf> {
    on_path(match kind {
        Client::Rustdesk => &["rustdesk"],
        Client::Ssh => &["ssh"],
        Client::Rdp => &["xfreerdp3", "xfreerdp", "remmina"],
        Client::Vnc => &["vncviewer", "xtigervncviewer", "remmina"],
        Client::InputLeap => &["input-leapc"],
    })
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
            let term = on_path(&[
                "x-terminal-emulator",
                "gnome-terminal",
                "konsole",
                "xfce4-terminal",
                "xterm",
            ])
            .context("请安装终端模拟器（xterm、GNOME Terminal 或 Konsole）")?;
            let flag = if named(&term, "gnome-terminal") {
                "--"
            } else if named(&term, "xfce4-terminal") {
                "-x"
            } else {
                "-e"
            };
            cmd = Command::new(term);
            cmd.arg(flag)
                .arg(path)
                .args(ssh_args(id, addr.port(), username));
        }
        Client::Rustdesk => {
            cmd.args(["--connect", &addr.to_string()]);
        }
        Client::Rdp | Client::Vnc if named(path, "remmina") => {
            cmd.args(["-c", &format!("{}://{addr}", kind.service())]);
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn viewers_receive_a_port_and_no_shell() {
        for (kind, program, args) in [
            (
                Client::Rustdesk,
                "rustdesk",
                vec!["--connect", "127.0.0.1:49152"],
            ),
            (Client::Vnc, "vncviewer", vec!["127.0.0.1::49152"]),
            (Client::Rdp, "xfreerdp3", vec!["/v:127.0.0.1:49152"]),
            (Client::Vnc, "remmina", vec!["-c", "vnc://127.0.0.1:49152"]),
            (
                Client::InputLeap,
                "input-leapc",
                vec!["-f", "127.0.0.1:49152"],
            ),
        ] {
            let c = command(
                kind,
                Path::new(program),
                "127.0.0.1:49152".parse().unwrap(),
                Uuid::nil(),
                Path::new("."),
                None,
            )
            .unwrap();
            assert_eq!(c.get_args().collect::<Vec<_>>(), args);
        }
    }
}
