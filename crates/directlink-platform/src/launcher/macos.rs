use super::*;
pub(super) fn app_bundle(kind: Client, path: &Path) -> bool {
    path.extension().is_some_and(|e| e == "app")
        && path.join("Contents/Info.plist").is_file()
        && matches!(kind, Client::Rustdesk | Client::Rdp | Client::Vnc)
}
pub(super) fn find(kind: Client) -> Option<PathBuf> {
    let names: &[&str] = match kind {
        Client::Rustdesk => &["RustDesk.app"],
        Client::Rdp => &["Windows App.app", "Microsoft Remote Desktop.app"],
        Client::Vnc => &["Screen Sharing.app"],
        Client::InputLeap => &[
            "InputLeap.app/Contents/MacOS/input-leapc",
            "Input Leap.app/Contents/MacOS/input-leapc",
        ],
        Client::Ssh => {
            return on_path(&["ssh"])
                .or_else(|| Some(PathBuf::from("/usr/bin/ssh")).filter(|p| executable(p)))
        }
    };
    let mut dirs = vec![
        PathBuf::from("/Applications"),
        "/System/Library/CoreServices/Applications".into(),
        "/System/Applications/Utilities".into(),
        "/Applications/Utilities".into(),
    ];
    if let Some(base) = directories::BaseDirs::new() {
        dirs.push(base.home_dir().join("Applications"));
    }
    dirs.into_iter()
        .flat_map(|d| names.iter().map(move |n| d.join(n)))
        .find(|p| executable(p) || app_bundle(kind, p))
        .or_else(|| {
            on_path(match kind {
                Client::Rustdesk => &["rustdesk"],
                Client::InputLeap => &["input-leapc"],
                Client::Vnc => &["vncviewer"],
                _ => &[],
            })
        })
}
pub(super) fn command(
    kind: Client,
    path: &Path,
    addr: SocketAddrV4,
    id: Uuid,
    temp: &Path,
    username: Option<&str>,
) -> Result<Command> {
    let app = app_bundle(kind, path);
    let mut cmd = if app {
        let mut c = Command::new("/usr/bin/open");
        if kind == Client::Rustdesk {
            // LaunchServices only delivers --args when it starts an application instance.
            c.arg("-n");
        }
        c.arg("-a").arg(path);
        c
    } else {
        Command::new(path)
    };
    match kind {
        Client::Ssh => {
            // AppleScript quotes each argv element for Terminal's shell, including the configured executable.
            const SCRIPT: &str = r#"on run argv
set line to ""
repeat with itemArg in argv
    set line to line & " " & quoted form of (contents of itemArg)
end repeat
tell application "Terminal"
    activate
    do script line
end tell
end run"#;
            cmd = Command::new("/usr/bin/osascript");
            cmd.args(["-e", SCRIPT, "--"])
                .arg(path)
                .args(ssh_args(id, addr.port(), username));
        }
        Client::Rustdesk => {
            if app {
                cmd.arg("--args");
            }
            cmd.args(["--connect", &addr.to_string()]);
        }
        Client::Rdp => {
            let file = temp.join(format!("{}.rdp", Uuid::new_v4()));
            crate::write_new(
                &file,
                format!("full address:s:{addr}\r\nprompt for credentials:i:1\r\n").as_bytes(),
            )?;
            cmd.arg(file);
        }
        Client::Vnc if app => {
            cmd.arg(format!("vnc://{addr}"));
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
