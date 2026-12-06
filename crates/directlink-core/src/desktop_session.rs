//! A per-desktop file lock lets an independent daemon reclaim orphaned forwards.
use anyhow::{ensure, Context, Result};
use std::{
    fs::{self, File, OpenOptions},
    io::ErrorKind,
    path::{Path, PathBuf},
};
use uuid::Uuid;

pub struct DesktopSession {
    pub id: Uuid,
    path: PathBuf,
    lock: Option<File>,
}
impl DesktopSession {
    pub fn open(home: &Path) -> Result<Self> {
        let id = Uuid::new_v4();
        let path = lease_path(home, id);
        let lock = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)?;
        fs2::FileExt::try_lock_exclusive(&lock)?;
        Ok(Self {
            id,
            path,
            lock: Some(lock),
        })
    }
}
impl Drop for DesktopSession {
    fn drop(&mut self) {
        self.lock.take();
        let _ = fs::remove_file(&self.path);
    }
}
fn lease_path(home: &Path, id: Uuid) -> PathBuf {
    home.join(format!("desktop-{id}.lock"))
}
pub(crate) fn active(home: &Path, id: Uuid) -> Result<bool> {
    ensure!(!id.is_nil(), "invalid desktop session");
    let path = lease_path(home, id);
    let f = match OpenOptions::new().read(true).write(true).open(&path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        other => other.context("open desktop lease")?,
    };
    match fs2::FileExt::try_lock_exclusive(&f) {
        Ok(()) => {
            drop(f);
            let _ = fs::remove_file(path);
            Ok(false)
        }
        Err(e) if e.raw_os_error() == fs2::lock_contended_error().raw_os_error() => Ok(true),
        Err(e) => Err(e.into()),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn session_liveness_tracks_only_its_lock() {
        let dir = tempfile::tempdir().unwrap();
        let a = DesktopSession::open(dir.path()).unwrap();
        let b = DesktopSession::open(dir.path()).unwrap();
        let id = a.id;
        assert!(active(dir.path(), id).unwrap());
        drop(a);
        assert!(!active(dir.path(), id).unwrap() && active(dir.path(), b.id).unwrap());
    }
}
