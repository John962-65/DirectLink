use crate::config::{try_owner, Profile};
use anyhow::{anyhow, ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::{fs, path::Path};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Storage {
    Keyring,
    HeadlessFile,
}
pub struct Secret(Zeroizing<String>);
impl Secret {
    pub fn generate() -> Self {
        let mut bytes = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *bytes);
        Self(Zeroizing::new(URL_SAFE_NO_PAD.encode(*bytes)))
    }
    pub fn parse(text: String) -> Result<Self> {
        let s = Zeroizing::new(text);
        ensure!(
            (16..=256).contains(&s.len()) && !s.chars().any(char::is_control),
            "invalid network credential"
        );
        Ok(Self(s))
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
}
pub trait SecretStore {
    fn put(&self, profile: &Profile, secret: &Secret) -> Result<Storage>;
    fn get(&self, profile: &Profile) -> Result<Secret>;
    fn remove(&self, profile: &Profile) -> Result<()>;
}
pub struct NativeStore<'a>(pub &'a Path);
impl SecretStore for NativeStore<'_> {
    fn put(&self, p: &Profile, s: &Secret) -> Result<Storage> {
        let key = directlink_platform::credential(&p.node_id.to_string())
            .and_then(|e| Ok(e.set_password(s.expose())?));
        match key {
            Ok(()) => Ok(Storage::Keyring),
            Err(_) if directlink_platform::allow_headless_file() => {
                directlink_platform::atomic_write(
                    &self.0.join("network.credential"),
                    s.expose().as_bytes(),
                )?;
                Ok(Storage::HeadlessFile)
            }
            Err(_) => Err(anyhow!("system keyring unavailable or locked")),
        }
    }
    fn get(&self, p: &Profile) -> Result<Secret> {
        let value = match p.storage {
            Storage::Keyring => directlink_platform::credential(&p.node_id.to_string())?
                .get_password()
                .map_err(|_| anyhow!("network credential unavailable in system keyring"))?,
            Storage::HeadlessFile => String::from_utf8(
                directlink_platform::read_headless_credential(&self.0.join("network.credential"))?,
            )
            .map_err(|_| anyhow!("invalid credential file"))?,
        };
        Secret::parse(value)
    }
    fn remove(&self, p: &Profile) -> Result<()> {
        match p.storage {
            Storage::Keyring => {
                directlink_platform::credential(&p.node_id.to_string())?.delete_credential()?
            }
            Storage::HeadlessFile => fs::remove_file(self.0.join("network.credential"))?,
        }
        Ok(())
    }
}
pub fn install(
    home: &Path,
    store: &dyn SecretStore,
    mut p: Profile,
    secret: &Secret,
) -> Result<Profile> {
    let _owner = try_owner(home)?.context("profile is active")?;
    ensure!(
        !home.join("config.toml").try_exists()?,
        "profile already initialized; select a fresh profile directory"
    );
    p.validate()?;
    p.storage = store.put(&p, secret)?;
    if let Err(e) = p.save(home) {
        store.remove(&p)?;
        return Err(e);
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Network, DEFAULT_SUBNET};
    use std::cell::Cell;
    #[derive(Default)]
    struct Store(Cell<usize>);
    impl SecretStore for Store {
        fn put(&self, _: &Profile, _: &Secret) -> Result<Storage> {
            self.0.set(self.0.get() + 1);
            Ok(Storage::Keyring)
        }
        fn get(&self, _: &Profile) -> Result<Secret> {
            anyhow::bail!("unexpected keyring read")
        }
        fn remove(&self, _: &Profile) -> Result<()> {
            self.0.set(self.0.get() - 1);
            Ok(())
        }
    }
    #[test]
    fn installation_stores_only_the_reference_and_rejects_reinitialization() {
        let tmp = tempfile::tempdir().unwrap();
        let home = directlink_platform::private_dir(&tmp.path().join("profile")).unwrap();
        let network = Network {
            network_name: "fixture".into(),
            relay_urls: vec![],
            subnet_cidr: DEFAULT_SUBNET.parse().unwrap(),
        };
        let p = Profile::new(network, None, vec![]).unwrap();
        let s = Secret::generate();
        let store = Store::default();
        let owner = try_owner(&home).unwrap().unwrap();
        assert!(install(&home, &store, p.clone(), &s).is_err());
        drop(owner);
        install(&home, &store, p.clone(), &s).unwrap();
        let bytes = directlink_platform::read_private(&home.join("config.toml")).unwrap();
        assert!(!String::from_utf8(bytes).unwrap().contains(s.expose()));
        assert_eq!(Profile::load(&home).unwrap().node_id, p.node_id);
        assert!(install(&home, &store, p, &s).is_err());
        assert_eq!(store.0.get(), 1);
    }
}
