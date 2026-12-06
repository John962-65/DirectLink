use crate::easytier_cli::EasyTierClient;
use anyhow::Result;
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};
use url::Url;

pub(super) trait ConnectorControl {
    fn list(&self) -> Result<BTreeSet<String>>;
    fn add(&self, url: &str) -> Result<()>;
    fn remove(&self, url: &str) -> Result<()>;
}
fn canonical(s: &str) -> String {
    Url::parse(s)
        .map(|u| u.to_string().trim_end_matches('/').to_owned())
        .unwrap_or_else(|_| s.to_owned())
}
impl<T: EasyTierClient> ConnectorControl for T {
    fn list(&self) -> Result<BTreeSet<String>> {
        Ok(self
            .connectors()?
            .into_iter()
            .map(|c| canonical(&c.url))
            .collect())
    }
    fn add(&self, url: &str) -> Result<()> {
        self.add_connector(url)
    }
    fn remove(&self, url: &str) -> Result<()> {
        self.remove_connector(url)
    }
}
#[derive(Default)]
pub(super) struct Book {
    protected: BTreeSet<String>,
    seen: BTreeMap<String, Instant>,
    owned: BTreeSet<String>,
}
impl Book {
    pub fn new(configured: &[String]) -> Self {
        Self {
            protected: configured.iter().map(|u| canonical(u)).collect(),
            ..Self::default()
        }
    }
    pub fn observe(&mut self, url: String, now: Instant, ttl: Duration) {
        if self.protected.contains(&url) {
            return;
        }
        if self.seen.len() < 128 || self.seen.contains_key(&url) {
            self.seen.insert(url, now + ttl);
        }
    }
    pub fn owned(&self) -> &BTreeSet<String> {
        &self.owned
    }
    pub fn forget(&mut self) {
        self.seen.clear();
    }
    pub fn sync(&mut self, cli: &impl ConnectorControl, now: Instant) -> Result<()> {
        self.seen.retain(|_, expires| *expires > now);
        if self.owned.is_empty() && self.seen.is_empty() {
            return Ok(());
        }
        let actual = cli.list()?;
        for url in self.owned.clone() {
            if !self.seen.contains_key(&url) {
                if actual.contains(&url) {
                    cli.remove(&url)?;
                }
                self.owned.remove(&url);
            }
        }
        for url in self.seen.keys() {
            if !actual.contains(url) {
                cli.add(url)?;
                self.owned.insert(url.clone());
            }
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    struct Fake(RefCell<BTreeSet<String>>);
    impl ConnectorControl for Fake {
        fn list(&self) -> Result<BTreeSet<String>> {
            Ok(self.0.borrow().clone())
        }
        fn add(&self, url: &str) -> Result<()> {
            assert!(self.0.borrow_mut().insert(url.into()));
            Ok(())
        }
        fn remove(&self, url: &str) -> Result<()> {
            assert!(self.0.borrow_mut().remove(url));
            Ok(())
        }
    }
    #[test]
    fn expiry_network_change_and_restart_preserve_existing_connectors() {
        let cli = Fake(RefCell::new(["manual".into()].into()));
        let mut b = Book::default();
        let now = Instant::now();
        for s in ["manual", "peer"] {
            b.observe(s.into(), now, Duration::from_secs(20));
        }
        b.sync(&cli, now).unwrap();
        b.sync(&cli, now).unwrap();
        assert_eq!(b.owned().len(), 1);
        b.sync(&cli, now + Duration::from_secs(21)).unwrap();
        assert_eq!(cli.list().unwrap(), ["manual".into()].into());
        b.observe("new".into(), now, Duration::from_secs(10));
        b.sync(&cli, now).unwrap();
        b.forget();
        b.sync(&cli, now).unwrap();
        assert_eq!(cli.list().unwrap(), ["manual".into()].into());
    }
}
