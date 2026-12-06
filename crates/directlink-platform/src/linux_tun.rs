//! Root helper for the optional system service. The journal lives alongside root-owned unit assets.
use anyhow::{bail, ensure, Context, Result};
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fs, net::Ipv4Addr, path::Path, process::Command};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
enum Selector {
    User(u32),
    To(Ipv4Net),
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Rule {
    priority: u32,
    selector: Selector,
}
const TAG: &str = "242";
impl Rule {
    fn args(&self, action: &str) -> Vec<String> {
        let (kind, value) = match self.selector {
            Selector::User(uid) => ("uidrange", format!("{uid}-{uid}")),
            Selector::To(net) => ("to", net.to_string()),
        };
        [
            "-4",
            "rule",
            action,
            "priority",
            &self.priority.to_string(),
            kind,
            &value,
            "lookup",
            "main",
            "protocol",
            TAG,
        ]
        .map(str::to_owned)
        .to_vec()
    }
}
trait Rules {
    fn list(&self) -> Result<BTreeSet<u32>>;
    fn exists(&self, rule: &Rule) -> Result<bool>;
    fn change(&self, rule: &Rule, op: &str) -> Result<()>;
}
struct Ip;
impl Rules for Ip {
    fn list(&self) -> Result<BTreeSet<u32>> {
        let out = Command::new("ip")
            .args(["-j", "-4", "rule", "show"])
            .output()?;
        ensure!(out.status.success(), "ip rule show failed");
        #[derive(Deserialize)]
        struct Row {
            priority: u32,
        }
        Ok(serde_json::from_slice::<Vec<Row>>(&out.stdout)?
            .into_iter()
            .map(|r| r.priority)
            .collect())
    }
    fn exists(&self, rule: &Rule) -> Result<bool> {
        let out = Command::new("ip")
            .arg("-j")
            .args(rule.args("show"))
            .output()?;
        ensure!(out.status.success(), "cannot verify owned rule");
        Ok(!serde_json::from_slice::<Vec<serde_json::Value>>(&out.stdout)?.is_empty())
    }
    fn change(&self, rule: &Rule, op: &str) -> Result<()> {
        let out = Command::new("ip").args(rule.args(op)).output()?;
        ensure!(
            out.status.success(),
            "ip rule {op} failed at priority {}",
            rule.priority
        );
        Ok(())
    }
}
fn plan(uid: u32, relays: &[Ipv4Addr], subnet: Ipv4Net, used: &BTreeSet<u32>) -> Result<Vec<Rule>> {
    ensure!(
        uid > 0
            && !relays.is_empty()
            && relays.len() <= 16
            && subnet.prefix_len() > 0
            && subnet == subnet.trunc(),
        "invalid policy routing parameters"
    );
    let destinations = relays
        .iter()
        .copied()
        .map(Ipv4Net::from)
        .chain([subnet])
        .collect::<BTreeSet<_>>();
    let mut free = (100..9000).filter(|i| !used.contains(i));
    std::iter::once(Selector::User(uid))
        .chain(destinations.into_iter().map(Selector::To))
        .map(|selector| {
            Ok(Rule {
                priority: free.next().context("no free bypass priority")?,
                selector,
            })
        })
        .collect()
}
fn save(path: &Path, rules: &[Rule]) -> Result<()> {
    crate::atomic_write(path, &serde_json::to_vec(rules)?)
}
fn remove(rules: &impl Rules, path: &Path) -> Result<()> {
    if !path.try_exists()? {
        return Ok(());
    }
    let mut owned: Vec<Rule> = serde_json::from_slice(&fs::read(path)?)?;
    while let Some(last) = owned.last() {
        if rules.exists(last)? {
            // Full selector, table, priority and protocol tag must match at deletion.
            rules.change(last, "del")?;
        }
        owned.pop();
        save(path, &owned)?;
    }
    fs::remove_file(path)?;
    Ok(())
}
fn apply(
    rules: &impl Rules,
    path: &Path,
    uid: u32,
    relays: &[Ipv4Addr],
    subnet: Ipv4Net,
) -> Result<()> {
    remove(rules, path)?;
    let entries = plan(uid, relays, subnet, &rules.list()?)?;
    let mut owned = Vec::new();
    for rule in entries {
        if rules.list()?.contains(&rule.priority) {
            remove(rules, path)?;
            bail!("policy routing changed concurrently");
        }
        owned.push(rule.clone());
        save(path, &owned)?;
        if let Err(e) = rules.change(&rule, "add") {
            owned.pop();
            save(path, &owned)?;
            remove(rules, path)?;
            return Err(e);
        }
    }
    Ok(())
}
pub fn run(op: &str, path: &Path, uid: u32, relays: &[Ipv4Addr], subnet: Ipv4Net) -> Result<()> {
    match op {
        "plan" => {
            for rule in plan(uid, relays, subnet, &BTreeSet::new())? {
                println!("ip {}", rule.args("add").join(" "));
            }
            Ok(())
        }
        "apply" => apply(&Ip, path, uid, relays, subnet),
        "remove" => remove(&Ip, path),
        _ => bail!("unknown routing operation"),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    struct Mock {
        used: RefCell<BTreeSet<u32>>,
        fail: Option<u32>,
        ops: RefCell<Vec<Vec<String>>>,
    }
    impl Rules for Mock {
        fn list(&self) -> Result<BTreeSet<u32>> {
            Ok(self.used.borrow().clone())
        }
        fn exists(&self, r: &Rule) -> Result<bool> {
            Ok(self.used.borrow().contains(&r.priority))
        }
        fn change(&self, r: &Rule, op: &str) -> Result<()> {
            if op == "add" {
                ensure!(Some(r.priority) != self.fail, "mock failure");
                self.used.borrow_mut().insert(r.priority);
            } else {
                self.used.borrow_mut().remove(&r.priority);
            }
            self.ops.borrow_mut().push(r.args(op));
            Ok(())
        }
    }
    #[test]
    fn journal_removes_only_owned_rules_after_partial_failure_and_reinstall() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("owned.json");
        for fail in [Some(103), None] {
            let m = Mock {
                used: RefCell::new([100].into()),
                fail,
                ops: Default::default(),
            };
            let install = || {
                apply(
                    &m,
                    &path,
                    1001,
                    &["198.51.100.10".parse().unwrap()],
                    "10.144.0.0/16".parse().unwrap(),
                )
            };
            if fail.is_some() {
                assert!(install().is_err());
            } else {
                install().unwrap();
                install().unwrap();
                let ops = m.ops.borrow();
                assert!(ops.iter().any(|a| a.contains(&"1001-1001".into())));
                assert!(ops.iter().any(|a| a.contains(&"198.51.100.10/32".into())));
                assert!(ops.iter().any(|a| a.contains(&"10.144.0.0/16".into())));
                drop(ops);
                remove(&m, &path).unwrap();
                remove(&m, &path).unwrap();
            }
            assert_eq!(m.list().unwrap(), [100].into());
            assert!(!path.exists());
        }
    }
}
