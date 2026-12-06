//! Incremental Mihomo control over local transports. Diagnostics use a separate read-only connection summary.
mod connections;
mod transport;
use anyhow::{ensure, Context, Result};
pub use connections::{inspect, Connections, ControllerState, OutboundCounts};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Default, Serialize)]
pub struct GuardStatus {
    pub state: &'static str,
    pub controller: Option<&'static str>,
    pub tun_enabled: Option<bool>,
    pub exclusions: Vec<String>,
}
#[derive(Clone, Deserialize, PartialEq, Eq)]
struct Tun {
    enable: bool,
    // Mihomo encodes an empty slice as null or omits it (omitempty).
    #[serde(
        default,
        rename = "route-exclude-address",
        deserialize_with = "nullable_list"
    )]
    exclusions: Vec<String>,
}
fn nullable_list<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    Ok(Option::<Vec<String>>::deserialize(d)?.unwrap_or_default())
}
trait MihomoController {
    fn read(&self) -> Result<Tun>;
    fn patch(&self, enable: bool, exclusions: &[String]) -> Result<()>;
}

fn merged(old: &[String], wanted: &[IpNet]) -> Vec<String> {
    let mut known = BTreeSet::new();
    old.iter()
        .cloned()
        .chain(wanted.iter().map(ToString::to_string))
        .filter(|item| {
            known.insert(
                item.parse::<IpNet>()
                    .map(|n| n.trunc().to_string())
                    .unwrap_or_else(|_| item.clone()),
            )
        })
        .collect()
}

#[cfg(test)]
fn reconcile(c: &impl MihomoController, wanted: &[IpNet]) -> Result<Tun> {
    let current = c.read()?;
    reconcile_from(c, wanted, current)
}
fn reconcile_from(c: &impl MihomoController, wanted: &[IpNet], mut current: Tun) -> Result<Tun> {
    for _ in 0..3 {
        let list = merged(&current.exclusions, wanted);
        if list == current.exclusions {
            return Ok(current);
        }
        // Mihomo has no CAS for /configs. Re-read immediately before replacing its array.
        let latest = c.read()?;
        if latest != current {
            current = latest;
            continue;
        }
        // Upstream tunSchema.Enable is a plain Go bool. Omitting it disables an active TUN.
        c.patch(current.enable, &list)?;
        let actual = c.read()?;
        ensure!(
            actual.enable == current.enable && list.iter().all(|x| actual.exclusions.contains(x)),
            "代理控制器未确认排除列表或 TUN 状态已变化"
        );
        return Ok(actual);
    }
    anyhow::bail!("代理配置正在变化")
}

pub fn review(wanted: &[IpNet]) -> GuardStatus {
    let mut status = GuardStatus {
        state: "unavailable",
        ..Default::default()
    };
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return status;
    };
    for endpoint in transport::discover() {
        let kind = endpoint.kind();
        let client = transport::Client {
            endpoint,
            runtime: &runtime,
        };
        let result = client
            .read()
            .and_then(|view| reconcile_from(&client, wanted, view).context(transport::Connected));
        match result {
            Ok(tun) => {
                return GuardStatus {
                    state: "verified",
                    controller: Some(kind),
                    tun_enabled: Some(tun.enable),
                    exclusions: tun.exclusions,
                }
            }
            Err(e) => {
                if e.is::<transport::Rejected>() {
                    status.state = "denied";
                } else if e.is::<transport::Incompatible>() {
                    status.state = "unsupported";
                } else if e.is::<transport::Connected>() {
                    status.state = "unverified";
                    status.controller = Some(kind);
                    return status;
                }
            }
        }
    }
    status
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    struct Mock {
        tun: RefCell<Tun>,
        writes: RefCell<Vec<Vec<String>>>,
    }
    impl MihomoController for Mock {
        fn read(&self) -> Result<Tun> {
            Ok(self.tun.borrow().clone())
        }
        fn patch(&self, enable: bool, list: &[String]) -> Result<()> {
            let mut tun = self.tun.borrow_mut();
            assert_eq!(enable, tun.enable);
            tun.exclusions = list.to_vec();
            self.writes.borrow_mut().push(list.to_vec());
            Ok(())
        }
    }
    #[test]
    fn preserves_switch_and_old_routes_and_repairs_reload() {
        for enable in [false, true] {
            let mock = Mock {
                tun: RefCell::new(Tun {
                    enable,
                    exclusions: vec!["192.0.2.0/24".into(), "192.0.2.0/24".into()],
                }),
                writes: Default::default(),
            };
            let wanted = [
                "10.144.0.0/16".parse().unwrap(),
                "198.51.100.10/32".parse().unwrap(),
            ];
            assert_eq!(reconcile(&mock, &wanted).unwrap().exclusions.len(), 3);
            reconcile(&mock, &wanted).unwrap();
            assert_eq!(mock.writes.borrow().len(), 1);
            mock.tun.borrow_mut().exclusions.pop();
            reconcile(&mock, &wanted).unwrap();
            assert_eq!(mock.writes.borrow().len(), 2);
            assert_eq!(mock.tun.borrow().exclusions[0], "192.0.2.0/24");
        }
    }
    #[test]
    fn switch_and_external_edit_between_reads_use_new_snapshot() {
        use std::cell::Cell;
        struct Changed {
            reads: Cell<usize>,
            current: RefCell<Tun>,
            writes: Cell<usize>,
        }
        impl MihomoController for Changed {
            fn read(&self) -> Result<Tun> {
                self.reads.set(self.reads.get() + 1);
                if self.reads.get() == 2 {
                    let mut current = self.current.borrow_mut();
                    current.enable = false;
                    current.exclusions.push("203.0.113.0/24".into());
                }
                Ok(self.current.borrow().clone())
            }
            fn patch(&self, enabled: bool, exclusions: &[String]) -> Result<()> {
                assert!(!enabled);
                assert!(exclusions.contains(&"203.0.113.0/24".to_owned()));
                self.writes.set(self.writes.get() + 1);
                self.current.borrow_mut().exclusions = exclusions.to_vec();
                Ok(())
            }
        }
        let c = Changed {
            reads: Cell::new(0),
            current: RefCell::new(Tun {
                enable: true,
                exclusions: vec![],
            }),
            writes: Cell::new(0),
        };
        let result = reconcile(&c, &["10.144.0.0/16".parse().unwrap()]).unwrap();
        assert!(!result.enable);
        assert_eq!(c.writes.get(), 1);
    }
}
