//! Subscribers get the latest complete snapshot, including after a slow UI resumes.
use serde::Serialize;
use serde_json::Value;
use tokio::sync::watch;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Unpaired,
    Stopped,
    Starting,
    Online,
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Link {
    Lan,
    P2p,
    Relay,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct PeerStatus {
    pub device: Uuid,
    pub link: Link,
    pub latency_ms: Option<f64>,
    pub loss_percent: Option<f64>,
}
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct RuntimeStatus {
    pub phase: Phase,
    pub peers: Vec<PeerStatus>,
    pub proxy: Option<&'static str>,
}
impl RuntimeStatus {
    pub(crate) fn idle(phase: Phase) -> Self {
        Self {
            phase,
            peers: vec![],
            proxy: None,
        }
    }
    pub(crate) fn from_wire(v: &Value) -> Self {
        let phase = match v["state"].as_str() {
            Some("up") => Phase::Online,
            Some("starting") => Phase::Starting,
            Some("down") => Phase::Stopped,
            _ => Phase::Unavailable,
        };
        let mut peers: Vec<_> = v["devices"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|d| {
                let number = |key: &str| {
                    d[key]
                        .as_str()?
                        .trim_end_matches('%')
                        .trim()
                        .parse::<f64>()
                        .ok()
                        .filter(|n| n.is_finite() && *n >= 0.0)
                };
                Some(PeerStatus {
                    device: d["id"].as_str()?.parse().ok()?,
                    link: match d["link"].as_str()? {
                        "lan" => Link::Lan,
                        "p2p" => Link::P2p,
                        "relay" => Link::Relay,
                        _ => return None,
                    },
                    latency_ms: number("latency"),
                    loss_percent: number("loss"),
                })
            })
            .collect();
        peers.sort_by_key(|p| p.device);
        let proxy = [
            "waiting",
            "disabled",
            "unavailable",
            "verified",
            "denied",
            "unsupported",
            "unverified",
        ]
        .into_iter()
        .find(|s| {
            Some(*s)
                == v.pointer("/acceleration/proxy/state")
                    .and_then(Value::as_str)
        });
        Self {
            phase,
            peers,
            proxy,
        }
    }
}

pub(crate) fn publish(tx: &watch::Sender<RuntimeStatus>, next: RuntimeStatus) {
    tx.send_if_modified(|old| {
        if *old == next {
            false
        } else {
            *old = next;
            true
        }
    });
}
