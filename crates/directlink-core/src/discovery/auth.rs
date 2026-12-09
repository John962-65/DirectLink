//! Membership-authenticated capability negotiation for a future session handler.
use super::{
    beacon::{Content, GroupKey, Message, CLOCK_SKEW_SECS},
    read_message, write_message,
};
use crate::{
    config::{Profile, Protocol, METADATA_PORT},
    easytier_cli::{ForwardControl, Rule},
    forwarder::{remove_rules, UncertainRules},
    secret::Secret,
};
use anyhow::{bail, ensure, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream},
    time::{Duration, Instant},
};
use uuid::Uuid;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Authorization {
    Interactive,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthMetadata {
    pub device: Uuid,
    pub version: u8,
    pub authorization: Authorization,
}

#[derive(Default)]
pub(super) struct Challenges(BTreeMap<(Uuid, Uuid), Instant>);
impl Challenges {
    pub(super) fn reply(&mut self, me: Uuid, msg: &Message, now: Instant) -> Option<Content> {
        let Content::AuthQuery { to, challenge } = msg.content else {
            return None;
        };
        if to != me || challenge.is_nil() {
            return None;
        }
        self.0.retain(|_, expires| *expires > now);
        // Keep every accepted challenge until even a future-dated frame has expired.
        if self.0.len() >= 1024 || self.0.contains_key(&(msg.from, challenge)) {
            return None;
        }
        self.0.insert(
            (msg.from, challenge),
            now + Duration::from_secs(2 * CLOCK_SKEW_SECS + 1),
        );
        Some(Content::AuthInfo {
            to: msg.from,
            challenge,
            authorization: Authorization::Interactive,
        })
    }
}

fn exchange(bind: SocketAddrV4, p: &Profile, key: &GroupKey, device: Uuid) -> Result<AuthMetadata> {
    let mut stream = TcpStream::connect_timeout(&bind.into(), Duration::from_secs(1))?;
    let challenge = Uuid::new_v4();
    write_message(
        &mut stream,
        &key.sign(
            p.node_id,
            Content::AuthQuery {
                to: device,
                challenge,
            },
        ),
    )?;
    match read_message(&mut stream, key, p.node_id)? {
        Message {
            from,
            content:
                Content::AuthInfo {
                    to,
                    challenge: echoed,
                    authorization,
                },
            ..
        } if from == device && to == p.node_id && challenge == echoed => Ok(AuthMetadata {
            device,
            version: 1,
            authorization,
        }),
        _ => bail!("unexpected authentication metadata response"),
    }
}

pub(crate) fn query_auth(
    cli: &impl ForwardControl,
    p: &Profile,
    secret: &Secret,
    device: Uuid,
    ip: Ipv4Addr,
) -> Result<AuthMetadata> {
    ensure!(
        p.auth_metadata
            && !device.is_nil()
            && device != p.node_id
            && p.network.subnet_cidr.contains(&ip)
            && ip > p.network.relay_ip()
            && ip < p.network.subnet_cidr.broadcast()
            && ip != p.virtual_ip,
        "invalid metadata peer"
    );
    let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = socket.local_addr()?.port();
    let bind = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    ensure!(
        port != METADATA_PORT
            && !p.services.values().any(|s| s.port == port)
            && !cli.forwards()?.iter().any(|r| r.bind == bind),
        "metadata socket reserved"
    );
    let rule = Rule {
        protocol: Protocol::Tcp,
        bind,
        destination: SocketAddrV4::new(ip, METADATA_PORT),
    };
    drop(socket);
    let result = (|| {
        cli.add_forward(&rule)?;
        ensure!(
            cli.forwards()?.contains(&rule),
            "metadata forward unavailable"
        );
        exchange(bind, p, &GroupKey::derive(p, secret), device)
    })();
    remove_rules(cli, std::slice::from_ref(&rule)).map_err(|_| UncertainRules)?;
    result
}
