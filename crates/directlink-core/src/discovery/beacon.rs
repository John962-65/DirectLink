use super::Ports;
use crate::{config::Profile, secret::Secret};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::{
    net::Ipv4Addr,
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize)]
pub(super) struct Message {
    pub from: Uuid,
    time: u64,
    pub content: Content,
}
#[derive(Serialize, Deserialize)]
pub(super) enum Content {
    Lan {
        ip: Ipv4Addr,
        ports: Ports,
    },
    Query {
        ip: Ipv4Addr,
        to: Uuid,
        challenge: Uuid,
    },
    Wan {
        to: Uuid,
        challenge: Uuid,
        ip: Ipv4Addr,
    },
}
#[derive(Clone)]
pub(crate) struct GroupKey(Zeroizing<[u8; 32]>);
fn clock() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
impl GroupKey {
    pub(crate) fn derive(p: &Profile, secret: &Secret) -> Self {
        let mut mac = Hmac::<Sha256>::new_from_slice(secret.expose().as_bytes()).expect("HMAC key");
        mac.update(b"DirectLink discovery v1\0");
        mac.update(p.network.network_name.as_bytes());
        Self(Zeroizing::new(mac.finalize().into_bytes().into()))
    }
    fn mac(&self) -> Hmac<Sha256> {
        Hmac::<Sha256>::new_from_slice(self.0.as_ref()).expect("HMAC key")
    }
    pub(super) fn sign(&self, from: Uuid, content: Content) -> Vec<u8> {
        let bytes = serde_json::to_vec(&Message {
            from,
            time: clock(),
            content,
        })
        .expect("beacon serialization");
        let mut mac = self.mac();
        mac.update(&bytes);
        let mut data = mac.finalize().into_bytes().to_vec();
        data.extend(bytes);
        data
    }
    pub(super) fn verify(&self, data: &[u8], me: Uuid) -> Option<Message> {
        if !(33..=768).contains(&data.len()) {
            return None;
        }
        let (tag, bytes) = data.split_at(32);
        let mut mac = self.mac();
        mac.update(bytes);
        mac.verify_slice(tag).ok()?;
        let msg: Message = serde_json::from_slice(bytes).ok()?;
        (msg.from != me && !msg.from.is_nil() && msg.time.abs_diff(clock()) <= 20).then_some(msg)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_tampering_reflection_and_other_groups() {
        let key = GroupKey(Zeroizing::new(rand::random()));
        let other = GroupKey(Zeroizing::new(rand::random()));
        let me = Uuid::new_v4();
        let peer = Uuid::new_v4();
        let mut msg = key.sign(
            peer,
            Content::Query {
                ip: Ipv4Addr::new(10, 0, 0, 2),
                to: me,
                challenge: Uuid::new_v4(),
            },
        );
        assert!(key.verify(&msg, me).is_some());
        assert!(key.verify(&msg, peer).is_none());
        assert!(other.verify(&msg, me).is_none());
        msg[32] ^= 1;
        assert!(key.verify(&msg, me).is_none());
    }
}
