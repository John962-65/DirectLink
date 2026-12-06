//! IGD v1/v2, IPv4. Use the responding on-link router for every HTTP request.
use super::Ports;
use anyhow::{anyhow, ensure, Context, Result};
use attohttpc::{Method, ProxySettings, RequestBuilder};
use directlink_platform::network::Network;
use roxmltree::Document;
use std::{
    io::Read,
    net::{Ipv4Addr, SocketAddr, UdpSocket},
    time::Duration,
};
use url::Url;
use uuid::Uuid;

const EXTERNAL: u16 = 11010;
const LEASE: u32 = 180;
const SEARCH:&[u8]=b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
const SERVICES: [&str; 3] = [
    "urn:schemas-upnp-org:service:WANIPConnection:2",
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
];
fn request(method: Method, url: &Url) -> Result<RequestBuilder> {
    Ok(RequestBuilder::try_new(method, url.as_str())?
        .proxy_settings(ProxySettings::builder().build())
        .follow_redirects(false)
        .connect_timeout(Duration::from_secs(1))
        .timeout(Duration::from_secs(2)))
}
fn body(reply: attohttpc::Response) -> Result<String> {
    let mut data = Vec::new();
    reply.take(65537).read_to_end(&mut data)?;
    ensure!(data.len() <= 65536, "IGD response too large");
    Ok(String::from_utf8(data)?)
}
fn value<'a>(doc: &'a Document<'_>, key: &str) -> Option<&'a str> {
    doc.descendants().find(|n| n.has_tag_name(key))?.text()
}
fn pinned(url: &Url, ip: Ipv4Addr) -> bool {
    url.scheme() == "http"
        && url.username().is_empty()
        && url.password().is_none()
        && url.host() == Some(url::Host::Ipv4(ip))
}
struct Gateway {
    control: Url,
    service: &'static str,
    local: Ipv4Addr,
}
impl Gateway {
    fn find(network: &Network) -> Result<Self> {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        socket.set_multicast_ttl_v4(1)?;
        socket.set_read_timeout(Some(Duration::from_millis(1300)))?;
        // Bind outbound discovery to each connected LAN, including hosts with a proxy default route.
        let socket = socket2::Socket::from(socket);
        for (_, net) in &network.links {
            if socket.set_multicast_if_v4(&net.addr()).is_ok() {
                let _ = socket.send_to(
                    SEARCH,
                    &SocketAddr::from(([239, 255, 255, 250], 1900)).into(),
                );
            }
        }
        let socket: UdpSocket = socket.into();
        let mut buf = [0u8; 2048];
        for _ in 0..6 {
            let (n, SocketAddr::V4(peer)) = socket.recv_from(&mut buf)? else {
                continue;
            };
            if !network.on_link(*peer.ip()) {
                continue;
            }
            let location = std::str::from_utf8(&buf[..n]).ok().and_then(|s| {
                s.lines()
                    .filter_map(|l| l.split_once(':'))
                    .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                    .and_then(|(_, v)| Url::parse(v.trim()).ok())
            });
            let Some(base) = location.filter(|u| pinned(u, *peer.ip())) else {
                continue;
            };
            let data = body(request(Method::GET, &base)?.send()?)?;
            let doc = Document::parse(&data)?;
            for service in SERVICES {
                for node in doc.descendants().filter(|n| n.has_tag_name("service")) {
                    let field = |key: &str| {
                        node.children()
                            .find(|n| n.has_tag_name(key))
                            .and_then(|n| n.text())
                    };
                    if field("serviceType") != Some(service) {
                        continue;
                    }
                    let root = value(&doc, "URLBase")
                        .and_then(|s| Url::parse(s).ok())
                        .unwrap_or(base.clone());
                    let Some(control) = field("controlURL")
                        .and_then(|s| root.join(s).ok())
                        .filter(|u| pinned(u, *peer.ip()))
                    else {
                        continue;
                    };
                    let local = network
                        .links
                        .iter()
                        .filter(|(_, n)| n.contains(peer.ip()))
                        .max_by_key(|(_, n)| n.prefix_len())
                        .context("gateway route changed")?
                        .1
                        .addr();
                    return Ok(Self {
                        control,
                        service,
                        local,
                    });
                }
            }
        }
        anyhow::bail!("no compatible IGD")
    }
    fn call(&self, action: &str, args: &str) -> Result<String> {
        let envelope = format!(
            r#"<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:{action} xmlns:u="{}">{args}</u:{action}></s:Body></s:Envelope>"#,
            self.service
        );
        body(
            request(Method::POST, &self.control)?
                .header("SOAPAction", format!("\"{}#{action}\"", self.service))
                .header("Content-Type", "text/xml; charset=utf-8")
                .text(envelope)
                .send()?,
        )
    }
    fn entry(&self, proto: &str) -> Result<Option<(String, Ipv4Addr, u16)>> {
        let xml = self.call("GetSpecificPortMappingEntry", &key(proto))?;
        let doc = Document::parse(&xml)?;
        if value(&doc, "errorCode") == Some("714") {
            return Ok(None);
        }
        Ok(Some((
            value(&doc, "NewPortMappingDescription")
                .unwrap_or("")
                .to_owned(),
            value(&doc, "NewInternalClient")
                .context("IGD lookup failed")?
                .parse()?,
            value(&doc, "NewInternalPort")
                .context("IGD port unavailable")?
                .parse()?,
        )))
    }
    fn change(&self, action: &str, args: &str) -> Result<()> {
        let xml = self.call(action, args)?;
        let doc = Document::parse(&xml)?;
        let expected = format!("{action}Response");
        ensure!(
            doc.descendants().any(|n| n.has_tag_name(expected.as_str())),
            "IGD rejected operation"
        );
        Ok(())
    }
}
fn key(proto: &str) -> String {
    format!("<NewRemoteHost></NewRemoteHost><NewExternalPort>{EXTERNAL}</NewExternalPort><NewProtocol>{proto}</NewProtocol>")
}
pub(super) struct Lease {
    gateway: Gateway,
    tag: String,
    ports: Ports,
    pub wan: Ipv4Addr,
}
impl Lease {
    pub fn open(network: &Network, listeners: &[String], node: Uuid) -> Result<Self> {
        let gateway = Gateway::find(network)?;
        let ports = Ports::for_ip(listeners, gateway.local);
        ensure!(
            ports.tcp != 0 && ports.udp != 0,
            "both EasyTier listeners required"
        );
        let mut lease = Self {
            gateway,
            tag: format!("DirectLink-{}", node.simple()),
            ports,
            wan: Ipv4Addr::UNSPECIFIED,
        };
        lease.renew()?;
        Ok(lease)
    }
    pub fn renew(&mut self) -> Result<()> {
        let xml = self.gateway.call("GetExternalIPAddress", "")?;
        let wan = value(&Document::parse(&xml)?, "NewExternalIPAddress")
            .ok_or_else(|| anyhow!("no WAN address"))?
            .parse::<Ipv4Addr>()?;
        ensure!(
            !wan.is_unspecified()
                && !wan.is_loopback()
                && !wan.is_multicast()
                && !wan.is_broadcast(),
            "invalid router WAN"
        );
        for (proto, port) in [("TCP", self.ports.tcp), ("UDP", self.ports.udp)] {
            let expected = (self.tag.clone(), self.gateway.local, port);
            ensure!(
                self.gateway
                    .entry(proto)?
                    .is_none_or(|entry| entry.0 == self.tag && entry.1 == self.gateway.local),
                "gateway port already owned"
            );
            let args=format!("{}<NewInternalPort>{port}</NewInternalPort><NewInternalClient>{}</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>{}</NewPortMappingDescription><NewLeaseDuration>{LEASE}</NewLeaseDuration>",key(proto),self.gateway.local,self.tag);
            self.gateway.change("AddPortMapping", &args)?;
            ensure!(
                self.gateway.entry(proto)? == Some(expected),
                "gateway did not confirm lease"
            );
        }
        self.wan = wan;
        Ok(())
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        for (proto, port) in [("TCP", self.ports.tcp), ("UDP", self.ports.udp)] {
            if self.gateway.entry(proto).ok().flatten()
                == Some((self.tag.clone(), self.gateway.local, port))
            {
                let _ = self.gateway.change("DeletePortMapping", &key(proto));
            }
        }
    }
}
